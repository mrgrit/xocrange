// [ipsec] Tunnel endpoints (GRE, IPsec VTI) and a side-effect-free underlay reachability walk.
// Used by the control plane (routing adjacencies over tunnels) and by IKE negotiation.
import { addrOf, allAddrs, ownsIp, routingEnabled, lookup, resolveNh } from './l3.js';
import { floodFrom, endpointUp } from './l2.js';
import { aclMatch, getAcl } from './acl.js';
import { tunnelIpsecOk } from './ipsec.js';

export function tunnelSrc(d, t) {
  if (!t) return null;
  const i = t.source ? d.iface(t.source) : null;
  if (i) return addrOf(d, i)?.addr ?? null;
  return t.sourceIp ?? null;
}

export const tunnelMode = (i) => i.tunnelMode || 'gre';

// the far-end tunnel interface whose source/destination mirror ours (no reachability check)
export function tunnelPeerOf(net, d, tun) {
  const t = tun.tunnel;
  if (!t || t.destination == null) return null;
  const src = tunnelSrc(d, t);
  if (src == null) return null;
  for (const pd of net.devices.values()) {
    if (pd === d || pd.isHost || !ownsIp(pd, t.destination)) continue;
    for (const pi of pd.cfg.interfaces.values()) {
      if (pi.kind !== 'tunnel' || !pi.tunnel || !endpointUp(pi)) continue;
      if (tunnelSrc(pd, pi.tunnel) !== t.destination || pi.tunnel.destination !== src) continue;
      return { dev: pd, iface: pi };
    }
  }
  return null;
}

// RIB used while the control plane converges (computeL3 iterations), else the installed one
export function defaultRibOf(net) {
  return (x) => net.rt.l3prev?.get(x.id)?.get('') ?? x.rt.rib;
}

const aclDenies = (d, name, pkt) => {
  if (name == null) return false;
  const acl = getAcl(d, name);
  return !!acl && aclMatch(acl, pkt, false) === 'deny';
};

// Hop-by-hop walk of pkt {src, dst, proto, sport, dport} from router d in the global table.
// Applies interface ACLs (no hit counting), no NAT/PBR. Returns true when dst is reached.
export function underlayReach(net, d, pkt, ribOf = defaultRibOf(net), onTunnel = null) {
  let dev = d;
  let ingress = null;
  for (let k = 0; k < 32; k++) {
    if (ingress && aclDenies(dev, ingress.aclIn, pkt)) return false;
    if (ownsIp(dev, pkt.dst, '')) return true;
    if (dev.isHost || (ingress && !routingEnabled(dev))) return false;
    const rib = ribOf(dev) || [];
    const r = lookup(dev, pkt.dst, rib);
    if (!r || r.code === 'L' || !r.nh.length) return false;
    const h = r.nh[0];
    let ifname = h.ifname;
    let nh = pkt.dst;
    if (r.code !== 'C' && h.ip != null) {
      const x = resolveNh(dev, h.ip, rib.filter((y) => y !== r));
      if (!x) return false;
      ifname = x.ifname;
      nh = x.ip;
    }
    if (!ifname || ifname === 'Null0') return false;
    const out = dev.iface(ifname);
    if (out?.kind === 'tunnel' && endpointUp(out)) onTunnel?.(dev, out); // the transport path leads into a tunnel
    if (!out || !endpointUp(out) || out.kind === 'tunnel') return false;
    if (ingress && aclDenies(dev, out.aclOut, pkt)) return false;
    let next = null;
    if (out.kind === 'serial') {
      const p = out.rt.peer;
      const pd = p && net.devices.get(p.dev);
      if (pd) next = { dev: pd, iface: pd.iface(p.if) };
    } else {
      for (const e of floodFrom(net, dev, out)) {
        if (!e.dev.isHost && allAddrs(e.dev, e.iface).some((a) => a.addr === nh)) { next = e; break; }
      }
    }
    if (!next?.iface) return false;
    dev = next.dev;
    ingress = next.iface;
  }
  return false;
}

// Routing-protocol neighbours over a tunnel interface (replaces the LAN flood for tunnels).
export function tunnelPeers(net, d, i) {
  const pe = tunnelPeerOf(net, d, i);
  if (!pe) return [];
  if (tunnelMode(i) !== tunnelMode(pe.iface)) return [];
  const src = tunnelSrc(d, i.tunnel);
  const dst = i.tunnel.destination;
  const secured = !!(i.tunnelProtection || pe.iface.tunnelProtection) || tunnelMode(i) === 'ipsec';
  const proto = secured ? 'esp' : 'gre';
  const ribOf = defaultRibOf(net);
  // a tunnel whose own transport route leads into itself is recursive (noted for tunnelLineStates)
  const recur = (x, t) => (x === d && t === i) || (x === pe.dev && t === pe.iface) ? net.rt.recurTunnels?.add(`${x.id}|${t.name}`) : null;
  if (!underlayReach(net, d, { src, dst, proto }, ribOf, recur) || !underlayReach(net, pe.dev, { src: dst, dst: src, proto }, ribOf, recur)) return [];
  if (secured && !tunnelIpsecOk(net, d, i, pe, ribOf)) return [];
  return [{ dev: pe.dev, iface: pe.iface, path: [] }];
}

// Line protocol of point-to-point GRE/VTI tunnels after the routing tables are built: a tunnel
// whose source interface is down, which has no route (default route included) to its destination,
// or whose destination is reached through the tunnel itself (recursion) is up/down
// (Cisco 118361 "GRE Tunnel Interface States", 22327 recursive routing: %TUN-5-RECURDOWN).
// Returns true when a tunnel went down, so the routing tables are computed again.
export function tunnelLineStates(net) {
  let changed = false;
  for (const d of net.devices.values()) {
    if (d.isHost) continue;
    for (const i of d.cfg.interfaces.values()) {
      if (i.kind !== 'tunnel' || i.rt.proto !== 'up' || !i.tunnel) continue;
      const t = i.tunnel;
      let why = null;
      const srcIf = t.source ? d.iface(t.source) : null;
      if (t.source && (!srcIf || !endpointUp(srcIf) || !addrOf(d, srcIf))) why = 'source';
      else if (net.rt.recurTunnels?.has(`${d.id}|${i.name}`)) why = 'recursive';
      else {
        const rib = d.rt.ribs?.get('') || d.rt.rib || [];
        const r = lookup(d, t.destination, rib);
        let ifname = null;
        if (r && r.code !== 'L') {
          const h = r.nh[0];
          if (r.code === 'C' || h?.ip == null) ifname = h?.ifname ?? null;
          else ifname = resolveNh(d, h.ip, rib.filter((y) => y !== r))?.ifname ?? null;
        } else if (r?.code === 'L') ifname = r.nh[0]?.ifname ?? null;
        if (!ifname || ifname === 'Null0') why = 'noroute';
        else if (ifname === i.name) why = 'recursive';
      }
      const was = i.st.recur;
      i.st.recur = why === 'recursive';
      if (i.st.recur && !was && !net.quiet) net.log(d, `%TUN-5-RECURDOWN: ${i.name} temporarily disabled due to recursive routing`);
      if (!why) continue;
      i.rt.proto = 'down';
      changed = true;
    }
  }
  return changed;
}
