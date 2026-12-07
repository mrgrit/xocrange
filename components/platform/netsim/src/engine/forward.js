// Data plane: walks packets hop by hop (ARP, MAC learning, port security, ACL, NAT),
// and builds ping / traceroute / TCP connect / DNS / DHCP on top of it.
import { inSubnet, networkOf, broadcastOf, isHostAddr } from '../util/ip.js';
import { addrOf, allAddrs, ownsIp, lookup, routingEnabled, l3Ifaces, vrfOf, ribFor, fhrpAnswer } from './l3.js';
import { pbrDecision } from './policy.js';
import { floodFrom, endpointUp, isSwitching } from './l2.js';
import { aclMatch, getAcl, natOut, natIn } from './acl.js';
import { arpInspect, dhcpSnoopPath, dhcpSnoopBlocks, dhcpOpt82Rejected, dhcpSnoopBind } from './l2sec.js'; // [l2sec]
import { trace, traceSend } from './trace.js'; // [sim]
import { cryptoMapOut, tunnelUnderlay } from './ipsec.js'; // [ipsec]
import { zpfFilter } from './zpf.js'; // [zpf]
import { asaPacket, asaProxyArp, asaService } from '../asa/engine.js'; // [asa]
import { CAM_LIMIT, rogueDhcp, arpClaimFor, threatForwards, camFloodSeen, capture } from './threat.js'; // [threat]

export function hostIface(d) {
  const w = d.cfg.interfaces.get('Wireless0'); // [wifi] the wireless NIC is used while the wired port has no link
  if (w && d.ports[0] !== 'Wireless0' && d.cfg.interfaces.get(d.ports[0])?.rt?.proto !== 'up') return w; // [wifi]
  return d.cfg.interfaces.get(d.ports[0]);
}

// virtual gateway address owned by this interface (HSRP active, VRRP master, GLBP AVG/AVF)
function fhrpOwner(i, ip) {
  for (const h of Object.values(i.rt.hsrp || {})) if (h.vip === ip && h.state === 'Active') return h;
  for (const h of Object.values(i.rt.vrrp || {})) if (h.vip === ip && h.state === 'Master') return h;
  for (const h of Object.values(i.rt.glbp || {})) if (h.vip === ip && (h.state === 'Active' || h.avf)) return h;
  return null;
}

// vrf undefined: any table
export function isLocalIp(d, ip, vrf) {
  if (d.isHost) return d.host.ip === ip && endpointUp(hostIface(d)) ? hostIface(d) : null;
  const i = ownsIp(d, ip, vrf);
  if (i) return i;
  for (const x of l3Ifaces(d)) if (endpointUp(x) && (vrf === undefined || vrfOf(x) === vrf) && fhrpOwner(x, ip)) return x;
  return null;
}

function egressFor(d, dst, flowKey, vrf = '') {
  if (d.isHost) {
    const h = d.host;
    const i = hostIface(d);
    if (h.ip == null) return { fail: 'noip' };
    if (!endpointUp(i)) return { fail: 'down' };
    if (inSubnet(dst, h.ip, h.prefix)) return { iface: i, nh: dst };
    if (h.gateway == null) return { fail: 'noroute' };
    return { iface: i, nh: h.gateway };
  }
  const r = lookup(d, dst, ribFor(d, vrf));
  if (!r) return { fail: 'noroute' };
  if (r.code === 'L') return { local: true };
  const h = r.nh[r.nh.length > 1 ? flowKey % r.nh.length : 0];
  if (!h || h.ifname === 'Null0') return { fail: 'null0' };
  const iface = d.iface(h.ifname);
  if (!iface || !endpointUp(iface)) return { fail: 'noroute' };
  // recursive routes (iBGP over loopbacks, static via a remote next hop) leave through the resolved hop
  const nh = r.code === 'C' || h.ip == null ? dst : h.l2 ?? h.ip;
  return { iface, nh, route: r };
}

// ---- port security ----
function portSecurity(net, d, phys, mac) {
  const ps = phys.portSecurity;
  if (!ps || !ps.enabled) return true;
  const cfgMacs = ps.macs || [];
  if (cfgMacs.some((m) => m.mac === mac) || phys.st.secureMacs.includes(mac)) return true;
  const total = cfgMacs.length + phys.st.secureMacs.length;
  if (total < (ps.max || 1)) {
    if (ps.sticky) cfgMacs.push({ mac, sticky: true });
    else phys.st.secureMacs.push(mac);
    ps.macs = cfgMacs;
    return true;
  }
  phys.st.violations = (phys.st.violations || 0) + 1;
  phys.st.lastViolator = mac;
  const mode = ps.violation || 'shutdown';
  if (mode === 'shutdown') {
    phys.st.err = 'psecure-violation';
    net.log(d, `%PM-4-ERR_DISABLE: psecure-violation error detected on ${phys.name}, putting ${phys.name} in err-disable state`);
    net.log(d, `%PORT_SECURITY-2-PSECURE_VIOLATION: Security violation occurred, caused by MAC address ${mac} on port ${phys.name}.`);
    net.markDirty();
  }
  return false;
}

// learn src MAC along a path; returns false if port security dropped the frame
export function learnPath(net, path, mac) { // [threat] export: test host floods (src/host/threat-sim.js)
  for (const h of path) {
    if (h.in == null || h.vlan == null || !h.inPhys) continue; // [sim] fix: an SVI hand-off is not a port (MAC stays on the physical ingress)
    const d = net.devices.get(h.dev);
    if (!d || !isSwitching(d)) continue;
    if (h.inPhys) {
      const phys = d.iface(h.inPhys);
      if (phys && !portSecurity(net, d, phys, mac)) return false;
    }
    const k = `${h.vlan}|${mac}`;
    if (!d.rt.mac.has(k) && d.rt.mac.size >= CAM_LIMIT) continue; // [threat] a full CAM table learns nothing new
    d.rt.mac.set(k, { vlan: h.vlan, mac, port: h.in, type: 'DYNAMIC' });
  }
  return true;
}


// Resolve next hop on egress iface -> {dev, iface, path, miss} | null | {drop}
function resolveL2(net, d, iface, nh) {
  if (iface.kind === 'serial') {
    const p = iface.rt.peer;
    if (!p) return null;
    const pd = net.devices.get(p.dev);
    const pi = pd.iface(p.if);
    if (!pi || !endpointUp(pi)) return null;
    return { dev: pd, iface: pi, path: [], miss: false };
  }
  if (iface.kind === 'tunnel') return resolveTunnel(net, d, iface, nh);
  const myAddr = addrOf(d, iface);
  const key = `${iface.name}|${nh}`;
  const dom = floodFrom(net, d, iface);
  let target = null;
  let tmac = null;
  for (const e of dom) {
    if (e.dev.isHost ? e.dev.host.ip === nh : allAddrs(e.dev, e.iface).some((a) => a.addr === nh)) { target = e; tmac = e.iface.mac; break; }
  }
  if (!target) {
    for (const e of dom) {
      if (e.dev.isHost) continue;
      const ans = fhrpAnswer(e.iface, nh, iface.mac);
      if (!ans) continue;
      // GLBP: the AVG may hand out another router's forwarder MAC
      target = (ans.dev && dom.find((x) => x.dev.id === ans.dev && x.iface.name === ans.ifname)) || e;
      tmac = ans.vmac;
      break;
    }
  }
  if (!target) {
    // a NAT router answers ARP for its inside-global addresses on the outside segment
    for (const e of dom) {
      if (e.dev.isHost || e.iface.nat !== 'outside' || !natGlobalOwned(e.dev, nh)) continue;
      target = e;
      tmac = e.iface.mac;
      break;
    }
  }
  if (!target) for (const e of dom) if (e.dev.type === 'asa' && asaProxyArp(e.dev, e.iface, nh)) { target = e; tmac = e.iface.mac; break; } // [asa] proxy ARP for NAT mapped addresses
  let proxy = false;
  if (!target) for (const e of dom) if (iosProxyArp(e.dev, e.iface, nh)) { target = e; tmac = e.iface.mac; proxy = true; break; } // IOS proxy ARP (RFC 1027)
  net.tracer && trace(net, { k: 'arp', dev: d, iface, nh, target, tmac, proxy }); // [sim]
  if (!target) {
    d.rt.arp.delete(key);
    return null;
  }
  const spoof = arpClaimFor(net, d, iface, nh, dom); // [threat] a test host's forged ARP answer got through
  if (spoof) tmac = spoof.iface.mac; // [threat]
  const cached = d.rt.arp.get(key);
  const miss = !cached || cached.mac !== tmac;
  // ARP request is a broadcast, the reply a unicast back: learn both MACs
  if (!arpInspect(net, target.path, myAddr?.addr, iface.mac)) return { drop: true }; // [l2sec] DAI / IP Source Guard
  // [engine] a new ARP request floods the whole VLAN: every switch in it learns the sender MAC;
  // with the entry cached only the unicast frames on the path to the target are seen
  if (miss) { for (const e of dom) if (!learnPath(net, e.path, iface.mac)) return { drop: true }; }
  else if (!learnPath(net, target.path, iface.mac)) return { drop: true };
  const back = spoof ? spoof.back : floodFrom(net, target.dev, target.iface).find((e) => e.dev === d && e.iface === iface); // [threat] the forged reply comes from the test host
  if (back && !spoof && !arpInspect(net, back.path, nh, tmac)) return { drop: true }; // [l2sec] same for the ARP reply
  if (back && !learnPath(net, back.path, tmac)) return { drop: true };
  d.rt.arp.set(key, { ip: nh, mac: tmac, ifname: iface.name, dev: spoof ? spoof.dev.id : target.dev.id, peerIf: spoof ? spoof.iface.name : target.iface.name });
  if (myAddr) {
    const sp2 = arpClaimFor(net, target.dev, target.iface, myAddr.addr, floodFrom(net, target.dev, target.iface)); // [threat] the forged answer keeps winning
    target.dev.rt.arp.set(`${target.iface.name}|${myAddr.addr}`, sp2 ? { ip: myAddr.addr, mac: sp2.iface.mac, ifname: target.iface.name, dev: sp2.dev.id, peerIf: sp2.iface.name } : { ip: myAddr.addr, mac: iface.mac, ifname: target.iface.name, dev: d.id, peerIf: iface.name });
  }
  return { dev: target.dev, iface: target.iface, path: target.path, miss, ...(spoof ? { via: spoof.dev } : {}) }; // [threat] via: frames pass the test host
}

// IOS proxy ARP, on by default on every routed interface ("no ip proxy-arp" turns it off): the router
// answers an ARP request for an address outside the receiving interface's subnet with its own MAC
// when its routing table reaches that address through another interface (not the default route)
function iosProxyArp(d, i, ip) {
  if (d.isHost || d.wl || d.type === 'asa' || !(d.type === 'router' || d.type === 'l3switch')) return false;
  if (i.proxyArp === false || !endpointUp(i) || !routingEnabled(d)) return false;
  const a = addrOf(d, i);
  if (!a || inSubnet(ip, a.addr, a.prefix)) return false;
  const r = lookup(d, ip, ribFor(d, vrfOf(i)));
  if (!r || r.len === 0) return false;
  const h = r.nh[0];
  if (!h || h.ifname === 'Null0' || h.ifname === i.name) return false;
  return true;
}

function natGlobalOwned(d, ip) {
  const n = d.cfg.nat;
  if (!n) return false;
  for (const r of n.rules || []) if (r.kind === 'static' && r.global === ip) return true;
  for (const p of Object.values(n.pools || {})) if (ip >= p.start && ip <= p.end) return true;
  return false;
}

function resolveTunnel(net, d, tun, nh) {
  const t = tun.tunnel;
  if (!t || t.destination == null) return null;
  const srcIf = d.iface(t.source) || null;
  const src = srcIf ? addrOf(d, srcIf)?.addr : t.sourceIp;
  for (const pd of net.devices.values()) {
    if (pd === d || pd.isHost) continue;
    if (!ownsIp(pd, t.destination)) continue;
    for (const pi of pd.cfg.interfaces.values()) {
      if (pi.kind !== 'tunnel' || !pi.tunnel || !endpointUp(pi)) continue;
      const psrcIf = pd.iface(pi.tunnel.source);
      const psrc = psrcIf ? addrOf(pd, psrcIf)?.addr : pi.tunnel.sourceIp;
      if (psrc !== t.destination || pi.tunnel.destination !== src) continue;
      const under = tunnelUnderlay(net, d, tun, pd, pi, src, t.destination, sendPacket); // [ipsec] GRE, protected GRE, VTI
      if (!under.ok) return under.drop ? { drop: true } : null; // [ipsec]
      return { dev: pd, iface: pi, path: [], miss: false, tunnel: true };
    }
  }
  return null;
}

let flowSeq = 1;

export function sendPacket(net, origin, pkt, opts = {}) {
  if (net.tracer && !opts.traced) return traceSend(net, origin, pkt, opts, sendPacket); // [sim]
  const res = { hops: [] };
  let dev = origin;
  let ingress = null;
  let vrf = opts.vrf || '';
  let p = { ...pkt };
  const flowKey = (pkt.src ^ pkt.dst) >>> 0;
  let decrypted = false; // [ipsec] packet just came out of an ESP tunnel: interface ACL/NAT already ran on the ESP packet
  // a routing loop ends when the TTL runs out (at most 255 hops): time exceeded, RFC 1812 5.3.1
  for (let guard = 0; guard < 300; guard++) {
    const isOrigin = guard === 0;
    const routed = !dev.isHost && routingEnabled(dev);
    const skipIn = decrypted; decrypted = false; // [ipsec]
    if (!isOrigin && routed && !skipIn) { // [ipsec] skipIn
      if (ingress.aclIn) {
        const acl = getAcl(dev, ingress.aclIn);
        if (acl && aclMatch(acl, p) === 'deny') return { ...res, fail: 'acl', at: dev, from: addrOf(dev, ingress)?.addr, pkt: p, aclIf: ingress.name };
      }
      if (ingress.nat === 'outside' && !opts.noNat) p = natIn(dev, p);
    }
    if (!isOrigin) vrf = vrfOf(ingress);
    res.vrf = vrf;
    if (!isOrigin && dev.type === 'asa') { // [asa] ASA pipeline (src/asa/engine.js): conns, un-NAT, route, access rules, NAT; no TTL decrement
      const a = asaPacket(net, dev, ingress, p, (dst) => egressFor(dev, dst, flowKey, vrf));
      if (a.local) { res.delivered = { dev, iface: a.local, ingress, pkt: p, vrf }; return res; }
      if (a.fail) return { ...res, fail: 'asa', asa: a.why, at: dev, pkt: p };
      p = a.pkt;
      const l2 = resolveL2(net, dev, a.eg.iface, a.eg.nh);
      if (!l2) return { ...res, fail: 'arp', at: dev, pkt: p };
      if (l2.drop) return { ...res, fail: 'l2drop', at: dev, pkt: p };
      res.hops.push({ from: dev.id, out: a.eg.iface.name, to: l2.dev.id, in: l2.iface.name, path: l2.path });
      net.tracer && trace(net, { k: 'hop', dev, eg: a.eg, l2, p, pending: false }); // [sim] the ASA holds the packet while it resolves ARP
      dev = l2.dev; ingress = l2.iface;
      continue;
    }
    const local = isLocalIp(dev, p.dst, dev.isHost ? undefined : vrf);
    if (local) {
      const zf = !isOrigin && zpfFilter(net, dev, ingress, null, p); // [zpf] zone -> self
      if (zf) return { ...res, ...zf, at: dev, pkt: p }; // [zpf]
      res.delivered = { dev, iface: local, ingress, pkt: p, vrf }; return res;
    }
    const relay = !isOrigin && !routed && threatForwards(dev); // [threat] rogue gateway relays (and records) what it gets
    if (relay) capture(dev, { kind: 'gateway', src: p.src, dst: p.dst, proto: p.proto }); // [threat]
    if (!isOrigin && !routed && !relay) return { ...res, fail: 'notforme', at: dev, pkt: p };
    if (!isOrigin) {
      p.ttl -= 1;
      if (p.ttl <= 0) return { ...res, fail: 'ttl', at: dev, from: addrOf(dev, ingress)?.addr, pkt: p };
    }
    let eg = null;
    if (!isOrigin && routed && ingress.policy) eg = policyRoute(dev, ingress.policy, p, vrf);
    if (!eg) eg = egressFor(dev, p.dst, flowKey, vrf);
    if (eg.fail && !isOrigin && routed && ingress.policy) eg = policyRoute(dev, ingress.policy, p, vrf, true) || eg;
    if (eg.local) {
      const zf = !isOrigin && zpfFilter(net, dev, ingress, null, p); // [zpf] zone -> self
      if (zf) return { ...res, ...zf, at: dev, pkt: p }; // [zpf]
      res.delivered = { dev, iface: null, pkt: p, vrf }; return res;
    }
    if (eg.fail) return { ...res, fail: eg.fail === 'noroute' && !isOrigin ? 'unreachable' : eg.fail, at: dev, from: ingress ? addrOf(dev, ingress)?.addr : null, pkt: p, origin: isOrigin };
    const zf = zpfFilter(net, dev, isOrigin ? null : ingress, eg.iface, p); // [zpf] after ACL in / NAT in, before NAT out / ACL out
    if (zf) return { ...res, ...zf, at: dev, pkt: p }; // [zpf]
    if (!isOrigin && routed && ingress.nat === 'inside' && eg.iface.nat === 'outside' && !opts.noNat) {
      const r = natOut(dev, p, (ifn) => { const i = dev.iface(ifn); return i ? addrOf(dev, i)?.addr ?? null : null; });
      if (r.fail) return { ...res, fail: 'nat', at: dev, pkt: p };
      p = r.pkt;
    }
    if (!isOrigin && routed && eg.iface.aclOut) {
      const acl = getAcl(dev, eg.iface.aclOut);
      if (acl && aclMatch(acl, p) === 'deny') return { ...res, fail: 'acl', at: dev, from: addrOf(dev, eg.iface)?.addr, pkt: p };
    }
    if (!opts.noCrypto && eg.iface.cryptoMap) { // [ipsec] crypto map: encrypt, carry to the peer, continue there
      const cx = cryptoMapOut(net, dev, eg.iface, p, opts, sendPacket); // [ipsec]
      if (cx) { // [ipsec]
        res.hops.push(...(cx.hops || [])); // [ipsec]
        if (cx.fail) return { ...res, fail: cx.fail, at: cx.at || dev, pkt: p }; // [ipsec]
        dev = cx.dev; ingress = cx.ingress; p = cx.pkt; decrypted = true; // [ipsec]
        continue; // [ipsec]
      } // [ipsec]
    } // [ipsec]
    const l2 = resolveL2(net, dev, eg.iface, eg.nh);
    if (!l2) return { ...res, fail: 'arp', at: dev, pkt: p, origin: isOrigin };
    if (l2.drop) return { ...res, fail: 'l2drop', at: dev, pkt: p };
    res.hops.push({ from: dev.id, out: eg.iface.name, to: l2.dev.id, in: l2.iface.name, path: l2.path, ...(l2.via ? { via: l2.via.id } : {}) });
    if (l2.via) capture(l2.via, { kind: 'arp', src: p.src, dst: p.dst, proto: p.proto, victim: dev.id }); // [threat] frames sent to the forged MAC
    camFloodSeen(net, l2.path, p, dev); // [threat]
    net.tracer && trace(net, { k: 'hop', dev, eg, l2, p, pending: l2.miss && !dev.isHost && !opts.ignoreArpMiss }); // [sim]
    if (l2.miss && !dev.isHost && !opts.ignoreArpMiss) return { ...res, fail: 'arp-pending', at: dev, pkt: p };
    dev = l2.dev;
    ingress = l2.iface;
  }
  return { ...res, fail: 'loop' };
}

// Policy-based routing: set ip next-hop / set interface (or default next-hop when no route)
function policyRoute(d, rmName, p, vrf, noRoute = false) {
  const dec = pbrDecision(d, rmName, p);
  if (!dec) return null;
  const list = noRoute ? dec.defaultNh : dec.nextHops;
  for (const nh of list || []) {
    for (const i of l3Ifaces(d)) {
      if (!endpointUp(i) || vrfOf(i) !== vrf) continue;
      const a = addrOf(d, i);
      if (a && inSubnet(nh, a.addr, a.prefix)) return { iface: i, nh, pbr: true };
    }
  }
  if (!noRoute && dec.iface) {
    const i = d.iface(dec.iface);
    if (i && endpointUp(i)) return { iface: i, nh: p.dst, pbr: true };
  }
  return null;
}

function defaultTtl(d) {
  return d.isHost ? 128 : 255;
}

export function sourceFor(net, d, dst, vrf = '') {
  if (d.isHost) return d.host.ip;
  const eg = egressFor(d, dst, 0, vrf);
  if (eg.local) return dst;
  if (eg.fail) return null;
  return addrOf(d, eg.iface)?.addr ?? null;
}

// one echo probe: returns {r:'!'|'.'|'U'|'TTL', ttl, from, trace}
export function echo(net, d, dst, opt = {}) {
  const src = opt.source ?? sourceFor(net, d, dst, opt.vrf || '');
  if (src == null) return { r: '.', reason: 'noroute' };
  const id = opt.id ?? flowSeq++;
  const probe = { src, dst, proto: 'icmp', icmpType: 'echo', ttl: opt.ttl ?? defaultTtl(d), id, ...(opt.seq != null ? { seq: opt.seq } : {}), size: opt.size ?? 32 };
  const r = sendPacket(net, d, probe, { ignoreArpMiss: opt.ignoreArpMiss, vrf: opt.vrf });
  const trace = [...r.hops];
  if (r.delivered) {
    const d2 = r.delivered.dev;
    const q = r.delivered.pkt;
    const reply = { src: q.dst, dst: q.src, proto: 'icmp', icmpType: 'echo-reply', ttl: defaultTtl(d2), id: q.id };
    const rr = sendPacket(net, d2, reply, { ignoreArpMiss: opt.ignoreArpMiss, vrf: r.delivered.iface ? vrfOf(r.delivered.iface) : r.delivered.vrf });
    trace.push(...rr.hops);
    if (rr.delivered && rr.delivered.dev === d) return { r: '!', ttl: rr.delivered.pkt.ttl, from: q.dst, trace };
    // the router that drops the reply still reports it to the reply's sender (RFC 1812 4.3.2)
    if (['ttl', 'unreachable', 'acl', 'null0'].includes(rr.fail) && !rr.origin && rr.at && rr.at !== d2) backIcmp(net, rr, reply, rr.fail === 'ttl' ? 'TTL' : 'U', []);
    return { r: '.', reason: rr.fail, trace };
  }
  if (r.fail === 'ttl') return backIcmp(net, r, probe, 'TTL', trace);
  if ((r.fail === 'unreachable' || r.fail === 'acl' || r.fail === 'null0') && !r.origin && r.at !== d) return backIcmp(net, r, probe, 'U', trace);
  return { r: '.', reason: r.fail, trace };
}

function backIcmp(net, r, probe, kind, trace) {
  const from = r.from ?? sourceFor(net, r.at, probe.src, r.vrf || '');
  if (from == null) return { r: '.', trace };
  // the error carries the header of the packet it reports (RFC 792): NAT translates it back with that header
  const o = r.pkt;
  const msg = { src: from, dst: o.src, proto: 'icmp', icmpType: kind === 'TTL' ? 'time-exceeded' : 'unreachable', ttl: 255, id: 0, orig: { src: o.src, dst: o.dst, proto: o.proto, id: o.id, sport: o.sport, dport: o.dport } };
  const rr = sendPacket(net, r.at, msg, { ignoreArpMiss: true, vrf: r.vrf });
  if (rr.delivered && rr.delivered.pkt.dst === probe.src) return { r: kind, from, trace: [...trace, ...rr.hops] };
  return { r: '.', trace };
}

export function ping(net, d, dst, opt = {}) {
  const count = opt.count ?? (d.isHost ? 4 : 5);
  const res = [];
  // one ping run is one ICMP session: the identifier stays, the sequence number grows (RFC 792)
  const id = opt.id ?? flowSeq++;
  for (let k = 0; k < count; k++) res.push(echo(net, d, dst, { ...opt, id, seq: k + 1 }));
  net.markDirtyIfNeeded?.();
  return res;
}

export function traceroute(net, d, dst, opt = {}) {
  const max = opt.maxHops ?? 30;
  const hops = [];
  for (let t = 1; t <= max; t++) {
    // three probes per hop (IOS traceroute, Windows tracert); a probe dropped while a router
    // resolves ARP times out on its own and the next probes get through
    const probes = [];
    for (let k = 0; k < (opt.probes ?? 3); k++) probes.push(echo(net, d, dst, { ...opt, ttl: t }));
    const ans = probes.find((x) => x.r !== '.');
    const pr = ans ? { ...ans, probes } : { ...probes[0], probes };
    hops.push(pr);
    if (probes.some((x) => x.r === '!' || x.r === 'U')) break;
    if (pr.r === '.' && t >= 4 && hops.slice(-4).every((h) => h.r === '.')) {
      if (opt.stopOnTimeout) break;
    }
  }
  return hops;
}

// TCP-ish connection: {ok, dev, reason}
export function tcpConnect(net, d, dst, port) {
  const src = sourceFor(net, d, dst);
  if (src == null) return { ok: false, reason: 'noroute' };
  const sport = 1025 + (flowSeq++ % 60000);
  const syn = { src, dst, proto: 'tcp', sport, dport: port, ttl: defaultTtl(d), id: sport };
  const r = sendPacket(net, d, syn, { ignoreArpMiss: true });
  if (!r.delivered) return { ok: false, reason: r.fail === 'acl' || r.fail === 'unreachable' ? 'unreachable' : 'timeout' };
  const d2 = r.delivered.dev;
  const q = r.delivered.pkt;
  const svc = serviceCheck(d2, port, q.src, r.delivered.ingress); // [asa] ingress interface for the ASA's management lists
  const synack = { src: q.dst, dst: q.src, proto: 'tcp', sport: q.dport, dport: q.sport, ttl: defaultTtl(d2), ack: true, id: 0 };
  const rr = sendPacket(net, d2, synack, { ignoreArpMiss: true });
  if (!rr.delivered || rr.delivered.dev !== d) return { ok: false, reason: 'timeout' };
  if (!svc.ok) return { ok: false, reason: svc.reason || 'refused', dev: d2 };
  return { ok: true, dev: d2, srcIp: q.src, dstIp: q.dst, svc };
}

export function serviceCheck(d, port, srcIp, ingress) { // [zpf2] export: tcpConnect6
  if (d.type === 'asa') return asaService(d, port, srcIp, ingress); // [asa]
  if (d.isHost) {
    const s = d.host.services;
    if ((port === 80 && s.http?.enabled) || (port === 443 && s.https?.enabled) || (port === 21 && s.ftp?.enabled) || (port === 53 && s.dns?.enabled)) return { ok: true };
    return { ok: false, reason: 'refused' };
  }
  if (port === 23 || port === 22) {
    const proto = port === 23 ? 'telnet' : 'ssh';
    // [engine] the connection takes the lowest-numbered free vty line whose "transport input"
    // accepts the protocol; access-class and login are then those of that line only (a line held
    // by an open telnet/ssh session is busy, so a 6th session lands on "line vty 5 15")
    const busy = new Set((d.rt.vty || []).filter((s) => !s.closed && s.line).map((s) => s.line));
    const line = d.cfg.lines.vty.find((l) => {
      if (busy.has(l)) return false;
      const t = l.transport || 'all';
      return t === 'all' || t.split(/\s+/).includes(proto);
    });
    if (!line) return { ok: false, reason: 'refused' };
    if (line.accessClass) {
      const acl = getAcl(d, line.accessClass);
      if (acl && aclMatch(acl, { src: srcIp, dst: 0, proto: 'tcp', dport: port }) === 'deny') return { ok: false, reason: 'refused' };
    }
    if (port === 22) {
      if (!d.cfg.cryptoKey) return { ok: false, reason: 'refused' };
      if (line.login !== 'local' && !d.cfg.mgmt?.aaa?.newModel) return { ok: false, reason: 'refused' }; // AAA logins also allow ssh
    }
    return { ok: true, line };
  }
  return { ok: false, reason: 'refused' };
}

// DNS: resolve name via the host's DNS server
export function dnsResolve(net, d, name) {
  const dnsIp = d.isHost ? d.host.dns : d.cfg.nameServers[0];
  if (!d.isHost && d.cfg.hosts[name.toLowerCase()] != null) return { ip: d.cfg.hosts[name.toLowerCase()] };
  if (dnsIp == null) return { fail: 'nodns' };
  const src = sourceFor(net, d, dnsIp);
  if (src == null) return { fail: 'timeout' };
  const q = { src, dst: dnsIp, proto: 'udp', sport: 53000, dport: 53, ttl: defaultTtl(d), id: 0 };
  const r = sendPacket(net, d, q, { ignoreArpMiss: true });
  if (!r.delivered) return { fail: 'timeout' };
  const srv = r.delivered.dev;
  if (!srv.isHost || !srv.host.services.dns?.enabled) return { fail: 'timeout' };
  const back = sendPacket(net, srv, { src: r.delivered.pkt.dst, dst: r.delivered.pkt.src, proto: 'udp', sport: 53, dport: r.delivered.pkt.sport, ttl: 128, id: 0 }, { ignoreArpMiss: true });
  if (!back.delivered) return { fail: 'timeout' };
  const rec = resolveRecord(srv.host.services.dns.records, name.toLowerCase());
  if (!rec) return { fail: 'nxdomain', server: dnsIp };
  return { ip: rec, server: dnsIp };
}

function resolveRecord(records, name, depth = 0) {
  if (depth > 5) return null;
  for (const r of records) {
    if (r.name.toLowerCase() !== name) continue;
    if (r.type === 'A') return r.addr;
    if (r.type === 'CNAME') return resolveRecord(records, r.addr.toLowerCase(), depth + 1);
  }
  return null;
}

// ---- DHCP ----
function routerPoolFor(d, ip) {
  if (!d.cfg.dhcp.service) return null;
  for (const [name, p] of Object.entries(d.cfg.dhcp.pools)) {
    if (p.network != null && inSubnet(ip, p.network, p.prefix)) return { name, p };
  }
  return null;
}

// DHCP server message counters (show ip dhcp server statistics): one DISCOVER/OFFER and one REQUEST/ACK per lease handed out
function dhcpCount(d, ...ks) { const c = (d.rt.dhcpStats ||= {}); for (const k of ks) c[k] = (c[k] || 0) + 1; }

function allocRouter(d, pool, mac) {
  const b = allocRouter0(d, pool, mac);
  if (b) dhcpCount(d, 'DHCPDISCOVER', 'DHCPOFFER', 'DHCPREQUEST', 'DHCPACK');
  return b;
}

function allocRouter0(d, pool, mac) {
  const p = pool.p;
  // a renewed lease keeps its address but carries the pool's current options; a binding that
  // no longer fits the pool (its network changed) is dropped and a new address handed out
  const ex = d.rt.dhcpBindings.find((b) => b.mac === mac && b.pool === pool.name);
  if (ex && inSubnet(ex.ip, p.network, p.prefix) && isHostAddr(ex.ip, p.prefix)) return Object.assign(ex, { prefix: p.prefix, gw: p.defaultRouter?.[0] ?? null, dns: p.dns?.[0] ?? null, domain: p.domain });
  if (ex) d.rt.dhcpBindings.splice(d.rt.dhcpBindings.indexOf(ex), 1);
  const used = new Set(d.rt.dhcpBindings.map((b) => b.ip));
  for (const i of l3Ifaces(d)) for (const a of allAddrs(d, i)) used.add(a.addr);
  const excluded = (ip) => d.cfg.dhcp.excluded.some(([a, b]) => ip >= a && ip <= (b ?? a));
  const start = networkOf(p.network, p.prefix) + 1;
  const end = broadcastOf(p.network, p.prefix) - 1;
  for (let ip = start; ip <= end; ip++) {
    if (used.has(ip) || excluded(ip) || (p.defaultRouter || []).includes(ip)) continue;
    const b = { ip, mac, pool: pool.name, prefix: p.prefix, gw: p.defaultRouter?.[0] ?? null, dns: p.dns?.[0] ?? null, domain: p.domain };
    d.rt.dhcpBindings.push(b);
    return b;
  }
  return null;
}

function allocServer(srv, giaddrOrIp, mac) {
  const s = srv.host.services.dhcp;
  if (!s?.enabled) return null;
  for (const pool of s.pools) {
    if (pool.start == null) continue;
    const prefix = pool.prefix ?? 24;
    if (!inSubnet(giaddrOrIp, pool.start, prefix)) continue;
    if (!srv.rt.dhcpBindings) srv.rt.dhcpBindings = [];
    // a lease belongs to one client in one pool: a client that moved to another subnet gets an
    // address from the pool serving that subnet; a renewed lease carries the pool's current options
    const inPool = (ip) => inSubnet(ip, pool.start, prefix) && ip >= pool.start && ip - pool.start < (pool.max ?? 256) && isHostAddr(ip, prefix);
    const ex = srv.rt.dhcpBindings.find((b) => b.mac === mac && b.pool === pool.name);
    if (ex && inPool(ex.ip)) return Object.assign(ex, { prefix, gw: pool.gateway ?? null, dns: pool.dns ?? null });
    if (ex) srv.rt.dhcpBindings.splice(srv.rt.dhcpBindings.indexOf(ex), 1);
    const used = new Set(srv.rt.dhcpBindings.map((b) => b.ip));
    used.add(srv.host.ip);
    for (let k = 0; k < (pool.max ?? 256); k++) {
      const ip = pool.start + k;
      if (used.has(ip) || !isHostAddr(ip, prefix)) continue;
      const b = { ip, mac, pool: pool.name, prefix, gw: pool.gateway ?? null, dns: pool.dns ?? null };
      srv.rt.dhcpBindings.push(b);
      return b;
    }
  }
  return null;
}

// [engine] the client's DISCOVER/REQUEST (0.0.0.0:68 -> 255.255.255.255:67) is filtered by the
// inbound ACL of the interface it arrives on, for a local pool and for a relay alike
// (an extended ACL needs e.g. "permit udp any any eq bootps", a standard one must permit 0.0.0.0)
function dhcpAclDenied(d, iface) {
  const acl = iface.aclIn ? getAcl(d, iface.aclIn) : null;
  return !!acl && aclMatch(acl, { src: 0, dst: 0xffffffff, proto: 'udp', sport: 68, dport: 67, ttl: 1, id: 0 }) === 'deny';
}

export function dhcpAcquire(net, d, iface) {
  const mac = iface.mac;
  const dom = floodFrom(net, d, iface);
  // [labs-b] the DISCOVER broadcast is learnt on every switch it crosses and checked by port
  // security on the access port (a sticky port learns the PC's MAC from DHCP, as on real switches)
  for (const e of dom) if (!learnPath(net, e.path, mac)) return null;
  const rg = rogueDhcp(net, d, mac, dom); // [threat] a test host acting as a second DHCP server answers first
  if (rg) return dhcpSnoopBind(net, rg.sn, mac, rg.b); // [threat]
  for (const e of dom) {
    const ed = e.dev;
    // [l2sec] DHCP snooping between client and this endpoint: untrusted server side drops
    // the reply; option 82 may make an IOS server/relay discard the request.
    const sn = dhcpSnoopPath(net, e);
    if (dhcpSnoopBlocks(net, sn, e, addrOf(ed, e.iface)?.addr)) continue;
    if (ed.isHost) {
      if (ed.host.ip == null || !ed.host.services.dhcp?.enabled) continue;
      const b = allocServer(ed, ed.host.ip, mac);
      if (b) return dhcpSnoopBind(net, sn, mac, { ...b, server: ed.host.ip });
      continue;
    }
    const a = addrOf(ed, e.iface);
    if (!a) continue;
    if (dhcpAclDenied(ed, e.iface)) continue; // [engine] inbound ACL on the client-facing interface
    if (dhcpOpt82Rejected(net, sn, ed, e.iface, a.addr)) continue; // [l2sec]
    const pool = routerPoolFor(ed, a.addr);
    if (pool) {
      const b = allocRouter(ed, pool, mac);
      if (b) return dhcpSnoopBind(net, sn, mac, { ...b, server: a.addr, serverDev: ed.id });
    }
    for (const helper of e.iface.helpers || []) {
      const giaddr = a.addr;
      const r = sendPacket(net, ed, { src: giaddr, dst: helper, proto: 'udp', sport: 67, dport: 67, ttl: 255, id: 0 }, { ignoreArpMiss: true });
      if (!r.delivered) continue;
      const srv = r.delivered.dev;
      // a server with no pool for this giaddr (or its DHCP service off) does not answer: no reply to relay
      const serves = srv.isHost ? !!srv.host.services.dhcp?.enabled && srv.host.services.dhcp.pools.some((q) => q.start != null && inSubnet(giaddr, q.start, q.prefix ?? 24)) : !!routerPoolFor(srv, giaddr);
      if (!serves) continue;
      const back = sendPacket(net, srv, { src: helper, dst: giaddr, proto: 'udp', sport: 67, dport: 67, ttl: 255, id: 0 }, { ignoreArpMiss: true });
      if (!back.delivered || back.delivered.dev !== ed) continue;
      let b = null;
      if (srv.isHost) b = allocServer(srv, giaddr, mac);
      else { const pool2 = routerPoolFor(srv, giaddr); if (pool2) b = allocRouter(srv, pool2, mac); }
      if (b) return dhcpSnoopBind(net, sn, mac, { ...b, server: helper, serverDev: srv.id }); // [l2sec]
    }
  }
  return null;
}
