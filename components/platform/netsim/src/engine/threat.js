// [threat] Data-plane hooks for the simulated misbehaving host ("시험 단말", device type 'testhost').
//
// A test host never builds real frames. Each "misbehaviour" is a flag in d.rt.threat (runtime only:
// it is not saved, so it stops after save/load) that the engine reads at the places below, where the
// existing defences (DHCP snooping, DAI, IP Source Guard, port security, BPDU Guard, root guard, DTP
// settings, native VLAN) then decide whether it has an effect:
//   dhcpAcquire()  -> rogueDhcp        a second DHCP server answers clients in its broadcast domain
//   resolveL2()    -> arpClaimFor      a forged ARP answer for another address (checked by DAI/IPSG)
//   sendPacket()   -> threatForwards   a rogue gateway relays what it receives (and records it)
//                  -> camFloodSeen    a switch whose CAM table is full floods unicast in that VLAN
//   learnPath()    -> CAM_LIMIT        a full CAM table learns no new addresses
//   l2.js computeDtp / computeStp / applyBpduGuard read d.rt.threat.dtp / .stp directly.
// The commands that set these flags live in src/host/threat-sim.js.
import { inSubnet, networkOf, broadcastOf, fmtIPv4 } from '../util/ip.js';
import { shortIf } from '../model.js';
import { floodFrom, endpointUp } from './l2.js';
import { arpInspect, dhcpSnoopPath, colonMac } from './l2sec.js';

// MAC addresses a simulated switch can hold (real access switches hold thousands; kept small so the
// table stays readable in "show mac address-table")
export const CAM_LIMIT = 1024;
const CAPTURE_MAX = 50;

export const isTestHost = (d) => d?.type === 'testhost';

export function threatState(d) {
  return (d.rt.threat ||= { dhcpServer: false, leases: [], arp: new Set(), stp: null, dtp: false, capture: [] });
}

const active = (d) => (isTestHost(d) ? d.rt.threat || null : null);

export function capture(d, e) {
  const c = threatState(d).capture;
  c.push({ seq: (c.at(-1)?.seq ?? 0) + 1, ...e });
  if (c.length > CAPTURE_MAX) c.shift();
}

// ---- 1. second DHCP server ----
// The test host offers addresses of its own subnet from .200 up, with itself as gateway and DNS.
// Called before the regular servers: the rogue is assumed to answer first. A snooping switch that
// would receive the OFFER on an untrusted port drops it (the client then takes the real server's offer).
export function rogueDhcp(net, d, mac, dom) {
  for (const e of dom) {
    const st = active(e.dev);
    if (!st?.dhcpServer || e.dev.host.ip == null || !endpointUp(e.iface)) continue;
    const sn = dhcpSnoopPath(net, e);
    if (sn.blocked) {
      const t = sn.blocked;
      const s = (t.dev.rt.snoopStats ||= { dropped: 0 });
      s.dropped++;
      logOnceThreat(net, t.dev, `rogue|${t.out}|${e.dev.id}`, `%DHCP_SNOOPING-5-DHCP_SNOOPING_UNTRUSTED_PORT: DHCP_SNOOPING drop message on untrusted port, message type: DHCPOFFER, MAC sa: ${colonMac(e.iface.mac)}, on ${shortIf(t.out)} vlan ${t.vlan}`);
      continue;
    }
    const b = rogueLease(e.dev, st, mac);
    if (b) return { sn, b };
  }
  return null;
}

function rogueLease(th, st, mac) {
  const h = th.host;
  const ex = st.leases.find((l) => l.mac === mac);
  const lease = (ip) => ({ ip, prefix: h.prefix, gw: h.ip, dns: h.ip, server: h.ip, serverDev: th.id, pool: null, rogue: true });
  if (ex && inSubnet(ex.ip, h.ip, h.prefix)) return lease(ex.ip);
  const nw = networkOf(h.ip, h.prefix), bc = broadcastOf(h.ip, h.prefix);
  const used = new Set(st.leases.map((l) => l.ip));
  for (let ip = Math.min(nw + 200, bc - 1); ip < bc; ip++) {
    if (ip === h.ip || used.has(ip)) continue;
    st.leases = st.leases.filter((l) => l.mac !== mac);
    st.leases.push({ mac, ip });
    return lease(ip);
  }
  return null;
}

function logOnceThreat(net, d, key, msg) {
  if (!d.rt.l2secLogged) d.rt.l2secLogged = new Set(); // cleared at every recompute (l2sec recoverErrdisabled)
  if (d.rt.l2secLogged.has(key)) return;
  d.rt.l2secLogged.add(key);
  net.log(d, msg);
}

// ---- 3. forged ARP answer ----
// Device d resolves nh on iface. When a test host in the same broadcast domain claims nh and its
// forged answer reaches d (no DAI/IP Source Guard drop on the way), d's ARP entry points at the
// test host. Returns that test host endpoint or null.
export function arpClaimFor(net, d, iface, nh, dom) {
  if (isTestHost(d)) return null;
  for (const e of dom) {
    if (!active(e.dev)?.arp?.has(nh)) continue;
    const back = floodFrom(net, e.dev, e.iface).find((x) => x.dev === d && x.iface === iface);
    if (!back) continue;
    if (!arpInspect(net, back.path, nh, e.iface.mac, { arpOnly: true })) continue;
    return { ...e, back };
  }
  return null;
}

// ---- rogue gateway ----
// A test host handing out itself as gateway relays what it receives (so the victim still reaches
// its destination and "tracert" shows the extra hop).
export function threatForwards(d) {
  return !!active(d)?.dhcpServer;
}

// ---- 5. CAM table full ----
// A switch whose table a test host filled floods unicast frames of that VLAN to every port: the
// test host sees frames on the path that were not meant for it.
export function camFloodSeen(net, path, p, at) {
  for (const h of path || []) {
    if (h.vlan == null || h.in == null) continue;
    const sw = net.devices.get(h.dev);
    const fl = sw?.rt.camFlood;
    if (!fl || sw.rt.mac.size < CAM_LIMIT) continue;
    for (const [id, vlan] of fl) {
      if (vlan !== h.vlan) continue;
      const th = net.devices.get(id);
      if (!th || th === at || th.host.ip === p.src) continue;
      const nic = th.cfg.interfaces.get(th.ports[0]);
      if (!nic || !endpointUp(nic)) continue;
      capture(th, { kind: 'flood', src: p.src, dst: p.dst, proto: p.proto, at: sw.id, vlan });
    }
  }
}

export function describeCapture(e) {
  const k = { arp: 'ARP 위장', flood: 'MAC 표 범람', gateway: '가짜 게이트웨이' }[e.kind] || e.kind;
  const where = e.kind === 'flood' ? `, ${e.at} VLAN ${e.vlan}` : e.victim ? `, ${e.victim}` : '';
  return `${String(e.seq).padStart(4)}  ${fmtIPv4(e.src).padEnd(15)} -> ${fmtIPv4(e.dst).padEnd(15)} ${String(e.proto).padEnd(5)} [${k}${where}]`;
}
