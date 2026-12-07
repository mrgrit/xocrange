// Layer-2 security features: DHCP snooping, Dynamic ARP Inspection, IP Source Guard,
// protected ports and err-disable recovery.
//
// State lives in lazily created objects so the shared model needs no new fields:
//   d.cfg.l2sec  global settings of a switch/router (see sec())
//   i.l2sec      per-interface settings (see isec())
//   d.rt.snoop   DHCP snooping bindings learnt at run time
//   d.rt.dai     per-VLAN DAI counters
//
// The data plane calls in through four small hooks:
//   dhcpAcquire()  -> dhcpSnoopPath / dhcpSnoopBlocks / dhcpOpt82Rejected / dhcpSnoopBind
//   resolveL2()    -> arpInspect      (DAI + IP Source Guard)
//   inside()       -> protectedBlock  (switchport protected)
//   computePhysical() -> recoverErrdisabled
import { inSubnet, fmtIPv4 } from '../util/ip.js';
import { shortIf } from '../model.js';

const isSwitching = (d) => d.type === 'switch' || d.type === 'l3switch';

export const SNOOP_LEASE = 86400;

export function sec(d) {
  if (!d.cfg.l2sec) {
    d.cfg.l2sec = {
      snooping: false,
      snoopVlans: new Set(),
      option82: true,
      relayTrustAll: false,
      daiVlans: new Set(),
      daiValidate: new Set(),
      daiFilters: {}, // vlan -> {acl, static}
      arpAcls: {}, // name -> {entries:[{action, ip, mac}]}
      staticBindings: [], // ip source binding: {mac, vlan, ip, port}
      errRecovery: { causes: new Set(), interval: 300 },
      mst: { name: '', revision: 0, map: new Map(), prio: {} },
    };
  }
  return d.cfg.l2sec;
}

export function isec(i) {
  if (!i.l2sec) {
    i.l2sec = {
      snoopTrust: false, snoopRate: null, daiTrust: false, daiRate: null, verifySource: null,
      relayTrusted: false, protected: false, storm: {}, stormAction: null, mstCost: {}, mstPrio: {},
    };
  }
  return i.l2sec;
}

// ---- clock (err-disable timers) ----
// Real time plus a skew that tests (or a lab UI) can push forward.
export function l2secNow(net) {
  return Date.now() + (net.rt.l2secSkew || 0);
}

export function advanceClock(net, seconds) {
  net.rt.l2secSkew = (net.rt.l2secSkew || 0) + seconds * 1000;
  net.changed();
}

function logOnce(net, d, key, msg) {
  if (!d.rt.l2secLogged) d.rt.l2secLogged = new Set();
  if (d.rt.l2secLogged.has(key)) return;
  d.rt.l2secLogged.add(key);
  net.log(d, msg);
}

const colonMac = (m) => m.replace(/\./g, '').replace(/(..)(?!$)/g, '$1:').toUpperCase();
export { colonMac };

// ---- path helpers ----
// Turn a floodFrom() path into the list of switches it crosses:
// [{dev, in, inPhys, out, outPhys, vlan, svi}] where `in` is the port the frame
// entered on (null when the switch itself originated it) and `out` the port it left on
// (or the SVI when the endpoint is the switch itself).
export function transits(net, path) {
  const res = [];
  let cur = null;
  for (const h of path || []) {
    const d = net.devices.get(h.dev);
    if (!d || !isSwitching(d)) { cur = null; continue; }
    if (h.in != null && h.vlan != null) {
      if (cur && cur.dev === d && /^Vlan/.test(h.in)) { cur.out = h.in; cur.svi = true; continue; }
      cur = { dev: d, in: h.in, inPhys: h.inPhys ?? null, vlan: h.vlan, out: null, outPhys: null, svi: false };
      res.push(cur);
      continue;
    }
    if (h.in != null) { cur = null; continue; } // routed port of an L3 switch: an endpoint
    if (h.vlan != null && (!cur || cur.dev !== d)) {
      cur = { dev: d, in: null, inPhys: null, vlan: h.vlan, out: null, outPhys: null, svi: false };
      res.push(cur);
      continue;
    }
    if (h.out != null && cur && cur.dev === d) { cur.out = h.out; cur.outPhys = h.outPhys ?? null; }
  }
  return res;
}

function portFlag(d, name, phys, key) {
  if (!name) return false;
  return !!(d.iface(name)?.l2sec?.[key] || (phys && d.iface(phys)?.l2sec?.[key]));
}

function snoopOn(d, v) {
  const s = d.cfg.l2sec;
  return !!s && s.snooping && s.snoopVlans.has(v);
}

// ---- DHCP snooping ----
// What the snooping switches between a client and a server/relay endpoint `e` do:
//   blocked  - first switch where the server's reply would enter on an untrusted port
//   opt82    - a switch inserted option 82 (request entered on an untrusted port, option on)
//   binds    - where the lease should be recorded (untrusted client-facing ports)
export function dhcpSnoopPath(net, e) {
  const sn = { blocked: null, opt82: false, binds: [] };
  for (const t of transits(net, e.path)) {
    if (!snoopOn(t.dev, t.vlan)) continue;
    if (t.in && !portFlag(t.dev, t.in, t.inPhys, 'snoopTrust')) {
      sn.binds.push({ dev: t.dev, port: t.in, vlan: t.vlan });
      if (t.dev.cfg.l2sec.option82) sn.opt82 = true;
    }
    if (!sn.blocked && !t.svi && t.out && !portFlag(t.dev, t.out, t.outPhys, 'snoopTrust')) sn.blocked = t;
  }
  return sn;
}

function answersDhcp(e, addr) {
  const d = e.dev;
  if (d.isHost) return d.host.ip != null && !!d.host.services.dhcp?.enabled;
  if (addr == null) return false;
  if ((e.iface.helpers || []).length) return true;
  if (!d.cfg.dhcp.service) return false;
  return Object.values(d.cfg.dhcp.pools).some((p) => p.network != null && inSubnet(addr, p.network, p.prefix));
}

// true when the server's OFFER/ACK is dropped by a snooping switch (logged once per port/server)
export function dhcpSnoopBlocks(net, sn, e, addr) {
  const t = sn.blocked;
  if (!t) return false;
  if (answersDhcp(e, e.dev.isHost ? e.dev.host.ip : addr)) {
    const st = (t.dev.rt.snoopStats ||= { dropped: 0 });
    st.dropped++;
    logOnce(net, t.dev, `snoop|${t.out}|${e.dev.id}`, `%DHCP_SNOOPING-5-UNTRUSTED_REPLY: server message (DHCPOFFER) from ${colonMac(e.iface.mac)} arrived on untrusted port ${shortIf(t.out)} in vlan ${t.vlan}; dropped`);
  }
  return true;
}

// The classic option-82 trap. A snooping switch adds option 82 but leaves giaddr at 0.
// An IOS DHCP server or relay agent treats such a packet as coming from an untrusted
// relay and discards it, unless the receiving interface has
// "ip dhcp relay information trusted" or the device has
// "ip dhcp relay information trust-all". Server devices (hosts) accept it.
export function dhcpOpt82Rejected(net, sn, dev, iface, addr) {
  if (!sn.opt82 || dev.isHost) return false;
  if (iface.l2sec?.relayTrusted || dev.cfg.l2sec?.relayTrustAll) return false;
  if (answersDhcp({ dev, iface }, addr)) {
    logOnce(net, dev, `opt82|${iface.name}`, `%DHCPD-4-RELAY_INFO_UNTRUSTED: DHCP packet on ${iface.name} carries option 82 with giaddr 0.0.0.0 and the interface is not trusted for relay information; dropped`);
  }
  return true;
}

// Record the lease on every snooping switch that saw the request on an untrusted port.
export function dhcpSnoopBind(net, sn, mac, b) {
  for (const x of sn.binds) {
    const list = (x.dev.rt.snoop ||= []);
    for (let k = list.length - 1; k >= 0; k--) if (list[k].mac === mac) list.splice(k, 1);
    list.push({ mac, ip: b.ip, lease: SNOOP_LEASE, vlan: x.vlan, port: x.port, type: 'dhcp-snooping' });
  }
  return b;
}

export function bindingsOf(d) {
  const dyn = d.rt.snoop || [];
  const st = (d.cfg.l2sec?.staticBindings || []).map((b) => ({ ...b, lease: 'infinite', type: 'static' }));
  return [...dyn, ...st];
}

// ---- Dynamic ARP Inspection and IP Source Guard ----
function daiCounters(d, v) {
  const all = (d.rt.dai ||= {});
  return (all[v] ||= { forwarded: 0, dropped: 0, dhcpDrops: 0, aclDrops: 0, dhcpPermits: 0, aclPermits: 0 });
}

function daiVerdict(d, t, ip, mac) {
  const s = d.cfg.l2sec;
  const f = s.daiFilters[t.vlan];
  if (f) {
    for (const e of s.arpAcls[f.acl]?.entries || []) {
      if ((e.ip == null || e.ip === ip) && (e.mac == null || e.mac === mac)) return e.action === 'permit' ? { ok: true, by: 'aclPermits' } : { ok: false, by: 'aclDrops', why: `denied by ARP ACL ${f.acl}` };
    }
    if (f.static) return { ok: false, by: 'aclDrops', why: `no match in static ARP ACL ${f.acl}` };
  }
  if (bindingsOf(d).some((b) => b.mac === mac && b.ip === ip && b.vlan === t.vlan)) return { ok: true, by: 'dhcpPermits' };
  return { ok: false, by: 'dhcpDrops', why: 'no matching DHCP snooping binding' };
}

// IP Source Guard on the port where a frame enters switch t.dev (logs and counts a drop)
function ipsgPass(net, d, t, ip, mac) {
  const vs = d.iface(t.in)?.l2sec?.verifySource || (t.inPhys && d.iface(t.inPhys)?.l2sec?.verifySource);
  if (!vs || ipsgOk(d, t, ip, mac, vs)) return true;
  const st = (d.rt.ipsgStats ||= { dropped: 0 });
  st.dropped++;
  logOnce(net, d, `ipsg|${t.in}|${ip}|${mac}`, `%IPSG-4-DENY: traffic from ${fmtIPv4(ip)} (${mac}) on ${shortIf(t.in)} has no source binding; dropped`);
  return false;
}

// [threat] IP packets with source ip / mac along a path: false when IP Source Guard drops them
export function sourceGuard(net, path, ip, mac) {
  for (const t of transits(net, path)) if (t.in && !ipsgPass(net, t.dev, t, ip, mac)) return false;
  return true;
}

function ipsgOk(d, t, ip, mac, mode) {
  return bindingsOf(d).some((b) => b.ip === ip && b.vlan === t.vlan && (b.port === t.in || b.port === t.inPhys) && (mode !== 'ip-mac' || b.mac === mac));
}

// Called for every frame a sender puts on the path (ARP request and reply).
// Returns false when a switch on the way drops it.
// IP Source Guard is approximated here as well: the simulator never spoofs source
// addresses, so checking the sender's own IP/MAC where it enters the guarded port has
// the same visible effect as filtering its IP packets.
// [threat] opts.arpOnly: a forged ARP answer of the test host is judged by DAI alone (IP Source Guard filters IP packets)
export function arpInspect(net, path, ip, mac, opts = {}) {
  if (ip == null || !mac) return true;
  for (const t of transits(net, path)) {
    if (!t.in) continue;
    const d = t.dev;
    if (!opts.arpOnly && !ipsgPass(net, d, t, ip, mac)) return false;
    const s = d.cfg.l2sec;
    if (!s || !s.daiVlans.has(t.vlan)) continue;
    if (portFlag(d, t.in, t.inPhys, 'daiTrust')) continue;
    const r = daiVerdict(d, t, ip, mac);
    const c = daiCounters(d, t.vlan);
    c[r.by]++;
    if (r.ok) { c.forwarded++; continue; }
    c.dropped++;
    logOnce(net, d, `dai|${t.in}|${ip}|${mac}`, `%SW_DAI-4-DHCP_SNOOPING_DENY: ARP from ${mac}/${fmtIPv4(ip)} on ${shortIf(t.in)} vlan ${t.vlan} rejected (${r.why})`);
    return false;
  }
  return true;
}

// ---- protected ports ----
export function protectedBlock(d, ingress, p) {
  if (!ingress) return false;
  return !!(d.iface(ingress)?.l2sec?.protected && p.cfg.l2sec?.protected);
}

// ---- err-disable recovery ----
export const ERR_CAUSES = ['all', 'arp-inspection', 'bpduguard', 'channel-misconfig', 'dhcp-rate-limit', 'dtp-flap', 'gbic-invalid', 'inline-power', 'link-flap', 'loopback', 'mac-limit', 'pagp-flap', 'port-mode-failure', 'psecure-violation', 'security-violation', 'storm-control', 'udld'];

export function causeEnabled(d, cause) {
  const c = d.cfg.l2sec?.errRecovery?.causes;
  if (!c || !c.size) return false;
  if (c.has('all') || c.has(cause)) return true;
  return cause === 'psecure-violation' && c.has('security-violation');
}

// Runs at the start of every recompute. Stamps the moment each port became
// err-disabled and re-enables ports whose cause has recovery configured once the
// interval has passed. A port whose cause is still present (e.g. a BPDU guard port
// still facing a switch) simply goes err-disabled again, as on real hardware.
export function recoverErrdisabled(net) {
  const now = l2secNow(net);
  for (const d of net.devices.values()) {
    if (d.isHost) continue;
    if (d.rt.l2secLogged) d.rt.l2secLogged.clear();
    for (const i of d.cfg.interfaces.values()) {
      const st = i.st;
      if (!st) continue;
      if (!st.err) { st.errAt = null; continue; }
      if (st.errAt == null) { st.errAt = now; continue; }
      if (!causeEnabled(d, st.err)) continue;
      const iv = d.cfg.l2sec.errRecovery.interval;
      if (now - st.errAt < iv * 1000) continue;
      net.log(d, `%PM-4-ERR_RECOVER: Attempting to recover from ${st.err} err-disable state on ${shortIf(i.name)}`);
      st.err = null;
      st.errAt = null;
      st.secureMacs = [];
    }
  }
}
