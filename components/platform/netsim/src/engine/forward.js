// Data plane: walks packets hop by hop (ARP, MAC learning, port security, ACL, NAT),
// and builds ping / traceroute / TCP connect / DNS / DHCP on top of it.
import { inSubnet, networkOf, broadcastOf, isHostAddr } from '../util/ip.js';
import { addrOf, allAddrs, ownsIp, lookup, routingEnabled, l3Ifaces } from './l3.js';
import { floodFrom, endpointUp, isSwitching } from './l2.js';
import { aclMatch, getAcl, natOut, natIn } from './acl.js';

export function hostIface(d) {
  return d.cfg.interfaces.get(d.ports[0]);
}

function hsrpOwner(i, ip) {
  for (const h of Object.values(i.rt.hsrp || {})) if (h.vip === ip && h.state === 'Active') return h;
  return null;
}

export function isLocalIp(d, ip) {
  if (d.isHost) return d.host.ip === ip && endpointUp(hostIface(d)) ? hostIface(d) : null;
  const i = ownsIp(d, ip);
  if (i) return i;
  for (const x of l3Ifaces(d)) if (endpointUp(x) && hsrpOwner(x, ip)) return x;
  return null;
}

function egressFor(d, dst, flowKey) {
  if (d.isHost) {
    const h = d.host;
    const i = hostIface(d);
    if (h.ip == null) return { fail: 'noip' };
    if (!endpointUp(i)) return { fail: 'down' };
    if (inSubnet(dst, h.ip, h.prefix)) return { iface: i, nh: dst };
    if (h.gateway == null) return { fail: 'noroute' };
    return { iface: i, nh: h.gateway };
  }
  const r = lookup(d, dst);
  if (!r) return { fail: 'noroute' };
  if (r.code === 'L') return { local: true };
  const h = r.nh[r.nh.length > 1 ? flowKey % r.nh.length : 0];
  if (!h || h.ifname === 'Null0') return { fail: 'null0' };
  const iface = d.iface(h.ifname);
  if (!iface || !endpointUp(iface)) return { fail: 'noroute' };
  const nh = r.code === 'C' || h.ip == null ? dst : h.ip;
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
function learnPath(net, path, mac) {
  for (const h of path) {
    if (h.in == null || h.vlan == null) continue;
    const d = net.devices.get(h.dev);
    if (!d || !isSwitching(d)) continue;
    if (h.inPhys) {
      const phys = d.iface(h.inPhys);
      if (phys && !portSecurity(net, d, phys, mac)) return false;
    }
    d.rt.mac.set(`${h.vlan}|${mac}`, { vlan: h.vlan, mac, port: h.in, type: 'DYNAMIC' });
  }
  return true;
}

function macOf(d, i, ip) {
  const h = ip != null && hsrpOwner(i, ip);
  return h ? h.vmac : i.mac;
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
  const target = dom.find((e) => {
    if (e.dev.isHost) return e.dev.host.ip === nh;
    return allAddrs(e.dev, e.iface).some((a) => a.addr === nh) || !!hsrpOwner(e.iface, nh);
  });
  if (!target) {
    d.rt.arp.delete(key);
    return null;
  }
  const tmac = macOf(target.dev, target.iface, nh);
  const cached = d.rt.arp.get(key);
  const miss = !cached || cached.mac !== tmac;
  // ARP request is a broadcast, the reply a unicast back: learn both MACs
  if (!learnPath(net, target.path, iface.mac)) return { drop: true };
  const back = floodFrom(net, target.dev, target.iface).find((e) => e.dev === d && e.iface === iface);
  if (back && !learnPath(net, back.path, tmac)) return { drop: true };
  d.rt.arp.set(key, { ip: nh, mac: tmac, ifname: iface.name, dev: target.dev.id, peerIf: target.iface.name });
  if (myAddr) target.dev.rt.arp.set(`${target.iface.name}|${myAddr.addr}`, { ip: myAddr.addr, mac: iface.mac, ifname: target.iface.name, dev: d.id, peerIf: iface.name });
  return { dev: target.dev, iface: target.iface, path: target.path, miss };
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
      const under = sendPacket(net, d, { src, dst: t.destination, proto: 'gre', ttl: 255, id: 0 }, { noNat: true });
      if (!under.delivered || under.delivered.dev !== pd) return null;
      return { dev: pd, iface: pi, path: [], miss: false, tunnel: true };
    }
  }
  return null;
}

let flowSeq = 1;

export function sendPacket(net, origin, pkt, opts = {}) {
  const res = { hops: [] };
  let dev = origin;
  let ingress = null;
  let p = { ...pkt };
  const flowKey = (pkt.src ^ pkt.dst) >>> 0;
  for (let guard = 0; guard < 64; guard++) {
    const isOrigin = guard === 0;
    const routed = !dev.isHost && routingEnabled(dev);
    if (!isOrigin && routed) {
      if (ingress.aclIn) {
        const acl = getAcl(dev, ingress.aclIn);
        if (acl && aclMatch(acl, p) === 'deny') return { ...res, fail: 'acl', at: dev, from: addrOf(dev, ingress)?.addr, pkt: p };
      }
      if (ingress.nat === 'outside' && !opts.noNat) p = natIn(dev, p);
    }
    const local = isLocalIp(dev, p.dst);
    if (local) { res.delivered = { dev, iface: local, ingress, pkt: p }; return res; }
    if (!isOrigin && !routed) return { ...res, fail: 'notforme', at: dev, pkt: p };
    if (!isOrigin) {
      p.ttl -= 1;
      if (p.ttl <= 0) return { ...res, fail: 'ttl', at: dev, from: addrOf(dev, ingress)?.addr, pkt: p };
    }
    const eg = egressFor(dev, p.dst, flowKey);
    if (eg.local) { res.delivered = { dev, iface: null, pkt: p }; return res; }
    if (eg.fail) return { ...res, fail: eg.fail === 'noroute' && !isOrigin ? 'unreachable' : eg.fail, at: dev, from: ingress ? addrOf(dev, ingress)?.addr : null, pkt: p, origin: isOrigin };
    if (!isOrigin && routed && ingress.nat === 'inside' && eg.iface.nat === 'outside' && !opts.noNat) {
      const r = natOut(dev, p, (ifn) => { const i = dev.iface(ifn); return i ? addrOf(dev, i)?.addr ?? null : null; });
      if (r.fail) return { ...res, fail: 'nat', at: dev, pkt: p };
      p = r.pkt;
    }
    if (!isOrigin && routed && eg.iface.aclOut) {
      const acl = getAcl(dev, eg.iface.aclOut);
      if (acl && aclMatch(acl, p) === 'deny') return { ...res, fail: 'acl', at: dev, from: addrOf(dev, eg.iface)?.addr, pkt: p };
    }
    const l2 = resolveL2(net, dev, eg.iface, eg.nh);
    if (!l2) return { ...res, fail: 'arp', at: dev, pkt: p, origin: isOrigin };
    if (l2.drop) return { ...res, fail: 'l2drop', at: dev, pkt: p };
    res.hops.push({ from: dev.id, out: eg.iface.name, to: l2.dev.id, in: l2.iface.name, path: l2.path });
    if (l2.miss && !dev.isHost && !opts.ignoreArpMiss) return { ...res, fail: 'arp-pending', at: dev, pkt: p };
    dev = l2.dev;
    ingress = l2.iface;
  }
  return { ...res, fail: 'loop' };
}

function defaultTtl(d) {
  return d.isHost ? 128 : 255;
}

export function sourceFor(net, d, dst) {
  if (d.isHost) return d.host.ip;
  const eg = egressFor(d, dst, 0);
  if (eg.local) return dst;
  if (eg.fail) return null;
  return addrOf(d, eg.iface)?.addr ?? null;
}

// one echo probe: returns {r:'!'|'.'|'U'|'TTL', ttl, from, trace}
export function echo(net, d, dst, opt = {}) {
  const src = opt.source ?? sourceFor(net, d, dst);
  if (src == null) return { r: '.', reason: 'noroute' };
  const id = flowSeq++;
  const probe = { src, dst, proto: 'icmp', icmpType: 'echo', ttl: opt.ttl ?? defaultTtl(d), id, size: opt.size ?? 32 };
  const r = sendPacket(net, d, probe, { ignoreArpMiss: opt.ignoreArpMiss });
  const trace = [...r.hops];
  if (r.delivered) {
    const d2 = r.delivered.dev;
    const q = r.delivered.pkt;
    const reply = { src: q.dst, dst: q.src, proto: 'icmp', icmpType: 'echo-reply', ttl: defaultTtl(d2), id: q.id };
    const rr = sendPacket(net, d2, reply, { ignoreArpMiss: opt.ignoreArpMiss });
    trace.push(...rr.hops);
    if (rr.delivered && rr.delivered.dev === d) return { r: '!', ttl: rr.delivered.pkt.ttl, from: q.dst, trace };
    return { r: '.', reason: rr.fail, trace };
  }
  if (r.fail === 'ttl') return backIcmp(net, r, probe, 'TTL', trace);
  if ((r.fail === 'unreachable' || r.fail === 'acl' || r.fail === 'null0') && !r.origin && r.at !== d) return backIcmp(net, r, probe, 'U', trace);
  return { r: '.', reason: r.fail, trace };
}

function backIcmp(net, r, probe, kind, trace) {
  const from = r.from ?? sourceFor(net, r.at, probe.src);
  if (from == null) return { r: '.', trace };
  const msg = { src: from, dst: r.pkt.src, proto: 'icmp', icmpType: kind === 'TTL' ? 'time-exceeded' : 'unreachable', ttl: 255, id: 0 };
  const rr = sendPacket(net, r.at, msg, { ignoreArpMiss: true });
  if (rr.delivered) return { r: kind, from, trace: [...trace, ...rr.hops] };
  return { r: '.', trace };
}

export function ping(net, d, dst, opt = {}) {
  const count = opt.count ?? (d.isHost ? 4 : 5);
  const res = [];
  for (let k = 0; k < count; k++) res.push(echo(net, d, dst, opt));
  net.markDirtyIfNeeded?.();
  return res;
}

export function traceroute(net, d, dst, opt = {}) {
  const max = opt.maxHops ?? 30;
  const hops = [];
  for (let t = 1; t <= max; t++) {
    let pr = echo(net, d, dst, { ...opt, ttl: t });
    if (pr.r === '.' && pr.reason === 'arp-pending') pr = echo(net, d, dst, { ...opt, ttl: t });
    hops.push(pr);
    if (pr.r === '!' || pr.r === 'U') break;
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
  const svc = serviceCheck(d2, port, q.src);
  const synack = { src: q.dst, dst: q.src, proto: 'tcp', sport: q.dport, dport: q.sport, ttl: defaultTtl(d2), ack: true, id: 0 };
  const rr = sendPacket(net, d2, synack, { ignoreArpMiss: true });
  if (!rr.delivered || rr.delivered.dev !== d) return { ok: false, reason: 'timeout' };
  if (!svc.ok) return { ok: false, reason: svc.reason || 'refused', dev: d2 };
  return { ok: true, dev: d2, srcIp: q.src, dstIp: q.dst, svc };
}

function serviceCheck(d, port, srcIp) {
  if (d.isHost) {
    const s = d.host.services;
    if ((port === 80 && s.http?.enabled) || (port === 443 && s.https?.enabled) || (port === 21 && s.ftp?.enabled) || (port === 53 && s.dns?.enabled)) return { ok: true };
    return { ok: false, reason: 'refused' };
  }
  if (port === 23 || port === 22) {
    const proto = port === 23 ? 'telnet' : 'ssh';
    const lines = d.cfg.lines.vty.filter((l) => {
      const t = l.transport || 'all';
      return t === 'all' || t.split(/\s+/).includes(proto);
    });
    if (!lines.length) return { ok: false, reason: 'refused' };
    const line = lines[0];
    if (line.accessClass) {
      const acl = getAcl(d, line.accessClass);
      if (acl && aclMatch(acl, { src: srcIp, dst: 0, proto: 'tcp', dport: port }) === 'deny') return { ok: false, reason: 'refused' };
    }
    if (port === 22) {
      if (!d.cfg.cryptoKey) return { ok: false, reason: 'refused' };
      if (line.login !== 'local') return { ok: false, reason: 'refused' };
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

function allocRouter(d, pool, mac) {
  const p = pool.p;
  const ex = d.rt.dhcpBindings.find((b) => b.mac === mac && b.pool === pool.name);
  if (ex) return ex;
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
    const ex = srv.rt.dhcpBindings.find((b) => b.mac === mac);
    if (ex) return ex;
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

export function dhcpAcquire(net, d, iface) {
  const mac = iface.mac;
  const dom = floodFrom(net, d, iface);
  for (const e of dom) {
    const ed = e.dev;
    if (ed.isHost) {
      if (ed.host.ip == null || !ed.host.services.dhcp?.enabled) continue;
      const b = allocServer(ed, ed.host.ip, mac);
      if (b) return { ...b, server: ed.host.ip };
      continue;
    }
    const a = addrOf(ed, e.iface);
    if (!a) continue;
    const pool = routerPoolFor(ed, a.addr);
    if (pool) {
      const b = allocRouter(ed, pool, mac);
      if (b) return { ...b, server: a.addr, serverDev: ed.id };
    }
    for (const helper of e.iface.helpers || []) {
      const giaddr = a.addr;
      const r = sendPacket(net, ed, { src: giaddr, dst: helper, proto: 'udp', sport: 67, dport: 67, ttl: 255, id: 0 }, { ignoreArpMiss: true });
      if (!r.delivered) continue;
      const srv = r.delivered.dev;
      const back = sendPacket(net, srv, { src: helper, dst: giaddr, proto: 'udp', sport: 67, dport: 67, ttl: 255, id: 0 }, { ignoreArpMiss: true });
      if (!back.delivered || back.delivered.dev !== ed) continue;
      let b = null;
      if (srv.isHost) b = allocServer(srv, giaddr, mac);
      else { const pool2 = routerPoolFor(srv, giaddr); if (pool2) b = allocRouter(srv, pool2, mac); }
      if (b) return { ...b, server: helper, serverDev: srv.id };
    }
  }
  return null;
}
