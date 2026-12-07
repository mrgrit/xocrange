// IPv6 data plane: walks a packet hop by hop (neighbor discovery, hop limit,
// IPv6 traffic filters) and builds ping / traceroute on top of it.
import { v6InSubnet } from '../util/ip.js';
import { floodFrom, endpointUp, isSwitching } from './l2.js';
import { l3Ifaces } from './l3.js';
import { hostNic, hostV6, v6On, v6Addrs, v6Globals, v6LinkLocal, ownsV6, lookup6, routingV6, isLinkLocal } from './l3v6.js';
import { acl6Match } from './acl6.js';
import { trace, traceSend } from './trace.js'; // [sim]
import { zpfFilter } from './zpf.js'; // [zpf2] zone-based firewall for IPv6
import { serviceCheck } from './forward.js'; // [zpf2] tcpConnect6

export function ndCache(d) {
  if (!d.rt.nd) d.rt.nd = new Map();
  return d.rt.nd;
}

function getAcl6(d, name) {
  return d.cfg.acls6?.[name] || null;
}

// next hop on the wire for dst leaving d: {iface, nh} | {local} | {fail}
function egress6(d, dst, flowKey, opt = {}) {
  if (d.isHost) {
    const nic = hostNic(d);
    const h = hostV6(d);
    if (h.ll == null) return { fail: 'noip' };
    if (!endpointUp(nic)) return { fail: 'down' };
    if (isLinkLocal(dst)) return { iface: nic, nh: dst };
    if (h.addr != null && v6InSubnet(dst, h.addr, h.len)) return { iface: nic, nh: dst };
    if (h.gw == null) return { fail: 'noroute' };
    return { iface: nic, nh: h.gw };
  }
  if (isLinkLocal(dst)) {
    const i = opt.outIf ? d.iface(opt.outIf) : null;
    if (i && endpointUp(i) && v6On(d, i)) return { iface: i, nh: dst };
    // without an output interface, use the first segment where the address answers
    if (opt.origin) for (const x of l3Ifaces(d)) if (endpointUp(x) && v6On(d, x) && findOnSegment(opt.net, d, x, dst)) return { iface: x, nh: dst };
    return { fail: 'noroute' };
  }
  const r = lookup6(d.rt.rib6 || [], dst);
  if (!r) return { fail: 'noroute' };
  if (r.code === 'L' || r.code === 'LC') return { local: true };
  const h = r.nh[r.nh.length > 1 ? flowKey % r.nh.length : 0];
  if (!h || h.ifname === 'Null0') return { fail: 'null0' };
  const iface = d.iface(h.ifname);
  if (!iface || !endpointUp(iface)) return { fail: 'noroute' };
  return { iface, nh: r.code === 'C' || h.ip == null ? dst : h.ip, route: r };
}

function findOnSegment(net, d, iface, nh) {
  return floodFrom(net, d, iface).find((e) => v6Addrs(e.dev, e.iface).some((a) => a.addr === nh)) || null;
}

function learnMacs(net, path, mac) {
  for (const h of path) {
    if (h.in == null || h.vlan == null || !h.inPhys) continue; // [sim] fix: learn on the physical ingress, not the SVI
    const sw = net.devices.get(h.dev);
    if (sw && isSwitching(sw)) sw.rt.mac.set(`${h.vlan}|${mac}`, { vlan: h.vlan, mac, port: h.in, type: 'DYNAMIC' });
  }
}

// neighbor discovery for nh on d's egress interface
function resolveNd(net, d, iface, nh, src) {
  if (iface.kind === 'serial') {
    const p = iface.rt.peer;
    if (!p) return null;
    const pd = net.devices.get(p.dev);
    const pi = pd?.iface(p.if);
    if (!pi || !endpointUp(pi) || !v6On(pd, pi)) return null;
    return { dev: pd, iface: pi, path: [], miss: false };
  }
  const key = `${iface.name}|${nh}`;
  const nd = ndCache(d);
  const target = findOnSegment(net, d, iface, nh);
  // RFC 4861 7.2.2: the NS carries the source address of the packet that prompted it when that
  // address is assigned to the outgoing interface, otherwise one of the interface's addresses (link-local)
  const nsSrc = src != null && v6Addrs(d, iface).some((a) => a.addr === src) ? src : v6LinkLocal(d, iface);
  net.tracer && trace(net, { k: 'arp', v6: true, dev: d, iface, nh, target, nsSrc }); // [sim]
  if (!target) { nd.delete(key); return null; }
  const tmac = target.iface.mac;
  const cached = nd.get(key);
  const miss = !cached || cached.mac !== tmac;
  learnMacs(net, target.path, iface.mac);
  const back = floodFrom(net, target.dev, target.iface).find((e) => e.dev === d && e.iface === iface);
  if (back) learnMacs(net, back.path, tmac);
  nd.set(key, { ip: nh, mac: tmac, ifname: iface.name, dev: target.dev.id, peerIf: target.iface.name, router: !target.dev.isHost && routingV6(target.dev) });
  // the solicitation carries our link-local address: the target caches it too
  // (and the source address when it is one of ours on this link)
  const mine = [v6LinkLocal(d, iface), v6Addrs(d, iface).some((a) => a.addr === src) ? src : null];
  for (const a of mine) if (a != null) ndCache(target.dev).set(`${target.iface.name}|${a}`, { ip: a, mac: iface.mac, ifname: target.iface.name, dev: d.id, peerIf: iface.name, router: !d.isHost && routingV6(d) });
  return { dev: target.dev, iface: target.iface, path: target.path, miss };
}

export function sendPacket6(net, origin, pkt, opt = {}) {
  if (net.tracer && !opt.traced) return traceSend(net, origin, pkt, opt, sendPacket6, true); // [sim]
  const res = { hops: [] };
  let dev = origin;
  let ingress = null;
  const p = { ...pkt };
  const flowKey = Number((pkt.src ^ pkt.dst) & 0xffffn);
  for (let guard = 0; guard < 64; guard++) {
    const isOrigin = guard === 0;
    const routed = routingV6(dev);
    if (!isOrigin && routed && ingress.ipv6TrafficIn) {
      const acl = getAcl6(dev, ingress.ipv6TrafficIn);
      if (acl && acl6Match(acl, p) === 'deny') return { ...res, fail: 'acl', at: dev, pkt: p };
    }
    const local = ownsV6(dev, p.dst);
    if (local) {
      const zf = !isOrigin && zpfFilter(net, dev, ingress, null, p); // [zpf2] zone -> self
      if (zf) return { ...res, ...zf, at: dev, pkt: p }; // [zpf2]
      res.delivered = { dev, iface: local, ingress, pkt: p }; return res;
    }
    if (!isOrigin && !routed) return { ...res, fail: 'notforme', at: dev, pkt: p };
    if (!isOrigin) {
      p.hl -= 1;
      if (p.hl <= 0) return { ...res, fail: 'hl', at: dev, pkt: p };
    }
    const eg = egress6(dev, p.dst, flowKey, { outIf: isOrigin ? opt.outIf : null, origin: isOrigin, net });
    if (eg.local) {
      const zf = !isOrigin && zpfFilter(net, dev, ingress, null, p); // [zpf2] zone -> self
      if (zf) return { ...res, ...zf, at: dev, pkt: p }; // [zpf2]
      res.delivered = { dev, iface: null, pkt: p }; return res;
    }
    if (eg.fail) return { ...res, fail: eg.fail === 'noroute' && !isOrigin ? 'unreachable' : eg.fail, at: dev, pkt: p, origin: isOrigin };
    const zf = zpfFilter(net, dev, isOrigin ? null : ingress, eg.iface, p); // [zpf2] after the traffic-filter in, before the one out
    if (zf) return { ...res, ...zf, at: dev, pkt: p }; // [zpf2]
    if (!isOrigin && routed && eg.iface.ipv6TrafficOut) {
      const acl = getAcl6(dev, eg.iface.ipv6TrafficOut);
      if (acl && acl6Match(acl, p) === 'deny') return { ...res, fail: 'acl', at: dev, pkt: p };
    }
    const l2 = resolveNd(net, dev, eg.iface, eg.nh, p.src);
    if (!l2) return { ...res, fail: 'nd', at: dev, pkt: p, origin: isOrigin };
    res.hops.push({ from: dev.id, out: eg.iface.name, to: l2.dev.id, in: l2.iface.name, path: l2.path });
    // RFC 4861 7.2.2: a node queues packets while address resolution runs (IOS: "ipv6 nd resolution data limit"),
    // so a router does not drop the packet that started neighbor discovery
    net.tracer && trace(net, { k: 'hop', v6: true, dev, eg, l2, p, pending: false }); // [sim]
    dev = l2.dev;
    ingress = l2.iface;
  }
  return { ...res, fail: 'loop' };
}

const defaultHl = (d) => (d.isHost ? 128 : 64);

// Source address d uses toward dst
export function sourceFor6(net, d, dst, opt = {}) {
  if (d.isHost) {
    const h = hostV6(d);
    return isLinkLocal(dst) ? h.ll : h.addr ?? null;
  }
  const eg = egress6(d, dst, 0, { outIf: opt.outIf, origin: true, net });
  if (eg.local) return dst;
  if (eg.fail) return null;
  if (isLinkLocal(dst)) return v6LinkLocal(d, eg.iface);
  const g = v6Globals(d, eg.iface)[0];
  if (g) return g.addr;
  for (const i of l3Ifaces(d)) if (endpointUp(i)) { const x = v6Globals(d, i)[0]; if (x) return x.addr; }
  return null;
}

let seq = 1;

// one echo probe: {r:'!'|'.'|'U'|'TTL', hl, from, reason, trace}
export function echo6(net, d, dst, opt = {}) {
  const src = opt.source ?? sourceFor6(net, d, dst, opt);
  if (src == null) return { r: '.', reason: 'noroute' };
  const probe = { src, dst, proto: 'icmp', icmpType: 'echo-request', hl: opt.hl ?? defaultHl(d), id: seq++, size: opt.size ?? 32 };
  const r = sendPacket6(net, d, probe, { ignoreNdMiss: opt.ignoreNdMiss, outIf: opt.outIf });
  const trace = [...r.hops];
  if (r.delivered) {
    const d2 = r.delivered.dev;
    const q = r.delivered.pkt;
    const reply = { src: q.dst, dst: q.src, proto: 'icmp', icmpType: 'echo-reply', hl: defaultHl(d2), id: q.id };
    const outIf = isLinkLocal(q.src) && r.delivered.ingress ? r.delivered.ingress.name : null;
    const rr = sendPacket6(net, d2, reply, { ignoreNdMiss: opt.ignoreNdMiss, outIf });
    trace.push(...rr.hops);
    if (rr.delivered && rr.delivered.dev === d) return { r: '!', hl: rr.delivered.pkt.hl, from: q.dst, trace };
    return { r: '.', reason: rr.fail, trace };
  }
  if (r.fail === 'hl') return icmpBack(net, r, probe, 'TTL', trace);
  if ((r.fail === 'unreachable' || r.fail === 'acl' || r.fail === 'null0') && !r.origin && r.at !== d) return icmpBack(net, r, probe, 'U', trace);
  return { r: '.', reason: r.fail, trace };
}

function icmpBack(net, r, probe, kind, trace) {
  const from = sourceFor6(net, r.at, probe.src);
  if (from == null) return { r: '.', trace };
  const msg = { src: from, dst: r.pkt.src, proto: 'icmp', icmpType: kind === 'TTL' ? 'time-exceeded' : 'unreachable', hl: 64, id: 0 };
  const rr = sendPacket6(net, r.at, msg, { ignoreNdMiss: true });
  if (rr.delivered) return { r: kind, from, trace: [...trace, ...rr.hops] };
  return { r: '.', trace };
}

// [zpf2] TCP connection over IPv6 (SYN, SYN-ACK through the data plane): {ok, dev, reason}
let tcpSeq6 = 1;
export function tcpConnect6(net, d, dst, port) {
  const src = sourceFor6(net, d, dst);
  if (src == null) return { ok: false, reason: 'noroute' };
  const sport = 1025 + (tcpSeq6++ % 60000);
  const syn = { src, dst, proto: 'tcp', sport, dport: port, hl: defaultHl(d), id: sport };
  const r = sendPacket6(net, d, syn, { ignoreNdMiss: true });
  if (!r.delivered) return { ok: false, reason: r.fail === 'acl' || r.fail === 'unreachable' ? 'unreachable' : 'timeout' };
  const d2 = r.delivered.dev;
  const q = r.delivered.pkt;
  const svc = serviceCheck(d2, port, null); // no IPv6 source for a vty access-class (IPv4 ACL); "ipv6 access-class" is not modelled
  const synack = { src: q.dst, dst: q.src, proto: 'tcp', sport: q.dport, dport: q.sport, hl: defaultHl(d2), ack: true, id: 0 };
  const rr = sendPacket6(net, d2, synack, { ignoreNdMiss: true });
  if (!rr.delivered || rr.delivered.dev !== d) return { ok: false, reason: 'timeout' };
  if (!svc.ok) return { ok: false, reason: svc.reason || 'refused', dev: d2 };
  return { ok: true, dev: d2, srcIp: q.src, dstIp: q.dst, svc };
}

export function ping6(net, d, dst, opt = {}) {
  const count = opt.count ?? (d.isHost ? 4 : 5);
  const out = [];
  for (let k = 0; k < count; k++) out.push(echo6(net, d, dst, opt));
  return out;
}

export function traceroute6(net, d, dst, opt = {}) {
  const max = opt.maxHops ?? 30;
  const hops = [];
  for (let t = 1; t <= max; t++) {
    let pr = echo6(net, d, dst, { ...opt, hl: t });
    if (pr.r === '.' && pr.reason === 'nd-pending') pr = echo6(net, d, dst, { ...opt, hl: t });
    hops.push(pr);
    if (pr.r === '!' || pr.r === 'U') break;
    if (opt.stopOnTimeout && t >= 4 && hops.slice(-4).every((h) => h.r === '.')) break;
  }
  return hops;
}
