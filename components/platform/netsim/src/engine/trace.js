// Simulation mode: records how packets cross links and what each device decided.
//
// Forwarding stays instantaneous (forward.js / forward6.js compute the whole walk at once).
// While `net.tracer` is set, a few one-line hooks in the data plane report what happened and
// this module turns it into a list of events that the UI replays step by step.
// Without a tracer every hook is `net.tracer && ...`, so the cost is one property read.
//
// Event (plain JSON, safe for postMessage):
//   { seq, time, flow, proto, last: {dev, if} | null, at: {dev, if}, link: id | 'tunnel' | null,
//     in: Layer[] | null, out: Layer[] | null, decisions: string[], result, info }
//   Layer = { layer: 'L2' | 'L3' | 'L4' | 'L7', name, text, ...fields }
//   result: 'create' | 'forward' | 'flood' | 'deliver' | 'drop'
// `last` -> `at` is one link crossing (an animation step); `last: null` is an event inside one device.
import { fmtIPv4, fmtIPv6 } from '../util/ip.js';
import { floodFrom, floodWalk, isSwitching } from './l2.js';
import { addrOf, lookup, ribFor } from './l3.js';
import { aclMatch, getAcl, fmtAclEntry } from './acl.js';
import { acl6Match, fmtAcl6Entry } from './acl6.js';
import { v6LinkLocal } from './l3v6.js';
import { shortIf } from '../model.js';

export class Tracer {
  constructor(opts = {}) {
    this.events = [];
    this.time = 0;      // simulated clock: one tick per link crossing
    this.flows = 0;
    this.stack = [];    // one context per sendPacket in progress (tunnels nest)
    this.muted = 0;
    this.limit = opts.limit ?? 5000;
    this.dropped = 0;   // events not kept because of the limit
    this.listeners = new Set();
  }

  add(ev) {
    if (this.events.length >= this.limit) { this.dropped++; return ev; }
    ev.seq = this.events.length + 1;
    this.events.push(ev);
    return ev;
  }

  // keep the list in time order after a flood added events depth-first
  sortFrom(mark) {
    const tail = this.events.splice(mark).sort((a, b) => a.time - b.time);
    for (const e of tail) this.events.push(e);
    for (let k = mark; k < this.events.length; k++) this.events[k].seq = k + 1;
  }

  clear() { this.events = []; this.time = 0; this.flows = 0; this.dropped = 0; this.emit(); }
  on(fn) { this.listeners.add(fn); return () => this.listeners.delete(fn); }
  emit() { for (const fn of this.listeners) { try { fn(this); } catch { /* listener errors are ignored */ } } }
}

export function attachTracer(net, opts) { net.tracer = new Tracer(opts); return net.tracer; }
export function detachTracer(net) { const t = net.tracer || null; net.tracer = null; return t; }

// Run fn without recording (control-plane work, grading).
export function untraced(net, fn) {
  const t = net.tracer;
  if (!t) return fn();
  t.muted++;
  try { return fn(); } finally { t.muted--; }
}

// Hook entry used by the data plane: `net.tracer && trace(net, { k, ... })`.
export function trace(net, ev) {
  const t = net.tracer;
  if (!t || t.muted) return;
  const ctx = t.stack[t.stack.length - 1];
  if (!ctx) return;
  try {
    if (ev.k === 'arp') onArp(t, net, ctx, ev);
    else if (ev.k === 'hop') onHop(t, net, ctx, ev);
  } catch { /* tracing never breaks forwarding */ }
}

// ---------------------------------------------------------------- formatting ----
const BCAST = 'ffff.ffff.ffff';
const ZERO_MAC = '0000.0000.0000';
const ip = (n, v6) => (n == null ? '-' : v6 ? fmtIPv6(n) : fmtIPv4(n));
const ICMP_KO = { echo: '에코 요청', 'echo-request': '에코 요청', 'echo-reply': '에코 응답', 'time-exceeded': '시간 초과', unreachable: '목적지 도달 불가' };
const TCP_APPS = { 80: 'HTTP', 443: 'HTTP', 8080: 'HTTP', 23: 'Telnet', 22: 'SSH', 49: 'TACACS+' };
const UDP_APPS = { 53: 'DNS', 67: 'DHCP', 68: 'DHCP', 123: 'NTP', 161: 'SNMP', 162: 'SNMP', 514: 'Syslog', 1812: 'RADIUS', 1813: 'RADIUS', 1645: 'RADIUS', 1646: 'RADIUS' };

// the well-known side of a port pair names the application
function app(map, p) {
  if (p.dport != null && p.dport < 1024 && map[p.dport]) return map[p.dport];
  if (p.sport != null && p.sport < 1024 && map[p.sport]) return map[p.sport];
  return map[p.dport] || map[p.sport] || null;
}

export function protoOf(p, v6 = false) {
  if (p.proto === 'gre') return 'GRE';
  if (p.proto === 'icmp') return v6 ? 'ICMPv6' : 'ICMP';
  if (p.proto === 'tcp') return app(TCP_APPS, p) || 'TCP';
  if (p.proto === 'udp') return app(UDP_APPS, p) || 'UDP';
  return String(p.proto || 'ip').toUpperCase();
}

const tcpFlags = (p) => p.flags || (p.ack ? 'SYN, ACK' : 'SYN');

function appText(p) {
  if (p.app) return p.app;
  if (p.proto === 'udp' && p.dport === 53) return 'DNS 질의';
  if (p.proto === 'udp' && p.sport === 53) return 'DNS 응답';
  if (p.proto === 'udp' && p.sport === 67 && p.dport === 67) return 'DHCP 중계 메시지';
  return null;
}

export function summary(p, v6 = false) {
  const P = protoOf(p, v6);
  const s = ip(p.src, v6), d = ip(p.dst, v6);
  if (p.proto === 'icmp') return `${P} ${ICMP_KO[p.icmpType] || p.icmpType} ${s} → ${d}`;
  const a = appText(p);
  if (a) return `${a} ${s} → ${d}`;
  if (p.proto === 'tcp') return `${P} ${tcpFlags(p)} ${s}:${p.sport} → ${d}:${p.dport}`;
  if (p.proto === 'udp') return `${P} ${s}:${p.sport} → ${d}:${p.dport}`;
  return `${P} ${s} → ${d}`;
}

function eth(src, dst, tag, type) {
  return { layer: 'L2', name: 'Ethernet II', src, dst, vlan: tag ?? null, type,
    text: `출발 MAC ${src} · 목적지 MAC ${dst}${tag != null ? ` · 802.1Q 태그 VLAN ${tag}` : ''} · 유형 ${type}` };
}
function serialL2(i) {
  const enc = (i?.encapsulation || 'hdlc').toUpperCase();
  return { layer: 'L2', name: enc, text: `${enc} 프레임 (직렬 링크, MAC 주소 없음)` };
}
function tunnelL2(i, outer) {
  return { layer: 'L2', name: 'GRE', text: `${shortIf(i.name)} 터널${outer ? ` · 외부 IP 헤더 ${outer}` : ''}` };
}

// L3 and above, the part that stays the same on every segment of one hop
function upper(p, v6, ctx) {
  const P = protoOf(p, v6);
  const ttlName = v6 ? '홉 제한' : 'TTL';
  const ttl = v6 ? p.hl : p.ttl;
  const L = [{ layer: 'L3', name: v6 ? 'IPv6' : 'IPv4', src: ip(p.src, v6), dst: ip(p.dst, v6), ttl, proto: p.proto,
    text: `출발 ${ip(p.src, v6)} · 목적지 ${ip(p.dst, v6)} · ${ttlName} ${ttl} · 프로토콜 ${String(p.proto).toUpperCase()}` }];
  if (p.proto === 'icmp') L.push({ layer: 'L4', name: P, type: p.icmpType, text: `${ICMP_KO[p.icmpType] || p.icmpType}${p.id ? ` · 식별자 ${p.id}` : ''}` });
  else if (p.proto === 'tcp') L.push({ layer: 'L4', name: 'TCP', sport: p.sport, dport: p.dport, flags: tcpFlags(p), text: `출발 포트 ${p.sport} · 목적지 포트 ${p.dport} · 플래그 ${tcpFlags(p)}` });
  else if (p.proto === 'udp') L.push({ layer: 'L4', name: 'UDP', sport: p.sport, dport: p.dport, text: `출발 포트 ${p.sport} · 목적지 포트 ${p.dport}` });
  else if (p.proto === 'gre') L.push({ layer: 'L4', name: 'GRE', text: ctx?.inner ? `내부 패킷: ${summary(ctx.inner, ctx.innerV6)}` : '캡슐화된 패킷' });
  const a = appText(p);
  if (a) L.push({ layer: 'L7', name: P, text: a });
  else if (P === 'Telnet' || P === 'SSH' || P === 'HTTP') L.push({ layer: 'L7', name: P, text: `${P} 연결 (TCP ${tcpFlags(p)})` });
  return L;
}

function linkId(net, dev, ifname) { return net.linkOf(dev, ifname)?.id || null; }

// consecutive path entries that cross a cable: a = egress hop, b = ingress
function crossings(path) {
  const out = [];
  for (let k = 0; k + 1 < (path?.length || 0); k++) if (path[k].outPhys && path[k + 1].inPhys) out.push({ a: path[k], b: path[k + 1] });
  return out;
}

function mkEv(ctx, proto, f) {
  return { seq: 0, time: f.time, flow: ctx.flow, proto, last: f.last ?? null, at: f.at, link: f.link ?? null, in: f.in ?? null, out: f.out ?? null, decisions: f.decisions || [], result: f.result || '', info: f.info || '' };
}

// TTL and NAT changes between the packet as it arrived and as it leaves, in router order:
// pre = NAT outside->inside (before routing) and TTL, post = NAT inside->outside (after routing)
function diffText(a, b, v6, routed) {
  const pre = [], post = [];
  if (!a) return { pre, post };
  const port = (x, k) => (x[k] != null && x.proto !== 'icmp' ? `:${x[k]}` : '');
  if (a.dst !== b.dst || port(a, 'dport') !== port(b, 'dport')) pre.push(`NAT: 목적지 ${ip(a.dst, v6)}${port(a, 'dport')} → ${ip(b.dst, v6)}${port(b, 'dport')} (내부 글로벌 → 내부 로컬)`);
  if (routed) {
    const ta = v6 ? a.hl : a.ttl, tb = v6 ? b.hl : b.ttl;
    if (ta !== tb) pre.push(`${v6 ? '홉 제한' : 'TTL'} ${ta} → ${tb}`);
  }
  if (a.src !== b.src || port(a, 'sport') !== port(b, 'sport')) post.push(`NAT: ${ip(a.src, v6)}${port(a, 'sport')} → ${ip(b.src, v6)}${port(b, 'sport')} (내부 로컬 → 내부 글로벌)`);
  return { pre, post };
}

function routeText(dev, eg, p, v6) {
  const nh = eg.nh;
  if (dev.isHost) {
    return nh === p.dst ? `목적지 ${ip(p.dst, v6)}: 같은 네트워크 → 직접 보냄 (${shortIf(eg.iface.name)})`
      : `목적지 ${ip(p.dst, v6)}: 다른 네트워크 → 기본 게이트웨이 ${ip(nh, v6)}로 보냄`;
  }
  const out = shortIf(eg.iface.name);
  if (eg.pbr) return `정책 라우팅(PBR) → ${out}${nh !== p.dst ? `, 다음 홉 ${ip(nh, v6)}` : ''}`;
  const r = eg.route;
  if (!r) return `→ ${out}${nh !== p.dst ? `, 다음 홉 ${ip(nh, v6)}` : ''}`;
  const pre = `${ip(r.net, v6)}/${r.len}`;
  if (r.code === 'C') return `라우팅 표에서 ${pre} 직접 연결 → ${out}`;
  return `라우팅 표에서 ${r.code} ${pre} → ${out}, 다음 홉 ${ip(nh, v6)}`;
}

// ---------------------------------------------------------------- packet flows ----
// sendPacket / sendPacket6 call this once (first line) when a tracer is present.
export function traceSend(net, origin, pkt, opts, send, v6 = false) {
  const t = net.tracer;
  if (t.muted) return send(net, origin, pkt, { ...opts, traced: true });
  const parent = t.stack[t.stack.length - 1];
  const ctx = { flow: ++t.flows, v6, cur: null, prev: { ...pkt }, arp: null, done: false };
  if (pkt.proto === 'gre' && parent) { ctx.inner = parent.prev; ctx.innerV6 = parent.v6; }
  const proto = protoOf(pkt, v6);
  ctx.proto = proto;
  const first = ctx.inner ? `${summary(ctx.inner, ctx.innerV6)} 패킷을 GRE로 캡슐화 (외부 헤더 ${ip(pkt.src)} → ${ip(pkt.dst)})` : `패킷 생성: ${summary(pkt, v6)}`;
  ctx.cur = t.add(mkEv(ctx, proto, { time: ++t.time, at: { dev: origin.id, if: null }, decisions: [first], result: 'create', info: summary(pkt, v6) }));
  t.stack.push(ctx);
  let r;
  try { r = send(net, origin, pkt, { ...opts, traced: true }); } finally { t.stack.pop(); }
  try { endFlow(t, net, ctx, r); } catch { /* tracing never breaks forwarding */ }
  if (!t.stack.length) t.emit();
  return r;
}

// resolveL2 / resolveNd: remember the neighbour lookup before MAC tables learn from it
function onArp(t, net, ctx, { dev, iface, nh, target, tmac, v6, proxy, nsSrc }) {
  if (target && tmac == null) tmac = target.iface.mac;
  const key = `${iface.name}|${nh}`;
  const cached = v6 ? dev.rt.nd?.get(key) : dev.rt.arp.get(key);
  const miss = !cached || cached.mac !== tmac;
  const back = target ? floodFrom(net, target.dev, target.iface).find((e) => e.dev === dev && e.iface === iface) : null;
  const snap = new Map();
  for (const h of [...(target?.path || []), ...(back?.path || [])]) {
    if (h.in == null || h.vlan == null || !h.inPhys) continue;
    const sw = net.devices.get(h.dev);
    if (!sw || !isSwitching(sw)) continue;
    const k = `${h.dev}|${h.vlan}`;
    if (!snap.has(k)) snap.set(k, { src: sw.rt.mac.get(`${h.vlan}|${iface.mac}`)?.port ?? null, dst: tmac ? sw.rt.mac.get(`${h.vlan}|${tmac}`)?.port ?? null : null });
  }
  ctx.arp = { dev, iface, nh, target, tmac, miss, back, snap, v6, proxy, nsSrc };
}

function onHop(t, net, ctx, { dev, eg, l2, p, pending, v6 }) {
  const cur = ctx.cur;
  const dec = cur.decisions;
  const df = diffText(ctx.prev, p, v6, cur.result !== 'create');
  dec.push(...df.pre, routeText(dev, eg, p, v6), ...df.post);
  const arp = ctx.arp;
  ctx.arp = null;
  const rest = upper(p, v6, ctx);
  const type = v6 ? 'IPv6' : 'IPv4';
  if (arp?.target) {
    if (arp.miss) dec.push(v6 ? `ND 캐시에 ${ip(arp.nh, true)} 없음 → 이웃 요청(NS) 멀티캐스트` : `ARP 표에 ${ip(arp.nh)} 없음 → ARP 요청 브로드캐스트`);
    else dec.push(`${v6 ? 'ND 캐시' : 'ARP 표'}: ${ip(arp.nh, v6)} → ${arp.tmac}`);
    if (arp.miss) neighbourExchange(t, net, ctx, arp);
  }
  if (pending) {
    // the packet that started address resolution is dropped here (IOS); the ARP/ND exchange follows
    dec.push(`${v6 ? '이웃 탐색' : 'ARP 해석'} 전이라 이 패킷은 버림 (다음 패킷부터 전달)`);
    cur.result = 'drop';
    ctx.done = true;
    return;
  }
  let last;
  if (eg.iface.kind === 'serial') {
    const l = serialL2(eg.iface);
    cur.out = [l, ...rest];
    last = t.add(mkEv(ctx, ctx.proto, { time: ++t.time, last: { dev: dev.id, if: eg.iface.name }, at: { dev: l2.dev.id, if: l2.iface.name }, link: linkId(net, dev.id, eg.iface.name), in: [serialL2(l2.iface), ...rest], info: summary(p, v6) }));
  } else if (l2.tunnel) {
    const l = tunnelL2(eg.iface, `${ip(addrOf(dev, dev.iface(eg.iface.tunnel?.source))?.addr ?? eg.iface.tunnel?.sourceIp)} → ${ip(eg.iface.tunnel?.destination)}`);
    cur.out = [l, ...rest];
    dec.push(`${shortIf(eg.iface.name)}: GRE로 캡슐화해 터널 목적지 ${ip(eg.iface.tunnel?.destination)}로 보냄`);
    last = t.add(mkEv(ctx, ctx.proto, { time: ++t.time, last: { dev: dev.id, if: eg.iface.name }, at: { dev: l2.dev.id, if: l2.iface.name }, link: 'tunnel', in: [l, ...rest], decisions: [`GRE 역캡슐화 → 내부 패킷을 ${shortIf(l2.iface.name)}에서 받은 것으로 처리`], info: summary(p, v6) }));
  } else {
    const dstMac = arp?.tmac || l2.iface.mac;
    const cs = crossings(l2.path);
    cur.out = [eth(eg.iface.mac, dstMac, cs[0]?.a.tag, type), ...rest];
    last = unicastFrames(t, net, ctx, {
      path: l2.path, srcMac: eg.iface.mac, dstMac, type, rest, info: summary(p, v6),
      known: (k) => !arp || arp.miss || arp.snap.get(k)?.dst != null,
      learned: (k, port) => arp && !arp.miss && arp.snap.has(k) && arp.snap.get(k).src !== port,
      endDev: l2.dev, endIf: l2.iface, floodFrom: [dev, eg.iface],
    });
  }
  if (cur.result !== 'create') cur.result = 'forward';
  if (last) { ctx.cur = last; ctx.prev = { ...p }; }
}

// one unicast frame along an L2 path; returns the arrival event at the far L3 end
function unicastFrames(t, net, ctx, o) {
  const cs = crossings(o.path);
  const frame = (tag) => [eth(o.srcMac, o.dstMac, tag, o.type), ...o.rest];
  let ev = null;
  cs.forEach((c, j) => {
    const end = j === cs.length - 1;
    ev = t.add(mkEv(ctx, ctx.proto, { time: ++t.time, last: { dev: c.a.dev, if: c.a.outPhys }, at: { dev: c.b.dev, if: c.b.in }, link: linkId(net, c.a.dev, c.a.outPhys), in: frame(c.a.tag), info: o.info }));
    if (c.b.vlan == null) return; // L3 endpoint
    const k = `${c.b.dev}|${c.b.vlan}`;
    if (o.learned?.(k, c.b.in)) ev.decisions.push(`출발지 MAC ${o.srcMac} 학습 → ${shortIf(c.b.in)} (VLAN ${c.b.vlan})`);
    if (end) { // the frame ends on this switch's own SVI
      ev.decisions.push(`목적지 MAC이 ${shortIf(o.endIf.name)}의 MAC → 자기 인터페이스로 받음`);
      return;
    }
    const nx = cs[j + 1].a;
    if (o.known(k) || !o.floodFrom) {
      if (o.known(k)) ev.decisions.push(`MAC 표에서 ${o.dstMac} → ${shortIf(nx.out)} (VLAN ${c.b.vlan})`);
      else ev.decisions.push(`MAC 표에 ${o.dstMac} 없음 → VLAN ${c.b.vlan}에 플러딩`);
      ev.decisions.push(nx.tag != null ? `트렁크 ${shortIf(nx.out)}로 802.1Q 태그(VLAN ${nx.tag})를 붙여 보냄` : `${shortIf(nx.out)}로 태그 없이 보냄`);
      ev.out = frame(nx.tag);
      ev.result = 'forward';
      return;
    }
    // unknown unicast: one copy out of every other forwarding port of the VLAN
    const ports = floodCopies(t, net, ctx, o, c.b.dev, j + 1, nx, frame, ev.time + 1);
    ev.decisions.push(`MAC 표에 ${o.dstMac} 없음 → VLAN ${c.b.vlan}의 다른 포트로 플러딩 (${ports.map((x) => shortIf(x.out)).join(', ')})`);
    const plain = ports.filter((x) => x.tag == null), tagged = ports.filter((x) => x.tag != null);
    if (plain.length) ev.decisions.push(`${plain.map((x) => shortIf(x.out)).join(', ')}로 태그 없이 보냄`);
    for (const x of tagged) ev.decisions.push(`트렁크 ${shortIf(x.out)}로 802.1Q 태그(VLAN ${x.tag})를 붙여 보냄`);
    ev.out = frame(nx.tag);
    ev.result = 'flood';
  });
  if (!cs.length && o.endDev) ev = t.add(mkEv(ctx, ctx.proto, { time: ++t.time, at: { dev: o.endDev.id, if: o.endIf.name }, in: frame(null), info: o.info }));
  return ev;
}

// unknown unicast: the copies a switch sends out of its other ports in the VLAN; returns every
// port the frame leaves by ({out, tag}, the real next hop included) in port order
function floodCopies(t, net, ctx, o, sw, idx, real, frame, time) {
  const [dev, iface] = o.floodFrom;
  const seen = new Set([real.outPhys]);
  const ports = [{ out: real.out, tag: real.tag }];
  const mine = crossings(o.path);
  for (const e of floodWalk(net, dev, iface)) {
    const cs = crossings(e.path);
    const c = cs[idx];
    if (!c || c.a.dev !== sw || seen.has(c.a.outPhys)) continue;
    if (cs.slice(0, idx).some((x, k) => x.a.outPhys !== mine[k]?.a.outPhys)) continue; // reached this switch another way
    seen.add(c.a.outPhys);
    ports.push({ out: c.a.out, tag: c.a.tag });
    t.add(mkEv(ctx, ctx.proto, { time, last: { dev: sw, if: c.a.outPhys }, at: { dev: c.b.dev, if: c.b.in }, link: linkId(net, sw, c.a.outPhys), in: frame(c.a.tag), info: o.info, result: 'drop',
      decisions: [c.b.vlan != null ? '플러딩된 복사본 (이 장비 이후는 생략)' : '목적지 MAC이 자기 MAC이 아님 → 버림'] }));
  }
  return ports.sort((a, b) => portOrder(a.out, b.out));
}

// FastEthernet0/2 before FastEthernet0/10, FastEthernet before GigabitEthernet before Port-channel
function portOrder(a, b) {
  const rank = (n) => (/^Fa/i.test(n) ? 0 : /^Gi/i.test(n) ? 1 : /^Te/i.test(n) ? 2 : /^Po/i.test(n) ? 3 : 4);
  const nums = (n) => (n.match(/\d+/g) || []).map(Number);
  if (rank(a) !== rank(b)) return rank(a) - rank(b);
  const x = nums(a), y = nums(b);
  for (let k = 0; k < Math.max(x.length, y.length); k++) if ((x[k] ?? -1) !== (y[k] ?? -1)) return (x[k] ?? -1) - (y[k] ?? -1);
  return 0;
}

// broadcast / multicast frame over the whole broadcast domain; returns Map(endpoint -> arrival event)
function flood(t, net, ctx, { from, frame, proto, info, learnedSrc, endpoint, what = '브로드캐스트' }) {
  const mark = t.events.length, base = t.time;
  const seen = new Map(); // `${dev}|${outPhys}` -> event
  const meta = new Map(); // switch event -> {vlan, inPort, out: Map(port -> tag)}
  const ends = new Map();
  const endEvs = new Set();
  let depth = 0;
  const dom = floodFrom(net, from[0], from[1]);
  // every branch of the broadcast, also those that end on a switch or a port without an L3 endpoint;
  // an endpoint branch is replaced by its floodFrom entry (callers compare against those)
  const branches = floodWalk(net, from[0], from[1]).map((b) => (b.iface ? dom.find((x) => x.dev === b.dev && x.iface === b.iface) || b : b));
  for (const e of branches) {
    const cs = crossings(e.path);
    let prev = null;
    cs.forEach((c, j) => {
      const key = `${c.a.dev}|${c.a.outPhys}`;
      let ev = seen.get(key);
      if (!ev) {
        ev = t.add(mkEv(ctx, proto, { time: base + j + 1, last: { dev: c.a.dev, if: c.a.outPhys }, at: { dev: c.b.dev, if: c.b.in }, link: linkId(net, c.a.dev, c.a.outPhys), in: frame(c.a.tag), info }));
        if (c.b.vlan != null) meta.set(ev, { vlan: c.b.vlan, inPort: c.b.in, out: new Map() });
        seen.set(key, ev);
        depth = Math.max(depth, j + 1);
      }
      if (prev && meta.has(prev)) meta.get(prev).out.set(c.a.out, c.a.tag);
      prev = ev;
    });
    if (prev && e.iface && cs[cs.length - 1].b.dev === e.dev.id) {
      const r = endpoint(e);
      prev.decisions.push(r.text);
      if (!meta.has(prev) || r.result !== 'drop') prev.result = r.result;
      ends.set(e, prev);
      endEvs.add(prev);
    } else if (prev && !e.iface && e.dead !== 'switch' && !prev.decisions.length) {
      prev.decisions.push(e.dead === 'blk' ? `수신 포트가 VLAN ${e.vlan}에서 차단(BLK) 상태 → 버림` : e.dead === 'vlan' ? '수신 포트가 이 VLAN을 전달하지 않음 → 버림' : '이 프레임을 받는 L3 인터페이스가 없음 → 버림');
      prev.result = 'drop';
      endEvs.add(prev);
    }
  }
  for (const [ev, m] of meta) {
    const k = `${ev.at.dev}|${m.vlan}`;
    const pre = [];
    if (learnedSrc?.(k, m.inPort)) pre.push(learnedSrc.text(m.inPort, m.vlan));
    if (m.out.size) {
      pre.push(`${what} → VLAN ${m.vlan}의 다른 포트로 플러딩 (${[...m.out.keys()].sort(portOrder).map(shortIf).join(', ')})`);
      ev.out = frame([...m.out.values()][0]);
      if (!ev.result) ev.result = 'flood';
    } else if (!endEvs.has(ev)) {
      pre.push(`VLAN ${m.vlan}에 내보낼 다른 포트가 없음 → 버림`);
      ev.result = 'drop';
    } else if (!ev.result) ev.result = 'drop'; // an L3 switch endpoint that does not take the frame and floods it nowhere
    ev.decisions.unshift(...pre);
  }
  t.time = base + depth;
  t.sortFrom(mark);
  return ends;
}

// ARP request + reply (or IPv6 NS + NA) before the data frame
function neighbourExchange(t, net, ctx, arp) {
  const { dev, iface, nh, target, tmac, back, snap, v6, proxy, nsSrc } = arp;
  const proto = v6 ? 'ND' : 'ARP';
  const myIp = v6 ? nsSrc ?? v6LinkLocal(dev, iface) : addrOf(dev, iface)?.addr;
  let reqUpper, repUpper, reqDst = BCAST, etype = 'ARP';
  if (v6) {
    const low = nh & 0xffffffn;
    const sn = (0xff02n << 112n) | (0x1ffn << 24n) | low;
    const hex = low.toString(16).padStart(6, '0');
    reqDst = `3333.ff${hex.slice(0, 2)}.${hex.slice(2)}`;
    etype = 'IPv6';
    reqUpper = [{ layer: 'L3', name: 'IPv6', src: ip(myIp, true), dst: ip(sn, true), text: `출발 ${ip(myIp, true)} · 목적지 ${ip(sn, true)} (요청 노드 멀티캐스트) · 홉 제한 255` },
      { layer: 'L4', name: 'ICMPv6', text: `이웃 요청(NS) · 대상 ${ip(nh, true)}` }];
    repUpper = [{ layer: 'L3', name: 'IPv6', src: ip(nh, true), dst: ip(myIp, true), text: `출발 ${ip(nh, true)} · 목적지 ${ip(myIp, true)} · 홉 제한 255` },
      { layer: 'L4', name: 'ICMPv6', text: `이웃 광고(NA) · 대상 ${ip(nh, true)} · 링크 계층 주소 ${tmac}` }];
  } else {
    reqUpper = [{ layer: 'L3', name: 'ARP', op: 'request', text: `ARP 요청 · 보낸 쪽 ${ip(myIp)} (${iface.mac}) · 대상 ${ip(nh)} (${ZERO_MAC})` }];
    repUpper = [{ layer: 'L3', name: 'ARP', op: 'reply', text: `ARP 응답 · 보낸 쪽 ${ip(nh)} (${tmac}) · 대상 ${ip(myIp)} (${iface.mac})` }];
  }
  const learnedSrc = Object.assign((k, port) => snap.has(k) && snap.get(k).src !== port, { text: (port, v) => `출발지 MAC ${iface.mac} 학습 → ${shortIf(port)} (VLAN ${v})` });
  const ends = flood(t, net, ctx, {
    from: [dev, iface], proto, learnedSrc, what: v6 ? '멀티캐스트' : '브로드캐스트', info: v6 ? `NS ${ip(nh, true)}의 MAC 주소?` : `ARP 요청 ${ip(nh)}의 MAC 주소?`,
    frame: (tag) => [eth(iface.mac, reqDst, tag, etype), ...reqUpper],
    endpoint: (e) => (e === target
      ? { text: v6 ? `대상 주소가 자기 주소 → 이웃 광고(NA)로 응답` : proxy ? `대상 IP ${ip(nh)}는 다른 네트워크이고 라우팅 표에 경로 있음 → proxy ARP: 자기 MAC으로 ARP 응답` : `대상 IP가 자기 주소 → ARP 표에 ${ip(myIp)} 기록 후 ARP 응답`, result: 'forward' }
      : { text: v6 ? '대상 주소가 자기 주소가 아님 → 버림' : `대상 IP가 자기 주소가 아님 (${ip(nh)}) → 버림`, result: 'drop' }),
  });
  if (!target || !back) return;
  const tEv = ends.get(target);
  const repInfo = v6 ? `NA ${ip(nh, true)} = ${tmac}` : `ARP 응답 ${ip(nh)} = ${tmac}`;
  const saveProto = ctx.proto;
  ctx.proto = proto;
  const first = crossings(back.path)[0];
  if (tEv) tEv.out = [eth(tmac, iface.mac, first?.a.tag, etype), ...repUpper];
  const end = unicastFrames(t, net, ctx, {
    path: back.path, srcMac: tmac, dstMac: iface.mac, type: etype, rest: repUpper, info: repInfo,
    known: () => true,
    learned: (k, port) => snap.has(k) && snap.get(k).dst !== port,
    endDev: dev, endIf: iface,
  });
  ctx.proto = saveProto;
  if (end) {
    end.at.if = iface.name;
    end.decisions.push(v6 ? `이웃 광고 수신 → ND 캐시에 ${ip(nh, true)} = ${tmac} 기록` : `ARP 응답 수신 → ARP 표에 ${ip(nh)} = ${tmac} 기록`);
    end.result = 'deliver';
  }
}

// ---------------------------------------------------------------- end of a flow ----
function aclLine(acl, p, v6) {
  for (const e of acl.entries) {
    if (e.remark != null || !e.action) continue;
    const hit = v6 ? acl6Match({ entries: [{ ...e, action: 'hit' }] }, p) === 'hit' : aclMatch({ type: acl.type, entries: [{ ...e, action: 'hit' }] }, p, false) === 'hit';
    if (hit) return `${e.seq ?? ''}번 줄 "${v6 ? fmtAcl6Entry(e) : fmtAclEntry(acl.type, e)}"`;
  }
  return '마지막의 암시적 deny';
}

function aclText(dev, ctx, r, v6) {
  const p = r.pkt;
  const getA = (name) => (v6 ? dev.cfg.acls6?.[name] || null : getAcl(dev, name));
  // the L3 interface that applied the inbound ACL (an SVI on a layer 3 switch, not the physical port)
  const inIf = r.aclIf ? dev.iface(r.aclIf) : ctx.cur.at.dev === dev.id && ctx.cur.at.if ? dev.iface(ctx.cur.at.if) : null;
  const inName = inIf && (v6 ? inIf.ipv6TrafficIn : inIf.aclIn);
  const deny = (acl) => acl && (v6 ? acl6Match({ entries: acl.entries.map((e) => ({ ...e })) }, p) : aclMatch(acl, p, false)) === 'deny';
  if (inName && deny(getA(inName))) return `입력 ACL ${inName} ${aclLine(getA(inName), p, v6)}에 걸려 버림 (${shortIf(inIf.name)})`;
  const rt = v6 ? null : lookup(dev, p.dst, ribFor(dev, r.vrf || ''));
  const outIf = rt?.nh?.[0] ? dev.iface(rt.nh[0].ifname) : [...dev.cfg.interfaces.values()].find((i) => (v6 ? i.ipv6TrafficOut : i.aclOut) && deny(getA(v6 ? i.ipv6TrafficOut : i.aclOut)));
  const outName = outIf && (v6 ? outIf.ipv6TrafficOut : outIf.aclOut);
  if (outName) return `출력 ACL ${outName} ${aclLine(getA(outName), p, v6)}에 걸려 버림 (${shortIf(outIf.name)})`;
  return 'ACL에 걸려 버림';
}

const DELIVER_TEXT = {
  echo: 'ICMP 에코 응답을 보냄', 'echo-request': 'ICMPv6 에코 응답을 보냄', 'echo-reply': '에코 응답 수신 → ping 성공',
  'time-exceeded': 'ICMP 시간 초과 수신 (traceroute는 이 주소를 한 홉으로 표시)', unreachable: 'ICMP 목적지 도달 불가 수신',
};

function deliverText(p, v6) {
  if (p.proto === 'icmp') return DELIVER_TEXT[p.icmpType] || 'ICMP 메시지 수신';
  if (p.proto === 'gre') return 'GRE 패킷 수신 → 역캡슐화해 터널 인터페이스로 넘김';
  const P = protoOf(p, v6);
  const a = appText(p);
  if (a === 'DNS 질의') return 'DNS 질의 수신 → 레코드를 찾아 응답';
  if (a) return `${a} 수신`;
  if (p.proto === 'tcp') return p.ack ? `${P} 연결 응답(SYN, ACK) 수신` : `${P} 연결 요청(SYN) 수신 → 포트 ${p.dport} 확인`;
  return `${P} 수신`;
}

const FAIL_TEXT = {
  ttl: () => 'TTL이 0이 됨 → 버리고 ICMP 시간 초과를 출발지로 보냄',
  hl: () => '홉 제한이 0이 됨 → 버리고 ICMPv6 시간 초과를 출발지로 보냄',
  unreachable: (r, v6) => `라우팅 표에 ${ip(r.pkt.dst, v6)} 경로 없음 → 버리고 ICMP 목적지 도달 불가를 보냄`,
  noroute: (r, v6) => (r.at.isHost ? `목적지 ${ip(r.pkt.dst, v6)}: 다른 네트워크인데 기본 게이트웨이 없음 → 보내지 못함` : `라우팅 표에 ${ip(r.pkt.dst, v6)} 경로 없음 → 보내지 못함`),
  noip: () => 'IP 주소가 설정되지 않아 보내지 못함',
  down: () => '인터페이스가 다운 상태라 보내지 못함',
  null0: () => '경로가 Null0을 가리킴 → 버림',
  nat: () => 'NAT 변환 실패(주소 풀 소진 등) → 버림',
  arp: (r) => (r.at.isHost ? 'ARP 요청에 응답이 없음 → 보내지 못함' : 'ARP 요청에 응답이 없음 → 버림'),
  nd: () => '이웃 요청(NS)에 응답이 없음 → 버림',
  l2drop: () => '레이어 2 보안 기능(DAI, IP Source Guard, 포트 보안)이 프레임을 버림',
  asa: (r) => `ASA가 버림(${r.asa || '정책'})`, // [asa]
  zpf: (r) => `영역 기반 방화벽이 버림(${r.zpf || '정책 없음'})`, // [zpf]
  notforme: () => '목적지가 자기 주소가 아니고 IP 라우팅이 꺼져 있음 → 버림',
  loop: () => '홉 수 한도 초과(라우팅 루프) → 버림',
};

function endFlow(t, net, ctx, r) {
  if (ctx.done || !r) return;
  const v6 = ctx.v6;
  const at = r.delivered ? r.delivered.dev : r.at;
  if (!at) return;
  const dec = [];
  let result;
  if (r.delivered) {
    const df = diffText(ctx.prev, r.delivered.pkt, v6, false);
    dec.push(...df.pre, ...df.post);
    dec.push(`목적지 ${ip(r.delivered.pkt.dst, v6)} = 자기 주소 → 받음`, deliverText(r.delivered.pkt, v6));
    result = 'deliver';
  } else {
    const p = r.pkt || ctx.prev;
    const df = diffText(ctx.prev, p, v6, r.fail === 'ttl' || r.fail === 'hl');
    dec.push(...df.pre, ...df.post);
    const aclT = r.fail === 'acl' ? aclText(at, ctx, r, v6) : null;
    if (['nat', 'arp', 'nd', 'l2drop'].includes(r.fail) || (aclT && aclT.startsWith('출력'))) {
      const rt = fallbackRoute(at, r, ctx, v6);
      if (rt) dec.push(rt);
    }
    if (r.fail === 'arp' && ctx.arp) {
      dec.push(`ARP 표에 ${ip(ctx.arp.nh)} 없음 → ARP 요청 브로드캐스트`);
      neighbourExchange(t, net, ctx, ctx.arp);
    } else if (r.fail === 'nd' && ctx.arp) {
      dec.push(`ND 캐시에 ${ip(ctx.arp.nh, true)} 없음 → 이웃 요청(NS) 멀티캐스트`);
      neighbourExchange(t, net, ctx, ctx.arp);
    }
    dec.push(aclT || (FAIL_TEXT[r.fail]?.(r, v6) || `전달 실패 (${r.fail})`));
    result = 'drop';
  }
  const cur = ctx.cur;
  if (cur.at.dev === at.id && t.events[t.events.length - 1] === cur) {
    cur.decisions.push(...dec);
    cur.result = result;
  } else {
    t.add(mkEv(ctx, ctx.proto, { time: t.time, at: { dev: at.id, if: null }, decisions: dec, result, info: cur.info }));
  }
}

// route text when the flow ended before the hop hook ran (ACL out, NAT, ARP failure)
function fallbackRoute(at, r, ctx, v6) {
  const p = r.pkt || ctx.prev;
  if (ctx.arp && ctx.arp.dev === at) {
    const route = at.isHost || v6 ? null : lookup(at, p.dst, ribFor(at, r.vrf || ''));
    return routeText(at, { iface: ctx.arp.iface, nh: ctx.arp.nh, route }, p, v6);
  }
  if (at.isHost || v6) return null;
  const rt = lookup(at, p.dst, ribFor(at, r.vrf || ''));
  const i = rt?.nh?.[0] && at.iface(rt.nh[0].ifname);
  return i ? routeText(at, { iface: i, nh: rt.code === 'C' || rt.nh[0].ip == null ? p.dst : rt.nh[0].ip, route: rt }, p, v6) : null;
}

// ---------------------------------------------------------------- DHCP ----
// Host / router DHCP client: DISCOVER, OFFER, REQUEST, ACK around the real allocation
// (relay traffic to a remote server is recorded by sendPacket and kept in between).
export function traceDhcp(net, d, iface, acquire) {
  const t = net.tracer;
  if (!t || t.muted || !iface) return acquire(net, d, iface);
  const mark = t.events.length, t0 = t.time;
  const b = acquire(net, d, iface);
  try { dhcpEvents(t, net, d, iface, b, mark, t0); } catch { /* tracing never breaks the control plane */ }
  t.emit();
  return b;
}

function dhcpEvents(t, net, d, iface, b, mark, t0) {
  const relay = t.events.splice(mark);
  const relaySpan = t.time - t0;
  t.time = t0;
  const ctx = { flow: ++t.flows, proto: 'DHCP' };
  const dom = floodFrom(net, d, iface);
  const ttl = d.isHost ? 128 : 255;
  const msg = (name, src, dst, sp, dp, extra) => [
    { layer: 'L3', name: 'IPv4', src, dst, ttl, proto: 'udp', text: `출발 ${src} · 목적지 ${dst} · TTL ${ttl} · 프로토콜 UDP` },
    { layer: 'L4', name: 'UDP', sport: sp, dport: dp, text: `출발 포트 ${sp} · 목적지 포트 ${dp}` },
    { layer: 'L7', name: 'DHCP', text: `DHCP ${name}${extra ? ` · ${extra}` : ''}` }];
  let resp = null, relayIp = null;
  if (b) {
    resp = dom.find((e) => !e.dev.isHost && e.dev.id === b.serverDev && addrOf(e.dev, e.iface)?.addr === b.server)
      || dom.find((e) => e.dev.isHost && e.dev.host.ip === b.server)
      || dom.find((e) => !e.dev.isHost && (e.iface.helpers || []).includes(b.server));
    if (resp && (resp.iface.helpers || []).includes(b.server) && resp.dev.id !== b.serverDev) relayIp = addrOf(resp.dev, resp.iface)?.addr;
  }
  let lastEnds = null;
  const bcast = (name, extra) => {
    t.add(mkEv(ctx, 'DHCP', { time: ++t.time, at: { dev: d.id, if: iface.name }, decisions: [name === 'DISCOVER' ? 'DHCP DISCOVER 브로드캐스트 (주소 요청)' : `DHCP REQUEST 브로드캐스트 (${extra})`], result: 'create', info: `DHCP ${name}`,
      out: [eth(iface.mac, BCAST, null, 'IPv4'), ...msg(name, '0.0.0.0', '255.255.255.255', 68, 67, extra)] }));
    lastEnds = flood(t, net, ctx, {
      from: [d, iface], proto: 'DHCP', info: `DHCP ${name}`,
      frame: (tag) => [eth(iface.mac, BCAST, tag, 'IPv4'), ...msg(name, '0.0.0.0', '255.255.255.255', 68, 67, extra)],
      endpoint: (e) => {
        // no server answered: a relay still sends the DISCOVER on to its helper addresses
        const helpers = !b && name === 'DISCOVER' && !e.dev.isHost ? e.iface.helpers || [] : [];
        const gi = helpers.length ? addrOf(e.dev, e.iface)?.addr : null;
        if (gi != null) return { text: `ip helper-address ${helpers.map(fmtIPv4).join(', ')} → 서버로 유니캐스트 중계 (giaddr ${fmtIPv4(gi)})`, result: 'forward' };
        if (e !== resp) return { text: 'DHCP 서버가 아님 → 버림', result: 'drop' };
        if (relayIp != null) return { text: name === 'DISCOVER' ? `ip helper-address ${fmtIPv4(b.server)} → 서버로 유니캐스트 중계 (giaddr ${fmtIPv4(relayIp)})` : '중계 → 서버 확인', result: 'forward' };
        return { text: name === 'DISCOVER' ? `DHCP 서버: ${b.pool ? `풀 ${b.pool}에서 ` : ''}${fmtIPv4(b.ip)} 제안 (OFFER)` : `요청 확인 → ${fmtIPv4(b.ip)} 할당 (ACK)`, result: 'forward' };
      },
    });
  };
  const reply = (name, extra, clientText) => {
    const back = floodFrom(net, resp.dev, resp.iface).find((e) => e.dev === d && e.iface === iface);
    if (!back) return;
    const src = fmtIPv4(relayIp ?? b.server);
    const rest = msg(name, src, fmtIPv4(b.ip), 67, 68, extra);
    const at = lastEnds?.get(resp);
    if (at) at.out = [eth(resp.iface.mac, iface.mac, crossings(back.path)[0]?.a.tag, 'IPv4'), ...rest];
    const end = unicastFrames(t, net, ctx, { path: back.path, srcMac: resp.iface.mac, dstMac: iface.mac, type: 'IPv4', rest, info: `DHCP ${name}`, known: () => true, endDev: d, endIf: iface });
    if (end) { end.at.if = iface.name; end.decisions.push(clientText); end.result = 'deliver'; }
  };
  bcast('DISCOVER');
  // relay legs recorded during the allocation follow the DISCOVER
  const shift = t.time - t0;
  for (const e of relay) { e.time += shift; t.events.push(e); }
  t.time += relaySpan;
  if (b && resp) {
    reply('OFFER', `제안 주소 ${fmtIPv4(b.ip)}`, `OFFER 수신 → ${fmtIPv4(b.ip)}을 요청`);
    bcast('REQUEST', `요청 주소 ${fmtIPv4(b.ip)}`);
    reply('ACK', `${fmtIPv4(b.ip)}/${b.prefix}`, `DHCP ACK 수신 → IP ${fmtIPv4(b.ip)}/${b.prefix}${b.gw != null ? `, 기본 게이트웨이 ${fmtIPv4(b.gw)}` : ''}${b.dns != null ? `, DNS ${fmtIPv4(b.dns)}` : ''} 설정`);
  } else {
    t.add(mkEv(ctx, 'DHCP', { time: ++t.time, at: { dev: d.id, if: iface.name }, decisions: [d.isHost ? 'DHCP 서버 응답 없음 → 자동 사설 주소(APIPA, 169.254.0.0/16) 사용' : 'DHCP 서버 응답 없음'], result: 'drop', info: 'DHCP 응답 없음' }));
  }
  for (let k = mark; k < t.events.length; k++) t.events[k].seq = k + 1;
}
