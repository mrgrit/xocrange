// [asa] ASA 9.x data path for packets that enter an ASA interface (clean room, from the ASA configuration
// guides and the packet-tracer phase names):
//   1. connection table: a packet of a known flow (either direction) is rewritten as the flow was built,
//   2. UN-NAT: dynamic xlates (stateless ICMP replies), then static NAT rules seen from the mapped side and the
//      destination part of twice NAT, so that the route and the access list see the REAL destination
//      (since 8.3 access lists name real, untranslated addresses),
//   3. traffic to the ASA itself: only the interface the packet arrived on answers ("you cannot ping the far
//      interface"); management (ssh / telnet / http / icmp) is decided by its own lists, not by access-groups,
//   4. route lookup -> egress nameif,
//   5. access rules: an access-group on the ingress interface (or the global one) decides; without one, traffic
//      from a higher to a lower security level passes, equal levels need same-security-traffic, lower to higher
//      is dropped; an outbound access-group is checked too,
//   6. NAT of the source (object NAT and twice NAT, static / dynamic / PAT),
//   7. a connection is built for TCP and UDP (and for ICMP only with "inspect icmp"), so the return traffic
//      passes without an access rule. TCP packets that are not SYN need a connection.
// The ASA does not decrement the TTL and drops silently (no ICMP unreachable), as a real ASA does by default.
import { fmtIPv4, networkOf } from '../util/ip.js';
import { addrOf, allAddrs, l3Ifaces } from '../engine/l3.js';
import { endpointUp } from '../engine/l2.js';
import {
  asaCfg, asaRt, natRules, inRanges, mapRanges, rangeSize, aclEval, inspects, secOf, ifByNameif, mgmtAllowed,
  icmpTypeNum, fmtObjectNat, fmtTwiceNat, fmtAce, ICMP_TYPES,
} from './model.js';

const ip = fmtIPv4;
const ICMP_ERR = new Set(['unreachable', 'time-exceeded']);
const tuple = (p) => ({ proto: p.proto, src: p.src, dst: p.dst, sport: p.sport ?? 0, dport: p.dport ?? 0, id: p.id ?? 0 });
const rev = (t) => ({ proto: t.proto, src: t.dst, dst: t.src, sport: t.dport, dport: t.sport, id: t.id });
function same(t, p) {
  if (t.proto !== p.proto || t.src !== p.src || t.dst !== p.dst) return false;
  return p.proto === 'icmp' ? t.id === (p.id ?? 0) : t.sport === (p.sport ?? 0) && t.dport === (p.dport ?? 0);
}
function rewrite(p, t) {
  const o = { ...p, src: t.src, dst: t.dst };
  if (p.proto === 'icmp') o.id = t.id; else { o.sport = t.sport; o.dport = t.dport; }
  return o;
}
const portOf = (p) => (p.proto === 'icmp' ? p.id ?? 0 : p.proto === 'tcp' || p.proto === 'udp' ? p.dport ?? 0 : 0);
const sportOf = (p) => (p.proto === 'icmp' ? p.id ?? 0 : p.proto === 'tcp' || p.proto === 'udp' ? p.sport ?? 0 : 0);
const PROTO_UP = { tcp: 'TCP', udp: 'UDP', icmp: 'ICMP' };

function ifAddr(d, nameif) {
  const i = ifByNameif(d, nameif);
  return i ? addrOf(d, i)?.addr ?? null : null;
}
const ifOk = (rIf, name) => rIf === 'any' || rIf === name;

// ---------------------------------------------------------------- logging ----
function log(net, d, ctx, msg) {
  if (ctx.dry) return;
  if (!d.cfg.mgmt?.logging.on) return; // "logging enable" turns the ASA's syslog on
  net.log(d, msg);
}
function asp(d, ctx, key) {
  if (ctx.dry) return;
  const a = asaRt(d).asp;
  a[key] = (a[key] || 0) + 1;
}

// ---------------------------------------------------------------- packet-tracer phases ----
function phase(ctx, type, subtype, result, config = [], info = []) {
  if (!ctx.phases) return;
  ctx.phases.push({ type, subtype, result, config, info });
}
function ruleConfig(r) {
  if (r.obj) return [`object network ${r.obj}`, ` ${fmtObjectNat(r.ref)}`];
  return [fmtTwiceNat(r.ref)];
}

// ---------------------------------------------------------------- NAT helpers ----
function mappedRanges(d, r, side) { // side: 'src' | 'dst'
  const m = side === 'src' ? r.mappedSrc : r.dst.mapped;
  if (m === 'interface') {
    const a = ifAddr(d, side === 'src' ? r.mappedIf : r.realIf);
    return a == null ? [] : [{ a, b: a }];
  }
  return m;
}

// static rule seen from the mapped side: packet arriving on the mapped interface for a mapped address
function reverseMatch(d, r, inName, p) {
  if (r.kind !== 'static' || r.unidirectional) return null;
  if (!ifOk(r.mappedIf, inName)) return null;
  const ms = r.mappedSrc === null ? null : mappedRanges(d, r, 'src');
  if (ms !== null && !inRanges(ms, p.dst)) return null;
  if (r.svc && (r.svc.proto !== p.proto || p.dport !== r.svc.mappedPort)) return null;
  if (r.mappedSrc === 'interface' && !r.svc && !r.twice) return null; // a static rule to the interface address needs a service
  if (r.dst && !inRanges(r.dst.real, p.src)) return null;
  const out = { ...p };
  if (ms !== null && r.realSrc) out.dst = mapRanges(ms, r.realSrc, p.dst) ?? p.dst;
  if (r.svc) out.dport = r.svc.realPort;
  if (r.dst) { const dm = mappedRanges(d, r, 'dst'); out.src = mapRanges(r.dst.real, dm, p.src) ?? p.src; }
  return out;
}

// destination part of twice NAT, seen from the real side
function forwardDstMatch(d, r, inName, p) {
  if (!r.dst || !ifOk(r.realIf, inName)) return null;
  if (r.realSrc && !inRanges(r.realSrc, p.src)) return null;
  const dm = mappedRanges(d, r, 'dst');
  if (!inRanges(dm, p.dst)) return null;
  return { ...p, dst: mapRanges(dm, r.dst.real, p.dst) ?? p.dst };
}

function forwardSrcMatch(r, inName, outName, p) {
  if (r.dst) return false;
  if (!ifOk(r.realIf, inName) || !ifOk(r.mappedIf, outName)) return false;
  if (r.realSrc && !inRanges(r.realSrc, p.src)) return false;
  if (r.svc && (r.svc.proto !== p.proto || p.sport !== r.svc.realPort)) return false;
  return true;
}

// source translation by a rule: {src, sport|id, xlate} | {fail}
function translateSrc(d, r, inName, outName, p, ctx) {
  const st = asaRt(d);
  const outIfName = r.mappedIf === 'any' ? outName : r.mappedIf;
  const ifIp = () => ifAddr(d, outIfName);
  if (r.kind === 'static') {
    const ms = r.mappedSrc === 'interface' ? (ifIp() == null ? [] : [{ a: ifIp(), b: ifIp() }]) : r.mappedSrc;
    const src = r.realSrc && ms ? mapRanges(r.realSrc, ms, p.src) : p.src;
    if (src == null) return { fail: 'nat' };
    const port = r.svc ? r.svc.mappedPort : sportOf(p);
    return { src, port, kind: 'static' };
  }
  // dynamic: PAT to one address (interface or a host), or a pool of addresses (with optional interface PAT fallback)
  let pool = r.mappedSrc === 'interface' ? null : r.mappedSrc;
  const proto = p.proto;
  const realPort = sportOf(p);
  const pat = (mapped) => {
    const ex = st.xlates.find((x) => x.type === 'pat' && x.proto === proto && x.real === p.src && x.realPort === realPort && x.mappedIf === outIfName);
    if (ex) return { src: ex.mapped, port: ex.mappedPort, kind: 'pat', x: ex };
    const busy = (port) => st.xlates.some((x) => x.type === 'pat' && x.proto === proto && x.mapped === mapped && x.mappedPort === port);
    let port = realPort || 1;
    while (busy(port)) port = port < 1024 ? (port + 1 >= 1024 ? 1024 : port + 1) : port + 1;
    const x = { type: 'pat', proto, real: p.src, realPort, mapped, mappedPort: port, realIf: inName, mappedIf: outIfName, rule: r, t: Date.now(), twice: !!r.twice };
    if (!ctx.dry) { st.xlates.push(x); trimXlates(st); log(ctx.net, d, ctx, `%ASA-6-305011: Built dynamic ${PROTO_UP[proto] || proto.toUpperCase()} translation from ${inName}:${ip(p.src)}/${realPort} to ${outIfName}:${ip(mapped)}/${port}`); }
    return { src: mapped, port, kind: 'pat', x };
  };
  if (!pool) { const a = ifIp(); return a == null ? { fail: 'nat' } : pat(a); }
  if (rangeSize(pool) === 1) return pat(pool[0].a);
  // dynamic NAT: one mapped address per real host
  const ex = st.xlates.find((x) => x.type === 'dyn' && x.real === p.src && x.mappedIf === outIfName);
  if (ex) return { src: ex.mapped, port: realPort, kind: 'dyn', x: ex };
  const used = new Set(st.xlates.filter((x) => x.type === 'dyn' && x.mappedIf === outIfName).map((x) => x.mapped));
  for (const rg of pool) {
    for (let a = rg.a; a <= rg.b; a++) {
      if (used.has(a)) continue;
      const x = { type: 'dyn', proto: null, real: p.src, realPort: null, mapped: a, mappedPort: null, realIf: inName, mappedIf: outIfName, rule: r, t: Date.now(), twice: !!r.twice };
      if (!ctx.dry) { st.xlates.push(x); trimXlates(st); log(ctx.net, d, ctx, `%ASA-6-305009: Built dynamic translation from ${inName}:${ip(p.src)} to ${outIfName}:${ip(a)}`); }
      return { src: a, port: realPort, kind: 'dyn', x };
    }
  }
  if (r.ifFallback) { const a = ifIp(); if (a != null) return pat(a); }
  return { fail: 'nat' };
}

function trimXlates(st) { if (st.xlates.length > 512) st.xlates.splice(0, st.xlates.length - 512); }

// dynamic xlate seen from the mapped side (return traffic without a connection, e.g. ICMP without inspection)
function xlateBack(d, inName, p) {
  const st = asaRt(d);
  const port = portOf(p);
  for (const x of st.xlates) {
    if (x.mappedIf !== inName || x.mapped !== p.dst) continue;
    if (x.type === 'pat') {
      if (x.proto !== p.proto || x.mappedPort !== port) continue;
      const o = { ...p, dst: x.real };
      if (p.proto === 'icmp') o.id = x.realPort; else o.dport = x.realPort;
      return { pkt: o, x };
    }
    if (x.type === 'dyn') return { pkt: { ...p, dst: x.real }, x };
  }
  return null;
}

// ---------------------------------------------------------------- conns ----
function connFor(d, inName, p) {
  const st = d.rt.asa;
  if (!st) return null;
  for (const c of st.conns) {
    if (c.inIf === inName && same(c.pre, p)) return { c, fwd: true };
    if (c.outIf === inName && same(rev(c.post), p)) return { c, fwd: false };
  }
  return null;
}
// ICMP error about a known flow, addressed to its (mapped) initiator
function connForIcmpError(d, inName, p) {
  const st = d.rt.asa;
  if (!st || p.proto !== 'icmp' || !ICMP_ERR.has(p.icmpType)) return null;
  for (let k = st.conns.length - 1; k >= 0; k--) {
    const c = st.conns[k];
    if (c.outIf === inName && c.post.src === p.dst) return c;
  }
  return null;
}

function connDesc(c) {
  const port = (x) => (c.proto === 'icmp' ? '' : `/${x}`);
  return { a: `${c.initIf}:${ip(c.real.src)}${port(c.real.sport)} (${ip(c.pre.src)}${port(c.pre.sport)})`, b: `${c.respIf}:${ip(c.real.dst)}${port(c.real.dport)} (${ip(c.pre.dst)}${port(c.pre.dport)})` };
}

function buildConn(net, d, ctx, inIf, outIf, pre, real, post) {
  const st = asaRt(d);
  const c = {
    id: st.seq++, proto: pre.proto, inIf: inIf.nameif, outIf: outIf.nameif, initIf: inIf.nameif, respIf: outIf.nameif,
    pre: tuple(pre), real: tuple(real), post: tuple(post), outbound: secOf(inIf) > secOf(outIf), bytes: 0, t: Date.now(), last: Date.now(),
  };
  if (ctx.dry) return c;
  st.conns.push(c);
  if (st.conns.length > 512) teardown(net, d, st.conns.shift(), 'Conn-timeout');
  const dir = c.outbound ? 'outbound' : 'inbound';
  if (c.proto === 'tcp' || c.proto === 'udp') {
    const msg = c.proto === 'tcp' ? '302013' : '302015';
    // "for <outside side> to <inside side>": the lower-security end is named first
    const lo = c.outbound ? `${c.respIf}:${ip(c.real.dst)}/${c.real.dport} (${ip(c.post.dst)}/${c.post.dport})` : `${c.initIf}:${ip(c.real.src)}/${c.real.sport} (${ip(c.pre.src)}/${c.pre.sport})`;
    const hi = c.outbound ? `${c.initIf}:${ip(c.real.src)}/${c.real.sport} (${ip(c.post.src)}/${c.post.sport})` : `${c.respIf}:${ip(c.real.dst)}/${c.real.dport} (${ip(c.pre.dst)}/${c.pre.dport})`;
    log(net, d, ctx, `%ASA-6-${msg}: Built ${dir} ${PROTO_UP[c.proto]} connection ${c.id} for ${lo} to ${hi}`);
  } else if (c.proto === 'icmp') {
    log(net, d, ctx, `%ASA-6-302020: Built ${dir} ICMP connection for faddr ${ip(c.real.dst)}/0 gaddr ${ip(c.post.src)}/${c.post.id} laddr ${ip(c.real.src)}/${c.pre.id}`);
  }
  return c;
}

export function teardown(net, d, c, reason = 'Flow closed by inspection') {
  if (!c || !d.cfg.mgmt?.logging.on) return;
  const dur = '0:00:00';
  if (c.proto === 'tcp' || c.proto === 'udp') {
    const msg = c.proto === 'tcp' ? '302014' : '302016';
    net.log(d, `%ASA-6-${msg}: Teardown ${PROTO_UP[c.proto]} connection ${c.id} for ${c.respIf}:${ip(c.real.dst)}/${c.real.dport} to ${c.initIf}:${ip(c.real.src)}/${c.real.sport} duration ${dur} bytes ${c.bytes}${c.proto === 'tcp' ? ` ${reason}` : ''}`);
  } else if (c.proto === 'icmp') net.log(d, `%ASA-6-302021: Teardown ICMP connection for faddr ${ip(c.real.dst)}/0 gaddr ${ip(c.post.src)}/${c.post.id} laddr ${ip(c.real.src)}/${c.pre.id}`);
}

export function clearConns(net, d, filter = () => true) {
  const st = d.rt.asa;
  if (!st) return 0;
  const gone = st.conns.filter(filter);
  st.conns = st.conns.filter((c) => !filter(c));
  for (const c of gone) teardown(net, d, c, 'Flow closed by administrator');
  return gone.length;
}

// ---------------------------------------------------------------- deny messages ----
function denyMsg(p, inName, outName, aclName) {
  const pr = p.proto === 'icmp' ? 'icmp' : String(p.proto);
  const s = p.proto === 'icmp' ? `${inName}:${ip(p.src)}` : `${inName}:${ip(p.src)}/${p.sport ?? 0}`;
  const t = p.proto === 'icmp' ? `${outName}:${ip(p.dst)}` : `${outName}:${ip(p.dst)}/${p.dport ?? 0}`;
  const extra = p.proto === 'icmp' ? ` (type ${icmpTypeNum(p)}, code 0)` : '';
  if (aclName) return `%ASA-4-106023: Deny ${pr} src ${s} dst ${t}${extra} by access-group "${aclName}" [0x0, 0x0]`;
  if (p.proto === 'tcp') return `%ASA-2-106001: Inbound TCP connection denied from ${ip(p.src)}/${p.sport ?? 0} to ${ip(p.dst)}/${p.dport ?? 0} flags SYN  on interface ${inName}`;
  if (p.proto === 'udp') return `%ASA-2-106006: Deny inbound UDP from ${ip(p.src)}/${p.sport ?? 0} to ${ip(p.dst)}/${p.dport ?? 0} on interface ${inName}`;
  return `%ASA-3-106014: Deny inbound ${pr} src ${s} dst ${t}${extra}`;
}

// ---------------------------------------------------------------- access rules ----
// {ok, why, phaseCfg}
function accessCheck(net, d, ctx, inIf, outIf, R) {
  const A = asaCfg(d);
  const inName = inIf.nameif, outName = outIf.nameif;
  const count = !ctx.dry;
  const ifAcl = A.groupsIn[inName] && A.acls[A.groupsIn[inName]] ? A.groupsIn[inName] : null;
  const glAcl = A.groupGlobal && A.acls[A.groupGlobal] ? A.groupGlobal : null;
  const decide = (name, res, scope) => {
    const cfg = [scope === 'global' ? `access-group ${name} global` : `access-group ${name} ${scope} interface ${scope === 'out' ? outName : inName}`];
    if (res.entry) cfg.push(`access-list ${name} extended ${fmtAce(res.entry)}`);
    else cfg.push('Implicit Rule');
    return cfg;
  };
  if (ifAcl || glAcl) {
    let res = ifAcl ? aclEval(d, ifAcl, R, count) : null;
    let name = ifAcl, scope = 'in';
    if ((!res || res.implicit) && glAcl) { res = aclEval(d, glAcl, R, count); name = glAcl; scope = 'global'; }
    if (res.action !== 'permit') {
      asp(d, ctx, 'acl-drop');
      log(net, d, ctx, denyMsg(R, inName, outName, name));
      phase(ctx, 'ACCESS-LIST', res.implicit ? '' : 'log', 'DROP', decide(name, res, scope));
      return { ok: false, why: `access-group ${name}: ${res.implicit ? 'implicit deny' : `line ${res.line} deny`}`, drop: 'acl' };
    }
    phase(ctx, 'ACCESS-LIST', 'log', 'ALLOW', decide(name, res, scope));
  } else {
    const si = secOf(inIf), so = secOf(outIf);
    const okSame = inIf === outIf ? A.sameIntra : A.sameInter;
    if (si < so || (si === so && !okSame)) {
      asp(d, ctx, 'acl-drop');
      log(net, d, ctx, denyMsg(R, inName, outName, null));
      phase(ctx, 'ACCESS-LIST', '', 'DROP', ['Implicit Rule']);
      return { ok: false, why: si === so ? `same security level ${si} (same-security-traffic not permitted)` : `security level ${si} -> ${so} without an access rule`, drop: 'acl' };
    }
    phase(ctx, 'ACCESS-LIST', '', 'ALLOW', ['Implicit Rule']);
  }
  const outAcl = A.groupsOut[outName] && A.acls[A.groupsOut[outName]] ? A.groupsOut[outName] : null;
  if (outAcl) {
    const res = aclEval(d, outAcl, R, count);
    if (res.action !== 'permit') {
      asp(d, ctx, 'acl-drop');
      log(net, d, ctx, denyMsg(R, inName, outName, outAcl));
      phase(ctx, 'ACCESS-LIST', 'log', 'DROP', decide(outAcl, res, 'out'));
      return { ok: false, why: `access-group ${outAcl} out: ${res.implicit ? 'implicit deny' : `line ${res.line} deny`}`, drop: 'acl' };
    }
    phase(ctx, 'ACCESS-LIST', 'log', 'ALLOW', decide(outAcl, res, 'out'));
  }
  return { ok: true };
}

// ---------------------------------------------------------------- to the box ----
function toBox(d, inIf, p, ctx) {
  const A = asaCfg(d);
  if (p.proto === 'icmp' && (p.icmpType === 'echo' || !p.icmpType)) {
    const rules = A.icmp.filter((r) => r.nameif === inIf.nameif);
    if (rules.length) {
      const hit = rules.find((r) => networkOf(p.src, r.len) === r.net && (!r.type || ICMP_TYPES[r.type] === icmpTypeNum(p)));
      if (!hit || hit.action === 'deny') { asp(d, ctx, 'acl-drop'); return { fail: true, why: `icmp ${hit ? 'deny' : 'implicit deny'} on ${inIf.nameif}` }; }
    }
  }
  return null;
}

// ---------------------------------------------------------------- main ----
// route(dst) -> {iface, nh} | {local} | {fail}. Returns {local: iface} | {pkt, eg} | {fail, why, drop}
export function asaPacket(net, d, inIf, p, route, opts = {}) {
  const ctx = { net, dry: !!opts.dry, phases: opts.phases || null };
  const inName = inIf?.nameif;
  const drop = (why, kind = 'drop') => ({ fail: true, why, drop: kind });
  if (!inName) return drop('interface has no nameif', 'ifc');
  // 1. existing connection
  const cf = connFor(d, inName, p);
  if (cf) {
    const { c, fwd } = cf;
    const np = rewrite(p, fwd ? c.post : rev(c.pre));
    const eg = route(np.dst);
    phase(ctx, 'FLOW-LOOKUP', '', 'ALLOW', [], [`Found flow with id ${c.id}, using existing flow`]);
    if (!eg.iface) return drop('no route for an existing flow', 'no-route');
    if (!ctx.dry) { c.last = Date.now(); c.bytes += p.size ?? 64; }
    return { pkt: np, eg, conn: c };
  }
  if (p.proto === 'tcp' && p.ack) {
    asp(d, ctx, 'tcp-not-syn');
    log(net, d, ctx, `%ASA-6-106015: Deny TCP (no connection) from ${ip(p.src)}/${p.sport ?? 0} to ${ip(p.dst)}/${p.dport ?? 0} flags SYN ACK  on interface ${inName}`);
    return drop('TCP packet without a connection (not SYN)', 'tcp-not-syn');
  }
  // 2. UN-NAT
  let real = { ...p }; // packet with real addresses (what access lists and routing see)
  let unRule = null, fwdDstRule = null, xl = null, related = null;
  related = connForIcmpError(d, inName, p);
  if (related) {
    real = { ...p, dst: related.pre.src };
    phase(ctx, 'UN-NAT', 'dynamic', 'ALLOW', [], [`ICMP error for flow ${related.id}`]);
  } else {
    const xb = xlateBack(d, inName, p);
    if (xb) {
      xl = xb.x; real = xb.pkt;
      phase(ctx, 'UN-NAT', 'dynamic', 'ALLOW', [], [`Untranslate ${ip(p.dst)}/${portOf(p)} to ${ip(real.dst)}/${portOf(real)}`]);
    } else {
      for (const r of natRules(d)) {
        const rv = reverseMatch(d, r, inName, p);
        if (rv) { unRule = r; real = rv; break; }
        const fw = forwardDstMatch(d, r, inName, p);
        if (fw) { fwdDstRule = r; real = fw; break; }
      }
      const r = unRule || fwdDstRule;
      if (r) {
        if (!ctx.dry) r.ref.hits ||= { tr: 0, un: 0 };
        phase(ctx, 'UN-NAT', 'static', 'ALLOW', ruleConfig(r), [`NAT divert to egress interface ${unRule ? (r.realIf === 'any' ? '' : r.realIf) : r.mappedIf}`, `Untranslate ${ip(p.dst)}/${portOf(p)} to ${ip(real.dst)}/${portOf(real)}`]);
      }
    }
  }
  // 3. to the ASA itself
  if (!unRule && !fwdDstRule && !xl && !related) {
    const own = l3Ifaces(d).find((i) => endpointUp(i) && allAddrs(d, i).some((a) => a.addr === p.dst));
    if (own) {
      if (own !== inIf) {
        asp(d, ctx, 'no-route');
        phase(ctx, 'ROUTE-LOOKUP', 'Resolve Egress Interface', 'DROP', [], [`${ip(p.dst)} belongs to interface ${own.nameif}, not to ${inName}`]);
        return drop(`${ip(p.dst)} is the address of ${own.nameif}, not of ${inName} (the far interface does not answer)`, 'no-route');
      }
      phase(ctx, 'ROUTE-LOOKUP', 'Resolve Egress Interface', 'ALLOW', [], [`in   ${ip(p.dst)} 255.255.255.255 identity`]);
      const tb = toBox(d, inIf, p, ctx);
      if (tb) { phase(ctx, 'ACCESS-LIST', '', 'DROP', ['Implicit Rule']); return drop(tb.why, 'acl'); }
      phase(ctx, 'ACCESS-LIST', '', 'ALLOW', ['Implicit Rule'], ['to-the-box traffic is decided by the management access lists']);
      return { local: inIf };
    }
  }
  // 4. route
  const eg = route(real.dst);
  if (!eg || eg.local) { asp(d, ctx, 'no-route'); phase(ctx, 'ROUTE-LOOKUP', 'Resolve Egress Interface', 'DROP', [], ['no route to host']); return drop('destination is the ASA itself on another interface', 'no-route'); }
  if (eg.fail || !eg.iface?.nameif) {
    asp(d, ctx, 'no-route');
    log(net, d, ctx, `%ASA-6-110003: Routing failed to locate next hop for ${p.proto} from ${inName}:${ip(p.src)}/${sportOf(p)} to ${inName}:${ip(real.dst)}/${portOf(real)}`);
    phase(ctx, 'ROUTE-LOOKUP', 'Resolve Egress Interface', 'DROP', [], ['no route to host']);
    return drop(`no route to ${ip(real.dst)}`, 'no-route');
  }
  const outIf = eg.iface;
  const outName = outIf.nameif;
  phase(ctx, 'ROUTE-LOOKUP', 'Resolve Egress Interface', 'ALLOW', [], [`found next-hop ${ip(eg.nh)} using egress ifc  ${outName}`]);
  if (outIf === inIf && !asaCfg(d).sameIntra) {
    asp(d, ctx, 'acl-drop');
    phase(ctx, 'ACCESS-LIST', '', 'DROP', ['Implicit Rule'], ['same-security-traffic permit intra-interface is not configured']);
    return drop(`traffic would leave the interface it came in on (${inName}); same-security-traffic permit intra-interface is not configured`, 'acl');
  }
  if (inIf.managementOnly || outIf.managementOnly) {
    asp(d, ctx, 'mgmt-only');
    phase(ctx, 'ACCESS-LIST', '', 'DROP', ['Implicit Rule'], ['management-only interface: through traffic is not allowed']);
    return drop(`${inIf.managementOnly ? inName : outName} is management-only (no through traffic)`, 'acl');
  }
  // 5. access rules on real addresses (ICMP errors and stateless replies are subject to them too, unless inspected)
  const icmpErrInspected = related && inspects(d, inName).has('icmp error');
  if (!icmpErrInspected) {
    const ac = accessCheck(net, d, ctx, inIf, outIf, real);
    if (!ac.ok) return drop(ac.why, ac.drop);
  }
  // 6. NAT of the source (the forward direction of a rule; a flow that matched a static rule from the
  //    mapped side keeps its source)
  let out = { ...real };
  if (unRule) {
    out = { ...real };
  } else if (related || xl) {
    out = real;
  } else {
    const rule = fwdDstRule || natRules(d).find((r) => forwardSrcMatch(r, inName, outName, p));
    if (rule) {
      const t = translateSrc(d, rule, inName, outName, p, ctx);
      if (t.fail) {
        asp(d, ctx, 'nat-xlate-failed');
        phase(ctx, 'NAT', '', 'DROP', ruleConfig(rule), ['NAT failed: no mapped address available']);
        log(net, d, ctx, `%ASA-3-305006: regular translation creation failed for ${p.proto} src ${inName}:${ip(p.src)} dst ${outName}:${ip(real.dst)}`);
        return drop('NAT failed (no mapped address)', 'nat-xlate-failed');
      }
      out.src = t.src;
      if (p.proto === 'icmp') out.id = t.port; else if (p.proto === 'tcp' || p.proto === 'udp') out.sport = t.port;
      if (!ctx.dry) { rule.ref.hits ||= { tr: 0, un: 0 }; rule.ref.hits.tr++; }
      const kind = t.kind === 'static' ? 'Static' : 'Dynamic';
      phase(ctx, 'NAT', '', 'ALLOW', ruleConfig(rule), [`${kind} translate ${ip(p.src)}/${sportOf(p)} to ${ip(out.src)}/${sportOf(out)}`]);
    }
  }
  if (unRule && !ctx.dry) { unRule.ref.hits ||= { tr: 0, un: 0 }; unRule.ref.hits.un++; }
  if (xl && !ctx.dry) { xl.t = Date.now(); }
  // 7. connection
  const ins = inspects(d, inName);
  if (p.proto === 'icmp' && ins.has('icmp') && (p.icmpType === 'echo' || !p.icmpType)) phase(ctx, 'INSPECT', 'np-inspect', 'ALLOW', ['class-map inspection_default', ' match default-inspection-traffic', 'policy-map global_policy', ' class inspection_default', '  inspect icmp', 'service-policy global_policy global'], []);
  const stateful = p.proto === 'tcp' || p.proto === 'udp' || (p.proto === 'icmp' && ins.has('icmp') && (p.icmpType === 'echo' || !p.icmpType));
  let conn = null;
  if (stateful && !related && !xl) {
    conn = buildConn(net, d, ctx, inIf, outIf, p, real, out);
    phase(ctx, 'FLOW-CREATION', '', 'ALLOW', [], [`New flow created with id ${conn.id}, packet dispatched to next module`]);
  }
  return { pkt: out, eg, conn };
}

// ---------------------------------------------------------------- proxy ARP ----
// the ASA answers ARP on an interface for the mapped addresses of NAT rules whose mapped side is that interface
export function asaProxyArp(d, iface, addrIp) {
  if (!iface.nameif || !d.cfg.asa) return false;
  for (const r of natRules(d)) {
    if (r.noProxyArp || !ifOk(r.mappedIf, iface.nameif)) continue;
    const ms = r.mappedSrc === 'interface' || r.mappedSrc === null ? null : r.mappedSrc;
    if (ms && inRanges(ms, addrIp)) return true;
  }
  return false;
}

// ---------------------------------------------------------------- management services ----
// TCP to the ASA itself: ssh (22), telnet (23), ASDM / https (443). {ok, reason}
export function asaService(d, port, srcIp, ingress) {
  const A = asaCfg(d);
  const nameif = ingress?.nameif;
  if (!nameif) return { ok: false, reason: 'timeout' };
  if (port === 22) {
    if (!mgmtAllowed(A.ssh, srcIp, nameif)) return { ok: false, reason: 'timeout' }; // not on the ssh list: SYN dropped
    if (!d.cfg.cryptoKey) return { ok: false, reason: 'refused' };
    if (A.aaa.ssh !== 'LOCAL') return { ok: false, reason: 'refused' }; // 9.x: ssh needs "aaa authentication ssh console LOCAL"
    return { ok: true, asa: 'ssh' };
  }
  if (port === 23) {
    if (!mgmtAllowed(A.telnet, srcIp, nameif)) return { ok: false, reason: 'timeout' };
    // telnet is not allowed to the lowest-security interface (only through a VPN tunnel)
    const named = l3Ifaces(d).filter((i) => i.nameif && endpointUp(i));
    const low = Math.min(...named.map(secOf));
    if (named.length > 1 && secOf(ingress) === low) return { ok: false, reason: 'timeout' };
    if (A.aaa.telnet !== 'LOCAL' && !A.passwd) return { ok: false, reason: 'refused' };
    return { ok: true, asa: 'telnet' };
  }
  if (port === 443) {
    if (!A.httpServer || !mgmtAllowed(A.http, srcIp, nameif)) return { ok: false, reason: 'timeout' };
    return { ok: true, asa: 'https' };
  }
  return { ok: false, reason: 'refused' };
}

// ---------------------------------------------------------------- packet-tracer ----
// packet-tracer input <nameif> <proto> ... -> output text
export function packetTracer(net, d, nameif, pkt, routeFor, detailed = false) {
  const inIf = ifByNameif(d, nameif);
  if (!inIf) return `ERROR: interface name ${nameif} does not exist`;
  const phases = [];
  const up = endpointUp(inIf);
  let res;
  if (!up) res = { fail: true, why: 'input interface is down', drop: 'ifc-down' };
  else res = asaPacket(net, d, inIf, pkt, routeFor, { dry: true, phases });
  const L = [];
  phases.forEach((ph, k) => {
    L.push(`Phase: ${k + 1}`, `Type: ${ph.type}`, `Subtype: ${ph.subtype}`, `Result: ${ph.result}`, 'Config:', ...ph.config, 'Additional Information:', ...ph.info);
    if (detailed) L.push(` Forward Flow based lookup yields rule:`, `  in  id=${(0x7f00 + k).toString(16)}, priority=${k + 1}, domain=${ph.type.toLowerCase()}`);
    L.push('');
  });
  const outIf = res.eg?.iface || (res.local ? null : null);
  L.push('Result:', `input-interface: ${nameif}`, `input-status: ${up ? 'up' : 'down'}`, `input-line-status: ${up ? 'up' : 'down'}`);
  if (outIf) L.push(`output-interface: ${outIf.nameif}`, `output-status: up`, `output-line-status: up`);
  else if (res.local) L.push('output-interface: NP Identity Ifc');
  L.push(`Action: ${res.fail ? 'drop' : 'allow'}`);
  if (res.fail) {
    const reason = {
      acl: '(acl-drop) Flow is denied by configured rule',
      'no-route': `(no-route) No route to host`,
      'nat-xlate-failed': '(nat-xlate-failed) NAT failed',
      'tcp-not-syn': '(tcp-not-syn) First TCP packet not SYN',
      'ifc-down': '(ifc-down) Interface is down',
      ifc: '(ifc-classify) Virtual firewall classification failed',
    }[res.drop] || `(${res.drop}) ${res.why}`;
    L.push(`Drop-reason: ${reason}`);
  }
  return L.join('\n');
}

export function asaDrops(d) {
  return d.rt.asa?.asp || {};
}
