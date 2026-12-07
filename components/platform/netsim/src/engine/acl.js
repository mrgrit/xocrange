// Access lists and NAT.
import { parseIPv4, wcMatch, fmtIPv4, inSubnet } from '../util/ip.js';

export const PORTS = {
  ftp: 21, 'ftp-data': 20, ssh: 22, telnet: 23, smtp: 25, domain: 53, dns: 53, www: 80, http: 80, pop3: 110,
  bootps: 67, bootpc: 68, tftp: 69, ntp: 123, snmp: 161, https: 443, isakmp: 500, 'non500-isakmp': 4500, syslog: 514, bgp: 179, rip: 520, // [ipsec] non500-isakmp
};
export const PORT_NAMES = { 21: 'ftp', 20: 'ftp-data', 22: '22', 23: 'telnet', 25: 'smtp', 53: 'domain', 80: 'www', 110: 'pop3', 67: 'bootps', 68: 'bootpc', 69: 'tftp', 123: 'ntp', 161: 'snmp', 443: '443', 179: 'bgp', 500: 'isakmp', 4500: 'non500-isakmp' }; // [ipsec] isakmp names
const PROTOS = { ip: 'ip', icmp: 'icmp', tcp: 'tcp', udp: 'udp', ospf: 'ospf', eigrp: 'eigrp', gre: 'gre', esp: 'esp', ahp: 'ahp', pim: 'pim' };
const ICMP_TYPES = { echo: 'echo', 'echo-reply': 'echo-reply', unreachable: 'unreachable', 'time-exceeded': 'time-exceeded', 'host-unreachable': 'unreachable', 'port-unreachable': 'unreachable', 'ttl-exceeded': 'time-exceeded' };

// ---- parsing ----
function addrSpec(toks, i) {
  const t = toks[i]?.toLowerCase();
  if (t === 'any') return { spec: { any: true }, n: 1 };
  if (t === 'host') {
    const ip = parseIPv4(toks[i + 1]);
    if (ip == null) return null;
    return { spec: { ip, wc: 0 }, n: 2 };
  }
  const ip = parseIPv4(toks[i]);
  if (ip == null) return null;
  const wc = parseIPv4(toks[i + 1]);
  if (wc == null) return { spec: { ip, wc: 0 }, n: 1 }; // standard ACL shorthand "access-list 1 permit 1.1.1.1"
  return { spec: { ip: (ip & ~wc) >>> 0, wc }, n: 2 };
}

function portSpec(toks, i) {
  const op = toks[i]?.toLowerCase();
  if (!['eq', 'neq', 'gt', 'lt', 'range'].includes(op)) return { spec: null, n: 0 };
  const pv = (x) => (x == null ? null : /^\d+$/.test(x) ? Number(x) : PORTS[x.toLowerCase()] ?? null);
  if (op === 'range') {
    const a = pv(toks[i + 1]), b = pv(toks[i + 2]);
    if (a == null || b == null) return null;
    return { spec: { op, a, b }, n: 3 };
  }
  const ports = [];
  let k = i + 1;
  while (k < toks.length && pv(toks[k]) != null) { ports.push(pv(toks[k])); k++; if (op !== 'eq') break; }
  if (!ports.length) return null;
  return { spec: { op, ports }, n: k - i };
}

// Parses "permit|deny ..." tail. Returns entry or {error}
export function parseAclEntry(type, words) {
  const toks = words.filter(Boolean);
  const action = toks[0]?.toLowerCase();
  if (action === 'remark') return { remark: toks.slice(1).join(' ') };
  if (action !== 'permit' && action !== 'deny') return { error: 1 };
  if (type === 'standard') {
    // [labs-b] IOS shows a standard entry's host as the bare address, named or numbered
    const s = addrSpec(toks, 1);
    if (!s) return { error: 1 };
    const rest = toks.slice(1 + s.n);
    if (rest.length && rest[0].toLowerCase() !== 'log') return { error: 1 + s.n };
    return { action, src: s.spec, log: rest.length > 0 };
  }
  let i = 1;
  const proto = toks[i]?.toLowerCase();
  if (!PROTOS[proto] && !/^\d+$/.test(proto || '')) return { error: i };
  i++;
  const s = addrSpec(toks, i);
  if (!s) return { error: i };
  i += s.n;
  let sport = null, dport = null;
  if (proto === 'tcp' || proto === 'udp') { const p = portSpec(toks, i); if (!p) return { error: i }; sport = p.spec; i += p.n; }
  const dd = addrSpec(toks, i);
  if (!dd) return { error: i };
  i += dd.n;
  if (proto === 'tcp' || proto === 'udp') { const p = portSpec(toks, i); if (!p) return { error: i }; dport = p.spec; i += p.n; }
  let icmpType = null, established = false, log = false;
  while (i < toks.length) {
    const w = toks[i].toLowerCase();
    if (proto === 'icmp' && ICMP_TYPES[w] && !icmpType) icmpType = w;
    else if (w === 'established' && proto === 'tcp') established = true;
    else if (w === 'log' || w === 'log-input') log = true;
    else return { error: i };
    i++;
  }
  return { action, proto, src: s.spec, sport, dst: dd.spec, dport, icmpType, established, log };
}

// ---- formatting (show run / show access-lists) ----
// address/wildcard 0.0.0.0 255.255.255.255 means any (Cisco 23602) and is shown that way
const isAny = (a) => a.any || (a.wc >>> 0) === 0xffffffff;
function fmtAddr(a) {
  if (isAny(a)) return 'any';
  if (a.wc === 0) return `host ${fmtIPv4(a.ip)}`;
  return `${fmtIPv4(a.ip)} ${fmtIPv4(a.wc)}`;
}
function fmtPort(p) {
  if (!p) return '';
  const n = (x) => PORT_NAMES[x] || String(x);
  if (p.op === 'range') return ` range ${n(p.a)} ${n(p.b)}`;
  return ` ${p.op} ${p.ports.map(n).join(' ')}`;
}
export function fmtAclEntry(type, e) {
  if (e.remark != null) return `remark ${e.remark}`;
  if (type === 'standard') {
    // [labs-b] IOS shows a standard entry's host as the bare address, named or numbered
    const a = isAny(e.src) ? 'any' : e.src.wc === 0 ? fmtIPv4(e.src.ip) : `${fmtIPv4(e.src.ip)} ${fmtIPv4(e.src.wc)}`;
    return `${e.action} ${a}${e.log ? ' log' : ''}`;
  }
  return `${e.action} ${e.proto} ${fmtAddr(e.src)}${fmtPort(e.sport)} ${fmtAddr(e.dst)}${fmtPort(e.dport)}${e.icmpType ? ' ' + e.icmpType : ''}${e.established ? ' established' : ''}${e.log ? ' log' : ''}`;
}

// ---- evaluation ----
function addrOk(a, ip) {
  return a.any || wcMatch(ip, a.ip, a.wc);
}
function portOk(p, v) {
  if (!p) return true;
  if (v == null) return false;
  switch (p.op) {
    case 'eq': return p.ports.includes(v);
    case 'neq': return !p.ports.includes(v);
    case 'gt': return v > p.ports[0];
    case 'lt': return v < p.ports[0];
    case 'range': return v >= p.a && v <= p.b;
  }
  return false;
}

export function aclMatch(acl, pkt, count = true) {
  if (!acl) return 'permit';
  for (const e of acl.entries) {
    if (e.remark != null) continue;
    let ok;
    if (acl.type === 'standard') ok = addrOk(e.src, pkt.src);
    else {
      const pr = e.proto;
      ok = (pr === 'ip' || pr === pkt.proto) && addrOk(e.src, pkt.src) && addrOk(e.dst, pkt.dst) && portOk(e.sport, pkt.sport) && portOk(e.dport, pkt.dport);
      if (ok && e.icmpType) ok = pkt.proto === 'icmp' && ICMP_TYPES[e.icmpType] === pkt.icmpType;
      if (ok && e.established) ok = !!pkt.ack;
    }
    if (ok) {
      if (count) e.hits = (e.hits || 0) + 1;
      return e.action;
    }
  }
  return 'deny';
}

export function getAcl(d, name) {
  if (name == null) return null;
  return d.cfg.acls[String(name)] || null;
}

// ---- NAT ----
function portKey(p) { return p.proto === 'icmp' ? p.id : p.proto === 'tcp' || p.proto === 'udp' ? p.sport : null; }

export function natOut(d, pkt, ownIfAddr) {
  // inside -> outside, rewrite src. Returns {pkt} or {fail}
  const cfg = d.cfg.nat;
  const tbl = d.rt.nat;
  // static
  for (const r of cfg.rules) {
    if (r.kind !== 'static') continue;
    if (r.local !== pkt.src) continue;
    if (r.proto && (r.proto !== pkt.proto || r.localPort !== pkt.sport)) continue;
    const g = r.globalIf ? ownIfAddr(r.globalIf) : r.global;
    if (g == null) continue;
    const out = { ...pkt, src: g, sport: r.proto ? r.globalPort : pkt.sport };
    if (!tbl.some((t) => t.static && t.il === r.local && t.ilp === (r.localPort ?? null))) tbl.push({ static: true, proto: r.proto || null, il: r.local, ilp: r.localPort ?? null, ig: g, igp: r.globalPort ?? null });
    if (r.proto || true) addFlow(tbl, pkt, out, true);
    d.rt.natHits = (d.rt.natHits || 0) + 1;
    return { pkt: out };
  }
  // existing dynamic flow
  const pk = portKey(pkt);
  const ex = tbl.find((t) => !t.static && t.proto === pkt.proto && t.il === pkt.src && t.ilp === pk && t.og === pkt.dst);
  if (ex) return { pkt: rewriteSrc(pkt, ex.ig, ex.igp) };
  for (const r of cfg.rules) {
    if (r.kind !== 'list') continue;
    const acl = getAcl(d, r.acl);
    if (!acl || aclMatch(acl, pkt, false) !== 'permit') continue;
    let ig, igp = pk;
    if (r.iface) {
      ig = ownIfAddr(r.iface);
      if (ig == null) return { fail: 'nat' };
    } else {
      const pool = cfg.pools[r.pool];
      if (!pool) return { fail: 'nat' };
      if (r.overload) ig = pool.start;
      else {
        const existing = tbl.find((t) => t.dynAddr && t.il === pkt.src && t.pool === r.pool);
        if (existing) ig = existing.ig;
        else {
          const used = new Set(tbl.filter((t) => t.pool === r.pool && t.dynAddr).map((t) => t.ig));
          ig = null;
          for (let a = pool.start; a <= pool.end; a++) if (!used.has(a)) { ig = a; break; }
          if (ig == null) { d.rt.natMisses = (d.rt.natMisses || 0) + 1; (d.rt.natPoolMisses ||= {})[r.pool] = (d.rt.natPoolMisses[r.pool] || 0) + 1; return { fail: 'nat' }; }
          tbl.push({ dynAddr: true, pool: r.pool, proto: null, il: pkt.src, ilp: null, ig, igp: null });
        }
        igp = pk;
      }
    }
    if (r.overload || r.iface) {
      // PAT: keep port if free
      const busy = (p) => tbl.some((t) => t.proto === pkt.proto && t.ig === ig && t.igp === p && !(t.il === pkt.src && t.ilp === pk));
      let p = pk ?? 1;
      while (busy(p)) p = p < 1024 ? 1024 : p + 1;
      igp = p;
    }
    const out = rewriteSrc(pkt, ig, igp);
    addFlow(tbl, pkt, out, false);
    d.rt.natHits = (d.rt.natHits || 0) + 1;
    return { pkt: out };
  }
  return { pkt };
}

function rewriteSrc(pkt, ig, igp) {
  const o = { ...pkt, src: ig };
  if (pkt.proto === 'icmp') o.id = igp;
  else if (igp != null) o.sport = igp;
  return o;
}

function addFlow(tbl, before, after, isStatic) {
  const pk = portKey(before);
  if (tbl.some((t) => !t.static && t.proto === before.proto && t.il === before.src && t.ilp === pk && t.og === before.dst)) return;
  tbl.push({ proto: before.proto, il: before.src, ilp: pk, ig: after.src, igp: portKey(after), og: before.dst, ogp: before.proto === 'icmp' ? pk : before.dport, viaStatic: isStatic });
}

export function natIn(d, pkt) {
  // outside -> inside, rewrite dst
  const tbl = d.rt.nat;
  // an ICMP error about a translated packet is matched by the header it carries (RFC 3022 4.3)
  if (pkt.proto === 'icmp' && pkt.orig && (pkt.icmpType === 'unreachable' || pkt.icmpType === 'time-exceeded')) {
    const o = pkt.orig;
    const ok = portKey(o);
    const f = tbl.find((t) => !t.static && !t.dynAddr && t.proto === o.proto && t.ig === o.src && t.igp === ok && t.ig === pkt.dst);
    if (f) {
      d.rt.natHits = (d.rt.natHits || 0) + 1;
      const no = { ...o, src: f.il };
      if (o.proto === 'icmp') no.id = f.ilp; else no.sport = f.ilp;
      return { ...pkt, dst: f.il, orig: no };
    }
  }
  const pk = pkt.proto === 'icmp' ? pkt.id : pkt.dport;
  const flow = tbl.find((t) => !t.static && !t.dynAddr && t.proto === pkt.proto && t.ig === pkt.dst && t.igp === pk);
  if (flow) {
    d.rt.natHits = (d.rt.natHits || 0) + 1; // a packet translated with an existing entry, either direction
    const o = { ...pkt, dst: flow.il };
    if (pkt.proto === 'icmp') o.id = flow.ilp; else o.dport = flow.ilp;
    return o;
  }
  for (const r of d.cfg.nat.rules) {
    if (r.kind !== 'static') continue;
    if (r.global !== pkt.dst && !(r.globalIf)) continue;
    if (r.proto) {
      if (r.proto !== pkt.proto || r.globalPort !== pkt.dport) continue;
      return { ...pkt, dst: r.local, dport: r.localPort };
    }
    if (r.global === pkt.dst) return { ...pkt, dst: r.local };
  }
  const dyn = tbl.find((t) => t.dynAddr && t.ig === pkt.dst);
  if (dyn) return { ...pkt, dst: dyn.il };
  return pkt;
}

export function inPool(pool, ip) {
  return ip >= pool.start && ip <= pool.end;
}

export { inSubnet };
