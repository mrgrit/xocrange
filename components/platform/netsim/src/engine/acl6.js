// IPv6 access lists: parse "permit|deny <proto> <src> [ports] <dst> [ports] [type] [log]",
// match packets (first match wins, implicit deny), count hits, render entries.
import { parseIPv6, parseIPv6Prefix, fmtIPv6, v6Network, v6InSubnet } from '../util/ip.js';
import { PORTS, PORT_NAMES } from './acl.js';

const PROTOS = new Set(['ipv6', 'icmp', 'tcp', 'udp', 'ospf', 'eigrp', 'esp', 'ahp', 'pcp', 'sctp']);
export const ICMP6_TYPES = ['echo-request', 'echo-reply', 'unreachable', 'time-exceeded', 'hop-limit', 'packet-too-big', 'parameter-problem', 'nd-ns', 'nd-na', 'router-solicitation', 'router-advertisement'];

function addr(toks, i) {
  const t = toks[i]?.toLowerCase();
  if (t === 'any') return { spec: { any: true }, n: 1 };
  if (t === 'host') {
    const a = parseIPv6(toks[i + 1] || '');
    return a == null ? null : { spec: { addr: a, len: 128, host: true }, n: 2 };
  }
  const p = parseIPv6Prefix(toks[i] || '');
  if (!p) return null;
  return { spec: { addr: v6Network(p.addr, p.len), len: p.len }, n: 1 };
}

function ports(toks, i) {
  const op = toks[i]?.toLowerCase();
  if (!['eq', 'neq', 'gt', 'lt', 'range'].includes(op)) return { spec: null, n: 0 };
  const pv = (x) => (x == null ? null : /^\d+$/.test(x) ? Number(x) : PORTS[x.toLowerCase()] ?? null);
  const a = pv(toks[i + 1]);
  if (a == null) return null;
  if (op === 'range') {
    const b = pv(toks[i + 2]);
    return b == null ? null : { spec: { op, a, b }, n: 3 };
  }
  return { spec: { op, a }, n: 2 };
}

// words: ['permit', 'icmp', 'any', ...]. Returns entry or {error: index}
export function parseAcl6Entry(words) {
  const t = words.filter(Boolean);
  const action = t[0]?.toLowerCase();
  if (action === 'remark') return { remark: t.slice(1).join(' ') };
  if (action !== 'permit' && action !== 'deny') return { error: 0 };
  let i = 1;
  let proto = t[i]?.toLowerCase();
  if (proto === 'ip') proto = 'ipv6';
  if (!PROTOS.has(proto) && !/^\d+$/.test(proto || '')) return { error: i };
  i++;
  const s = addr(t, i);
  if (!s) return { error: i };
  i += s.n;
  let sport = null, dport = null;
  const l4 = proto === 'tcp' || proto === 'udp';
  if (l4) { const p = ports(t, i); if (!p) return { error: i }; sport = p.spec; i += p.n; }
  const d = addr(t, i);
  if (!d) return { error: i };
  i += d.n;
  if (l4) { const p = ports(t, i); if (!p) return { error: i }; dport = p.spec; i += p.n; }
  let icmpType = null, log = false;
  while (i < t.length) {
    const w = t[i].toLowerCase();
    if (proto === 'icmp' && ICMP6_TYPES.includes(w) && !icmpType) icmpType = w === 'hop-limit' ? 'time-exceeded' : w;
    else if (w === 'log' || w === 'log-input') log = true;
    else return { error: i };
    i++;
  }
  return { action, proto, src: s.spec, sport, dst: d.spec, dport, icmpType, log, hits: 0 };
}

function addrStr(a) {
  if (a.any) return 'any';
  if (a.host || a.len === 128) return `host ${fmtIPv6(a.addr)}`;
  return `${fmtIPv6(a.addr)}/${a.len}`;
}

function portStr(p) {
  if (!p) return '';
  const n = (x) => PORT_NAMES[x] ?? String(x);
  return p.op === 'range' ? ` range ${n(p.a)} ${n(p.b)}` : ` ${p.op} ${n(p.a)}`;
}

export function fmtAcl6Entry(e) {
  if (e.remark != null) return `remark ${e.remark}`;
  return `${e.action} ${e.proto} ${addrStr(e.src)}${portStr(e.sport)} ${addrStr(e.dst)}${portStr(e.dport)}${e.icmpType ? ' ' + e.icmpType : ''}${e.log ? ' log' : ''}`;
}

const addrOk = (spec, a) => spec.any || (a != null && v6InSubnet(a, spec.addr, spec.len));
function portOk(spec, p) {
  if (!spec) return true;
  if (p == null) return false;
  switch (spec.op) {
    case 'eq': return p === spec.a;
    case 'neq': return p !== spec.a;
    case 'gt': return p > spec.a;
    case 'lt': return p < spec.a;
    case 'range': return p >= spec.a && p <= spec.b;
    default: return false;
  }
}

// pkt: {src, dst, proto:'icmp'|'tcp'|'udp', icmpType, sport, dport}
export function acl6Match(acl, pkt) {
  for (const e of acl.entries) {
    if (e.remark != null || !e.action) continue;
    if (e.proto !== 'ipv6' && e.proto !== pkt.proto) continue;
    if (!addrOk(e.src, pkt.src) || !addrOk(e.dst, pkt.dst)) continue;
    if (e.icmpType && e.icmpType !== pkt.icmpType) continue;
    if (!portOk(e.sport, pkt.sport) || !portOk(e.dport, pkt.dport)) continue;
    e.hits = (e.hits || 0) + 1;
    return e.action;
  }
  acl.implicitHits = (acl.implicitHits || 0) + 1;
  return 'deny';
}

export function addAcl6Entry(acl, e, seq) {
  const s = seq ?? (acl.entries.length ? Math.max(...acl.entries.map((x) => x.seq || 0)) + 10 : 10);
  const k = acl.entries.findIndex((x) => x.seq === s);
  e.seq = s;
  if (k >= 0) acl.entries[k] = e;
  else acl.entries.push(e);
  acl.entries.sort((a, b) => a.seq - b.seq);
}
