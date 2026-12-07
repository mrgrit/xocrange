// [asa] Cisco ASA 9.x configuration model (clean room, from the public ASA configuration guides):
// nameif / security-level, network and service objects and object-groups, extended access lists with
// netmasks (not wildcards), access-group, object NAT and twice NAT, static routes per nameif, the
// default modular policy (class-map inspection_default, policy-map global_policy, service-policy global),
// management access lists (ssh / telnet / http / icmp) and logging.
// The ASA keeps its settings in d.cfg.asa (created on first use) next to the common device config
// (interfaces, users, hostname, static routes, cryptoKey) so the shared engine can route for it.
import { parseIPv4, fmtIPv4, prefixToMask, maskToPrefix, networkOf, hashStr } from '../util/ip.js';
import { mg, parseLevel } from '../engine/services.js';

// default inspections of an ASA 9.x "policy-map global_policy" (configuration guide, "Default Inspections")
export const DEFAULT_INSPECTS = ['dns preset_dns_map', 'ftp', 'h323 h225', 'h323 ras', 'rsh', 'rtsp', 'esmtp', 'sqlnet', 'skinny', 'sunrpc', 'xdmcp', 'sip', 'netbios', 'tftp', 'ip-options'];

export function newAsaCfg() {
  return {
    sameInter: false, sameIntra: false,
    objects: {}, // name -> {type:'network', host|subnet|range, desc, nat} | {type:'service', svc, desc}
    groups: {}, // name -> {type:'network'|'service', proto: null|'tcp'|'udp'|'tcp-udp', members:[], desc}
    acls: {}, // name -> [{remark}|{action, proto, src, sport, dst, dport, icmp, log, inactive}]
    groupsIn: {}, // nameif -> acl name (access-group in)
    groupsOut: {}, // nameif -> acl name (access-group out)
    groupGlobal: null,
    twice: [], // manual NAT rules (sections 1 and 3)
    routes: [], // {nameif, net, len, gw, ad}
    classMaps: { inspection_default: { match: 'default-inspection-traffic', desc: null } },
    policyMaps: { global_policy: { classes: [{ name: 'inspection_default', inspects: [...DEFAULT_INSPECTS] }] } },
    servicePolicy: { global: 'global_policy', ifs: {} },
    ssh: [], telnet: [], http: [], // {net, len, nameif}
    httpServer: false,
    sshVersion: null, sshTimeout: 5, telnetTimeout: 5,
    icmp: [], // to-the-box ICMP: {action, net, len, type, nameif}
    aaa: {}, // ssh|telnet|http|serial|enable -> server group ('LOCAL'); exec: {auto}
    enable: null, // {hash}
    passwd: null, // {hash}
    domainName: null,
    logging: { timestamp: false, buffered: null, console: null },
    banner: { motd: [], login: [], exec: [] },
    extra: [], // accepted lines that are not modelled (stored for show running-config)
  };
}

// d.cfg.asa, created on first use; also sets the ASA logging defaults (off until "logging enable",
// nothing sent to syslog servers until "logging trap <level>")
export function asaCfg(d) {
  if (!d.cfg.asa) {
    d.cfg.asa = newAsaCfg();
    const L = mg(d).logging;
    L.on = false; L.trapOff = true; L.trap = 6;
  }
  return d.cfg.asa;
}

export function asaRt(d) {
  return d.rt.asa || (d.rt.asa = { conns: [], xlates: [], seq: 1, asp: {}, vty: [] });
}

// ---------------------------------------------------------------- helpers ----
export const ip4 = fmtIPv4;
export const maskOf = (len) => fmtIPv4(prefixToMask(len));
export const hex8 = (s) => '0x' + (hashStr(s) >>> 0).toString(16).padStart(8, '0');

// "0" is accepted as 0.0.0.0 (route outside 0 0 203.0.113.1)
export function addr(tok) {
  if (tok === '0') return 0;
  return parseIPv4(tok);
}
// {net, len} from address + netmask tokens, or null
export function netMask(a, m) {
  const ip = addr(a), mk = addr(m);
  if (ip == null || mk == null) return null;
  const len = maskToPrefix(mk);
  if (len < 0) return null;
  return { net: networkOf(ip, len), len, host: ip };
}

export function ifByNameif(d, name) {
  if (!name) return null;
  for (const i of d.cfg.interfaces.values()) if (i.nameif === name) return i;
  return null;
}
export const secOf = (i) => (i?.securityLevel ?? 0);

// ---------------------------------------------------------------- ports ----
export const ASA_PORTS = {
  ftp: 21, 'ftp-data': 20, ssh: 22, telnet: 23, smtp: 25, domain: 53, www: 80, http: 80, pop3: 110, ntp: 123,
  snmp: 161, snmptrap: 162, https: 443, tftp: 69, syslog: 514, bootps: 67, bootpc: 68, isakmp: 500, ldap: 389, imap4: 143,
  sip: 5060, h323: 1720, sqlnet: 1521, rsh: 514, netbios: 139, kerberos: 88, 'citrix-ica': 1494, ctiqbe: 2748, lpd: 515, 'pptp': 1723, rdp: 3389,
};
const PORT_SHOW = { 21: 'ftp', 20: 'ftp-data', 22: 'ssh', 23: 'telnet', 25: 'smtp', 53: 'domain', 80: 'www', 110: 'pop3', 123: 'ntp', 161: 'snmp', 162: 'snmptrap', 443: 'https', 69: 'tftp', 514: 'syslog', 67: 'bootps', 68: 'bootpc', 500: 'isakmp', 389: 'ldap', 143: 'imap4', 5060: 'sip', 1720: 'h323', 1521: 'sqlnet' };
export const portName = (p) => PORT_SHOW[p] || String(p);
export function portNum(tok) {
  if (tok == null) return null;
  if (/^\d+$/.test(tok)) { const n = Number(tok); return n >= 0 && n <= 65535 ? n : null; }
  return ASA_PORTS[String(tok).toLowerCase()] ?? null;
}
const OPS = ['eq', 'neq', 'lt', 'gt', 'range'];
// port operator at toks[i]: {spec:{op, a, b}, n} | null (no operator) | {error}
export function parsePortOp(toks, i) {
  const op = toks[i]?.toLowerCase();
  if (!OPS.includes(op)) return null;
  const a = portNum(toks[i + 1]);
  if (a == null) return { error: i + 1 };
  if (op === 'range') {
    const b = portNum(toks[i + 2]);
    if (b == null) return { error: i + 2 };
    return { spec: { op, a, b }, n: 3 };
  }
  return { spec: { op, a }, n: 2 };
}
export function portOk(s, v) {
  if (!s) return true;
  if (v == null) return false;
  switch (s.op) {
    case 'eq': return v === s.a;
    case 'neq': return v !== s.a;
    case 'lt': return v < s.a;
    case 'gt': return v > s.a;
    case 'range': return v >= s.a && v <= s.b;
  }
  return false;
}
export const fmtPortOp = (s) => (!s ? '' : s.op === 'range' ? `range ${portName(s.a)} ${portName(s.b)}` : `${s.op} ${portName(s.a)}`);

export const ICMP_TYPES = { 'echo-reply': 0, unreachable: 3, 'source-quench': 4, redirect: 5, echo: 8, 'time-exceeded': 11, 'parameter-problem': 12, 'timestamp-request': 13, 'timestamp-reply': 14 };
const ICMP_OF_PKT = { 'echo-reply': 'echo-reply', echo: 'echo', unreachable: 'unreachable', 'time-exceeded': 'time-exceeded' };
export const icmpTypeNum = (pkt) => ICMP_TYPES[ICMP_OF_PKT[pkt.icmpType] || 'echo'] ?? 8;

// ---------------------------------------------------------------- objects ----
// address ranges [{a, b}] of a network object or group (null = unknown name)
export function objRanges(d, name, depth = 0) {
  const A = asaCfg(d);
  const o = A.objects[name];
  if (o && o.type === 'network') return netObjRanges(o);
  const g = A.groups[name];
  if (g && g.type === 'network' && depth < 6) {
    const out = [];
    for (const m of g.members) {
      if (m.host != null) out.push({ a: m.host, b: m.host });
      else if (m.net != null) out.push(subnetRange(m.net, m.len));
      else if (m.obj || m.grp) { const r = objRanges(d, m.obj || m.grp, depth + 1); if (r) out.push(...r); }
    }
    return out;
  }
  return null;
}
export function subnetRange(net, len) {
  const a = networkOf(net, len);
  return { a, b: (a + 2 ** (32 - len) - 1) >>> 0 };
}
export function netObjRanges(o) {
  if (o.host != null) return [{ a: o.host, b: o.host }];
  if (o.subnet) return [subnetRange(o.subnet.net, o.subnet.len)];
  if (o.range) return [{ a: o.range.a, b: o.range.b }];
  return [];
}
export const inRanges = (rs, ip) => !!rs && rs.some((r) => ip >= r.a && ip <= r.b);
export const rangeSize = (rs) => (rs || []).reduce((n, r) => n + (r.b - r.a + 1), 0);

// ip -> address at the same position in another range list (static NAT); null when out of range
export function mapRanges(from, to, ip) {
  let k = 0;
  for (const r of from) {
    if (ip >= r.a && ip <= r.b) { k += ip - r.a; break; }
    k += r.b - r.a + 1;
  }
  const total = rangeSize(to);
  if (!total) return null;
  if (total === 1) return to[0].a; // many to one host
  k %= total;
  for (const r of to) {
    const n = r.b - r.a + 1;
    if (k < n) return (r.a + k) >>> 0;
    k -= n;
  }
  return null;
}

// a network object's definition lines (show running-config)
export function netObjLines(o) {
  const L = [];
  if (o.host != null) L.push(` host ${ip4(o.host)}`);
  else if (o.subnet) L.push(` subnet ${ip4(o.subnet.net)} ${maskOf(o.subnet.len)}`);
  else if (o.range) L.push(` range ${ip4(o.range.a)} ${ip4(o.range.b)}`);
  if (o.desc) L.push(` description ${o.desc}`);
  return L;
}

// ---------------------------------------------------------------- services ----
// "service tcp destination eq www" / "service icmp echo" / "service ip"
export function parseService(toks) {
  const proto = toks[0]?.toLowerCase();
  if (!proto) return { error: 0 };
  const svc = { proto: /^\d+$/.test(proto) ? Number(proto) : proto, sport: null, dport: null, icmp: null };
  if (!['tcp', 'udp', 'tcp-udp', 'icmp', 'ip'].includes(proto) && !/^\d+$/.test(proto)) return { error: 0 };
  let i = 1;
  if (proto === 'icmp') {
    if (toks[i] != null) { if (ICMP_TYPES[toks[i].toLowerCase()] == null && !/^\d+$/.test(toks[i])) return { error: i }; svc.icmp = toks[i].toLowerCase(); i++; }
  } else if (['tcp', 'udp', 'tcp-udp'].includes(proto)) {
    while (i < toks.length) {
      const w = toks[i].toLowerCase();
      if (w === 'source' || w === 'destination') {
        const p = parsePortOp(toks, i + 1);
        if (!p || p.error) return { error: p?.error ?? i + 1 };
        svc[w === 'source' ? 'sport' : 'dport'] = p.spec;
        i += 1 + p.n;
        continue;
      }
      const p = parsePortOp(toks, i); // "service tcp eq 80" means the destination port
      if (p && !p.error) { svc.dport = p.spec; i += p.n; continue; }
      return { error: i };
    }
  }
  if (i < toks.length) return { error: i };
  return { svc };
}
export function fmtService(s) {
  let t = `${s.proto}`;
  if (s.icmp) t += ` ${s.icmp}`;
  if (s.sport) t += ` source ${fmtPortOp(s.sport)}`;
  if (s.dport) t += ` destination ${fmtPortOp(s.dport)}`;
  return t;
}
const protoOk = (want, p) => want === 'ip' || want === p || (want === 'tcp-udp' && (p === 'tcp' || p === 'udp'));
export function svcMatch(s, pkt) {
  if (!protoOk(s.proto, pkt.proto)) return false;
  if (s.icmp) return pkt.proto === 'icmp' && icmpTypeNum(pkt) === (ICMP_TYPES[s.icmp] ?? Number(s.icmp));
  return portOk(s.sport, pkt.sport) && portOk(s.dport, pkt.dport);
}
// service objects of a service object / group, flattened; null = unknown name
export function svcList(d, name, depth = 0) {
  const A = asaCfg(d);
  const o = A.objects[name];
  if (o && o.type === 'service') return [o.svc];
  const g = A.groups[name];
  if (!g || g.type !== 'service' || depth > 6) return null;
  const out = [];
  for (const m of g.members) {
    if (m.svc) out.push(m.svc);
    else if (m.port) out.push({ proto: g.proto || 'tcp-udp', sport: null, dport: m.port, icmp: null });
    else if (m.obj || m.grp) { const r = svcList(d, m.obj || m.grp, depth + 1); if (r) out.push(...r); }
  }
  return out;
}

// ---------------------------------------------------------------- access lists ----
// address operand at toks[i]: {spec, n} | {error}
function addrOperand(d, toks, i) {
  const t = toks[i]?.toLowerCase();
  if (t == null) return { error: i };
  if (t === 'any' || t === 'any4') return { spec: { any: true }, n: 1 };
  if (t === 'host') { const a = parseIPv4(toks[i + 1]); return a == null ? { error: i + 1 } : { spec: { host: a }, n: 2 }; }
  if (t === 'object') { const n = toks[i + 1]; return n && asaCfg(d).objects[n]?.type === 'network' ? { spec: { obj: n }, n: 2 } : { error: i + 1, msg: `ERROR: specified object (${n}) does not exist` }; }
  if (t === 'object-group') { const n = toks[i + 1]; return n && asaCfg(d).groups[n]?.type === 'network' ? { spec: { grp: n }, n: 2 } : { error: i + 1, msg: `ERROR: specified object group <${n}> not found` }; }
  if (t === 'interface') { const n = toks[i + 1]; return n ? { spec: { ifc: n }, n: 2 } : { error: i + 1 }; }
  const nm = netMask(toks[i], toks[i + 1]);
  if (!nm) return { error: i };
  if (nm.host !== nm.net) return { error: i, msg: 'ERROR: IP address,mask doesn\'t pair' };
  return { spec: nm.len === 32 ? { host: nm.net } : { net: nm.net, len: nm.len }, n: 2 };
}

// tokens after "extended": permit|deny <proto> <src> [sport] <dst> [dport|icmp type] [log [lvl]] [inactive]
export function parseAce(d, toks) {
  const action = toks[0]?.toLowerCase();
  if (action !== 'permit' && action !== 'deny') return { error: 0 };
  let i = 1;
  const e = { action, proto: null, svc: null, src: null, sport: null, dst: null, dport: null, icmp: null, log: null, inactive: false };
  const p = toks[i]?.toLowerCase();
  if (p === 'object' || p === 'object-group') {
    const n = toks[i + 1];
    const A = asaCfg(d);
    const ok = p === 'object' ? A.objects[n]?.type === 'service' : A.groups[n]?.type === 'service' && !A.groups[n].proto;
    if (!ok) return { error: i + 1, msg: p === 'object' ? `ERROR: specified object (${n}) does not exist` : `ERROR: specified object group <${n}> not found` };
    e.svc = { [p === 'object' ? 'obj' : 'grp']: n };
    e.proto = 'svc';
    i += 2;
  } else if (['ip', 'tcp', 'udp', 'icmp', 'gre', 'esp', 'ah', 'ospf', 'eigrp', 'sctp'].includes(p) || /^\d+$/.test(p || '')) {
    e.proto = /^\d+$/.test(p) ? Number(p) : p;
    i++;
  } else return { error: i };
  const s = addrOperand(d, toks, i);
  if (s.error != null) return s;
  e.src = s.spec; i += s.n;
  const tu = e.proto === 'tcp' || e.proto === 'udp';
  if (tu) {
    const po = parsePortOp(toks, i);
    if (po?.error) return po;
    if (po) { e.sport = po.spec; i += po.n; }
  }
  const t = addrOperand(d, toks, i);
  if (t.error != null) return t;
  e.dst = t.spec; i += t.n;
  if (tu) {
    if (toks[i]?.toLowerCase() === 'object-group') {
      const n = toks[i + 1];
      const g = asaCfg(d).groups[n];
      if (!g || g.type !== 'service' || !g.proto) return { error: i + 1, msg: `ERROR: specified object group <${n}> not found` };
      e.dport = { grp: n }; i += 2;
    } else {
      const po = parsePortOp(toks, i);
      if (po?.error) return po;
      if (po) { e.dport = po.spec; i += po.n; }
    }
  } else if (e.proto === 'icmp' && toks[i] != null && (ICMP_TYPES[toks[i].toLowerCase()] != null || /^\d+$/.test(toks[i]))) {
    e.icmp = toks[i].toLowerCase(); i++;
  }
  while (i < toks.length) {
    const w = toks[i].toLowerCase();
    if (w === 'log') {
      e.log = 'informational';
      const lv = toks[i + 1];
      if (lv != null && (parseLevel(lv) != null || lv === 'disable' || lv === 'default')) { e.log = lv.toLowerCase(); i++; }
      if (toks[i + 1]?.toLowerCase() === 'interval') i += 2;
    } else if (w === 'inactive') e.inactive = true;
    else return { error: i };
    i++;
  }
  return { ace: e };
}

function fmtAddrOp(a) {
  if (a.any) return 'any';
  if (a.host != null) return `host ${ip4(a.host)}`;
  if (a.net != null) return `${ip4(a.net)} ${maskOf(a.len)}`;
  if (a.obj) return `object ${a.obj}`;
  if (a.grp) return `object-group ${a.grp}`;
  if (a.ifc) return `interface ${a.ifc}`;
  if (a.range) return `range ${ip4(a.range.a)} ${ip4(a.range.b)}`;
  return 'any';
}
export function fmtAce(e) {
  if (e.remark != null) return `remark ${e.remark}`;
  const proto = e.svc ? (e.svc.obj ? `object ${e.svc.obj}` : `object-group ${e.svc.grp}`) : String(e.proto);
  let t = `${e.action} ${proto} ${fmtAddrOp(e.src)}`;
  if (e.sport) t += ` ${fmtPortOp(e.sport)}`;
  t += ` ${fmtAddrOp(e.dst)}`;
  if (e.dport) t += e.dport.grp ? ` object-group ${e.dport.grp}` : ` ${fmtPortOp(e.dport)}`;
  if (e.icmp) t += ` ${e.icmp}`;
  if (e.log) t += e.log === 'informational' ? ' log' : ` log ${e.log}`;
  if (e.inactive) t += ' inactive';
  return t;
}

function addrIn(d, a, ip) {
  if (a.any) return true;
  if (a.host != null) return ip === a.host;
  if (a.net != null) return networkOf(ip, a.len) === a.net;
  if (a.obj || a.grp) return inRanges(objRanges(d, a.obj || a.grp), ip);
  if (a.ifc) { const i = ifByNameif(d, a.ifc); return !!i?.ip && i.ip.addr === ip; }
  if (a.range) return ip >= a.range.a && ip <= a.range.b;
  return false;
}

// concrete service tuples of an entry: [{proto, sport, dport, icmp}]
function aceServices(d, e) {
  if (e.svc) return svcList(d, e.svc.obj || e.svc.grp) || [];
  const dports = e.dport?.grp ? (svcList(d, e.dport.grp) || []).map((s) => s.dport) : [e.dport];
  return dports.map((dp) => ({ proto: e.proto, sport: e.sport, dport: dp, icmp: e.icmp }));
}

// one packet against one entry -> index of the matching expanded line (>=0) or -1
export function aceMatch(d, e, pkt) {
  if (e.remark != null || e.inactive) return -1;
  if (!addrIn(d, e.src, pkt.src) || !addrIn(d, e.dst, pkt.dst)) return -1;
  const svcs = aceServices(d, e);
  for (let k = 0; k < svcs.length; k++) {
    const s = svcs[k];
    if (typeof s.proto === 'number') { if (s.proto === 0) return k; continue; }
    if (!protoOk(s.proto, pkt.proto)) continue;
    if (s.icmp && !(pkt.proto === 'icmp' && icmpTypeNum(pkt) === (ICMP_TYPES[s.icmp] ?? Number(s.icmp)))) continue;
    if (!portOk(s.sport, pkt.sport) || !portOk(s.dport, pkt.dport)) continue;
    return k;
  }
  return -1;
}

// ACL decision: {action:'permit'|'deny', entry, line (1-based), implicit}
export function aclEval(d, name, pkt, count = true) {
  const list = asaCfg(d).acls[name];
  if (!list) return null;
  for (let n = 0; n < list.length; n++) {
    const e = list[n];
    const k = aceMatch(d, e, pkt);
    if (k < 0) continue;
    if (count) { e.hits = (e.hits || 0) + 1; e.subHits ||= {}; e.subHits[k] = (e.subHits[k] || 0) + 1; }
    return { action: e.action, entry: e, line: n + 1, implicit: false };
  }
  return { action: 'deny', entry: null, line: null, implicit: true };
}

// expanded concrete lines of an entry for "show access-list" (objects and groups replaced by addresses)
export function expandAce(d, e) {
  const addrs = (a) => {
    if (!a.obj && !a.grp) return [a];
    const out = [];
    const walk = (name, depth) => {
      const A = asaCfg(d);
      const o = A.objects[name];
      if (o && o.type === 'network') {
        if (o.host != null) out.push({ host: o.host });
        else if (o.subnet) out.push(o.subnet.len === 32 ? { host: o.subnet.net } : { net: o.subnet.net, len: o.subnet.len });
        else if (o.range) out.push({ range: o.range });
        return;
      }
      const g = A.groups[name];
      if (!g || depth > 6) return;
      for (const m of g.members) {
        if (m.host != null) out.push({ host: m.host });
        else if (m.net != null) out.push({ net: m.net, len: m.len });
        else walk(m.obj || m.grp, depth + 1);
      }
    };
    walk(a.obj || a.grp, 0);
    return out;
  };
  const svcs = aceServices(d, e);
  const out = [];
  for (const s of addrs(e.src)) {
    for (const t of addrs(e.dst)) {
      svcs.forEach((sv, k) => {
        const proto = sv.proto === 'tcp-udp' ? 'tcp-udp' : sv.proto;
        let line = `${e.action} ${proto} ${fmtAddrOp(s)}`;
        if (sv.sport) line += ` ${fmtPortOp(sv.sport)}`;
        line += ` ${fmtAddrOp(t)}`;
        if (sv.dport) line += ` ${fmtPortOp(sv.dport)}`;
        if (sv.icmp) line += ` ${sv.icmp}`;
        if (e.log) line += e.log === 'informational' ? ' log informational interval 300' : ` log ${e.log} interval 300`;
        if (e.inactive) line += ' inactive';
        out.push({ line, k });
      });
    }
  }
  return out;
}

export function aclUsesObjects(e) {
  return !!(e.svc || e.src?.obj || e.src?.grp || e.dst?.obj || e.dst?.grp || e.dport?.grp);
}

// ---------------------------------------------------------------- NAT ----
// "(inside,outside)" -> {realIf, mappedIf}
export function parseIfPair(tok) {
  const m = /^\(([^,()\s]+),([^,()\s]+)\)$/.exec(tok || '');
  return m ? { realIf: m[1], mappedIf: m[2] } : null;
}

// object NAT: tokens after "nat": (real,mapped) static|dynamic <mapped> [service tcp|udp <real> <mapped>] [interface] [no-proxy-arp] [route-lookup] [dns]
export function parseObjectNat(d, toks) {
  const pair = parseIfPair(toks[0]);
  if (!pair) return { error: 0 };
  const kind = toks[1]?.toLowerCase();
  if (kind !== 'static' && kind !== 'dynamic') return { error: 1 };
  const r = { ...pair, kind, mapped: null, ifFallback: false, service: null, noProxyArp: false, routeLookup: false, dns: false };
  const m = toks[2];
  if (m == null) return { error: 2, incomplete: true };
  if (m.toLowerCase() === 'interface') r.mapped = { iface: true };
  else if (parseIPv4(m) != null) r.mapped = { ip: parseIPv4(m) };
  else if (asaCfg(d).objects[m]?.type === 'network' || asaCfg(d).groups[m]?.type === 'network') r.mapped = { obj: m };
  else if (m.toLowerCase() === 'pat-pool') return { error: 2, msg: 'ERROR: pat-pool is not supported by this simulator' };
  else return { error: 2, msg: `ERROR: Address ${m} is invalid.` };
  let i = 3;
  while (i < toks.length) {
    const w = toks[i].toLowerCase();
    if (w === 'service' && kind === 'static') {
      const pr = toks[i + 1]?.toLowerCase();
      const a = portNum(toks[i + 2]), b = portNum(toks[i + 3]);
      if (!['tcp', 'udp'].includes(pr) || a == null || b == null) return { error: i + 1 };
      r.service = { proto: pr, realPort: a, mappedPort: b };
      i += 4; continue;
    }
    if (w === 'interface' && kind === 'dynamic' && !r.mapped.iface) r.ifFallback = true;
    else if (w === 'no-proxy-arp') r.noProxyArp = true;
    else if (w === 'route-lookup') r.routeLookup = true;
    else if (w === 'dns') r.dns = true;
    else return { error: i };
    i++;
  }
  return { nat: r };
}
export function fmtObjectNat(r) {
  let t = `nat (${r.realIf},${r.mappedIf}) ${r.kind} ${r.mapped.iface ? 'interface' : r.mapped.ip != null ? ip4(r.mapped.ip) : r.mapped.obj}`;
  if (r.service) t += ` service ${r.service.proto} ${portName(r.service.realPort)} ${portName(r.service.mappedPort)}`;
  if (r.ifFallback) t += ' interface';
  if (r.dns) t += ' dns';
  if (r.noProxyArp) t += ' no-proxy-arp';
  if (r.routeLookup) t += ' route-lookup';
  return t;
}

// twice NAT: tokens after "nat": (real,mapped) [after-auto] source static|dynamic <real> <mapped>
//   [destination static <mapped> <real>] [service <real-svc> <mapped-svc>] [unidirectional] [no-proxy-arp] [inactive] [description x]
export function parseTwiceNat(d, toks) {
  const pair = parseIfPair(toks[0]);
  if (!pair) return { error: 0 };
  const r = { ...pair, after: false, line: null, kind: null, srcReal: null, srcMapped: null, dst: null, service: null, unidirectional: false, noProxyArp: false, inactive: false, desc: null };
  let i = 1;
  if (/^\d+$/.test(toks[i] || '')) { r.line = Number(toks[i]); i++; }
  if (toks[i]?.toLowerCase() === 'after-auto') { r.after = true; i++; if (/^\d+$/.test(toks[i] || '')) { r.line = Number(toks[i]); i++; } }
  if (toks[i]?.toLowerCase() !== 'source') return { error: i };
  const kind = toks[i + 1]?.toLowerCase();
  if (kind !== 'static' && kind !== 'dynamic') return { error: i + 1 };
  r.kind = kind;
  const A = asaCfg(d);
  const known = (n) => n === 'any' || A.objects[n]?.type === 'network' || A.groups[n]?.type === 'network';
  const real = toks[i + 2], mapped = toks[i + 3];
  if (real == null || mapped == null) return { error: i + 2, incomplete: true };
  if (!known(real)) return { error: i + 2, msg: `ERROR: Object ${real} does not exist` };
  if (mapped.toLowerCase() !== 'interface' && !known(mapped)) return { error: i + 3, msg: `ERROR: Object ${mapped} does not exist` };
  r.srcReal = real; r.srcMapped = mapped.toLowerCase() === 'interface' ? 'interface' : mapped;
  i += 4;
  while (i < toks.length) {
    const w = toks[i].toLowerCase();
    if (w === 'destination') {
      if (toks[i + 1]?.toLowerCase() !== 'static') return { error: i + 1 };
      const dm = toks[i + 2], dr = toks[i + 3];
      if (dm == null || dr == null) return { error: i + 2, incomplete: true };
      if (dm.toLowerCase() !== 'interface' && !known(dm)) return { error: i + 2, msg: `ERROR: Object ${dm} does not exist` };
      if (!known(dr)) return { error: i + 3, msg: `ERROR: Object ${dr} does not exist` };
      r.dst = { mapped: dm.toLowerCase() === 'interface' ? 'interface' : dm, real: dr };
      i += 4; continue;
    }
    if (w === 'service') {
      const a = toks[i + 1], b = toks[i + 2];
      if (A.objects[a]?.type !== 'service' || A.objects[b]?.type !== 'service') return { error: i + 1, msg: 'ERROR: service object not found' };
      r.service = { real: a, mapped: b }; i += 3; continue;
    }
    if (w === 'description') { r.desc = toks.slice(i + 1).join(' '); break; }
    if (w === 'unidirectional') r.unidirectional = true;
    else if (w === 'no-proxy-arp') r.noProxyArp = true;
    else if (w === 'inactive') r.inactive = true;
    else if (w === 'route-lookup' || w === 'dns') { /* accepted */ }
    else return { error: i };
    i++;
  }
  return { nat: r };
}
export function fmtTwiceNat(r) {
  let t = `nat (${r.realIf},${r.mappedIf})${r.after ? ' after-auto' : ''} source ${r.kind} ${r.srcReal} ${r.srcMapped}`;
  if (r.dst) t += ` destination static ${r.dst.mapped} ${r.dst.real}`;
  if (r.service) t += ` service ${r.service.real} ${r.service.mapped}`;
  if (r.unidirectional) t += ' unidirectional';
  if (r.noProxyArp) t += ' no-proxy-arp';
  if (r.inactive) t += ' inactive';
  if (r.desc) t += ` description ${r.desc}`;
  return t;
}
export const sameTwice = (a, b) => fmtTwiceNat({ ...a, line: null }) === fmtTwiceNat({ ...b, line: null });

// All NAT rules in ASA order: section 1 (manual), section 2 (object NAT: static before dynamic, then fewer
// real addresses, then lower address, then name), section 3 (manual after-auto).
// Normalized: {sec, idx, kind, realIf, mappedIf, realSrc (ranges|null=any), mappedSrc (ranges|'interface'),
//  dst:{mapped, real}|null, svc, ifFallback, noProxyArp, unidirectional, ref, obj}
export function natRules(d) {
  const A = asaCfg(d);
  const ranges = (n) => (n === 'any' ? null : objRanges(d, n) || []);
  const twice = (r, sec, idx) => ({
    sec, idx, kind: r.kind, realIf: r.realIf, mappedIf: r.mappedIf, realSrc: ranges(r.srcReal),
    mappedSrc: r.srcMapped === 'interface' ? 'interface' : r.srcMapped === 'any' ? null : ranges(r.srcMapped),
    dst: r.dst ? { mapped: r.dst.mapped === 'interface' ? 'interface' : ranges(r.dst.mapped), real: ranges(r.dst.real) } : null,
    svc: null, ifFallback: false, noProxyArp: r.noProxyArp, unidirectional: r.unidirectional, ref: r, twice: true,
  });
  const s1 = A.twice.filter((r) => !r.after && !r.inactive).map((r, k) => twice(r, 1, k + 1));
  const auto = [];
  for (const [name, o] of Object.entries(A.objects)) {
    if (o.type !== 'network' || !o.nat) continue;
    const r = o.nat;
    const real = netObjRanges(o);
    const mapped = r.mapped.iface ? 'interface' : r.mapped.ip != null ? [{ a: r.mapped.ip, b: r.mapped.ip }] : objRanges(d, r.mapped.obj) || [];
    auto.push({ sec: 2, kind: r.kind, realIf: r.realIf, mappedIf: r.mappedIf, realSrc: real, mappedSrc: mapped, dst: null, svc: r.service, ifFallback: r.ifFallback, noProxyArp: r.noProxyArp, unidirectional: false, ref: r, obj: name });
  }
  auto.sort((x, y) => (x.kind === y.kind ? 0 : x.kind === 'static' ? -1 : 1) || rangeSize(x.realSrc) - rangeSize(y.realSrc) || (x.realSrc[0]?.a ?? 0) - (y.realSrc[0]?.a ?? 0) || x.obj.localeCompare(y.obj));
  auto.forEach((r, k) => { r.idx = k + 1; });
  const s3 = A.twice.filter((r) => r.after && !r.inactive).map((r, k) => twice(r, 3, k + 1));
  return [...s1, ...auto, ...s3];
}

// ---------------------------------------------------------------- routes ----
// rebuild the common static-route list (engine/l3.js) from "route <nameif> ..." lines
export function syncRoutes(d) {
  const A = asaCfg(d);
  d.cfg.static = [];
  for (const r of A.routes) {
    const i = ifByNameif(d, r.nameif);
    if (!i) continue;
    d.cfg.static.push({ net: r.net, len: r.len, nh: r.gw, ifname: i.name, ad: r.ad ?? 1 });
  }
}

// ---------------------------------------------------------------- inspection ----
// inspected protocols for traffic entering on an interface: global policy + interface policy
export function inspects(d, nameif) {
  const A = asaCfg(d);
  const out = new Set();
  const add = (pmName) => {
    const pm = A.policyMaps[pmName];
    if (!pm) return;
    for (const c of pm.classes) {
      const cm = A.classMaps[c.name];
      if (c.name !== 'class-default' && (!cm || !cm.match)) continue;
      for (const x of c.inspects || []) out.add(x);
    }
  };
  if (A.servicePolicy.global) add(A.servicePolicy.global);
  if (nameif && A.servicePolicy.ifs[nameif]) add(A.servicePolicy.ifs[nameif]);
  return out;
}

// management access rule list match: [{net, len, nameif}]
export const mgmtAllowed = (list, ip, nameif) => list.some((r) => r.nameif === nameif && networkOf(ip, r.len) === r.net);

export const LEVEL_NAMES = ['emergencies', 'alerts', 'critical', 'errors', 'warnings', 'notifications', 'informational', 'debugging'];
export function levelName(v) { return v == null ? null : LEVEL_NAMES[v] || String(v); }
