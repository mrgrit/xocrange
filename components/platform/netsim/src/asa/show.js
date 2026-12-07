// [asa] ASA 9.x show commands and running-config text (formats follow the ASA command reference).
import { fmtIPv4, hashStr } from '../util/ip.js';
import { addrOf } from '../engine/l3.js';
import {
  asaCfg, maskOf, netObjLines, fmtService, fmtPortOp, fmtAce, fmtObjectNat, fmtTwiceNat, expandAce, aclUsesObjects,
  hex8, natRules, levelName, secOf, ifByNameif, rangeSize,
} from './model.js';

const ip = fmtIPv4;
const pad = (s, n) => String(s).padEnd(n);

export function sortIfs(d) {
  const order = (n) => (n.startsWith('Management') ? 1 : 0);
  return [...d.cfg.interfaces.values()].sort((a, b) => order(a.name) - order(b.name) || a.name.localeCompare(b.name, 'en', { numeric: true }));
}

export function serialOf(d) {
  const h = (hashStr(d.seed || d.id) >>> 0).toString(36).toUpperCase().padStart(7, '0');
  return `JAD${h.slice(0, 7)}`;
}

// ---------------------------------------------------------------- running-config ----
export function asaRunningConfig(net, d) {
  const A = asaCfg(d);
  const c = d.cfg;
  const L = [': Saved', '', ':', `: Serial Number: ${serialOf(d)}`, ': Hardware:   ASA5506, 4096 MB RAM, CPU Atom C2000 series 1250 MHz, 1 CPU (4 cores)', ':', 'ASA Version 9.8(4) ', '!', `hostname ${c.hostname}`];
  if (A.domainName) L.push(`domain-name ${A.domainName}`);
  if (A.enable) L.push(`enable password ${A.enable.hash} pbkdf2`);
  if (A.passwd) L.push(`passwd ${A.passwd.hash} encrypted`);
  L.push('names');
  for (const [kind, lines] of Object.entries(A.banner)) for (const t of lines) L.push(`banner ${kind} ${t}`);
  L.push('!');
  for (const i of sortIfs(d)) {
    L.push(`interface ${i.name}`);
    if (i.description) L.push(` description ${i.description}`);
    if (i.shutdown) L.push(' shutdown');
    if (i.sub && i.dot1q) L.push(` vlan ${i.dot1q.vlan}`);
    if (i.managementOnly) L.push(' management-only');
    if (i.nameif) L.push(` nameif ${i.nameif}`); else L.push(' no nameif');
    if (i.securityLevel != null) L.push(` security-level ${i.securityLevel}`); else L.push(' no security-level');
    if (i.ip) L.push(` ip address ${ip(i.ip.addr)} ${maskOf(i.ip.prefix)}${i.standbyIp != null ? ` standby ${ip(i.standbyIp)}` : ''}`); else L.push(' no ip address');
    L.push('!');
  }
  L.push('ftp mode passive');
  if (A.sameInter) L.push('same-security-traffic permit inter-interface');
  if (A.sameIntra) L.push('same-security-traffic permit intra-interface');
  L.push(...objectLines(d));
  L.push(...aclLines(d));
  L.push('pager lines 24');
  L.push(...loggingLines(d));
  for (const i of sortIfs(d)) if (i.nameif) L.push(`mtu ${i.nameif} ${i.mtu ?? 1500}`);
  L.push(...(A.extra.filter((x) => /^failover\b/.test(x)).length ? A.extra.filter((x) => /^failover\b/.test(x)) : ['no failover']));
  for (const r of A.icmp) L.push(`icmp ${r.action} ${r.len === 0 ? 'any' : `${ip(r.net)} ${maskOf(r.len)}`}${r.type ? ` ${r.type}` : ''} ${r.nameif}`);
  L.push('icmp unreachable rate-limit 1 burst-size 1', 'no asdm history enable', 'arp timeout 14400', 'no arp permit-nonconnected');
  L.push(...natLines(d));
  for (const [n, a] of Object.entries(A.groupsIn)) L.push(`access-group ${a} in interface ${n}`);
  for (const [n, a] of Object.entries(A.groupsOut)) L.push(`access-group ${a} out interface ${n}`);
  if (A.groupGlobal) L.push(`access-group ${A.groupGlobal} global`);
  for (const r of A.routes) L.push(`route ${r.nameif} ${ip(r.net)} ${maskOf(r.len)} ${ip(r.gw)} ${r.ad ?? 1}`);
  L.push('timeout xlate 3:00:00', 'timeout pat-xlate 0:00:30', 'timeout conn 1:00:00 half-closed 0:10:00 udp 0:02:00 sctp 0:02:00 icmp 0:00:02');
  L.push('user-identity default-domain LOCAL');
  for (const k of ['ssh', 'telnet', 'http', 'serial', 'enable']) if (A.aaa[k]) L.push(`aaa authentication ${k} console ${A.aaa[k]}`);
  if (A.aaa.exec) L.push(`aaa authorization exec ${A.aaa.exec.server}${A.aaa.exec.auto ? ' auto-enable' : ''}`);
  if (A.httpServer) L.push('http server enable');
  for (const r of A.http) L.push(`http ${ip(r.net)} ${maskOf(r.len)} ${r.nameif}`);
  L.push('no snmp-server location', 'no snmp-server contact');
  L.push('crypto ipsec security-association pmtu-aging infinite', 'crypto ca trustpool policy');
  for (const r of A.telnet) L.push(`telnet ${ip(r.net)} ${maskOf(r.len)} ${r.nameif}`);
  L.push(`telnet timeout ${A.telnetTimeout}`);
  L.push('ssh stricthostkeycheck');
  for (const r of A.ssh) L.push(`ssh ${ip(r.net)} ${maskOf(r.len)} ${r.nameif}`);
  L.push(`ssh timeout ${A.sshTimeout}`);
  if (A.sshVersion) L.push(`ssh version ${A.sshVersion}`);
  L.push('ssh key-exchange group dh-group1-sha1', 'console timeout 0');
  for (const x of A.extra.filter((x) => !/^failover\b/.test(x))) L.push(x);
  L.push('threat-detection basic-threat', 'threat-detection statistics access-list', 'no threat-detection statistics tcp-intercept', 'dynamic-access-policy-record DfltAccessPolicy');
  for (const [u, v] of Object.entries(c.users)) L.push(`username ${u} password ${v.hash} pbkdf2${v.privilege != null ? ` privilege ${v.privilege}` : ''}`);
  L.push('!');
  L.push(...mpfLines(d));
  L.push('prompt hostname context ', 'no call-home reporting anonymous', `Cryptochecksum:${(hashStr(L.join('\n')) >>> 0).toString(16).padStart(8, '0')}${(hashStr(c.hostname) >>> 0).toString(16).padStart(8, '0')}`, ': end');
  return L.join('\n');
}

function objectLines(d) {
  const A = asaCfg(d);
  const L = [];
  for (const [n, o] of Object.entries(A.objects)) {
    if (o.type === 'network') { L.push(`object network ${n}`, ...netObjLines(o)); }
    else { L.push(`object service ${n}`); if (o.svc) L.push(` service ${fmtService(o.svc)}`); if (o.desc) L.push(` description ${o.desc}`); }
  }
  for (const [n, g] of Object.entries(A.groups)) {
    L.push(`object-group ${g.type} ${n}${g.type === 'service' && g.proto ? ` ${g.proto}` : ''}`);
    if (g.desc) L.push(` description ${g.desc}`);
    for (const m of g.members) {
      if (g.type === 'network') {
        if (m.host != null) L.push(` network-object host ${ip(m.host)}`);
        else if (m.net != null) L.push(` network-object ${ip(m.net)} ${maskOf(m.len)}`);
        else if (m.obj) L.push(` network-object object ${m.obj}`);
        else if (m.grp) L.push(` group-object ${m.grp}`);
      } else if (m.port) L.push(` port-object ${fmtPortOp(m.port)}`);
      else if (m.svc) L.push(` service-object ${fmtService(m.svc)}`);
      else if (m.obj) L.push(` service-object object ${m.obj}`);
      else if (m.grp) L.push(` group-object ${m.grp}`);
    }
  }
  return L;
}

function aclLines(d) {
  const A = asaCfg(d);
  const L = [];
  for (const [n, list] of Object.entries(A.acls)) for (const e of list) L.push(e.remark != null ? `access-list ${n} remark ${e.remark}` : `access-list ${n} extended ${fmtAce(e)}`);
  return L;
}

function loggingLines(d) {
  const A = asaCfg(d);
  const m = d.cfg.mgmt?.logging;
  const L = [];
  if (m?.on) L.push('logging enable');
  if (A.logging.timestamp) L.push('logging timestamp');
  if (A.logging.buffered != null) L.push(`logging buffered ${levelName(A.logging.buffered)}`);
  if (A.logging.console != null) L.push(`logging console ${levelName(A.logging.console)}`);
  if (m && !m.trapOff) L.push(`logging trap ${levelName(m.trap)}`);
  for (const h of m?.hosts || []) L.push(`logging host ${h.nameif} ${ip(h.ip)}`);
  return L;
}

export function natLines(d, only) {
  const A = asaCfg(d);
  const L = [];
  if (!only || only === 'manual') for (const r of A.twice.filter((x) => !x.after)) L.push(fmtTwiceNat(r));
  if (!only || only === 'object') {
    const objs = Object.entries(A.objects).filter(([, o]) => o.type === 'network' && o.nat);
    if (objs.length && !only) L.push('!');
    for (const [n, o] of objs) L.push(`object network ${n}`, ` ${fmtObjectNat(o.nat)}`);
  }
  if (!only || only === 'manual') for (const r of A.twice.filter((x) => x.after)) L.push(fmtTwiceNat(r));
  return L;
}

function mpfLines(d) {
  const A = asaCfg(d);
  const L = [];
  for (const [n, cm] of Object.entries(A.classMaps)) {
    L.push(`class-map ${n}`);
    if (cm.desc) L.push(` description ${cm.desc}`);
    if (cm.match) L.push(` match ${cm.match}`);
  }
  L.push('!', '!');
  for (const [n, pm] of Object.entries(A.policyMaps)) {
    L.push(`policy-map ${n}`);
    for (const cl of pm.classes) {
      L.push(` class ${cl.name}`);
      for (const x of cl.inspects || []) L.push(`  inspect ${x} `);
    }
  }
  L.push('!');
  if (A.servicePolicy.global) L.push(`service-policy ${A.servicePolicy.global} global`);
  for (const [n, pm] of Object.entries(A.servicePolicy.ifs)) L.push(`service-policy ${pm} interface ${n}`);
  return L;
}

// "show running-config <section>": top-level commands that start with the words (with their sub-lines)
export function runSection(net, d, words) {
  const text = asaRunningConfig(net, d);
  if (!words.length) return text;
  const lines = text.split('\n').filter((x) => !/^(:|ASA Version|Cryptochecksum)/.test(x));
  const w = words.map((x) => x.toLowerCase());
  if (w[0] === 'nat') return natLines(d).filter((x) => x !== '!').join('\n');
  if (w[0] === 'all') return text;
  // keyword abbreviations as on the ASA (show run access-l, show run obj ...)
  const KW = ['access-list', 'access-group', 'object-group', 'object', 'interface', 'route', 'ssh', 'telnet', 'http', 'aaa', 'logging', 'username', 'policy-map', 'class-map', 'service-policy', 'nat', 'same-security-traffic', 'hostname', 'icmp', 'mtu', 'enable', 'domain-name', 'names', 'timeout', 'failover', 'crypto', 'banner'];
  const head = KW.find((k) => k === w[0]) || KW.find((k) => k.startsWith(w[0]));
  if (!head) return null;
  const want = [head, ...w.slice(1)];
  const out = [];
  for (let k = 0; k < lines.length; k++) {
    const t = lines[k];
    if (/^\s/.test(t) || t === '!') continue;
    const toks = t.toLowerCase().split(/\s+/);
    if (!want.every((x, n) => toks[n] === x || (n === want.length - 1 && toks[n]?.startsWith(x)))) continue;
    if (head === 'object' && toks[0] !== 'object') continue;
    out.push(t);
    while (k + 1 < lines.length && /^\s/.test(lines[k + 1])) out.push(lines[++k]);
    if (head === 'interface') out.push('!');
  }
  return out.join('\n');
}

// ---------------------------------------------------------------- interfaces ----
function stat(i) {
  if (i.rt.status === 'administratively down') return ['administratively down', 'down'];
  return [i.rt.status === 'up' ? 'up' : 'down', i.rt.proto === 'up' ? 'up' : 'down'];
}

export function showIfIpBrief(d) {
  const L = [`${pad('Interface', 27)}${pad('IP-Address', 16)}OK? Method Status                Protocol`];
  for (const i of sortIfs(d)) {
    const [s, p] = stat(i);
    L.push(`${pad(i.name, 27)}${pad(i.ip ? ip(i.ip.addr) : 'unassigned', 16)}YES ${pad(i.ip ? 'CONFIG' : 'unset', 7)}${pad(s, 22)}${p}`);
  }
  return L.join('\n');
}

export function showNameif(d) {
  const L = [`${pad('Interface', 25)}${pad('Name', 25)}Security`];
  for (const i of sortIfs(d)) if (i.nameif) L.push(`${pad(i.name, 25)}${pad(i.nameif, 25)}${String(secOf(i)).padStart(3)}`);
  return L.join('\n');
}

export function showInterface(d, name) {
  const list = name ? [d.iface(name)].filter(Boolean) : sortIfs(d);
  if (name && !list.length) return `ERROR: % Invalid interface ${name}`;
  const L = [];
  for (const i of list) {
    const [s, p] = stat(i);
    L.push(`Interface ${i.name} "${i.nameif || ''}", is ${s}, line protocol is ${p}`);
    L.push(`  Hardware is Accelerator rev01, BW 1000 Mbps, DLY 10 usec`);
    L.push(`\tAuto-Duplex, Auto-Speed`);
    if (i.description) L.push(`\tDescription: ${i.description}`);
    L.push(`\tMAC address ${i.mac}, MTU ${i.nameif ? i.mtu ?? 1500 : 'not set'}`);
    L.push(`\tIP address ${i.ip ? `${ip(i.ip.addr)}, subnet mask ${maskOf(i.ip.prefix)}` : 'unassigned'}`);
    if (i.managementOnly) L.push('\tManagement-only interface. Blocked 0 through-the-device packets');
    if (i.sub && i.dot1q) L.push(`\tVLAN identifier ${i.dot1q.vlan}`);
    if (i.nameif) L.push(`  Traffic Statistics for "${i.nameif}":`, '\t0 packets input, 0 bytes', '\t0 packets output, 0 bytes', '\t0 packets dropped');
  }
  return L.join('\n');
}

// ---------------------------------------------------------------- route ----
const CODE = { C: 'C', L: 'L', S: 'S', 'S*': 'S*', O: 'O', 'O IA': 'O IA', 'O E2': 'O E2', 'O*E2': 'O*E2', D: 'D', R: 'R', B: 'B' };
export function showRoute(d, filter) {
  const nameOf = (ifn) => d.iface(ifn)?.nameif || ifn;
  const rib = (d.rt.rib || []).filter((r) => r.nh.every((h) => !h.ifname || d.iface(h.ifname)?.nameif));
  const L = [
    'Codes: L - local, C - connected, S - static, R - RIP, M - mobile, B - BGP',
    '       D - EIGRP, EX - EIGRP external, O - OSPF, IA - OSPF inter area ',
    '       N1 - OSPF NSSA external type 1, N2 - OSPF NSSA external type 2',
    '       E1 - OSPF external type 1, E2 - OSPF external type 2, V - VPN',
    '       i - IS-IS, su - IS-IS summary, L1 - IS-IS level-1, L2 - IS-IS level-2',
    '       ia - IS-IS inter area, * - candidate default, U - per-user static route',
    '       o - ODR, P - periodic downloaded static route, + - replicated route',
    '       SI - Static InterVRF',
  ];
  const def = rib.find((r) => r.net === 0 && r.len === 0);
  L.push(def ? `Gateway of last resort is ${def.nh[0].ip != null ? ip(def.nh[0].ip) : '0.0.0.0'} to network 0.0.0.0` : 'Gateway of last resort is not set', '');
  for (const r of rib) {
    const code = CODE[r.code] || r.code;
    if (filter === 'static' && !code.startsWith('S')) continue;
    if (filter === 'connected' && !(code === 'C' || code === 'L')) continue;
    if (filter && !['static', 'connected'].includes(filter) && !r.nh.some((h) => nameOf(h.ifname) === filter)) continue;
    const dst = `${ip(r.net)} ${maskOf(r.len)}`;
    if (code === 'C' || code === 'L') L.push(`${pad(code, 9)}${dst} is directly connected, ${nameOf(r.nh[0].ifname)}`);
    else r.nh.forEach((h, k) => L.push(`${k ? ' '.repeat(9 + dst.length + 1) : `${pad(code, 9)}${dst} `}[${r.ad}/${r.metric}] via ${ip(h.ip)}, ${nameOf(h.ifname)}`));
  }
  return L.join('\n');
}

// ---------------------------------------------------------------- xlate / conn ----
const idle = (t) => { const s = Math.max(0, Math.floor((Date.now() - (t || Date.now())) / 1000)); return `${Math.floor(s / 3600)}:${String(Math.floor(s / 60) % 60).padStart(2, '0')}:${String(s % 60).padStart(2, '0')}`; };

export function showXlate(d) {
  const A = asaCfg(d);
  const rows = [];
  // static translations exist as soon as they are configured
  for (const r of natRules(d)) {
    if (r.kind !== 'static' || !r.realSrc || r.mappedSrc === null) continue;
    const ms = r.mappedSrc === 'interface' ? (ifByNameif(d, r.mappedIf)?.ip ? [{ a: ifByNameif(d, r.mappedIf).ip.addr, b: ifByNameif(d, r.mappedIf).ip.addr }] : []) : r.mappedSrc;
    if (!ms.length || !r.realSrc.length) continue;
    const one = rangeSize(r.realSrc) === 1;
    const flags = `s${r.twice ? 'T' : ''}${r.realSrc[0].a === ms[0].a ? 'I' : ''}${r.svc ? 'r' : ''}`;
    const real = one ? ip(r.realSrc[0].a) : `${ip(r.realSrc[0].a)}-${ip(r.realSrc[r.realSrc.length - 1].b)}`;
    const mapped = rangeSize(ms) === 1 ? ip(ms[0].a) : `${ip(ms[0].a)}-${ip(ms[ms.length - 1].b)}`;
    if (r.svc) rows.push(`${r.svc.proto.toUpperCase()} PAT from ${r.realIf}:${real} ${r.svc.realPort}-${r.svc.realPort} to ${r.mappedIf}:${mapped} ${r.svc.mappedPort}-${r.svc.mappedPort}\n    flags ${flags} idle 0:00:00 timeout 0:00:00`);
    else rows.push(`NAT from ${r.realIf}:${real} to ${r.mappedIf}:${mapped}\n    flags ${flags} idle 0:00:00 timeout 0:00:00`);
  }
  for (const x of d.rt.asa?.xlates || []) {
    if (x.type === 'pat') rows.push(`${x.proto.toUpperCase()} PAT from ${x.realIf}:${ip(x.real)}/${x.realPort} to ${x.mappedIf}:${ip(x.mapped)}/${x.mappedPort} flags ri${x.twice ? 'T' : ''} idle ${idle(x.t)} timeout 0:00:30`);
    else rows.push(`NAT from ${x.realIf}:${ip(x.real)} to ${x.mappedIf}:${ip(x.mapped)}\n    flags i${x.twice ? 'T' : ''} idle ${idle(x.t)} timeout 3:00:00`);
  }
  void A;
  return [`${rows.length} in use, ${rows.length} most used`, 'Flags: D - DNS, e - extended, I - identity, i - dynamic, r - portmap,', '       s - static, T - twice, N - net-to-net', ...rows].join('\n');
}

export function showConn(d, opt) {
  const list = d.rt.asa?.conns || [];
  if (opt === 'count') return `${list.length} in use, ${list.length} most used`;
  const L = [`${list.length} in use, ${list.length} most used`, ''];
  for (const c of list) {
    const ini = { n: c.initIf, a: c.real.src, p: c.proto === 'icmp' ? c.pre.id : c.real.sport };
    const rsp = { n: c.respIf, a: c.real.dst, p: c.proto === 'icmp' ? 0 : c.real.dport };
    const [lo, hi] = c.outbound ? [rsp, ini] : [ini, rsp]; // lower-security side first
    const flags = c.proto === 'tcp' ? (c.outbound ? 'UIO' : 'UIOB') : c.proto === 'udp' ? '-' : '';
    if (c.proto === 'icmp') L.push(`ICMP ${lo.n} ${ip(lo.a)}:${lo.p} ${hi.n} ${ip(hi.a)}:${hi.p}, idle ${idle(c.last)}, bytes ${c.bytes}, flags ${flags}`);
    else L.push(`${c.proto.toUpperCase()} ${lo.n} ${ip(lo.a)}:${lo.p} ${hi.n} ${ip(hi.a)}:${hi.p}, idle ${idle(c.last)}, bytes ${c.bytes}, flags ${flags}`);
  }
  return L.join('\n');
}

// ---------------------------------------------------------------- access-list ----
export function showAccessList(d, name) {
  const A = asaCfg(d);
  const names = name ? [name] : Object.keys(A.acls);
  if (name && !A.acls[name]) return `ERROR: access-list <${name}> does not exist`;
  const L = ['access-list cached ACL log flows: total 0, denied 0 (deny-flow-max 4096)', '            alert-interval 300'];
  for (const n of names) {
    const list = A.acls[n];
    const elems = list.reduce((k, e) => k + (e.remark != null ? 0 : expandAce(d, e).length), 0);
    L.push(`access-list ${n}; ${elems} elements; name hash: ${hex8(n)}`);
    list.forEach((e, k) => {
      const head = `access-list ${n} line ${k + 1}`;
      if (e.remark != null) { L.push(`${head} remark ${e.remark}`); return; }
      const lines = expandAce(d, e);
      if (aclUsesObjects(e)) {
        L.push(`${head} extended ${fmtAce(e)} (hitcnt=${e.hits || 0}) ${hex8(n + fmtAce(e))}`);
        for (const x of lines) L.push(`  ${head} extended ${x.line} (hitcnt=${e.subHits?.[x.k] || 0}) ${hex8(n + x.line)}`);
      } else L.push(`${head} extended ${lines[0]?.line ?? fmtAce(e)} (hitcnt=${e.hits || 0}) ${hex8(n + fmtAce(e))}`);
    });
  }
  return L.join('\n');
}

// ---------------------------------------------------------------- nat ----
export function showNat(d, detail) {
  const rules = natRules(d);
  const L = [];
  const head = { 1: 'Manual NAT Policies (Section 1)', 2: 'Auto NAT Policies (Section 2)', 3: 'Manual NAT Policies Implicit (Section 3)' };
  for (const sec of [1, 2, 3]) {
    const rs = rules.filter((r) => r.sec === sec);
    if (!rs.length) continue;
    if (L.length) L.push('');
    L.push(head[sec]);
    for (const r of rs) {
      const t = r.obj ? `(${r.realIf}) to (${r.mappedIf}) source ${r.kind} ${r.obj} ${r.ref.mapped.iface ? 'interface' : r.ref.mapped.ip != null ? ip(r.ref.mapped.ip) : r.ref.mapped.obj}${r.svc ? ` service ${r.svc.proto} ${r.svc.realPort} ${r.svc.mappedPort}` : ''}${r.ifFallback ? ' interface' : ''}`
        : fmtTwiceNat(r.ref).replace(/^nat \(([^,]+),([^)]+)\)( after-auto)?/, '($1) to ($2)');
      L.push(`${r.idx} ${t}`);
      L.push(`    translate_hits = ${r.ref.hits?.tr || 0}, untranslate_hits = ${r.ref.hits?.un || 0}`);
      if (detail && r.realSrc) L.push(`    Source - Origin: ${r.realSrc.map((x) => (x.a === x.b ? `${ip(x.a)}/32` : `${ip(x.a)}-${ip(x.b)}`)).join(', ')}, Translated: ${r.mappedSrc === 'interface' ? 'interface' : (r.mappedSrc || []).map((x) => (x.a === x.b ? `${ip(x.a)}/32` : `${ip(x.a)}-${ip(x.b)}`)).join(', ')}`);
    }
  }
  return L.join('\n');
}

// ---------------------------------------------------------------- misc ----
export function showVersion(d) {
  const named = sortIfs(d);
  return [
    `Cisco Adaptive Security Appliance Software Version 9.8(4) `,
    'Firepower Extensible Operating System Version 2.2(2.97)',
    'Device Manager Version 7.8(2)',
    '',
    'Compiled on Wed 01-Jul-20 00:00 PDT by builders (xOC NetSim clean-room model)',
    'System image file is "disk0:/asa984-lfbff-k8.SPA"',
    'Config file at boot was "startup-config"',
    '',
    `${d.cfg.hostname} up 1 hour 12 mins`,
    '',
    'Hardware:   ASA5506, 4096 MB RAM, CPU Atom C2000 series 1250 MHz, 1 CPU (4 cores)',
    '',
    ...named.map((i, k) => ` ${k}: Ext: ${pad(i.name, 22)}: address is ${i.mac}, irq 255`),
    '',
    'Licensed features for this platform:',
    'Maximum Physical Interfaces       : Unlimited      perpetual',
    'Maximum VLANs                     : 5              perpetual',
    'Inside Hosts                      : Unlimited      perpetual',
    'Failover                          : Disabled       perpetual',
    '',
    `Serial Number: ${serialOf(d)}`,
    'Configuration register is 0x1',
  ].join('\n');
}

export function showFailover() {
  return ['Failover Off', 'Failover unit Primary', 'Failover LAN Interface: not Configured', 'Reconnect timeout 0:00:00', 'Poll frequency 1 seconds, holdtime 15 seconds', 'Interface Poll frequency 5 seconds, holdtime 25 seconds', 'Interface Policy 1', 'Monitored Interfaces 0 of 1049 maximum'].join('\n');
}

export function showServicePolicy(d) {
  const A = asaCfg(d);
  const L = [];
  const block = (pm, where) => {
    L.push('', `${where}: ${pm}`);
    for (const cl of A.policyMaps[pm]?.classes || []) {
      L.push(`  Class-map: ${cl.name}`);
      for (const x of cl.inspects || []) L.push(`    Inspect: ${x}, packet 0, lock fail 0, drop 0, reset-drop 0, 5-min-pkt-rate 0 pkts/sec, v6-fail-close 0 sctp-drop-override 0`);
    }
  };
  if (A.servicePolicy.global) block(A.servicePolicy.global, 'Global policy');
  for (const [n, pm] of Object.entries(A.servicePolicy.ifs)) block(pm, `Interface ${n}`);
  return L.join('\n');
}

export function showArp(d) {
  const L = [];
  for (const e of d.rt.arp.values()) {
    const i = d.iface(e.ifname);
    if (!i?.nameif) continue;
    L.push(`\t${i.nameif} ${ip(e.ip)} ${e.mac} 1`);
  }
  return L.join('\n');
}

export function showAspDrop(d) {
  const a = d.rt.asa?.asp || {};
  const NAMES = { 'acl-drop': 'Flow is denied by configured rule (acl-drop)', 'no-route': 'No route to host (no-route)', 'nat-xlate-failed': 'NAT failed (nat-xlate-failed)', 'tcp-not-syn': 'First TCP packet not SYN (tcp-not-syn)', 'mgmt-only': 'Dropped by management-only interface (mgmt-lockdown)' };
  const L = ['', 'Frame drop:'];
  for (const [k, v] of Object.entries(a)) L.push(`  ${pad(NAMES[k] || k, 60)}${String(v).padStart(10)}`);
  L.push('', 'Last clearing: Never', '', 'Flow drop:', '', 'Last clearing: Never');
  return L.join('\n');
}

export function showSsh(d, sessions) {
  const A = asaCfg(d);
  if (sessions) {
    const L = ['', 'SID Client IP       Version Mode Encryption Hmac          State           Username'];
    for (const s of d.rt.asa?.vty || []) if (!s.closed && s.proto === 'ssh') L.push(`${String(s.sid).padEnd(4)}${pad(ip(s.fromIp ?? 0), 16)}2.0     IN   aes256-ctr sha2-256      SessionStarted  ${s.user ?? s.username}`);
    return L.join('\n');
  }
  const L = [`Timeout: ${A.sshTimeout} minutes`, `Version allowed: ${A.sshVersion ?? '2'}`];
  for (const r of A.ssh) L.push(`${pad(ip(r.net), 16)}${pad(maskOf(r.len), 16)}${r.nameif}`);
  return L.join('\n');
}

export function nameifOf(d, ifn) {
  return d.iface(ifn)?.nameif || null;
}
export { addrOf };
