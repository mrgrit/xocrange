// [asa] ASA 9.x command line: modes "hostname>" / "#" / "(config)#" / "(config-if)#" and the object, class-map
// and policy-map submodes, its own grammar (same abbreviation / "?" / Tab engine as the IOS CLI), privileged
// commands usable from configuration mode (show, write, copy, ping, packet-tracer, clear), "ERROR: %" messages,
// login for console / ssh / telnet, save and reload. Independent of src/ios/cli.js (no import cycle).
import { Grammar, tokenize } from '../ios/grammar.js';
import { makeSecret, checkSecret } from '../ios/secrets.js';
import { parseIPv4, fmtIPv4, networkOf } from '../util/ip.js';
import { newDeviceConfig, newInterface, normalizeIfName } from '../model.js';
import { ping, traceroute, dnsResolve } from '../engine/forward.js';
import { lookup } from '../engine/l3.js';
import { endpointUp } from '../engine/l2.js';
import { mg, parseLevel } from '../engine/services.js';
import {
  asaCfg, asaRt, addr, netMask, ifByNameif, syncRoutes, parseService, parseAce, fmtAce, parseObjectNat, parseTwiceNat,
  sameTwice, portNum, parsePortOp, ICMP_TYPES, DEFAULT_INSPECTS, newAsaCfg,
} from './model.js';
import { packetTracer, clearConns } from './engine.js';
import * as SH from './show.js';

const ip = fmtIPv4;
export const AG = new Grammar();

const PROMPT = {
  user: '>', exec: '#', config: '(config)#', if: '(config-if)#', 'obj-net': '(config-network-object)#', 'obj-svc': '(config-service-object)#',
  'og-net': '(config-network-object-group)#', 'og-svc': '(config-service-object-group)#', cmap: '(config-cmap)#', pmap: '(config-pmap)#',
  'pmap-c': '(config-pmap-c)#', 'pmap-insp': '(config-pmap)#', 'pmap-insp-p': '(config-pmap-p)#',
};
const PARENT = { if: 'config', 'obj-net': 'config', 'obj-svc': 'config', 'og-net': 'config', 'og-svc': 'config', cmap: 'config', pmap: 'config', 'pmap-c': 'pmap', 'pmap-insp': 'config', 'pmap-insp-p': 'pmap-insp' };
const CONFIG_MODES = new Set(Object.keys(PROMPT).filter((m) => m !== 'user' && m !== 'exec'));
const C = ['config'];
const EXEC = ['user', 'exec'];
const PRIV = ['exec'];
const ERR = (m) => `ERROR: ${m}`;

// lines the ASA prints in every running-config and that carry no model state here
const BOILERPLATE = [
  /^names$/, /^name\s/, /^ftp mode passive$/, /^pager lines \d+$/, /^icmp unreachable /, /^(no )?asdm /, /^arp timeout \d+$/, /^(no )?arp permit-nonconnected$/,
  /^timeout /, /^user-identity /, /^no snmp-server (location|contact)$/, /^crypto ipsec security-association /, /^crypto ca trustpool policy$/,
  /^ssh stricthostkeycheck$/, /^ssh key-exchange /, /^console timeout \d+$/, /^(no )?threat-detection /, /^dynamic-access-policy-record /,
  /^prompt hostname/, /^(no )?call-home/, /^no failover$/, /^service-module /, /^license /, /^boot system /, /^no logging message /,
];

// ---------------------------------------------------------------- helpers ----
const A_ = (s) => asaCfg(s.dev);
function nameifIface(s, n) { return ifByNameif(s.dev, n); }
function needNameif(s, n) { return nameifIface(s, n) ? null : ERR(`'${n}' is not a valid interface name`); }
function ifaces(s) { return (s.ctx.ifaces || []).map((n) => s.dev.iface(n)).filter(Boolean); }
function sync(s) { syncRoutes(s.dev); }
function netArgs(a, m) {
  const nm = netMask(a, m);
  return nm && nm.host === nm.net ? nm : null;
}
function hashArg(pw, enc) { return enc ? pw : makeSecret(pw); }

// ---------------------------------------------------------------- exec ----
AG.add(EXEC, 'enable', (s) => s.enable());
AG.add(PRIV, 'disable', (s) => { s.mode = 'user'; });
AG.add(EXEC, ['exit', 'logout', 'quit'], (s) => s.logout());
AG.add(PRIV, 'configure terminal', (s) => { s.setMode('config'); });
AG.add(EXEC, 'terminal pager [lines] <n:NUM>', () => {});
AG.add(PRIV, ['copy running-config startup-config', 'write memory', 'write'], (s) => s.save());
AG.add(PRIV, 'write terminal', (s) => SH.asaRunningConfig(s.net, s.dev));
AG.add(PRIV, 'write erase', (s) => {
  s.pending = { kind: 'confirm', prompt: 'Erase configuration in flash memory? [confirm]', cb: (y) => { if (y) s.dev.startup = null; return y ? '[OK]' : ''; } };
});
AG.add(PRIV, 'reload [noconfirm]', (s, a) => {
  if (a.has('noconfirm')) return s.reload();
  const go = () => { s.pending = { kind: 'confirm', prompt: 'Proceed with reload? [confirm]', cb: (y) => (y ? s.reload() : '') }; return ''; };
  const dirty = SH.asaRunningConfig(s.net, s.dev).replace(/Cryptochecksum:.*\n/, '') !== (s.dev.startup ?? '').replace(/Cryptochecksum:.*\n/, '');
  if (dirty) { s.pending = { kind: 'ask', prompt: 'System config has been modified. Save? [Y]es/[N]o: ', cb: (v) => { if (/^y/i.test(v) || v === '') s.save(); return go(); } }; return ''; }
  return go();
});
AG.add(EXEC, 'ping <x:LINE>', (s, a) => s.ping(a.x));
AG.add(EXEC, 'traceroute <t:WORD>', (s, a) => s.trace(a.t));
AG.add(PRIV, 'packet-tracer input <x:LINE>', (s, a) => s.packetTracer(a.x));
AG.add(PRIV, 'clear conn [all] [address <ip:A.B.C.D>]', (s, a) => { clearConns(s.net, s.dev, (c) => a.ip == null || c.real.src === a.ip || c.real.dst === a.ip); });
AG.add(PRIV, 'clear xlate [<x:LINE>]', (s) => { const st = asaRt(s.dev); st.xlates = []; clearConns(s.net, s.dev); });
AG.add(PRIV, 'clear access-list [<n:WORD>] counters', (s, a) => {
  for (const [n, list] of Object.entries(A_(s).acls)) if (!a.n || a.n === n) for (const e of list) { e.hits = 0; e.subHits = {}; }
});
AG.add(PRIV, 'clear logging buffer', (s) => { s.dev.rt.logs = []; });
AG.add(PRIV, 'clear arp [<x:LINE>]', (s) => { s.dev.rt.arp.clear(); });
AG.add(PRIV, 'clear asp drop', (s) => { asaRt(s.dev).asp = {}; });
AG.add(PRIV, 'clear nat counters', (s) => { for (const o of Object.values(A_(s).objects)) if (o.nat) o.nat.hits = null; for (const r of A_(s).twice) r.hits = null; });
AG.add(PRIV, ['debug <x:LINE>', 'undebug all'], () => '');

// ---------------------------------------------------------------- show ----
const shw = (pat, fn, modes = EXEC) => AG.add(modes, `show ${pat}`, (s, a) => fn(s, a) ?? ERR("% Invalid input detected at '^' marker."));
shw('running-config [<x:LINE>]', (s, a) => SH.runSection(s.net, s.dev, (a.x || '').trim().split(/\s+/).filter(Boolean)), PRIV);
shw('startup-config', (s) => s.dev.startup ?? '', PRIV);
shw('version', (s) => SH.showVersion(s.dev));
shw('interface ip brief', (s) => SH.showIfIpBrief(s.dev));
shw('interface [<if:INTF>]', (s, a) => SH.showInterface(s.dev, a.if));
shw('ip address', (s) => {
  const rows = SH.sortIfs(s.dev).filter((i) => i.nameif && i.ip).map((i) => `${i.name.padEnd(23)}${i.nameif.padEnd(20)}${ip(i.ip.addr).padEnd(16)}${ip(prefixMask(i.ip.prefix)).padEnd(16)}CONFIG`);
  return ['System IP Addresses:', 'Interface              Name                IP address      Subnet mask     Method', ...rows, 'Current IP Addresses:', 'Interface              Name                IP address      Subnet mask     Method', ...rows].join('\n');
});
shw('nameif', (s) => SH.showNameif(s.dev));
shw('route [<x:WORD>]', (s, a) => SH.showRoute(s.dev, a.x));
shw('xlate [<x:LINE>]', (s) => SH.showXlate(s.dev));
shw('conn [(count|all|detail)]', (s, a) => SH.showConn(s.dev, a.has('count') ? 'count' : null));
shw('access-list [<n:WORD>]', (s, a) => SH.showAccessList(s.dev, a.n));
shw('nat [detail]', (s, a) => SH.showNat(s.dev, a.has('detail')));
shw('logging', (s) => {
  const m = s.dev.cfg.mgmt?.logging;
  const A = A_(s);
  const head = [`Syslog logging: ${m?.on ? 'enabled' : 'disabled'}`, '    Facility: 20', `    Timestamp logging: ${A.logging.timestamp ? 'enabled' : 'disabled'}`, `    Console logging: ${A.logging.console != null ? `level ${SH_level(A.logging.console)}` : 'disabled'}`,
    `    Buffer logging: ${A.logging.buffered != null ? `level ${SH_level(A.logging.buffered)}, ${s.dev.rt.logs.length} messages logged` : 'disabled'}`,
    `    Trap logging: ${m && !m.trapOff ? `level ${SH_level(m.trap)}, facility 20, ${s.dev.rt.mgmt?.trapLogged ?? 0} messages logged` : 'disabled'}`,
    ...(m?.hosts || []).map((h) => `        Logging to ${h.nameif} ${ip(h.ip)}`)];
  return [...head, ...s.dev.rt.logs.filter((l) => /^%ASA-/.test(l.msg)).map((l) => l.text || l.msg)].join('\n');
});
shw('ssh [sessions]', (s, a) => SH.showSsh(s.dev, a.has('sessions')));
shw('service-policy [<x:LINE>]', (s) => SH.showServicePolicy(s.dev));
shw('arp', (s) => SH.showArp(s.dev));
shw('failover [<x:LINE>]', () => SH.showFailover());
shw('asp drop', (s) => SH.showAspDrop(s.dev));
shw('crypto key mypubkey rsa', (s) => (s.dev.cfg.cryptoKey ? `Key pair was generated at: 00:00:00 UTC Dec 6 2026\nKey name: <Default-RSA-Key>\n Usage: General Purpose Key\n Modulus Size (bits): ${s.dev.cfg.cryptoKey.modulus}` : ''));
shw('history', (s) => s.history.slice(-20).join('\n'));
shw('clock', () => `${new Date().toUTCString()}`);
function SH_level(v) { return ['emergencies', 'alerts', 'critical', 'errors', 'warnings', 'notifications', 'informational', 'debugging'][v] || v; }
function prefixMask(len) { return len === 0 ? 0 : (0xffffffff << (32 - len)) >>> 0; }

// ---------------------------------------------------------------- global config ----
AG.add(C, 'hostname <h:WORD>', (s, a, neg) => { s.dev.cfg.hostname = neg ? 'ciscoasa' : a.h; });
AG.add(C, 'no hostname', (s) => { s.dev.cfg.hostname = 'ciscoasa'; }, { noOnly: true });
AG.add(C, 'domain-name <d:WORD>', (s, a, neg) => { A_(s).domainName = neg ? null : a.d; });
AG.add(C, 'enable password <pw:WORD> [level <l:0-15>] [(encrypted|pbkdf2)]', (s, a, neg) => { A_(s).enable = neg ? null : { hash: hashArg(a.pw, a.has('encrypted') || a.has('pbkdf2')) }; });
AG.add(C, 'no enable password', (s) => { A_(s).enable = null; }, { noOnly: true });
AG.add(C, 'passwd <pw:WORD> [(encrypted|pbkdf2)]', (s, a, neg) => { A_(s).passwd = neg ? null : { hash: hashArg(a.pw, a.has('encrypted') || a.has('pbkdf2')) }; });
AG.add(C, 'username <u:WORD> password <pw:WORD> [(encrypted|pbkdf2|nt-encrypted)] [privilege <n:0-15>]', (s, a, neg) => {
  if (neg) { delete s.dev.cfg.users[a.u]; return; }
  s.dev.cfg.users[a.u] = { hash: hashArg(a.pw, a.has('encrypted') || a.has('pbkdf2') || a.has('nt-encrypted')), privilege: a.n ?? 2 };
});
AG.add(C, 'username <u:WORD> [<x:LINE>]', (s, a, neg) => { if (neg) { delete s.dev.cfg.users[a.u]; return; } return ERR('% Incomplete command'); });
AG.add(C, 'interface <if:INTF>', (s, a) => {
  const d = s.dev;
  let n = a.if;
  if (!d.cfg.interfaces.has(n)) {
    const parent = n.split('.')[0];
    if (!n.includes('.') || !d.cfg.interfaces.has(parent)) return ERR(`% Invalid interface ${n}`);
    d.ensureIface(n);
  }
  s.setMode('if', { ifaces: [n] });
});
AG.add(C, 'same-security-traffic permit (inter-interface|intra-interface)', (s, a, neg) => { A_(s)[a.has('inter-interface') ? 'sameInter' : 'sameIntra'] = !neg; });
AG.add(C, 'object network <n:WORD>', (s, a, neg) => {
  const A = A_(s);
  if (neg) return delObject(s, a.n, 'network');
  const o = A.objects[a.n];
  if (o && o.type !== 'network') return ERR(`Object ${a.n} is already defined as a different type`);
  if (!o) A.objects[a.n] = { type: 'network', host: null, subnet: null, range: null, desc: null, nat: null };
  s.setMode('obj-net', { obj: a.n });
});
AG.add(C, 'object service <n:WORD>', (s, a, neg) => {
  const A = A_(s);
  if (neg) return delObject(s, a.n, 'service');
  const o = A.objects[a.n];
  if (o && o.type !== 'service') return ERR(`Object ${a.n} is already defined as a different type`);
  if (!o) A.objects[a.n] = { type: 'service', svc: null, desc: null };
  s.setMode('obj-svc', { obj: a.n });
});
AG.add(C, 'object-group network <n:WORD>', (s, a, neg) => {
  const A = A_(s);
  if (neg) return delGroup(s, a.n);
  const g = A.groups[a.n];
  if (g && g.type !== 'network') return ERR(`object-group ${a.n} is already defined as a different type`);
  if (!g) A.groups[a.n] = { type: 'network', proto: null, members: [], desc: null };
  s.setMode('og-net', { grp: a.n });
});
AG.add(C, 'object-group service <n:WORD> [(tcp|udp|tcp-udp)]', (s, a, neg) => {
  const A = A_(s);
  if (neg) return delGroup(s, a.n);
  const proto = a.has('tcp') ? 'tcp' : a.has('udp') ? 'udp' : a.has('tcp-udp') ? 'tcp-udp' : null;
  const g = A.groups[a.n];
  if (g && (g.type !== 'service' || g.proto !== proto)) return ERR(`object-group ${a.n} is already defined as a different type`);
  if (!g) A.groups[a.n] = { type: 'service', proto, members: [], desc: null };
  s.setMode('og-svc', { grp: a.n });
});

function inUse(s, name) {
  const A = A_(s);
  const uses = (sp) => sp && (sp.obj === name || sp.grp === name);
  for (const list of Object.values(A.acls)) for (const e of list) if (uses(e.src) || uses(e.dst) || uses(e.svc) || uses(e.dport)) return true;
  for (const r of A.twice) if ([r.srcReal, r.srcMapped, r.dst?.mapped, r.dst?.real].includes(name)) return true;
  for (const o of Object.values(A.objects)) if (o.nat?.mapped?.obj === name) return true;
  for (const g of Object.values(A.groups)) if (g.members.some((m) => m.obj === name || m.grp === name)) return true;
  return false;
}
function delObject(s, n, type) {
  const A = A_(s);
  if (!A.objects[n] || A.objects[n].type !== type) return ERR(`Object (${n}) does not exist`);
  if (inUse(s, n)) return ERR(`unable to delete object (${n}). Object is being used.`);
  delete A.objects[n];
}
function delGroup(s, n) {
  const A = A_(s);
  if (!A.groups[n]) return ERR(`object-group ${n} does not exist`);
  if (inUse(s, n)) return ERR(`object-group (${n}) is being used`);
  delete A.groups[n];
}

// access-list NAME [line N] extended ... / remark ...
AG.add(C, 'access-list <n:WORD> [line <ln:NUM>] extended <x:LINE>', (s, a, neg) => {
  const A = A_(s);
  const toks = tokenize(a.x).map((t) => t.s);
  const r = parseAce(s.dev, toks);
  if (r.error != null) return r.msg ? ERR(r.msg) : { invalidAt: tokenize(`access-list ${a.n}${a.ln != null ? ` line ${a.ln}` : ''} extended`).length + r.error };
  const list = A.acls[a.n] || [];
  const text = fmtAce(r.ace);
  if (neg) {
    const k = list.findIndex((e) => e.remark == null && fmtAce(e) === text);
    if (k < 0) return ERR(`access-list <${a.n}> entry does not exist`);
    list.splice(k, 1);
    if (!list.length) dropAcl(s, a.n);
    return;
  }
  if (list.some((e) => e.remark == null && fmtAce(e) === text)) return `WARNING: <${a.n}> found duplicate element`;
  if (a.ln != null && a.ln >= 1 && a.ln <= list.length) list.splice(a.ln - 1, 0, r.ace); else list.push(r.ace);
  A.acls[a.n] = list;
});
AG.add(C, 'access-list <n:WORD> [line <ln:NUM>] remark <x:LINE>', (s, a, neg) => {
  const A = A_(s);
  const list = A.acls[a.n] || [];
  if (neg) { const k = list.findIndex((e) => e.remark === a.x.trim()); if (k >= 0) list.splice(k, 1); if (!list.length) dropAcl(s, a.n); return; }
  const e = { remark: a.x.trim() };
  if (a.ln != null && a.ln >= 1 && a.ln <= list.length) list.splice(a.ln - 1, 0, e); else list.push(e);
  A.acls[a.n] = list;
});
AG.add(C, 'access-list <n:WORD>', (s, a) => { if (!A_(s).acls[a.n]) return ERR(`access-list <${a.n}> does not exist`); dropAcl(s, a.n); }, { noOnly: true });
function dropAcl(s, n) {
  const A = A_(s);
  delete A.acls[n];
  for (const m of [A.groupsIn, A.groupsOut]) for (const [k, v] of Object.entries(m)) if (v === n) delete m[k];
  if (A.groupGlobal === n) A.groupGlobal = null;
}
AG.add(C, 'access-group <n:WORD> (in|out) interface <ifn:WORD> [control-plane]', (s, a, neg) => {
  const A = A_(s);
  const map = a.has('in') ? A.groupsIn : A.groupsOut;
  if (neg) { if (map[a.ifn] === a.n) delete map[a.ifn]; return; }
  if (!A.acls[a.n]) return ERR(`access-list <${a.n}> does not exist`);
  const e = needNameif(s, a.ifn); if (e) return e;
  map[a.ifn] = a.n;
});
AG.add(C, 'access-group <n:WORD> global', (s, a, neg) => {
  const A = A_(s);
  if (neg) { if (A.groupGlobal === a.n) A.groupGlobal = null; return; }
  if (!A.acls[a.n]) return ERR(`access-list <${a.n}> does not exist`);
  A.groupGlobal = a.n;
});
AG.add(C, 'route <ifn:WORD> <net:WORD> <mask:WORD> <gw:A.B.C.D> [<ad:1-255>] [track <t:NUM>]', (s, a, neg) => {
  const A = A_(s);
  const nm = netArgs(a.net, a.mask);
  if (!nm) return ERR('Invalid destination address/mask');
  const e = needNameif(s, a.ifn); if (e && !neg) return e;
  const k = A.routes.findIndex((r) => r.nameif === a.ifn && r.net === nm.net && r.len === nm.len && r.gw === a.gw);
  if (neg) { if (k >= 0) A.routes.splice(k, 1); sync(s); return; }
  const r = { nameif: a.ifn, net: nm.net, len: nm.len, gw: a.gw, ad: a.ad ?? 1 };
  if (k >= 0) A.routes[k] = r; else A.routes.push(r);
  sync(s);
});
AG.add(C, 'nat <x:LINE>', (s, a, neg) => {
  const A = A_(s);
  const toks = tokenize(a.x).map((t) => t.s);
  const r = parseTwiceNat(s.dev, toks);
  if (r.error != null) return r.msg ? ERR(r.msg) : r.incomplete ? ERR('% Incomplete command') : { invalidAt: 1 + r.error };
  const n = r.nat;
  if (neg) {
    const k = A.twice.findIndex((x) => sameTwice(x, n));
    if (k < 0) return ERR('NAT rule does not exist');
    A.twice.splice(k, 1); return;
  }
  for (const f of [n.realIf, n.mappedIf]) if (f !== 'any' && !nameifIface(s, f)) return ERR(`'${f}' is not a valid interface name`);
  if (A.twice.some((x) => sameTwice(x, n))) return ERR('Duplicate NAT entry');
  const sec = A.twice.filter((x) => x.after === n.after);
  const line = n.line;
  n.line = null;
  if (line != null && line >= 1 && line <= sec.length) A.twice.splice(A.twice.indexOf(sec[line - 1]), 0, n); else A.twice.push(n);
});
// management access lists
for (const kind of ['ssh', 'telnet', 'http']) {
  AG.add(C, `${kind} <net:WORD> <mask:WORD> <ifn:WORD>`, (s, a, neg) => {
    const A = A_(s);
    const nm = netArgs(a.net, a.mask);
    if (!nm) return ERR('Invalid address/mask');
    const k = A[kind].findIndex((r) => r.net === nm.net && r.len === nm.len && r.nameif === a.ifn);
    if (neg) { if (k >= 0) A[kind].splice(k, 1); return; }
    const e = needNameif(s, a.ifn); if (e) return e;
    if (k < 0) A[kind].push({ net: nm.net, len: nm.len, nameif: a.ifn });
  });
}
AG.add(C, 'ssh version <v:1-2>', (s, a, neg) => { A_(s).sshVersion = neg ? null : a.v; });
AG.add(C, 'ssh timeout <t:1-60>', (s, a, neg) => { A_(s).sshTimeout = neg ? 5 : a.t; });
AG.add(C, 'ssh key-exchange group <x:WORD>', () => {});
AG.add(C, 'ssh stricthostkeycheck', () => {});
AG.add(C, 'telnet timeout <t:1-1440>', (s, a, neg) => { A_(s).telnetTimeout = neg ? 5 : a.t; });
AG.add(C, 'http server enable [<p:1-65535>]', (s, a, neg) => { A_(s).httpServer = !neg; });
AG.add(C, 'aaa authentication (ssh|telnet|http|serial|enable) console <srv:WORD>', (s, a, neg) => {
  const k = ['ssh', 'telnet', 'http', 'serial', 'enable'].find((x) => a.has(x));
  if (neg) delete A_(s).aaa[k]; else A_(s).aaa[k] = a.srv;
});
AG.add(C, 'aaa authorization exec <srv:WORD> [auto-enable]', (s, a, neg) => { if (neg) delete A_(s).aaa.exec; else A_(s).aaa.exec = { server: a.srv, auto: a.has('auto-enable') }; });
// logging
AG.add(C, 'logging enable', (s, a, neg) => { mg(s.dev).logging.on = !neg; });
AG.add(C, 'logging timestamp', (s, a, neg) => { A_(s).logging.timestamp = !neg; });
AG.add(C, 'logging (buffered|console) <l:WORD>', (s, a, neg) => {
  const k = a.has('buffered') ? 'buffered' : 'console';
  if (neg) { A_(s).logging[k] = null; return; }
  const v = parseLevel(a.l);
  if (v == null) return { invalidAt: 2 };
  A_(s).logging[k] = v;
});
AG.add(C, 'no logging (buffered|console)', (s, a) => { A_(s).logging[a.has('buffered') ? 'buffered' : 'console'] = null; }, { noOnly: true });
AG.add(C, 'logging trap <l:WORD>', (s, a, neg) => {
  const L = mg(s.dev).logging;
  if (neg) { L.trapOff = true; return; }
  const v = parseLevel(a.l);
  if (v == null) return { invalidAt: 2 };
  L.trap = v; L.trapOff = false;
});
AG.add(C, 'no logging trap', (s) => { mg(s.dev).logging.trapOff = true; }, { noOnly: true });
AG.add(C, 'logging host <ifn:WORD> <h:A.B.C.D> [<x:LINE>]', (s, a, neg) => {
  const L = mg(s.dev).logging;
  const k = L.hosts.findIndex((h) => h.ip === a.h);
  if (neg) { if (k >= 0) L.hosts.splice(k, 1); return; }
  const i = nameifIface(s, a.ifn);
  if (!i) return ERR(`'${a.ifn}' is not a valid interface name`);
  if (k < 0) L.hosts.push({ ip: a.h, port: 514, nameif: a.ifn });
  L.source = i.name;
});
AG.add(C, 'logging <x:LINE>', (s, a, neg) => { addExtra(s, `logging ${a.x}`, neg); });
// RSA key (kept outside the running-config, like on the ASA)
AG.add(C, 'crypto key generate rsa [general-keys] [label <l:WORD>] [modulus <m:NUM>] [noconfirm]', (s, a) => {
  const bits = a.m ?? 2048;
  if (![512, 768, 1024, 2048, 3072, 4096].includes(bits)) return { invalidAt: 5 };
  const make = () => { s.dev.cfg.cryptoKey = { modulus: bits }; return 'Keypair generation process begin. Please wait...'; };
  if (s.dev.cfg.cryptoKey && !a.has('noconfirm')) {
    s.pending = { kind: 'ask', prompt: 'WARNING: You have a RSA keypair already defined named <Default-RSA-Key>.\n\nDo you really want to replace them? [yes/no]: ', cb: (v) => (/^y/i.test(v) ? make() : '') };
    return '';
  }
  return `INFO: The name for the keys will be: <Default-RSA-Key>\n${make()}`;
});
AG.add(C, 'crypto key zeroize rsa [noconfirm]', (s) => { s.dev.cfg.cryptoKey = null; });
AG.add(C, 'crypto <x:LINE>', () => {});
// modular policy framework
AG.add(C, 'class-map <n:WORD>', (s, a, neg) => {
  const A = A_(s);
  if (neg) { delete A.classMaps[a.n]; return; }
  A.classMaps[a.n] ||= { match: null, desc: null };
  s.setMode('cmap', { cm: a.n });
});
AG.add(C, 'class-map type <x:LINE>', () => {});
AG.add(C, 'policy-map <n:WORD>', (s, a, neg) => {
  const A = A_(s);
  if (neg) { delete A.policyMaps[a.n]; return; }
  A.policyMaps[a.n] ||= { classes: [] };
  s.setMode('pmap', { pm: a.n });
});
AG.add(C, 'policy-map type inspect <t:WORD> <n:WORD>', (s) => { s.setMode('pmap-insp', {}); });
AG.add(C, 'service-policy <pm:WORD> global', (s, a, neg) => {
  const A = A_(s);
  if (neg) { if (A.servicePolicy.global === a.pm) A.servicePolicy.global = null; return; }
  if (!A.policyMaps[a.pm]) return ERR(`policy-map ${a.pm} does not exist`);
  A.servicePolicy.global = a.pm;
});
AG.add(C, 'service-policy <pm:WORD> interface <ifn:WORD>', (s, a, neg) => {
  const A = A_(s);
  if (neg) { delete A.servicePolicy.ifs[a.ifn]; return; }
  if (!A.policyMaps[a.pm]) return ERR(`policy-map ${a.pm} does not exist`);
  const e = needNameif(s, a.ifn); if (e) return e;
  A.servicePolicy.ifs[a.ifn] = a.pm;
});
// to-the-box ICMP: icmp permit|deny any|host A|A M [type] <nameif>
AG.add(C, 'icmp <x:LINE>', (s, a, neg) => {
  const t = tokenize(a.x).map((x) => x.s);
  const act = t[0]?.toLowerCase();
  if (act === 'unreachable') return;
  if (act !== 'permit' && act !== 'deny') return { invalidAt: 1 };
  let k = 1, net = 0, len = 0;
  if (t[k] === 'any') k++;
  else if (t[k] === 'host') { const h = parseIPv4(t[k + 1]); if (h == null) return { invalidAt: k + 2 }; net = h; len = 32; k += 2; } else { const nm = netArgs(t[k], t[k + 1]); if (!nm) return { invalidAt: k + 1 }; net = nm.net; len = nm.len; k += 2; }
  let type = null;
  if (t.length - k === 2) { type = t[k].toLowerCase(); if (ICMP_TYPES[type] == null) return { invalidAt: k + 1 }; k++; }
  const nameif = t[k];
  if (!nameif || t.length !== k + 1) return ERR('% Incomplete command');
  const A = A_(s);
  const same = (r) => r.action === act && r.net === net && r.len === len && r.type === type && r.nameif === nameif;
  if (neg) { A.icmp = A.icmp.filter((r) => !same(r)); return; }
  const e = needNameif(s, nameif); if (e) return e;
  if (!A.icmp.some(same)) A.icmp.push({ action: act, net, len, type, nameif });
});
AG.add(C, 'mtu <ifn:WORD> <n:64-9198>', (s, a, neg) => { const i = nameifIface(s, a.ifn); if (!i) return ERR(`'${a.ifn}' is not a valid interface name`); i.mtu = neg || a.n === 1500 ? null : a.n; });
AG.add(C, 'banner (motd|login|exec|asdm) <x:LINE>', (s, a) => { const k = ['motd', 'login', 'exec', 'asdm'].find((x) => a.has(x)); (A_(s).banner[k] ||= []).push(a.x); });
AG.add(C, 'no banner (motd|login|exec|asdm)', (s, a) => { const k = ['motd', 'login', 'exec', 'asdm'].find((x) => a.has(x)); A_(s).banner[k] = []; }, { noOnly: true });
AG.add(C, ['failover <x:LINE>', 'dns <x:LINE>', 'clock <x:LINE>', 'ntp <x:LINE>', 'snmp-server <x:LINE>', 'dhcpd <x:LINE>', 'ssh scopy enable', 'management-access <x:LINE>'], (s, a, neg, line) => {
  const text = line.trim().replace(/^no\s+/, '');
  if (/^failover$/.test(text) && !neg) return ERR('failover is not supported in this simulator (single unit); see "show failover"');
  addExtra(s, text, neg);
});
AG.add(C, 'failover', () => {}, { noOnly: true });
AG.add(C, 'clear configure <x:LINE>', (s, a) => clearConfigure(s, tokenize(a.x).map((t) => t.s)));
function addExtra(s, text, neg) {
  const A = A_(s);
  const k = A.extra.indexOf(text);
  if (neg) { if (k >= 0) A.extra.splice(k, 1); return; }
  if (k < 0) A.extra.push(text);
}

function clearConfigure(s, w) {
  const A = A_(s);
  const what = (w[0] || '').toLowerCase();
  const name = w[1];
  switch (what) {
    case 'all': resetConfig(s.dev); break;
    case 'access-list': if (name) dropAcl(s, name); else for (const n of Object.keys(A.acls)) dropAcl(s, n); break;
    case 'access-group': A.groupsIn = {}; A.groupsOut = {}; A.groupGlobal = null; break;
    case 'nat': A.twice = []; for (const o of Object.values(A.objects)) if (o.nat) o.nat = null; break;
    case 'object': for (const [n, o] of Object.entries(A.objects)) if ((!name || name === o.type || name === n) && !inUse(s, n)) delete A.objects[n]; break;
    case 'object-group': for (const n of Object.keys(A.groups)) if (!inUse(s, n)) delete A.groups[n]; break;
    case 'route': A.routes = []; sync(s); break;
    case 'ssh': A.ssh = []; break;
    case 'telnet': A.telnet = []; break;
    case 'http': A.http = []; A.httpServer = false; break;
    case 'username': s.dev.cfg.users = {}; break;
    case 'logging': { const L = mg(s.dev).logging; L.on = false; L.trapOff = true; L.hosts = []; A.logging = { timestamp: false, buffered: null, console: null }; break; }
    case 'aaa': A.aaa = {}; break;
    case 'icmp': A.icmp = []; break;
    case 'service-policy': A.servicePolicy = { global: null, ifs: {} }; break;
    case 'policy-map': A.policyMaps = {}; A.servicePolicy = { global: null, ifs: {} }; break;
    case 'class-map': A.classMaps = {}; break;
    default: return { invalidAt: 2 };
  }
}

// ---------------------------------------------------------------- interface ----
const IF = ['if'];
AG.add(IF, 'nameif <n:WORD>', (s, a, neg) => {
  const out = [];
  for (const i of ifaces(s)) {
    if (neg) { i.nameif = null; i.securityLevel = null; continue; }
    const other = ifByNameif(s.dev, a.n);
    if (other && other !== i) return ERR(`Name "${a.n}" is already used by interface ${other.name}`);
    i.nameif = a.n;
    if (i.securityLevel == null) {
      i.securityLevel = a.n.toLowerCase() === 'inside' ? 100 : 0;
      out.push(`INFO: Security level for "${a.n}" set to ${i.securityLevel} by default.`);
    }
  }
  sync(s);
  return out.join('\n');
});
AG.add(IF, 'no nameif', (s) => { for (const i of ifaces(s)) { i.nameif = null; i.securityLevel = null; } sync(s); }, { noOnly: true });
AG.add(IF, 'security-level <n:0-100>', (s, a, neg) => { for (const i of ifaces(s)) i.securityLevel = neg ? null : a.n; });
AG.add(IF, 'no security-level', (s) => { for (const i of ifaces(s)) i.securityLevel = null; }, { noOnly: true });
AG.add(IF, 'ip address <a:A.B.C.D> <m:A.B.C.D> [standby <sb:A.B.C.D>]', (s, a, neg) => {
  const nm = netMask(fmtIPv4(a.a), fmtIPv4(a.m));
  for (const i of ifaces(s)) {
    if (neg) { i.ip = null; continue; }
    if (!nm || nm.len > 30 && nm.len !== 31) return ERR('Invalid netmask');
    if (a.a === nm.net) return ERR('Invalid address, address cannot be the network address');
    i.ip = { addr: a.a, prefix: nm.len };
    i.standbyIp = a.sb ?? null;
  }
});
AG.add(IF, 'no ip address [<x:LINE>]', (s) => { for (const i of ifaces(s)) i.ip = null; }, { noOnly: true });
AG.add(IF, 'shutdown', (s, a, neg) => { for (const i of ifaces(s)) i.shutdown = !neg; });
AG.add(IF, 'description <x:LINE>', (s, a, neg) => { for (const i of ifaces(s)) i.description = neg ? '' : a.x; });
AG.add(IF, 'no description', (s) => { for (const i of ifaces(s)) i.description = ''; }, { noOnly: true });
AG.add(IF, 'management-only', (s, a, neg) => { for (const i of ifaces(s)) i.managementOnly = !neg; });
AG.add(IF, 'vlan <v:1-4094>', (s, a, neg) => {
  for (const i of ifaces(s)) {
    if (!i.sub) return ERR('vlan can only be configured on a subinterface');
    i.dot1q = neg ? null : { vlan: a.v, native: false };
  }
});
AG.add(IF, ['speed <x:WORD>', 'duplex <x:WORD>', 'mac-address <x:LINE>'], () => {});

// ---------------------------------------------------------------- objects ----
const ON = ['obj-net'], OS = ['obj-svc'], GN = ['og-net'], GS = ['og-svc'];
const curObj = (s) => A_(s).objects[s.ctx.obj];
const curGrp = (s) => A_(s).groups[s.ctx.grp];
AG.add(ON, 'host <h:A.B.C.D>', (s, a, neg) => { const o = curObj(s); Object.assign(o, { host: neg ? null : a.h, subnet: null, range: null }); });
AG.add(ON, 'subnet <n:A.B.C.D> <m:A.B.C.D>', (s, a, neg) => {
  const nm = netArgs(fmtIPv4(a.n), fmtIPv4(a.m));
  if (!nm) return ERR('IP address,mask doesn\'t pair');
  Object.assign(curObj(s), { host: null, subnet: neg ? null : { net: nm.net, len: nm.len }, range: null });
});
AG.add(ON, 'range <a:A.B.C.D> <b:A.B.C.D>', (s, a, neg) => {
  if (a.b < a.a) return ERR('Invalid range');
  Object.assign(curObj(s), { host: null, subnet: null, range: neg ? null : { a: a.a, b: a.b } });
});
AG.add([...ON, ...OS, ...GN, ...GS], 'description <x:LINE>', (s, a, neg) => { (s.ctx.obj ? curObj(s) : curGrp(s)).desc = neg ? null : a.x; });
AG.add(ON, 'nat <x:LINE>', (s, a, neg) => {
  const o = curObj(s);
  if (neg) { o.nat = null; return; }
  const toks = tokenize(a.x).map((t) => t.s);
  const r = parseObjectNat(s.dev, toks);
  if (r.error != null) return r.msg ? ERR(r.msg) : r.incomplete ? ERR('% Incomplete command') : { invalidAt: 1 + r.error };
  for (const f of [r.nat.realIf, r.nat.mappedIf]) if (f !== 'any' && !nameifIface(s, f)) return ERR(`'${f}' is not a valid interface name`);
  if (r.nat.mapped.iface && r.nat.mappedIf === 'any') return ERR('Cannot use interface keyword with any as the mapped interface');
  if (o.host == null && !o.subnet && !o.range) return ERR('Object has no address; configure host, subnet or range first');
  o.nat = r.nat;
});
AG.add(ON, 'no nat', (s) => { curObj(s).nat = null; }, { noOnly: true });
AG.add(OS, 'service <x:LINE>', (s, a, neg) => {
  const o = curObj(s);
  if (neg) { o.svc = null; return; }
  const r = parseService(tokenize(a.x).map((t) => t.s));
  if (r.error != null) return { invalidAt: 1 + r.error };
  o.svc = r.svc;
});
AG.add(GN, 'network-object host <h:A.B.C.D>', (s, a, neg) => member(s, { host: a.h }, neg));
AG.add(GN, 'network-object <n:A.B.C.D> <m:A.B.C.D>', (s, a, neg) => {
  const nm = netArgs(fmtIPv4(a.n), fmtIPv4(a.m));
  if (!nm) return ERR('IP address,mask doesn\'t pair');
  return member(s, nm.len === 32 ? { host: nm.net } : { net: nm.net, len: nm.len }, neg);
});
AG.add(GN, 'network-object object <o:WORD>', (s, a, neg) => (A_(s).objects[a.o]?.type === 'network' ? member(s, { obj: a.o }, neg) : ERR(`Object ${a.o} does not exist`)));
AG.add([...GN, ...GS], 'group-object <g:WORD>', (s, a, neg) => {
  const g = A_(s).groups[a.g];
  if (!g || g.type !== curGrp(s).type || a.g === s.ctx.grp) return ERR(`object-group ${a.g} does not exist or has a different type`);
  return member(s, { grp: a.g }, neg);
});
AG.add(GS, 'port-object (eq|range|lt|gt|neq) <x:LINE>', (s, a, neg, line) => {
  if (!curGrp(s).proto) return ERR('port-object is only valid in a service group with a protocol (tcp, udp, tcp-udp)');
  const toks = tokenize(line.replace(/^\s*no\s+/, '')).map((t) => t.s).slice(1);
  const p = parsePortOp(toks, 0);
  if (!p || p.error != null || p.n !== toks.length) return { invalidAt: 1 + (p?.error ?? 1) };
  return member(s, { port: p.spec }, neg);
});
AG.add(GS, 'service-object object <o:WORD>', (s, a, neg) => (A_(s).objects[a.o]?.type === 'service' ? member(s, { obj: a.o }, neg) : ERR(`Object ${a.o} does not exist`)));
AG.add(GS, 'service-object <x:LINE>', (s, a, neg) => {
  if (curGrp(s).proto) return ERR('service-object is only valid in a service group without a protocol');
  const r = parseService(tokenize(a.x).map((t) => t.s));
  if (r.error != null) return { invalidAt: 1 + r.error };
  return member(s, { svc: r.svc }, neg);
});
function member(s, m, neg) {
  const g = curGrp(s);
  const key = JSON.stringify(m);
  const k = g.members.findIndex((x) => JSON.stringify(x) === key);
  if (neg) { if (k >= 0) g.members.splice(k, 1); return; }
  if (k < 0) g.members.push(m);
}

// ---------------------------------------------------------------- class-map / policy-map ----
AG.add(['cmap'], 'match (default-inspection-traffic|any)', (s, a) => { A_(s).classMaps[s.ctx.cm].match = a.has('any') ? 'any' : 'default-inspection-traffic'; });
AG.add(['cmap'], 'match access-list <n:WORD>', (s, a) => { A_(s).classMaps[s.ctx.cm].match = `access-list ${a.n}`; });
AG.add(['cmap'], 'match port (tcp|udp) eq <p:WORD>', (s, a) => { const p = portNum(a.p); if (p == null) return { invalidAt: 4 }; A_(s).classMaps[s.ctx.cm].match = `port ${a.has('tcp') ? 'tcp' : 'udp'} eq ${a.p}`; });
AG.add(['cmap'], 'no match <x:LINE>', (s) => { A_(s).classMaps[s.ctx.cm].match = null; }, { noOnly: true });
AG.add(['cmap'], 'description <x:LINE>', (s, a, neg) => { A_(s).classMaps[s.ctx.cm].desc = neg ? null : a.x; });
AG.add(['pmap'], 'class <n:WORD>', (s, a, neg) => {
  const pm = A_(s).policyMaps[s.ctx.pm];
  if (neg) { pm.classes = pm.classes.filter((c) => c.name !== a.n); return; }
  if (a.n !== 'class-default' && !A_(s).classMaps[a.n]) return ERR(`class-map ${a.n} does not exist`);
  if (!pm.classes.some((c) => c.name === a.n)) pm.classes.push({ name: a.n, inspects: [] });
  s.setMode('pmap-c', { pm: s.ctx.pm, cls: a.n });
});
AG.add(['pmap'], 'description <x:LINE>', () => {});
const INSPECT = ['dns', 'ftp', 'h323', 'rsh', 'rtsp', 'esmtp', 'sqlnet', 'skinny', 'sunrpc', 'xdmcp', 'sip', 'netbios', 'tftp', 'ip-options', 'icmp', 'http', 'snmp', 'pptp', 'ctiqbe', 'dcerpc', 'mgcp', 'ils', 'radius-accounting', 'rtsp', 'gtp', 'ipsec-pass-thru', 'mmp', 'waas'];
function normInspect(x) {
  const t = tokenize(x).map((k) => k.s);
  const p = t[0]?.toLowerCase();
  if (!INSPECT.includes(p)) return null;
  if (p === 'icmp') return t[1]?.toLowerCase() === 'error' ? 'icmp error' : t.length === 1 ? 'icmp' : null;
  if (p === 'h323') return ['h225', 'ras'].includes(t[1]?.toLowerCase()) ? `h323 ${t[1].toLowerCase()}` + (t[2] ? ` ${t[2]}` : '') : null;
  return t.length <= 2 ? t.join(' ') : null;
}
AG.add(['pmap-c'], 'inspect <x:LINE>', (s, a, neg) => {
  const v = normInspect(a.x);
  if (!v) return { invalidAt: 1 };
  const cl = A_(s).policyMaps[s.ctx.pm].classes.find((c) => c.name === s.ctx.cls);
  const base = v.split(' ').slice(0, v.startsWith('h323') || v.startsWith('icmp') ? 2 : 1).join(' ');
  const k = cl.inspects.findIndex((x) => x === v || x.split(' ').slice(0, base.split(' ').length).join(' ') === base);
  if (neg) { if (k >= 0) cl.inspects.splice(k, 1); return; }
  if (k >= 0) cl.inspects[k] = v; else cl.inspects.push(v);
});
AG.add(['pmap-c'], ['set connection <x:LINE>', 'police <x:LINE>'], () => {});
AG.add(['pmap-insp'], 'parameters', (s) => { s.setMode('pmap-insp-p', s.ctx); });
AG.add(['pmap-insp', 'pmap-insp-p'], ['message-length <x:LINE>', 'match <x:LINE>', 'description <x:LINE>', 'tcp-inspection', 'dns-guard', 'protocol-enforcement', 'nat-rewrite'], () => {});

// ---------------------------------------------------------------- session ----
let sidSeq = 1;
export class AsaSession {
  constructor(net, dev, opts = {}) {
    this.net = net;
    this.dev = dev;
    this.mode = 'user';
    this.ctx = {};
    this.pending = null;
    this.history = [];
    this.remote = null;
    this.via = opts.via || 'console';
    this.proto = opts.proto || null;
    this.closed = false;
    this.username = opts.username || null;
    this.fromIp = opts.fromIp ?? null;
    asaCfg(dev);
  }

  start() {
    const A = A_(this);
    const out = [];
    for (const t of A.banner.motd) out.push(t);
    if (this.via === 'console' && A.aaa.serial === 'LOCAL') { this.beginLocalLogin(); out.push('', 'User Access Verification'); }
    if (this.via === 'vty' && this.proto === 'telnet') {
      if (A.aaa.telnet === 'LOCAL') { this.beginLocalLogin(); out.push('', 'User Access Verification'); }
      else this.beginPasswdLogin();
    }
    return out.join('\n');
  }

  beginLocalLogin(onOk) {
    let tries = 0;
    const askUser = () => {
      this.pending = { kind: 'ask', prompt: 'Username: ', cb: (u) => {
        this.pending = { kind: 'secret', prompt: 'Password: ', cb: (p) => {
          if (this.checkUser(u, p)) { this.loginOk(u); return onOk ? onOk() : 'Type help or \'?\' for a list of available commands.'; }
          this.loginFail(u);
          if (++tries >= 3) { if (this.via !== 'console') this.closed = true; else askUser(); return 'Login failed'; }
          askUser();
          return 'Login invalid';
        } };
        return '';
      } };
    };
    askUser();
  }

  beginPasswdLogin() {
    const A = A_(this);
    let tries = 0;
    const ask = () => {
      this.pending = { kind: 'secret', prompt: 'Password: ', cb: (p) => {
        if (A.passwd && checkSecret(A.passwd.hash, p)) { this.mode = 'user'; return 'Type help or \'?\' for a list of available commands.'; }
        if (++tries >= 3) { this.closed = true; return 'Login failed'; }
        ask();
        return 'Invalid password';
      } };
    };
    ask();
  }

  checkUser(u, p) {
    const user = this.dev.cfg.users[u];
    return !!user && (user.hash ? checkSecret(user.hash, p) : user.password === p);
  }

  loginOk(u) {
    const A = A_(this);
    this.username = u;
    const user = this.dev.cfg.users[u];
    this.mode = A.aaa.exec?.auto && (user?.privilege ?? 2) >= 15 ? 'exec' : 'user';
    if (this.via === 'vty') {
      const st = asaRt(this.dev);
      st.vty = st.vty.filter((x) => !x.closed);
      this.sid = sidSeq++;
      st.vty.push(this);
      const i = this.ingressIf;
      if (this.dev.cfg.mgmt?.logging.on) this.net.log(this.dev, `%ASA-6-605005: Login permitted from ${ip(this.fromIp ?? 0)}/${49152 + this.sid} to ${i?.nameif || 'inside'}:${ip(i?.ip?.addr ?? 0)}/${this.proto} for user "${u}"`);
    }
  }

  loginFail(u) {
    const i = this.ingressIf;
    if (this.via === 'vty' && this.dev.cfg.mgmt?.logging.on) this.net.log(this.dev, `%ASA-6-605004: Login denied from ${ip(this.fromIp ?? 0)}/${49152 + sidSeq} to ${i?.nameif || 'inside'}:${ip(i?.ip?.addr ?? 0)}/${this.proto} for user "${u}"`);
  }

  get user() { return this.username; }

  prompt() {
    if (this.pending) return this.pending.prompt;
    return `${this.dev.cfg.hostname}${PROMPT[this.mode] || '#'} `;
  }

  isSecret() { return this.pending?.kind === 'secret'; }

  setMode(mode, ctx) { this.mode = mode; this.ctx = ctx || {}; }

  input(raw) {
    if (this.pending) {
      const p = this.pending;
      this.pending = null;
      if (p.kind === 'confirm') return p.cb(raw.trim() === '' || /^y/i.test(raw.trim())) || '';
      return p.cb(raw.trim()) || '';
    }
    const line = raw.replace(/\t/g, ' ');
    if (!line.trim() || line.trim().startsWith('!') || line.trim().startsWith(':')) return '';
    this.history.push(line.trim());
    if (this.history.length > 50) this.history.shift();
    return this.run(line);
  }

  run(line) {
    let pipe = null;
    const pm = /^(.*?)\s\|\s*(include|inc|i|exclude|exc|e|begin|beg|b|grep)\s+(-v\s+)?(.*)$/.exec(line);
    if (pm && /^\s*sh/i.test(line)) {
      line = pm[1];
      const k = pm[2] === 'grep' ? (pm[3] ? 'e' : 'i') : pm[2][0];
      pipe = { kind: k, re: safeRe(pm[4].trim()) };
    }
    let out = this.dispatch(line);
    if (pipe && typeof out === 'string') {
      const L = out.split('\n');
      if (pipe.kind === 'i') out = L.filter((l) => pipe.re.test(l)).join('\n');
      else if (pipe.kind === 'e') out = L.filter((l) => !pipe.re.test(l)).join('\n');
      else { const k = L.findIndex((l) => pipe.re.test(l)); out = k < 0 ? '' : L.slice(k).join('\n'); }
    }
    return out;
  }

  dispatch(line) {
    const inConfig = CONFIG_MODES.has(this.mode);
    const toks = tokenize(line);
    if (inConfig && /^\s*end\s*$/i.test(line)) { this.setMode('exec'); this.net.changed(); return ''; }
    if (inConfig && /^\s*exit\s*$/i.test(line)) {
      const par = PARENT[this.mode];
      if (this.mode === 'config') this.setMode('exec');
      else if (par === 'pmap') this.setMode('pmap', { pm: this.ctx.pm });
      else if (par === 'pmap-insp') this.setMode('pmap-insp', {});
      else this.setMode(par || 'config');
      return '';
    }
    let p = AG.parse(this.mode, line);
    let fell = null;
    if (p.error && inConfig && this.mode !== 'config') { const p2 = AG.parse('config', line); if (p2.cmd) { p = p2; fell = 'config'; } }
    if (p.error && inConfig) { const p3 = AG.parse('exec', line); if (p3.cmd) { p = p3; fell = 'exec'; } }
    if (p.empty) return '';
    if (p.error) {
      if (p.caret != null) return `${' '.repeat(this.prompt().length + p.caret)}^\nERROR: ${p.error}`;
      return `ERROR: ${p.error.replace(/\.$/, '')}`;
    }
    if (fell === 'config') this.setMode('config');
    let res;
    try { res = p.cmd.handler(this, p.args, p.negate, line); } catch (e) { res = `ERROR: internal simulator error: ${e.message}`; }
    if (res && typeof res === 'object' && res.invalidAt != null) {
      const at = toks[Math.min(res.invalidAt + (p.negate ? 1 : 0), toks.length - 1)]?.at ?? 0;
      return `${' '.repeat(this.prompt().length + at)}^\nERROR: % Invalid input detected at '^' marker.`;
    }
    if (inConfig && fell !== 'exec') this.net.changed();
    return res == null ? '' : String(res);
  }

  help(line) {
    const h = AG.help(this.mode, line);
    if (!CONFIG_MODES.has(this.mode) || this.mode === 'config') return h;
    const g = AG.help('config', line);
    return /Unrecognized/.test(h) ? g : h;
  }

  complete(line) { return AG.complete(this.mode, line) ?? (CONFIG_MODES.has(this.mode) ? AG.complete('config', line) ?? AG.complete('exec', line) : null); }

  enable() {
    if (this.mode === 'exec') return '';
    const A = A_(this);
    let tries = 0;
    const ask = () => {
      this.pending = { kind: 'secret', prompt: 'Password: ', cb: (v) => {
        const ok = A.enable ? checkSecret(A.enable.hash, v) : v === '';
        if (ok) { this.mode = 'exec'; return ''; }
        if (++tries >= 3) return 'Access denied.';
        ask();
        return 'Invalid password';
      } };
    };
    ask();
    return '';
  }

  logout() {
    if (this.via !== 'console') { this.closed = true; return ''; }
    if (this.mode === 'exec') { this.mode = 'user'; return ''; }
    this.mode = 'user'; this.ctx = {};
    return `\nLogoff\n\n${this.start() || ''}`;
  }

  save() {
    this.dev.startup = SH.asaRunningConfig(this.net, this.dev);
    const sum = /Cryptochecksum:(\w+)/.exec(this.dev.startup)?.[1] || '';
    return `Building configuration...\nCryptochecksum: ${sum.match(/.{1,8}/g)?.join(' ') || ''} \n\n${this.dev.startup.length} bytes copied in 0.140 secs\n[OK]`;
  }

  reload() {
    resetConfig(this.dev);
    if (this.dev.startup) asaApplyConfig(this.net, this.dev, this.dev.startup);
    this.net.changed();
    this.mode = 'user';
    this.ctx = {};
    return '\nProceed with reload? [confirm]\n\n***\n*** --- START GRACEFUL SHUTDOWN ---\nShutting down isakmp\nShutting down webvpn\nShutting down File system\n\n***\n*** --- SHUTDOWN NOW ---\nRebooting....\n\nBooting the image: disk0:/asa984-lfbff-k8.SPA\n';
  }

  resolve(t) {
    const v = parseIPv4(t);
    if (v != null) return { ip: v };
    const r = dnsResolve(this.net, this.dev, t);
    return r.ip != null ? { ip: r.ip } : { error: `ERROR: % Invalid Hostname` };
  }

  ping(x) {
    const t = tokenize(x).map((k) => k.s);
    let k = 0, ifn = null;
    if (t.length > 1 && parseIPv4(t[0]) == null && ifByNameif(this.dev, t[0])) { ifn = t[0]; k = 1; }
    const target = t[k];
    if (!target) return ERR('% Incomplete command');
    let count = 5, size = 100;
    for (let j = k + 1; j < t.length; j += 2) {
      const w = t[j].toLowerCase(), v = Number(t[j + 1]);
      if (w === 'repeat' && v > 0) count = v; else if (w === 'size' && v > 0) size = v; else if (w !== 'timeout' && w !== 'data' && w !== 'validate') return { invalidAt: j + 1 };
    }
    const r = this.resolve(target);
    if (r.error) return r.error;
    const src = ifn ? ifByNameif(this.dev, ifn)?.ip?.addr : undefined;
    const res = ping(this.net, this.dev, r.ip, { count, size, source: src });
    this.net.markDirtyIfNeeded?.();
    const marks = res.map((e) => (e.r === '!' ? '!' : '?')).join('');
    const ok = res.filter((e) => e.r === '!').length;
    return ['Type escape sequence to abort.', `Sending ${count}, ${size}-byte ICMP Echos to ${ip(r.ip)}, timeout is 2 seconds:`, marks.match(/.{1,70}/g).join('\n'), `Success rate is ${Math.floor((ok * 100) / count)} percent (${ok}/${count})${ok ? ', round-trip min/avg/max = 1/1/1 ms' : ''}`].join('\n');
  }

  trace(t) {
    const r = this.resolve(t);
    if (r.error) return r.error;
    const hops = traceroute(this.net, this.dev, r.ip, { maxHops: 30, stopOnTimeout: true });
    const L = ['', 'Type escape sequence to abort.', `Tracing the route to ${ip(r.ip)}`, ''];
    hops.forEach((h, k) => L.push(h.r === '.' ? ` ${k + 1}   *  *  *` : ` ${k + 1}  ${ip(h.from)} 0 msec 0 msec 0 msec${h.r === 'U' ? ' !H' : ''}`));
    return L.join('\n');
  }

  // packet-tracer input <nameif> icmp <src> <type> <code> <dst> | tcp|udp <src> <sport> <dst> <dport> [detailed]
  packetTracer(x) {
    const t = tokenize(x).map((k) => k.s);
    const nameif = t[0];
    if (!nameif) return ERR('% Incomplete command');
    if (!ifByNameif(this.dev, nameif)) return ERR(`interface name ${nameif} does not exist`);
    const proto = t[1]?.toLowerCase();
    const detailed = /^detail/i.test(t[t.length - 1] || '');
    const src = parseIPv4(t[2]);
    if (src == null) return { invalidAt: 4 };
    let pkt;
    if (proto === 'icmp') {
      const type = Number(t[3]), code = Number(t[4]);
      const dst = parseIPv4(t[5]);
      if (!Number.isInteger(type) || !Number.isInteger(code) || dst == null) return ERR('% Incomplete command');
      const name = Object.entries({ 0: 'echo-reply', 3: 'unreachable', 8: 'echo', 11: 'time-exceeded' }).find(([k]) => Number(k) === type)?.[1] || 'echo';
      pkt = { src, dst, proto: 'icmp', icmpType: name, id: 1, ttl: 64 };
    } else if (proto === 'tcp' || proto === 'udp') {
      const sport = portNum(t[3]), dst = parseIPv4(t[4]), dport = portNum(t[5]);
      if (sport == null || dst == null || dport == null) return ERR('% Incomplete command');
      pkt = { src, dst, proto, sport, dport, id: 0, ttl: 64 };
    } else return { invalidAt: 3 };
    const route = (dst) => {
      const r = lookup(this.dev, dst);
      if (!r) return { fail: 'noroute' };
      if (r.code === 'L') return { local: true };
      const h = r.nh[0];
      const iface = this.dev.iface(h.ifname);
      if (!iface || !endpointUp(iface)) return { fail: 'noroute' };
      return { iface, nh: r.code === 'C' || h.ip == null ? dst : h.l2 ?? h.ip };
    };
    return packetTracer(this.net, this.dev, nameif, pkt, route, detailed);
  }
}

function safeRe(s) {
  try { return new RegExp(s, 'i'); } catch { return new RegExp(s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'i'); }
}

// factory default of a blank unit (reload without startup-config, "clear configure all")
export function resetConfig(d) {
  const ifs = d.cfg.interfaces;
  const key = d.cfg.cryptoKey;
  d.cfg = newDeviceConfig('asa', 'ciscoasa');
  for (const p of d.ports) { const i = newInterface(p, 'asa'); i.mac = ifs.get(p)?.mac || d.baseMac; d.cfg.interfaces.set(p, i); }
  d.cfg.cryptoKey = key;
  d.cfg.interfaces.get('Management1/1').managementOnly = true;
  d.cfg.asa = null;
  asaCfg(d);
  d.rt.asa = null;
  d.rt.arp.clear();
}

// power cycle: the running configuration is lost, the startup-config is loaded again
export function asaPowerCycle(net, d) {
  resetConfig(d);
  if (d.startup) asaApplyConfig(net, d, d.startup);
  net.changed();
  return '\nRom image verified correctly\n\nCisco Systems ROMMON, Version 1.1.8\n\nUse BREAK or ESC to interrupt boot.\nUse SPACE to begin boot immediately.\n\nLaunching BootLoader...\nBooting the image: disk0:/asa984-lfbff-k8.SPA\n\nType help or \'?\' for a list of available commands.\n';
}

// Management1/1 is management-only on a new unit
export function asaInit(d) {
  asaCfg(d);
  const m = d.cfg.interfaces.get('Management1/1');
  if (m && m.managementOnly == null) m.managementOnly = true;
}

// Apply a block of ASA configuration text (show running-config). At boot (default) every interface the
// text lists comes up unless it says "shutdown", as on the ASA.
export function asaApplyConfig(net, d, text, opts = {}) {
  asaInit(d);
  const s = new AsaSession(net, d, { via: 'console' });
  s.mode = 'config';
  const errors = [];
  net.batch(() => {
    for (const raw of String(text).split(/\r?\n/)) {
      const line = raw.replace(/\s+$/, '');
      const tl = line.trim();
      if (!tl || tl.startsWith('!') || tl.startsWith(':') || /^(ASA Version|Cryptochecksum|end$)/.test(tl)) continue;
      if (!/^\s/.test(line)) s.setMode('config');
      if (s.mode === 'config' && BOILERPLATE.some((re) => re.test(tl))) continue;
      const out = s.input(tl);
      if (!opts.merge && /^interface\s/i.test(tl) && s.mode === 'if') for (const n of s.ctx.ifaces) { const i = d.iface(n); if (i) i.shutdown = false; }
      if (s.pending) s.pending = null;
      if (/ERROR:/.test(out)) errors.push({ line: tl, out });
    }
  });
  syncRoutes(d);
  net.changed();
  return errors;
}

// Interactive session for a TCP management login that tcpConnect() accepted (ssh / telnet from a host or
// a router). Returns {session, text}.
export function asaRemote(net, conn, ipStr, proto, user) {
  const s = new AsaSession(net, conn.dev, { via: 'vty', proto, fromIp: conn.srcIp, username: user });
  s.peerLabel = ipStr;
  s.ingressIf = l3IfFor(conn.dev, conn.dstIp);
  if (proto === 'ssh') {
    let tries = 0;
    const ask = () => {
      s.pending = { kind: 'secret', prompt: `${user}@${ipStr}'s password: `, cb: (p) => {
        if (s.checkUser(user, p)) { s.loginOk(user); return 'Type help or \'?\' for a list of available commands.'; }
        s.loginFail(user);
        if (++tries >= 3) { s.closed = true; return '% Authentication failed.'; }
        ask();
        return 'Permission denied, please try again.';
      } };
    };
    ask();
    return { session: s, text: '' };
  }
  const text = s.start();
  return { session: s, text };
}

function l3IfFor(d, addrIp) {
  for (const i of d.cfg.interfaces.values()) if (i.ip?.addr === addrIp) return i;
  return null;
}

export const asaFactory = { runningConfig: SH.asaRunningConfig, applyConfig: asaApplyConfig };
export { newAsaCfg, DEFAULT_INSPECTS, networkOf, normalizeIfName };
