// Management-plane exchanges: NTP, syslog, RADIUS/TACACS+ login.
// Each one is a request (and, where the protocol has one, a reply) carried by
// sendPacket, so ACLs, NAT and routing decide whether it gets through.
import { sendPacket, sourceFor } from './forward.js';
import { addrOf } from './l3.js';
import { fmtIPv4 } from '../util/ip.js';
import { checkSecret } from '../ios/secrets.js';

export const LEVELS = ['emergencies', 'alerts', 'critical', 'errors', 'warnings', 'notifications', 'informational', 'debugging'];

// parse "informational" / "info" / "6" -> 6, or null
export function parseLevel(tok) {
  if (tok == null) return null;
  const t = String(tok).toLowerCase();
  if (/^[0-7]$/.test(t)) return Number(t);
  const k = LEVELS.findIndex((l) => l.startsWith(t));
  return k < 0 || !t ? null : k;
}

// Management config of a router/switch, created on first use so that
// newDeviceConfig() (and therefore "reload") does not need to know about it.
export function mg(d) {
  const c = d.cfg;
  if (!c.mgmt) {
    c.mgmt = {
      ts: { log: null, debug: null }, // "datetime msec" style option strings, null = off
      clock: { tz: null, offset: 0, set: false }, // tz: {name, h, m}
      logging: { on: true, buffered: null, bufSize: null, console: null, monitor: null, trap: 6, trapOff: false, hosts: [], source: null, extra: [] },
      ntp: { servers: [], master: null, authenticate: false, keys: {}, trusted: [], source: null, updateCalendar: false, extra: [] },
      snmp: { communities: [], location: null, contact: null, hosts: [], traps: [], extra: [] },
      aaa: { newModel: false, login: {}, extra: [], servers: [], groups: {}, radiusKey: null, tacacsKey: null, radiusSource: null, tacacsSource: null },
      lldp: { timer: null, holdtime: null, reinit: null },
      monitor: {}, // id -> {sources: [{if, dir}], vlans: [{v, dir}], dest: null}
      qos: { classMaps: {}, policyMaps: {} }, // config only, no effect on forwarding
      enableLevels: {}, // level -> {hash}
      privCmds: [], // raw "privilege exec level N cmd" lines
    };
  }
  return c.mgmt;
}

export function severityOf(msg) {
  const m = /%[A-Z0-9_]+-(\d)-/.exec(msg);
  return m ? Number(m[1]) : 6;
}

let seq = 1;
const ttlOf = (d) => (d.isHost ? 128 : 255);

function srcAddr(d, ifname) {
  if (!ifname) return undefined;
  const i = d.iface(ifname);
  return i ? addrOf(d, i)?.addr ?? undefined : undefined;
}

// One-way datagram from d to dst. Returns {ok, dev, clientIp, pkt} on delivery.
export function deliver(net, d, dst, proto, dport, src) {
  const s = src ?? sourceFor(net, d, dst);
  if (s == null) return { ok: false, reason: 'noroute' };
  const sport = 49152 + (seq++ % 16000);
  const r = sendPacket(net, d, { src: s, dst, proto, sport, dport, ttl: ttlOf(d), id: 0 }, { ignoreArpMiss: true });
  if (!r.delivered) return { ok: false, reason: r.fail };
  return { ok: true, dev: r.delivered.dev, clientIp: r.delivered.pkt.src, pkt: r.delivered.pkt };
}

// Request and reply. The reply is only sent when serve(dev, request) says so.
export function exchange(net, d, dst, proto, dport, src, serve = () => true) {
  const r = deliver(net, d, dst, proto, dport, src);
  if (!r.ok) return r;
  const S = r.dev, q = r.pkt;
  const ans = serve(S, q);
  if (!ans) return { ok: false, reason: 'noanswer', dev: S, clientIp: q.src };
  const back = sendPacket(net, S, { src: q.dst, dst: q.src, proto, sport: q.dport, dport: q.sport, ttl: ttlOf(S), id: 0, ack: proto === 'tcp' }, { ignoreArpMiss: true });
  if (!back.delivered || back.delivered.dev !== d) return { ok: false, reason: 'noreply', dev: S, clientIp: q.src };
  return { ok: true, dev: S, clientIp: q.src, answer: ans };
}

// ---------------------------------------------------------------- NTP ----
// Sync state is cached per control-plane run: net.cache.flood is replaced on
// every Network.update(), which is exactly when reachability can change.
const ntpCache = new WeakMap();
const UNSYNC = { synced: false, stratum: 16, ref: null, peer: null, timeDev: null, assoc: [] };

function keyOk(d, srv, S) {
  const n = mg(d).ntp;
  if (!n.authenticate) return true;
  const k = srv.key;
  if (k == null || !n.trusted.includes(k) || n.keys[k] == null) return false;
  const theirs = S.isHost ? (S.host.services.ntp?.keyId === k ? S.host.services.ntp.key : null) : S.cfg.mgmt?.ntp.keys[k] ?? null;
  return theirs === n.keys[k];
}

function queryNtp(net, d, srv, depth) {
  const n = mg(d).ntp;
  const src = srcAddr(d, srv.source || n.source);
  let info = null;
  const ex = exchange(net, d, srv.ip, 'udp', 123, src, (S) => {
    if (S.isHost) {
      if (!S.host.services.ntp?.enabled) return null;
      info = { st: 1, ref: '.LOCL.', S };
    } else {
      const st = ntpState(net, S, depth + 1);
      if (!st.synced) return null;
      info = { st: st.stratum, ref: st.ref, S };
    }
    return info;
  });
  if (!ex.ok) return { ok: false, reason: ex.reason === 'noanswer' ? 'noservice' : 'unreachable' };
  if (!keyOk(d, srv, ex.dev)) return { ok: false, reason: 'auth', st: info.st, ref: info.ref };
  if (info.st >= 15) return { ok: false, reason: 'stratum', st: info.st, ref: info.ref };
  return { ok: true, st: info.st, ref: info.ref, timeDev: info.S };
}

export function ntpState(net, d, depth = 0) {
  if (d.isHost) return d.host.services.ntp?.enabled ? { synced: true, stratum: 1, ref: '.LOCL.', timeDev: null, assoc: [] } : UNSYNC;
  const n = d.cfg.mgmt?.ntp;
  if (!n) return UNSYNC;
  let m = ntpCache.get(net.cache.flood);
  if (!m) { m = new Map(); ntpCache.set(net.cache.flood, m); }
  if (m.has(d.id)) return m.get(d.id);
  if (depth > 8) return UNSYNC;
  m.set(d.id, UNSYNC); // breaks client<->server loops
  const assoc = [];
  let best = null;
  const list = [...n.servers].sort((a, b) => (b.prefer ? 1 : 0) - (a.prefer ? 1 : 0));
  for (const srv of list) {
    const r = queryNtp(net, d, srv, depth);
    const a = { ip: srv.ip, st: r.st ?? 16, ref: r.ref ?? '.INIT.', reach: r.ok ? 377 : 0, ok: r.ok, reason: r.reason, sel: false, peer: !!srv.peer };
    if (!r.ok) { a.st = 16; if (r.reason !== 'auth') a.ref = '.INIT.'; }
    assoc.push(a);
    if (r.ok && (!best || r.st < best.r.st)) best = { r, a };
  }
  let st;
  if (best) {
    best.a.sel = true;
    for (const a of assoc) if (a.ok && !a.sel) a.cand = true;
    st = { synced: true, stratum: best.r.st + 1, ref: fmtIPv4(best.a.ip), peer: best.a.ip, timeDev: best.r.timeDev, assoc };
  } else if (n.master != null) {
    st = { synced: true, stratum: n.master, ref: '127.127.1.1', peer: null, timeDev: null, master: true, assoc };
  } else st = { ...UNSYNC, assoc };
  m.set(d.id, st);
  return st;
}

// Current time on a device in ms since epoch (UTC), following the NTP chain.
export function deviceNow(net, d, depth = 0) {
  if (d.isHost || depth > 10) return Date.now();
  const st = ntpState(net, d);
  if (st.synced && st.timeDev && !st.master) return deviceNow(net, st.timeDev, depth + 1);
  return Date.now() + (d.cfg.mgmt?.clock.offset || 0);
}

// true when the clock is "authoritative" (no leading '*' in show clock)
export function clockValid(net, d) {
  const m = d.cfg.mgmt;
  return !!(m && (m.clock.set || ntpState(net, d).synced));
}

const MON = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
const DAY = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
const p2 = (n) => String(n).padStart(2, '0');

function local(net, d) {
  const tz = d.cfg.mgmt?.clock.tz;
  const off = tz ? (tz.h * 60 + Math.sign(tz.h || 1) * (tz.m || 0)) * 60000 : 0;
  return { t: new Date(deviceNow(net, d) + off), name: tz ? tz.name : 'UTC' };
}

// "*12:34:56.789 UTC Sat Dec 5 2026"
export function fmtClock(net, d) {
  const { t, name } = local(net, d);
  const hms = `${p2(t.getUTCHours())}:${p2(t.getUTCMinutes())}:${p2(t.getUTCSeconds())}.${String(t.getUTCMilliseconds()).padStart(3, '0')}`;
  return `${clockValid(net, d) ? '' : '*'}${hms} ${name} ${DAY[t.getUTCDay()]} ${MON[t.getUTCMonth()]} ${t.getUTCDate()} ${t.getUTCFullYear()}`;
}

// log timestamp per "service timestamps log datetime [msec] [show-timezone] [year]"
export function fmtStamp(net, d, opts) {
  if (/^uptime/.test(opts || '')) {
    const up = Math.floor((Date.now() - (d.rt.bootT ||= Date.now())) / 1000);
    return `${p2(Math.floor(up / 3600))}:${p2(Math.floor(up / 60) % 60)}:${p2(up % 60)}`;
  }
  const { t, name } = local(net, d);
  const o = ` ${opts || ''} `;
  let s = `${MON[t.getUTCMonth()]} ${String(t.getUTCDate()).padStart(2)}${o.includes(' year ') ? ' ' + t.getUTCFullYear() : ''} ${p2(t.getUTCHours())}:${p2(t.getUTCMinutes())}:${p2(t.getUTCSeconds())}`;
  if (o.includes(' msec ')) s += `.${String(t.getUTCMilliseconds()).padStart(3, '0')}`;
  if (o.includes(' show-timezone ')) s += ` ${name}`;
  return `${clockValid(net, d) ? '' : '*'}${s}`;
}

// parse "clock set 13:45:00 5 Dec 2026" / "13:45:00 Dec 5 2026" -> ms or null
export function parseClockSet(text) {
  const t = text.trim().split(/\s+/);
  const hm = /^(\d{1,2}):(\d{1,2}):(\d{1,2})$/.exec(t[0] || '');
  if (!hm || t.length !== 4) return null;
  let day, mon;
  const mi = (x) => MON.findIndex((m) => m.toLowerCase() === String(x).slice(0, 3).toLowerCase());
  if (/^\d+$/.test(t[1])) { day = +t[1]; mon = mi(t[2]); } else { mon = mi(t[1]); day = +t[2]; }
  const year = +t[3];
  if (mon < 0 || !(day >= 1 && day <= 31) || !(year >= 1993 && year <= 2035) || +hm[1] > 23 || +hm[2] > 59 || +hm[3] > 59) return null;
  return Date.UTC(year, mon, day, +hm[1], +hm[2], +hm[3]);
}

// ------------------------------------------------------------- syslog ----
let busy = false;

// Called by Network.log for every message a device generates.
export function onDeviceLog(net, d, e) {
  if (d.isHost) return;
  const m = d.cfg.mgmt;
  e.sev = severityOf(e.msg);
  const rt = (d.rt.mgmt ||= { logged: 0, trapLogged: 0, sent: {} });
  rt.logged++;
  if (!m) return;
  if (m.ts.log && !busy) {
    busy = true;
    try { e.text = `${fmtStamp(net, d, m.ts.log)}: ${e.msg}`; } finally { busy = false; }
  }
  if (busy || net.quiet || !m.logging.on || m.logging.trapOff || !m.logging.hosts.length || e.sev > m.logging.trap) return;
  busy = true;
  try {
    rt.trapLogged++;
    const src = srcAddr(d, m.logging.source);
    for (const h of m.logging.hosts) {
      const r = deliver(net, d, h.ip, 'udp', h.port || 514, src);
      if (!r.ok) continue;
      rt.sent[h.ip] = (rt.sent[h.ip] || 0) + 1;
      const S = r.dev;
      if (!S.isHost || !S.host.services.syslog?.enabled) continue;
      const box = (S.rt.syslog ||= []);
      box.push({ t: Date.now(), from: fmtIPv4(r.clientIp), host: d.hostname, sev: e.sev, msg: e.text || e.msg });
      if (box.length > 500) box.shift();
    }
  } finally { busy = false; }
}

// ---------------------------------------------------------------- AAA ----
// Login method list for a session, or null when "aaa new-model" is off.
export function aaaMethods(d, via, line) {
  const a = d.cfg.mgmt?.aaa;
  if (!a?.newModel) return null;
  const list = (line?.loginAuth && a.login[line.loginAuth]) || a.login.default;
  if (list) return list;
  return via === 'console' ? ['none'] : ['local'];
}

function serversFor(d, group) {
  const a = mg(d).aaa;
  if (group === 'radius' || group === 'tacacs+') {
    const proto = group === 'radius' ? 'radius' : 'tacacs';
    return a.servers.filter((s) => s.proto === proto && s.ip != null);
  }
  const g = a.groups[group];
  if (!g) return [];
  const out = [];
  for (const mem of g.members) {
    const s = typeof mem === 'number' ? a.servers.find((x) => x.ip === mem && x.proto === g.proto && !x.name) || { proto: g.proto, ip: mem } : a.servers.find((x) => x.name === mem && x.proto === g.proto);
    if (s && s.ip != null) out.push(s);
  }
  return out;
}

// Ask one RADIUS/TACACS+ server. result: 'accept' | 'reject' | 'error'
export function queryAaa(net, d, s, user, pass) {
  const a = mg(d).aaa;
  const radius = s.proto === 'radius';
  const key = s.key ?? (radius ? a.radiusKey : a.tacacsKey);
  const src = srcAddr(d, radius ? a.radiusSource : a.tacacsSource);
  let verdict = null;
  const ex = exchange(net, d, s.ip, radius ? 'udp' : 'tcp', radius ? s.authPort ?? 1645 : s.port ?? 49, src, (S, q) => {
    if (!S.isHost) return null;
    const svc = S.host.services.aaa;
    if (!svc?.enabled) return null;
    const cl = (svc.clients || []).find((c) => c.ip === fmtIPv4(q.src) && (c.proto || 'radius') === s.proto);
    // unknown client or wrong shared secret: the server cannot validate the request and stays silent
    if (!cl || key == null || cl.key !== key) return null;
    const u = (svc.users || []).find((x) => x.username === user);
    verdict = u && u.password === pass ? { result: 'accept', priv: u.privilege != null && u.privilege !== '' ? Number(u.privilege) : null } : { result: 'reject' };
    return verdict;
  });
  const stats = ((d.rt.aaaStats ||= {})[`${s.proto}|${s.ip}`] ||= { req: 0, acc: 0, rej: 0, err: 0 });
  stats.req++;
  if (!ex.ok) { stats.err++; return { result: 'error', reason: ex.reason === 'noanswer' ? 'nokey' : 'unreachable' }; }
  if (verdict.result === 'accept') stats.acc++; else stats.rej++;
  return verdict;
}

function localCheck(d, user, pass) {
  const u = d.cfg.users[user];
  const ok = !!u && (u.hash ? checkSecret(u.hash, pass) || u.password === pass : u.password === pass);
  return { ok, priv: ok ? u.privilege ?? null : null, by: 'local' };
}

// Walk a method list. A server that answers ends the walk (accept or reject);
// one that is unreachable or cannot verify the key passes to the next method.
export function aaaAuthenticate(net, d, methods, user, pass, opts = {}) {
  const trail = [];
  for (let k = 0; k < methods.length; k++) {
    const meth = methods[k];
    if (meth === 'none') return { ok: true, priv: null, by: 'none', trail };
    if (meth === 'local' || meth === 'local-case') {
      if (!Object.keys(d.cfg.users).length && k < methods.length - 1) { trail.push('local:empty'); continue; }
      return { ...localCheck(d, user, pass), trail };
    }
    if (meth === 'enable') {
      const c = d.cfg;
      const ok = c.enableSecret ? checkSecret(c.enableSecret.hash, pass) : !!c.enablePassword && c.enablePassword.plain === pass;
      return { ok, priv: null, by: 'enable', trail };
    }
    if (meth === 'line') {
      const pw = opts.line?.password;
      const ok = !!pw && (pw.hash ? checkSecret(pw.hash, pass) : pw.plain === pass);
      return { ok, priv: null, by: 'line', trail };
    }
    if (meth.startsWith('group ')) {
      for (const s of serversFor(d, meth.slice(6))) {
        const r = queryAaa(net, d, s, user, pass);
        trail.push(`${s.proto}:${fmtIPv4(s.ip)}:${r.result}${r.reason ? ':' + r.reason : ''}`);
        if (r.result === 'accept') return { ok: true, priv: r.priv, by: s.proto, server: s.ip, trail };
        if (r.result === 'reject') return { ok: false, by: s.proto, server: s.ip, trail };
      }
    }
  }
  return { ok: false, by: null, trail };
}
