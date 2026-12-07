// Management-plane CLI: NTP, logging/syslog, SNMP, LLDP, AAA (RADIUS/TACACS+),
// SPAN, QoS (config only), privilege levels, extended ping and related shows.
// registerMgmt(G) adds the commands and returns the prompts of its submodes.
import { parseIPv4, fmtIPv4 } from '../util/ip.js';
import { normalizeIfName, shortIf } from '../model.js';
import { addrOf, l3Ifaces, allAddrs } from '../engine/l3.js';
import { mg, parseLevel, aaaMethods, aaaAuthenticate, parseClockSet } from '../engine/services.js';
import { makeSecret, checkSecret, decodeType7, pwMatch } from './secrets.js';
import { HELP } from './help.js';
import * as M from './show-mgmt.js';

const C = 'config';
const EXEC = ['user', 'exec'];
const PRIV = ['exec'];
const SH = ['user', 'exec'];

const PROMPTS = {
  'radius-server': '(config-radius-server)#',
  'tacacs-server': '(config-server-tacacs)#',
  'sg-radius': '(config-sg-radius)#',
  'sg-tacacs': '(config-sg-tacacs+)#',
  cmap: '(config-cmap)#',
  pmap: '(config-pmap)#',
  'pmap-c': '(config-pmap-c)#',
};

const MORE_HELP = {
  ntp: 'Configure NTP', 'snmp-server': 'Modify SNMP engine parameters', aaa: 'Authentication, Authorization and Accounting.',
  radius: 'RADIUS server configuration', 'radius-server': 'Modify RADIUS query parameters', tacacs: 'TACACS+ server configuration',
  'tacacs-server': 'Modify TACACS query parameters', monitor: 'SPAN session configuration', 'class-map': 'Configure class map',
  'policy-map': 'Configure policy map', 'service-policy': 'Configure CPL Service Policy', privilege: 'Command privilege parameters',
  lldp: 'LLDP information', logging: 'Modify message logging facilities', users: 'Display information about terminal lines',
  sessions: 'Information about Telnet connections', clock: 'Display the system clock', associations: 'NTP associations',
};

// ---------------- helpers ----------------
const ifs = (s) => (s.ctx.ifaces || []).map((n) => s.dev.iface(n)).filter(Boolean);
const isSwitch = (d) => d.type === 'switch' || d.type === 'l3switch';
const keyArg = (a) => (a.t === 7 ? decodeType7(a.k) ?? a.k : a.k);

function lineCfgs(s) {
  const L = s.dev.cfg.lines;
  const l = s.ctx.line;
  if (l.type === 'con') return [L.con];
  if (l.type === 'aux') return [];
  const out = [];
  for (let k = l.from; k <= l.to; k++) out.push(L.vty[k]);
  return out;
}

function lineOf(s) {
  return s.via === 'console' ? s.dev.cfg.lines.con : s.line;
}

function ownAddr(d, ipv) {
  for (const i of l3Ifaces(d)) if (i.rt.proto === 'up' && allAddrs(d, i).some((a) => a.addr === ipv)) return true;
  return false;
}

// ---------------- session hooks used by cli.js / hostcli.js ----------------
function setLevel(s, priv) {
  const lvl = priv ?? lineOf(s)?.privLevel ?? 1;
  if (lvl >= 15) { s.mode = 'exec'; s.privLevel = null; } else if (lvl >= 2) { s.mode = 'exec'; s.privLevel = lvl; } else { s.mode = 'user'; s.privLevel = lvl; }
}

// line "privilege level N" after a non-AAA login (or no login at all)
export function applyLinePriv(s) {
  const lvl = lineOf(s)?.privLevel;
  if (lvl != null) setLevel(s, lvl);
}

export function trackVty(s) {
  const list = (s.dev.rt.vty ||= []);
  for (let k = list.length - 1; k >= 0; k--) if (list[k].closed) list.splice(k, 1);
  list.push(s);
}

// Start an AAA login. Returns null when "aaa new-model" is off (caller keeps the
// classic line login), otherwise the lines to print (prompts are set as pending).
export function aaaStart(s) {
  const line = lineOf(s);
  const methods = aaaMethods(s.dev, s.via, line);
  if (!methods) return null;
  if (methods[0] === 'none') { applyLinePriv(s); return []; }
  const pwOnly = methods[0] === 'line' || methods[0] === 'enable';
  let tries = 0;
  const askPass = (u) => {
    s.pending = { kind: 'secret', prompt: 'Password: ', cb: (p) => {
      const r = aaaAuthenticate(s.net, s.dev, methods, u, p, { line });
      if (r.ok) { if (u) s.username = u; setLevel(s, r.priv); return ''; }
      if (++tries >= 3) {
        if (s.via !== 'console') { s.closed = true; return '% Authentication failed'; }
        tries = 0;
      }
      ask();
      return '% Authentication failed\n';
    } };
  };
  const ask = () => {
    if (pwOnly) { askPass(null); return; }
    s.pending = { kind: 'ask', prompt: 'Username: ', cb: (u) => { askPass(u); return ''; } };
  };
  ask();
  return ['', 'User Access Verification', ''];
}

// Password check for ssh logins. null when AAA is off.
export function aaaCheck(s, user, pass) {
  const methods = aaaMethods(s.dev, s.via, lineOf(s));
  if (!methods) return null;
  const r = aaaAuthenticate(s.net, s.dev, methods, user, pass, { line: lineOf(s) });
  if (r.ok) setLevel(s, r.priv);
  return r;
}

// ---------------- extended ping dialog ----------------
function extendedPing(s) {
  const o = { count: 5, size: 100, timeout: 2 };
  const ask = (prompt, cb) => { s.pending = { kind: 'ask', prompt, cb }; return ''; };
  const num = (v, lo, hi, def) => (v === '' ? def : /^\d+$/.test(v) && +v >= lo && +v <= hi ? +v : null);
  const run = () => {
    let out = s.ping({ t: fmtIPv4(o.ip), n: o.count, sz: o.size, sip: o.sip, sif: o.sif });
    out = out.replace('timeout is 2 seconds', `timeout is ${o.timeout} seconds`);
    if (o.df) out = out.replace(/(timeout is \d+ seconds:\n(?:Packet sent with a source address of .*\n)?)/, '$1Packet sent with the DF bit set\n');
    return out;
  };
  const tail = () => ask('Sweep range of sizes [n]: ', () => run());
  const extended = () => ask('Source address or interface: ', (v) => {
    if (v) {
      const ipv = parseIPv4(v);
      if (ipv != null) {
        if (!ownAddr(s.dev, ipv)) return '% Invalid source address: not an up interface address of this device';
        o.sip = ipv;
      } else {
        const n = normalizeIfName(v);
        const i = n && s.dev.iface(n);
        if (!i || !addrOf(s.dev, i)) return '% Invalid source interface';
        o.sif = n;
      }
    }
    return ask('Type of service [0]: ', (t) => {
      if (num(t, 0, 255, 0) == null) return '% Type of service must be 0-255';
      return ask('Set DF bit in IP header? [no]: ', (df) => {
        o.df = /^y/i.test(df);
        return ask('Validate reply data? [no]: ', () => ask('Data pattern [0x0000ABCD]: ', () => ask('Loose, Strict, Record, Timestamp, Verbose[none]: ', () => tail())));
      });
    });
  });
  return ask('Protocol [ip]: ', (p) => {
    if (p && !/^ip$/i.test(p)) return `% Unknown protocol - "${p}", type "ping ?" for help`;
    return ask('Target IP address: ', (t) => {
      if (!t) return '% Bad IP address';
      const r = s.resolveTarget(t);
      if (r.error) return r.error;
      o.ip = r.ip;
      return ask('Repeat count [5]: ', (c) => {
        o.count = num(c, 1, 10000, 5);
        if (o.count == null) return '% Repeat count must be 1-10000';
        return ask('Datagram size [100]: ', (z) => {
          o.size = num(z, 36, 18024, 100);
          if (o.size == null) return '% Datagram size must be 36-18024';
          return ask('Timeout in seconds [2]: ', (to) => {
            o.timeout = num(to, 0, 3600, 2);
            if (o.timeout == null) return '% Timeout must be 0-3600';
            return ask('Extended commands [n]: ', (e) => (/^y/i.test(e) ? extended() : tail()));
          });
        });
      });
    });
  });
}

// ---------------- QoS value checks ----------------
const PREC = ['routine', 'priority', 'immediate', 'flash', 'flash-override', 'critical', 'internet', 'network'];
const okDscp = (v) => M.dscpNum(v) != null;
const okPrec = (v) => /^[0-7]$/.test(v) || PREC.includes(String(v).toLowerCase());
function valueList(txt, ok, max = 8) {
  const v = txt.trim().split(/\s+/);
  if (!v.length || v.length > max || !v.every(ok)) return null;
  return v.map((x) => x.toLowerCase()).join(' ');
}

function policyUsing(d, pmName) {
  for (const i of d.cfg.interfaces.values()) if (i.servicePolicy && (i.servicePolicy.input === pmName || i.servicePolicy.output === pmName)) return i;
  return null;
}

// ---------------- registration ----------------
export function registerMgmt(G) {
  for (const [k, v] of Object.entries(MORE_HELP)) if (!(k in HELP)) HELP[k] = v;

  // ===== exec =====
  G.add(PRIV, 'ping', (s) => extendedPing(s));
  G.add(EXEC, 'enable', (s) => enable15(s));
  G.add(EXEC, 'enable <n:0-15>', (s, a) => {
    if (a.n === 15) return enable15(s);
    if (a.n <= 1) { s.mode = 'user'; s.privLevel = a.n; return ''; }
    const sec = mg(s.dev).enableLevels[a.n];
    if (!sec) {
      if (s.via !== 'console') return '% No password set';
      s.mode = 'exec'; s.privLevel = a.n;
      return '';
    }
    let tries = 0;
    const ask = () => {
      s.pending = { kind: 'secret', prompt: 'Password: ', cb: (v) => {
        if (checkSecret(sec.hash, v)) { s.mode = 'exec'; s.privLevel = a.n; return ''; }
        if (++tries >= 3) return '% Bad secrets\n';
        ask();
        return '';
      } };
    };
    ask();
    return '';
  });
  G.add(PRIV, 'clock set <x:LINE>', (s, a) => {
    const t = parseClockSet(a.x);
    if (t == null) return '% Invalid input detected at \'^\' marker.';
    const m = mg(s.dev);
    const tz = m.clock.tz;
    const off = tz ? (tz.h * 60 + Math.sign(tz.h || 1) * (tz.m || 0)) * 60000 : 0;
    m.clock.offset = t - off - Date.now();
    m.clock.set = true;
    s.net.log(s.dev, `%SYS-6-CLOCKUPDATE: System clock has been updated, configured from console by ${s.username || 'console'}.`);
  });
  G.add(PRIV, 'test aaa group <g:WORD> <u:WORD> <p:WORD> [(legacy|new-code)]', (s, a) => {
    const r = aaaAuthenticate(s.net, s.dev, [`group ${a.g}`], a.u, a.p);
    if (r.ok) return 'User was successfully authenticated.';
    if (r.by) return 'User authentication request was rejected by server.';
    return 'User was not authenticated: no server responded.';
  });

  // ===== show =====
  const sh = (pat, fn) => G.add(SH, `show ${pat}`, (s, a) => fn(s, a) ?? '% Invalid input detected');
  sh('ntp status', (s) => M.showNtpStatus(s.net, s.dev));
  sh('ntp associations [detail]', (s) => M.showNtpAssociations(s.net, s.dev));
  sh('clock [detail]', (s, a) => M.showClock(s.net, s.dev, a.has('detail')));
  sh('logging', (s) => M.showLogging(s.dev));
  sh('snmp', (s) => M.showSnmp(s.dev));
  sh('snmp community', (s) => M.showSnmpCommunity(s.dev));
  sh('snmp host', (s) => M.showSnmpHost(s.dev));
  sh('snmp location', (s) => s.dev.cfg.mgmt?.snmp.location ?? '');
  sh('snmp contact', (s) => s.dev.cfg.mgmt?.snmp.contact ?? '');
  sh('lldp', (s) => M.showLldp(s.dev));
  sh('lldp neighbors [detail]', (s, a) => M.showLldpNeighbors(s.net, s.dev, a.has('detail')));
  sh('monitor [session (<n:1-66>|all|local)]', (s, a) => (isSwitch(s.dev) ? M.showMonitor(s.dev, a.n) : null));
  sh('class-map [<n:WORD>]', (s, a) => M.showClassMap(s.dev, a.n));
  sh('policy-map [<n:WORD>]', (s, a) => M.showPolicyMap(s.dev, a.n));
  sh('policy-map interface [<if:INTF>] [(input|output)]', (s, a) => M.showPolicyMapIf(s.dev, a.if, a.has('input') ? 'input' : a.has('output') ? 'output' : null));
  sh('interfaces description', (s) => M.showIfDescription(s.dev));
  sh('ip interface [<if:INTF>]', (s, a) => M.showIpInterface(s.dev, a.if));
  sh('users [all]', (s) => M.showUsers(s));
  sh('sessions', () => '% No connections open');
  sh('privilege', (s) => `Current privilege level is ${M.levelOf(s)}`);
  sh('aaa servers', (s) => M.showAaaServers(s.net, s.dev));

  // ===== global config: timestamps, clock =====
  G.add(C, 'service timestamps (log|debug) (datetime [<x:LINE>]|uptime)', (s, a, neg) => {
    const k = a.has('log') ? 'log' : 'debug';
    const opts = (a.x || '').trim().toLowerCase().split(/\s+/).filter(Boolean);
    if (!opts.every((o) => ['msec', 'localtime', 'show-timezone', 'year'].includes(o))) return { invalidAt: 4 };
    mg(s.dev).ts[k] = neg ? null : a.has('uptime') ? 'uptime' : ['datetime', ...opts].join(' ');
  });
  G.add(C, 'clock timezone <n:WORD> <h:WORD> [<m:0-59>]', (s, a, neg) => {
    const m = mg(s.dev);
    if (neg) { m.clock.tz = null; return; }
    if (!/^[+-]?\d{1,2}$/.test(a.h || '') || Math.abs(+a.h) > 23) return { invalidAt: 3 };
    m.clock.tz = { name: a.n, h: +a.h, m: a.m ?? 0 };
  });
  G.add(C, 'clock timezone', (s, a, neg) => { if (neg) mg(s.dev).clock.tz = null; }, { noOnly: true });

  // ===== NTP =====
  const ntpServer = (peer) => (s, a, neg) => {
    const n = mg(s.dev).ntp;
    if (a.ip == null) return;
    n.servers = n.servers.filter((x) => x.ip !== a.ip);
    if (!neg) n.servers.push({ ip: a.ip, key: a.k ?? null, prefer: a.has('prefer'), source: a.src ?? null, peer });
  };
  G.add(C, 'ntp server <ip:A.B.C.D> [version <v:1-4>] [key <k:1-4294967295>] [prefer] [source <src:INTF>]', ntpServer(false));
  G.add(C, 'ntp peer <ip:A.B.C.D> [version <v:1-4>] [key <k:1-4294967295>] [prefer] [source <src:INTF>]', ntpServer(true));
  G.add(C, 'ntp master [<st:1-15>]', (s, a, neg) => { mg(s.dev).ntp.master = neg ? null : a.st ?? 8; });
  G.add(C, 'ntp authenticate', (s, a, neg) => { mg(s.dev).ntp.authenticate = !neg; });
  G.add(C, 'ntp authentication-key <n:1-4294967295> md5 <k:WORD> [<t:0-7>]', (s, a, neg) => {
    const n = mg(s.dev).ntp;
    if (neg) { delete n.keys[a.n]; return; }
    n.keys[a.n] = keyArg(a);
  });
  G.add(C, 'ntp trusted-key <n:1-4294967295>', (s, a, neg) => {
    const n = mg(s.dev).ntp;
    n.trusted = n.trusted.filter((x) => x !== a.n);
    if (!neg) n.trusted.push(a.n);
  });
  G.add(C, 'ntp source <if:INTF>', (s, a, neg) => { mg(s.dev).ntp.source = neg ? null : a.if; });
  G.add(C, 'ntp update-calendar', (s, a, neg) => { mg(s.dev).ntp.updateCalendar = !neg; });
  G.add(C, 'ntp <x:LINE>', catchAll((s) => mg(s.dev).ntp.extra, ['server', 'peer', 'master', 'authenticate', 'authentication-key', 'trusted-key', 'source', 'update-calendar']));

  // ===== logging =====
  const logHost = (s, ipv, port, neg) => {
    const lg = mg(s.dev).logging;
    const had = lg.hosts.some((h) => h.ip === ipv);
    lg.hosts = lg.hosts.filter((h) => h.ip !== ipv);
    if (neg) {
      if (had) s.net.log(s.dev, `%SYS-6-LOGGINGHOST_STARTSTOP: Logging to host ${fmtIPv4(ipv)} port ${port || 514} stopped - CLI initiated`);
      return;
    }
    lg.hosts.push({ ip: ipv, port: port && port !== 514 ? port : null });
    if (!had) s.net.log(s.dev, `%SYS-6-LOGGINGHOST_STARTSTOP: Logging to host ${fmtIPv4(ipv)} port ${port || 514} started - CLI initiated`);
  };
  G.add(C, 'logging host <ip:A.B.C.D> [transport udp port <p:1-65535>]', (s, a, neg) => { if (a.ip != null) return logHost(s, a.ip, a.p, neg); });
  G.add(C, 'logging <ip:A.B.C.D>', (s, a, neg) => logHost(s, a.ip, null, neg));
  G.add(C, 'logging trap [<l:WORD>]', (s, a, neg) => {
    const lg = mg(s.dev).logging;
    if (neg) { lg.trapOff = true; return; }
    const v = a.l == null ? 6 : parseLevel(a.l);
    if (v == null) return { invalidAt: 2 };
    lg.trap = v; lg.trapOff = false;
  });
  G.add(C, 'logging buffered [<x:LINE>]', (s, a, neg) => {
    const lg = mg(s.dev).logging;
    if (neg) { lg.buffered = false; lg.bufSize = null; return; }
    let size = null, lvl = 7;
    for (const t of (a.x || '').trim().split(/\s+/).filter(Boolean)) {
      if (/^\d+$/.test(t) && +t >= 4096) size = +t;
      else if (parseLevel(t) != null) lvl = parseLevel(t);
      else return { invalidAt: 2 };
    }
    lg.buffered = lvl; lg.bufSize = size;
  });
  for (const k of ['console', 'monitor']) {
    G.add(C, `logging ${k} [<l:WORD>]`, (s, a, neg) => {
      const lg = mg(s.dev).logging;
      if (neg) { lg[k] = false; return; }
      const v = a.l == null ? 7 : parseLevel(a.l);
      if (v == null) return { invalidAt: 2 };
      lg[k] = v;
    });
  }
  G.add(C, 'logging on', (s, a, neg) => { mg(s.dev).logging.on = !neg; });
  G.add(C, 'logging source-interface <if:INTF>', (s, a, neg) => { mg(s.dev).logging.source = neg ? null : a.if; });
  G.add(C, 'logging <x:LINE>', catchAll((s) => mg(s.dev).logging.extra, ['host', 'trap', 'buffered', 'console', 'monitor', 'on', 'source-interface']));

  // ===== SNMP =====
  G.add(C, 'snmp-server community <n:WORD> [(ro|rw)] [<acl:WORD>]', (s, a, neg) => {
    const sn = mg(s.dev).snmp;
    sn.communities = sn.communities.filter((c) => c.name !== a.n);
    if (!neg) sn.communities.push({ name: a.n, mode: a.has('rw') ? 'rw' : 'ro', acl: a.acl ?? null });
  });
  G.add(C, 'snmp-server location <t:LINE>', (s, a, neg) => { mg(s.dev).snmp.location = neg ? null : a.t; });
  G.add(C, 'snmp-server contact <t:LINE>', (s, a, neg) => { mg(s.dev).snmp.contact = neg ? null : a.t; });
  G.add(C, ['snmp-server location', 'snmp-server contact'], (s, a, neg) => { if (neg) mg(s.dev).snmp[a.has('location') ? 'location' : 'contact'] = null; }, { noOnly: true });
  G.add(C, 'snmp-server host <ip:A.B.C.D> [(traps|informs)] [version (1|2c)] <c:WORD> [<types:LINE>]', (s, a, neg) => {
    const sn = mg(s.dev).snmp;
    sn.hosts = sn.hosts.filter((h) => h.ip !== a.ip);
    if (!neg) sn.hosts.push({ ip: a.ip, informs: a.has('informs'), version: a.has('2c') ? '2c' : '1', community: a.c, types: a.types ?? null });
  });
  G.add(C, 'snmp-server host <ip:A.B.C.D>', (s, a, neg) => { if (neg) { const sn = mg(s.dev).snmp; sn.hosts = sn.hosts.filter((h) => h.ip !== a.ip); } }, { noOnly: true });
  G.add(C, 'snmp-server enable traps [<x:LINE>]', (s, a, neg) => {
    const sn = mg(s.dev).snmp;
    const t = (a.x || '').trim();
    sn.traps = sn.traps.filter((x) => x !== t);
    if (!neg) sn.traps.push(t);
  });
  G.add(C, 'snmp-server', (s, a, neg) => { if (neg) mg(s.dev).snmp = { communities: [], location: null, contact: null, hosts: [], traps: [], extra: [] }; }, { noOnly: true });
  G.add(C, 'snmp-server <x:LINE>', catchAll((s) => mg(s.dev).snmp.extra, ['community', 'location', 'contact', 'host', 'enable']));

  // ===== AAA =====
  const needAaa = (s) => (mg(s.dev).aaa.newModel ? null : { invalidAt: 1 });
  G.add(C, 'aaa new-model', (s, a, neg) => { mg(s.dev).aaa.newModel = !neg; });
  G.add(C, 'aaa authentication login <name:WORD> <m:LINE>', (s, a, neg) => {
    const bad = needAaa(s);
    if (bad) return bad;
    const A = mg(s.dev).aaa;
    if (neg) { delete A.login[a.name]; return; }
    const t = a.m.trim().split(/\s+/);
    const list = [];
    for (let k = 0; k < t.length; k++) {
      const w = t[k].toLowerCase();
      if (w === 'group') {
        if (!t[k + 1]) return '% Incomplete command.';
        list.push(`group ${t[++k].toLowerCase() === 'tacacs+' || t[k].toLowerCase() === 'radius' ? t[k].toLowerCase() : t[k]}`);
      } else if (['local', 'local-case', 'none', 'enable', 'line'].includes(w)) list.push(w);
      else return { invalidAt: 4 + k };
    }
    if (list.length > 4) return '% Too many methods (maximum 4)';
    A.login[a.name] = list;
  });
  G.add(C, 'aaa authentication login <name:WORD>', (s, a, neg) => { if (neg) delete mg(s.dev).aaa.login[a.name]; }, { noOnly: true });
  G.add(C, 'aaa group server (radius|tacacs+) <n:WORD>', (s, a, neg) => {
    const bad = needAaa(s);
    if (bad) return bad;
    const A = mg(s.dev).aaa;
    if (neg) { delete A.groups[a.n]; return; }
    const proto = a.has('radius') ? 'radius' : 'tacacs';
    if (!A.groups[a.n]) A.groups[a.n] = { proto, members: [] };
    s.setMode(proto === 'radius' ? 'sg-radius' : 'sg-tacacs', { group: a.n });
  });
  for (const mode of ['sg-radius', 'sg-tacacs']) {
    G.add(mode, 'server name <n:WORD>', (s, a, neg) => {
      const g = mg(s.dev).aaa.groups[s.ctx.group];
      g.members = g.members.filter((x) => x !== a.n);
      if (!neg) g.members.push(a.n);
    });
    G.add(mode, 'server <ip:A.B.C.D> [auth-port <ap:0-65535>] [acct-port <cp:0-65535>]', (s, a, neg) => {
      const g = mg(s.dev).aaa.groups[s.ctx.group];
      g.members = g.members.filter((x) => x !== a.ip);
      if (!neg) g.members.push(a.ip);
    });
  }
  const aaaRest = catchAll((s) => mg(s.dev).aaa.extra, ['new-model', 'group']);
  G.add(C, 'aaa <x:LINE>', (s, a, neg, raw) => {
    if (/^authentication\s+login\b/i.test(a.x)) return '% Incomplete command.';
    return needAaa(s) || aaaRest(s, a, neg, raw);
  });

  const namedServer = (proto, mode) => (s, a, neg) => {
    const A = mg(s.dev).aaa;
    if (neg) { A.servers = A.servers.filter((x) => !(x.proto === proto && x.name === a.n)); return; }
    if (!A.servers.some((x) => x.proto === proto && x.name === a.n)) A.servers.push({ proto, name: a.n, ip: null, key: null });
    s.setMode(mode, { server: a.n, proto });
  };
  const cur = (s) => mg(s.dev).aaa.servers.find((x) => x.proto === s.ctx.proto && x.name === s.ctx.server);
  G.add(C, 'radius server <n:WORD>', namedServer('radius', 'radius-server'));
  G.add(C, 'tacacs server <n:WORD>', namedServer('tacacs', 'tacacs-server'));
  G.add('radius-server', 'address ipv4 <ip:A.B.C.D> [auth-port <ap:0-65535>] [acct-port <cp:0-65535>]', (s, a, neg) => {
    const x = cur(s);
    if (neg) { x.ip = null; x.authPort = null; x.acctPort = null; return; }
    x.ip = a.ip; x.authPort = a.ap ?? null; x.acctPort = a.cp ?? null;
  });
  G.add('tacacs-server', 'address ipv4 <ip:A.B.C.D>', (s, a, neg) => { cur(s).ip = neg ? null : a.ip; });
  G.add('tacacs-server', 'port <p:1-65535>', (s, a, neg) => { cur(s).port = neg ? null : a.p; });
  G.add(['radius-server', 'tacacs-server'], 'key [<t:0-7>] <k:WORD>', (s, a, neg) => { cur(s).key = neg ? null : keyArg(a); });
  G.add(['radius-server', 'tacacs-server'], 'key', (s, a, neg) => { if (neg) cur(s).key = null; }, { noOnly: true });
  G.add(['radius-server', 'tacacs-server'], ['timeout <n:1-1000>', 'retransmit <n:0-100>', 'single-connection'], () => {});

  G.add(C, 'radius-server host <ip:A.B.C.D> [auth-port <ap:0-65535>] [acct-port <cp:0-65535>] [key [<t:0-7>] <k:WORD>]', (s, a, neg) => {
    const A = mg(s.dev).aaa;
    A.servers = A.servers.filter((x) => !(x.proto === 'radius' && !x.name && x.ip === a.ip));
    if (!neg) A.servers.push({ proto: 'radius', name: null, ip: a.ip, authPort: a.ap ?? null, acctPort: a.cp ?? null, key: a.k != null ? keyArg(a) : null });
  });
  G.add(C, 'tacacs-server host <ip:A.B.C.D> [port <p:1-65535>] [key [<t:0-7>] <k:WORD>]', (s, a, neg) => {
    const A = mg(s.dev).aaa;
    A.servers = A.servers.filter((x) => !(x.proto === 'tacacs' && !x.name && x.ip === a.ip));
    if (!neg) A.servers.push({ proto: 'tacacs', name: null, ip: a.ip, port: a.p ?? null, key: a.k != null ? keyArg(a) : null });
  });
  G.add(C, 'radius-server key [<t:0-7>] <k:WORD>', (s, a, neg) => { mg(s.dev).aaa.radiusKey = neg ? null : keyArg(a); });
  G.add(C, 'tacacs-server key [<t:0-7>] <k:WORD>', (s, a, neg) => { mg(s.dev).aaa.tacacsKey = neg ? null : keyArg(a); });
  G.add(C, ['radius-server key', 'tacacs-server key'], (s, a, neg) => { if (neg) mg(s.dev).aaa[a.has('radius-server') ? 'radiusKey' : 'tacacsKey'] = null; }, { noOnly: true });
  G.add(C, ['radius-server (timeout|retransmit|deadtime) <n:0-1440>', 'tacacs-server timeout <n:1-1000>'], () => {});
  G.add(C, 'ip radius source-interface <if:INTF>', (s, a, neg) => { mg(s.dev).aaa.radiusSource = neg ? null : a.if; });
  G.add(C, 'ip tacacs source-interface <if:INTF>', (s, a, neg) => { mg(s.dev).aaa.tacacsSource = neg ? null : a.if; });

  // ===== lines =====
  G.add('line', 'login authentication <n:WORD>', (s, a, neg) => { for (const l of lineCfgs(s)) l.loginAuth = neg ? undefined : a.n; });
  G.add('line', 'privilege level <p:0-15>', (s, a, neg) => { for (const l of lineCfgs(s)) l.privLevel = neg ? undefined : a.p; });

  // ===== privilege =====
  G.add(C, 'enable secret level <l:1-15> <v:LINE>', (s, a, neg) => {
    const m = mg(s.dev);
    if (neg) { delete m.enableLevels[a.l]; return; }
    const t = a.v.trim().split(/\s+/);
    const hash = t[0] === '5' && t[1] ? t[1] : makeSecret(t[0] === '0' && t[1] ? t[1] : t[0]);
    if (a.l === 15) s.dev.cfg.enableSecret = { hash };
    else m.enableLevels[a.l] = { hash };
  });
  G.add(C, 'privilege (exec|configure|interface|line) [all] (level <l:0-15>|reset) <cmd:LINE>', (s, a, neg, raw) => {
    const m = mg(s.dev);
    const base = raw.trim().replace(/^no\s+/, '');
    const key = base.replace(/\s+(level\s+\d+|reset)\s+/, ' ').toLowerCase();
    m.privCmds = m.privCmds.filter((x) => x.replace(/\s+(level\s+\d+|reset)\s+/, ' ').toLowerCase() !== key);
    if (!neg && !a.has('reset')) m.privCmds.push(base);
  });

  // ===== LLDP =====
  G.add(C, 'lldp timer <n:5-65534>', (s, a, neg) => { mg(s.dev).lldp.timer = neg ? null : a.n; });
  G.add(C, 'lldp holdtime <n:0-65535>', (s, a, neg) => { mg(s.dev).lldp.holdtime = neg ? null : a.n; });
  G.add(C, 'lldp reinit <n:2-5>', (s, a, neg) => { mg(s.dev).lldp.reinit = neg ? null : a.n; });
  G.add('if', 'lldp (transmit|receive)', (s, a, neg) => {
    const k = a.has('transmit') ? 'lldpTx' : 'lldpRx';
    for (const i of ifs(s)) { if (neg) i[k] = false; else delete i[k]; }
  });
  G.add('if', 'ip proxy-arp', (s, a, neg) => { for (const i of ifs(s)) { if (neg) i.proxyArp = false; else delete i.proxyArp; } });

  // ===== SPAN (accepted and validated; does not copy frames) =====
  const spanErr = (msg) => `% ${msg}`;
  const findRole = (m, ifn, skipId) => {
    for (const [id, x] of Object.entries(m.monitor)) {
      if (id === skipId) continue;
      if (x.dest === ifn) return { id, role: 'destination' };
      if (x.sources.some((y) => y.if === ifn)) return { id, role: 'source' };
    }
    return null;
  };
  const session = (s, id) => {
    const m = mg(s.dev);
    if (!m.monitor[id]) {
      if (Object.keys(m.monitor).length >= 2) return { err: spanErr('Local SPAN session limit (2) reached') };
      m.monitor[id] = { sources: [], vlans: [], dest: null, replicate: false };
    }
    return { m, x: m.monitor[id] };
  };
  const dropEmpty = (m, id) => { const x = m.monitor[id]; if (x && !x.sources.length && !x.vlans.length && !x.dest) delete m.monitor[id]; };
  G.add(C, 'monitor session <n:1-66> source interface <if:INTF> [(both|rx|tx)]', (s, a, neg) => {
    if (!isSwitch(s.dev)) return { invalidAt: 0 };
    if (!s.dev.ports.includes(a.if)) return { invalidAt: 5 };
    const id = String(a.n);
    if (neg) { const m = mg(s.dev); const x = m.monitor[id]; if (x) { x.sources = x.sources.filter((y) => y.if !== a.if); dropEmpty(m, id); } return; }
    const r = session(s, id);
    if (r.err) return r.err;
    const { m, x } = r;
    if (x.dest === a.if) return spanErr(`${shortIf(a.if)} is the destination of session ${id}`);
    const other = findRole(m, a.if, id);
    if (other?.role === 'destination') return spanErr(`${shortIf(a.if)} is the destination of session ${other.id}`);
    if (x.vlans.length) return spanErr('Cannot mix interface and VLAN sources in one session');
    x.sources = x.sources.filter((y) => y.if !== a.if);
    x.sources.push({ if: a.if, dir: a.has('rx') ? 'rx' : a.has('tx') ? 'tx' : 'both' });
  });
  G.add(C, 'monitor session <n:1-66> source vlan <v:VLIST> [(both|rx|tx)]', (s, a, neg) => {
    if (!isSwitch(s.dev)) return { invalidAt: 0 };
    const id = String(a.n);
    if (neg) { const m = mg(s.dev); const x = m.monitor[id]; if (x) { x.vlans = x.vlans.filter((y) => y.v !== a.v); dropEmpty(m, id); } return; }
    const r = session(s, id);
    if (r.err) return r.err;
    if (r.x.sources.length) return spanErr('Cannot mix interface and VLAN sources in one session');
    r.x.vlans = r.x.vlans.filter((y) => y.v !== a.v);
    r.x.vlans.push({ v: a.v, dir: a.has('rx') ? 'rx' : a.has('tx') ? 'tx' : 'both' });
  });
  G.add(C, 'monitor session <n:1-66> destination interface <if:INTF> [encapsulation (replicate|dot1q)]', (s, a, neg) => {
    if (!isSwitch(s.dev)) return { invalidAt: 0 };
    const id = String(a.n);
    if (neg) { const m = mg(s.dev); const x = m.monitor[id]; if (x && (a.if == null || x.dest === a.if)) { x.dest = null; dropEmpty(m, id); } return; }
    if (!s.dev.ports.includes(a.if)) return { invalidAt: 5 };
    const r = session(s, id);
    if (r.err) return r.err;
    const { m, x } = r;
    if (x.sources.some((y) => y.if === a.if)) return spanErr(`${shortIf(a.if)} is a source of session ${id}`);
    const other = findRole(m, a.if, id);
    if (other) return spanErr(`${shortIf(a.if)} is already the ${other.role} of session ${other.id}`);
    if (s.dev.iface(a.if)?.channel) return spanErr(`${shortIf(a.if)} is an EtherChannel member`);
    x.dest = a.if;
    x.replicate = a.has('replicate');
  });
  G.add(C, 'monitor session (<n:1-66>|all|local|remote)', (s, a, neg) => {
    if (!neg) return;
    const m = mg(s.dev);
    if (a.n != null) delete m.monitor[String(a.n)]; else m.monitor = {};
  }, { noOnly: true });

  // ===== QoS (configuration only: no effect on forwarding) =====
  const Q = (s) => mg(s.dev).qos;
  G.add(C, 'class-map [(match-any|match-all)] <n:WORD>', (s, a, neg) => {
    const q = Q(s);
    if (neg) {
      for (const [pn, pm] of Object.entries(q.policyMaps)) if (pm.classes[a.n]) return `% Class-map ${a.n} is used by policy-map ${pn}`;
      delete q.classMaps[a.n];
      return;
    }
    if (a.n === 'class-default') return { invalidAt: 1 };
    const cm = (q.classMaps[a.n] ||= { type: 'match-all', matches: [], description: null });
    if (a.has('match-any')) cm.type = 'match-any';
    if (a.has('match-all')) cm.type = 'match-all';
    s.setMode('cmap', { cmap: a.n });
  });
  const addMatch = (s, text, neg) => {
    const cm = Q(s).classMaps[s.ctx.cmap];
    cm.matches = cm.matches.filter((x) => x !== text);
    if (!neg) cm.matches.push(text);
  };
  G.add('cmap', 'match [ip] dscp <v:LINE>', (s, a, neg) => {
    const v = valueList(a.v, okDscp);
    if (!v) return { invalidAt: a.has('ip') ? 3 : 2 };
    addMatch(s, `${a.has('ip') ? 'ip ' : ''}dscp ${v}`, neg);
  });
  G.add('cmap', 'match [ip] precedence <v:LINE>', (s, a, neg) => {
    const v = valueList(a.v, okPrec, 4);
    if (!v) return { invalidAt: a.has('ip') ? 3 : 2 };
    addMatch(s, `${a.has('ip') ? 'ip ' : ''}precedence ${v}`, neg);
  });
  G.add('cmap', 'match access-group (<n:1-2799>|name <name:WORD>)', (s, a, neg) => addMatch(s, a.name != null ? `access-group name ${a.name}` : `access-group ${a.n}`, neg));
  G.add('cmap', 'match protocol <p:WORD>', (s, a, neg) => addMatch(s, `protocol ${a.p.toLowerCase()}`, neg));
  G.add('cmap', 'match cos <v:LINE>', (s, a, neg) => {
    const v = valueList(a.v, (x) => /^[0-7]$/.test(x), 4);
    if (!v) return { invalidAt: 2 };
    addMatch(s, `cos ${v}`, neg);
  });
  G.add('cmap', 'match any', (s, a, neg) => addMatch(s, 'any', neg));
  G.add('cmap', 'match input-interface <if:INTF>', (s, a, neg) => addMatch(s, `input-interface ${a.if}`, neg));
  G.add('cmap', 'description <t:LINE>', (s, a, neg) => { Q(s).classMaps[s.ctx.cmap].description = neg ? null : a.t; });

  G.add(C, 'policy-map <n:WORD>', (s, a, neg) => {
    const q = Q(s);
    if (neg) {
      const i = policyUsing(s.dev, a.n);
      if (i) return `% Policy-map ${a.n} is attached to ${i.name}`;
      delete q.policyMaps[a.n];
      return;
    }
    q.policyMaps[a.n] ||= { classes: {}, description: null };
    s.setMode('pmap', { pmap: a.n });
  });
  G.add('pmap', 'description <t:LINE>', (s, a, neg) => { Q(s).policyMaps[s.ctx.pmap].description = neg ? null : a.t; });
  G.add(['pmap', 'pmap-c'], 'class <n:WORD>', (s, a, neg) => {
    const q = Q(s);
    const pm = q.policyMaps[s.ctx.pmap];
    if (neg) { delete pm.classes[a.n]; if (s.mode === 'pmap-c') s.setMode('pmap', { pmap: s.ctx.pmap }); return; }
    if (a.n !== 'class-default' && !q.classMaps[a.n]) return `% class-map ${a.n} is not configured`;
    pm.classes[a.n] ||= { actions: {} };
    // keep class-default last, like the device does
    if (pm.classes['class-default'] && a.n !== 'class-default') { const cd = pm.classes['class-default']; delete pm.classes['class-default']; pm.classes['class-default'] = cd; }
    s.setMode('pmap-c', { pmap: s.ctx.pmap, cls: a.n, parent: { mode: 'pmap', ctx: { pmap: s.ctx.pmap } } });
  });
  const act = (s, key, text, neg) => {
    const cl = Q(s).policyMaps[s.ctx.pmap].classes[s.ctx.cls];
    if (neg) { delete cl.actions[key]; return; }
    if (key === 'priority' && cl.actions.bandwidth) return '% Remove "bandwidth" from this class before adding "priority"';
    if (key === 'bandwidth' && cl.actions.priority) return '% Remove "priority" from this class before adding "bandwidth"';
    cl.actions[key] = text;
  };
  G.add('pmap-c', 'set [ip] dscp <v:WORD>', (s, a, neg) => (okDscp(a.v) ? act(s, 'set-dscp', `set ${a.has('ip') ? 'ip ' : ''}dscp ${a.v.toLowerCase()}`, neg) : { invalidAt: a.has('ip') ? 3 : 2 }));
  G.add('pmap-c', 'set [ip] precedence <v:WORD>', (s, a, neg) => (okPrec(a.v) ? act(s, 'set-prec', `set ${a.has('ip') ? 'ip ' : ''}precedence ${a.v.toLowerCase()}`, neg) : { invalidAt: a.has('ip') ? 3 : 2 }));
  G.add('pmap-c', 'set cos <v:0-7>', (s, a, neg) => act(s, 'set-cos', `set cos ${a.v}`, neg));
  G.add('pmap-c', 'set qos-group <v:0-99>', (s, a, neg) => act(s, 'set-qos', `set qos-group ${a.v}`, neg));
  G.add('pmap-c', 'bandwidth (<k:8-10000000>|percent <p:1-100>|remaining percent <r:1-100>)', (s, a, neg) =>
    act(s, 'bandwidth', a.k != null ? `bandwidth ${a.k}` : a.p != null ? `bandwidth percent ${a.p}` : `bandwidth remaining percent ${a.r}`, neg));
  G.add('pmap-c', 'priority [(<k:8-10000000> [<b:32-2000000>]|percent <p:1-100>)]', (s, a, neg) => {
    if (s.ctx.cls === 'class-default' && !neg) return '% priority is not allowed in class-default';
    return act(s, 'priority', a.p != null ? `priority percent ${a.p}` : a.k != null ? `priority ${a.k}${a.b != null ? ' ' + a.b : ''}` : 'priority', neg);
  });
  G.add('pmap-c', 'police <x:LINE>', (s, a, neg) => {
    const t = a.x.trim().split(/\s+/);
    const rate = /^(cir|rate)$/i.test(t[0]) ? t[1] : t[0];
    if (!neg && !/^\d+$/.test(rate || '')) return { invalidAt: 1 };
    return act(s, 'police', `police ${t.join(' ')}`, neg);
  });
  G.add('pmap-c', 'police', (s, a, neg) => act(s, 'police', '', true), { noOnly: true });
  G.add('pmap-c', 'shape (average|peak) <r:8000-10000000000>', (s, a, neg) => act(s, 'shape', `shape ${a.has('peak') ? 'peak' : 'average'} ${a.r}`, neg));
  G.add('pmap-c', 'fair-queue', (s, a, neg) => act(s, 'fair-queue', 'fair-queue', neg));
  G.add('pmap-c', 'queue-limit <n:1-32768> [packets]', (s, a, neg) => act(s, 'queue-limit', `queue-limit ${a.n}${a.has('packets') ? ' packets' : ''}`, neg));
  G.add('pmap-c', 'random-detect [(dscp-based|precedence-based)]', (s, a, neg) => act(s, 'random-detect', `random-detect${a.has('dscp-based') ? ' dscp-based' : a.has('precedence-based') ? ' precedence-based' : ''}`, neg));

  G.add('if', 'service-policy (input|output) <n:WORD>', (s, a, neg) => {
    const dir = a.has('input') ? 'input' : 'output';
    if (!neg && !Q(s).policyMaps[a.n]) return `% policy-map ${a.n} is not configured`;
    for (const i of ifs(s)) {
      if (neg) { if (i.servicePolicy && (!a.n || i.servicePolicy[dir] === a.n)) delete i.servicePolicy[dir]; continue; }
      i.servicePolicy = { ...(i.servicePolicy || {}), [dir]: a.n };
    }
  });

  return PROMPTS;
}

// "enable" / "enable 15": from a level 2-14 session the enable password is asked again
function enable15(s) {
  const lvl = s.mode === 'exec' ? s.privLevel : null;
  if (s.mode === 'exec' && lvl == null) return '';
  if (lvl == null) { s.privLevel = null; return s.enable(); }
  const c = s.dev.cfg;
  if (!c.enableSecret && !c.enablePassword) {
    if (s.via !== 'console') return '% No password set';
    s.privLevel = null;
    return '';
  }
  let tries = 0;
  const ask = () => {
    s.pending = { kind: 'secret', prompt: 'Password: ', cb: (v) => {
      const ok = c.enableSecret ? checkSecret(c.enableSecret.hash, v) : pwMatch(c.enablePassword, v);
      if (ok) { s.privLevel = null; s.mode = 'exec'; return ''; }
      if (++tries >= 3) return '% Bad secrets\n';
      ask();
      return '';
    } };
  };
  ask();
  return '';
}

// stores lines that are accepted but not modelled; a known sub-keyword that
// reaches this point was mistyped or incomplete
function catchAll(listOf, known) {
  return (s, a, neg, raw) => {
    const t = a.x.trim().split(/\s+/);
    const w = t[0].toLowerCase();
    if (known.some((k) => k === w || (w.length > 1 && k.startsWith(w)))) return t.length === 1 ? '% Incomplete command.' : { invalidAt: 2 };
    rawStore(listOf(s), raw, neg);
  };
}

function rawStore(list, raw, neg) {
  const base = raw.trim().replace(/^no\s+/, '').replace(/\s+/g, ' ');
  const k = list.indexOf(base);
  if (k >= 0) list.splice(k, 1);
  if (!neg) list.push(base);
}

