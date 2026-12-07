// IPv6 commands: configuration, exec (ping/traceroute) and show.
// Registered after the core grammar by cli.js; a few older IPv6 commands
// defined elsewhere are replaced here (drop + add) so their data has a data plane.
import { parseIPv6, fmtIPv6, v6Network } from '../util/ip.js';
import { normalizeIfName } from '../model.js';
import { HELP } from './help.js';
import { ospf6Proc, eigrp6Proc, isLinkLocal, clearOspf6 } from '../engine/l3v6.js';
import { parseAcl6Entry, addAcl6Entry } from '../engine/acl6.js';
import { ping6, traceroute6, ndCache } from '../engine/forward6.js';
import * as S6 from './show6.js';

const ifs = (s) => s.ctx.ifaces.map((n) => s.dev.iface(n)).filter(Boolean);

function drop(G, modes, pattern) {
  for (const m of [].concat(modes)) if (G.cmds[m]) G.cmds[m] = G.cmds[m].filter((c) => c.pattern !== pattern);
}

function areaNum(tok) {
  if (/^\d+$/.test(tok)) return Number(tok);
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(tok);
  if (!m || m.slice(1).some((x) => Number(x) > 255)) return null;
  return ((Number(m[1]) << 24) >>> 0) + (Number(m[2]) << 16) + (Number(m[3]) << 8) + Number(m[4]);
}

const HELP6 = {
  'unicast-routing': 'Enable unicast routing',
  'traffic-filter': 'Access control list for packets',
  neighbors: 'Show IPv6 neighbor cache entries',
  autoconfig: 'Obtain address using autoconfiguration',
  'link-local': 'Use link-local address',
  'eui-64': 'Use eui-64 interface identifier',
  nd: 'IPv6 interface Neighbor Discovery subcommands',
  ra: 'Router Advertisement control',
  suppress: 'Suppress IPv6 Router Advertisements',
  ipv6: 'IPv6 information',
  sequence: 'Sequence number for this entry',
};

export function registerIpv6(G, { PROMPT, CONFIG_MODES } = {}) {
  for (const [k, v] of Object.entries(HELP6)) if (!(k in HELP)) HELP[k] = v;
  if (PROMPT && !PROMPT['router-eigrp6']) PROMPT['router-eigrp6'] = '(config-rtr)#';
  if (CONFIG_MODES && !CONFIG_MODES.includes('router-eigrp6')) CONFIG_MODES.push('router-eigrp6');
  const C = 'config', I = 'if';

  // ---------------- global ----------------
  drop(G, C, 'ipv6 route <p:X:X::X/n> <rest:LINE>');
  G.add(C, 'ipv6 route <p:X:X::X/n> <rest:LINE>', (s, a, neg) => {
    const t = a.rest.trim().split(/\s+/);
    let k = 0, ifname = null, nh = null, ad = null;
    const one = normalizeIfName(t[0]);
    const two = t[1] != null ? normalizeIfName(t[0] + t[1]) : null;
    if (one && /\d/.test(t[0]) && s.dev.cfg.interfaces.has(one)) { ifname = one; k = 1; }
    else if (two && /^[a-z-]+$/i.test(t[0]) && s.dev.cfg.interfaces.has(two)) { ifname = two; k = 2; }
    else if (/^null0$/i.test(t[0])) { ifname = 'Null0'; k = 1; }
    if (t[k] != null && parseIPv6(t[k]) != null) nh = parseIPv6(t[k++]);
    if (t[k] != null && /^\d+$/.test(t[k])) ad = Number(t[k++]);
    if (t[k] != null && !neg) return { invalidAt: 3 + k };
    if (!ifname && nh == null) return { invalidAt: 3 };
    if (nh != null && isLinkLocal(nh) && !ifname) return '% Interface has to be specified for a link-local nexthop';
    const c = s.dev.cfg;
    const net = v6Network(a.p.addr, a.p.len);
    c.static6 = c.static6.filter((x) => !(x.net === net && x.len === a.p.len && (x.nh ?? null) === nh && (x.ifname ?? null) === ifname));
    if (!neg) c.static6.push({ net, len: a.p.len, nh, ifname, ad: ad != null && ad !== 1 ? ad : null });
  });
  G.add(C, 'ipv6 route <p:X:X::X/n>', (s, a, neg) => {
    if (!neg) return;
    const net = v6Network(a.p.addr, a.p.len);
    s.dev.cfg.static6 = s.dev.cfg.static6.filter((x) => !(x.net === net && x.len === a.p.len));
  }, { noOnly: true });

  drop(G, C, 'ipv6 router ospf <id:1-65535>');
  G.add(C, 'ipv6 router ospf <id:1-65535>', (s, a, neg) => {
    const c = s.dev.cfg;
    if (s.dev.type === 'switch') return { invalidAt: 0 };
    if (neg) {
      delete c.ospfv3[a.id];
      for (const i of c.interfaces.values()) if (i.ospfv3?.pid === a.id) i.ospfv3 = null;
      return;
    }
    c.ospfv3[a.id] = ospf6Proc(c.ospfv3[a.id] || { routerId: null });
    s.setMode('router-ospfv3', { router: { proto: 'ospfv3', id: a.id } });
  });
  G.add(C, 'ipv6 router eigrp <as:1-65535>', (s, a, neg) => {
    const c = s.dev.cfg;
    if (s.dev.type === 'switch') return { invalidAt: 0 };
    c.eigrp6 = c.eigrp6 || {};
    if (neg) {
      delete c.eigrp6[a.as];
      for (const i of c.interfaces.values()) if (i.eigrp6 === a.as) i.eigrp6 = null;
      return;
    }
    c.eigrp6[a.as] = eigrp6Proc(c.eigrp6[a.as] || { routerId: null });
    s.setMode('router-eigrp6', { eigrp6: a.as });
  });

  // ---------------- OSPFv3 process ----------------
  const o6 = (s) => ospf6Proc(s.dev.cfg.ospfv3[s.ctx.router.id]);
  const passive = (p, s, a, neg) => {
    if (a.has('default')) { p.passiveDefault = !neg; p.noPassive = new Set(); p.passive = new Set(); return; }
    if (!s.dev.cfg.interfaces.has(a.if)) return { invalidAt: 1 };
    if (p.passiveDefault) { if (neg) p.noPassive.add(a.if); else p.noPassive.delete(a.if); }
    else if (neg) p.passive.delete(a.if);
    else p.passive.add(a.if);
  };
  G.add('router-ospfv3', 'passive-interface (default|<if:INTF>)', (s, a, neg) => passive(o6(s), s, a, neg));
  G.add('router-ospfv3', 'default-information originate [always] [metric <m:0-16777214>] [metric-type <t:1-2>]', (s, a, neg) => {
    o6(s).defaultOriginate = neg ? null : { always: a.has('always'), metric: a.m ?? null, metricType: a.t ?? null };
  });
  G.add('router-ospfv3', 'redistribute (static|connected) [metric <m:0-16777214>] [metric-type <t:1-2>]', (s, a, neg) => {
    const p = o6(s);
    const source = a.has('static') ? 'static' : 'connected';
    p.redistribute = p.redistribute.filter((r) => r.source !== source);
    if (!neg) p.redistribute.push({ source, metric: a.m ?? null, metricType: a.t ?? null });
  });
  G.add('router-ospfv3', 'distance <d:1-255>', (s, a, neg) => { o6(s).distance = neg ? null : a.d; });
  G.add('router-ospfv3', 'shutdown', (s, a, neg) => { o6(s).shutdown = !neg; });

  // ---------------- EIGRP for IPv6 process ----------------
  const e6 = (s) => eigrp6Proc(s.dev.cfg.eigrp6[s.ctx.eigrp6]);
  G.add('router-eigrp6', 'eigrp router-id <ip:A.B.C.D>', (s, a, neg) => { e6(s).routerId = neg ? null : a.ip; });
  G.add('router-eigrp6', 'router-id <ip:A.B.C.D>', (s, a, neg) => { e6(s).routerId = neg ? null : a.ip; }, { hidden: true });
  G.add('router-eigrp6', 'shutdown', (s, a, neg) => { e6(s).shutdown = !neg; });
  G.add('router-eigrp6', 'passive-interface (default|<if:INTF>)', (s, a, neg) => passive(e6(s), s, a, neg));
  G.add('router-eigrp6', 'distance <d:1-255>', (s, a, neg) => { e6(s).distance = neg ? null : a.d; }, { hidden: true });
  G.add('router-eigrp6', ['eigrp log-neighbor-changes', 'log-neighbor-changes'], () => {});

  // ---------------- interface ----------------
  drop(G, I, 'ipv6 ospf <pid:1-65535> area <ar:WORD>');
  G.add(I, 'ipv6 ospf <pid:1-65535> area <ar:WORD>', (s, a, neg) => {
    const area = areaNum(a.ar);
    if (area == null) return { invalidAt: 4 };
    for (const i of ifs(s)) i.ospfv3 = neg ? null : { pid: a.pid, area, areaStr: a.ar };
    if (!neg) s.dev.cfg.ospfv3[a.pid] = ospf6Proc(s.dev.cfg.ospfv3[a.pid] || { routerId: null });
  });
  G.add(I, 'ipv6 ospf (cost <c:1-65535>|priority <p:0-255>|hello-interval <h:1-65535>|dead-interval <x:1-65535>)', (s, a, neg) => {
    for (const i of ifs(s)) {
      const o = (i.ospf6 ||= {});
      if (a.has('cost')) o.cost = neg ? null : a.c;
      if (a.has('priority')) o.priority = neg ? null : a.p;
      if (a.has('hello-interval')) o.hello = neg ? null : a.h;
      if (a.has('dead-interval')) o.dead = neg ? null : a.x;
    }
  });
  G.add(I, 'ipv6 ospf network (point-to-point|broadcast)', (s, a, neg) => { for (const i of ifs(s)) (i.ospf6 ||= {}).network = neg ? null : a.$kw[3]; });
  G.add(I, 'ipv6 eigrp <as:1-65535>', (s, a, neg) => {
    for (const i of ifs(s)) i.eigrp6 = neg ? null : a.as;
    if (!neg) { const c = s.dev.cfg; c.eigrp6 = c.eigrp6 || {}; c.eigrp6[a.as] = eigrp6Proc(c.eigrp6[a.as] || { routerId: null }); }
  });
  drop(G, I, 'ipv6 traffic-filter <n:WORD> (in|out)');
  G.add(I, 'ipv6 traffic-filter <n:WORD> (in|out)', (s, a, neg) => {
    for (const i of ifs(s)) {
      if (i.switchport && s.dev.type !== 'router') return { invalidAt: 0 };
      if (a.has('in')) i.ipv6TrafficIn = neg ? null : a.n;
      else i.ipv6TrafficOut = neg ? null : a.n;
    }
  });
  drop(G, I, 'ipv6 address autoconfig [default]');
  G.add(I, 'ipv6 address autoconfig [default]', (s, a, neg) => { for (const i of ifs(s)) { i.ipv6Autoconfig = !neg; i.ipv6AutoconfigDefault = !neg && a.has('default'); } });
  G.add(I, 'ipv6 address', (s, a, neg) => { if (neg) for (const i of ifs(s)) { i.ipv6 = []; i.ipv6Autoconfig = false; i.ipv6AutoconfigDefault = false; } }, { noOnly: true });
  G.add(I, 'ipv6 nd ra suppress [all]', (s, a, neg) => { for (const i of ifs(s)) i.ipv6RaSuppress = neg ? false : a.has('all') ? 'all' : true; });
  G.add(I, 'ipv6 nd (managed-config-flag|other-config-flag|prefix <x:LINE>|ra-interval <y:LINE>)', () => {}, { hidden: true });

  // ---------------- IPv6 access-list entries ----------------
  drop(G, 'ipv6-acl', '(permit|deny) <rest:LINE>');
  G.add('ipv6-acl', '[sequence <seq:1-4294967295>] (permit|deny) <rest:LINE>', (s, a, neg) => {
    const acl = s.dev.cfg.acls6[s.ctx.acl6];
    const off = a.seq != null ? 2 : 0;
    const e = parseAcl6Entry([a.$kw.includes('permit') ? 'permit' : 'deny', ...a.rest.trim().split(/\s+/)]);
    if (e.error != null) return { invalidAt: off + Math.max(e.error, 1) };
    const sig = (x) => (x.remark != null ? `remark|${x.remark}` : `${x.action}|${fmtSig(x)}`);
    if (neg) { acl.entries = acl.entries.filter((x) => (a.seq != null ? x.seq !== a.seq : sig(x) !== sig(e))); return; }
    if (a.seq == null && acl.entries.some((x) => sig(x) === sig(e))) return;
    addAcl6Entry(acl, e, a.seq);
  });
  G.add('ipv6-acl', 'sequence <seq:1-4294967295>', (s, a, neg) => {
    if (neg) { const acl = s.dev.cfg.acls6[s.ctx.acl6]; acl.entries = acl.entries.filter((x) => x.seq !== a.seq); }
  }, { noOnly: true });
  G.add('ipv6-acl', 'remark <t:LINE>', (s, a, neg) => {
    const acl = s.dev.cfg.acls6[s.ctx.acl6];
    acl.entries = acl.entries.filter((x) => x.remark !== a.t);
    if (!neg) addAcl6Entry(acl, { remark: a.t }, null);
  });

  // ---------------- exec ----------------
  const EXEC = ['user', 'exec'];
  G.add(EXEC, 'ping ipv6 <t:X:X::X> [repeat <n:1-1000>] [size <sz:16-18024>] [source (<sip:X:X::X>|<sif:INTF>)]', (s, a) => pingCmd(s, a.t, a));
  G.add(EXEC, 'traceroute ipv6 <t:X:X::X> [source (<sip:X:X::X>|<sif:INTF>)]', (s, a) => traceCmd(s, a.t, a));
  // "ping 2001:db8::1" / "traceroute 2001:db8::1": wrap the IPv4 handlers
  for (const m of EXEC) {
    for (const c of G.cmds[m] || []) {
      if (c.v6wrapped) continue;
      if (/^ping <t:WORD>/.test(c.pattern) || /^traceroute <t:WORD>/.test(c.pattern)) {
        const orig = c.handler;
        const isPing = c.pattern.startsWith('ping');
        c.handler = (s, a, ...rest) => {
          const v6 = parseIPv6(a.t);
          if (v6 == null) return orig(s, a, ...rest);
          return isPing ? pingCmd(s, v6, a) : traceCmd(s, v6, a);
        };
        c.v6wrapped = true;
      }
    }
  }
  G.add(['exec'], 'clear ipv6 neighbors', (s) => { ndCache(s.dev).clear(); });
  G.add(['exec'], 'clear ipv6 ospf [<pid:1-65535>] process', (s) => { clearOspf6(s.dev); s.net.changed(); });

  // ---------------- show ----------------
  const sh = (pat, fn) => G.add(EXEC, `show ${pat}`, (s, a) => fn(s, a) ?? '% Invalid input detected');
  drop(G, EXEC, 'show ipv6 interface brief');
  drop(G, EXEC, 'show ipv6 route');
  sh('ipv6 interface brief', (s) => S6.showIpv6IntBrief(s.dev));
  sh('ipv6 interface [<if:INTF>]', (s, a) => S6.showIpv6Interface(s.net, s.dev, a.if));
  sh('ipv6 route [(connected|local|static|ospf|eigrp|summary)]', (s, a) => {
    const map = { connected: ['C', 'LC'], local: ['L', 'LC'], static: ['S'], ospf: ['O', 'OI', 'OE1', 'OE2'], eigrp: ['D', 'EX'] };
    if (a.has('summary')) return S6.showIpv6RouteSummary(s.dev);
    const k = Object.keys(map).find((x) => a.has(x));
    return S6.showIpv6Route(s.dev, k ? { codes: map[k] } : null);
  });
  sh('ipv6 route <addr:X:X::X>', (s, a) => S6.showIpv6Route(s.dev, { addr: a.addr }));
  sh('ipv6 neighbors [<if:INTF>]', (s, a) => S6.showIpv6Neighbors(s.dev, a.if));
  sh('ipv6 ospf neighbor [detail]', (s) => S6.showOspf6Neighbor(s.net, s.dev));
  sh('ipv6 ospf interface brief', (s) => S6.showOspf6IntBrief(s.net, s.dev));
  sh('ipv6 ospf interface [<if:INTF>]', (s, a) => S6.showOspf6Interface(s.net, s.dev, a.if));
  sh('ipv6 ospf', (s) => S6.showOspf6(s.net, s.dev));
  sh('ipv6 protocols', (s) => S6.showIpv6Protocols(s.net, s.dev));
  sh('ipv6 access-list [<n:WORD>]', (s, a) => S6.showIpv6Acl(s.dev, a.n));
  sh('ipv6 eigrp neighbors', (s) => S6.showEigrp6Neighbors(s.net, s.dev));
  sh('ipv6 eigrp interfaces', (s) => S6.showEigrp6Interfaces(s.net, s.dev));
  sh('ipv6 eigrp topology', (s) => S6.showEigrp6Topology(s.net, s.dev));
}

function fmtSig(e) {
  const a = (x) => (x.any ? 'any' : `${x.addr}/${x.len}`);
  const p = (x) => (x ? `${x.op}${x.a}${x.b ?? ''}` : '');
  return `${e.proto} ${a(e.src)}${p(e.sport)} ${a(e.dst)}${p(e.dport)} ${e.icmpType || ''} ${e.log ? 'log' : ''}`;
}

function srcOf(s, a) {
  if (typeof a.sip === 'bigint') return { source: a.sip };
  if (a.sif) {
    const i = s.dev.iface(a.sif);
    const g = i ? (i.ipv6 || []).find((x) => !x.linkLocal) : null;
    return { source: g ? g.addr : undefined, outIf: a.sif };
  }
  return {};
}

function pingCmd(s, dst, a) {
  const count = a.n ?? 5;
  const size = a.sz ?? 100;
  const src = srcOf(s, a);
  const res = ping6(s.net, s.dev, dst, { count, size, ...src });
  s.net.markDirtyIfNeeded?.();
  const marks = res.map((r) => (r.r === '!' ? '!' : r.r === 'U' ? 'U' : r.r === 'TTL' ? '&' : '.')).join('');
  const ok = res.filter((r) => r.r === '!').length;
  const L = ['Type escape sequence to abort.', `Sending ${count}, ${size}-byte ICMP Echos to ${fmtIPv6(dst)}, timeout is 2 seconds:`];
  if (src.source != null) L.push(`Packet sent with a source address of ${fmtIPv6(src.source)}`);
  L.push(marks.match(/.{1,70}/g).join('\n'));
  L.push(`Success rate is ${Math.floor((ok * 100) / count)} percent (${ok}/${count})${ok ? ', round-trip min/avg/max = 0/0/1 ms' : ''}`);
  s.lastTrace = res;
  return L.join('\n');
}

function traceCmd(s, dst, a) {
  const hops = traceroute6(s.net, s.dev, dst, { ...srcOf(s, a), maxHops: 30, stopOnTimeout: true });
  const L = ['Type escape sequence to abort.', `Tracing the route to ${fmtIPv6(dst)}`, ''];
  hops.forEach((h, k) => {
    const n = String(k + 1).padStart(3);
    if (h.r === '.') L.push(`${n}  *  *  *`);
    else L.push(`${n} ${fmtIPv6(h.from)} 0 msec 0 msec 0 msec${h.r === 'U' ? ' !U' : ''}`);
  });
  return L.join('\n');
}

