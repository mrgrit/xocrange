// Routing policy and CCNP-level routing commands:
// prefix-lists, route-maps, PBR, VRF-lite, IP SLA / track, VRRP, GLBP,
// OSPF/EIGRP/RIP distribute-lists and summaries, EIGRP stub and named mode,
// BGP policy (route-map, prefix-list, weight, local-preference, RR, aggregates).
import { parseIPv4, maskToPrefix, networkOf, fmtIPv4 } from '../util/ip.js';
import { ipRoute } from './config.js';
import { decodeType7 } from './secrets.js';

export const ROUTING_PROMPTS = {
  'route-map': '(config-route-map)#',
  vrf: '(config-vrf)#',
  'vrf-def': '(config-vrf)#',
  'vrf-af': '(config-vrf-af)#',
  'ip-sla': '(config-ip-sla)#',
  'ip-sla-echo': '(config-ip-sla-echo)#',
  track: '(config-track)#',
  'eigrp-named': '(config-router)#',
  'eigrp-af': '(config-router-af)#',
  'eigrp-af-if': '(config-router-af-interface)#',
  'eigrp-topo': '(config-router-af-topology)#',
  'bgp-af': '(config-router-af)#',
};

// where "exit" goes from a nested mode (default: global config)
export const MODE_PARENTS = {
  'vrf-af': 'vrf-def',
  'eigrp-af': 'eigrp-named',
  'eigrp-af-if': 'eigrp-af',
  'eigrp-topo': 'eigrp-af',
  'bgp-af': 'router-bgp',
};

function parsePrefix(tok) {
  const m = /^(\d+\.\d+\.\d+\.\d+)\/(\d{1,2})$/.exec(tok || '');
  if (!m) return null;
  const ip = parseIPv4(m[1]);
  const len = Number(m[2]);
  if (ip == null || len > 32) return null;
  return { net: networkOf(ip, len), len, exact: networkOf(ip, len) === ip };
}

const proc = (s) => {
  const r = s.ctx.router;
  const c = s.dev.cfg;
  if (r.proto === 'ospf') return c.ospf[r.id];
  if (r.proto === 'eigrp') return c.eigrp[r.id];
  if (r.proto === 'rip') return c.rip;
  if (r.proto === 'bgp') return c.bgp;
  return null;
};

const ifs = (s) => s.ctx.ifaces.map((n) => s.dev.iface(n)).filter(Boolean);
const rmEntry = (s) => s.dev.cfg.routeMaps[s.ctx.routeMap].find((e) => e.seq === s.ctx.seq);

function newEigrp(named, vrf) {
  return { networks: [], passive: new Set(), noPassive: new Set(), passiveDefault: false, routerId: null, redistribute: [], autoSummary: false, named: named || null, vrf: vrf || null, afIf: {} };
}

// copy every command pattern of one mode into another (named EIGRP / BGP AF reuse the classic handlers)
function alias(G, from, to, filter) {
  for (const c of G.cmds[from] || []) {
    if (filter && !filter.test(c.pattern)) continue;
    if (!G.cmds[to]) G.cmds[to] = [];
    G.cmds[to].push(c);
  }
}

export function registerRouting(G) {
  const C = 'config';
  // ---------------- prefix-list ----------------
  G.add(C, 'ip prefix-list <n:WORD> [seq <seq:1-4294967294>] (permit|deny) <p:WORD> [ge <ge:1-32>] [le <le:1-32>]', (s, a, neg) => {
    const p = parsePrefix(a.p);
    if (!p) return { invalidAt: a.seq != null ? 6 : 4 };
    if (a.ge != null && a.ge <= p.len) return `% Invalid prefix range for ${a.p}, make sure: len < ge-value <= le-value`;
    if (a.le != null && (a.le < p.len || (a.ge != null && a.le < a.ge))) return `% Invalid prefix range for ${a.p}, make sure: len < ge-value <= le-value`;
    const c = s.dev.cfg;
    if (!c.prefixLists) c.prefixLists = {};
    const pl = (c.prefixLists[a.n] ||= { entries: [] });
    const action = a.has('permit') ? 'permit' : 'deny';
    const same = (e) => e.action === action && e.net === p.net && e.len === p.len && (e.ge ?? null) === (a.ge ?? null) && (e.le ?? null) === (a.le ?? null);
    if (neg) { pl.entries = pl.entries.filter((e) => !(a.seq != null ? e.seq === a.seq : same(e))); if (!pl.entries.length && !pl.desc) delete c.prefixLists[a.n]; return; }
    if (pl.entries.some(same) && a.seq == null) return;
    const seq = a.seq ?? (pl.entries.length ? Math.floor(Math.max(...pl.entries.map((e) => e.seq)) / 5) * 5 + 5 : 5);
    pl.entries = pl.entries.filter((e) => e.seq !== seq);
    pl.entries.push({ seq, action, net: p.net, len: p.len, ge: a.ge ?? null, le: a.le ?? null, hits: 0 });
    pl.entries.sort((x, y) => x.seq - y.seq);
  });
  G.add(C, 'ip prefix-list <n:WORD> description <t:LINE>', (s, a, neg) => { const c = s.dev.cfg; c.prefixLists ||= {}; (c.prefixLists[a.n] ||= { entries: [] }).desc = neg ? null : a.t; });
  G.add(C, 'ip prefix-list <n:WORD> [seq <seq:1-4294967294>]', (s, a, neg) => {
    if (!neg) return;
    const c = s.dev.cfg;
    if (a.seq == null) delete c.prefixLists?.[a.n];
    else if (c.prefixLists?.[a.n]) c.prefixLists[a.n].entries = c.prefixLists[a.n].entries.filter((e) => e.seq !== a.seq);
  }, { noOnly: true });

  // ---------------- route-map ----------------
  G.add(C, 'route-map <n:WORD> [(permit|deny)] [<seq:0-65535>]', (s, a, neg) => {
    const c = s.dev.cfg;
    if (!c.routeMaps) c.routeMaps = {};
    if (neg) {
      if (a.seq == null && !a.has('permit') && !a.has('deny')) { delete c.routeMaps[a.n]; return; }
      if (c.routeMaps[a.n]) c.routeMaps[a.n] = c.routeMaps[a.n].filter((e) => e.seq !== (a.seq ?? 10));
      if (!c.routeMaps[a.n]?.length) delete c.routeMaps[a.n];
      return;
    }
    const rm = (c.routeMaps[a.n] ||= []);
    const seq = a.seq ?? (rm.length && a.seq == null && !a.has('permit') && !a.has('deny') ? rm[0].seq : 10);
    let e = rm.find((x) => x.seq === seq);
    if (!e) { e = { seq, action: 'permit', match: {}, set: {} }; rm.push(e); rm.sort((x, y) => x.seq - y.seq); }
    if (a.has('deny')) e.action = 'deny';
    else if (a.has('permit')) e.action = 'permit';
    s.setMode('route-map', { routeMap: a.n, seq });
  });
  const RM = 'route-map';
  const words = (t) => String(t || '').trim().split(/\s+/).filter(Boolean);
  G.add(RM, 'match ip address prefix-list <l:LINE>', (s, a, neg) => { const m = rmEntry(s).match; m.prefix = neg ? [] : [...new Set([...(m.prefix || []), ...words(a.l)])]; });
  G.add(RM, 'match ip address <l:LINE>', (s, a, neg) => { const m = rmEntry(s).match; m.acl = neg ? [] : [...new Set([...(m.acl || []), ...words(a.l)])]; });
  G.add(RM, 'match ip address', (s, a, neg) => { if (neg) { const m = rmEntry(s).match; m.acl = []; m.prefix = []; } }, { noOnly: true });
  G.add(RM, 'match tag <l:LINE>', (s, a, neg) => { rmEntry(s).match.tag = neg ? [] : words(a.l).map(Number); });
  G.add(RM, 'match interface <l:LINE>', (s, a, neg) => { rmEntry(s).match.iface = neg ? [] : words(a.l).map((x) => s.normIf(x)).filter(Boolean); });
  G.add(RM, 'match metric <m:NUM>', (s, a, neg) => { rmEntry(s).match.metric = neg ? null : a.m; });
  G.add(RM, 'match route-type (internal|external|local) [<x:LINE>]', (s, a, neg) => { rmEntry(s).match.routeType = neg ? [] : [a.$kw[2]]; });
  G.add(RM, 'match length <a:0-65535> <b:0-65535>', (s, a, neg) => { rmEntry(s).match.length = neg ? null : [a.a, a.b]; });
  G.add(RM, 'set metric <l:LINE>', (s, a, neg) => {
    const st = rmEntry(s).set;
    if (neg) { delete st.metric; delete st.eigrpMetric; return; }
    const n = words(a.l).map(Number);
    if (n.some((x) => !Number.isFinite(x))) return { invalidAt: 2 };
    if (n.length >= 5) st.eigrpMetric = { bw: n[0], delay: n[1], rel: n[2], load: n[3], mtu: n[4] };
    else st.metric = n[0];
  });
  G.add(RM, 'set metric-type (type-1|type-2|internal|external)', (s, a, neg) => { const st = rmEntry(s).set; if (neg) delete st.metricType; else st.metricType = a.has('type-1') ? 1 : 2; });
  G.add(RM, 'set tag <t:NUM>', (s, a, neg) => { const st = rmEntry(s).set; if (neg) delete st.tag; else st.tag = a.t; });
  G.add(RM, 'set local-preference <p:NUM>', (s, a, neg) => { const st = rmEntry(s).set; if (neg) delete st.localPref; else st.localPref = a.p; });
  G.add(RM, 'set weight <w:0-65535>', (s, a, neg) => { const st = rmEntry(s).set; if (neg) delete st.weight; else st.weight = a.w; });
  G.add(RM, 'set as-path prepend <l:LINE>', (s, a, neg) => { const st = rmEntry(s).set; if (neg) delete st.prepend; else st.prepend = words(a.l).map(Number); });
  G.add(RM, 'set community <l:LINE>', (s, a, neg) => {
    const st = rmEntry(s).set;
    if (neg) { delete st.community; return; }
    const w = words(a.l);
    st.communityAdditive = w.includes('additive');
    st.community = w.filter((x) => x !== 'additive' && x !== 'none');
  });
  G.add(RM, 'set ip next-hop <l:LINE>', (s, a, neg) => {
    const st = rmEntry(s).set;
    if (neg) { delete st.nextHop; return; }
    const l = words(a.l).map(parseIPv4);
    if (l.some((x) => x == null)) return { invalidAt: 3 };
    st.nextHop = l;
  });
  G.add(RM, 'set ip default next-hop <l:LINE>', (s, a, neg) => {
    const st = rmEntry(s).set;
    if (neg) { delete st.defaultNextHop; return; }
    const l = words(a.l).map(parseIPv4);
    if (l.some((x) => x == null)) return { invalidAt: 4 };
    st.defaultNextHop = l;
  });
  G.add(RM, 'set interface <if:INTF>', (s, a, neg) => { const st = rmEntry(s).set; if (neg) delete st.iface; else st.iface = a.if; });
  G.add(RM, 'set origin (igp|incomplete|egp)', (s, a, neg) => { const st = rmEntry(s).set; if (neg) delete st.origin; else st.origin = a.$kw[2]; });
  G.add(RM, 'description <t:LINE>', (s, a, neg) => { rmEntry(s).desc = neg ? null : a.t; });
  G.add(RM, 'continue [<n:NUM>]', () => {});

  // ---------------- PBR ----------------
  G.add('if', 'ip policy route-map <n:WORD>', (s, a, neg) => { for (const i of ifs(s)) i.policy = neg ? null : a.n; });
  G.add('if', 'ip policy route-map', (s, a, neg) => { if (neg) for (const i of ifs(s)) i.policy = null; }, { noOnly: true });

  // ---------------- VRF-lite ----------------
  const vrfs = (s) => (s.dev.cfg.vrfs ||= {});
  G.add(C, 'ip vrf <n:WORD>', (s, a, neg) => {
    if (neg) return removeVrf(s, a.n);
    if (!vrfs(s)[a.n]) vrfs(s)[a.n] = { style: 'ip', rd: null, af4: true, rt: [] };
    s.setMode('vrf', { vrf: a.n });
  });
  G.add(C, 'vrf definition <n:WORD>', (s, a, neg) => {
    if (neg) return removeVrf(s, a.n);
    if (!vrfs(s)[a.n]) vrfs(s)[a.n] = { style: 'def', rd: null, af4: false, rt: [] };
    s.setMode('vrf-def', { vrf: a.n });
  });
  G.add(['vrf', 'vrf-def'], 'rd <rd:WORD>', (s, a, neg) => { vrfs(s)[s.ctx.vrf].rd = neg ? null : a.rd; });
  G.add(['vrf', 'vrf-def', 'vrf-af'], 'route-target (export|import|both) <x:WORD>', (s, a, neg) => {
    const v = vrfs(s)[s.ctx.vrf];
    const e = `${a.$kw[1]} ${a.x}`;
    v.rt = (v.rt || []).filter((x) => x !== e);
    if (!neg) v.rt.push(e);
  });
  G.add(['vrf', 'vrf-def'], 'description <t:LINE>', (s, a, neg) => { vrfs(s)[s.ctx.vrf].desc = neg ? null : a.t; });
  G.add('vrf-def', 'address-family ipv4 [unicast]', (s, a, neg) => {
    vrfs(s)[s.ctx.vrf].af4 = !neg;
    if (!neg) s.setMode('vrf-af', { vrf: s.ctx.vrf });
  });
  G.add('vrf-def', 'address-family ipv6 [unicast]', () => {});
  G.add('vrf-af', 'exit-address-family', (s) => { s.setMode('vrf-def', { vrf: s.ctx.vrf }); });
  G.add('if', '(ip vrf forwarding|vrf forwarding) <n:WORD>', (s, a, neg) => {
    const v = vrfs(s)[a.n];
    const out = [];
    if (!neg) {
      if (!v) return a.has('ip') ? `% VRF ${a.n} does not exist` : `% VRF ${a.n} not configured`;
      if (!v.af4) return `% VRF ${a.n} does not have IPv4 address family enabled`;
    }
    for (const i of ifs(s)) {
      if (i.switchport) return { invalidAt: 0 };
      const target = neg ? null : a.n;
      if ((i.vrf || null) === target) continue;
      if (i.ip) out.push(`% Interface ${i.name} IP address ${fmtIPv4(i.ip.addr)} removed due to ${neg ? 'disabling' : 'enabling'} VRF ${a.n}`);
      i.ip = null;
      i.secondary = [];
      i.vrf = target;
    }
    return out.join('\n') || undefined;
  });
  G.add(C, 'ip route vrf <vrf:WORD> <net:A.B.C.D> <mask:A.B.C.D> <rest:LINE>', (s, a, neg) => ipRoute(s, a, neg));
  G.add(C, 'ip route vrf <vrf:WORD> <net:A.B.C.D> <mask:A.B.C.D>', (s, a, neg) => { if (neg) return ipRoute(s, { ...a, rest: '' }, true); }, { noOnly: true });

  // ---------------- IP SLA / track ----------------
  const slas = (s) => (s.dev.cfg.slas ||= {});
  G.add(C, 'ip sla <id:1-2147483647>', (s, a, neg) => {
    if (neg) { delete slas(s)[a.id]; return; }
    if (!slas(s)[a.id]) slas(s)[a.id] = { target: null, scheduled: false, freq: 60 };
    s.setMode('ip-sla', { sla: a.id });
  });
  G.add('ip-sla', 'icmp-echo <ip:A.B.C.D> [(source-interface <sif:INTF>|source-ip <sip:A.B.C.D>)]', (s, a, neg) => {
    const x = slas(s)[s.ctx.sla];
    if (neg) { x.target = null; return; }
    Object.assign(x, { type: 'icmp-echo', target: a.ip, srcIf: a.sif ?? null, srcIp: a.sip ?? null });
    s.setMode('ip-sla-echo', { sla: s.ctx.sla });
  });
  G.add(['ip-sla-echo'], '(frequency|timeout|threshold) <n:NUM>', (s, a, neg) => { const x = slas(s)[s.ctx.sla]; x[a.$kw[0]] = neg ? null : a.n; });
  G.add(['ip-sla-echo'], 'vrf <v:WORD>', (s, a, neg) => { slas(s)[s.ctx.sla].vrf = neg ? null : a.v; });
  G.add(C, 'ip sla schedule <id:1-2147483647> [<x:LINE>]', (s, a, neg) => {
    const x = slas(s)[a.id];
    if (!x) return '%Error: Entry not found';
    x.scheduled = !neg;
    x.schedule = neg ? null : (a.x || '').trim();
  });
  const tracks = (s) => (s.dev.cfg.tracks ||= {});
  G.add(C, 'track <id:1-1000> ip sla <sla:1-2147483647> [(reachability|state)]', (s, a, neg) => {
    if (neg) { delete tracks(s)[a.id]; return; }
    tracks(s)[a.id] = { type: 'sla', sla: a.sla, mode: a.has('state') ? 'state' : 'reachability' };
    s.setMode('track', { track: a.id });
  });
  G.add(C, 'track <id:1-1000> interface <if:INTF> (line-protocol|ip routing)', (s, a, neg) => {
    if (neg) { delete tracks(s)[a.id]; return; }
    tracks(s)[a.id] = { type: 'iface', if: a.if, what: a.has('routing') ? 'ip-routing' : 'line-protocol' };
    s.setMode('track', { track: a.id });
  });
  G.add(C, 'track <id:1-1000> ip route <p:WORD> reachability', (s, a, neg) => {
    if (neg) { delete tracks(s)[a.id]; return; }
    const p = parsePrefix(a.p);
    if (!p) return { invalidAt: 4 };
    tracks(s)[a.id] = { type: 'route', net: p.net, len: p.len };
    s.setMode('track', { track: a.id });
  });
  G.add(C, 'track <id:1-1000>', (s, a, neg) => { if (neg) delete tracks(s)[a.id]; }, { noOnly: true });
  G.add('track', 'delay [up <u:NUM>] [down <d:NUM>]', (s, a, neg) => { const t = tracks(s)[s.ctx.track]; t.delay = neg ? null : { up: a.u ?? null, down: a.d ?? null }; });

  // ---------------- FHRP ----------------
  const grp = (i, kind, g) => { const m = (i[kind] ||= {}); return (m[g] ||= { ip: null, priority: null, preempt: kind === 'vrrp' ? true : false, track: [] }); };
  const tidy = (i, kind, g) => { const x = i[kind]?.[g]; if (x && x.ip == null && x.priority == null && !x.track.length && !x.desc && !x.lb && x.preempt === (kind === 'vrrp')) delete i[kind][g]; };
  G.add('if', 'vrrp <g:1-255> ip <ip:A.B.C.D> [secondary]', (s, a, neg) => { for (const i of ifs(s)) { grp(i, 'vrrp', a.g).ip = neg ? null : a.ip; tidy(i, 'vrrp', a.g); } });
  G.add('if', 'vrrp <g:1-255> priority <p:1-254>', (s, a, neg) => { for (const i of ifs(s)) { grp(i, 'vrrp', a.g).priority = neg ? null : a.p; tidy(i, 'vrrp', a.g); } });
  G.add('if', 'vrrp <g:1-255> preempt [<x:LINE>]', (s, a, neg) => { for (const i of ifs(s)) { grp(i, 'vrrp', a.g).preempt = !neg; tidy(i, 'vrrp', a.g); } });
  G.add('if', 'vrrp <g:1-255> track <o:1-1000> [decrement <d:1-254>]', (s, a, neg) => { for (const i of ifs(s)) { const x = grp(i, 'vrrp', a.g); x.track = x.track.filter((t) => t.obj !== a.o); if (!neg) x.track.push({ obj: a.o, dec: a.d ?? null }); tidy(i, 'vrrp', a.g); } });
  G.add('if', 'vrrp <g:1-255> (description <t:LINE>|timers <x:LINE>|authentication <y:LINE>)', (s, a, neg) => { for (const i of ifs(s)) if (a.t != null) grp(i, 'vrrp', a.g).desc = neg ? null : a.t; });
  G.add('if', 'vrrp <g:1-255>', (s, a, neg) => { if (neg) for (const i of ifs(s)) if (i.vrrp) delete i.vrrp[a.g]; }, { noOnly: true });
  G.add('if', 'glbp <g:0-1023> ip <ip:A.B.C.D>', (s, a, neg) => { for (const i of ifs(s)) { grp(i, 'glbp', a.g).ip = neg ? null : a.ip; tidy(i, 'glbp', a.g); } });
  G.add('if', 'glbp <g:0-1023> priority <p:1-255>', (s, a, neg) => { for (const i of ifs(s)) { grp(i, 'glbp', a.g).priority = neg ? null : a.p; tidy(i, 'glbp', a.g); } });
  G.add('if', 'glbp <g:0-1023> preempt [<x:LINE>]', (s, a, neg) => { for (const i of ifs(s)) { grp(i, 'glbp', a.g).preempt = !neg; tidy(i, 'glbp', a.g); } });
  G.add('if', 'glbp <g:0-1023> load-balancing (round-robin|weighted|host-dependent)', (s, a, neg) => { for (const i of ifs(s)) { grp(i, 'glbp', a.g).lb = neg ? null : a.$kw[2]; tidy(i, 'glbp', a.g); } });
  G.add('if', 'glbp <g:0-1023> weighting <w:1-254> [<x:LINE>]', (s, a, neg) => { for (const i of ifs(s)) grp(i, 'glbp', a.g).weight = neg ? null : a.w; });
  G.add('if', 'glbp <g:0-1023>', (s, a, neg) => { if (neg) for (const i of ifs(s)) if (i.glbp) delete i.glbp[a.g]; }, { noOnly: true });
  G.add('if', 'standby [<g:0-4095>] track <o:1-1000> decrement <d:1-255>', (s, a, neg) => {
    const g = a.g ?? 0;
    for (const i of ifs(s)) {
      if (!i.standby[g]) i.standby[g] = { ip: null, priority: null, preempt: false, track: [] };
      const x = i.standby[g];
      x.track = (x.track || []).filter((t) => t.obj !== a.o);
      if (!neg) x.track.push({ obj: a.o, dec: a.d });
    }
  });

  // ---------------- IGP extras ----------------
  const IGP = ['router-ospf', 'router-eigrp', 'router-rip', 'eigrp-topo'];
  G.add(IGP, 'distribute-list (prefix <p:WORD>|<acl:WORD>) (in|out) [<if:INTF>]', (s, a, neg) => {
    const p = proc(s);
    const dir = a.has('in') ? 'distIn' : 'distOut';
    if (s.ctx.router.proto === 'ospf' && dir === 'distOut') return '% Interface not allowed with OUT for OSPF';
    const spec = a.p != null ? { prefix: a.p } : { acl: a.acl };
    if (a.if) spec.iface = a.if;
    const same = (x) => (x.prefix ?? null) === (spec.prefix ?? null) && (x.acl ?? null) === (spec.acl ?? null) && (x.iface ?? null) === (spec.iface ?? null);
    p[dir] = (p[dir] || []).filter((x) => !same(x));
    if (!neg) p[dir].push(spec);
  });
  G.add('router-ospf', 'distance ospf [intra-area <i:1-255>] [inter-area <ia:1-255>] [external <e:1-255>]', (s, a, neg) => {
    const p = proc(s);
    if (neg) { p.distanceExt = null; return; }
    if (a.e != null) p.distanceExt = a.e;
    if (a.i != null || a.ia != null) p.distance = a.i ?? a.ia;
  });
  G.add('router-ospf', 'summary-address <n:A.B.C.D> <m:A.B.C.D> [not-advertise] [tag <t:NUM>]', (s, a, neg) => {
    const p = proc(s);
    const len = maskToPrefix(a.m);
    if (len < 0) return '% Invalid mask';
    p.summaries = (p.summaries || []).filter((x) => !(x.net === networkOf(a.n, len) && x.len === len));
    if (!neg) p.summaries.push({ net: networkOf(a.n, len), len, notAdvertise: a.has('not-advertise'), tag: a.t ?? null });
  });
  G.add(['router-eigrp', 'eigrp-af'], 'eigrp stub [<f:LINE>]', (s, a, neg) => {
    const e = proc(s);
    if (neg) { e.stub = null; return; }
    const w = String(a.f || '').trim().split(/\s+/).filter(Boolean);
    const flags = { connected: false, summary: false, static: false, redistributed: false, receiveOnly: false };
    if (!w.length) { flags.connected = true; flags.summary = true; }
    for (const x of w) {
      if (x === 'receive-only') flags.receiveOnly = true;
      else if (x in flags) flags[x] = true;
      else if (x === 'leak-map') break;
      else return { invalidAt: 2 };
    }
    e.stub = flags;
  });
  G.add(['router-eigrp', 'eigrp-topo'], 'distance eigrp <i:1-255> <x:1-255>', (s, a, neg) => { const e = proc(s); e.distance = neg ? null : a.i; e.distanceExt = neg ? null : a.x; });
  G.add(['router-rip'], 'distance <d:1-255>', (s, a, neg) => { proc(s).distance = neg ? null : a.d; });
  G.add(['router-ospf', 'router-eigrp', 'router-rip', 'router-bgp', 'eigrp-topo', 'bgp-af'], 'maximum-paths <n:1-32>', (s, a, neg) => { proc(s).maxPaths = neg ? null : a.n; });
  G.add('if', 'ip rip offset <n:1-15>', (s, a, neg) => { for (const i of ifs(s)) i.ripOffset = neg ? null : a.n; }, { hidden: true });

  // ---------------- EIGRP named mode ----------------
  G.add(C, 'router eigrp <name:WORD>', (s, a, neg) => {
    if (/^\d+$/.test(a.name)) return { invalidAt: 2 };
    if (s.dev.type === 'switch') return { invalidAt: 0 };
    const c = s.dev.cfg;
    if (neg) { for (const [k, e] of Object.entries(c.eigrp)) if (e.named === a.name) delete c.eigrp[k]; return; }
    s.setMode('eigrp-named', { eigrpName: a.name });
  });
  G.add('eigrp-named', 'address-family ipv4 [unicast] [vrf <vrf:WORD>] autonomous-system <as:1-65535>', (s, a, neg) => {
    const c = s.dev.cfg;
    if (neg) { if (c.eigrp[a.as]?.named === s.ctx.eigrpName) delete c.eigrp[a.as]; return; }
    if (a.vrf && !c.vrfs?.[a.vrf]) return `% VRF ${a.vrf} not configured`;
    if (c.eigrp[a.as] && c.eigrp[a.as].named !== s.ctx.eigrpName) return `% AS ${a.as} is already configured`;
    if (!c.eigrp[a.as]) c.eigrp[a.as] = newEigrp(s.ctx.eigrpName, a.vrf);
    s.setMode('eigrp-af', { eigrpName: s.ctx.eigrpName, router: { proto: 'eigrp', id: a.as } });
  });
  G.add('eigrp-af', 'af-interface (default|<if:INTF>)', (s, a) => { s.setMode('eigrp-af-if', { ...s.ctx, afIf: a.if || 'default' }); });
  G.add('eigrp-af', 'topology base', (s) => { s.setMode('eigrp-topo', { ...s.ctx }); });
  G.add('eigrp-af', 'exit-address-family', (s) => { s.setMode('eigrp-named', { eigrpName: s.ctx.eigrpName }); });
  G.add('eigrp-af-if', 'exit-af-interface', (s) => { s.setMode('eigrp-af', { eigrpName: s.ctx.eigrpName, router: s.ctx.router }); });
  G.add('eigrp-topo', 'exit-af-topology', (s) => { s.setMode('eigrp-af', { eigrpName: s.ctx.eigrpName, router: s.ctx.router }); });
  G.add('eigrp-af-if', 'passive-interface', (s, a, neg) => {
    const e = proc(s);
    if (s.ctx.afIf === 'default') { e.passiveDefault = !neg; return; }
    if (e.passiveDefault) { if (neg) e.noPassive.add(s.ctx.afIf); else e.noPassive.delete(s.ctx.afIf); }
    else if (neg) e.passive.delete(s.ctx.afIf); else e.passive.add(s.ctx.afIf);
  });
  G.add('eigrp-af-if', 'summary-address <n:A.B.C.D> <m:A.B.C.D>', (s, a, neg) => {
    const e = proc(s);
    const len = maskToPrefix(a.m);
    const x = (e.afIf[s.ctx.afIf] ||= { summaries: [] });
    x.summaries = x.summaries.filter((y) => !(y.net === networkOf(a.n, len) && y.len === len));
    if (!neg) x.summaries.push({ as: s.ctx.router.id, net: networkOf(a.n, len), len });
  });
  G.add('eigrp-af-if', 'authentication mode (md5|hmac-sha-256 <k:WORD>)', (s, a, neg) => {
    const ifn = s.ctx.afIf;
    for (const i of ifn === 'default' ? [...s.dev.cfg.interfaces.values()] : [s.dev.iface(ifn)].filter(Boolean)) { const m = (i.eigrp.auth ||= {}); m[s.ctx.router.id] = { ...(m[s.ctx.router.id] || {}), mode: neg ? null : 'md5', named: true }; }
    const x = (proc(s).afIf[ifn] ||= { summaries: [] }); x.authMode = neg ? null : 'md5';
  });
  G.add('eigrp-af-if', 'authentication key-chain <k:WORD>', (s, a, neg) => {
    const ifn = s.ctx.afIf;
    for (const i of ifn === 'default' ? [...s.dev.cfg.interfaces.values()] : [s.dev.iface(ifn)].filter(Boolean)) { const m = (i.eigrp.auth ||= {}); m[s.ctx.router.id] = { ...(m[s.ctx.router.id] || {}), keychain: neg ? null : a.k, named: true }; }
    const x = (proc(s).afIf[ifn] ||= { summaries: [] }); x.keychain = neg ? null : a.k;
  });
  G.add('eigrp-af-if', '(hello-interval|hold-time|bandwidth-percent) <n:NUM>', () => {});

  // ---------------- BGP policy ----------------
  G.add(['router-bgp', 'bgp-af'], 'neighbor <ip:A.B.C.D> (route-map <rm:WORD> (in|out)|prefix-list <pl:WORD> (in|out)|distribute-list <dl:WORD> (in|out)|weight <w:0-65535>|route-reflector-client|default-originate [route-map <drm:WORD>]|send-community [(both|standard|extended)]|soft-reconfiguration inbound|allowas-in [<n:1-10>]|activate|timers <t:LINE>)', (s, a, neg) => {
    const n = proc(s).neighbors[a.ip];
    if (!n) return '% Specify remote-as or peer-group commands first';
    const dir = a.has('in') ? 'In' : 'Out';
    if (a.rm != null) n[`routeMap${dir}`] = neg ? null : a.rm;
    else if (a.pl != null) n[`prefix${dir}`] = neg ? null : a.pl;
    else if (a.dl != null) n[`dist${dir}`] = neg ? null : { acl: a.dl };
    else if (a.has('weight')) n.weight = neg ? null : a.w;
    else if (a.has('route-reflector-client')) n.rrClient = !neg;
    else if (a.has('default-originate')) n.defaultOriginate = !neg;
    else if (a.has('send-community')) n.sendCommunity = !neg;
    else if (a.has('allowas-in')) n.allowasIn = neg ? null : a.n ?? 3;
    else if (a.has('soft-reconfiguration')) n.softIn = !neg;
    else if (a.has('activate')) n.activated = !neg;
  });
  // MD5 (TCP option 19) password: stored as plain text, shown as "7 ..." under service password-encryption
  const bgpPw = (s, a, neg) => { const n = proc(s).neighbors[a.ip]; if (!n) return '% Specify remote-as or peer-group commands first'; n.password = neg ? undefined : a.t === 7 ? decodeType7(a.p) ?? a.p : a.p; };
  G.add(['router-bgp', 'bgp-af'], 'neighbor <ip:A.B.C.D> password [<t:0-7>] <p:WORD>', bgpPw);
  G.add(['router-bgp', 'bgp-af'], 'neighbor <ip:A.B.C.D> password', bgpPw, { noOnly: true });
  G.add(['router-bgp', 'bgp-af'], 'aggregate-address <n:A.B.C.D> <m:A.B.C.D> [as-set] [summary-only]', (s, a, neg) => {
    const b = proc(s);
    const len = maskToPrefix(a.m);
    b.aggregates = (b.aggregates || []).filter((x) => !(x.net === networkOf(a.n, len) && x.len === len));
    if (!neg) b.aggregates.push({ net: networkOf(a.n, len), len, summaryOnly: a.has('summary-only'), asSet: a.has('as-set') });
  });
  G.add('router-bgp', 'bgp default local-preference <p:NUM>', (s, a, neg) => { proc(s).defaultLp = neg ? null : a.p; });
  G.add('router-bgp', 'distance bgp <e:1-255> <i:1-255> <l:1-255>', (s, a, neg) => { proc(s).distance = neg ? null : { ext: a.e, int: a.i, local: a.l }; });
  G.add('router-bgp', 'bgp (bestpath|cluster-id|always-compare-med|deterministic-med|graceful-restart) [<x:LINE>]', (s, a, neg, raw) => { const b = proc(s); b.extra = (b.extra || []).filter((x) => x !== raw.replace(/^no\s+/, '').trim()); if (!neg) b.extra.push(raw.trim()); });
  G.add('router-bgp', 'address-family ipv4 [unicast]', (s) => { s.setMode('bgp-af', { router: s.ctx.router }); });
  G.add('bgp-af', 'exit-address-family', (s) => { s.setMode('router-bgp', { router: s.ctx.router }); });
  G.add('router-bgp', 'no-op-bgp', () => {}, { hidden: true });

  // named EIGRP and BGP address-family reuse the classic handlers
  alias(G, 'router-eigrp', 'eigrp-af', /^(network|eigrp router-id|passive-interface)/);
  alias(G, 'router-eigrp', 'eigrp-topo', /^(redistribute|variance|default-metric|auto-summary)/);
  alias(G, 'router-bgp', 'bgp-af', /^(network|redistribute|neighbor <ip:A\.B\.C\.D> \((update|next-hop))/);
}

function removeVrf(s, name) {
  const c = s.dev.cfg;
  if (!c.vrfs?.[name]) return `% VRF ${name} does not exist`;
  delete c.vrfs[name];
  for (const i of c.interfaces.values()) if (i.vrf === name) { i.vrf = null; i.ip = null; i.secondary = []; }
  c.static = c.static.filter((x) => (x.vrf || '') !== name);
  for (const [k, p] of Object.entries(c.ospf)) if (p.vrf === name) delete c.ospf[k];
}
