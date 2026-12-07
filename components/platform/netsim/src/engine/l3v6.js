// IPv6 control plane: interface addressing (link-local, EUI-64, SLAAC),
// router advertisements, the IPv6 RIB (connected, local, static, ND default),
// OSPFv3 (intra/inter-area, default-information originate, redistribution)
// and EIGRP for IPv6. Runs after the IPv4 control plane in Network.update().
import { v6Network, v6InSubnet, linkLocal, eui64, fmtIPv4, fmtIPv6 } from '../util/ip.js';
import { floodFrom, endpointUp, isL3Endpoint } from './l2.js';
import { addrOf, l3Ifaces, ifBw, ifDelay } from './l3.js';

export const AD6 = { C: 0, L: 0, LC: 0, S: 1, ND: 2, D: 90, EX: 170, O: 110, OI: 110, OE1: 110, OE2: 110 };
const MCAST = 0xffn << 120n; // ff00::/8

export const isLinkLocal = (a) => a != null && (a >> 118n) === 0x3fan;
export const isMulticast = (a) => a != null && (a >> 120n) === 0xffn;

// ---------- interfaces ----------
export function hostNic(d) {
  return d.cfg.interfaces.get(d.ports[0]);
}

// IPv6 routing (forwarding) is on for this device
export function routingV6(d) {
  return !d.isHost && d.type !== 'switch' && !!d.cfg.ipv6Routing;
}

// IPv6 is enabled on (d, i): it has a link-local address
export function v6On(d, i) {
  if (!i) return false;
  if (d.isHost) return i === hostNic(d) && (d.host.ipv6Mode || 'off') !== 'off';
  if (i.switchport && d.type !== 'router') return false;
  return !!(i.ipv6Enabled || i.ipv6Autoconfig || (i.ipv6 && i.ipv6.length));
}

export function v6LinkLocal(d, i) {
  if (!v6On(d, i)) return null;
  if (!d.isHost) {
    const ll = i.ipv6.find((x) => x.linkLocal);
    if (ll) return ll.addr;
  }
  return linkLocal(i.mac);
}

// Global (non link-local) unicast addresses: [{addr, len, eui64, auto}]
export function v6Globals(d, i) {
  if (!v6On(d, i)) return [];
  if (d.isHost) {
    const h = d.host;
    if (h.ipv6Mode === 'static' && h.ipv6 != null) return [{ addr: h.ipv6, len: h.ipv6Len ?? 64 }];
    if (h.ipv6Mode === 'auto' && i.rt.v6auto) return [{ addr: i.rt.v6auto.addr, len: i.rt.v6auto.len, auto: true }];
    return [];
  }
  const out = i.ipv6.filter((x) => !x.linkLocal).map((x) => ({ addr: x.addr, len: x.len, eui64: !!x.eui64 }));
  if (i.rt.v6auto) out.push({ addr: i.rt.v6auto.addr, len: i.rt.v6auto.len, auto: true });
  return out;
}

// All unicast addresses on the interface, link-local first
export function v6Addrs(d, i) {
  const ll = v6LinkLocal(d, i);
  if (ll == null) return [];
  return [{ addr: ll, len: 64, ll: true }, ...v6Globals(d, i)];
}

// Host view of its IPv6 stack: {ll, addr, len, gw, auto}
export function hostV6(d) {
  const nic = hostNic(d);
  const h = d.host;
  const ll = v6LinkLocal(d, nic);
  if (ll == null) return { ll: null, addr: null, len: null, gw: null };
  const g = v6Globals(d, nic)[0] || null;
  let gw = h.ipv6Mode === 'static' ? h.ipv6Gateway ?? null : null;
  if (gw == null && nic.rt.v6ra) gw = nic.rt.v6ra.gw;
  return { ll, addr: g ? g.addr : null, len: g ? g.len : null, gw, auto: h.ipv6Mode === 'auto', ra: nic.rt.v6ra || null };
}

export function ownsV6(d, ip) {
  const list = d.isHost ? [hostNic(d)] : l3Ifaces(d);
  for (const i of list) {
    if (!i || !endpointUp(i)) continue;
    for (const a of v6Addrs(d, i)) if (a.addr === ip) return i;
  }
  return null;
}

// Solicited-node multicast group for an address
export function solicitedNode(a) {
  return (0xff020000000000000000000000000000n | (1n << 32n) | (0xffn << 24n)) | (a & 0xffffffn);
}

// Prefixes a router advertises on (d, i) in its RAs
function raPrefixes(d, i) {
  if (!routingV6(d) || !endpointUp(i) || !v6On(d, i) || i.ipv6RaSuppress) return [];
  return i.ipv6.filter((x) => !x.linkLocal && x.len === 64).map((x) => v6Network(x.addr, 64));
}

// First router advertisement heard on the segment of (d, i)
function hearRa(net, d, i) {
  for (const e of floodFrom(net, d, i)) {
    if (e.dev.isHost) continue;
    const p = raPrefixes(e.dev, e.iface);
    if (!p.length) continue;
    return { prefix: p[0], gw: v6LinkLocal(e.dev, e.iface), dev: e.dev.id, ifname: e.iface.name };
  }
  return null;
}

function computeSlaac(net) {
  for (const d of net.devices.values()) {
    const list = d.isHost ? [hostNic(d)] : l3Ifaces(d);
    for (const i of list) {
      if (!i || !endpointUp(i) || !v6On(d, i)) continue;
      const wantsRa = d.isHost || i.ipv6Autoconfig;
      if (!wantsRa) continue;
      const ra = hearRa(net, d, i);
      if (!ra) continue;
      i.rt.v6ra = ra;
      if (d.isHost ? d.host.ipv6Mode === 'auto' : i.ipv6Autoconfig) i.rt.v6auto = { addr: eui64(ra.prefix, i.mac), len: 64, from: ra.gw };
    }
  }
}

// ---------- RIB ----------
const rkey = (net, len) => `${net.toString(16)}/${len}`;

export function lookup6(rib, ip) {
  let best = null;
  for (const r of rib) {
    if (r.mcast) continue;
    if ((r.code === 'L' || r.code === 'LC') && r.net !== ip) continue;
    if (v6InSubnet(ip, r.net, r.len) && (!best || r.len > best.len)) best = r;
  }
  return best;
}

function connected6(d) {
  const out = [];
  let any = false;
  for (const i of l3Ifaces(d)) {
    if (!endpointUp(i) || !v6On(d, i)) continue;
    any = true;
    for (const g of v6Globals(d, i)) {
      if (g.len >= 128) { out.push({ net: g.addr, len: 128, code: 'LC', ad: 0, metric: 0, nh: [{ ifname: i.name, receive: true }] }); continue; }
      out.push({ net: v6Network(g.addr, g.len), len: g.len, code: 'C', ad: 0, metric: 0, nh: [{ ifname: i.name }] });
      out.push({ net: g.addr, len: 128, code: 'L', ad: 0, metric: 0, nh: [{ ifname: i.name, receive: true }] });
    }
    if (i.ipv6AutoconfigDefault && i.rt.v6ra && i.rt.v6auto) out.push({ net: 0n, len: 0, code: 'ND', ad: 2, metric: 0, nh: [{ ip: i.rt.v6ra.gw, ifname: i.name }] });
  }
  if (any) out.push({ net: MCAST, len: 8, code: 'L', ad: 0, metric: 0, nh: [{ ifname: 'Null0', receive: true }], mcast: true });
  return out;
}

function resolveNh6(d, nh, rib, depth = 0) {
  if (depth > 5) return null;
  const r = lookup6(rib.filter((x) => x.code !== 'L' && x.code !== 'LC'), nh);
  if (!r) return null;
  const h = r.nh[0];
  if (r.code === 'C') return { ifname: h.ifname };
  if (h.ifname && h.ip == null) return { ifname: h.ifname };
  if (h.ip == null) return null;
  if (h.ifname && isLinkLocal(h.ip)) return { ifname: h.ifname };
  return resolveNh6(d, h.ip, rib, depth + 1);
}

function static6(d, rib) {
  const out = [];
  for (const s of d.cfg.static6 || []) {
    let nh;
    if (s.ifname === 'Null0') nh = { ifname: 'Null0' };
    else if (s.ifname) {
      const i = d.iface(s.ifname);
      if (!i || !endpointUp(i) || !v6On(d, i)) continue;
      nh = { ip: s.nh ?? null, ifname: s.ifname };
    } else {
      if (s.nh == null || isLinkLocal(s.nh)) continue;
      const r = resolveNh6(d, s.nh, rib);
      if (!r) continue;
      nh = { ip: s.nh, ifname: r.ifname, recursive: true };
    }
    out.push({ net: s.net, len: s.len, code: 'S', ad: s.ad ?? 1, metric: 0, nh: [nh], static: true });
  }
  return out;
}

function selectRib6(cands) {
  const by = new Map();
  for (const c of cands) {
    const k = rkey(c.net, c.len) + (c.code === 'L' || c.code === 'LC' ? 'L' : '');
    const cur = by.get(k);
    if (!cur || c.ad < cur.ad || (c.ad === cur.ad && c.metric < cur.metric)) by.set(k, { ...c, nh: c.nh.map((h) => ({ ...h })) });
    else if (c.ad === cur.ad && c.metric === cur.metric && c.code === cur.code && c.code !== 'C' && c.code !== 'L') {
      for (const n of c.nh) if (!cur.nh.some((x) => x.ip === n.ip && x.ifname === n.ifname)) cur.nh.push({ ...n });
    }
  }
  return [...by.values()].sort((a, b) => {
    if (!!a.mcast !== !!b.mcast) return a.mcast ? 1 : -1;
    if (a.net !== b.net) return a.net < b.net ? -1 : 1;
    return a.len - b.len || (a.code === 'L') - (b.code === 'L');
  });
}

function ribSig(rib) {
  return rib.map((r) => `${r.code} ${rkey(r.net, r.len)} ${r.ad}/${r.metric} ${r.nh.map((h) => `${h.ip ?? ''}@${h.ifname ?? ''}`).join(',')}`).join(';');
}

// ---------- router id ----------
function v4RouterId(d) {
  let best = null;
  for (const loop of [true, false]) {
    for (const i of l3Ifaces(d)) {
      if (!endpointUp(i) || (loop && i.kind !== 'loopback')) continue;
      const a = addrOf(d, i);
      if (a && (best == null || a.addr > best)) best = a.addr;
    }
    if (best != null) return best;
  }
  return null;
}

function dijkstra(edgesOf, src) {
  const res = new Map([[src, { dist: 0, hops: [] }]]);
  const done = new Set();
  for (;;) {
    let cur = null;
    for (const [n, v] of res) if (!done.has(n) && (!cur || v.dist < res.get(cur).dist)) cur = n;
    if (!cur) break;
    done.add(cur);
    const cv = res.get(cur);
    for (const e of edgesOf(cur)) {
      const nd = cv.dist + e.cost;
      const hops = cur === src ? [e.hop] : cv.hops;
      const ex = res.get(e.to);
      if (!ex || nd < ex.dist) res.set(e.to, { dist: nd, hops: [...hops] });
      else if (nd === ex.dist && !done.has(e.to)) for (const h of hops) if (!ex.hops.some((x) => x.ip === h.ip && x.ifname === h.ifname)) ex.hops.push(h);
    }
  }
  return res;
}

const mergeHops = (dst, hops) => { for (const h of hops) if (!dst.some((x) => x.ip === h.ip && x.ifname === h.ifname)) dst.push(h); };

// ---------- OSPFv3 ----------
// An automatically chosen router-id sticks until the process is cleared (as with OSPFv2).
const autoRid = new WeakMap();
function stickyRid(p, d) {
  if (autoRid.has(p)) return autoRid.get(p);
  const rid = v4RouterId(d);
  if (rid != null) autoRid.set(p, rid);
  return rid;
}
export function clearOspf6(d) {
  for (const p of Object.values(d.cfg.ospfv3 || {})) autoRid.delete(p);
}

export function ospf6Proc(p) {
  if (!p.passive) p.passive = new Set();
  if (!p.noPassive) p.noPassive = new Set();
  if (p.passiveDefault == null) p.passiveDefault = false;
  if (!p.redistribute) p.redistribute = [];
  if (p.defaultOriginate === undefined) p.defaultOriginate = null;
  if (p.routerId === undefined) p.routerId = null;
  return p;
}

export function ospf6IfParams(i) {
  const o = i.ospf6 || {};
  const netType = o.network || (i.kind === 'serial' ? 'point-to-point' : i.kind === 'loopback' ? 'loopback' : 'broadcast');
  const hello = o.hello ?? (netType === 'non-broadcast' ? 30 : 10);
  return { netType, hello, dead: o.dead ?? hello * 4, priority: o.priority ?? 1, cost: o.cost ?? (i.kind === 'loopback' ? 1 : Math.max(1, Math.floor(100000 / ifBw(i)))) };
}

function ospf6Ifaces(d, pid, p) {
  const out = [];
  for (const i of l3Ifaces(d)) {
    if (!i.ospfv3 || i.ospfv3.pid !== pid || !v6On(d, i)) continue;
    const prm = ospf6IfParams(i);
    const passive = p.passiveDefault ? !p.noPassive.has(i.name) : p.passive.has(i.name);
    out.push({ d, pid, p, i, area: i.ospfv3.area, passive, ...prm, up: endpointUp(i), ll: v6LinkLocal(d, i), nbrs: [] });
  }
  return out;
}

function ospf6Prefixes(o) {
  const out = [];
  for (const g of v6Globals(o.d, o.i)) {
    if (o.netType === 'loopback' || g.len >= 128) out.push({ net: g.addr, len: 128 });
    else out.push({ net: v6Network(g.addr, g.len), len: g.len });
  }
  return out;
}

function computeOspf6(net, prevRibs, warn) {
  const all = [];
  for (const d of net.devices.values()) {
    if (d.isHost || !d.cfg.ospfv3) continue;
    for (const [pidS, p0] of Object.entries(d.cfg.ospfv3)) {
      const pid = Number(pidS);
      const p = ospf6Proc(p0);
      const ois = ospf6Ifaces(d, pid, p);
      const base = { key: `${d.id}#${pid}`, d, pid, p, ois, rid: null, active: false };
      if (!routingV6(d)) { base.reason = 'IPv6 routing not enabled'; all.push(base); continue; }
      if (p.shutdown) { base.reason = 'shutdown'; all.push(base); continue; }
      base.rid = p.routerId ?? stickyRid(p, d);
      if (base.rid == null) { base.reason = 'no router-id'; warn(d, `ospf6|${pid}`, `%OSPFv3-4-NORTRID: Process ${pid} could not pick a router-id, please configure manually`); all.push(base); continue; }
      base.active = true;
      for (const o of ois) o.s = base;
      all.push(base);
    }
  }
  const act = all.filter((s) => s.active);
  const oiByIf = new Map();
  for (const s of act) for (const o of s.ois) oiByIf.set(`${s.d.id}|${o.i.name}`, o);
  // adjacencies on each L2 segment, link-local based
  for (const s of act) {
    for (const o of s.ois) {
      if (!o.up || o.passive || o.netType === 'loopback') continue;
      for (const e of floodFrom(net, s.d, o.i)) {
        const po = oiByIf.get(`${e.dev.id}|${e.iface.name}`);
        if (!po || !po.up || po.passive || po.netType === 'loopback') continue;
        if (po.area !== o.area) { o.mismatch = 'area'; continue; }
        if (po.hello !== o.hello || po.dead !== o.dead) { o.mismatch = 'timers'; continue; }
        if (po.s.rid === s.rid) { o.mismatch = 'duplicate router-id'; continue; }
        o.nbrs.push({ s: po.s, oi: po, ll: po.ll, rid: po.s.rid });
      }
    }
  }
  // DR / BDR on broadcast segments
  for (const s of act) {
    for (const o of s.ois) {
      if (o.netType !== 'broadcast' || !o.up) continue;
      const c = [{ rid: s.rid, prio: o.priority }, ...o.nbrs.map((n) => ({ rid: n.rid, prio: n.oi.priority }))].filter((x) => x.prio > 0);
      c.sort((a, b) => b.prio - a.prio || b.rid - a.rid);
      o.dr = c[0]?.rid ?? null;
      o.bdr = c[1]?.rid ?? null;
    }
  }
  const areasOf = (s) => new Set(s.ois.filter((o) => o.up).map((o) => o.area));
  const isAbr = (s) => { const a = areasOf(s); return a.has(0) && a.size > 1; };
  const isAsbr = (s) => s.p.defaultOriginate || s.p.redistribute.length > 0;
  const areas = new Set();
  for (const s of act) for (const a of areasOf(s)) areas.add(a);
  const prefixes = new Map([...areas].map((a) => [a, []]));
  for (const s of act) {
    for (const o of s.ois) if (o.up) for (const pf of ospf6Prefixes(o)) prefixes.get(o.area).push({ ...pf, cost: o.cost, origin: s });
    if (isAsbr(s)) for (const a of areasOf(s)) prefixes.get(a).push({ asbr: s.key, cost: 0, origin: s });
  }
  const edges = (area) => (s) => s.ois.filter((o) => o.area === area && o.up).flatMap((o) => o.nbrs.map((n) => ({ to: n.s, cost: o.cost, hop: { ip: n.ll, ifname: o.i.name } })));
  const intra = new Map();
  for (const s of act) {
    const t = new Map();
    for (const a of areasOf(s)) {
      const sp = dijkstra(edges(a), s);
      s.spf = s.spf || new Map();
      s.spf.set(a, sp);
      for (const pf of prefixes.get(a)) {
        const r = sp.get(pf.origin);
        if (!r) continue;
        const k = pf.asbr ? `asbr:${pf.asbr}` : rkey(pf.net, pf.len);
        const cost = r.dist + pf.cost;
        const hops = pf.origin === s ? [] : r.hops;
        const ex = t.get(k);
        if (!ex || cost < ex.cost) t.set(k, { net: pf.net, len: pf.len, cost, hops: [...hops], area: a, local: pf.origin === s });
        else if (cost === ex.cost) { mergeHops(ex.hops, hops); if (pf.origin === s) ex.local = true; }
      }
    }
    intra.set(s.key, t);
  }
  const abrs = act.filter(isAbr);
  const addCand = (tbl, k, v) => {
    const ex = tbl.get(k);
    if (!ex || v.cost < ex.cost) tbl.set(k, { ...v, hops: [...v.hops] });
    else if (v.cost === ex.cost) mergeHops(ex.hops, v.hops);
  };
  // ABR summaries into the backbone: intra-area routes of the non-backbone areas
  const into0 = new Map();
  for (const b of abrs) {
    const m = new Map();
    for (const [k, r] of intra.get(b.key)) if (r.area !== 0 && (!m.has(k) || m.get(k).cost > r.cost)) m.set(k, { net: r.net, len: r.len, cost: r.cost });
    into0.set(b.key, m);
  }
  const inter = new Map(act.map((s) => [s.key, new Map()]));
  for (const s of act) {
    if (!areasOf(s).has(0)) continue;
    const sp = s.spf.get(0);
    for (const b of abrs) {
      if (b === s || !sp.has(b)) continue;
      const r = sp.get(b);
      for (const [k, v] of into0.get(b.key)) if (!intra.get(s.key).has(k)) addCand(inter.get(s.key), k, { net: v.net, len: v.len, cost: r.dist + v.cost, hops: r.hops });
    }
  }
  // ABR summaries into each non-backbone area: everything the ABR knows outside that area
  for (const s of act) {
    if (isAbr(s)) continue;
    for (const a of areasOf(s)) {
      if (a === 0) continue;
      const sp = s.spf.get(a);
      for (const b of abrs) {
        if (!areasOf(b).has(a) || !sp.has(b)) continue;
        const r = sp.get(b);
        const adv = new Map();
        for (const [k, v] of intra.get(b.key)) if (v.area !== a) adv.set(k, v);
        for (const [k, v] of inter.get(b.key)) if (!adv.has(k)) adv.set(k, v);
        for (const [k, v] of adv) if (!intra.get(s.key).has(k)) addCand(inter.get(s.key), k, { net: v.net, len: v.len, cost: r.dist + v.cost, hops: r.hops });
      }
    }
  }
  // externals
  const externals = [];
  for (const s of act) {
    if (!isAsbr(s)) continue;
    const prev = prevRibs.get(s.d.id) || [];
    const p = s.p;
    if (p.defaultOriginate) {
      const has = prev.some((r) => r.len === 0 && !r.code.startsWith('O'));
      if (p.defaultOriginate.always || has) externals.push({ net: 0n, len: 0, type: p.defaultOriginate.metricType ?? 2, metric: p.defaultOriginate.metric ?? 1, asbr: s });
    }
    for (const rd of p.redistribute) {
      for (const r of prev) {
        if (r.len === 0 || r.mcast) continue;
        const ok = (rd.source === 'static' && r.code === 'S') || (rd.source === 'connected' && r.code === 'C');
        if (ok) externals.push({ net: r.net, len: r.len, type: rd.metricType ?? 2, metric: rd.metric ?? 20, asbr: s });
      }
    }
  }
  const perDev = new Map();
  for (const s of act) {
    const routes = [];
    const ad = s.p.distance ?? 110;
    for (const [k, v] of intra.get(s.key)) {
      if (k.startsWith('asbr:') || v.local) continue;
      routes.push({ net: v.net, len: v.len, code: 'O', ad, metric: v.cost, nh: v.hops.map((h) => ({ ...h })) });
    }
    for (const [k, v] of inter.get(s.key)) {
      if (k.startsWith('asbr:') || intra.get(s.key).get(k)?.local) continue;
      routes.push({ net: v.net, len: v.len, code: 'OI', ad, metric: v.cost, nh: v.hops.map((h) => ({ ...h })) });
    }
    const best = new Map();
    for (const e of externals) {
      if (e.asbr === s) continue;
      const k = rkey(e.net, e.len);
      if (intra.get(s.key).has(k) || inter.get(s.key).has(k)) continue;
      const toA = intra.get(s.key).get(`asbr:${e.asbr.key}`) || inter.get(s.key).get(`asbr:${e.asbr.key}`);
      if (!toA) continue;
      const metric = e.type === 1 ? e.metric + toA.cost : e.metric;
      const r = { net: e.net, len: e.len, code: e.type === 1 ? 'OE1' : 'OE2', ad, metric, fwd: toA.cost, nh: toA.hops.map((h) => ({ ...h })) };
      const ex = best.get(k);
      if (!ex || r.metric < ex.metric || (r.metric === ex.metric && r.fwd < ex.fwd)) best.set(k, r);
      else if (r.metric === ex.metric && r.fwd === ex.fwd) mergeHops(ex.nh, r.nh);
    }
    routes.push(...best.values());
    s.routes = routes;
    s.isAbr = isAbr(s);
    s.isAsbr = isAsbr(s);
    const arr = perDev.get(s.d.id) || [];
    arr.push(...routes);
    perDev.set(s.d.id, arr);
  }
  return { perDev, inst: all };
}

// ---------- EIGRP for IPv6 ----------
export function eigrp6Proc(p) {
  if (!p.passive) p.passive = new Set();
  if (!p.noPassive) p.noPassive = new Set();
  if (p.passiveDefault == null) p.passiveDefault = false;
  if (p.routerId === undefined) p.routerId = null;
  return p;
}

const eigrpMetric = (bw, delay) => 256 * (Math.floor(10000000 / bw) + delay);

function computeEigrp6(net, warn) {
  const all = [];
  for (const d of net.devices.values()) {
    if (d.isHost || !d.cfg.eigrp6) continue;
    for (const [asS, p0] of Object.entries(d.cfg.eigrp6)) {
      const as = Number(asS);
      const p = eigrp6Proc(p0);
      const ifs = [];
      for (const i of l3Ifaces(d)) {
        if (i.eigrp6 !== as || !v6On(d, i)) continue;
        const passive = p.passiveDefault ? !p.noPassive.has(i.name) : p.passive.has(i.name);
        ifs.push({ i, passive, up: endpointUp(i), ll: v6LinkLocal(d, i), nbrs: [] });
      }
      const s = { key: `${d.id}#${as}`, d, as, p, ifs, rid: null, active: false };
      all.push(s);
      if (!routingV6(d)) { s.reason = 'IPv6 routing not enabled'; continue; }
      if (p.shutdown) { s.reason = 'shutdown'; continue; }
      s.rid = p.routerId ?? v4RouterId(d);
      if (s.rid == null) { s.reason = 'no router-id'; warn(d, `eigrp6|${as}`, `%DUAL-4-NORTRID: EIGRP-IPv6 ${as}: no router-id could be selected`); continue; }
      s.active = true;
    }
  }
  const act = all.filter((s) => s.active);
  const byIf = new Map();
  for (const s of act) for (const f of s.ifs) byIf.set(`${s.d.id}|${f.i.name}`, { s, f });
  for (const s of act) {
    for (const f of s.ifs) {
      if (!f.up || f.passive || f.i.kind === 'loopback') continue;
      for (const e of floodFrom(net, s.d, f.i)) {
        const x = byIf.get(`${e.dev.id}|${e.iface.name}`);
        if (!x || x.s.as !== s.as || !x.f.up || x.f.passive) continue;
        f.nbrs.push({ s: x.s, f: x.f, ll: x.f.ll });
      }
    }
  }
  // distance vector: (min bandwidth, total delay) per prefix
  const own = new Map();
  for (const s of act) {
    const t = new Map();
    for (const f of s.ifs) {
      if (!f.up) continue;
      for (const g of v6Globals(s.d, f.i)) {
        const net0 = g.len >= 128 ? g.addr : v6Network(g.addr, g.len);
        const len = Math.min(g.len, 128);
        t.set(rkey(net0, len), { net: net0, len, bw: ifBw(f.i), delay: ifDelay(f.i), hops: [], local: true });
      }
    }
    own.set(s.key, t);
  }
  let tables = new Map([...own].map(([k, t]) => [k, new Map(t)]));
  for (let it = 0; it < act.length + 2; it++) {
    const next = new Map();
    let changed = false;
    for (const s of act) {
      const t = new Map(own.get(s.key));
      for (const f of s.ifs) {
        if (!f.up) continue;
        for (const n of f.nbrs) {
          for (const [k, v] of tables.get(n.s.key)) {
            if (own.get(s.key).has(k)) continue;
            const bw = Math.min(v.bw, ifBw(f.i));
            const delay = v.delay + ifDelay(f.i);
            const m = eigrpMetric(bw, delay);
            const ex = t.get(k);
            const hop = { ip: n.ll, ifname: f.i.name };
            if (!ex || m < ex.metric) t.set(k, { net: v.net, len: v.len, bw, delay, metric: m, rd: v.local ? eigrpMetric(v.bw, v.delay) : v.metric, hops: [hop] });
            else if (m === ex.metric) mergeHops(ex.hops, [hop]);
          }
        }
      }
      const old = tables.get(s.key);
      if (old.size !== t.size || [...t].some(([k, v]) => old.get(k)?.metric !== v.metric || old.get(k)?.hops.length !== v.hops.length)) changed = true;
      next.set(s.key, t);
    }
    tables = next;
    if (!changed) break;
  }
  const perDev = new Map();
  for (const s of act) {
    const routes = [];
    for (const v of tables.get(s.key).values()) if (!v.local) routes.push({ net: v.net, len: v.len, code: 'D', ad: s.p.distance ?? 90, metric: v.metric, rd: v.rd, nh: v.hops.map((h) => ({ ...h })) });
    s.routes = routes;
    s.table = tables.get(s.key);
    const arr = perDev.get(s.d.id) || [];
    arr.push(...routes);
    perDev.set(s.d.id, arr);
  }
  return { perDev, inst: all };
}

// ---------- main ----------
export function computeL3v6(net) {
  const prevState = net.rt.v6 || {};
  const warned = prevState.warned || new Set();
  const warnNow = new Set();
  const warn = (d, k, msg) => { const key = `${d.id}|${k}`; warnNow.add(key); if (!warned.has(key) && !net.quiet) net.log(d, msg); };
  computeSlaac(net);
  const devs = [...net.devices.values()].filter((d) => !d.isHost);
  const base = new Map(devs.map((d) => [d.id, connected6(d)]));
  let prev = new Map(devs.map((d) => [d.id, selectRib6([...base.get(d.id), ...static6(d, base.get(d.id))])]));
  let res = { ospf: { inst: [] }, eigrp: { inst: [] } };
  for (let it = 0; it < 5; it++) {
    const ospf = computeOspf6(net, prev, warn);
    const eigrp = computeEigrp6(net, warn);
    res = { ospf, eigrp };
    const next = new Map();
    for (const d of devs) {
      const dyn = [...(ospf.perDev.get(d.id) || []), ...(eigrp.perDev.get(d.id) || [])];
      const withDyn = selectRib6([...base.get(d.id), ...dyn]);
      next.set(d.id, selectRib6([...base.get(d.id), ...dyn, ...static6(d, withDyn)]));
    }
    const same = devs.every((d) => ribSig(next.get(d.id)) === ribSig(prev.get(d.id)));
    prev = next;
    if (same && it > 0) break;
  }
  for (const d of devs) {
    const rib = prev.get(d.id);
    for (const r of rib) for (const h of r.nh) if (h.ip != null && !h.ifname) h.ifname = resolveNh6(d, h.ip, rib)?.ifname;
    d.rt.rib6 = rib;
  }
  // neighbor discovery cache: forget entries on interfaces that went down
  for (const d of net.devices.values()) {
    const nd = d.rt.nd;
    if (!nd) continue;
    for (const [k, e] of nd) {
      const i = d.iface(e.ifname);
      if (!i || !endpointUp(i) || !v6On(d, i)) nd.delete(k);
    }
  }
  adjacencyLog(net, res, prevState.nbrs || new Map());
  net.rt.v6 = { ospf: res.ospf.inst, eigrp: res.eigrp.inst, warned: warnNow, nbrs: res.nbrMap };
}

function adjacencyLog(net, res, prevNbrs) {
  const now = new Map();
  for (const s of res.ospf.inst) for (const o of s.ois) for (const n of o.nbrs) {
    now.set(`o6|${s.d.id}|${s.pid}|${n.rid}|${o.i.name}`, { d: s.d, msg: (up) => `%OSPFv3-5-ADJCHG: Process ${s.pid}, Nbr ${fmtIPv4(n.rid)} on ${o.i.name} from ${up ? 'LOADING to FULL, Loading Done' : 'FULL to DOWN, Neighbor Down: Interface down or detached'}` });
  }
  for (const s of res.eigrp.inst) for (const f of s.ifs) for (const n of f.nbrs) {
    now.set(`e6|${s.d.id}|${s.as}|${n.ll}|${f.i.name}`, { d: s.d, msg: (up) => `%DUAL-5-NBRCHANGE: EIGRP-IPv6 ${s.as}: Neighbor ${fmtIPv6(n.ll)} (${f.i.name}) is ${up ? 'up: new adjacency' : 'down: interface down'}` });
  }
  if (!net.quiet) {
    for (const [k, v] of now) if (!prevNbrs.has(k)) net.log(v.d, v.msg(true));
    for (const [k, v] of prevNbrs) if (!now.has(k) && net.devices.get(v.d.id) === v.d) net.log(v.d, v.msg(false));
  }
  res.nbrMap = now;
}

// helpers for show commands
export function ospf6Of(net, d) { return (net.rt.v6?.ospf || []).filter((s) => s.d === d); }
export function eigrp6Of(net, d) { return (net.rt.v6?.eigrp || []).filter((s) => s.d === d); }
export function isL3v6Endpoint(d, i) { return isL3Endpoint(d, i) && v6On(d, i); }
