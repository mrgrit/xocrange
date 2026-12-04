// Layer 3 control plane: addresses, connected/static routes, OSPF, EIGRP, RIP, BGP, HSRP, RIB.
import { networkOf, inSubnet, wcMatch, classfulPrefix, prefixToMask, fmtIPv4 } from '../util/ip.js';
import { floodFrom, endpointUp, isL3Endpoint, isSwitching } from './l2.js';
import { ifType } from '../model.js';

export const AD = { C: 0, L: 0, S: 1, D: 90, 'D EX': 170, O: 110, R: 120, B_E: 20, B_I: 200, i: 115 };

// ---------- addresses ----------
export function addrOf(d, i) {
  if (d.isHost) {
    const h = d.host;
    if (h.ip == null) return null;
    return { addr: h.ip, prefix: h.prefix };
  }
  if (i.ip) return i.ip;
  if (i.dhcpClient && i.st?.dhcp) return i.st.dhcp;
  return null;
}

export function allAddrs(d, i) {
  const p = addrOf(d, i);
  if (!p) return [];
  return [p, ...(i.secondary || [])];
}

export function routingEnabled(d) {
  if (d.isHost) return false;
  if (d.type === 'switch') return false;
  return !!d.cfg.ipRouting;
}

export function l3Ifaces(d) {
  return [...d.cfg.interfaces.values()].filter((i) => isL3Endpoint(d, i));
}

export function ownsIp(d, ip) {
  for (const i of l3Ifaces(d)) {
    if (!endpointUp(i)) continue;
    for (const a of allAddrs(d, i)) if (a.addr === ip) return i;
  }
  return null;
}

export function ifBw(i) {
  if (i.bandwidth) return i.bandwidth;
  if (i.kind === 'po') return (i.rt.members?.length || 1) * (i.name && ifType(i.rt.members?.[0] || '')?.bw || 100000);
  return ifType(i.name)?.bw || 100000;
}

export function ifDelay(i) {
  if (i.delay != null) return i.delay;
  const t = ifType(i.name);
  return t ? Math.round(t.delay / 10) : 10;
}

// Neighbouring L3 endpoints on the same segment that share a subnet with (d,i)
function segPeers(net, d, i) {
  const a = addrOf(d, i);
  if (!a) return [];
  return floodFrom(net, d, i).filter((e) => {
    const b = addrOf(e.dev, e.iface);
    return b && inSubnet(b.addr, a.addr, a.prefix);
  });
}

// ---------- RIB helpers ----------
function key(net, len) { return `${net}/${len}`; }

export function lookup(d, ip, rib = d.rt.rib) {
  let best = null;
  for (const r of rib) {
    if (r.code === 'L' && r.net !== ip) continue;
    if (inSubnet(ip, r.net, r.len) && (!best || r.len > best.len)) best = r;
  }
  return best;
}

function resolveNh(d, nhIp, rib, depth = 0) {
  // returns {ip, ifname} the packet actually leaves through
  if (depth > 5) return null;
  const r = lookup(d, nhIp, rib.filter((x) => x.code !== 'L'));
  if (!r) return null;
  if (r.code === 'C') return { ip: nhIp, ifname: r.nh[0].ifname };
  if (r.nh[0].ifname && !r.nh[0].ip) return { ip: nhIp, ifname: r.nh[0].ifname };
  if (r.nh[0].ip == null) return null;
  return resolveNh(d, r.nh[0].ip, rib, depth + 1);
}

// ---------- connected ----------
function connectedRoutes(d) {
  const out = [];
  for (const i of l3Ifaces(d)) {
    if (!endpointUp(i)) continue;
    for (const a of allAddrs(d, i)) {
      out.push({ net: networkOf(a.addr, a.prefix), len: a.prefix, code: 'C', ad: 0, metric: 0, nh: [{ ifname: i.name }] });
      if (a.prefix < 32 || i.kind === 'loopback') out.push({ net: a.addr, len: 32, code: 'L', ad: 0, metric: 0, nh: [{ ifname: i.name }] });
    }
  }
  return out;
}

function staticCandidates(d, base) {
  const out = [];
  for (const s of d.cfg.static) {
    let nh = null;
    if (s.ifname) {
      const i = d.iface(s.ifname);
      if (!i || !endpointUp(i)) continue;
      nh = { ip: s.nh ?? null, ifname: s.ifname };
    } else {
      const r = resolveNh(d, s.nh, base);
      if (!r) continue;
      nh = { ip: s.nh, ifname: r.ifname, recursive: true };
    }
    if (s.null0) nh = { ifname: 'Null0' };
    out.push({ net: s.net, len: s.len, code: s.net === 0 && s.len === 0 ? 'S*' : 'S', ad: s.ad ?? 1, metric: 0, nh: [nh], src: 'static' });
  }
  return out;
}

function selectRib(cands) {
  const by = new Map();
  for (const c of cands) {
    const k = key(c.net, c.len) + (c.code === 'L' ? 'L' : '');
    const cur = by.get(k);
    if (!cur || c.ad < cur.ad || (c.ad === cur.ad && c.metric < cur.metric)) by.set(k, { ...c, nh: [...c.nh] });
    else if (c.ad === cur.ad && c.metric === cur.metric && c.code === cur.code && c.code !== 'C' && c.code !== 'L') {
      for (const n of c.nh) if (!cur.nh.some((x) => x.ip === n.ip && x.ifname === n.ifname)) cur.nh.push(n);
    }
  }
  return [...by.values()].sort((a, b) => a.net - b.net || a.len - b.len || (a.code === 'L') - (b.code === 'L'));
}

// ---------- OSPF ----------
function ospfIfaces(net, d) {
  const res = [];
  for (const [pidS, p] of Object.entries(d.cfg.ospf)) {
    const pid = Number(pidS);
    for (const i of l3Ifaces(d)) {
      const a = addrOf(d, i);
      if (!a) continue;
      let area = null;
      if (i.ospf.pid === pid && i.ospf.area != null) area = i.ospf.area;
      else {
        const nets = [...p.networks].sort((x, y) => (x.wc >>> 0) - (y.wc >>> 0));
        const m = nets.find((n) => wcMatch(a.addr, n.ip, n.wc));
        if (m) area = m.area;
      }
      if (area == null) continue;
      const passive = p.passiveDefault ? !p.noPassive.has(i.name) : p.passive.has(i.name);
      const refBw = (p.refBw || 100) * 1000;
      const cost = i.ospf.cost ?? Math.max(1, Math.floor(refBw / ifBw(i)));
      const netType = i.ospf.network || (i.kind === 'serial' ? 'point-to-point' : i.kind === 'loopback' ? 'loopback' : 'broadcast');
      res.push({ d, pid, p, i, a, area, passive, cost: i.kind === 'loopback' && !i.ospf.cost ? 1 : cost, netType, up: endpointUp(i), nbrs: [] });
    }
  }
  return res;
}

function chooseRid(d, manual) {
  if (manual != null) return manual;
  let best = null;
  for (const i of l3Ifaces(d)) if (i.kind === 'loopback' && endpointUp(i)) { const a = addrOf(d, i); if (a && (best == null || a.addr > best)) best = a.addr; }
  if (best != null) return best;
  for (const i of l3Ifaces(d)) if (endpointUp(i)) { const a = addrOf(d, i); if (a && (best == null || a.addr > best)) best = a.addr; }
  return best;
}

function dijkstra(nodes, edgesOf, src) {
  // edgesOf(node) -> [{to, cost, hop:{ip, ifname}}]; returns Map node -> {dist, hops:[]}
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

function ospfAuthOf(oi) {
  const i = oi.i;
  const areaAuth = oi.p.areas?.[oi.area]?.auth;
  const mode = i.ospf.auth ?? areaAuth ?? null;
  if (!mode || mode === 'null') return '';
  if (mode === 'md5' || mode === 'message-digest') return 'md5:' + JSON.stringify(i.ospf.md5 || {});
  return 'plain:' + (i.ospf.key || '');
}

export function computeOspf(net, prevRibs) {
  const inst = new Map(); // key -> {d, pid, rid, ois}
  for (const d of net.devices.values()) {
    if (!routingEnabled(d)) continue;
    const ois = ospfIfaces(net, d);
    for (const [pidS, p] of Object.entries(d.cfg.ospf)) {
      const pid = Number(pidS);
      if (p.shutdown) continue;
      if (!p.rt) p.rt = {};
      if (p.rt.activeRid == null || p.rt.reset) { p.rt.activeRid = chooseRid(d, p.routerId); p.rt.reset = false; }
      const rid = p.rt.activeRid;
      const mine = ois.filter((o) => o.pid === pid);
      if (rid == null) continue;
      inst.set(`${d.id}#${pid}`, { key: `${d.id}#${pid}`, d, pid, p, rid, ois: mine });
      for (const o of mine) o.inst = `${d.id}#${pid}`;
    }
  }
  const all = [...inst.values()];
  const oiByIf = new Map();
  for (const s of all) for (const o of s.ois) oiByIf.set(`${s.d.id}|${o.i.name}`, o);
  // adjacencies
  for (const s of all) {
    for (const o of s.ois) {
      if (!o.up || o.passive || o.netType === 'loopback') continue;
      for (const e of segPeers(net, s.d, o.i)) {
        const po = oiByIf.get(`${e.dev.id}|${e.iface.name}`);
        if (!po || !po.up || po.passive || !po.inst) continue;
        const ps = inst.get(po.inst);
        const why = ospfMismatch(o, po, s, ps);
        if (why) { o.mismatch = why; continue; }
        o.nbrs.push({ inst: ps, oi: po, ip: po.a.addr, rid: ps.rid });
      }
    }
  }
  // DR/BDR
  for (const s of all) {
    for (const o of s.ois) {
      if (o.netType !== 'broadcast' || !o.up) continue;
      const cands = [{ rid: s.rid, prio: o.i.ospf.priority ?? 1, ip: o.a.addr }, ...o.nbrs.map((n) => ({ rid: n.rid, prio: n.oi.i.ospf.priority ?? 1, ip: n.ip }))].filter((c) => c.prio > 0);
      cands.sort((a, b) => b.prio - a.prio || b.rid - a.rid);
      o.dr = cands[0] || null;
      o.bdr = cands[1] || null;
    }
  }
  // SPF per area
  const areas = new Set();
  for (const s of all) for (const o of s.ois) if (o.up) areas.add(o.area);
  const edgesIn = (area) => (s) => s.ois.filter((o) => o.area === area && o.up).flatMap((o) => o.nbrs.map((n) => ({ to: n.inst, cost: o.cost, hop: { ip: n.ip, ifname: o.i.name } })));
  const areaOf = (s) => new Set(s.ois.filter((o) => o.up).map((o) => o.area));
  const isAbr = (s) => { const a = areaOf(s); return a.has(0) && a.size > 1; };
  // prefixes originated per area: [{k, net, len, cost, origin}]
  const prefixes = new Map();
  for (const a of areas) prefixes.set(a, []);
  const asbrs = [];
  for (const s of all) {
    for (const o of s.ois) {
      if (!o.up) continue;
      const host = o.netType === 'loopback';
      const len = host ? 32 : o.a.prefix;
      const n = host ? o.a.addr : networkOf(o.a.addr, o.a.prefix);
      prefixes.get(o.area).push({ net: n, len, cost: o.cost, origin: s });
    }
    if (isAsbr(s)) {
      asbrs.push(s);
      for (const a of areaOf(s)) prefixes.get(a).push({ net: -1, len: -1, asbr: s.key, cost: 0, origin: s });
    }
  }
  const result = new Map(); // inst key -> routes []
  const spf = new Map(); // `${key}|${area}` -> dijkstra map
  for (const s of all) {
    for (const a of areaOf(s)) spf.set(`${s.key}|${a}`, dijkstra(all, edgesIn(a), s));
  }
  // intra-area tables
  const intra = new Map(); // key -> Map(prefixKey -> {net,len,cost,hops,area})
  for (const s of all) {
    const t = new Map();
    for (const a of areaOf(s)) {
      const sp = spf.get(`${s.key}|${a}`);
      for (const pf of prefixes.get(a)) {
        const r = sp.get(pf.origin);
        if (!r) continue;
        const k = pf.asbr ? `asbr:${pf.asbr}` : key(pf.net, pf.len);
        const cost = r.dist + pf.cost;
        const ex = t.get(k);
        const hops = pf.origin === s ? [] : r.hops;
        if (!ex || cost < ex.cost) t.set(k, { net: pf.net, len: pf.len, cost, hops: [...hops], area: a, local: pf.origin === s });
        else if (cost === ex.cost) for (const h of hops) if (!ex.hops.some((x) => x.ip === h.ip && x.ifname === h.ifname)) ex.hops.push(h);
      }
    }
    intra.set(s.key, t);
  }
  // summaries ABR -> backbone
  const abrs = all.filter(isAbr);
  const summaryInto0 = new Map(); // abrKey -> Map(k -> {net,len,cost})
  for (const b of abrs) {
    const m = new Map();
    const ranges = [];
    for (const [aid, ar] of Object.entries(b.p.areas || {})) for (const r of ar.ranges || []) ranges.push({ area: Number(aid), ...r });
    for (const [k, r] of intra.get(b.key)) {
      if (r.area === 0) continue;
      const rg = r.len >= 0 && ranges.find((x) => x.area === r.area && inSubnet(r.net, x.net, x.len) && r.len >= x.len);
      if (rg) {
        if (rg.notAdvertise) continue;
        const kk = key(rg.net, rg.len);
        const ex = m.get(kk);
        if (!ex || r.cost > ex.cost) m.set(kk, { net: rg.net, len: rg.len, cost: r.cost, summary: true });
        continue;
      }
      if (!m.has(k) || m.get(k).cost > r.cost) m.set(k, { net: r.net, len: r.len, cost: r.cost });
    }
    summaryInto0.set(b.key, m);
  }
  const inter = new Map(); // key -> Map(k -> {cost, hops, ia:true})
  const addCand = (tbl, k, v) => {
    const ex = tbl.get(k);
    if (!ex || v.cost < ex.cost) tbl.set(k, { ...v, hops: [...v.hops] });
    else if (v.cost === ex.cost) for (const h of v.hops) if (!ex.hops.some((x) => x.ip === h.ip && x.ifname === h.ifname)) ex.hops.push(h);
  };
  // backbone routers
  for (const s of all) {
    if (!areaOf(s).has(0)) continue;
    const t = new Map();
    const sp = spf.get(`${s.key}|0`);
    for (const b of abrs) {
      if (b === s) continue;
      const r = sp.get(b);
      if (!r) continue;
      for (const [k, v] of summaryInto0.get(b.key)) {
        if (intra.get(s.key).has(k)) continue;
        addCand(t, k, { net: v.net, len: v.len, cost: r.dist + v.cost, hops: r.hops });
      }
    }
    inter.set(s.key, t);
  }
  // non-backbone areas
  for (const s of all) {
    const myAreas = areaOf(s);
    for (const a of myAreas) {
      if (a === 0) continue;
      const t = inter.get(s.key) || new Map();
      const sp = spf.get(`${s.key}|${a}`);
      const areaCfg = (x) => x.p.areas?.[a] || {};
      for (const b of abrs) {
        if (b === s || !areaOf(b).has(a)) continue;
        const r = sp.get(b);
        if (!r) continue;
        const stubCfg = areaCfg(b);
        if (stubCfg.stub || stubCfg.nssa) {
          addCand(t, key(0, 0), { net: 0, len: 0, cost: r.dist + (stubCfg.defaultCost ?? 1), hops: r.hops, stubDefault: true });
          if (stubCfg.noSummary) continue;
        }
        // what b advertises into area a: its area-0 intra + inter + other areas' intra (as summaries)
        const adv = new Map();
        for (const [k, v] of intra.get(b.key)) if (v.area !== a && !String(k).startsWith('asbr:') || (String(k).startsWith('asbr:') && v.area !== a && !(stubCfg.stub || stubCfg.nssa))) adv.set(k, { net: v.net, len: v.len, cost: v.cost });
        for (const [k, v] of inter.get(b.key) || []) if (!v.stubDefault) adv.set(k, { net: v.net, len: v.len, cost: v.cost });
        for (const [k, v] of summaryInto0.get(b.key) || []) if (v.summary) adv.set(k, v);
        for (const [k, v] of adv) {
          if (intra.get(s.key).has(k)) continue;
          if (k.startsWith('asbr:') && (areaCfg(s).stub || areaCfg(s).nssa)) continue;
          addCand(t, k, { net: v.net, len: v.len, cost: r.dist + v.cost, hops: r.hops });
        }
      }
      inter.set(s.key, t);
    }
  }
  // externals
  const externals = [];
  for (const s of asbrs) for (const e of ospfExternals(s, prevRibs.get(s.d.id) || [])) externals.push({ ...e, asbr: s });
  for (const s of all) {
    const routes = [];
    const myAreas = areaOf(s);
    const inStub = [...myAreas].some((a) => s.p.areas?.[a]?.stub || s.p.areas?.[a]?.nssa) && !myAreas.has(0);
    for (const [k, v] of intra.get(s.key)) {
      if (k.startsWith('asbr:') || v.local) continue;
      routes.push({ net: v.net, len: v.len, code: 'O', ad: s.p.distance ?? 110, metric: v.cost, nh: v.hops.map((h) => ({ ...h })) });
    }
    for (const [k, v] of inter.get(s.key) || []) {
      if (k.startsWith('asbr:')) continue;
      routes.push({ net: v.net, len: v.len, code: v.len === 0 ? 'O*IA' : 'O IA', ad: s.p.distance ?? 110, metric: v.cost, nh: v.hops.map((h) => ({ ...h })) });
    }
    // summary discard routes on ABRs
    if (isAbr(s)) for (const v of summaryInto0.get(s.key).values()) if (v.summary) routes.push({ net: v.net, len: v.len, code: 'O', ad: 110, metric: v.cost, nh: [{ ifname: 'Null0' }], discard: true });
    if (!inStub) {
      for (const e of externals) {
        if (e.asbr === s) continue;
        const toA = intra.get(s.key).get(`asbr:${e.asbr.key}`) || inter.get(s.key)?.get(`asbr:${e.asbr.key}`);
        if (!toA) continue;
        const code = (e.len === 0 ? 'O*' : 'O ') + (e.type === 1 ? 'E1' : 'E2');
        routes.push({ net: e.net, len: e.len, code: code.replace('O E', 'O E'), ad: s.p.distanceExt ?? s.p.distance ?? 110, metric: e.type === 1 ? e.metric + toA.cost : e.metric, fwd: toA.cost, nh: toA.hops.map((h) => ({ ...h })) });
      }
    }
    result.set(s.key, routes);
  }
  // state for show commands
  for (const s of all) {
    s.p.rt.inst = s;
    s.p.rt.routes = result.get(s.key);
    s.p.rt.isAbr = isAbr(s);
    s.p.rt.isAsbr = asbrs.includes(s);
  }
  const perDev = new Map();
  for (const s of all) {
    const arr = perDev.get(s.d.id) || [];
    // prefer lowest external metric tie-breaking by forwarding cost
    arr.push(...result.get(s.key));
    perDev.set(s.d.id, arr);
  }
  return { perDev, inst: all };
}

function ospfMismatch(o, po, s, ps) {
  if (o.area !== po.area) return 'mismatched area ID';
  if (o.netType === 'broadcast' && (o.a.prefix !== po.a.prefix)) return 'mismatched mask';
  const hello = (x) => x.i.ospf.hello ?? (x.netType === 'broadcast' || x.netType === 'point-to-point' ? 10 : 30);
  const dead = (x) => x.i.ospf.dead ?? hello(x) * 4;
  if (hello(o) !== hello(po) || dead(o) !== dead(po)) return 'mismatched hello parameters';
  const st = (x) => !!(x.p.areas?.[x.area]?.stub || x.p.areas?.[x.area]?.nssa);
  if (st(o) !== st(po)) return 'mismatched stub flag';
  if (ospfAuthOf(o) !== ospfAuthOf(po)) return 'mismatched authentication';
  if (s.rid === ps.rid) return 'duplicate router-id';
  if ((o.i.mtu ?? 1500) !== (po.i.mtu ?? 1500)) return 'mtu mismatch';
  return null;
}

function isAsbr(s) {
  return (s.p.redistribute || []).length > 0 || !!s.p.defaultOriginate;
}

function classfulOnly(r) {
  return r.len === classfulPrefix(r.net);
}

function ospfExternals(s, rib) {
  const out = [];
  for (const rd of s.p.redistribute || []) {
    const src = rd.source;
    for (const r of rib) {
      if (!matchesSource(r, rd, s.d)) continue;
      if (src === 'connected' && s.ois.some((o) => o.up && networkOf(o.a.addr, o.a.prefix) === r.net && o.a.prefix === r.len)) continue;
      if (!rd.subnets && !classfulOnly(r)) continue;
      if (r.len === 0) continue;
      out.push({ net: r.net, len: r.len, metric: rd.metric ?? (src === 'bgp' ? 1 : 20), type: rd.metricType ?? 2 });
    }
  }
  const dio = s.p.defaultOriginate;
  if (dio) {
    const hasDef = rib.some((r) => r.net === 0 && r.len === 0 && !r.code.startsWith('O'));
    if (hasDef || dio.always) out.push({ net: 0, len: 0, metric: dio.metric ?? 1, type: dio.metricType ?? 2 });
  }
  return out;
}

function matchesSource(r, rd, d) {
  switch (rd.source) {
    case 'connected': return r.code === 'C';
    case 'static': return r.code === 'S' || r.code === 'S*';
    case 'ospf': return r.code.startsWith('O') && (rd.pid == null || true);
    case 'eigrp': return r.code.startsWith('D');
    case 'rip': return r.code.startsWith('R');
    case 'bgp': return r.code === 'B';
    default: return false;
  }
}

// ---------- EIGRP ----------
function eigrpMetric(bw, delay) {
  return 256 * (Math.floor(10000000 / bw) + delay);
}

export function computeEigrp(net, prevRibs) {
  const inst = [];
  for (const d of net.devices.values()) {
    if (!routingEnabled(d)) continue;
    for (const [asS, e] of Object.entries(d.cfg.eigrp)) {
      if (e.shutdown) continue;
      const as = Number(asS);
      const ifs = [];
      for (const i of l3Ifaces(d)) {
        const a = addrOf(d, i);
        if (!a || !endpointUp(i)) continue;
        const m = e.networks.find((n) => (n.wc != null ? wcMatch(a.addr, n.ip, n.wc) : networkOf(a.addr, classfulPrefix(n.ip)) === networkOf(n.ip, classfulPrefix(n.ip))));
        if (!m) continue;
        const passive = e.passiveDefault ? !e.noPassive.has(i.name) : e.passive.has(i.name);
        ifs.push({ i, a, passive, nbrs: [] });
      }
      if (!e.rt) e.rt = {};
      e.rt.rid = e.routerId ?? chooseRid(d, null);
      inst.push({ key: `${d.id}#${as}`, d, as, e, ifs });
    }
  }
  const byIf = new Map();
  for (const s of inst) for (const f of s.ifs) byIf.set(`${s.d.id}|${f.i.name}`, { s, f });
  for (const s of inst) {
    for (const f of s.ifs) {
      if (f.passive) continue;
      for (const ep of segPeers(net, s.d, f.i)) {
        const o = byIf.get(`${ep.dev.id}|${ep.iface.name}`);
        if (!o || o.f.passive || o.s.as !== s.as) continue;
        if (networkOf(o.f.a.addr, f.a.prefix) !== networkOf(f.a.addr, f.a.prefix)) continue;
        if (JSON.stringify(s.e.k || [1, 0, 1, 0, 0]) !== JSON.stringify(o.s.e.k || [1, 0, 1, 0, 0])) continue;
        if (eigrpAuth(s.d, f.i, s.as) !== eigrpAuth(o.s.d, o.f.i, s.as)) continue;
        f.nbrs.push({ s: o.s, f: o.f, ip: o.f.a.addr });
      }
    }
  }
  // origins
  const origins = []; // {k, net, len, s, bw, delay, ext, code}
  for (const s of inst) {
    for (const f of s.ifs) {
      origins.push({ net: networkOf(f.a.addr, f.a.prefix), len: f.a.prefix, s, bw: ifBw(f.i), delay: ifDelay(f.i), ext: false });
    }
    const rib = prevRibs.get(s.d.id) || [];
    for (const rd of s.e.redistribute || []) {
      const metric = rd.metric || s.e.defaultMetric;
      for (const r of rib) {
        if (!matchesSource(r, rd, s.d)) continue;
        if (r.code === 'C' && s.ifs.some((f) => networkOf(f.a.addr, f.a.prefix) === r.net && f.a.prefix === r.len)) continue;
        if (!metric && rd.source !== 'static' && rd.source !== 'connected') continue;
        let bw = metric ? metric.bw : 100000, delay = metric ? metric.delay : 10;
        if (!metric && r.nh[0]?.ifname && s.d.iface(r.nh[0].ifname)) { const i = s.d.iface(r.nh[0].ifname); bw = ifBw(i); delay = ifDelay(i); }
        origins.push({ net: r.net, len: r.len, s, bw, delay, ext: true });
      }
    }
  }
  const perDev = new Map();
  const groups = new Map();
  for (const o of origins) {
    const k = `${o.s.as}|${o.net}/${o.len}`;
    if (!groups.has(k)) groups.set(k, []);
    groups.get(k).push(o);
  }
  for (const [, list] of groups) {
    const best = new Map(); // inst -> {bw, delay, metric, hops, ext}
    const done = new Set();
    for (const o of list) {
      const m = eigrpMetric(o.bw, o.delay);
      const ex = best.get(o.s);
      if (!ex || m < ex.metric) best.set(o.s, { bw: o.bw, delay: o.delay, metric: m, hops: [], ext: o.ext, origin: true });
    }
    for (;;) {
      let cur = null;
      for (const [s, v] of best) if (!done.has(s) && (!cur || v.metric < best.get(cur).metric)) cur = s;
      if (!cur) break;
      done.add(cur);
      const cv = best.get(cur);
      // neighbours of cur learn from cur
      for (const f of cur.ifs) {
        if (f.passive) continue;
        for (const n of f.nbrs) {
          // n.s receives via its interface n.f
          const rs = n.s;
          if (done.has(rs)) continue;
          const bw = Math.min(cv.bw, ifBw(n.f.i));
          const delay = cv.delay + ifDelay(n.f.i);
          const m = eigrpMetric(bw, delay);
          const hop = { ip: f.a.addr, ifname: n.f.i.name, rd: cv.metric };
          const ex = best.get(rs);
          if (!ex || (m < ex.metric && !ex.origin)) best.set(rs, { bw, delay, metric: m, hops: [hop], ext: cv.ext });
          else if (m === ex.metric && !ex.origin && !ex.hops.some((h) => h.ip === hop.ip)) ex.hops.push(hop);
        }
      }
    }
    for (const [s, v] of best) {
      if (v.origin) continue;
      const net0 = list[0].net, len0 = list[0].len;
      const arr = perDev.get(s.d.id) || [];
      const code = v.ext ? (len0 === 0 ? 'D*EX' : 'D EX') : len0 === 0 ? 'D*' : 'D';
      arr.push({ net: net0, len: len0, code, ad: v.ext ? 170 : 90, metric: v.metric, nh: v.hops, as: s.as });
      perDev.set(s.d.id, arr);
      if (!s.e.rt.topo) s.e.rt.topo = [];
    }
  }
  for (const s of inst) { s.e.rt.inst = s; }
  return { perDev, inst };
}

function eigrpAuth(d, i, as) {
  const a = i.eigrp?.auth?.[as];
  if (!a || !a.mode) return '';
  const kc = d.cfg.keychains[a.keychain];
  if (!kc) return 'md5:none';
  const k = Object.values(kc.keys || {})[0];
  return 'md5:' + (k?.string || '');
}

// ---------- RIP ----------
export function computeRip(net, prevRibs) {
  const inst = [];
  for (const d of net.devices.values()) {
    if (!routingEnabled(d) || !d.cfg.rip || d.cfg.rip.shutdown) continue;
    const r = d.cfg.rip;
    const ifs = [];
    for (const i of l3Ifaces(d)) {
      const a = addrOf(d, i);
      if (!a || !endpointUp(i)) continue;
      const cl = classfulPrefix(a.addr);
      if (!r.networks.some((n) => networkOf(n, cl) === networkOf(a.addr, cl))) continue;
      const passive = r.passiveDefault ? !r.noPassive.has(i.name) : r.passive.has(i.name);
      ifs.push({ i, a, passive, nbrs: [] });
    }
    inst.push({ d, r, ifs });
  }
  const byIf = new Map();
  for (const s of inst) for (const f of s.ifs) byIf.set(`${s.d.id}|${f.i.name}`, { s, f });
  const sends = (s) => (s.r.version === 2 ? 2 : 1);
  const accepts = (s, v) => (s.r.version === 2 ? v === 2 : s.r.version === 1 ? v === 1 : true);
  for (const s of inst) {
    for (const f of s.ifs) {
      if (f.passive) continue;
      for (const ep of segPeers(net, s.d, f.i)) {
        const o = byIf.get(`${ep.dev.id}|${ep.iface.name}`);
        if (!o || !accepts(o.s, sends(s))) continue;
        f.nbrs.push(o); // s advertises to o
      }
    }
  }
  const origins = [];
  for (const s of inst) {
    for (const f of s.ifs) origins.push({ net: networkOf(f.a.addr, f.a.prefix), len: f.a.prefix, s, metric: 0 });
    const rib = prevRibs.get(s.d.id) || [];
    for (const rd of s.r.redistribute || []) {
      const m = rd.metric ?? s.r.defaultMetric ?? (rd.source === 'static' || rd.source === 'connected' ? 1 : null);
      if (m == null) continue;
      for (const r of rib) if (matchesSource(r, rd, s.d) && !(r.net === 0 && r.len === 0)) origins.push({ net: r.net, len: r.len, s, metric: m });
    }
    if (s.r.defaultOriginate) origins.push({ net: 0, len: 0, s, metric: 0 });
  }
  const perDev = new Map();
  const groups = new Map();
  for (const o of origins) {
    const k = `${o.net}/${o.len}`;
    if (!groups.has(k)) groups.set(k, []);
    groups.get(k).push(o);
  }
  for (const list of groups.values()) {
    const best = new Map();
    const done = new Set();
    for (const o of list) if (!best.has(o.s) || best.get(o.s).metric > o.metric) best.set(o.s, { metric: o.metric, hops: [], origin: true });
    for (;;) {
      let cur = null;
      for (const [s, v] of best) if (!done.has(s) && (!cur || v.metric < best.get(cur).metric)) cur = s;
      if (!cur) break;
      done.add(cur);
      const cv = best.get(cur);
      for (const f of cur.ifs) {
        if (f.passive) continue;
        for (const o of f.nbrs) {
          const m = cv.metric + 1;
          if (m > 15) continue;
          const hop = { ip: f.a.addr, ifname: o.f.i.name };
          const ex = best.get(o.s);
          if (!ex || (m < ex.metric && !ex.origin)) best.set(o.s, { metric: m, hops: [hop] });
          else if (m === ex.metric && !ex.origin && !ex.hops.some((h) => h.ip === hop.ip)) ex.hops.push(hop);
        }
      }
    }
    for (const [s, v] of best) {
      if (v.origin) continue;
      let len = list[0].len;
      const n = list[0].net;
      if (s.r.version !== 2 && len > 0) {
        // RIPv1 carries no mask: classful unless same major net as a local interface
        const own = s.ifs.find((f) => networkOf(f.a.addr, classfulPrefix(f.a.addr)) === networkOf(n, classfulPrefix(n)));
        len = own ? own.a.prefix : classfulPrefix(n);
      }
      const arr = perDev.get(s.d.id) || [];
      arr.push({ net: networkOf(n, len), len, code: len === 0 ? 'R*' : 'R', ad: 120, metric: v.metric, nh: v.hops });
      perDev.set(s.d.id, arr);
    }
  }
  for (const s of inst) { if (!s.r.rt) s.r.rt = {}; s.r.rt.inst = s; }
  return { perDev, inst };
}

// ---------- BGP ----------
export function computeBgp(net, prevRibs) {
  const inst = [];
  for (const d of net.devices.values()) {
    if (!routingEnabled(d) || !d.cfg.bgp) continue;
    const b = d.cfg.bgp;
    if (!b.rt) b.rt = {};
    b.rt.rid = b.routerId ?? chooseRid(d, null);
    inst.push({ d, b, asn: b.asn, sessions: [], rib: new Map(), best: new Map() });
  }
  const byDev = new Map(inst.map((s) => [s.d.id, s]));
  const ribOf = (s) => (prevRibs.get(s.d.id) || []).filter((r) => r.code !== 'B');
  // sessions
  for (const s of inst) {
    for (const [ipS, n] of Object.entries(s.b.neighbors)) {
      const ip = Number(ipS);
      n.rt = { state: 'Active', pfx: 0 };
      if (n.shutdown) { n.rt.state = 'Idle (Admin)'; continue; }
      let peerDev = null;
      for (const d of net.devices.values()) if (ownsIp(d, ip)) peerDev = d;
      const ps = peerDev && byDev.get(peerDev.id);
      if (!ps) continue;
      // source address towards peer
      const src = n.updateSource ? addrOf(s.d, s.d.iface(n.updateSource) || {})?.addr : srcToward(s.d, ip, ribOf(s));
      if (src == null) continue;
      const back = ps.b.neighbors[src];
      if (!back) continue;
      if (n.remoteAs !== ps.asn || back.remoteAs !== s.asn) { n.rt.state = 'Idle'; continue; }
      if (!lookup(s.d, ip, ribOf(s)) || !lookup(ps.d, src, ribOf(ps))) continue;
      const ebgp = s.asn !== ps.asn;
      if (ebgp && !n.multihop) {
        const direct = l3Ifaces(s.d).some((i) => { const a = addrOf(s.d, i); return a && endpointUp(i) && inSubnet(ip, a.addr, a.prefix); });
        if (!direct) continue;
      }
      n.rt.state = 'Established';
      s.sessions.push({ ip, n, peer: ps, src, ebgp });
    }
  }
  // local origination
  for (const s of inst) {
    const rib = ribOf(s);
    for (const nw of s.b.networks) {
      if (rib.some((r) => r.net === nw.net && r.len === nw.len && r.code !== 'L')) s.rib.set(`${nw.net}/${nw.len}`, [{ net: nw.net, len: nw.len, path: [], nh: 0, origin: 'i', local: true, weight: 32768 }]);
    }
    for (const rd of s.b.redistribute || []) {
      for (const r of rib) if (matchesSource(r, rd, s.d) && r.code !== 'L') {
        const k = `${r.net}/${r.len}`;
        if (!s.rib.has(k)) s.rib.set(k, [{ net: r.net, len: r.len, path: [], nh: 0, origin: '?', local: true, weight: 32768 }]);
      }
    }
  }
  const choose = (s) => {
    s.best = new Map();
    for (const [k, paths] of s.rib) {
      const ok = paths.filter((p) => p.local || lookup(s.d, p.nh, ribOf(s)));
      ok.sort((a, b) => (b.weight || 0) - (a.weight || 0) || (b.lp ?? 100) - (a.lp ?? 100) || (b.local ? 1 : 0) - (a.local ? 1 : 0) || a.path.length - b.path.length || (a.origin === 'i' ? 0 : 1) - (b.origin === 'i' ? 0 : 1) || (b.ebgp ? 1 : 0) - (a.ebgp ? 1 : 0) || (a.peerRid ?? 0) - (b.peerRid ?? 0));
      if (ok.length) s.best.set(k, ok[0]);
    }
  };
  for (let it = 0; it < 12; it++) {
    for (const s of inst) choose(s);
    let changed = false;
    const incoming = new Map(inst.map((s) => [s, new Map()]));
    for (const s of inst) {
      for (const ss of s.sessions) {
        const ps = ss.peer;
        const back = ps.sessions.find((x) => x.peer === s);
        if (!back) continue;
        for (const [k, p] of s.best) {
          if (!ss.ebgp && !p.local && !p.ebgp) continue; // iBGP split horizon
          const path = ss.ebgp ? [s.asn, ...p.path] : p.path;
          if (path.includes(ps.asn) && ss.ebgp) continue;
          const nh = ss.ebgp || p.local || ss.n.nextHopSelf ? ss.src : p.nh;
          const m = incoming.get(ps);
          if (!m.has(k)) m.set(k, []);
          m.get(k).push({ net: p.net, len: p.len, path, nh, origin: p.origin, ebgp: ss.ebgp, from: ss.src, peerRid: s.b.rt.rid, weight: 0, lp: ss.ebgp ? 100 : p.lp ?? 100 });
        }
      }
    }
    for (const s of inst) {
      const m = incoming.get(s);
      const next = new Map();
      for (const [k, v] of s.rib) { const l = v.filter((p) => p.local); if (l.length) next.set(k, l); }
      for (const [k, v] of m) next.set(k, [...(next.get(k) || []), ...v]);
      if (JSON.stringify([...next]) !== JSON.stringify([...s.rib])) changed = true;
      s.rib = next;
    }
    if (!changed) break;
  }
  const perDev = new Map();
  for (const s of inst) {
    choose(s);
    const arr = [];
    for (const n of Object.values(s.b.neighbors)) if (n.rt) n.rt.pfx = 0;
    for (const p of s.best.values()) {
      if (p.local) continue;
      const ss = s.sessions.find((x) => x.ip === p.from);
      if (ss) ss.n.rt.pfx++;
      const res = resolveNh(s.d, p.nh, ribOf(s));
      if (!res) continue;
      arr.push({ net: p.net, len: p.len, code: 'B', ad: p.ebgp ? 20 : 200, metric: 0, nh: [{ ip: p.nh, ifname: res.ifname, recursive: true }] });
    }
    perDev.set(s.d.id, arr);
    s.b.rt.inst = s;
  }
  return { perDev, inst };
}

function srcToward(d, ip, rib) {
  const r = lookup(d, ip, rib);
  if (!r) return null;
  const ifn = r.code === 'C' ? r.nh[0].ifname : resolveNh(d, ip, rib)?.ifname;
  const i = ifn && d.iface(ifn);
  return i ? addrOf(d, i)?.addr ?? null : null;
}

// ---------- HSRP ----------
export function computeHsrp(net) {
  const groups = new Map(); // `${group}|${vip}` -> members
  for (const d of net.devices.values()) {
    if (d.isHost) continue;
    for (const i of l3Ifaces(d)) {
      i.rt.hsrp = {};
      for (const [gS, g] of Object.entries(i.standby || {})) {
        if (!endpointUp(i) || !addrOf(d, i)) continue;
        const vip = g.ip;
        if (vip == null) continue;
        let prio = g.priority ?? 100;
        for (const t of g.track || []) {
          const ti = d.iface(t.if);
          if (!ti || !endpointUp(ti)) prio -= t.dec ?? 10;
        }
        const k = `${gS}|${vip}`;
        if (!groups.has(k)) groups.set(k, []);
        groups.get(k).push({ d, i, g, prio, ip: addrOf(d, i).addr, group: Number(gS), vip });
      }
    }
  }
  if (!net.state.hsrp) net.state.hsrp = {};
  for (const [k, members] of groups) {
    members.sort((a, b) => b.prio - a.prio || b.ip - a.ip);
    const prevKey = net.state.hsrp[k];
    let active = members[0];
    const prev = members.find((m) => `${m.d.id}|${m.i.name}` === prevKey);
    if (prev && prev !== active && !(active.g.preempt && active.prio > prev.prio)) active = prev;
    net.state.hsrp[k] = `${active.d.id}|${active.i.name}`;
    const standby = members.find((m) => m !== active) || null;
    for (const m of members) {
      const reach = m === active || floodFrom(net, m.d, m.i).some((e) => e.iface === active.i);
      const st = m === active || !reach ? 'Active' : m === standby ? 'Standby' : 'Listen';
      const v = m.i.standbyVersion === 2;
      const vmac = v ? `0000.0c9f.f${m.group.toString(16).padStart(3, '0')}` : `0000.0c07.ac${m.group.toString(16).padStart(2, '0')}`;
      m.i.rt.hsrp[m.group] = { state: reach ? st : 'Active', prio: m.prio, vip: m.vip, active: reach ? (m === active ? 'local' : active.ip) : 'local', standby: m === standby ? 'local' : standby ? standby.ip : 'unknown', vmac, preempt: !!m.g.preempt };
    }
  }
}

// ---------- main ----------
export function computeL3(net) {
  const devs = [...net.devices.values()].filter((d) => !d.isHost);
  // connected + default gateway for non-routing devices
  const base = new Map();
  for (const d of devs) {
    const c = connectedRoutes(d);
    base.set(d.id, c);
  }
  let prev = new Map();
  for (const d of devs) prev.set(d.id, selectRib([...base.get(d.id), ...staticCandidates(d, base.get(d.id))]));
  let results = {};
  for (let it = 0; it < 5; it++) {
    const ospf = computeOspf(net, prev);
    const eigrp = computeEigrp(net, prev);
    const rip = computeRip(net, prev);
    const bgp = computeBgp(net, prev);
    results = { ospf, eigrp, rip, bgp };
    const next = new Map();
    for (const d of devs) {
      if (!routingEnabled(d)) {
        const rib = [...base.get(d.id)];
        if (d.cfg.defaultGateway != null) rib.push({ net: 0, len: 0, code: 'S*', ad: 1, metric: 0, nh: [{ ip: d.cfg.defaultGateway }], gw: true });
        next.set(d.id, selectRib(rib));
        continue;
      }
      const dyn = [...(ospf.perDev.get(d.id) || []), ...(eigrp.perDev.get(d.id) || []), ...(rip.perDev.get(d.id) || []), ...(bgp.perDev.get(d.id) || [])];
      const withDyn = selectRib([...base.get(d.id), ...dyn]);
      const st = staticCandidates(d, withDyn);
      next.set(d.id, selectRib([...base.get(d.id), ...dyn, ...st]));
    }
    const same = devs.every((d) => JSON.stringify(next.get(d.id)) === JSON.stringify(prev.get(d.id)));
    prev = next;
    if (same && it > 0) break;
  }
  for (const d of devs) {
    const rib = prev.get(d.id);
    // resolve recursive next hops to exit interfaces
    for (const r of rib) for (const h of r.nh) if (h.ip != null && !h.ifname) h.ifname = resolveNh(d, h.ip, rib)?.ifname;
    d.rt.rib = rib;
  }
  net.rt.protocols = results;
  computeHsrp(net);
}

export function maskStr(len) { return fmtIPv4(prefixToMask(len)); }
