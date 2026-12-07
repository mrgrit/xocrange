// Layer 3 control plane: addresses, per-VRF RIBs, connected/static routes,
// OSPF (areas, stub/NSSA, virtual links, summaries), EIGRP (feasible successors,
// variance, stub, summaries), RIP, BGP (attributes, route reflection, aggregation),
// route policy, and first-hop redundancy (HSRP, VRRP, GLBP).
import { networkOf, inSubnet, wcMatch, classfulPrefix, prefixToMask, fmtIPv4 } from '../util/ip.js';
import { floodFrom, endpointUp, isL3Endpoint } from './l2.js';
import { ifType } from '../model.js';
import { routeMapEval, distPermits, listPermits, prefixListResult } from './policy.js';
import { tunnelPeers } from './tunnel.js'; // [ipsec]

export const vrfOf = (i) => (i && i.vrf) || '';

// ---------- addresses ----------
export function addrOf(d, i) {
  if (d.isHost) {
    const h = d.host;
    if (h.ip == null) return null;
    return { addr: h.ip, prefix: h.prefix };
  }
  if (!i) return null;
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

// vrf === undefined: any table
export function ownsIp(d, ip, vrf) {
  for (const i of l3Ifaces(d)) {
    if (!endpointUp(i)) continue;
    if (vrf !== undefined && vrfOf(i) !== vrf) continue;
    for (const a of allAddrs(d, i)) if (a.addr === ip) return i;
  }
  return null;
}

export function ifBw(i) {
  if (i.bandwidth) return i.bandwidth;
  if (i.kind === 'po') return (i.rt.members?.length || 1) * (ifType(i.rt.members?.[0] || '')?.bw || 100000);
  return ifType(i.name)?.bw || 100000;
}

export function ifDelay(i) {
  if (i.delay != null) return i.delay;
  const t = ifType(i.name);
  return t ? Math.round(t.delay / 10) : 10;
}

// [labs-a] GRE tunnel: the far end is the tunnel whose source/destination mirror ours,
// provided each side has a transport route (not through the tunnel itself) to the other
function segPeers(net, d, i, prev) {
  const a = addrOf(d, i);
  if (!a) return [];
  return (i.kind === 'tunnel' ? tunnelPeers(net, d, i) : floodFrom(net, d, i)).filter((e) => { // [ipsec] adjacencies over GRE/VTI tunnels
    const b = addrOf(e.dev, e.iface);
    return b && inSubnet(b.addr, a.addr, a.prefix);
  });
}

export function tables(d) {
  return ['', ...Object.keys(d.cfg.vrfs || {})];
}

// ---------- RIB helpers ----------
const key = (net, len) => `${net}/${len}`;

export function ribFor(d, vrf = '') {
  return d.rt.ribs?.get(vrf) || (vrf === '' ? d.rt.rib : []) || [];
}

export function lookup(d, ip, rib = d.rt.rib) {
  let best = null;
  for (const r of rib || []) {
    if (r.code === 'L' && r.net !== ip) continue;
    if (inSubnet(ip, r.net, r.len) && (!best || r.len > best.len)) best = r;
  }
  return best;
}

export function resolveNh(d, nhIp, rib, depth = 0) {
  if (depth > 5) return null;
  const r = lookup(d, nhIp, rib.filter((x) => x.code !== 'L'));
  if (!r) return null;
  if (r.code === 'C') return { ip: nhIp, ifname: r.nh[0].ifname, metric: 0 };
  if (r.nh[0].ifname === 'Null0') return null;
  if (r.nh[0].ifname && r.nh[0].ip == null) return { ip: nhIp, ifname: r.nh[0].ifname, metric: r.metric };
  if (r.nh[0].ip == null) return null;
  const x = resolveNh(d, r.nh[0].ip, rib, depth + 1);
  return x ? { ...x, metric: r.metric } : null;
}

function connectedRoutes(d, t) {
  const out = [];
  for (const i of l3Ifaces(d)) {
    if (!endpointUp(i) || vrfOf(i) !== t) continue;
    for (const a of allAddrs(d, i)) {
      out.push({ net: networkOf(a.addr, a.prefix), len: a.prefix, code: 'C', ad: 0, metric: 0, nh: [{ ifname: i.name }] });
      if (a.prefix < 32 || i.kind === 'loopback') out.push({ net: a.addr, len: 32, code: 'L', ad: 0, metric: 0, nh: [{ ifname: i.name }] });
    }
  }
  return out;
}

// [wifi] default route learned with a DHCP lease on "ip address dhcp" interfaces
function dhcpDefaults(d, t) {
  const out = [];
  for (const i of d.cfg.interfaces.values()) {
    const l = i.dhcpClient ? i.st?.dhcp : null;
    if (l?.gw == null || vrfOf(i) !== t || !endpointUp(i)) continue;
    out.push({ net: 0, len: 0, code: 'S*', ad: 254, metric: 0, nh: [{ ip: l.gw, ifname: i.name }] });
  }
  return out;
}

export function trackUp(d, id) {
  const st = d.rt.track?.[id];
  if (st == null) return true; // unknown object: treated as up until first evaluation
  return st;
}

function staticCandidates(d, base, t) {
  const out = [];
  for (const s of d.cfg.static) {
    if ((s.vrf || '') !== t) continue;
    if (s.track != null && d.rt.track && d.rt.track[s.track] === false) continue;
    if (s.track != null && !d.cfg.tracks?.[s.track]) continue; // tracking a non-existent object: route stays out
    let nh;
    if (s.null0) nh = { ifname: 'Null0' };
    else if (s.ifname) {
      const i = d.iface(s.ifname);
      // "permanent": the route is not removed even if the interface shuts down (IOS ip route)
      if (!i || (!endpointUp(i) && !s.permanent)) continue;
      nh = { ip: s.nh ?? null, ifname: s.ifname };
    } else {
      // the next hop may not resolve through a route for the same prefix: a route does not
      // self-recurse (IOS ip route), so a floating route for the prefix cannot keep the primary up
      const r = resolveNh(d, s.nh, base.filter((x) => x.net !== s.net || x.len !== s.len));
      if (!r) {
        if (s.permanent) out.push({ net: s.net, len: s.len, code: s.net === 0 && s.len === 0 ? 'S*' : 'S', ad: s.ad ?? 1, metric: 0, nh: [{ ip: s.nh, ifname: null, recursive: true }], tag: s.tag ?? null });
        continue;
      }
      nh = { ip: s.nh, ifname: r.ifname, recursive: true };
    }
    out.push({ net: s.net, len: s.len, code: s.net === 0 && s.len === 0 ? 'S*' : 'S', ad: s.ad ?? 1, metric: 0, nh: [nh], tag: s.tag ?? null });
  }
  out.push(...dhcpDefaults(d, t)); // [wifi] "ip address dhcp" installs a default route (AD 254) to the offered router
  return out;
}

function selectRib(cands) {
  const by = new Map();
  for (const c of cands) {
    const k = key(c.net, c.len) + (c.code === 'L' ? 'L' : '');
    const cur = by.get(k);
    if (!cur || c.ad < cur.ad || (c.ad === cur.ad && c.metric < cur.metric && c.code === cur.code) || (c.ad === cur.ad && c.code !== cur.code && c.metric < cur.metric)) by.set(k, { ...c, nh: [...c.nh] });
    else if (c.ad === cur.ad && c.metric === cur.metric && c.code === cur.code && c.code !== 'C' && c.code !== 'L') {
      for (const n of c.nh) if (!cur.nh.some((x) => x.ip === n.ip && x.ifname === n.ifname)) cur.nh.push(n);
    }
  }
  return [...by.values()].sort((a, b) => a.net - b.net || a.len - b.len || (a.code === 'L') - (b.code === 'L'));
}

const prevRib = (prev, d, t = '') => prev.get(d.id)?.get(t) || [];

function chooseRid(d, manual, vrf = '') {
  if (manual != null) return manual;
  let best = null;
  const pick = (loop) => {
    for (const i of l3Ifaces(d)) {
      if ((i.kind === 'loopback') !== loop || !endpointUp(i) || vrfOf(i) !== vrf) continue;
      const a = addrOf(d, i);
      if (a && (best == null || a.addr > best)) best = a.addr;
    }
  };
  pick(true);
  if (best == null) pick(false);
  if (best == null && vrf !== '') return chooseRid(d, null, '');
  return best;
}

function dijkstra(edgesOf, src) {
  // edgesOf(node) -> [{to, cost, hops:[{ip, ifname}]}]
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
      const hops = cur === src ? e.hops : cv.hops;
      const ex = res.get(e.to);
      if (!ex || nd < ex.dist) res.set(e.to, { dist: nd, hops: [...hops] });
      else if (nd === ex.dist && !done.has(e.to)) for (const h of hops) if (!ex.hops.some((x) => x.ip === h.ip && x.ifname === h.ifname)) ex.hops.push(h);
    }
  }
  return res;
}

function sourceMatches(r, rd) {
  switch (rd.source) {
    case 'connected': return r.code === 'C';
    case 'static': return r.code === 'S' || r.code === 'S*';
    case 'ospf': return r.code.startsWith('O') && !r.discard && (rd.pid == null || r.pid == null || r.pid === rd.pid);
    case 'eigrp': return r.code.startsWith('D') && !r.discard && (rd.pid == null || r.as == null || r.as === rd.pid);
    case 'rip': return r.code.startsWith('R');
    case 'bgp': return r.code === 'B';
    default: return false;
  }
}

// Redistributed candidates from the previous RIB after route-map filtering.
function protoIfaces(d, rd) {
  const names = new Set();
  if (rd.source === 'eigrp') for (const f of d.cfg.eigrp[rd.pid]?.rt?.inst?.ifs || []) names.add(f.i.name);
  if (rd.source === 'ospf') for (const o of d.cfg.ospf[rd.pid]?.rt?.inst?.ois || []) names.add(o.i.name);
  if (rd.source === 'rip') for (const f of d.cfg.rip?.rt?.inst?.ifs || []) names.add(f.i.name);
  return names;
}

function redistCandidates(d, rib, rd, skip) {
  const out = [];
  for (const r of rib) {
    if (r.code === 'L') continue;
    // redistributing a protocol also takes the connected networks of the interfaces running it
    if (!sourceMatches(r, rd) && !(r.code === 'C' && protoIfaces(d, rd).has(r.nh[0]?.ifname))) continue;
    if (skip && skip(r)) continue;
    let set = {};
    if (rd.routeMap) {
      set = routeMapEval(d, rd.routeMap, r);
      if (!set) continue;
    }
    out.push({ r, set });
  }
  return out;
}

// =====================================================================
// OSPF
// =====================================================================
function ospfIfaces(d, pid, p) {
  const res = [];
  for (const i of l3Ifaces(d)) {
    if (vrfOf(i) !== (p.vrf || '')) continue;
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
    let cost = i.ospf.cost ?? Math.max(1, Math.floor(refBw / ifBw(i)));
    if (i.kind === 'loopback' && i.ospf.cost == null) cost = 1;
    const netType = i.ospf.network || (i.kind === 'serial' || i.kind === 'tunnel' ? 'point-to-point' : i.kind === 'loopback' ? 'loopback' : 'broadcast');
    res.push({ d, pid, p, i, a, area, passive, cost, netType, up: endpointUp(i), nbrs: [] });
  }
  return res;
}

function ospfAuthOf(oi) {
  const i = oi.i;
  const mode = i.ospf.auth ?? oi.p.areas?.[oi.area]?.auth ?? null;
  if (!mode || mode === 'null') return '';
  if (mode === 'md5' || mode === 'message-digest') return 'md5:' + JSON.stringify(i.ospf.md5 || {});
  return 'plain:' + (i.ospf.key || '');
}

const areaType = (p, a) => {
  const c = p.areas?.[a] || {};
  return c.nssa ? 'nssa' : c.stub ? 'stub' : 'normal';
};

function ospfMismatch(o, po, s, ps) {
  if (o.area !== po.area) return 'mismatched area ID';
  if (o.netType === 'broadcast' && o.a.prefix !== po.a.prefix) return 'mismatched mask';
  const hello = (x) => x.i.ospf.hello ?? 10;
  const dead = (x) => x.i.ospf.dead ?? hello(x) * 4;
  if (hello(o) !== hello(po) || dead(o) !== dead(po)) return 'mismatched hello parameters';
  if (areaType(o.p, o.area) !== areaType(po.p, po.area)) return 'mismatched stub/NSSA flag';
  if (ospfAuthOf(o) !== ospfAuthOf(po)) return 'mismatched authentication';
  if (s.rid === ps.rid) return 'duplicate router-id';
  if ((o.i.mtu ?? 1500) !== (po.i.mtu ?? 1500)) return 'mtu mismatch';
  return null;
}

const multiAccess = (t) => t === 'broadcast' || t === 'non-broadcast';

function addHops(ex, hops) {
  for (const h of hops) if (!ex.hops.some((x) => x.ip === h.ip && x.ifname === h.ifname)) ex.hops.push(h);
}

export function computeOspf(net, prev) {
  const inst = new Map();
  for (const d of net.devices.values()) {
    if (!routingEnabled(d)) continue;
    for (const [pidS, p] of Object.entries(d.cfg.ospf)) {
      const pid = Number(pidS);
      if (!p.rt) p.rt = {};
      p.rt.inst = null;
      if (p.shutdown) continue;
      if (p.rt.activeRid == null || p.rt.reset) { p.rt.activeRid = chooseRid(d, p.routerId, p.vrf || ''); p.rt.reset = false; }
      const rid = p.rt.activeRid;
      if (rid == null) continue;
      const k = `${d.id}#${pid}`;
      const s = { key: k, d, pid, p, rid, vrf: p.vrf || '', ois: ospfIfaces(d, pid, p), vls: [] };
      for (const o of s.ois) o.inst = s;
      inst.set(k, s);
    }
  }
  const all = [...inst.values()];
  const oiByIf = new Map();
  for (const s of all) for (const o of s.ois) oiByIf.set(`${s.d.id}|${o.i.name}`, o);
  // adjacencies
  for (const s of all) {
    for (const o of s.ois) {
      if (!o.up || o.passive || o.netType === 'loopback') continue;
      for (const e of segPeers(net, s.d, o.i, prev)) { // [labs-a] prev: tunnel transport check
        const po = oiByIf.get(`${e.dev.id}|${e.iface.name}`);
        if (!po || !po.up || po.passive || po.netType === 'loopback') continue;
        const why = ospfMismatch(o, po, s, po.inst);
        if (why) { o.mismatch = why; (o.mismatches ||= []).push({ why, peer: po }); continue; } // [labs-a] kept for debug ip ospf
        o.nbrs.push({ inst: po.inst, oi: po, ip: po.a.addr, rid: po.inst.rid });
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
  const physAreas = (s) => new Set(s.ois.filter((o) => o.up).map((o) => o.area));
  const edgesIn = (area) => (s) => {
    // a link whose two ends have different network types (point-to-point vs broadcast) is described
    // differently in the two router LSAs: the SPF two-way check fails and no route uses it (RFC 2328 16.1)
    const out = s.ois.filter((o) => o.area === area && o.up).flatMap((o) => o.nbrs.filter((n) => multiAccess(o.netType) === multiAccess(n.oi.netType)).map((n) => ({ to: n.inst, cost: o.cost, hops: [{ ip: n.ip, ifname: o.i.name }] })));
    if (area === 0) for (const v of s.vls) if (v.up) out.push({ to: v.peer, cost: v.cost, hops: v.hops });
    return out;
  };
  const spf = new Map();
  for (const s of all) for (const a of physAreas(s)) if (a !== 0) spf.set(`${s.key}|${a}`, dijkstra(edgesIn(a), s));
  // virtual links through a transit area
  for (const s of all) {
    for (const [aS, ac] of Object.entries(s.p.areas || {})) {
      for (const peerRid of ac.virtualLinks || []) {
        const a = Number(aS);
        const peer = all.find((x) => x.rid === peerRid && spf.get(`${s.key}|${a}`)?.has(x));
        const back = peer && (peer.p.areas?.[a]?.virtualLinks || []).includes(s.rid);
        const r = back && spf.get(`${s.key}|${a}`)?.get(peer);
        s.vls.push({ area: a, peerRid, peer, up: !!r, cost: r?.dist ?? 0, hops: r?.hops ?? [] });
      }
    }
  }
  const areaOf = (s) => { const x = physAreas(s); if (s.vls.some((v) => v.up)) x.add(0); return x; };
  const isAbr = (s) => { const a = areaOf(s); return a.has(0) && a.size > 1; };
  for (const s of all) if (areaOf(s).has(0)) spf.set(`${s.key}|0`, dijkstra(edgesIn(0), s));
  // externals originated by ASBRs (from the previous RIB)
  const externals = [];
  for (const s of all) {
    const ext = ospfExternals(s, prevRib(prev, s.d, s.vrf));
    if (!ext.list.length && !ext.redist) continue;
    s.asbr = true;
    s.extSummaries = ext.summaries;
    const myAreas = areaOf(s);
    const normalArea = [...myAreas].some((a) => areaType(s.p, a) === 'normal');
    const nssaArea = [...myAreas].find((a) => areaType(s.p, a) === 'nssa');
    const type5 = normalArea || myAreas.has(0);
    // type-5 LSAs are never flooded into stub areas: a router whose areas are all stub
    // originates no external LSA at all (redistribution there needs an NSSA)
    if (!type5 && nssaArea == null) continue;
    for (const e of ext.list) externals.push({ ...e, asbr: s, nssaArea: nssaArea ?? null, type5 });
  }
  // prefixes per area (+ pseudo prefixes for ASBR reachability)
  const prefixes = new Map();
  const ensure = (a) => { if (!prefixes.has(a)) prefixes.set(a, []); return prefixes.get(a); };
  for (const s of all) {
    for (const o of s.ois) {
      if (!o.up) continue;
      const host = o.netType === 'loopback';
      ensure(o.area).push({ net: host ? o.a.addr : networkOf(o.a.addr, o.a.prefix), len: host ? 32 : o.a.prefix, cost: o.cost, origin: s, oi: o });
    }
    if (s.asbr) for (const a of areaOf(s)) ensure(a).push({ net: -1, len: -1, asbr: s.key, cost: 0, origin: s });
  }
  // intra-area
  const intra = new Map();
  for (const s of all) {
    const t = new Map();
    for (const a of areaOf(s)) {
      const sp = spf.get(`${s.key}|${a}`);
      if (!sp) continue;
      for (const pf of prefixes.get(a) || []) {
        const r = sp.get(pf.origin);
        if (!r) continue;
        const k = pf.asbr ? `asbr:${pf.asbr}` : key(pf.net, pf.len);
        const cost = r.dist + pf.cost;
        const hops = pf.origin === s ? [] : r.hops;
        const ex = t.get(k);
        if (!ex || cost < ex.cost) t.set(k, { net: pf.net, len: pf.len, cost, hops: [...hops], area: a, local: pf.origin === s, adv: pf.origin.rid });
        else if (cost === ex.cost) addHops(ex, hops);
      }
    }
    intra.set(s.key, t);
  }
  const abrs = all.filter(isAbr);
  // ABR summaries into area 0
  const summaryInto0 = new Map();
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
  const inter = new Map();
  const addCand = (tbl, k, v) => {
    const ex = tbl.get(k);
    if (!ex || v.cost < ex.cost) tbl.set(k, { ...v, hops: [...v.hops] });
    else if (v.cost === ex.cost) addHops(ex, v.hops);
  };
  for (const s of all) {
    const t = new Map();
    if (areaOf(s).has(0)) {
      const sp = spf.get(`${s.key}|0`);
      for (const b of abrs) {
        if (b === s) continue;
        const r = sp.get(b);
        if (!r) continue;
        for (const [k, v] of summaryInto0.get(b.key)) {
          if (intra.get(s.key).has(k)) continue;
          addCand(t, k, { net: v.net, len: v.len, cost: r.dist + v.cost, hops: r.hops, adv: b.rid });
        }
      }
    }
    inter.set(s.key, t);
  }
  // non-backbone routers learn from their ABRs (ABRs only trust the backbone)
  for (const s of all) {
    const my = areaOf(s);
    if (my.has(0)) continue;
    const t = inter.get(s.key);
    for (const a of my) {
      const sp = spf.get(`${s.key}|${a}`);
      const ac = s.p.areas?.[a] || {};
      for (const b of abrs) {
        if (!areaOf(b).has(a)) continue;
        const r = sp?.get(b);
        if (!r) continue;
        const bc = b.p.areas?.[a] || {};
        const type = areaType(b.p, a);
        if (type === 'stub' || (type === 'nssa' && bc.noSummary)) addCand(t, key(0, 0), { net: 0, len: 0, cost: r.dist + (bc.defaultCost ?? 1), hops: r.hops, stubDefault: true, adv: b.rid });
        if (type === 'nssa' && bc.nssaDefault && !bc.noSummary) addCand(t, 'nssadef', { net: 0, len: 0, cost: r.dist, hops: r.hops, nssaDefault: true, adv: b.rid });
        if ((type === 'stub' || type === 'nssa') && bc.noSummary) continue;
        const adv = new Map();
        for (const [k, v] of intra.get(b.key)) {
          if (v.area === a) continue;
          if (k.startsWith('asbr:') && type !== 'normal') continue;
          adv.set(k, { net: v.net, len: v.len, cost: v.cost });
        }
        for (const [k, v] of inter.get(b.key)) if (!v.stubDefault) adv.set(k, { net: v.net, len: v.len, cost: v.cost });
        for (const [k, v] of adv) {
          if (intra.get(s.key).has(k)) continue;
          if (k.startsWith('asbr:') && areaType(s.p, a) !== 'normal') continue;
          addCand(t, k, { net: v.net, len: v.len, cost: r.dist + v.cost, hops: r.hops, adv: b.rid });
        }
      }
      void ac;
    }
  }
  // install
  const perDev = new Map();
  for (const s of all) {
    const routes = [];
    const my = areaOf(s);
    const dist = s.p.distance ?? 110;
    for (const [k, v] of intra.get(s.key)) {
      if (k.startsWith('asbr:') || v.local) continue;
      routes.push({ net: v.net, len: v.len, code: 'O', ad: dist, metric: v.cost, nh: v.hops.map((h) => ({ ...h })), pid: s.pid });
    }
    for (const [k, v] of inter.get(s.key)) {
      if (k.startsWith('asbr:')) continue;
      if (v.nssaDefault) { routes.push({ net: 0, len: 0, code: 'O*N2', ad: dist, metric: 1, nh: v.hops.map((h) => ({ ...h })), pid: s.pid }); continue; }
      routes.push({ net: v.net, len: v.len, code: v.len === 0 ? 'O*IA' : 'O IA', ad: dist, metric: v.cost, nh: v.hops.map((h) => ({ ...h })), pid: s.pid });
    }
    if (isAbr(s)) for (const v of summaryInto0.get(s.key).values()) if (v.summary) routes.push({ net: v.net, len: v.len, code: 'O', ad: dist, metric: v.cost, nh: [{ ifname: 'Null0' }], discard: true, pid: s.pid });
    if (s.asbr) for (const sm of s.extSummaries || []) routes.push({ net: sm.net, len: sm.len, code: 'O', ad: 254, metric: sm.metric, nh: [{ ifname: 'Null0' }], discard: true, pid: s.pid });
    const normal = [...my].some((a) => areaType(s.p, a) === 'normal');
    for (const e of externals) {
      if (e.asbr === s) continue;
      const toA = intra.get(s.key).get(`asbr:${e.asbr.key}`) || inter.get(s.key).get(`asbr:${e.asbr.key}`);
      if (!toA) continue;
      let kind;
      if (e.nssaArea != null && my.has(e.nssaArea) && areaType(s.p, e.nssaArea) === 'nssa' && toA.area === e.nssaArea) kind = 'N';
      else if (e.nssaArea != null && !e.type5) {
        // only reachable as type-7: an ABR of that NSSA translates it to type-5
        if (!(normal || my.has(0)) || !abrs.some((b) => areaOf(b).has(e.nssaArea))) continue;
        kind = 'E';
      } else {
        if (!normal) continue;
        kind = 'E';
      }
      const t = e.type === 1 ? 1 : 2;
      const code = `${e.len === 0 ? 'O*' : 'O '}${kind}${t}`;
      routes.push({ net: e.net, len: e.len, code, ad: s.p.distanceExt ?? dist, metric: t === 1 ? e.metric + toA.cost : e.metric, fwd: toA.cost, nh: toA.hops.map((h) => ({ ...h })), tag: e.tag, pid: s.pid });
    }
    // distribute-list in: filters what goes into this router's RIB
    const filtered = routes.filter((r) => r.discard || distPermits(s.d, s.p.distIn, r.net, r.len, r.nh[0]?.ifname) && distPermits(s.d, (s.p.distIn || []).filter((x) => !x.iface), r.net, r.len));
    // pick best external among equal prefixes by forwarding cost
    const byP = new Map();
    for (const r of filtered) {
      const k = `${key(r.net, r.len)}|${r.code.startsWith('O*') ? 'd' : ''}`;
      const ex = byP.get(k);
      const rank = (x) => (x.code === 'O' ? 0 : x.code.includes('IA') ? 1 : x.code.includes('1') ? 2 : 3);
      if (!ex || rank(r) < rank(ex) || (rank(r) === rank(ex) && (r.metric < ex.metric || (r.metric === ex.metric && (r.fwd ?? 0) < (ex.fwd ?? 0))))) byP.set(k, r);
    }
    const final = [...byP.values()];
    s.p.rt.inst = s;
    s.p.rt.routes = final;
    s.p.rt.isAbr = isAbr(s);
    s.p.rt.isAsbr = !!s.asbr;
    s.p.rt.areas = [...my];
    s.p.rt.db = { summaries: summaryInto0.get(s.key) ? [...summaryInto0.get(s.key).values()] : [], externals: externals.filter((e) => e.asbr.vrf === s.vrf), all, spfAreas: [...my] };
    const devMap = perDev.get(s.d.id) || new Map();
    if (!devMap.has(s.vrf)) devMap.set(s.vrf, []);
    devMap.get(s.vrf).push(...final);
    perDev.set(s.d.id, devMap);
  }
  return { perDev, inst: all };
}

function ospfExternals(s, rib) {
  const list = [];
  let redist = false;
  for (const rd of s.p.redistribute || []) {
    redist = true;
    const skip = (r) => rd.source === 'connected' && s.ois.some((o) => o.up && networkOf(o.a.addr, o.a.prefix) === r.net && o.a.prefix === r.len);
    for (const { r, set } of redistCandidates(s.d, rib, rd, skip)) {
      if (r.len === 0) continue;
      if (!rd.subnets && r.len !== classfulPrefix(r.net)) continue;
      list.push({ net: r.net, len: r.len, metric: set.metric ?? rd.metric ?? (rd.source === 'bgp' ? 1 : 20), type: set.metricType ?? rd.metricType ?? 2, tag: set.tag ?? rd.tag ?? null });
    }
  }
  const dio = s.p.defaultOriginate;
  if (dio) {
    const hasDef = rib.some((r) => r.net === 0 && r.len === 0 && !r.code.startsWith('O'));
    let ok = hasDef || dio.always;
    if (ok && dio.routeMap) ok = !!routeMapEval(s.d, dio.routeMap, { net: 0, len: 0 });
    if (ok) list.push({ net: 0, len: 0, metric: dio.metric ?? 1, type: dio.metricType ?? 2 });
  }
  // ASBR summary-address
  const summaries = [];
  for (const sm of s.p.summaries || []) {
    const inside = list.filter((e) => e.len > 0 && e.len >= sm.len && inSubnet(e.net, sm.net, sm.len));
    if (!inside.length) continue;
    for (const e of inside) list.splice(list.indexOf(e), 1);
    if (sm.notAdvertise) continue;
    const metric = Math.min(...inside.map((e) => e.metric));
    list.push({ net: sm.net, len: sm.len, metric, type: inside[0].type, tag: sm.tag ?? null });
    summaries.push({ net: sm.net, len: sm.len, metric });
  }
  return { list, redist, summaries };
}

// =====================================================================
// EIGRP
// =====================================================================
export function eigrpMetric(bw, delay) {
  return 256 * (Math.floor(10000000 / bw) + delay);
}

function eigrpAuth(d, i, as) {
  const a = i.eigrp?.auth?.[as];
  if (!a || !a.mode) return '';
  const kc = d.cfg.keychains[a.keychain];
  if (!kc) return 'md5:none';
  const k = Object.values(kc.keys || {})[0];
  return 'md5:' + (k?.string || '');
}

export function computeEigrp(net, prev) {
  const inst = [];
  for (const d of net.devices.values()) {
    if (!routingEnabled(d)) continue;
    for (const [asS, e] of Object.entries(d.cfg.eigrp)) {
      if (!e.rt) e.rt = {};
      e.rt.inst = null;
      if (e.shutdown) continue;
      const as = Number(asS);
      const vrf = e.vrf || '';
      const ifs = [];
      for (const i of l3Ifaces(d)) {
        if (vrfOf(i) !== vrf) continue;
        const a = addrOf(d, i);
        if (!a || !endpointUp(i)) continue;
        const m = e.networks.find((n) => (n.wc != null ? wcMatch(a.addr, n.ip, n.wc) : networkOf(a.addr, classfulPrefix(n.ip)) === networkOf(n.ip, classfulPrefix(n.ip))));
        if (!m) continue;
        const passive = e.passiveDefault ? !e.noPassive.has(i.name) : e.passive.has(i.name);
        const sums = [...(i.summaries || []).filter((x) => x.as === as), ...((e.afIf?.[i.name]?.summaries) || [])];
        ifs.push({ i, a, passive, nbrs: [], summaries: sums });
      }
      e.rt.rid = e.routerId ?? chooseRid(d, null, vrf);
      inst.push({ key: `${d.id}#${as}#${vrf}`, d, as, e, ifs, vrf });
    }
  }
  const byIf = new Map();
  for (const s of inst) for (const f of s.ifs) byIf.set(`${s.d.id}|${f.i.name}|${s.as}`, { s, f });
  const kv = (s) => JSON.stringify(s.e.k || [1, 0, 1, 0, 0]);
  for (const s of inst) {
    for (const f of s.ifs) {
      if (f.passive) continue;
      for (const ep of segPeers(net, s.d, f.i, prev)) { // [labs-a]
        const o = byIf.get(`${ep.dev.id}|${ep.iface.name}|${s.as}`);
        if (!o || o.f.passive || o.s.as !== s.as) continue;
        if (kv(s) !== kv(o.s)) { f.kMismatch = true; continue; }
        if (eigrpAuth(s.d, f.i, s.as) !== eigrpAuth(o.s.d, o.f.i, s.as)) continue;
        f.nbrs.push({ s: o.s, f: o.f, ip: o.f.a.addr });
      }
    }
  }
  // Hellos from a source outside the receiving interface's subnet are dropped ("not on common
  // subnet"). Masks need not match, but when only one side accepts the other the reliable
  // exchange never completes (retry limit exceeded), so the adjacency needs both directions.
  for (const s of inst) for (const f of s.ifs) f.nbrs = f.nbrs.filter((n) => n.f.nbrs.some((x) => x.f === f));
  // origins
  const origins = [];
  const discards = new Map(); // devId -> routes
  for (const s of inst) {
    for (const f of s.ifs) origins.push({ net: networkOf(f.a.addr, f.a.prefix), len: f.a.prefix, s, bw: ifBw(f.i), delay: ifDelay(f.i), ext: false, kind: 'connected' });
    const rib = prevRib(prev, s.d, s.vrf);
    for (const rd of s.e.redistribute || []) {
      const skip = (r) => r.code === 'C' && s.ifs.some((f) => networkOf(f.a.addr, f.a.prefix) === r.net && f.a.prefix === r.len);
      for (const { r, set } of redistCandidates(s.d, rib, rd, skip)) {
        const metric = set.eigrpMetric || rd.metric || s.e.defaultMetric;
        if (!metric && rd.source !== 'static' && rd.source !== 'connected') continue;
        let bw = metric ? metric.bw : 100000, delay = metric ? metric.delay : 10;
        if (!metric && r.nh[0]?.ifname && s.d.iface(r.nh[0].ifname)) { const i = s.d.iface(r.nh[0].ifname); bw = ifBw(i); delay = ifDelay(i); }
        origins.push({ net: r.net, len: r.len, s, bw, delay, ext: true, kind: rd.source === 'static' ? 'static' : 'redistributed', tag: set.tag ?? null });
      }
    }
    // interface summaries: advertised only out that interface, components suppressed there
    for (const f of s.ifs) {
      for (const sm of f.summaries) {
        const comps = [...origins.filter((o) => o.s === s && !o.ext && o.len > sm.len && inSubnet(o.net, sm.net, sm.len)).map((o) => ({ bw: o.bw, delay: o.delay })),
          ...rib.filter((r) => r.code === 'D' && r.as === s.as && r.len > sm.len && inSubnet(r.net, sm.net, sm.len) && r.bw).map((r) => ({ bw: r.bw, delay: r.delay }))];
        if (!comps.length) continue;
        const best = comps.reduce((a, b) => (eigrpMetric(b.bw, b.delay) < eigrpMetric(a.bw, a.delay) ? b : a));
        origins.push({ net: networkOf(sm.net, sm.len), len: sm.len, s, bw: best.bw, delay: best.delay, ext: false, kind: 'summary', onlyIf: f.i.name });
        const arr = discards.get(s.d.id) || [];
        arr.push({ net: networkOf(sm.net, sm.len), len: sm.len, code: 'D', ad: 5, metric: eigrpMetric(best.bw, best.delay), nh: [{ ifname: 'Null0' }], discard: true, as: s.as, vrf: s.vrf });
        discards.set(s.d.id, arr);
      }
    }
  }
  const stubAllows = (s, entry) => {
    const st = s.e.stub;
    if (!st) return true;
    if (st.receiveOnly) return false;
    if (!entry.origin) return false;
    const k = entry.kind;
    return (k === 'connected' && st.connected) || (k === 'summary' && st.summary) || (k === 'static' && st.static) || (k === 'redistributed' && st.redistributed);
  };
  const advertises = (s, entry, f, net0, len0) => {
    if (f.passive) return false;
    if (!stubAllows(s, entry)) return false;
    if (entry.onlyIf && entry.onlyIf !== f.i.name) return false;
    if (f.summaries.some((sm) => sm.len < len0 && inSubnet(net0, sm.net, sm.len))) return false;
    if (!distPermits(s.d, s.e.distOut, net0, len0, f.i.name)) return false;
    return true;
  };
  const accepts = (s, f, net0, len0) => distPermits(s.d, s.e.distIn, net0, len0, f.i.name);
  const groups = new Map();
  for (const o of origins) {
    const k = `${o.s.as}|${o.s.vrf}|${o.net}/${o.len}`;
    if (!groups.has(k)) groups.set(k, []);
    groups.get(k).push(o);
  }
  const perDev = new Map();
  const push = (s, r) => {
    const m = perDev.get(s.d.id) || new Map();
    if (!m.has(s.vrf)) m.set(s.vrf, []);
    m.get(s.vrf).push(r);
    perDev.set(s.d.id, m);
  };
  for (const s of inst) s.topo = new Map();
  for (const [, list] of groups) {
    const net0 = list[0].net, len0 = list[0].len;
    const best = new Map();
    const done = new Set();
    for (const o of list) {
      const m = eigrpMetric(o.bw, o.delay);
      const ex = best.get(o.s);
      if (!ex || m < ex.metric) best.set(o.s, { bw: o.bw, delay: o.delay, metric: m, hops: [], ext: o.ext, origin: true, kind: o.kind, onlyIf: o.onlyIf, tag: o.tag });
    }
    for (;;) {
      let cur = null;
      for (const [s, v] of best) if (!done.has(s) && (!cur || v.metric < best.get(cur).metric)) cur = s;
      if (!cur) break;
      done.add(cur);
      const cv = best.get(cur);
      for (const f of cur.ifs) {
        if (!advertises(cur, cv, f, net0, len0)) continue;
        for (const n of f.nbrs) {
          const rs = n.s;
          if (done.has(rs) || !accepts(rs, n.f, net0, len0)) continue;
          const bw = Math.min(cv.bw, ifBw(n.f.i));
          const delay = cv.delay + ifDelay(n.f.i);
          const m = eigrpMetric(bw, delay);
          const ex = best.get(rs);
          if (!ex || (m < ex.metric && !ex.origin)) best.set(rs, { bw, delay, metric: m, hops: [{ ip: f.a.addr, ifname: n.f.i.name }], ext: cv.ext, tag: cv.tag });
        }
      }
    }
    // topology table: every neighbour that advertises the prefix (split horizon applied)
    for (const [s, v] of best) {
      if (v.origin) { s.topo.set(key(net0, len0), { net: net0, len: len0, fd: v.metric, origin: true, kind: v.kind, ifname: v.onlyIf || null, paths: [] }); continue; }
      const cands = [];
      for (const f of s.ifs) {
        if (f.passive) continue;
        for (const n of f.nbrs) {
          const N = n.s;
          const eN = best.get(N);
          if (!eN || !advertises(N, eN, n.f, net0, len0)) continue;
          if (!eN.origin && eN.hops.some((h) => h.ifname === n.f.i.name)) continue; // split horizon
          if (!accepts(s, f, net0, len0)) continue;
          const bw = Math.min(eN.bw, ifBw(f.i));
          const delay = eN.delay + ifDelay(f.i);
          cands.push({ ip: n.ip, ifname: f.i.name, metric: eigrpMetric(bw, delay), rd: eN.metric, bw, delay });
        }
      }
      if (!cands.length) continue;
      const fd = Math.min(...cands.map((c) => c.metric));
      const variance = s.e.variance || 1;
      const succ = cands.filter((c) => c.metric === fd);
      const install = cands.filter((c) => c.metric <= fd * variance && (c.metric === fd || c.rd < fd));
      const fs = cands.filter((c) => c.metric !== fd && c.rd < fd);
      const b0 = succ[0];
      s.topo.set(key(net0, len0), { net: net0, len: len0, fd, paths: cands.sort((a, b) => a.metric - b.metric), succ: succ.length, fs: fs.length });
      const code = v.ext ? (len0 === 0 ? 'D*EX' : 'D EX') : len0 === 0 ? 'D*' : 'D';
      push(s, { net: net0, len: len0, code, ad: v.ext ? s.e.distanceExt ?? 170 : s.e.distance ?? 90, metric: fd, nh: install.map((c) => ({ ip: c.ip, ifname: c.ifname, metric: c.metric, rd: c.rd })), as: s.as, bw: b0.bw, delay: b0.delay, tag: v.tag ?? null });
    }
  }
  for (const s of inst) {
    for (const r of discards.get(s.d.id) || []) if (r.as === s.as && r.vrf === s.vrf) push(s, r);
    s.e.rt.inst = s;
  }
  return { perDev, inst };
}

// =====================================================================
// RIP
// =====================================================================
export function computeRip(net, prev) {
  const inst = [];
  for (const d of net.devices.values()) {
    if (d.cfg.rip) { if (!d.cfg.rip.rt) d.cfg.rip.rt = {}; d.cfg.rip.rt.inst = null; }
    if (!routingEnabled(d) || !d.cfg.rip || d.cfg.rip.shutdown) continue;
    const r = d.cfg.rip;
    const ifs = [];
    for (const i of l3Ifaces(d)) {
      if (vrfOf(i) !== '') continue;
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
      for (const ep of segPeers(net, s.d, f.i, prev)) { // [labs-a]
        const o = byIf.get(`${ep.dev.id}|${ep.iface.name}`);
        if (!o || !accepts(o.s, sends(s))) continue;
        f.nbrs.push(o);
      }
    }
  }
  // information sources: the routers whose updates arrive on an interface (a passive interface
  // still receives and processes updates; it only stops sending)
  for (const s of inst) for (const f of s.ifs) f.srcs = [];
  for (const s of inst) for (const f of s.ifs) for (const o of f.nbrs) o.f.srcs.push(f.a.addr);
  const origins = [];
  for (const s of inst) {
    for (const f of s.ifs) origins.push({ net: networkOf(f.a.addr, f.a.prefix), len: f.a.prefix, s, metric: 0 });
    const rib = prevRib(prev, s.d);
    for (const rd of s.r.redistribute || []) {
      for (const { r, set } of redistCandidates(s.d, rib, rd)) {
        const m = set.metric ?? rd.metric ?? s.r.defaultMetric ?? (rd.source === 'static' || rd.source === 'connected' ? 1 : null);
        if (m == null || (r.net === 0 && r.len === 0)) continue;
        origins.push({ net: r.net, len: r.len, s, metric: m });
      }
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
  // [labs-a] RIPv2 auto-summary: a subnet sent out an interface in another major network
  // leaves as its classful network; those summaries are propagated in a second pass.
  const majorOf = (x) => networkOf(x, classfulPrefix(x));
  const summaryOut = (s, f, n, l) => s.r.version === 2 && s.r.autoSummary && l > classfulPrefix(n) && majorOf(n) !== majorOf(f.a.addr);
  const seeds = new Map();
  const runGroup = (net0, len0, list, seeded) => {
    const best = new Map();
    const done = new Set();
    for (const o of list) if (!best.has(o.s) || best.get(o.s).metric > o.metric) best.set(o.s, { metric: o.metric, hops: [], origin: true });
    for (const x of seeded) {
      const ex = best.get(x.s);
      if (ex?.origin) continue;
      if (!ex || x.metric < ex.metric) best.set(x.s, { metric: x.metric, hops: [x.hop] });
      else if (x.metric === ex.metric && !ex.hops.some((h) => h.ip === x.hop.ip)) ex.hops.push(x.hop);
    }
    for (;;) {
      let cur = null;
      for (const [s, v] of best) if (!done.has(s) && (!cur || v.metric < best.get(cur).metric)) cur = s;
      if (!cur) break;
      done.add(cur);
      const cv = best.get(cur);
      for (const f of cur.ifs) {
        if (f.passive || !distPermits(cur.d, cur.r.distOut, net0, len0, f.i.name)) continue;
        if (cv.hops.some((h) => h.ifname === f.i.name)) continue; // [labs-a] split horizon
        const sum = summaryOut(cur, f, net0, len0);
        for (const o of f.nbrs) {
          if (!distPermits(o.s.d, o.s.r.distIn, net0, len0, o.f.i.name)) continue;
          const m = cv.metric + 1 + (o.f.i.ripOffset || 0);
          if (m > 15) continue;
          const hop = { ip: f.a.addr, ifname: o.f.i.name, ripV: sends(cur) }; // ripV: version of the update (a v2 update carries the mask, RFC 2453 4.3)
          if (sum) {
            const k = `${majorOf(net0)}/${classfulPrefix(net0)}`;
            if (!seeds.has(k)) seeds.set(k, { net: majorOf(net0), len: classfulPrefix(net0), list: [] });
            seeds.get(k).list.push({ s: o.s, metric: m, hop });
            continue;
          }
          const ex = best.get(o.s);
          if (!ex || (m < ex.metric && !ex.origin)) best.set(o.s, { metric: m, hops: [hop] });
          else if (m === ex.metric && !ex.origin && !ex.hops.some((h) => h.ip === hop.ip)) ex.hops.push(hop);
        }
      }
    }
    return best;
  };
  const results = new Map();
  for (const [k, list] of groups) results.set(k, { net0: list[0].net, len0: list[0].len, best: runGroup(list[0].net, list[0].len, list, []) });
  for (const [k, sd] of seeds) results.set(k, { net0: sd.net, len0: sd.len, best: runGroup(sd.net, sd.len, groups.get(k) || [], sd.list) });
  for (const { net0, len0, best } of results.values()) {
    for (const [s, v] of best) {
      if (v.origin) continue;
      let len = len0;
      if (s.r.version !== 2 && len > 0 && !v.hops.every((h) => h.ripV === 2)) { // a v1 update has no mask: the receiver guesses it
        const own = s.ifs.find((f) => networkOf(f.a.addr, classfulPrefix(f.a.addr)) === networkOf(net0, classfulPrefix(net0)));
        len = own ? own.a.prefix : classfulPrefix(net0);
      }
      const m = perDev.get(s.d.id) || new Map([['', []]]);
      m.get('').push({ net: networkOf(net0, len), len, code: len === 0 ? 'R*' : 'R', ad: s.r.distance ?? 120, metric: v.metric, nh: v.hops.map(({ ripV, ...h }) => h) });
      perDev.set(s.d.id, m);
    }
  }
  for (const s of inst) s.r.rt.inst = s;
  return { perDev, inst };
}

// =====================================================================
// BGP
// =====================================================================
const ORIGIN_RANK = { i: 0, e: 1, '?': 2 };

export function computeBgp(net, prev) {
  const inst = [];
  for (const d of net.devices.values()) {
    if (d.cfg.bgp) { if (!d.cfg.bgp.rt) d.cfg.bgp.rt = {}; d.cfg.bgp.rt.inst = null; }
    if (!routingEnabled(d) || !d.cfg.bgp) continue;
    const b = d.cfg.bgp;
    b.rt.rid = b.routerId ?? chooseRid(d, null);
    inst.push({ d, b, asn: b.asn, sessions: [], rib: new Map(), best: new Map() });
  }
  const byDev = new Map(inst.map((s) => [s.d.id, s]));
  const igp = (s) => prevRib(prev, s.d).filter((r) => r.code !== 'B');
  // source address of the TCP connection this side opens toward its neighbor
  const srcOf = (s, n, ip) => (n.updateSource ? addrOf(s.d, s.d.iface(n.updateSource))?.addr ?? null : srcToward(s.d, ip, igp(s)));
  // eBGP without ebgp-multihop sends with TTL 1: the neighbor must be on a connected subnet
  const hopOk = (s, n, ip) => s.asn === n.remoteAs || n.multihop || l3Ifaces(s.d).some((i) => { const a = addrOf(s.d, i); return a && endpointUp(i) && inSubnet(ip, a.addr, a.prefix); });
  for (const s of inst) for (const n of Object.values(s.b.neighbors)) n.rt = { state: 'Active', pfx: 0, sent: 0 };
  for (const s of inst) {
    for (const [ipS, n] of Object.entries(s.b.neighbors)) {
      const ip = Number(ipS);
      if (n.shutdown) { n.rt.state = 'Idle (Admin)'; continue; }
      let peerDev = null;
      for (const d of net.devices.values()) if (ownsIp(d, ip, '')) peerDev = d;
      const ps = peerDev && byDev.get(peerDev.id);
      if (!ps) continue;
      // One TCP connection carries the session and either end may open it. Our open (from src)
      // is accepted when the peer lists src as a neighbor; the peer's open is accepted when it
      // comes from the address we list (ip). The session's local address is then the address
      // the peer has configured for us, whichever side opened it.
      const src = srcOf(s, n, ip);
      let local = null;
      let back = null;
      if (src != null && ps.b.neighbors[src] && !ps.b.neighbors[src].shutdown) { local = src; back = ps.b.neighbors[src]; }
      else {
        for (const [mS, m] of Object.entries(ps.b.neighbors)) {
          const mip = Number(mS);
          if (m.shutdown || !ownsIp(s.d, mip, '')) continue;
          if (srcOf(ps, m, mip) === ip) { local = mip; back = m; break; }
        }
      }
      if (!back) continue; // peer shut down or no matching address: keeps trying (Active)
      if (!lookup(s.d, ip, igp(s)) || !lookup(ps.d, local, igp(ps))) continue;
      if (!hopOk(s, n, ip) || !hopOk(ps, back, local)) continue;
      // TCP MD5 signature (RFC 2385): a missing or different password drops the segments, so
      // the TCP connection never opens and the neighbor stays Active
      if ((n.password ?? '') !== (back.password ?? '')) continue;
      if (n.remoteAs !== ps.asn || back.remoteAs !== s.asn) { n.rt.state = 'Idle'; continue; }
      const ebgp = s.asn !== ps.asn;
      n.rt.state = 'Established';
      n.rt.peerRid = ps.b.rt.rid;
      s.sessions.push({ ip, n, peer: ps, src: local, ebgp });
    }
  }
  const valid = (s, p) => p.local || !!lookup(s.d, p.nh, igp(s));
  const igpCost = (s, p) => (p.local ? 0 : lookup(s.d, p.nh, igp(s))?.metric ?? 0);
  const better = (s, a, b) =>
    (b.weight || 0) - (a.weight || 0) ||
    (b.lp ?? 100) - (a.lp ?? 100) ||
    (b.local ? 1 : 0) - (a.local ? 1 : 0) ||
    a.path.length - b.path.length ||
    ORIGIN_RANK[a.origin] - ORIGIN_RANK[b.origin] ||
    (a.path[0] === b.path[0] ? (a.med ?? 0) - (b.med ?? 0) : 0) ||
    (b.ebgp ? 1 : 0) - (a.ebgp ? 1 : 0) ||
    igpCost(s, a) - igpCost(s, b) ||
    (a.peerRid ?? 0) - (b.peerRid ?? 0) ||
    (a.from ?? 0) - (b.from ?? 0);
  const choose = (s) => {
    s.best = new Map();
    for (const [k, paths] of s.rib) {
      const ok = paths.filter((p) => valid(s, p));
      ok.sort((a, b) => better(s, a, b));
      if (ok.length) s.best.set(k, ok[0]);
    }
    // aggregates
    for (const ag of s.b.aggregates || []) {
      const k = key(ag.net, ag.len);
      const comps = [...s.best.values()].filter((p) => p.len > ag.len && inSubnet(p.net, ag.net, ag.len));
      for (const c of comps) c.suppressed = !!ag.summaryOnly;
      if (!comps.length) { if (s.rib.get(k)?.some((p) => p.aggregate)) s.rib.set(k, s.rib.get(k).filter((p) => !p.aggregate)); continue; }
      const path = ag.asSet ? [...new Set(comps.flatMap((c) => c.path))] : [];
      const ap = { net: ag.net, len: ag.len, path, nh: 0, origin: 'i', local: true, weight: 32768, aggregate: true, atomic: !ag.asSet };
      s.rib.set(k, [...(s.rib.get(k) || []).filter((p) => !p.aggregate), ap]);
      const cur = s.best.get(k);
      if (!cur || cur.aggregate || better(s, ap, cur) < 0) s.best.set(k, ap);
    }
  };
  const localPaths = (s) => {
    const m = new Map();
    const rib = igp(s);
    for (const nw of s.b.networks) {
      const r = rib.find((x) => x.net === nw.net && x.len === nw.len && x.code !== 'L');
      if (!r) continue;
      let p = { net: nw.net, len: nw.len, path: [], nh: 0, origin: 'i', local: true, weight: 32768, med: r.metric || 0 };
      if (nw.routeMap) { const set = routeMapEval(s.d, nw.routeMap, r); if (!set) continue; p = applySet(p, set, s); }
      m.set(key(nw.net, nw.len), [p]);
    }
    for (const rd of s.b.redistribute || []) {
      for (const { r, set } of redistCandidates(s.d, rib, rd)) {
        const k = key(r.net, r.len);
        if (m.has(k)) continue;
        m.set(k, [applySet({ net: r.net, len: r.len, path: [], nh: 0, origin: '?', local: true, weight: 32768, med: r.metric || 0 }, set, s)]);
      }
    }
    return m;
  };
  for (const s of inst) s.rib = localPaths(s);
  for (let it = 0; it < 16; it++) {
    for (const s of inst) choose(s);
    const incoming = new Map(inst.map((s) => [s, new Map()]));
    for (const s of inst) {
      for (const ss of s.sessions) {
        const ps = ss.peer;
        const back = ps.sessions.find((x) => x.peer === s);
        if (!back) continue;
        const out = [];
        if (ss.n.defaultOriginate) out.push({ net: 0, len: 0, path: [], nh: 0, origin: 'i', local: true, weight: 32768 });
        for (const p of s.best.values()) out.push(p);
        let sent = 0;
        for (const p of out) {
          if (p.suppressed) continue;
          if (p.fromPeer === ps) continue;
          if (!ss.ebgp && !p.local && !p.ebgp) {
            // iBGP-learned: only a route reflector passes it on
            if (!s.b.rrClients?.size && !Object.values(s.b.neighbors).some((x) => x.rrClient)) continue;
            if (!p.fromClient && !ss.n.rrClient) continue;
          }
          if (!distPermits(s.d, ss.n.distOut ? [ss.n.distOut] : [], p.net, p.len) || (ss.n.prefixOut && prefixListResult(s.d, ss.n.prefixOut, p.net, p.len) !== 'permit')) continue;
          let q = { ...p };
          if (ss.n.routeMapOut) {
            const set = routeMapEval(s.d, ss.n.routeMapOut, { net: p.net, len: p.len, tag: p.tag, metric: p.med });
            if (!set) continue;
            q = applySet(q, set, s, true);
          }
          const path = ss.ebgp ? [s.asn, ...(q.prepend || []), ...p.path] : [...(q.prepend || []), ...p.path];
          if (ss.ebgp && path.includes(ps.asn) && !back.n.allowasIn) continue;
          const nh = ss.ebgp || p.local || ss.n.nextHopSelf ? ss.src : p.nh;
          const med = ss.ebgp ? (q.medSet ? q.med : p.local ? p.med ?? 0 : undefined) : q.med;
          let r = { net: p.net, len: p.len, path, nh, origin: p.origin, ebgp: ss.ebgp, from: ss.src, fromPeer: s, peerRid: s.b.rt.rid, weight: back.n.weight ?? 0, lp: ss.ebgp ? ps.b.defaultLp ?? 100 : q.lp ?? p.lp ?? 100, med, community: ss.n.sendCommunity ? q.community || [] : [], fromClient: !!back.n.rrClient, atomic: p.atomic };
          // inbound policy at the receiver
          if (back.n.distIn && !distPermits(ps.d, [back.n.distIn], r.net, r.len)) continue;
          if (back.n.prefixIn && prefixListResult(ps.d, back.n.prefixIn, r.net, r.len) !== 'permit') continue;
          if (back.n.routeMapIn) {
            const set = routeMapEval(ps.d, back.n.routeMapIn, { net: r.net, len: r.len, metric: r.med });
            if (!set) continue;
            r = applySet(r, set, ps);
          }
          const m = incoming.get(ps);
          const k = key(r.net, r.len);
          if (!m.has(k)) m.set(k, []);
          m.get(k).push(r);
          sent++;
        }
        ss.n.rt.sent = sent;
      }
    }
    let changed = false;
    for (const s of inst) {
      const next = localPaths(s);
      for (const [k, v] of s.rib) for (const p of v) if (p.aggregate) next.set(k, [...(next.get(k) || []), p]);
      for (const [k, v] of incoming.get(s)) next.set(k, [...(next.get(k) || []), ...v]);
      const sig = (m) => JSON.stringify([...m].map(([k, v]) => [k, v.map((p) => ({ ...p, fromPeer: p.fromPeer?.d.id }))]));
      if (sig(next) !== sig(s.rib)) changed = true;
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
      const ss = s.sessions.find((x) => x.ip === p.from || x.peer === p.fromPeer);
      if (ss) ss.n.rt.pfx++;
      const res = resolveNh(s.d, p.nh, igp(s));
      if (!res) { p.ribFailure = true; continue; }
      arr.push({ net: p.net, len: p.len, code: 'B', ad: p.ebgp ? s.b.distance?.ext ?? 20 : s.b.distance?.int ?? 200, metric: p.med ?? 0, nh: [{ ip: p.nh, ifname: res.ifname, recursive: true }] });
    }
    for (const ag of s.b.aggregates || []) if (s.best.get(key(ag.net, ag.len))?.aggregate) arr.push({ net: ag.net, len: ag.len, code: 'B', ad: 200, metric: 0, nh: [{ ifname: 'Null0' }], discard: true });
    perDev.set(s.d.id, new Map([['', arr]]));
    s.b.rt.inst = s;
  }
  return { perDev, inst };
}

function applySet(p, set, s, outbound = false) {
  const q = { ...p };
  if (set.localPref != null) { q.lp = set.localPref; q.lpSet = true; }
  if (set.weight != null && !outbound) q.weight = set.weight;
  if (set.metric != null) { q.med = set.metric; q.medSet = true; }
  if (set.prepend?.length) q.prepend = [...(q.prepend || []), ...set.prepend];
  if (set.community) q.community = set.communityAdditive ? [...new Set([...(q.community || []), ...set.community])] : [...set.community];
  if (set.origin) q.origin = set.origin === 'igp' ? 'i' : set.origin === 'egp' ? 'e' : '?';
  if (set.nextHop?.length && !outbound) q.nh = set.nextHop[0];
  if (set.tag != null) q.tag = set.tag;
  void s;
  return q;
}

function srcToward(d, ip, rib) {
  const r = lookup(d, ip, rib);
  if (!r) return null;
  const ifn = r.code === 'C' ? r.nh[0].ifname : resolveNh(d, ip, rib)?.ifname;
  const i = ifn && d.iface(ifn);
  return i ? addrOf(d, i)?.addr ?? null : null;
}

// =====================================================================
// First-hop redundancy: HSRP, VRRP, GLBP
// =====================================================================
function effectivePrio(d, base, tracks) {
  let p = base;
  for (const t of tracks || []) {
    if (t.if) { const ti = d.iface(t.if); if (!ti || !endpointUp(ti)) p -= t.dec ?? 10; }
    else if (t.obj != null && d.rt.track?.[t.obj] === false) p -= t.dec ?? 10;
  }
  return p;
}

export function computeFhrp(net) {
  if (!net.state.fhrp) net.state.fhrp = {};
  const groups = new Map();
  const add = (proto, k, m) => { const kk = `${proto}|${k}`; if (!groups.has(kk)) groups.set(kk, { proto, members: [] }); groups.get(kk).members.push(m); };
  for (const d of net.devices.values()) {
    if (d.isHost) continue;
    for (const i of l3Ifaces(d)) {
      i.rt.hsrp = {};
      i.rt.vrrp = {};
      i.rt.glbp = {};
      if (!endpointUp(i) || !addrOf(d, i)) continue;
      const ip = addrOf(d, i).addr;
      for (const [gS, g] of Object.entries(i.standby || {})) {
        if (g.ip == null) continue;
        // version 1 and version 2 hellos are not understood by each other (FHRP guide): separate groups
        add('hsrp', `${gS}|${g.ip}|v${i.standbyVersion === 2 ? 2 : 1}`, { d, i, g, ip, group: Number(gS), vip: g.ip, prio: effectivePrio(d, g.priority ?? 100, g.track), preempt: !!g.preempt });
      }
      for (const [gS, g] of Object.entries(i.vrrp || {})) {
        if (g.ip == null) continue;
        const owner = g.ip === ip;
        add('vrrp', `${gS}|${g.ip}`, { d, i, g, ip, group: Number(gS), vip: g.ip, prio: owner ? 255 : effectivePrio(d, g.priority ?? 100, g.track), preempt: g.preempt !== false, owner });
      }
      for (const [gS, g] of Object.entries(i.glbp || {})) {
        if (g.ip == null) continue;
        add('glbp', `${gS}|${g.ip}`, { d, i, g, ip, group: Number(gS), vip: g.ip, prio: effectivePrio(d, g.priority ?? 100, g.track), preempt: !!g.preempt, weight: g.weight ?? 100 });
      }
    }
  }
  for (const [k, { proto, members }] of groups) {
    // members that can hear each other form one group; isolated ones become active on their own
    members.sort((a, b) => b.prio - a.prio || b.ip - a.ip);
    const prevKey = net.state.fhrp[k];
    let active = members[0];
    const prevM = members.find((m) => `${m.d.id}|${m.i.name}` === prevKey);
    if (prevM && prevM !== active && !(active.preempt && active.prio > prevM.prio)) active = prevM;
    net.state.fhrp[k] = `${active.d.id}|${active.i.name}`;
    const standby = members.find((m) => m !== active) || null;
    const avfs = proto === 'glbp' ? members.slice(0, 4) : [];
    for (const m of members) {
      const hears = m === active || floodFrom(net, m.d, m.i).some((e) => e.iface === active.i);
      const isActive = m === active || !hears;
      if (proto === 'hsrp') {
        const v2 = m.i.standbyVersion === 2;
        const vmac = v2 ? `0000.0c9f.f${m.group.toString(16).padStart(3, '0')}` : `0000.0c07.ac${m.group.toString(16).padStart(2, '0')}`;
        m.i.rt.hsrp[m.group] = { state: isActive ? 'Active' : m === standby ? 'Standby' : 'Listen', prio: m.prio, vip: m.vip, active: isActive ? 'local' : active.ip, standby: m === standby ? 'local' : standby && hears ? standby.ip : 'unknown', vmac, preempt: m.preempt };
      } else if (proto === 'vrrp') {
        const vmac = `0000.5e00.01${m.group.toString(16).padStart(2, '0')}`;
        m.i.rt.vrrp[m.group] = { state: isActive ? 'Master' : 'Backup', prio: m.prio, vip: m.vip, master: isActive ? 'local' : active.ip, vmac, preempt: m.preempt, owner: m.owner };
      } else {
        const idx = avfs.indexOf(m);
        const vmac = idx >= 0 ? `0007.b400.${m.group.toString(16).padStart(2, '0')}${(idx + 1).toString(16).padStart(2, '0')}` : null;
        m.i.rt.glbp[m.group] = { state: isActive ? 'Active' : m === standby ? 'Standby' : 'Listen', prio: m.prio, vip: m.vip, avg: isActive ? 'local' : active.ip, avf: idx >= 0 ? idx + 1 : null, vmac, forwarders: avfs.filter((x) => hears || x === m).map((x, n) => ({ ip: x.ip, dev: x.d.id, ifname: x.i.name, vmac: `0007.b400.${m.group.toString(16).padStart(2, '0')}${(n + 1).toString(16).padStart(2, '0')}` })), lb: m.g.lb || 'round-robin', preempt: m.preempt };
      }
    }
  }
}

// Who answers ARP for ip on interface i (FHRP aware). requester: MAC asking.
export function fhrpAnswer(i, ip, requester) {
  for (const h of Object.values(i.rt.hsrp || {})) if (h.vip === ip && h.state === 'Active') return { vmac: h.vmac };
  for (const h of Object.values(i.rt.vrrp || {})) if (h.vip === ip && h.state === 'Master') return { vmac: h.vmac };
  for (const h of Object.values(i.rt.glbp || {})) {
    if (h.vip !== ip || h.state !== 'Active' || !h.forwarders.length) continue;
    // AVG hands out forwarder MACs: round-robin by requester
    let n = 0;
    for (const c of String(requester || '')) n = (n * 31 + c.charCodeAt(0)) >>> 0;
    const f = h.forwarders[n % h.forwarders.length];
    return { vmac: f.vmac, dev: f.dev, ifname: f.ifname };
  }
  return null;
}

export function ownsVmac(i, mac) {
  if (i.mac === mac) return true;
  for (const h of Object.values(i.rt.hsrp || {})) if (h.state === 'Active' && h.vmac === mac) return true;
  for (const h of Object.values(i.rt.vrrp || {})) if (h.state === 'Master' && h.vmac === mac) return true;
  for (const h of Object.values(i.rt.glbp || {})) if (h.vmac === mac) return true;
  return false;
}

// back-compat name used by older code
export const computeHsrp = computeFhrp;

// =====================================================================
// main
// =====================================================================
// One pass of every routing protocol over the RIBs of the previous pass (redistribution,
// static next hops, BGP next hops and tunnel transport read them): each device's new RIBs.
function l3Pass(net, devs, base, prev) {
  net.rt.l3prev = prev; // [ipsec] tunnel underlay reachability while converging
  const ospf = computeOspf(net, prev);
  const eigrp = computeEigrp(net, prev);
  const rip = computeRip(net, prev);
  const bgp = computeBgp(net, prev);
  const next = new Map();
  for (const d of devs) {
    const m = new Map();
    for (const t of tables(d)) {
      const b = base.get(d.id).get(t);
      if (!routingEnabled(d)) {
        const rib = [...b];
        if (t === '' && d.cfg.defaultGateway != null) rib.push({ net: 0, len: 0, code: 'S*', ad: 1, metric: 0, nh: [{ ip: d.cfg.defaultGateway }], gw: true });
        else rib.push(...dhcpDefaults(d, t)); // [wifi] no ip routing: the DHCP router is the default gateway
        m.set(t, selectRib(rib));
        continue;
      }
      const dyn = [ospf, eigrp, rip, bgp].flatMap((r) => r.perDev.get(d.id)?.get(t) || []);
      const withDyn = selectRib([...b, ...dyn]);
      // two passes so a static route may resolve through another static route
      const st0 = staticCandidates(d, withDyn, t);
      const st = staticCandidates(d, selectRib([...b, ...dyn, ...st0]), t);
      m.set(t, selectRib([...b, ...dyn, ...st]));
    }
    next.set(d.id, m);
  }
  return { next, results: { ospf, eigrp, rip, bgp } };
}

const ribSig = (m) => JSON.stringify([...m]);
const SYNC_PASSES = 6;
const SEQ_ROUNDS = 12;
const cmpStr = (a, b) => (a < b ? -1 : a > b ? 1 : 0);

// Convergence. First every router recomputes at once from the previous pass. A network
// without feedback between protocols settles in a few passes; its result is the same
// whatever order the updates would arrive in.
// Mutual redistribution at two points can have more than one stable state (which border
// router keeps the route from its own protocol depends on who learns it first). Recomputing
// all routers at once then flips both border routers together every pass (D EX <-> O E2) and
// never settles, which real routers do not do: their updates are processed one after the
// other. In that case the routers are recomputed again from the start one at a time in a
// fixed order (hostname, then id), each seeing the latest RIBs of the others, until a full
// round changes nothing.
// Some networks have no stable state at all (a GRE tunnel whose destination is learned
// through the tunnel itself, a BGP peer address learned over that BGP session): real routers
// flap there too. Then the result is the snapshot after SYNC_PASSES synchronous passes, as
// before, and the routers still changing are reported as flapping.
// devs: [{ id, hostname }], start: Map id -> RIBs, step(ribs) -> { next: Map id -> RIBs, results }
export function converge(devs, start, step) {
  const sigs = (ribs) => new Map(devs.map((d) => [d.id, ribSig(ribs.get(d.id))]));
  const sameAs = (a, b) => devs.every((d) => a.get(d.id) === b.get(d.id));
  let pass = null;
  let passes = 0;
  // 1) synchronous passes
  const hist = [sigs(start)];
  const states = [start];
  let snapIn = null; // input of the last synchronous pass (for the snapshot of a flapping network)
  for (let it = 0; it < SYNC_PASSES; it++) {
    snapIn = states[it];
    pass = step(snapIn);
    passes++;
    const s = sigs(pass.next);
    if (it > 0 && sameAs(s, hist[it])) return { ribs: pass.next, results: pass.results, mode: 'sync', passes, converged: true, flapping: [] };
    // back to the state of two passes ago: a deterministic pass repeats that 2-cycle forever,
    // so the state the remaining passes would end on is known already
    if (it > 0 && sameAs(s, hist[it - 1])) { snapIn = (SYNC_PASSES - it) % 2 ? states[it] : states[it - 1]; break; }
    hist.push(s);
    states.push(pass.next);
  }
  // 2) one router at a time (asynchronous updates in a fixed order)
  const order = [...devs].sort((a, b) => cmpStr(String(a.hostname ?? ''), String(b.hostname ?? '')) || cmpStr(String(a.id), String(b.id)));
  let ribs = start;
  let cur = hist[0];
  let converged = false;
  let flapping = [];
  const seen = new Set();
  pass = null;
  for (let round = 0; round < SEQ_ROUNDS; round++) {
    const changed = [];
    for (const d of order) {
      if (!pass) { pass = step(ribs); passes++; }
      const m = pass.next.get(d.id);
      const s = ribSig(m);
      if (s === cur.get(d.id)) continue;
      ribs = new Map(ribs).set(d.id, m);
      cur = new Map(cur).set(d.id, s);
      pass = null; // the others now see this router's new RIB
      changed.push(d.id);
    }
    if (!changed.length) { converged = true; break; }
    flapping = changed;
    const all = devs.map((d) => cur.get(d.id)).join('\n');
    if (seen.has(all)) break; // a round ended where an earlier one did: it cycles
    seen.add(all);
  }
  if (converged) {
    if (!pass) { pass = step(ribs); passes++; }
    return { ribs: pass.next, results: pass.results, mode: 'sequential', passes, converged, flapping: [] };
  }
  pass = step(snapIn);
  passes++;
  return { ribs: pass.next, results: pass.results, mode: 'flapping', passes, converged, flapping };
}

export function computeL3(net) {
  const devs = [...net.devices.values()].filter((d) => !d.isHost);
  const base = new Map();
  for (const d of devs) {
    const m = new Map();
    for (const t of tables(d)) m.set(t, connectedRoutes(d, t));
    base.set(d.id, m);
  }
  const start = new Map();
  for (const d of devs) {
    const m = new Map();
    for (const t of tables(d)) m.set(t, selectRib([...base.get(d.id).get(t), ...staticCandidates(d, base.get(d.id).get(t), t)]));
    start.set(d.id, m);
  }
  const c = converge(devs, start, (ribs) => l3Pass(net, devs, base, ribs));
  const prev = c.ribs;
  const results = c.results;
  net.rt.l3conv = { mode: c.mode, passes: c.passes, converged: c.converged, flapping: c.flapping };
  net.rt.l3prev = null; // [ipsec]
  for (const d of devs) {
    const m = prev.get(d.id);
    for (const [, rib] of m) {
      for (const r of rib) {
        for (const h of r.nh) {
          if (h.ip == null) continue;
          const res = resolveNh(d, h.ip, rib.filter((x) => x !== r));
          if (!h.ifname) h.ifname = res?.ifname;
          // directly connected hop the packet is handed to (differs from h.ip for recursive routes)
          if (res && res.ip !== h.ip) h.l2 = res.ip;
        }
      }
    }
    d.rt.ribs = m;
    d.rt.rib = m.get('') || [];
  }
  net.rt.protocols = results;
  computeFhrp(net);
}

export function maskStr(len) { return fmtIPv4(prefixToMask(len)); }
export { listPermits };
