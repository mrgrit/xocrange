// Multiple Spanning Tree (802.1s), simplified.
//
// Model
//  - A region is the set of MST switches sharing name, revision and VLAN-to-instance map.
//    Connected switches of one region form a "region block".
//  - CIST (instance 0): each region block acts as one virtual bridge. A spanning tree is
//    built over the blocks using only boundary links (external cost). Inside each block
//    the IST is rooted at the CIST root (root block) or at the regional root, i.e. the
//    switch that owns the block's root port towards the CIST root.
//  - MSTIs (instance >= 1) are solved independently inside each region block on the
//    internal links. Boundary ports simply follow their CIST role (shown as Mstr when
//    that role is Root).
//  - Links to non-MST switches (PVST) are not modelled as a boundary: such ports are
//    designated/forwarding on the MST side. Mixed PVST/MST loops are therefore not broken.
//  - Port costs use the 802.1s long method (20,000,000 / Mbps) unless set explicitly.
//  - Every instance runs over all L2 links regardless of the trunk allowed list, as real
//    MST does; the resulting role is copied to each VLAN mapped to the instance, so the
//    rest of the engine keeps reading iface.rt.stp[vlan].
import { carries, vlanExists, isPortfast } from './l2.js';

const bidCmp = (a, b) => a.prio - b.prio || (a.mac < b.mac ? -1 : a.mac > b.mac ? 1 : 0);
const tupleCmp = (a, b) => {
  for (let k = 0; k < a.length; k++) {
    const x = a[k], y = b[k];
    const c = typeof x === 'object' ? bidCmp(x, y) : x < y ? -1 : x > y ? 1 : 0;
    if (c) return c;
  }
  return 0;
};

const DEFAULT_MST = { name: '', revision: 0, map: new Map(), prio: {} };

export function mstCfg(d) {
  return d.cfg.l2sec?.mst || DEFAULT_MST;
}

export function instOf(d, v) {
  return mstCfg(d).map.get(v) ?? 0;
}

export function mstInstances(d) {
  return [...new Set([0, ...mstCfg(d).map.values()])].sort((a, b) => a - b);
}

export function regionKey(d) {
  const m = mstCfg(d);
  const byInst = new Map();
  for (const [v, k] of m.map) { if (!byInst.has(k)) byInst.set(k, []); byInst.get(k).push(v); }
  const map = [...byInst].sort((a, b) => a[0] - b[0]).map(([k, vs]) => `${k}:${vs.sort((a, b) => a - b).join(',')}`).join(';');
  return `${m.name}\u0000${m.revision}\u0000${map}`;
}

export function mstBid(d, k) {
  return { prio: (mstCfg(d).prio[k] ?? 32768) + k, mac: d.baseMac };
}

const MBPS = (name) => (name.startsWith('TenGig') ? 10000 : name.startsWith('Gigabit') ? 1000 : name.startsWith('FastEthernet') ? 100 : 10);

export function mstCost(p, k) {
  const o = p.cfg.l2sec?.mstCost?.[k];
  if (o != null) return o;
  if (p.cfg.stp.cost != null) return p.cfg.stp.cost;
  return Math.round(20000000 / (MBPS(p.members[0].name) * p.members.length));
}

export function mstPortPrio(p, k) {
  return p.cfg.l2sec?.mstPrio?.[k] ?? p.cfg.stp.priority ?? 128;
}

// Generic tree solver.
// nodes: graph nodes; edgesOf(n) -> [{p, pp, peer, dself, dpeer}] (peer null = edge port)
// nodeBid(n) elects the root, bid(dev)/cost(p)/pid(p) break ties as in 802.1D.
function solve(nodes, edgesOf, nodeBid, bid, cost, pid, forced) {
  const out = { root: new Map(), dist: new Map(), rp: new Map(), role: new Map() };
  const seen = new Set();
  for (const s of nodes) {
    if (seen.has(s)) continue;
    const comp = [];
    const q = [s];
    seen.add(s);
    while (q.length) {
      const x = q.shift();
      comp.push(x);
      for (const e of edgesOf(x)) if (e.peer && !seen.has(e.peer)) { seen.add(e.peer); q.push(e.peer); }
    }
    const root = forced && comp.includes(forced) ? forced : comp.reduce((a, b) => (bidCmp(nodeBid(b), nodeBid(a)) < 0 ? b : a));
    const dist = new Map([[root, 0]]);
    const done = new Set();
    for (;;) {
      let cur = null;
      for (const m of comp) if (!done.has(m) && dist.has(m) && (cur == null || dist.get(m) < dist.get(cur))) cur = m;
      if (!cur) break;
      done.add(cur);
      for (const m of comp) {
        if (done.has(m)) continue;
        for (const e of edgesOf(m)) {
          if (e.peer !== cur) continue;
          const c = dist.get(cur) + cost(e.p);
          if (!dist.has(m) || c < dist.get(m)) dist.set(m, c);
        }
      }
    }
    for (const n of comp) {
      out.root.set(n, root);
      out.dist.set(n, dist.get(n) ?? 0);
      let rp = null, rk = null;
      if (n !== root) {
        for (const e of edgesOf(n)) {
          if (!e.peer || !dist.has(e.peer)) continue;
          const k = [dist.get(e.peer) + cost(e.p), bid(e.dpeer), pid(e.pp), pid(e.p)];
          if (!rk || tupleCmp(k, rk) < 0) { rp = e; rk = k; }
        }
      }
      out.rp.set(n, rp);
      for (const e of edgesOf(n)) {
        let role;
        if (e === rp) role = 'Root';
        else if (!e.peer) role = 'Desg';
        else role = tupleCmp([dist.get(n), bid(e.dself), pid(e.p)], [dist.get(e.peer), bid(e.dpeer), pid(e.pp)]) < 0 ? 'Desg' : 'Altn';
        out.role.set(e.p, role);
      }
    }
  }
  return out;
}

// mstSet: switches running "spanning-tree mode mst"; vlans: all VLAN ids in the network.
export function computeMst(net, mstSet, vlans) {
  const sw = [...mstSet];
  const region = new Map(sw.map((d) => [d, regionKey(d)]));
  // all L2 links of every MST switch
  const links = new Map();
  for (const d of sw) {
    const list = [];
    for (const p of d.rt.l2) {
      const pd = p.peer.dev;
      let pp = null;
      if (mstSet.has(pd) && p.peer.isL2) pp = pd.rt.l2.find((x) => x.cfg === p.peer.if) || null;
      list.push({ p, pp, dself: d, dpeer: pp ? pd : null });
    }
    links.set(d, list);
  }
  const internal = (d) => links.get(d).map((e) => ({ ...e, peer: e.dpeer && region.get(e.dpeer) === region.get(d) ? e.dpeer : null, boundary: !!e.dpeer && region.get(e.dpeer) !== region.get(d) }));
  const intEdges = new Map(sw.map((d) => [d, internal(d)]));
  // region blocks: connected same-region switches
  const block = new Map();
  for (const d of sw) {
    if (block.has(d)) continue;
    const b = { members: [] };
    const q = [d];
    block.set(d, b);
    while (q.length) {
      const x = q.shift();
      b.members.push(x);
      for (const e of intEdges.get(x)) if (e.peer && !block.has(e.peer)) { block.set(e.peer, b); q.push(e.peer); }
    }
  }
  const blocks = [...new Set(block.values())];
  const bid0 = (d) => mstBid(d, 0);
  for (const b of blocks) b.best = b.members.reduce((x, y) => (bidCmp(bid0(y), bid0(x)) < 0 ? y : x));
  // CIST over blocks (boundary links only)
  const vEdges = new Map(blocks.map((b) => [b, []]));
  for (const d of sw) for (const e of links.get(d)) if (e.dpeer && block.get(e.dpeer) !== block.get(d)) vEdges.get(block.get(d)).push({ ...e, peer: block.get(e.dpeer) });
  const V = solve(blocks, (b) => vEdges.get(b), (b) => bid0(b.best), bid0, (p) => mstCost(p, 0), (p) => mstPortPrio(p, 0) * 1000 + p.num, null);
  const cist = new Map(); // dev -> {summary, roles Map(p -> role)}
  for (const b of blocks) {
    const rootBlock = V.root.get(b);
    const vrp = V.rp.get(b);
    const regRoot = vrp ? vrp.dself : b.best;
    const I = solve(b.members, (d) => intEdges.get(d), bid0, bid0, (p) => mstCost(p, 0), (p) => mstPortPrio(p, 0) * 1000 + p.num, regRoot);
    const ext = V.dist.get(b) ?? 0;
    for (const d of b.members) {
      const roles = new Map();
      for (const e of intEdges.get(d)) roles.set(e.p, e.boundary ? V.role.get(e.p) || 'Desg' : I.role.get(e.p) || 'Desg');
      let rootPort = I.rp.get(d)?.p || null;
      if (d === regRoot && vrp) { rootPort = vrp.p; roles.set(vrp.p, 'Root'); }
      cist.set(d, {
        root: bid0(rootBlock.best), isRoot: d === rootBlock.best, regionalRoot: bid0(regRoot), isRegionalRoot: d === regRoot,
        extCost: ext, intCost: I.dist.get(d) ?? 0, cost: ext + (I.dist.get(d) ?? 0), rootPort: rootPort ? rootPort.name : null, bid: bid0(d), roles,
      });
    }
  }
  // MSTIs inside each block
  const msti = new Map(); // dev -> Map(k -> {...})
  for (const b of blocks) {
    const insts = mstInstances(b.members[0]).filter((k) => k > 0);
    for (const k of insts) {
      const bk = (d) => mstBid(d, k);
      const S = solve(b.members, (d) => intEdges.get(d), bk, bk, (p) => mstCost(p, k), (p) => mstPortPrio(p, k) * 1000 + p.num, null);
      for (const d of b.members) {
        const roles = new Map();
        for (const e of intEdges.get(d)) {
          if (e.boundary) { const r = cist.get(d).roles.get(e.p); roles.set(e.p, r === 'Root' ? 'Mstr' : r); } else roles.set(e.p, S.role.get(e.p) || 'Desg');
        }
        const rt = S.root.get(d);
        if (!msti.has(d)) msti.set(d, new Map());
        msti.get(d).set(k, { root: bk(rt), isRoot: d === rt, cost: S.dist.get(d) ?? 0, rootPort: S.rp.get(d)?.p?.name || null, bid: bk(d), roles });
      }
    }
  }
  // publish per instance, then per VLAN through the mapping
  for (const d of sw) {
    d.rt.mst = {};
    const per = new Map([[0, cist.get(d)], ...(msti.get(d) || [])]);
    for (const [k, r] of per) {
      d.rt.mst[k] = { root: r.root, isRoot: r.isRoot, cost: r.cost, rootPort: r.rootPort, bid: r.bid, regionalRoot: r.regionalRoot, isRegionalRoot: r.isRegionalRoot, extCost: r.extCost, intCost: r.intCost };
      for (const e of intEdges.get(d)) {
        const role = r.roles.get(e.p) || 'Desg';
        const st = { role, state: role === 'Altn' ? 'BLK' : 'FWD', cost: mstCost(e.p, k), prio: mstPortPrio(e.p, k), num: e.p.num, edge: isPortfast(d, e.p), boundary: e.boundary };
        (e.p.cfg.rt.mst ||= {})[k] = st;
      }
    }
    for (const v of vlans) {
      if (!vlanExists(d, v) || d.cfg.stp.disabled.has(v)) continue;
      const k = per.has(instOf(d, v)) ? instOf(d, v) : 0;
      const r = d.rt.mst[k];
      d.rt.stp[v] = { root: r.root, isRoot: r.isRoot, cost: r.cost, rootPort: r.rootPort, bid: r.bid, mode: 'mst', inst: k, basePrio: r.bid.prio - k, sysId: k };
      for (const p of d.rt.l2) {
        if (!carries(d, p, v)) continue;
        const st = p.cfg.rt.mst?.[k];
        if (!st) continue;
        p.cfg.rt.stp[v] = st;
        for (const m of p.members) m.rt.stp[v] = st;
      }
    }
  }
}

export function mstSwitches(net) {
  const s = new Set();
  for (const d of net.devices.values()) if ((d.type === 'switch' || d.type === 'l3switch') && d.cfg.stp.mode === 'mst') s.add(d);
  return s;
}
