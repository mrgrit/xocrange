// Layer 1/2: link state, EtherChannel, DTP, VTP, per-VLAN spanning tree, frame flooding.

export const isSwitching = (d) => d.type === 'switch' || d.type === 'l3switch';

export function allowedHas(i, v) {
  return i.allowed == null || i.allowed.has(v);
}

export function vlanExists(d, v) {
  const e = d.cfg.vlans.get(v);
  return !!e && !e.suspended && !e.shutdown;
}

// ---------- physical ----------
export function computePhysical(net) {
  for (const d of net.devices.values()) {
    for (const i of d.cfg.interfaces.values()) {
      i.rt = { status: 'down', proto: 'down', stp: {}, bundled: false };
      if (!i.st) i.st = { err: null, secureMacs: [], violations: 0 };
    }
  }
  for (const d of net.devices.values()) {
    for (const i of d.cfg.interfaces.values()) {
      if (i.sub || i.kind === 'svi' || i.kind === 'po') continue;
      if (i.shutdown) { i.rt.status = 'administratively down'; continue; }
      if (i.st.err) { i.rt.status = 'down'; i.rt.err = i.st.err; continue; }
      if (i.kind === 'loopback') { i.rt.status = 'up'; i.rt.proto = 'up'; continue; }
      if (i.kind === 'tunnel') {
        const ok = i.tunnel?.source && i.tunnel?.destination != null;
        i.rt.status = ok ? 'up' : 'up';
        i.rt.proto = ok ? 'up' : 'down';
        continue;
      }
      const link = net.linkOf(d.id, i.name);
      if (!link) continue;
      const p = link.other(d.id, i.name);
      const pd = net.devices.get(p.dev);
      const pi = pd?.iface(p.if);
      if (!pi || pi.shutdown || pi.st?.err) continue;
      i.rt.status = 'up';
      i.rt.proto = 'up';
      i.rt.peer = { dev: p.dev, if: p.if };
      if (i.kind === 'serial') {
        const enc = i.encapsulation || 'hdlc';
        const penc = pi.encapsulation || 'hdlc';
        if (enc !== penc) i.rt.proto = 'down';
        else if (enc === 'ppp' && !pppAuthOk(d, i, pd, pi)) i.rt.proto = 'down';
        const dceSide = link.dce === 'a' ? link.a : link.b;
        i.rt.dce = dceSide.dev === d.id && dceSide.if === i.name;
        if (net.options.strictClockRate) {
          const dceDev = net.devices.get(dceSide.dev);
          if (!dceDev.iface(dceSide.if).clockRate) i.rt.proto = 'down';
        }
      }
    }
  }
  // subinterfaces follow their parent
  for (const d of net.devices.values()) {
    for (const i of d.cfg.interfaces.values()) {
      if (!i.sub) continue;
      const parent = d.iface(i.name.split('.')[0]);
      if (i.shutdown) { i.rt.status = 'administratively down'; continue; }
      if (parent && parent.rt.status === 'administratively down') { i.rt.status = 'administratively down'; continue; }
      if (parent && parent.rt.proto === 'up') { i.rt.status = 'up'; i.rt.proto = 'up'; }
    }
  }
}

function pppAuthOk(d, i, pd, pi) {
  // CHAP/PAP: each side that demands auth must be able to verify the peer.
  const check = (authDev, authIf, peerDev, peerIf) => {
    const a = authIf.ppp?.auth;
    if (!a) return true;
    if (a === 'chap') {
      const u = authDev.cfg.users[peerDev.cfg.hostname];
      const u2 = peerDev.cfg.users[authDev.cfg.hostname];
      return !!u && !!u2 && u.password === u2.password;
    }
    if (a === 'pap') {
      const sent = peerIf.ppp?.papUser;
      const u = sent && authDev.cfg.users[sent.user];
      return !!u && u.password === sent.password;
    }
    return true;
  };
  return check(d, i, pd, pi) && check(pd, pi, d, i);
}

// ---------- EtherChannel ----------
const CH_OK = {
  on: ['on'],
  active: ['active', 'passive'],
  passive: ['active'],
  desirable: ['desirable', 'auto'],
  auto: ['desirable'],
};

export function computeEtherChannel(net) {
  for (const d of net.devices.values()) {
    const groups = new Map();
    for (const i of d.cfg.interfaces.values()) {
      if (i.channel) {
        if (!groups.has(i.channel.group)) groups.set(i.channel.group, []);
        groups.get(i.channel.group).push(i);
      }
    }
    for (const [g, members] of groups) {
      const po = d.ensureIface(`Port-channel${g}`);
      po.rt = { status: 'down', proto: 'down', stp: {}, members: members.map((m) => m.name) };
      if (!po.st) po.st = { err: null, secureMacs: [] };
      let peerKey = null;
      for (const m of members) {
        m.rt.chFlag = 'D';
        if (m.rt.proto !== 'up') continue;
        const p = m.rt.peer;
        const pd = net.devices.get(p.dev);
        const pi = pd.iface(p.if);
        const ok = pi.channel && CH_OK[m.channel.mode]?.includes(pi.channel.mode);
        if (!ok) {
          if (m.channel.mode === 'on') { m.rt.chFlag = 's'; m.rt.proto = 'down'; m.rt.suspended = true; }
          else m.rt.chFlag = 'I';
          continue;
        }
        const key = `${p.dev}#${pi.channel.group}`;
        if (peerKey && peerKey !== key) { m.rt.chFlag = 's'; m.rt.proto = 'down'; m.rt.suspended = true; continue; }
        peerKey = key;
        m.rt.bundled = true;
        m.rt.chFlag = 'P';
      }
      if (members.some((m) => m.rt.bundled) && !po.shutdown) { po.rt.status = 'up'; po.rt.proto = 'up'; }
      else if (po.shutdown) po.rt.status = 'administratively down';
      po.rt.protocol = members[0].channel.mode === 'on' ? '-' : ['active', 'passive'].includes(members[0].channel.mode) ? 'LACP' : 'PAgP';
    }
  }
}

// ---------- logical L2 ports ----------
function portNumber(d, name) {
  const m = /^Port-channel(\d+)/.exec(name);
  if (m) return 64 + Number(m[1]);
  return d.ports.indexOf(name) + 1;
}

export function buildL2Ports(net) {
  for (const d of net.devices.values()) {
    d.rt.l2 = [];
    if (!isSwitching(d)) continue;
    for (const i of d.cfg.interfaces.values()) {
      if (i.kind === 'po') {
        if (!i.switchport && d.type === 'l3switch' && i.switchport === false) continue;
        if (i.rt.proto !== 'up') continue;
        d.rt.l2.push({ name: i.name, cfg: i, members: i.rt.members.map((n) => d.iface(n)).filter((m) => m.rt.bundled), num: portNumber(d, i.name) });
      } else if (i.kind === 'eth' && i.switchport && !i.rt.bundled && !i.rt.suspended) {
        if (i.rt.proto !== 'up') continue;
        d.rt.l2.push({ name: i.name, cfg: i, members: [i], num: portNumber(d, i.name) });
      }
    }
    for (const p of d.rt.l2) p.cfg.rt.l2 = p;
  }
  // peers
  for (const d of net.devices.values()) {
    for (const p of d.rt.l2) {
      const m = p.members[0];
      const pd = net.devices.get(m.rt.peer.dev);
      const pi = pd.iface(m.rt.peer.if);
      let plog = pi;
      if (pi.rt.bundled) plog = pd.iface(`Port-channel${pi.channel.group}`);
      p.peer = { dev: pd, if: plog, phys: pi, isL2: !!plog.rt.l2 || (isSwitching(pd) && plog.switchport && !pi.rt.bundled && pi.rt.proto === 'up') };
    }
  }
}

// ---------- DTP ----------
export function computeDtp(net) {
  for (const d of net.devices.values()) {
    for (const p of d.rt.l2) {
      const c = p.cfg;
      const peerC = p.peer.isL2 ? p.peer.if : null;
      const pm = peerC ? (peerC.nonegotiate && peerC.mode !== 'trunk' ? 'access' : peerC.mode) : 'none';
      let op;
      if (c.mode === 'trunk') op = 'trunk';
      else if (c.mode === 'access') op = 'access';
      else if (c.nonegotiate) op = 'access';
      else if (c.mode === 'dynamic desirable') op = ['trunk', 'dynamic desirable', 'dynamic auto'].includes(pm) && !peerC?.nonegotiate ? 'trunk' : 'access';
      else op = ['trunk', 'dynamic desirable'].includes(pm) && !(peerC?.nonegotiate) ? 'trunk' : 'access';
      p.op = op;
      p.native = c.nativeVlan || 1;
      p.negotiated = c.mode !== 'trunk';
      c.rt.op = op;
    }
  }
}

export function carries(d, p, v) {
  if (!vlanExists(d, v)) return false;
  if (p.op === 'access') return p.cfg.accessVlan === v;
  return allowedHas(p.cfg, v);
}

// ---------- VTP ----------
export function computeVtp(net) {
  const sw = [...net.devices.values()].filter(isSwitching);
  const trunkNbrs = (d) => d.rt.l2.filter((p) => p.op === 'trunk' && p.peer.isL2 && p.peer.if.rt.op === 'trunk').map((p) => p.peer.dev);
  // null-domain switches learn the domain from neighbours
  for (let k = 0; k < sw.length; k++) {
    let changed = false;
    for (const d of sw) {
      if (d.cfg.vtp.domain || d.cfg.vtp.mode === 'transparent' || d.cfg.vtp.mode === 'off') continue;
      const src = trunkNbrs(d).find((n) => n.cfg.vtp.domain && n.cfg.vtp.mode !== 'off');
      if (src) { d.cfg.vtp.domain = src.cfg.vtp.domain; changed = true; }
    }
    if (!changed) break;
  }
  // components over trunks; transparent switches relay but don't take part
  const seen = new Set();
  for (const s of sw) {
    if (seen.has(s)) continue;
    const comp = [];
    const q = [s];
    seen.add(s);
    while (q.length) {
      const d = q.shift();
      comp.push(d);
      for (const n of trunkNbrs(d)) if (!seen.has(n)) { seen.add(n); q.push(n); }
    }
    const domains = new Map();
    for (const d of comp) {
      const v = d.cfg.vtp;
      if (!v.domain || v.mode === 'transparent' || v.mode === 'off') continue;
      const key = `${v.domain}\u0000${v.password || ''}`;
      if (!domains.has(key)) domains.set(key, []);
      domains.get(key).push(d);
    }
    for (const members of domains.values()) {
      const best = members.reduce((a, b) => (b.cfg.vtp.revision > a.cfg.vtp.revision ? b : a));
      for (const d of members) {
        if (d === best || d.cfg.vtp.revision === best.cfg.vtp.revision && sameVlans(d, best)) continue;
        if (d.cfg.vtp.revision > best.cfg.vtp.revision) continue;
        copyVlans(best, d);
        d.cfg.vtp.revision = best.cfg.vtp.revision;
        d.cfg.vtp.updater = best.id;
      }
    }
  }
}

function sameVlans(a, b) {
  const ka = [...a.cfg.vlans.keys()].filter((k) => k > 1 && k < 1002).sort().join(',');
  const kb = [...b.cfg.vlans.keys()].filter((k) => k > 1 && k < 1002).sort().join(',');
  return ka === kb;
}

function copyVlans(from, to) {
  for (const k of [...to.cfg.vlans.keys()]) if (k > 1 && k < 1002) to.cfg.vlans.delete(k);
  for (const [k, v] of from.cfg.vlans) if (k > 1 && k < 1002) to.cfg.vlans.set(k, { ...v });
}

// ---------- STP ----------
function portCost(p, v) {
  const c = p.cfg.stp;
  if (c.vlanCost?.[v] != null) return c.vlanCost[v];
  if (c.cost != null) return c.cost;
  const base = (i) => (i.name.startsWith('Gigabit') ? 4 : i.name.startsWith('TenGig') ? 2 : i.name.startsWith('FastEthernet') ? 19 : 100);
  if (p.cfg.kind === 'po') {
    const n = p.members.length;
    const b = base(p.members[0]);
    if (b === 19) return n >= 3 ? 9 : n === 2 ? 12 : 19;
    if (b === 4) return n >= 3 ? 2 : n === 2 ? 3 : 4;
    return b;
  }
  return base(p.cfg);
}

export function bridgePriority(d, v) {
  return (d.cfg.stp.priority[v] ?? 32768) + v;
}

const bidCmp = (a, b) => a.prio - b.prio || (a.mac < b.mac ? -1 : a.mac > b.mac ? 1 : 0);
const tupleCmp = (a, b) => {
  for (let k = 0; k < a.length; k++) {
    const x = a[k], y = b[k];
    const c = typeof x === 'object' ? bidCmp(x, y) : x < y ? -1 : x > y ? 1 : 0;
    if (c) return c;
  }
  return 0;
};

export function computeStp(net) {
  const vlans = new Set();
  for (const d of net.devices.values()) if (isSwitching(d)) for (const k of d.cfg.vlans.keys()) if (k < 1002 || k > 1005) vlans.add(k);
  for (const d of net.devices.values()) d.rt.stp = {};
  for (const v of vlans) {
    const part = [...net.devices.values()].filter((d) => isSwitching(d) && vlanExists(d, v) && !d.cfg.stp.disabled.has(v));
    const partSet = new Set(part);
    const bid = (d) => ({ prio: bridgePriority(d, v), mac: d.baseMac });
    // edges
    const edges = new Map(); // dev -> [{p, peer, peerPort}]
    for (const d of part) {
      edges.set(d, []);
      for (const p of d.rt.l2) {
        if (!carries(d, p, v)) continue;
        const pd = p.peer.dev;
        if (partSet.has(pd) && p.peer.isL2) {
          const pp = pd.rt.l2.find((x) => x.cfg === p.peer.if);
          if (pp && peerCarries(pd, pp, p, v)) { edges.get(d).push({ p, peer: pd, pp }); continue; }
        }
        edges.get(d).push({ p, peer: null });
      }
    }
    // components
    const comp = new Map();
    for (const d of part) {
      if (comp.has(d)) continue;
      const q = [d];
      const members = [];
      comp.set(d, members);
      while (q.length) {
        const x = q.shift();
        members.push(x);
        for (const e of edges.get(x)) if (e.peer && !comp.has(e.peer)) { comp.set(e.peer, members); q.push(e.peer); }
      }
    }
    for (const members of new Set(comp.values())) {
      const root = members.reduce((a, b) => (bidCmp(bid(b), bid(a)) < 0 ? b : a));
      // Dijkstra on root path cost
      const dist = new Map([[root, 0]]);
      const done = new Set();
      while (done.size < members.length) {
        let cur = null;
        for (const m of members) if (!done.has(m) && dist.has(m) && (cur == null || dist.get(m) < dist.get(cur))) cur = m;
        if (!cur) break;
        done.add(cur);
        for (const m of members) {
          if (done.has(m)) continue;
          for (const e of edges.get(m)) {
            if (e.peer !== cur) continue;
            const c = dist.get(cur) + portCost(e.p, v);
            if (!dist.has(m) || c < dist.get(m)) dist.set(m, c);
          }
        }
      }
      for (const d of members) {
        // root port
        let rp = null, rpKey = null;
        if (d !== root) {
          for (const e of edges.get(d)) {
            if (!e.peer || !dist.has(e.peer)) continue;
            const key = [dist.get(e.peer) + portCost(e.p, v), bid(e.peer), (e.pp.cfg.stp.priority ?? 128) * 1000 + e.pp.num, (e.p.cfg.stp.priority ?? 128) * 1000 + e.p.num];
            if (!rpKey || tupleCmp(key, rpKey) < 0) { rp = e; rpKey = key; }
          }
        }
        d.rt.stp[v] = { root: { prio: bridgePriority(root, v), mac: root.baseMac }, isRoot: d === root, cost: dist.get(d) ?? 0, rootPort: rp ? rp.p.name : null, bid: bid(d), mode: d.cfg.stp.mode };
        for (const e of edges.get(d)) {
          let role;
          if (rp && e === rp) role = 'Root';
          else if (!e.peer) role = 'Desg';
          else {
            const mine = [dist.get(d), bid(d), (e.p.cfg.stp.priority ?? 128) * 1000 + e.p.num];
            const theirs = [dist.get(e.peer), bid(e.peer), (e.pp.cfg.stp.priority ?? 128) * 1000 + e.pp.num];
            role = tupleCmp(mine, theirs) < 0 ? 'Desg' : 'Altn';
          }
          const st = { role, state: role === 'Altn' ? 'BLK' : 'FWD', cost: portCost(e.p, v), prio: e.p.cfg.stp.priority ?? 128, num: e.p.num, edge: isPortfast(d, e.p) };
          e.p.cfg.rt.stp[v] = st;
          for (const m of e.p.members) m.rt.stp[v] = st;
        }
      }
    }
  }
  // ports of switches with STP disabled for a VLAN forward everything
  for (const d of net.devices.values()) {
    for (const p of d.rt.l2 || []) {
      for (const v of vlans) {
        if (p.cfg.rt.stp[v] || !carries(d, p, v)) continue;
        p.cfg.rt.stp[v] = { role: 'Desg', state: 'FWD', cost: portCost(p, v), prio: 128, num: p.num, edge: isPortfast(d, p), noStp: true };
      }
    }
  }
}

function peerCarries(pd, pp, p, v) {
  if (pp.op === 'trunk' && p.op === 'trunk') return allowedHas(pp.cfg, v) && vlanExists(pd, v);
  if (pp.op === 'access' && p.op === 'access') return pp.cfg.accessVlan === v;
  if (pp.op === 'trunk') return pp.native === v; // access <-> trunk mismatch: untagged = native
  return pp.cfg.accessVlan === v;
}

export function isPortfast(d, p) {
  if (p.cfg.stp.portfast === true) return true;
  if (p.cfg.stp.portfast === 'trunk') return true;
  if (p.cfg.stp.portfast === false && d.cfg.stp.portfastDefault && p.op === 'access') return true;
  return false;
}

// BPDU guard: returns true if something got err-disabled
export function applyBpduGuard(net) {
  let hit = false;
  for (const d of net.devices.values()) {
    for (const p of d.rt.l2 || []) {
      const c = p.cfg;
      const guard = c.stp.bpduguard === true || (c.stp.bpduguard == null && d.cfg.stp.bpduguardDefault && isPortfast(d, p));
      if (!guard) continue;
      const pd = p.peer.dev;
      if (isSwitching(pd) && p.peer.isL2 && pd.cfg.stp.disabled.size < 4094) {
        for (const m of p.members) { m.st.err = 'bpduguard'; }
        hit = true;
        net.log(d, `%SPANTREE-2-BLOCK_BPDUGUARD: Received BPDU on port ${p.name} with BPDU Guard enabled. Disabling port.`);
        net.log(d, `%PM-4-ERR_DISABLE: bpduguard error detected on ${shortName(p.name)}, putting ${shortName(p.name)} in err-disable state`);
      }
    }
  }
  return hit;
}

function shortName(n) {
  return n.replace('FastEthernet', 'Fa').replace('GigabitEthernet', 'Gi');
}

// ---------- SVI autostate ----------
export function computeSvi(net) {
  for (const d of net.devices.values()) {
    if (!isSwitching(d)) continue;
    for (const i of d.cfg.interfaces.values()) {
      if (i.kind !== 'svi') continue;
      const v = Number(i.name.slice(4));
      if (i.shutdown) { i.rt.status = 'administratively down'; i.rt.proto = 'down'; continue; }
      if (!vlanExists(d, v)) { i.rt.status = 'down'; i.rt.proto = 'down'; continue; }
      const active = d.rt.l2.some((p) => carries(d, p, v) && p.cfg.rt.stp[v]?.state !== 'BLK');
      i.rt.status = active ? 'up' : 'down';
      i.rt.proto = active ? 'up' : 'down';
    }
  }
}

// ---------- endpoints & flooding ----------
export function isL3Endpoint(d, i) {
  if (d.isHost) return true;
  if (i.kind === 'svi' || i.kind === 'loopback' || i.kind === 'tunnel' || i.sub) return true;
  if (d.type === 'router') return i.kind === 'eth' || i.kind === 'serial';
  if (d.type === 'l3switch') return (i.kind === 'eth' || i.kind === 'po') && !i.switchport;
  return false;
}

export function endpointUp(i) {
  return i.rt.proto === 'up';
}

function wireOut(net, d, portName, tag, out, ctx, path) {
  // portName may be logical (Port-channel); choose a bundled member
  let phys = d.iface(portName);
  if (phys.kind === 'po') {
    const m = phys.rt.members?.map((n) => d.iface(n)).find((x) => x.rt.bundled);
    if (!m) return;
    phys = m;
  }
  if (phys.rt.proto !== 'up' || !phys.rt.peer) return;
  const pd = net.devices.get(phys.rt.peer.dev);
  const pi = pd.iface(phys.rt.peer.if);
  const hop = { dev: d.id, out: portName, outPhys: phys.name, tag };
  if (isSwitching(pd)) {
    const logical = pi.rt.bundled ? pd.iface(`Port-channel${pi.channel.group}`) : pi;
    const lp = logical.rt.l2;
    if (lp && logical.switchport !== false) {
      let v;
      if (lp.op === 'access') v = tag == null ? logical.accessVlan : null;
      else v = tag == null ? lp.native : allowedHas(logical, tag) ? tag : null;
      if (v == null || !vlanExists(pd, v)) return;
      if (logical.rt.stp[v]?.state === 'BLK') return;
      inside(net, pd, v, logical.name, out, ctx, [...path, hop, { dev: pd.id, in: logical.name, inPhys: pi.name, vlan: v }]);
      return;
    }
  }
  // L3 side
  let ep = null;
  if (tag == null) {
    if (isL3Endpoint(pd, pi) && !(pd.type === 'router' && hasNativeSub(pd, pi))) ep = pi;
    else ep = findSub(pd, pi.name, null);
  } else ep = findSub(pd, pi.name, tag);
  if (ep && endpointUp(ep)) out.push({ dev: pd, iface: ep, path: [...path, hop, { dev: pd.id, in: ep.name, inPhys: pi.name }] });
}

function hasNativeSub(d, phys) {
  return !phys.ip && !!findSub(d, phys.name, null);
}

function findSub(d, parent, tag) {
  for (const i of d.cfg.interfaces.values()) {
    if (!i.sub || !i.name.startsWith(parent + '.') || !i.dot1q) continue;
    if (tag == null ? i.dot1q.native : i.dot1q.vlan === tag && !i.dot1q.native) return i;
  }
  return null;
}

function inside(net, d, v, ingress, out, ctx, path) {
  const key = `${d.id}|${v}`;
  if (ctx.seen.has(key)) return;
  ctx.seen.add(key);
  for (const p of d.rt.l2) {
    if (p.name === ingress) continue;
    if (!carries(d, p, v)) continue;
    if (p.cfg.rt.stp[v]?.state === 'BLK') continue;
    const tag = p.op === 'trunk' && v !== p.native ? v : null;
    wireOut(net, d, p.name, tag, out, ctx, [...path, { dev: d.id, vlan: v }]);
  }
  const svi = d.iface(`Vlan${v}`);
  if (svi && endpointUp(svi) && ctx.start !== svi) out.push({ dev: d, iface: svi, path: [...path, { dev: d.id, in: svi.name, vlan: v }] });
}

// All L3 endpoints in the same broadcast domain as endpoint (d, i).
export function floodFrom(net, d, i) {
  const key = `${d.id}|${i.name}`;
  if (net.cache.flood.has(key)) return net.cache.flood.get(key);
  const out = [];
  const ctx = { seen: new Set(), start: i };
  if (endpointUp(i)) {
    if (i.kind === 'svi') inside(net, d, Number(i.name.slice(4)), null, out, ctx, [{ dev: d.id, out: i.name }]);
    else if (i.sub) {
      if (i.dot1q) wireOut(net, d, i.name.split('.')[0], i.dot1q.native ? null : i.dot1q.vlan, out, ctx, []);
    } else if (i.kind === 'eth' || i.kind === 'serial' || i.kind === 'po') wireOut(net, d, i.name, null, out, ctx, []);
  }
  const res = out.filter((e) => !(e.dev === d && e.iface === i));
  net.cache.flood.set(key, res);
  return res;
}
