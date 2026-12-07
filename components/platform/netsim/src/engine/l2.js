// Layer 1/2: link state, EtherChannel, DTP, VTP, per-VLAN spanning tree, frame flooding.
import { recoverErrdisabled, protectedBlock } from './l2sec.js'; // [l2sec]
import { computeMst, mstSwitches } from './mst.js'; // [l2sec] MST
import { phonePower, phoneWire, phoneFlood } from './voice-l2.js'; // [voip] IP phone bridge
import { wlPhysical, wlIngress, wlFloodFrom, wlIsL3 } from './wireless.js'; // [wifi]

export const isSwitching = (d) => d.type === 'switch' || d.type === 'l3switch';
// [threat] what a test host (src/engine/threat.js) currently pretends on its port: DTP desirable, BPDUs
const threatOf = (d) => (d?.type === 'testhost' ? d.rt.threat || null : null);

export function allowedHas(i, v) {
  return i.allowed == null || i.allowed.has(v);
}

export function vlanExists(d, v) {
  const e = d.cfg.vlans.get(v);
  return !!e && !e.suspended && !e.shutdown;
}

// ---------- physical ----------
export function computePhysical(net) {
  recoverErrdisabled(net); // [l2sec] errdisable recovery timers
  phonePower(net); // [voip] PoE / power adapter: an unpowered phone keeps its ports down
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
        const ok = (i.tunnel?.source || i.tunnel?.sourceIp != null) && i.tunnel?.destination != null; // [ipsec] fix: 'tunnel source <ip>' left the tunnel down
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
  wlPhysical(net); // [wifi] radios, bridge interfaces, associated client NICs
}

function pppAuthOk(d, i, pd, pi) {
  // CHAP/PAP: each side that demands auth must be able to verify the peer.
  const check = (authDev, authIf, peerDev, peerIf) => {
    const a = authIf.ppp?.auth;
    if (!a) return true;
    if (a === 'chap') {
      const u = authDev.cfg.users[peerDev.cfg.hostname];
      const u2 = peerDev.cfg.users[authDev.cfg.hostname];
      // [labs-a] CHAP needs the clear-text password: a `username … secret` (one-way hash) cannot answer
      return !!u && !!u2 && !u.secret && !u2.secret && u.password != null && u.password === u2.password;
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

// A member whose settings differ from its Port-channel (switchport, mode, access VLAN, native VLAN,
// allowed VLANs) or from the other members (speed, duplex) is not bundled: Cisco suspends it (s).
function sameSet(a, b) {
  if (!a || !b) return !a && !b;
  return a.size === b.size && [...a].every((v) => b.has(v));
}
export function channelMismatch(po, m, ref) {
  if (po && m.switchport !== po.switchport) return 'switchport';
  // a member left at every switchport default (older saved labs list only "channel-group" on members)
  // is taken to follow its Port-channel and is not compared
  const dflt = m.mode === 'dynamic auto' && m.accessVlan === 1 && m.nativeVlan === 1 && !m.allowed && !m.nonegotiate;
  if (po && m.switchport && !dflt) {
    const trunk = (x) => x.mode === 'trunk';
    if (trunk(m) !== trunk(po) || m.mode !== po.mode) return 'mode';
    if (!trunk(m) && m.accessVlan !== po.accessVlan) return 'access vlan';
    if (trunk(m) && m.nativeVlan !== po.nativeVlan) return 'native vlan';
    if (trunk(m) && !sameSet(m.allowed, po.allowed)) return 'allowed vlan';
  }
  if (ref && ref !== m && ((m.speed || 'auto') !== (ref.speed || 'auto') || (m.duplex || 'auto') !== (ref.duplex || 'auto'))) return 'speed/duplex';
  return null;
}

function markIncompatible(net) {
  for (const d of net.devices.values()) {
    const groups = new Map();
    for (const i of d.cfg.interfaces.values()) if (i.channel) { if (!groups.has(i.channel.group)) groups.set(i.channel.group, []); groups.get(i.channel.group).push(i); }
    for (const [g, members] of groups) {
      const po = d.iface(`Port-channel${g}`);
      const ref = members.find((m) => m.rt.proto === 'up' && !channelMismatch(po, m, null)) || null; // speed/duplex reference
      for (const m of members) m.rt.incompat = m.rt.proto === 'up' ? channelMismatch(po, m, ref) : null;
    }
  }
}

export function computeEtherChannel(net) {
  markIncompatible(net);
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
        if (m.rt.incompat) { m.rt.chFlag = 's'; m.rt.proto = 'down'; m.rt.suspended = true; continue; }
        // LACP/PAgP: a partner port that its own switch suspended is not aggregatable -> stand-alone (I)
        const ok = pi.channel && CH_OK[m.channel.mode]?.includes(pi.channel.mode) && !(pi.rt.incompat && m.channel.mode !== 'on');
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
      const pm = peerC ? (peerC.nonegotiate && peerC.mode !== 'trunk' ? 'access' : peerC.mode) : threatOf(p.peer.dev)?.dtp ? 'dynamic desirable' : 'none'; // [threat] test host asks for a trunk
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
  if (p.op === 'access') return p.cfg.accessVlan === v || p.cfg.voiceVlan === v; // [voip] voice VLAN rides the access port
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
        if (d.cfg.vtp.revision >= best.cfg.vtp.revision) continue; // [labs-a] equal revision: no update (IOS reports a digest error)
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
  const kind = (n) => (/^Gi/i.test(n) ? 4 : /^Te/i.test(n) ? 2 : /^Fa/i.test(n) ? 19 : 100);
  // [labs-b] a link runs at the slower end's speed (Gi to Fa at 100 Mbps, cost 19), as on IOS
  const base = (i) => Math.max(kind(i.name), i.rt?.peer ? kind(i.rt.peer.if) : 0);
  if (p.cfg.kind === 'po') {
    const n = p.members.length;
    const b = base(p.members[0]);
    if (b === 19) return n >= 3 ? 9 : n === 2 ? 12 : 19;
    if (b === 4) return n >= 3 ? 2 : n === 2 ? 3 : 4;
    return b;
  }
  return base(p.cfg);
}

// port priority for one VLAN: "spanning-tree vlan N port-priority" overrides "spanning-tree port-priority"
function portPrio(c, v) {
  return c.stp.vlanPrio?.[v] ?? c.stp.priority ?? 128;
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
  const mstSet = mstSwitches(net); // [l2sec] MST switches are solved per instance in mst.js
  for (const v of vlans) {
    const part = [...net.devices.values()].filter((d) => isSwitching(d) && !mstSet.has(d) && vlanExists(d, v) && !d.cfg.stp.disabled.has(v));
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
      // [threat] a test host sending BPDUs better than the root's becomes the root, attached through its port;
      // a port with root guard goes root-inconsistent (blocked) instead
      const rg = rogueBpdu(members, v, bid(root), edges);
      const rootBid = rg ? rg.bid : { prio: bridgePriority(root, v), mac: root.baseMac };
      // Dijkstra on root path cost
      const dist = rg ? new Map([[rg.d, portCost(rg.e.p, v)]]) : new Map([[root, 0]]);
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
        if (rg && d === rg.d) rp = rg.e; // [threat]
        else if (rg || d !== root) {
          for (const e of edges.get(d)) {
            if (!e.peer || !dist.has(e.peer)) continue;
            const key = [dist.get(e.peer) + portCost(e.p, v), bid(e.peer), portPrio(e.pp.cfg, v) * 1000 + e.pp.num, portPrio(e.p.cfg, v) * 1000 + e.p.num];
            if (!rpKey || tupleCmp(key, rpKey) < 0) { rp = e; rpKey = key; }
          }
        }
        d.rt.stp[v] = { root: rootBid, isRoot: !rg && d === root, cost: dist.get(d) ?? 0, rootPort: rp ? rp.p.name : null, bid: bid(d), mode: d.cfg.stp.mode }; // [threat] rootBid
        for (const e of edges.get(d)) {
          let role;
          if (rp && e === rp) role = 'Root';
          else if (!e.peer) role = 'Desg';
          else {
            const mine = [dist.get(d), bid(d), portPrio(e.p.cfg, v) * 1000 + e.p.num];
            const theirs = [dist.get(e.peer), bid(e.peer), portPrio(e.pp.cfg, v) * 1000 + e.pp.num];
            role = tupleCmp(mine, theirs) < 0 ? 'Desg' : 'Altn';
          }
          const rootInc = !e.peer && e.rootInc; // [threat] root guard
          const st = { role, state: role === 'Altn' || rootInc ? 'BLK' : 'FWD', cost: portCost(e.p, v), prio: portPrio(e.p.cfg, v), num: e.p.num, edge: isPortfast(d, e.p) && !threatOf(e.p.peer.dev)?.stp, ...(rootInc ? { rootInc: true } : {}) };
          e.p.cfg.rt.stp[v] = st;
          for (const m of e.p.members) m.rt.stp[v] = st;
        }
      }
    }
  }
  if (mstSet.size) computeMst(net, mstSet, vlans); // [l2sec]
  rootGuardLog(net); // [threat]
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

// [threat] log when a root-guard port turns root-inconsistent and when it recovers
function rootGuardLog(net) {
  for (const d of net.devices.values()) {
    if (!isSwitching(d)) continue;
    const now = new Set();
    for (const p of d.rt.l2 || []) for (const [v, st] of Object.entries(p.cfg.rt.stp)) if (st.rootInc) now.add(`${p.name}|${v}`);
    const old = d.rt.rootInc || new Set();
    const vl = (v) => `VLAN${String(v).padStart(4, '0')}`;
    for (const k of now) if (!old.has(k)) { const [n, v] = k.split('|'); net.log(d, `%SPANTREE-2-ROOTGUARD_BLOCK: Root guard blocking port ${n} on ${vl(v)}.`); }
    for (const k of old) if (!now.has(k)) { const [n, v] = k.split('|'); net.log(d, `%SPANTREE-2-ROOTGUARD_UNBLOCK: Root guard unblocking port ${n} on ${vl(v)}.`); }
    d.rt.rootInc = now;
  }
}

// [threat] best BPDU from a test host in this component that beats the current root.
// Edges facing such a host on a root-guard port are marked rootInc (blocked, the root stays).
function rogueBpdu(members, v, rootBid, edges) {
  let best = null;
  for (const d of members) {
    for (const e of edges.get(d)) {
      e.rootInc = false;
      const th = e.peer ? null : threatOf(e.p.peer.dev);
      if (th?.stp == null) continue;
      const b = { prio: th.stp + v, mac: e.p.peer.dev.baseMac };
      if (bidCmp(b, rootBid) >= 0) continue;
      if (e.p.cfg.stp.guard === 'root') { e.rootInc = true; continue; }
      if (!best || bidCmp(b, best.bid) < 0) best = { d, e, bid: b };
    }
  }
  return best;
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
      if ((isSwitching(pd) && p.peer.isL2 && pd.cfg.stp.disabled.size < 4094) || threatOf(pd)?.stp != null) { // [threat] test host sending BPDUs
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
  if (d.wl) return wlIsL3(d, i); // [wifi]
  if (d.type === 'asa') return !!i.nameif && (i.kind === 'eth' || i.sub); // [asa] an interface without nameif passes no traffic
  if (i.kind === 'svi' || i.kind === 'loopback' || i.kind === 'tunnel' || i.sub) return true;
  if (d.type === 'router') return i.kind === 'eth' || i.kind === 'serial';
  if (d.type === 'l3switch') return (i.kind === 'eth' || i.kind === 'po') && !i.switchport;
  return false;
}

export function endpointUp(i) {
  return i.rt.proto === 'up';
}

export function wireOut(net, d, portName, tag, out, ctx, path) { // [wifi] exported for wireless bridging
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
  if (pd.type === 'phone') { phoneWire(net, pd, pi, tag, out, ctx, [...path, hop], wireOut); return; } // [voip]
  if (pd.wl) { wlIngress(net, d, phys, pd, pi, tag, out, ctx, [...path, hop]); return; } // [wifi]
  if (isSwitching(pd)) {
    const logical = pi.rt.bundled ? pd.iface(`Port-channel${pi.channel.group}`) : pi;
    const lp = logical.rt.l2;
    if (lp && logical.switchport !== false) {
      let v;
      if (lp.op === 'access') v = tag == null ? logical.accessVlan : tag === logical.voiceVlan ? tag : null; // [voip] tagged voice VLAN
      else v = tag == null ? lp.native : allowedHas(logical, tag) ? tag : null;
      if (v == null || !vlanExists(pd, v) || logical.rt.stp[v]?.state === 'BLK') {
        // [sim] the frame crosses the cable and the receiving port drops it
        if (ctx.all) out.push({ dev: pd, iface: null, dead: v == null || !vlanExists(pd, v) ? 'vlan' : 'blk', vlan: v, path: [...path, hop, { dev: pd.id, in: logical.name, inPhys: pi.name }] });
        return;
      }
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
  else if (ctx.all) out.push({ dev: pd, iface: null, dead: 'l3', path: [...path, hop, { dev: pd.id, in: pi.name, inPhys: pi.name }] }); // [sim] arrives, nobody takes it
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
  if (ctx.all && ingress != null) out.push({ dev: d, iface: null, dead: 'switch', vlan: v, path }); // [sim] the frame reached this switch
  for (const p of d.rt.l2) {
    if (p.name === ingress) continue;
    if (protectedBlock(d, ingress, p)) continue; // [l2sec] switchport protected
    if (!carries(d, p, v)) continue;
    if (p.cfg.rt.stp[v]?.state === 'BLK') continue;
    const tag = p.op === 'trunk' && v !== p.native ? v : p.op === 'access' && v !== p.cfg.accessVlan ? v : null; // [voip] voice VLAN leaves tagged
    wireOut(net, d, p.name, tag, out, ctx, [...path, { dev: d.id, vlan: v }]);
  }
  const svi = d.iface(`Vlan${v}`);
  if (svi && endpointUp(svi) && ctx.start !== svi) out.push({ dev: d, iface: svi, path: [...path, { dev: d.id, in: svi.name, vlan: v }] });
}

// [sim] Every cable a broadcast from endpoint (d, i) crosses: the L3 endpoints of floodFrom plus
// branches that end without one ({iface: null, dead: 'switch' | 'vlan' | 'blk' | 'l3'}), so simulation
// mode can show frames that reach a switch with no other port in the VLAN. Not cached; tracing only.
export function floodWalk(net, d, i) {
  const out = [];
  const ctx = { seen: new Set(), start: i, all: true };
  if (endpointUp(i)) {
    if (d.type === 'phone' || d.wl) return floodFrom(net, d, i); // [voip] [wifi] not walked here
    if (i.kind === 'svi') inside(net, d, Number(i.name.slice(4)), null, out, ctx, [{ dev: d.id, out: i.name }]);
    else if (i.sub) {
      if (i.dot1q) wireOut(net, d, i.name.split('.')[0], i.dot1q.native ? null : i.dot1q.vlan, out, ctx, []);
    } else if (i.kind === 'eth' || i.kind === 'serial' || i.kind === 'po') wireOut(net, d, i.name, null, out, ctx, []);
  }
  return out.filter((e) => !(e.dev === d && e.iface === i));
}

// All L3 endpoints in the same broadcast domain as endpoint (d, i).
export function floodFrom(net, d, i) {
  const key = `${d.id}|${i.name}`;
  if (net.cache.flood.has(key)) return net.cache.flood.get(key);
  const out = [];
  const ctx = { seen: new Set(), start: i };
  if (endpointUp(i)) {
    if (d.type === 'phone') phoneFlood(net, d, out, ctx, wireOut); // [voip]
    else if (d.wl) wlFloodFrom(net, d, i, out, ctx); // [wifi]
    else if (i.kind === 'svi') inside(net, d, Number(i.name.slice(4)), null, out, ctx, [{ dev: d.id, out: i.name }]);
    else if (i.sub) {
      if (i.dot1q) wireOut(net, d, i.name.split('.')[0], i.dot1q.native ? null : i.dot1q.vlan, out, ctx, []);
    } else if (i.kind === 'eth' || i.kind === 'serial' || i.kind === 'po') wireOut(net, d, i.name, null, out, ctx, []);
  }
  const res = out.filter((e) => !(e.dev === d && e.iface === i));
  net.cache.flood.set(key, res);
  return res;
}
