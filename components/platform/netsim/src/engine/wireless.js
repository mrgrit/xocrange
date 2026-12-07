// Wireless LAN: bridging inside wireless devices, client association, WPA2-Enterprise
// (RADIUS over the simulated network), lightweight AP discovery and CAPWAP join.
//
// Model
// - A wireless router, an AP, a WLC and a lightweight AP bridge frames between "segments".
//   A segment has wired members (port + 802.1Q tag or untagged), the device's own L3
//   endpoints and the associated wireless clients.
// - A client's Wireless0 is "linked" to the radio of the device that bridges its frames:
//   the AP or wireless router itself, or the WLC for a client of a joined lightweight AP
//   (the CAPWAP data tunnel is not walked hop by hop; the join requires UDP 5246/5247
//   reachability between the AP and the controller).
// - Association is recomputed by Network.update(): addresses, joins and RADIUS answers can
//   change it, and a changed association re-runs the pipeline (see network.js).
import { wireOut, floodFrom, endpointUp } from './l2.js';
import { addrOf } from './l3.js';
import { hostIface } from './forward.js';
import { exchange } from './services.js';
import { parseIPv4, fmtIPv4 } from '../util/ip.js';
import { RADIO, WNIC, DEFAULT_RANGE, cidr, wlcIfaceVlan } from '../wireless/config.js';

const CHANNELS = [1, 6, 11];

// ---------------------------------------------------------------- hooks used by l2.js ----
// L3 endpoints of a wireless device: interfaces that carry an address
export function wlIsL3(d, i) {
  return i.name !== RADIO && !!(i.ip || i.dhcpClient);
}

function apSeg(w, vlan) {
  const v = Number(vlan) || 0;
  return !v || v === (Number(w.nativeVlan) || 1) ? 'native' : `v${v}`;
}

function segmentsOf(d) {
  const w = d.wl;
  const I = (n) => d.iface(n);
  const port = d.ports[0];
  if (d.type === 'wrouter') {
    return [
      { key: 'wan', wired: [{ port: 'Internet0', tag: null }], eps: [I('Internet0')] },
      { key: 'lan', wired: d.ports.filter((p) => p !== 'Internet0').map((p) => ({ port: p, tag: null })), eps: [I('Vlan1')] },
    ];
  }
  if (d.type === 'ap') {
    const segs = [{ key: 'native', wired: [{ port, tag: null }], eps: [I('Vlan1')] }];
    for (const s of w.ssids) {
      const k = apSeg(w, s.vlan);
      if (!segs.some((x) => x.key === k)) segs.push({ key: k, wired: [{ port, tag: Number(s.vlan) }], eps: [] });
    }
    return segs;
  }
  if (d.type === 'lap') return [{ key: 'lan', wired: [{ port, tag: null }], eps: [I(port)] }];
  if (d.type === 'wlc') {
    const vl = new Set([Number(w.mgmt.vlan) || 0, ...w.ifaces.map((f) => Number(f.vlan) || 0).filter(Boolean)]);
    return [...vl].map((v) => ({ key: `v${v}`, wired: [{ port, tag: v || null }], eps: [v ? I(`${port}.${v}`) : I(port)] }));
  }
  return [];
}

function radioOn(d) {
  if (d.type === 'wrouter') return !!d.wl.radio.enabled;
  if (d.type === 'ap') return d.wl.enabled !== false;
  return d.type === 'wlc';
}

// end of computePhysical: radio/bridge interfaces up, client NICs linked to their bridge
export function wlPhysical(net) {
  for (const d of net.devices.values()) {
    if (!d.wl) continue;
    const r = d.iface(RADIO);
    if (r && !r.shutdown && radioOn(d)) Object.assign(r.rt, { status: 'up', proto: 'up' });
    const v = d.iface('Vlan1');
    if (v && !v.shutdown) Object.assign(v.rt, { status: 'up', proto: 'up' });
    d.rt.wlSegs = segmentsOf(d).map((s) => ({ ...s, eps: s.eps.filter((e) => e && wlIsL3(d, e)) }));
    d.rt.wlClients = new Map();
  }
  for (const a of net.wl?.assoc?.values() || []) {
    const c = net.devices.get(a.client), b = net.devices.get(a.bridge);
    if (!c?.isHost || !b?.wl || !b.rt.wlClients) continue;
    const nic = c.iface(WNIC);
    if (!nic || nic.shutdown) continue;
    Object.assign(nic.rt, { status: 'up', proto: 'up', peer: { dev: b.id, if: RADIO } });
    if (!b.rt.wlClients.has(a.seg)) b.rt.wlClients.set(a.seg, []);
    b.rt.wlClients.get(a.seg).push(c);
  }
}

function floodSeg(net, d, seg, except, out, ctx, path) {
  const key = `wl|${d.id}|${seg.key}`;
  if (ctx.seen.has(key)) return;
  ctx.seen.add(key);
  const base = [...path, { dev: d.id, seg: seg.key }];
  for (const ep of seg.eps) {
    if (ep === except.ep || ctx.start === ep || !endpointUp(ep)) continue;
    out.push({ dev: d, iface: ep, path: [...base, { dev: d.id, in: ep.name }] });
  }
  for (const m of seg.wired) if (m.port !== except.port) wireOut(net, d, m.port, m.tag, out, ctx, base);
  for (const c of d.rt.wlClients?.get(seg.key) || []) {
    if (c === except.client) continue;
    const nic = c.iface(WNIC);
    if (!nic || !endpointUp(nic) || ctx.start === nic) continue;
    out.push({ dev: c, iface: nic, path: [...base, { dev: d.id, out: RADIO }, { dev: c.id, in: WNIC }] });
  }
}

// a frame reaches wireless device d on interface pi (a cabled port, or the radio from a client)
export function wlIngress(net, from, fromPhys, d, pi, tag, out, ctx, path) {
  const segs = d.rt.wlSegs || [];
  if (pi.name === RADIO) {
    const a = net.wl?.assoc?.get(from.id);
    if (!a || a.bridge !== d.id) return;
    const seg = segs.find((s) => s.key === a.seg);
    if (seg) floodSeg(net, d, seg, { client: from }, out, ctx, path);
    return;
  }
  const t = tag ?? null;
  const seg = segs.find((s) => s.wired.some((m) => m.port === pi.name && m.tag === t));
  if (seg) floodSeg(net, d, seg, { port: pi.name }, out, ctx, [...path, { dev: d.id, in: pi.name, inPhys: pi.name }]);
}

// broadcast domain of one of the device's own L3 endpoints
export function wlFloodFrom(net, d, i, out, ctx) {
  const seg = (d.rt.wlSegs || []).find((s) => s.eps.includes(i));
  if (seg) floodSeg(net, d, seg, { ep: i }, out, ctx, [{ dev: d.id, out: i.name }]);
}

// ---------------------------------------------------------------- addressing helpers ----
export function wlcMgmt(W) {
  const m = W.wl?.mgmt;
  const c = cidr(m?.ip);
  if (!c) return null;
  const v = Number(m.vlan) || 0;
  const iface = W.iface(v ? `${W.ports[0]}.${v}` : W.ports[0]);
  if (!iface || !endpointUp(iface)) return null;
  return { addr: c.addr, iface };
}

// address the device uses as RADIUS client (NAS) and for management
export function nasAddr(d) {
  if (d.type === 'wrouter') return cidr(d.wl.lan.ip)?.addr ?? null;
  if (d.type === 'ap') { const v = d.iface('Vlan1'); return v && endpointUp(v) ? addrOf(d, v)?.addr ?? null : null; }
  if (d.type === 'wlc') return wlcMgmt(d)?.addr ?? null;
  if (d.type === 'lap') { const i = d.iface(d.ports[0]); return i && endpointUp(i) ? addrOf(d, i)?.addr ?? null : null; }
  return null;
}

// A network device's DHCP lease is renewed when the IOS pool that issued it now offers a
// different default router (a lease taken while the pool was half configured).
export function leaseStale(net, l) {
  const S = l?.serverDev && net.devices.get(l.serverDev);
  if (!S || S.isHost) return false;
  const p = S.cfg.dhcp.pools[l.pool];
  return !p || (p.defaultRouter?.[0] ?? null) !== (l.gw ?? null);
}

// ---------------------------------------------------------------- LAP discovery / join ----
export function parseOption43(o) {
  if (!o) return [];
  const v = String(o.value || '').trim();
  if (o.type === 'ip' || o.type === 'ascii') return v.split(/[\s,]+/).map(parseIPv4).filter((x) => x != null);
  const hx = v.replace(/[.\s:]/g, '').toLowerCase();
  if (!/^([0-9a-f]{2})+$/.test(hx)) return [];
  const b = hx.match(/../g).map((x) => parseInt(x, 16));
  const out = [];
  for (let k = 0; k + 1 < b.length;) {
    const type = b[k], len = b[k + 1];
    if (type === 0xf1) for (let j = 0; j + 3 < len && k + 2 + j + 3 < b.length; j += 4) out.push(((b[k + 2 + j] << 24) | (b[k + 3 + j] << 16) | (b[k + 4 + j] << 8) | b[k + 5 + j]) >>> 0);
    k += 2 + len;
  }
  return out;
}

// controller addresses handed out with the AP's DHCP lease (option 43)
function leaseControllers(net, i) {
  const l = i.st?.dhcp;
  if (!l?.serverDev) return [];
  const S = net.devices.get(l.serverDev);
  if (!S) return [];
  if (S.isHost) {
    const p = (S.host.services.dhcp?.pools || []).find((x) => x.name === l.pool);
    return p?.wlc ? [parseIPv4(p.wlc)].filter((x) => x != null) : [];
  }
  return parseOption43(S.cfg.dhcp.pools[l.pool]?.options?.[43]);
}

function lapJoin(net, lap) {
  const i = lap.iface(lap.ports[0]);
  const a = i && endpointUp(i) ? addrOf(lap, i) : null;
  if (!a) return { fail: 'noip' };
  const cands = [];
  const add = (ip, via) => { if (ip != null && !cands.some((c) => c.ip === ip)) cands.push({ ip, via }); };
  add(parseIPv4(lap.wl.wlcIp || ''), 'static');
  for (const ip of leaseControllers(net, i)) add(ip, 'dhcp');
  for (const e of floodFrom(net, lap, i)) {
    if (e.dev.type !== 'wlc') continue;
    const m = wlcMgmt(e.dev);
    if (m && m.iface === e.iface) add(m.addr, 'broadcast');
  }
  if (!cands.length) return { fail: 'nocontroller' };
  for (const c of cands) {
    const W = [...net.devices.values()].find((d) => d.type === 'wlc' && wlcMgmt(d)?.addr === c.ip);
    if (!W) continue;
    const serve = (S) => (S === W ? true : null);
    if (!exchange(net, lap, c.ip, 'udp', 5246, a.addr, serve).ok) continue; // CAPWAP control
    if (!exchange(net, lap, c.ip, 'udp', 5247, a.addr, serve).ok) continue; // CAPWAP data
    return { wlc: W.id, ip: c.ip, via: c.via };
  }
  return { fail: 'unreachable', tried: cands.map((c) => c.ip) };
}

// ---------------------------------------------------------------- RADIUS ----
function radiusAuth(net, b, user, pass) {
  if (b.nasIp == null) return { ok: false, result: 'noip' };
  for (const s of b.radius) {
    const ip = parseIPv4(s.ip || '');
    if (ip == null) continue;
    let verdict = null;
    const ex = exchange(net, b.nas, ip, 'udp', Number(s.port) || 1812, b.nasIp, (S, q) => {
      if (!S.isHost) return null;
      const svc = S.host.services.aaa;
      if (!svc?.enabled) return null;
      const cl = (svc.clients || []).find((c) => c.ip === fmtIPv4(q.src) && (c.proto || 'radius') === 'radius');
      if (!cl || !s.secret || cl.key !== s.secret) return null; // unknown NAS or wrong shared secret: no answer
      const u = (svc.users || []).find((x) => x.username === user);
      verdict = u && u.password === pass ? 'accept' : 'reject';
      return verdict;
    });
    if (ex.ok) return { ok: verdict === 'accept', result: verdict, server: s.ip };
  }
  return { ok: false, result: 'unreachable' };
}

// ---------------------------------------------------------------- association ----
export const rangeOf = (d) => (d.wl?.range > 0 ? Number(d.wl.range) : d.wl?.range === 0 ? Infinity : DEFAULT_RANGE);
export const dist = (a, b) => Math.hypot(a.x - b.x, a.y - b.y);
const normMac = (m) => String(m || '').toLowerCase().replace(/[^0-9a-f]/g, '');

function lapChannel(net, lap) {
  if (lap.wl.channel) return Number(lap.wl.channel);
  const laps = [...net.devices.values()].filter((d) => d.type === 'lap').map((d) => d.id).sort();
  return CHANNELS[laps.indexOf(lap.id) % 3];
}

// every SSID on the air: [{ap, bridge, seg, ssid, security, psk, hidden, channel, range, radius, nas, nasIp, ...}]
export function bssList(net, st = net.wl) {
  const out = [];
  for (const d of net.devices.values()) {
    if (d.type === 'wrouter') {
      const r = d.wl.radio;
      if (!r.enabled || !r.ssid) continue;
      out.push({ ap: d, bridge: d, seg: 'lan', ssid: r.ssid, security: r.security || 'open', psk: r.psk, hidden: !!r.hidden, channel: Number(r.channel) || 6, range: rangeOf(d), radius: r.radiusIp ? [{ ip: r.radiusIp, secret: r.radiusSecret }] : [], nas: d, nasIp: nasAddr(d), macFilter: r.macFilter || 'off', macs: r.macs || [] });
    } else if (d.type === 'ap') {
      if (d.wl.enabled === false) continue;
      const rad = d.wl.radius?.ip ? [{ ip: d.wl.radius.ip, secret: d.wl.radius.secret, port: d.wl.radius.port }] : [];
      for (const s of d.wl.ssids) {
        if (!s.ssid) continue;
        out.push({ ap: d, bridge: d, seg: apSeg(d.wl, s.vlan), vlan: Number(s.vlan) || null, ssid: s.ssid, security: s.security || 'open', psk: s.psk, hidden: !!s.hidden, channel: Number(d.wl.channel) || 1, range: rangeOf(d), radius: rad, nas: d, nasIp: nasAddr(d) });
      }
    } else if (d.type === 'lap') {
      const j = st?.joins?.get(d.id);
      const W = j && net.devices.get(j.wlc);
      if (!W) continue;
      for (const wl of W.wl.wlans) {
        if (wl.enabled === false || !wl.ssid) continue;
        const v = wlcIfaceVlan(W.wl, wl.iface);
        if (v == null) continue;
        out.push({ ap: d, bridge: W, seg: `v${v}`, vlan: v || null, wlan: wl.id, ssid: wl.ssid, security: wl.security || 'open', psk: wl.psk, hidden: !!wl.hidden, channel: lapChannel(net, d), range: rangeOf(d), radius: W.wl.radius || [], nas: W, nasIp: nasAddr(W) });
      }
    }
  }
  return out;
}

function macAllowed(b, mac) {
  if (!b.macFilter || b.macFilter === 'off') return true;
  const hit = b.macs.some((m) => normMac(m) === normMac(mac));
  return b.macFilter === 'allow' ? hit : !hit;
}

// hosts that have a wireless NIC
export const wirelessHosts = (net) => [...net.devices.values()].filter((d) => d.isHost && d.cfg.interfaces.has(WNIC));

// Recompute joins and associations. Returns true when they changed.
export function computeWireless(net) {
  const prev = net.wl?.sig || '';
  const devs = [...net.devices.values()];
  if (!devs.some((d) => d.wl || (d.isHost && d.cfg.interfaces.has(WNIC)))) { net.wl = null; return prev !== ''; }
  const st = { assoc: new Map(), joins: new Map(), fail: new Map(), sig: '' };
  for (const d of devs) {
    if (d.type !== 'lap') continue;
    const j = lapJoin(net, d);
    if (j.wlc) st.joins.set(d.id, j); else st.fail.set(d.id, j);
  }
  const bss = bssList(net, st);
  for (const c of wirelessHosts(net)) {
    const w = c.host.wifi;
    const nic = c.iface(WNIC);
    if (!w?.ssid) { st.fail.set(c.id, { reason: 'noprofile' }); continue; }
    if (nic.shutdown || hostIface(c) !== nic) { st.fail.set(c.id, { reason: 'wired' }); continue; }
    const cands = bss.filter((b) => b.ssid === w.ssid && dist(b.ap, c) <= b.range)
      .sort((a, b) => dist(a.ap, c) - dist(b.ap, c) || (a.ap.id < b.ap.id ? -1 : 1));
    if (!cands.length) { st.fail.set(c.id, { reason: 'nossid' }); continue; }
    const sec = w.security || 'open';
    let reason = null;
    for (const b of cands) {
      if (b.security !== sec) { reason ||= 'security'; continue; }
      if (sec === 'wpa2-psk' && (b.psk || '') !== (w.psk || '')) { reason = 'psk'; continue; }
      if (!macAllowed(b, nic.mac)) { reason = 'macfilter'; continue; }
      if (sec === 'wpa2-ent') {
        const r = radiusAuth(net, b, w.user || '', w.password || '');
        if (!r.ok) { reason = r.result === 'reject' ? 'reject' : 'radius'; continue; }
      }
      st.assoc.set(c.id, { client: c.id, ap: b.ap.id, bridge: b.bridge.id, seg: b.seg, vlan: b.vlan ?? null, wlan: b.wlan ?? null, ssid: b.ssid, security: b.security, channel: b.channel, user: sec === 'wpa2-ent' ? w.user : null });
      reason = null;
      break;
    }
    if (reason) st.fail.set(c.id, { reason });
  }
  st.sig = [...[...st.joins].map(([k, j]) => `${k}>${j.wlc}`), ...[...st.assoc.values()].map((a) => `${a.client}>${a.ap}|${a.bridge}|${a.seg}`)].sort().join(',');
  net.wl = st;
  return st.sig !== prev;
}

// ---------------------------------------------------------------- status for UI / CLI / grader ----
export function assocOf(net, id) { return net.wl?.assoc?.get(id) || null; }
export function joinOf(net, id) { return net.wl?.joins?.get(id) || null; }
export function failOf(net, id) { return net.wl?.fail?.get(id) || null; }

// clients served by an AP / wireless router (by radio) or a WLC (through its APs)
export function clientsOf(net, d) {
  const out = [];
  for (const a of net.wl?.assoc?.values() || []) {
    if (a.ap !== d.id && a.bridge !== d.id) continue;
    const c = net.devices.get(a.client);
    if (c) out.push({ ...a, dev: c, mac: c.iface(WNIC)?.mac, ip: c.host.ip });
  }
  return out.sort((x, y) => (x.client < y.client ? -1 : 1));
}

export function joinedAps(net, W) {
  return [...(net.wl?.joins || [])].filter(([, j]) => j.wlc === W.id).map(([id, j]) => ({ id, ...j, dev: net.devices.get(id) }));
}

// SSIDs a client can see (hidden ones are left out), strongest first
export function scan(net, c) {
  const seen = new Map();
  for (const b of bssList(net)) {
    if (b.hidden) continue;
    const dd = dist(b.ap, c);
    if (dd > b.range) continue;
    const signal = Math.max(5, Math.min(100, Math.round(100 - (dd / (b.range === Infinity ? 1000 : b.range)) * 70)));
    const k = `${b.ssid}|${b.security}`;
    if (!seen.has(k) || seen.get(k).signal < signal) seen.set(k, { ssid: b.ssid, security: b.security, channel: b.channel, ap: b.ap.id, signal });
  }
  return [...seen.values()].sort((a, b) => b.signal - a.signal || a.ssid.localeCompare(b.ssid));
}

export function signalOf(net, c, a) {
  const ap = net.devices.get(a.ap);
  if (!ap) return 0;
  const r = rangeOf(ap);
  return Math.max(5, Math.min(100, Math.round(100 - (dist(ap, c) / (r === Infinity ? 1000 : r)) * 70)));
}

// SSIDs configured on an AP / wireless router / WLC: [{ssid, security, channel, hidden, vlan, wlan}]
export function ssidsOf(d) {
  if (d.type === 'wrouter') { const r = d.wl.radio; return r.enabled && r.ssid ? [{ ssid: r.ssid, security: r.security || 'open', channel: Number(r.channel) || 6, hidden: !!r.hidden, vlan: null }] : []; }
  if (d.type === 'ap') return d.wl.enabled === false ? [] : d.wl.ssids.filter((s) => s.ssid).map((s) => ({ ssid: s.ssid, security: s.security || 'open', channel: Number(d.wl.channel) || 1, hidden: !!s.hidden, vlan: Number(s.vlan) || Number(d.wl.nativeVlan) || 1 }));
  if (d.type === 'wlc') return d.wl.wlans.filter((w) => w.ssid && w.enabled !== false).map((w) => ({ ssid: w.ssid, security: w.security || 'open', channel: null, hidden: !!w.hidden, vlan: wlcIfaceVlan(d.wl, w.iface), wlan: w.id, iface: w.iface || 'management' }));
  return [];
}

export const hasWireless = (net) => [...net.devices.values()].some((d) => d.wl || (d.isHost && d.cfg.interfaces.has(WNIC)));
