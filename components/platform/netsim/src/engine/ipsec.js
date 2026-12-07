// [ipsec] IPsec site-to-site VPN: IKE (ISAKMP) phase 1 / phase 2 negotiation, SA tables,
// ESP encapsulation for crypto maps, tunnel protection (GRE over IPsec) and VTI.
// Model: RFC 2409 main mode + quick mode outcomes and RFC 4301 proxy identities.
// No cryptography is performed; only the decisions a real pair of routers would reach.
import { wcMatch, hashStr } from '../util/ip.js';
import { addrOf, ownsIp, routingEnabled } from './l3.js';
import { endpointUp } from './l2.js';
import { aclMatch, getAcl } from './acl.js';
import { underlayReach, tunnelSrc, tunnelPeerOf, tunnelMode } from './tunnel.js';

// ---------------- configuration model ----------------
export function newCrypto() {
  return { policies: {}, keys: [], transformSets: {}, maps: {}, profiles: {} };
}
export function cryptoCfg(d) {
  return d.cfg.crypto || (d.cfg.crypto = newCrypto());
}
export function newPolicy() {
  return { enc: 'des', bits: null, hash: 'sha', auth: 'rsa-sig', group: 1, lifetime: 86400 };
}
export function newMapEntry(name, seq) {
  return { name, seq, peers: [], ts: [], acl: null, pfs: null, life: null, desc: null };
}
export const DEFAULT_TS = { name: 'default', transforms: ['esp-aes', 'esp-sha-hmac'], mode: 'transport' };
export const SA_LIFETIME = 3600;
export const SA_KB = 4608000;

const ENC_T = ['esp-des', 'esp-3des', 'esp-aes', 'esp-null', 'esp-seal', 'esp-gcm', 'esp-gmac'];
const AUTH_T = ['esp-md5-hmac', 'esp-sha-hmac', 'esp-sha256-hmac', 'esp-sha384-hmac', 'esp-sha512-hmac'];
const AH_T = ['ah-md5-hmac', 'ah-sha-hmac', 'ah-sha256-hmac', 'ah-sha384-hmac', 'ah-sha512-hmac'];
export const TRANSFORMS = [...ENC_T, ...AUTH_T, ...AH_T, 'comp-lzs'];

// "esp-aes 256 esp-sha-hmac" -> ['esp-aes 256', 'esp-sha-hmac'] | {error: tokenIndex}
export function parseTransforms(words) {
  const out = [];
  let enc = 0, auth = 0, ah = 0;
  for (let k = 0; k < words.length; k++) {
    const w = words[k].toLowerCase();
    if (!TRANSFORMS.includes(w)) return { error: k };
    let t = w;
    if ((w === 'esp-aes' || w === 'esp-gcm' || w === 'esp-gmac') && /^(128|192|256)$/.test(words[k + 1] || '')) {
      if (words[k + 1] !== '128') t = `${w} ${words[k + 1]}`;
      k++;
    }
    if (ENC_T.includes(w)) enc++;
    else if (AUTH_T.includes(w)) auth++;
    else if (AH_T.includes(w)) ah++;
    if (enc > 1 || auth > 1 || ah > 1) return { error: k };
    out.push(t);
  }
  if (!out.length || (!enc && !ah)) return { error: words.length };
  return { transforms: out };
}

// ---------------- helpers ----------------
const PROTO_NUM = { ip: 0, icmp: 1, tcp: 6, udp: 17, gre: 47, esp: 50, ahp: 51, eigrp: 88, ospf: 89, pim: 103 };
export const protoNum = (p) => (p == null ? 0 : /^\d+$/.test(String(p)) ? Number(p) : PROTO_NUM[p] ?? 0);
const ANY = { ip: 0, wc: 0xffffffff };
const spec = (a) => (!a || a.any ? ANY : { ip: a.ip >>> 0, wc: a.wc >>> 0 });
const covers = (a, b) => ((b.wc & ~a.wc) >>> 0) === 0 && ((b.ip & ~a.wc) >>> 0) === ((a.ip & ~a.wc) >>> 0);
const sameSpec = (a, b) => a.ip === b.ip && a.wc === b.wc;

export function proxyOf(ace) {
  return { lid: spec(ace.src), rid: spec(ace.dst), proto: protoNum(ace.proto) };
}
const mirror = (p) => ({ lid: p.rid, rid: p.lid, proto: p.proto });
const proxyCovers = (a, b) => (a.proto === 0 || a.proto === b.proto) && covers(a.lid, b.lid) && covers(a.rid, b.rid);
export const sameProxy = (a, b) => a.proto === b.proto && sameSpec(a.lid, b.lid) && sameSpec(a.rid, b.rid);
const protoOk = (prox, pkt) => prox.proto === 0 || prox.proto === protoNum(pkt.proto);

// first ACL entry (permit or deny) that matches pkt
export function aclEntryFor(acl, pkt) {
  for (const e of acl.entries) {
    if (e.remark != null) continue;
    if (aclMatch({ type: acl.type, entries: [{ ...e, action: 'permit' }] }, pkt, false) === 'permit') return e;
  }
  return null;
}

export function mapEntries(d, name) {
  const m = d.cfg.crypto?.maps?.[name];
  return m ? Object.values(m.entries).sort((a, b) => a.seq - b.seq) : [];
}
export function tsOf(d, name) {
  if (name === 'default') return DEFAULT_TS;
  const t = d.cfg.crypto?.transformSets?.[name];
  return t ? { name, ...t } : null;
}
export function entryReady(d, e) {
  const acl = e.acl != null ? getAcl(d, e.acl) : null;
  return e.peers.length > 0 && !!acl && acl.type === 'extended' && e.ts.some((n) => tsOf(d, n));
}
export function mapLocal(d, iface) {
  const m = d.cfg.crypto?.maps?.[iface.cryptoMap];
  const li = m?.localIf ? d.iface(m.localIf) : null;
  return addrOf(d, li || iface)?.addr ?? null;
}
const sameTs = (a, b) => a.mode === b.mode && [...a.transforms].sort().join() === [...b.transforms].sort().join();
export const policyList = (d) => Object.entries(d.cfg.crypto?.policies || {}).map(([k, p]) => ({ prio: Number(k), ...p })).sort((a, b) => a.prio - b.prio);
const polKey = (p) => `${p.enc}|${p.enc === 'aes' ? p.bits || 128 : ''}|${p.hash}|${p.auth}|${p.group}`;

export function keyFor(d, peer) {
  let best = null;
  for (const k of d.cfg.crypto?.keys || []) {
    const m = k.mask ?? 0xffffffff;
    if (((peer & m) >>> 0) !== ((k.addr & m) >>> 0)) continue;
    if (!best || (m >>> 0) > ((best.mask ?? 0xffffffff) >>> 0)) best = k;
  }
  return best ? best.key : null;
}

function cryptoActive(d) {
  for (const i of d.cfg.interfaces.values()) {
    if (i.cryptoMap && d.cfg.crypto?.maps?.[i.cryptoMap]) return true;
    if (i.tunnelProtection) return true;
  }
  return false;
}

function deviceOwning(net, ip) {
  for (const d of net.devices.values()) if (!d.isHost && routingEnabled(d) && ownsIp(d, ip, '')) return d;
  return null;
}

export function rtOf(d) {
  return d.rt.ipsec || (d.rt.ipsec = { ike: [], sas: [], conn: 1000, flow: 2000, errs: {} });
}
let pairSeq = 1;
let spiSeq = 1;
const newSpi = (d) => ((hashStr(`${d.id}|spi|${spiSeq++}`) | 0x10000000) >>> 0);

// ---------------- negotiation ----------------
const udp500 = (src, dst) => ({ src, dst, proto: 'udp', sport: 500, dport: 500 });

// IKE phase 1 (main mode). Failure states follow what the initiator would show.
export function phase1(net, I, L, P, ribOf) {
  const fail = (state, why) => ({ ok: false, state, why });
  if (L == null || P == null) return fail('MM_NO_STATE', 'noaddr');
  const R = deviceOwning(net, P);
  if (!R || R === I) return fail('MM_NO_STATE', 'nopeer');
  if (!underlayReach(net, I, udp500(L, P), ribOf) || !underlayReach(net, R, udp500(P, L), ribOf)) return fail('MM_NO_STATE', 'unreachable');
  if (!cryptoActive(R)) return fail('MM_NO_STATE', 'responder');
  let pol = null;
  for (const a of policyList(I)) {
    if (policyList(R).some((b) => polKey(a) === polKey(b))) { pol = a; break; }
  }
  if (!pol) return fail('MM_NO_STATE', 'policy');
  if (pol.auth !== 'pre-share') return fail('MM_KEY_EXCH', 'auth');
  const kI = keyFor(I, P), kR = keyFor(R, L);
  if (kI == null || kR == null) return fail('MM_NO_STATE', 'nokey');
  if (kI !== kR) return fail('MM_KEY_EXCH', 'keymismatch');
  const life = Math.min(pol.lifetime, ...policyList(R).filter((b) => polKey(b) === polKey(pol)).map((b) => b.lifetime));
  return { ok: true, state: 'QM_IDLE', R, pol: { ...pol, lifetime: life }, sig: JSON.stringify([Math.min(L, P), Math.max(L, P), polKey(pol), life, kI]) };
}

// IKE phase 2 (quick mode) for a crypto map entry
function phase2Map(net, I, entry, prox, L, P, R) {
  const rIf = [...R.cfg.interfaces.values()].find((i) => i.cryptoMap && endpointUp(i) && mapLocal(R, i) === P);
  if (!rIf) return { ok: false, why: 'nomap' };
  const offers = entry.ts.map((n) => tsOf(I, n)).filter(Boolean);
  let why = 'nopeer';
  for (const re of mapEntries(R, rIf.cryptoMap)) {
    if (!entryReady(R, re) || !re.peers.includes(L)) continue;
    const want = mirror(prox);
    const rAce = getAcl(R, re.acl).entries.find((e) => e.remark == null && e.action === 'permit' && proxyCovers(proxyOf(e), want));
    if (!rAce) { why = 'proxy'; continue; }
    const ts = offers.find((o) => re.ts.some((n) => tsOf(R, n) && sameTs(tsOf(R, n), o)));
    if (!ts) { why = 'transform'; continue; }
    if (re.pfs && re.pfs !== entry.pfs) { why = 'pfs'; continue; }
    const life = Math.min(entry.life ?? SA_LIFETIME, re.life ?? SA_LIFETIME);
    return { ok: true, rIf, rTag: rIf.cryptoMap, rSeq: re.seq, ts, pfs: entry.pfs || null, life, sig: JSON.stringify([rIf.name, re.seq, proxyOf(rAce), ts.transforms, ts.mode, entry.pfs, re.pfs, life]) };
  }
  return { ok: false, why };
}

const tsList = (d, names) => (names?.length ? names.map((n) => tsOf(d, n)).filter(Boolean) : [DEFAULT_TS]);

function phase2Tunnel(I, tun, pe, L, P) {
  const pa = I.cfg.crypto?.profiles?.[tun.tunnelProtection];
  const pb = pe.dev.cfg.crypto?.profiles?.[pe.iface.tunnelProtection];
  if (!pa || !pb) return { ok: false, why: 'profile' };
  const theirs = tsList(pe.dev, pb.ts);
  const ts = tsList(I, pa.ts).find((o) => theirs.some((x) => sameTs(x, o)));
  if (!ts) return { ok: false, why: 'transform' };
  if (pb.pfs && pb.pfs !== pa.pfs) return { ok: false, why: 'pfs' };
  const vti = tunnelMode(tun) === 'ipsec';
  const host = (ip) => ({ ip: ip >>> 0, wc: 0 });
  const prox = vti ? { lid: ANY, rid: ANY, proto: 0 } : { lid: host(L), rid: host(P), proto: 47 };
  const life = Math.min(pa.life ?? SA_LIFETIME, pb.life ?? SA_LIFETIME);
  return { ok: true, rIf: pe.iface, rTag: `${pe.iface.name}-head-0`, rSeq: 1, ts, pfs: pa.pfs || null, life, prox, sig: JSON.stringify([pe.iface.name, ts.transforms, ts.mode, pa.pfs, pb.pfs, life, vti]) };
}

// ctx: {kind:'map', iface, entry, prox} | {kind:'tunnel', iface, pe}
export function negotiate(net, I, ctx, ribOf = (x) => x.rt.rib) {
  if (ctx.kind === 'tunnel') {
    const L = tunnelSrc(I, ctx.iface.tunnel), P = ctx.iface.tunnel.destination;
    const p1 = phase1(net, I, L, P, ribOf);
    const p2 = p1.ok ? phase2Tunnel(I, ctx.iface, ctx.pe, L, P) : null;
    return { L, P, p1, p2, prox: p2?.prox, sig: JSON.stringify([L, P, p1.sig, p2?.sig]) };
  }
  const L = mapLocal(I, ctx.iface);
  let last = null;
  for (const P of ctx.entry.peers) {
    const p1 = phase1(net, I, L, P, ribOf);
    if (!p1.ok) { last = last || { L, P, p1, p2: null }; continue; }
    const p2 = phase2Map(net, I, ctx.entry, ctx.prox, L, P, p1.R);
    return { L, P, p1, p2, prox: ctx.prox, sig: JSON.stringify([L, P, p1.sig, p2.sig]) };
  }
  return last || { L, P: null, p1: { ok: false, state: 'MM_NO_STATE', why: 'nopeer' }, p2: null };
}

// control plane: may a protected tunnel / VTI come up between these two interfaces?
export function tunnelIpsecOk(net, d, tun, pe, ribOf) {
  if (!tun.tunnelProtection || !pe.iface.tunnelProtection) return false;
  const n = negotiate(net, d, { kind: 'tunnel', iface: tun, pe }, ribOf);
  return !!(n.p1.ok && n.p2?.ok);
}

// ---------------- SA bookkeeping ----------------
function ensureIke(net, I, n) {
  const ri = rtOf(I);
  const ex = ri.ike.find((x) => x.ok && ((x.local === n.L && x.peer === n.P)));
  if (ex && ex.sig === n.p1.sig) return ex;
  if (ex) dropIke(net, I, ex);
  ri.ike = ri.ike.filter((x) => !(x.local === n.L && x.peer === n.P));
  const R = n.p1.R, rr = rtOf(R);
  rr.ike = rr.ike.filter((x) => !(x.local === n.P && x.peer === n.L));
  const pair = pairSeq++;
  const base = { dst: n.P, src: n.L, state: 'QM_IDLE', ok: true, pol: n.p1.pol, sig: n.p1.sig, pair };
  const mine = { ...base, local: n.L, peer: n.P, role: 'initiator', connId: ++ri.conn, peerDev: R.id };
  ri.ike.push(mine);
  rr.ike.push({ ...base, local: n.P, peer: n.L, role: 'responder', connId: ++rr.conn, peerDev: I.id });
  return mine;
}

function recordFail(I, n) {
  const ri = rtOf(I);
  ri.ike = ri.ike.filter((x) => x.ok || !(x.local === n.L && x.peer === n.P));
  const st = n.p1.state;
  ri.ike.push({ local: n.L, peer: n.P, dst: n.P, src: n.L, state: st, ok: false, why: n.p1.why, role: 'initiator', connId: ++ri.conn });
}

const errKey = (ifname, tag, seq, prox) => `${ifname}|${tag}|${seq}|${prox ? JSON.stringify([prox.lid, prox.rid, prox.proto]) : ''}`;

function establishSa(net, I, ctx, n) {
  const ri = rtOf(I), R = n.p1.R, rr = rtOf(R);
  const p2 = n.p2;
  const prox = n.prox;
  const pair = pairSeq++;
  const spiA = newSpi(I), spiB = newSpi(R);
  const vti = ctx.kind === 'tunnel' && tunnelMode(ctx.iface) === 'ipsec'; // a VTI always runs ESP in tunnel mode
  const base = { kind: ctx.kind, transforms: p2.ts.transforms, mode: vti ? 'tunnel' : p2.ts.mode, tsName: p2.ts.name, pfs: p2.pfs, life: p2.life, encaps: 0, decaps: 0, recvErr: 0, pair, sig: n.sig, proto: prox.proto };
  const tag = ctx.kind === 'map' ? ctx.iface.cryptoMap : `${ctx.iface.name}-head-0`;
  const seq = ctx.kind === 'map' ? ctx.entry.seq : 1;
  const mine = { ...base, iface: ctx.iface.name, tag, seq, local: n.L, peer: n.P, peerDev: R.id, lid: prox.lid, rid: prox.rid, inSpi: spiB, outSpi: spiA, init: true, connIn: ++ri.flow, connOut: ++ri.flow, sendErr: ri.errs[errKey(ctx.iface.name, tag, seq, prox)] || 0 };
  const theirs = { ...base, iface: p2.rIf.name, tag: p2.rTag, seq: p2.rSeq, local: n.P, peer: n.L, peerDev: I.id, lid: prox.rid, rid: prox.lid, inSpi: spiA, outSpi: spiB, init: false, connIn: ++rr.flow, connOut: ++rr.flow, sendErr: 0 };
  ri.sas.push(mine);
  rr.sas.push(theirs);
  return mine;
}

// negotiate from I and record the outcome; returns the new outbound SA or null
export function bringUp(net, I, ctx, send) {
  const n = negotiate(net, I, ctx);
  if (!n.p1.ok) { if (n.L != null && n.P != null) recordFail(I, n); return null; }
  ensureIke(net, I, n);
  if (send) {
    // the IKE exchange itself: resolves ARP along the path and counts ACL hits for UDP 500
    send(net, I, { ...udp500(n.L, n.P), ttl: 255, id: 0 }, { ignoreArpMiss: true, noNat: true, noCrypto: true });
    send(net, n.p1.R, { ...udp500(n.P, n.L), ttl: 255, id: 0 }, { ignoreArpMiss: true, noNat: true, noCrypto: true });
  }
  if (!n.p2?.ok) return null;
  const sa = establishSa(net, I, ctx, n);
  net.log(I, `%CRYPTO-5-SESSION_STATUS: Crypto tunnel is UP  .  Peer ${fmt(n.P)}:500       Id: ${fmt(n.P)}`);
  net.log(n.p1.R, `%CRYPTO-5-SESSION_STATUS: Crypto tunnel is UP  .  Peer ${fmt(n.L)}:500       Id: ${fmt(n.L)}`);
  return sa;
}
const fmt = (v) => [24, 16, 8, 0].map((s) => (v >>> s) & 255).join('.');

function dropPair(net, d, sa) {
  rtOf(d).sas = rtOf(d).sas.filter((x) => x !== sa);
  const p = net.devices.get(sa.peerDev);
  if (p?.rt.ipsec) p.rt.ipsec.sas = p.rt.ipsec.sas.filter((x) => x.pair !== sa.pair);
}
function dropIke(net, d, ike) {
  rtOf(d).ike = rtOf(d).ike.filter((x) => x !== ike);
  const p = net.devices.get(ike.peerDev);
  if (p?.rt.ipsec) p.rt.ipsec.ike = p.rt.ipsec.ike.filter((x) => x.pair !== ike.pair);
}

// ---------------- data plane ----------------
// Called for a packet leaving iface eg. Returns null (not for IPsec), {fail}, or
// {dev, ingress, pkt, hops}: the packet decrypted at the peer, ready to be routed there.
export function cryptoMapOut(net, d, eg, p, opts, send) {
  if (d.isHost || !eg.cryptoMap || !d.cfg.crypto?.maps?.[eg.cryptoMap]) return null;
  for (const e of mapEntries(d, eg.cryptoMap)) {
    if (!entryReady(d, e)) continue;
    const ace = aclEntryFor(getAcl(d, e.acl), p);
    if (!ace || ace.action !== 'permit') continue;
    ace.hits = (ace.hits || 0) + 1;
    const prox = proxyOf(ace);
    const ri = rtOf(d);
    const sa = ri.sas.find((s) => s.kind === 'map' && s.iface === eg.name && s.tag === e.name && s.seq === e.seq && sameProxy(s, prox));
    if (!sa) {
      // the first packet starts IKE and is dropped while the SAs are built
      const k = errKey(eg.name, e.name, e.seq, prox);
      ri.errs[k] = (ri.errs[k] || 0) + 1;
      bringUp(net, d, { kind: 'map', iface: eg, entry: e, prox }, send);
      return { fail: 'crypto' };
    }
    return carry(net, d, sa, p, opts, send);
  }
  return null;
}

function carry(net, d, sa, p, opts, send) {
  sa.encaps++;
  const outer = { src: sa.local, dst: sa.peer, proto: 'esp', spi: sa.outSpi, ttl: 255, id: p.id, size: p.size };
  const r = send(net, d, outer, { noNat: true, noCrypto: true, ignoreArpMiss: opts.ignoreArpMiss });
  if (!r.delivered) return { fail: r.fail === 'arp-pending' ? 'arp-pending' : 'crypto', at: r.at, hops: r.hops };
  const pd = r.delivered.dev;
  const psa = pd.rt.ipsec?.sas.find((s) => s.inSpi === sa.outSpi && s.peer === sa.local);
  if (!psa) return { fail: 'crypto', at: pd, hops: r.hops };
  // inbound policy check: the decrypted packet must fall inside the SA's proxy identities
  if (!protoOk(psa, p) || !wcMatch(p.src, psa.rid.ip, psa.rid.wc) || !wcMatch(p.dst, psa.lid.ip, psa.lid.wc)) {
    psa.recvErr++;
    return { fail: 'crypto', at: pd, hops: r.hops };
  }
  psa.decaps++;
  return { dev: pd, ingress: r.delivered.ingress, pkt: p, hops: r.hops };
}

export function tunnelSa(d, tun) {
  return d.rt.ipsec?.sas.find((s) => s.kind === 'tunnel' && s.iface === tun.name) || null;
}

// Underlay delivery for a GRE / protected GRE / VTI tunnel hop from d:tun to pd:pi.
// Returns {ok} or {fail, drop}.
export function tunnelUnderlay(net, d, tun, pd, pi, src, dst, send) {
  if (tunnelMode(tun) !== tunnelMode(pi)) return { fail: true };
  const secured = tun.tunnelProtection || pi.tunnelProtection || tunnelMode(tun) === 'ipsec';
  let sa = null, psa = null;
  if (secured) {
    if (!tun.tunnelProtection || !pi.tunnelProtection) return { fail: true };
    sa = tunnelSa(d, tun);
    if (!sa) {
      bringUp(net, d, { kind: 'tunnel', iface: tun, pe: { dev: pd, iface: pi } }, send);
      return { fail: true, drop: true };
    }
    psa = pd.rt.ipsec?.sas.find((s) => s.inSpi === sa.outSpi);
    if (!psa) return { fail: true, drop: true };
    sa.encaps++;
  }
  const outer = { src, dst, proto: secured ? 'esp' : 'gre', ttl: 255, id: 0 };
  let under = send(net, d, outer, { noNat: true, noCrypto: !!secured });
  // [labs-a] an ARP miss on the transport path drops this one packet (then cached), like any first-packet ARP miss
  if (under.fail === 'arp-pending') under = send(net, d, outer, { noNat: true, noCrypto: !!secured });
  if (!under.delivered || under.delivered.dev !== pd) return { fail: true };
  if (psa) psa.decaps++;
  return { ok: true };
}

// ---------------- after every control-plane update ----------------
function saStillValid(net, d, sa) {
  const R = net.devices.get(sa.peerDev);
  if (!R || !R.rt.ipsec?.sas.some((s) => s.pair === sa.pair)) return false;
  const iface = d.iface(sa.iface);
  if (!iface || !endpointUp(iface)) return false;
  let ctx;
  if (sa.kind === 'map') {
    if (iface.cryptoMap !== sa.tag) return false;
    const entry = d.cfg.crypto?.maps?.[sa.tag]?.entries?.[sa.seq];
    if (!entry || !entryReady(d, entry)) return false;
    if (!getAcl(d, entry.acl).entries.some((e) => e.remark == null && e.action === 'permit' && sameProxy(proxyOf(e), sa))) return false;
    ctx = { kind: 'map', iface, entry, prox: { lid: sa.lid, rid: sa.rid, proto: sa.proto } };
  } else {
    if (!iface.tunnelProtection) return false;
    const pe = tunnelPeerOf(net, d, iface);
    if (!pe || pe.dev !== R) return false;
    ctx = { kind: 'tunnel', iface, pe };
  }
  const n = negotiate(net, d, ctx);
  return !!(n.p1.ok && n.p2?.ok && n.sig === sa.sig);
}

export function refreshIpsec(net) {
  const routers = [...net.devices.values()].filter((d) => !d.isHost);
  for (const d of routers) {
    const r = d.rt.ipsec;
    if (!r) continue;
    r.ike = r.ike.filter((x) => x.ok); // failed attempts are retried by the next packet
    for (const ike of r.ike.filter((x) => x.role === 'initiator')) {
      const p1 = phase1(net, d, ike.local, ike.peer, (x) => x.rt.rib);
      if (!p1.ok || p1.sig !== ike.sig) dropIke(net, d, ike);
    }
    for (const ike of r.ike.filter((x) => x.role === 'responder')) {
      const p = net.devices.get(ike.peerDev);
      if (!p?.rt.ipsec?.ike.some((x) => x.pair === ike.pair)) dropIke(net, d, ike);
    }
    for (const sa of r.sas.filter((s) => s.init)) if (!saStillValid(net, d, sa)) dropPair(net, d, sa);
    for (const sa of r.sas.filter((s) => !s.init)) {
      const p = net.devices.get(sa.peerDev);
      if (!p?.rt.ipsec?.sas.some((x) => x.pair === sa.pair)) dropPair(net, d, sa);
    }
  }
  // protected tunnels and VTIs come up with the interface (routing hellos are the first traffic)
  for (const d of routers) {
    for (const tun of d.cfg.interfaces.values()) {
      if (tun.kind !== 'tunnel' || !tun.tunnelProtection || !endpointUp(tun) || tunnelSa(d, tun)) continue;
      const pe = tunnelPeerOf(net, d, tun);
      if (!pe || !pe.iface.tunnelProtection || tunnelSa(pe.dev, pe.iface)) continue;
      if (tunnelMode(tun) !== tunnelMode(pe.iface)) continue;
      bringUp(net, d, { kind: 'tunnel', iface: tun, pe }, null);
    }
  }
}

// ---------------- clear / stats ----------------
export function clearSas(net, d, peer = null) {
  for (const sa of [...(d.rt.ipsec?.sas || [])]) if (peer == null || sa.peer === peer) dropPair(net, d, sa);
  if (d.rt.ipsec) d.rt.ipsec.errs = {};
}
export function clearIke(net, d, connId = null) {
  for (const ike of [...(d.rt.ipsec?.ike || [])]) if (connId == null || ike.connId === connId) dropIke(net, d, ike);
}

// totals over the SAs toward one peer (or all peers)
export function ipsecStats(d, peer = null) {
  const sas = (d?.rt.ipsec?.sas || []).filter((s) => peer == null || s.peer === peer);
  return { sas: sas.length, encaps: sas.reduce((a, s) => a + s.encaps, 0), decaps: sas.reduce((a, s) => a + s.decaps, 0) };
}
