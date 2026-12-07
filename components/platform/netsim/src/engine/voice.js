// [voip] Cisco Unified CME (telephony-service) and IP phones.
//
// Registration of a phone (or a PC soft phone) on every network update:
//   1. power (PoE from the switch port or the power adapter) and an IPv4 address
//   2. TFTP server address: DHCP option 150 from the lease, or set by hand
//   3. TFTP (UDP 69) to that address must reach a router running telephony-service
//      (it serves the phone configuration files)
//   4. SCCP (TCP 2000 or the configured port) to "ip source-address" on the same router
//   5. an ephone with the phone's MAC, or a new one (auto-reg-ephone) within max-ephones;
//      "auto assign A to B" gives a button-less ephone the first free ephone-dn
// Calls: the dialled number is looked up among the caller's CME ephone-dns, then in its
// voip dial-peers (destination-pattern -> session target ipv4:A.B.C.D, H.323 TCP 1720 to
// the remote CME). The media path (RTP, UDP) between the two phones must work both ways.
import { parseIPv4, fmtIPv4 } from '../util/ip.js';
import { sendPacket, sourceFor, hostIface } from './forward.js';
import { phoneVoiceVlan } from './voice-l2.js';

export const PHONE_MODEL = '7960';
export const SOFTPHONE_MODEL = 'CIPC';

export const REASONS = {
  power: '전원 없음',
  noip: 'IP 주소 없음 (DHCP 확인)',
  notftp: 'TFTP 서버 주소 없음 (DHCP 옵션 150)',
  tftp: 'TFTP 서버에서 설정 파일을 받지 못함',
  nocme: '설정 파일에 CUCME 주소 없음 (ip source-address)',
  sccp: 'CUCME에 SCCP(TCP 2000) 연결 실패',
  noephone: '등록할 ephone 없음 (auto-reg-ephone 꺼짐)',
  maxephones: 'ephone 수 초과 (max-ephones)',
};

export const CALL_RESULTS = {
  connected: '연결됨',
  busy: '통화 중',
  notfound: '없는 번호',
  unregistered: '등록 안 됨',
  unreachable: '상대 도달 불가',
};

// default codec of a voip dial-peer
export const DEFAULT_CODEC = 'g729r8';

export function voiceCfg(d) {
  return (d.cfg.voice ||= { ts: null, dns: {}, ephones: {}, peers: {}, extra: [], mlsQos: false });
}

export function newTelephony() {
  return { maxEphones: 0, maxDn: 0, srcIp: null, port: 2000, autoAssign: [], autoReg: true, cnf: null, message: null, extra: [] };
}

export const isCme = (d) => !!d && !d.isHost && !!d.cfg.voice?.ts;

export const normMac = (m) => String(m).toLowerCase().split('.').map((x) => x.padStart(4, '0')).join('.');

// ---------- endpoints ----------
function endpoints(net) {
  const out = [];
  for (const d of net.devices.values()) {
    if (d.type === 'phone') out.push({ d, kind: 'phone', model: PHONE_MODEL, mac: hostIface(d).mac, manual: d.host.services.phone?.tftp });
    else if (d.type === 'pc' && d.host.services.cipc?.enabled) out.push({ d, kind: 'softphone', model: SOFTPHONE_MODEL, mac: hostIface(d).mac, manual: d.host.services.cipc.tftp });
  }
  return out;
}

export function isVoiceEndpoint(d) {
  return !!d && (d.type === 'phone' || (d.type === 'pc' && !!d.host?.services.cipc?.enabled));
}

// TFTP server from DHCP option 150 of the pool that leased the address
function leaseTftp(net, d) {
  const L = d.host.lease;
  if (!L || L.apipa || !L.serverDev) return null;
  const srv = net.devices.get(L.serverDev);
  if (!srv || srv.isHost) return null;
  const p = srv.cfg.dhcp.pools[L.pool];
  const o = p?.options?.[150]; // {type, value} from "option 150 ip A.B.C.D [B.C.D.E]"
  return o && o.type === 'ip' ? parseIPv4(o.value.split(/\s+/)[0]) : null;
}

// request/response exchange; returns the answering device or null
let seq = 0;
function exchange(net, d, src, dst, proto, port) {
  if (src == null || dst == null) return null;
  const sport = 49152 + (seq++ % 16000);
  const r = sendPacket(net, d, { src, dst, proto, sport, dport: port, ttl: d.isHost ? 128 : 255, id: 0 }, { ignoreArpMiss: true });
  if (!r.delivered) return null;
  const peer = r.delivered.dev;
  const q = r.delivered.pkt;
  const back = sendPacket(net, peer, { src: q.dst, dst: q.src, proto, sport: port, dport: q.sport, ttl: peer.isHost ? 128 : 255, id: 0 }, { ignoreArpMiss: true });
  if (!back.delivered || back.delivered.dev !== d) return null;
  return peer;
}

function linesOf(V, e) {
  return [...e.buttons].sort((a, b) => a.btn - b.btn).filter((b) => V.dns[b.dn]).map((b) => ({ btn: b.btn, dn: b.dn, number: V.dns[b.dn].number ?? null, name: V.dns[b.dn].name ?? null }));
}

function dnInUse(V, tag) {
  return Object.values(V.ephones).some((e) => e.buttons.some((b) => b.dn === tag));
}

// "auto assign A to B [type T]": first free ephone-dn with a number
function autoAssign(V, ts, e, model) {
  for (const r of ts.autoAssign) {
    if (r.type && r.type.toLowerCase() !== String(e.type || model).toLowerCase()) continue;
    for (let t = r.from; t <= r.to; t++) {
      if (!V.dns[t] || V.dns[t].number == null || dnInUse(V, t)) continue;
      e.buttons = [{ btn: 1, dn: t }];
      return true;
    }
  }
  return false;
}

// a phone renews its lease: gateway and DNS follow the pool's current options
function renewLease(net, d) {
  const L = d.host.lease;
  if (d.type !== 'phone' || !L || L.apipa || !L.serverDev) return;
  const p = net.devices.get(L.serverDev)?.cfg.dhcp.pools[L.pool];
  if (!p) return;
  d.host.gateway = p.defaultRouter?.[0] ?? null;
  d.host.dns = p.dns?.[0] ?? null;
}

function register(net, ep, regNow) {
  const d = ep.d;
  const h = d.host;
  renewLease(net, d);
  const st = { state: 'unregistered', reason: null, kind: ep.kind, model: ep.model, mac: ep.mac, ip: h.ip, tftp: null, cme: null, ephone: null, lines: [], number: null, voiceVlan: d.type === 'phone' ? phoneVoiceVlan(net, d) : null, power: d.type === 'phone' ? d.rt.power || null : 'pc' };
  const fail = (reason) => ({ ...st, reason });
  if (d.type === 'phone' && !d.rt.power) return fail('power');
  if (h.ip == null || h.lease?.apipa) return fail('noip');
  const tftp = (ep.manual ? parseIPv4(String(ep.manual)) : null) ?? leaseTftp(net, d);
  if (tftp == null) return fail('notftp');
  st.tftp = tftp;
  const cme = exchange(net, d, h.ip, tftp, 'udp', 69);
  if (!isCme(cme)) return fail('tftp');
  const V = cme.cfg.voice;
  const ts = V.ts;
  if (ts.srcIp == null) return fail('nocme');
  if (exchange(net, d, h.ip, ts.srcIp, 'tcp', ts.port || 2000) !== cme) return fail('sccp');
  let tag = Object.keys(V.ephones).find((k) => V.ephones[k].mac && normMac(V.ephones[k].mac) === ep.mac);
  if (tag == null) {
    if (!ts.autoReg) return { ...fail('noephone'), cme: cme.id };
    for (let t = 1; t <= ts.maxEphones; t++) if (!V.ephones[t]) { tag = String(t); break; }
    if (tag == null) return { ...fail('maxephones'), cme: cme.id };
    V.ephones[tag] = { mac: ep.mac, type: ep.model, buttons: [], auto: true };
  }
  if (Number(tag) > ts.maxEphones) return { ...fail('maxephones'), cme: cme.id };
  const e = V.ephones[tag];
  if (!e.buttons.length) autoAssign(V, ts, e, ep.model);
  const lines = linesOf(V, e);
  if (!regNow.has(cme)) regNow.set(cme, new Map());
  regNow.get(cme).set(Number(tag), { dev: d.id, ip: h.ip, model: e.type || ep.model, mac: ep.mac });
  return { ...st, state: 'registered', cme: cme.id, ephone: Number(tag), lines, number: lines[0]?.number ?? null };
}

const sep = (mac) => `SEP${mac.replace(/\./g, '').toUpperCase()}`;

export function computeVoice(net) {
  const eps = endpoints(net);
  const cmes = [...net.devices.values()].filter(isCme);
  const vs = net.rt.voip;
  if (!eps.length && !cmes.length && !vs) return;
  const regNow = new Map();
  for (const ep of eps) ep.d.rt.voice = register(net, ep, regNow);
  for (const d of net.devices.values()) if (d.isHost && d.rt.voice && !isVoiceEndpoint(d)) d.rt.voice = null;
  for (const d of net.devices.values()) {
    if (d.isHost) continue;
    const prev = d.rt.voiceReg || new Map();
    const cur = isCme(d) ? regNow.get(d) || new Map() : new Map();
    if (!net.quiet) {
      for (const [t, r] of cur) {
        const p = prev.get(t);
        if (p && p.ip === r.ip && p.dev === r.dev) continue;
        net.log(d, `%IPPHONE-6-REGISTER: ephone-${t}:${sep(r.mac)} IP:${fmtIPv4(r.ip)} Socket:${t} DeviceType:${r.model === SOFTPHONE_MODEL ? 'Softphone' : 'Phone'} has registered.`);
      }
      for (const [t, p] of prev) {
        if (cur.has(t)) continue;
        net.log(d, `%IPPHONE-6-UNREGISTER_NORMAL: ephone-${t}:${sep(p.mac)} IP:${fmtIPv4(p.ip)} Socket:${t} DeviceType:${p.model === SOFTPHONE_MODEL ? 'Softphone' : 'Phone'} has unregistered normally.`);
      }
    }
    d.rt.voiceReg = cur;
  }
  // calls end when a party is gone or no longer registered
  const st = (net.rt.voip ||= { calls: [] });
  st.calls = st.calls.filter((c) => [c.a, c.b].every((id) => net.devices.get(id)?.rt.voice?.state === 'registered'));
}

// ---------- dial plan ----------
// destination-pattern -> RegExp ('.' one digit, 'T' any number of digits, [..] digit set, $ end)
export function patternRe(p) {
  let re = '';
  for (let k = 0; k < p.length; k++) {
    const c = p[k];
    if (c === '.') re += '[0-9*#]';
    else if (c === 'T' || c === 't') re += '[0-9*#]*';
    else if (c === '[') { const e = p.indexOf(']', k); if (e < 0) return null; re += `[${p.slice(k + 1, e).replace(/[^0-9\-^]/g, '')}]`; k = e; }
    else if (c === '$') re += '$';
    else if (c === '+' && k === 0) re += '\\+';
    else if (/[0-9*#]/.test(c)) re += c === '*' ? '\\*' : c;
    else return null;
  }
  try { return new RegExp(`^${re}$`); } catch { return null; }
}

const literalCount = (p) => (p.match(/[0-9*#]/g) || []).length;

function matchPeer(V, number) {
  let best = null;
  for (const [tag, p] of Object.entries(V.peers || {})) {
    if (p.kind !== 'voip' || p.shutdown || !p.pattern) continue;
    const re = patternRe(p.pattern);
    if (!re || !re.test(number)) continue;
    const score = [literalCount(p.pattern), -(p.preference ?? 0), -Number(tag)];
    if (!best || score[0] > best.score[0] || (score[0] === best.score[0] && (score[1] > best.score[1] || (score[1] === best.score[1] && score[2] > best.score[2])))) best = { tag: Number(tag), p, score };
  }
  return best;
}

// inbound dial-peer on the answering CME: destination-pattern matched against the calling number
function inboundPeer(V, calling) {
  const m = calling != null ? matchPeer(V, calling) : null;
  return m ? m.p : null;
}

function inCall(net, id) {
  return (net.rt.voip?.calls || []).find((c) => c.a === id || c.b === id) || null;
}

// endpoint registered on cme with a line on ephone-dn tag
function dnOwner(net, cme, tag) {
  for (const r of (cme.rt.voiceReg || new Map()).values()) {
    const d = net.devices.get(r.dev);
    if (d?.rt.voice?.state === 'registered' && d.rt.voice.cme === cme.id && d.rt.voice.lines.some((l) => l.dn === tag)) return d;
  }
  return null;
}

function mediaOk(net, a, b) {
  const pa = a.host.ip, pb = b.host.ip;
  return exchange(net, a, pa, pb, 'udp', 16384) === b;
}

function localCall(net, A, cme, number, opt) {
  const V = cme.cfg.voice;
  const tag = Object.keys(V.dns).map(Number).sort((x, y) => x - y).find((t) => V.dns[t].number === number);
  if (tag == null) return null;
  const B = dnOwner(net, cme, tag);
  if (!B) return { result: 'unreachable', detail: `내선 ${number} 에 등록된 전화기가 없음` };
  if (B === A) return { result: 'busy', detail: '자기 번호' };
  if (!opt.ignoreCalls && inCall(net, B.id)) return { result: 'busy', detail: `${B.id} 통화 중`, peer: B.id };
  if (!mediaOk(net, A, B)) return { result: 'unreachable', detail: `${A.id} 와 ${B.id} 사이 음성(RTP) 경로 없음`, peer: B.id };
  return { result: 'connected', peer: B.id, detail: `${B.id} (${cme.id})` };
}

// Can phone fromId reach number? { result, detail, peer, via }
export function callCheck(net, fromId, number, opt = {}) {
  number = String(number ?? '').trim();
  const A = net.devices.get(fromId);
  const st = A?.rt.voice;
  if (!st || st.state !== 'registered' || !st.number) return { result: 'unregistered', detail: st?.reason ? REASONS[st.reason] : '등록 안 됨' };
  if (!/^[0-9*#+]+$/.test(number)) return { result: 'notfound', detail: '번호 형식 오류' };
  const cme = net.devices.get(st.cme);
  if (!isCme(cme)) return { result: 'unregistered', detail: 'CUCME 없음' };
  const local = localCall(net, A, cme, number, opt);
  if (local) return local;
  const m = matchPeer(cme.cfg.voice, number);
  if (!m) return { result: 'notfound', detail: `${cme.id}: ${number} 에 맞는 ephone-dn·dial-peer 없음` };
  const tgt = m.p.target;
  if (tgt == null) return { result: 'unreachable', detail: `dial-peer ${m.tag} 에 session target 없음`, via: m.tag };
  const src = sourceFor(net, cme, tgt);
  const rcme = exchange(net, cme, src, tgt, 'tcp', 1720);
  if (!rcme || rcme === cme || !rcme.cfg.voice) return { result: 'unreachable', detail: `${cme.id} → ${fmtIPv4(tgt)} (H.323) 연결 실패`, via: m.tag };
  const inb = inboundPeer(rcme.cfg.voice, st.number);
  const c1 = m.p.codec || DEFAULT_CODEC, c2 = inb ? inb.codec || DEFAULT_CODEC : null;
  if (c2 && c1 !== c2) return { result: 'unreachable', detail: `코덱 불일치 (${cme.id} ${c1}, ${rcme.id} ${c2})`, via: m.tag };
  if (!isCme(rcme)) return { result: 'notfound', detail: `${rcme.id}: telephony-service 없음`, via: m.tag };
  const far = localCall(net, A, rcme, number, opt);
  if (!far) return { result: 'notfound', detail: `${rcme.id}: ${number} 없음`, via: m.tag };
  return { ...far, via: m.tag };
}

// ---------- call control (API for the phone window, tests and labs) ----------
export function placeCall(net, fromId, number) {
  hangUp(net, fromId, { quiet: true });
  const r = callCheck(net, fromId, number);
  if (r.result === 'connected') {
    const st = (net.rt.voip ||= { calls: [] });
    st.calls.push({ a: fromId, b: r.peer, number: String(number).trim(), from: net.devices.get(fromId).rt.voice.number, t: Date.now() });
    net.emit('change', {});
  }
  return { ...r, text: CALL_RESULTS[r.result] };
}

export function hangUp(net, id, { quiet = false } = {}) {
  const st = net.rt.voip;
  if (!st) return false;
  const n = st.calls.length;
  st.calls = st.calls.filter((c) => c.a !== id && c.b !== id);
  const changed = st.calls.length !== n;
  if (changed && !quiet) net.emit('change', {});
  return changed;
}

export function activeCalls(net) {
  return [...(net.rt.voip?.calls || [])];
}

// state for the phone window: registration, lines, current call
export function phoneStatus(net, id) {
  const d = net.devices.get(id);
  if (!d) return null;
  const st = d.rt.voice || { state: 'unregistered', reason: isVoiceEndpoint(d) ? 'noip' : null, lines: [] };
  const c = inCall(net, id);
  let call = null;
  if (c) {
    const other = c.a === id ? c.b : c.a;
    call = { peer: other, number: c.a === id ? c.number : c.from, direction: c.a === id ? 'out' : 'in', since: c.t };
  }
  return { ...st, registered: st.state === 'registered', reasonText: st.reason ? REASONS[st.reason] : '', call };
}
