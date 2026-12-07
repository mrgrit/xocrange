// [voip] running-config lines for CUCME (telephony-service, ephone-dn, ephone),
// dial-peers, DHCP option 150, switch QoS trust and PoE. runconfig.js splices them in.
import { fmtIPv4 } from '../util/ip.js';

const ip = fmtIPv4;
const macOut = (m) => m.toUpperCase();

// inside "ip dhcp pool": "option 150 ip A.B.C.D"
export function poolVoiceLines(p) {
  const L = [];
  // pool options ("option 150 ip ...") are printed by wireless/ios.js poolOptionLines
  return L;
}

// global lines before the interfaces
export function voiceGlobalLines(d) {
  const V = d.cfg.voice;
  if (!V) return [];
  const L = [];
  if (V.mlsQos) L.push('mls qos', '!');
  for (const x of V.extra) if (/^tftp-server /.test(x)) L.push(x);
  if (V.extra.some((x) => /^tftp-server /.test(x))) L.push('!');
  return L;
}

// interface lines (switch ports)
export function voiceIfLines(i) {
  const v = i.voip;
  if (!v) return [];
  const L = [];
  if (v.priorityExtend) L.push(` switchport priority extend ${v.priorityExtend}`);
  if (v.autoQos) L.push(` auto qos voip ${v.autoQos}`);
  if (v.trust) L.push(` mls qos trust ${v.trust}`);
  if (v.trustDevice) L.push(` mls qos trust device ${v.trustDevice}`);
  if (v.power && (v.power.mode !== 'auto' || v.power.max != null)) L.push(` power inline ${v.power.mode}${v.power.max != null ? ` max ${v.power.max}` : ''}`);
  return L;
}

// voice service, dial-peers, telephony-service, ephone-dn, ephone (after the ACLs)
export function voiceBlocks(d) {
  const V = d.cfg.voice;
  if (!V) return [];
  const L = [];
  if (V.service) {
    L.push('voice service voip');
    for (const x of V.service) L.push(` ${x}`);
    L.push('!');
  }
  for (const tag of Object.keys(V.peers).map(Number).sort((a, b) => a - b)) {
    const p = V.peers[tag];
    L.push(`dial-peer voice ${tag} ${p.kind}`);
    if (p.description) L.push(` description ${p.description}`);
    if (p.pattern) L.push(` destination-pattern ${p.pattern}`);
    if (p.preference != null) L.push(` preference ${p.preference}`);
    if (p.port) L.push(` port ${p.port}`);
    if (p.target != null) L.push(` session target ipv4:${ip(p.target)}${p.targetPort ? ':' + p.targetPort : ''}`);
    for (const x of p.extra || []) L.push(` ${x}`);
    if (p.codec) L.push(` codec ${p.codec}${p.bytes ? ' bytes ' + p.bytes : ''}`);
    if (p.shutdown) L.push(' shutdown');
    L.push('!');
  }
  const ts = V.ts;
  if (ts) {
    L.push('telephony-service');
    if (ts.maxEphones) L.push(` max-ephones ${ts.maxEphones}`);
    if (ts.maxDn) L.push(` max-dn ${ts.maxDn}`);
    if (ts.srcIp != null) L.push(` ip source-address ${ip(ts.srcIp)} port ${ts.port || 2000}`);
    if (!ts.autoReg) L.push(' no auto-reg-ephone');
    for (const r of ts.autoAssign) L.push(` auto assign ${r.from} to ${r.to}${r.type ? ' type ' + r.type : ''}`);
    if (ts.message) L.push(` system message ${ts.message}`);
    for (const x of ts.extra) L.push(` ${x}`);
    if (ts.cnf) L.push(` create cnf-files version-stamp ${ts.cnf}`);
    L.push('!');
  }
  for (const tag of Object.keys(V.dns).map(Number).sort((a, b) => a - b)) {
    const n = V.dns[tag];
    L.push(`ephone-dn  ${tag}${n.lines ? ' ' + n.lines : ''}`);
    if (n.number != null) L.push(` number ${n.number}`);
    if (n.label) L.push(` label ${n.label}`);
    if (n.description) L.push(` description ${n.description}`);
    if (n.name) L.push(` name ${n.name}`);
    L.push('!');
  }
  for (const tag of Object.keys(V.ephones).map(Number).sort((a, b) => a - b)) {
    const e = V.ephones[tag];
    L.push(`ephone  ${tag}`);
    if (e.mac) L.push(` mac-address ${macOut(e.mac)}`);
    if (e.type) L.push(` type ${e.type}`);
    for (const x of e.extra || []) L.push(` ${x}`);
    if (e.buttons.length) L.push(` button  ${[...e.buttons].sort((a, b) => a.btn - b.btn).map((b) => `${b.btn}:${b.dn}`).join(' ')}`);
    L.push('!');
  }
  return L;
}
