// [voip] "show" output for CUCME, dial-peers, PoE, QoS trust and phone CDP entries.
import { fmtIPv4 } from '../util/ip.js';
import { shortIf } from '../model.js';
import { activeCalls, normMac, DEFAULT_CODEC, PHONE_MODEL } from '../engine/voice.js';
import { phoneUplink } from '../engine/voice-l2.js';

const ip = fmtIPv4;
const pad = (s, n) => String(s).padEnd(n);
const macUp = (m) => normMac(m).toUpperCase();
const sep = (m) => `SEP${normMac(m).replace(/\./g, '').toUpperCase()}`;

const sorted = (o) => Object.keys(o || {}).map(Number).sort((a, b) => a - b);

function callOf(net, devId) {
  return activeCalls(net).find((c) => c.a === devId || c.b === devId) || null;
}

// ---------------------------------------------------------------- ephone ----
export function showEphone(net, d, filter) {
  const V = d.cfg.voice;
  if (!V?.ts && !Object.keys(V?.ephones || {}).length) return '';
  const reg = d.rt.voiceReg || new Map();
  const out = [];
  for (const tag of sorted(V.ephones)) {
    const e = V.ephones[tag];
    const r = reg.get(tag);
    if (filter === 'registered' && !r) continue;
    if (filter === 'unregistered' && r) continue;
    const call = r ? callOf(net, r.dev) : null;
    const L = [];
    L.push(`ephone-${tag}[${tag - 1}] Mac:${e.mac ? macUp(e.mac) : '0000.0000.0000'} TCP socket:[${r ? tag : -1}] activeLine:${call ? 1 : 0} whisperLine:0 ${r ? 'REGISTERED in SCCP ver 12/12 max_streams=3' : 'UNREGISTERED'}`);
    L.push(`mediaActive:${call ? 1 : 0} whisper_mediaActive:0 startMedia:${call ? 1 : 0} offhook:${call ? 1 : 0} ringing:0 reset:0 reset_sent:0 paging 0 debug:0 caps:8`);
    L.push(`IP:${r ? ip(r.ip) : '0.0.0.0'}${r ? ' *' : ''} ${e.type || r?.model || PHONE_MODEL}  keepalive ${r ? 3 : 0} max_line 6 available_line 6`);
    for (const b of [...e.buttons].sort((x, y) => x.btn - y.btn)) {
      const n = V.dns[b.dn];
      L.push(`button ${b.btn}: cw:1 ccw:(0 0)`);
      L.push(`  dn ${b.dn}  number ${n?.number ?? '(none)'} CH1   ${call && b.btn === 1 ? 'CONNECTED' : 'IDLE'}         CH2   IDLE`);
    }
    if (r) L.push('Preferred Codec: g711ulaw');
    out.push(L.join('\n'));
  }
  return out.join('\n\n');
}

export function showEphoneSummary(net, d) {
  const V = d.cfg.voice;
  const reg = d.rt.voiceReg || new Map();
  const L = ['hairpin_block:', ''];
  for (const tag of sorted(V?.ephones)) {
    const e = V.ephones[tag];
    const r = reg.get(tag);
    L.push(`ephone-${tag} Mac:${e.mac ? macUp(e.mac) : '0000.0000.0000'} TCP socket:[${r ? tag : -1}] activeLine:0 ${r ? 'REGISTERED' : 'UNREGISTERED'} IP:${r ? ip(r.ip) : '0.0.0.0'}`);
  }
  L.push('', `Max ${V?.ts?.maxEphones ?? 0}, Registered ${reg.size}, Unregistered ${Object.keys(V?.ephones || {}).length - reg.size}, Deceased 0`);
  return L.join('\n');
}

// ------------------------------------------------------------- ephone-dn ----
export function showEphoneDn(net, d, summary) {
  const V = d.cfg.voice;
  if (!V) return '';
  const owner = (tag) => sorted(V.ephones).find((t) => V.ephones[t].buttons.some((b) => b.dn === tag));
  if (summary) {
    const L = ['Name                     ST      VDN TYPE        DN   NUMBER', '---------------------    ----    --- ----        ---  ------'];
    for (const tag of sorted(V.dns)) {
      const n = V.dns[tag];
      const e = owner(tag);
      const reg = e != null && (d.rt.voiceReg || new Map()).has(e);
      L.push(`${pad(n.name || `ephone-dn ${tag}`, 25)}${pad(reg ? 'IDLE' : 'DOWN', 8)}${pad('', 4)}${pad('SCCP', 12)}${pad(tag, 5)}${n.number ?? ''}`);
    }
    return L.join('\n');
  }
  const out = [];
  for (const tag of sorted(V.dns)) {
    const n = V.dns[tag];
    const L = [`ephone-dn ${tag}${n.lines ? ' ' + n.lines : ''}`];
    if (n.number != null) L.push(`number ${n.number}`);
    if (n.name) L.push(`name ${n.name}`);
    if (n.label) L.push(`label ${n.label}`);
    L.push('preference 0 secondary 9', 'huntstop', 'call-waiting beep');
    const e = owner(tag);
    L.push(e != null ? `ephone ${e} button` : 'not assigned to any ephone');
    out.push(L.join('\n'));
  }
  return out.join('\n\n');
}

// ------------------------------------------------------ telephony-service ----
export function showTelephony(net, d, what) {
  const V = d.cfg.voice;
  if (!V?.ts) return 'telephony-service is not configured';
  if (what === 'ephone-dn') return showEphoneDn(net, d, false);
  if (what === 'ephone') {
    const out = [];
    for (const tag of sorted(V.ephones)) {
      const e = V.ephones[tag];
      const L = [`Number of Configured ephones ${Object.keys(V.ephones).length} (Registered ${(d.rt.voiceReg || new Map()).size})`, `ephone ${tag}`];
      if (e.mac) L.push(`Device Security Mode: Non-Secure`, `mac-address ${macUp(e.mac)}`);
      if (e.type) L.push(`type ${e.type}`);
      for (const b of [...e.buttons].sort((x, y) => x.btn - y.btn)) L.push(`button ${b.btn}:${b.dn}`);
      L.push('keepalive 30 auxiliary 30');
      out.push(L.join('\n'));
    }
    return out.join('\n\n');
  }
  const ts = V.ts;
  const L = ['CONFIG (Version=8.6)', '=====================', 'Version 8.6', 'Cisco Unified Communications Manager Express', 'For on-line documentation please go to www.cisco.com/go/ccme', ''];
  L.push(ts.srcIp != null ? `ip source-address ${ip(ts.srcIp)} port ${ts.port || 2000}` : 'ip source-address 0.0.0.0 port 2000');
  L.push(`max-ephones ${ts.maxEphones}`, `max-dn ${ts.maxDn}`, 'max-conferences 8 gain -6', 'dspfarm units 0', 'dspfarm transcode sessions 0', 'conference software');
  L.push(`hunt-group report delay 1 hours`, `keepalive 30 auxiliary 30`, `timeout interdigit 10`, `timeout busy 10`, `timeout ringing 180`);
  L.push(`system message ${ts.message ?? ''}`);
  L.push(`auto-reg-ephone ${ts.autoReg ? 'enabled' : 'disabled'}`);
  if (ts.autoAssign.length) for (const r of ts.autoAssign) L.push(`auto assign ${r.from} to ${r.to}${r.type ? ' type ' + r.type : ''}`);
  else L.push('auto assign: not configured');
  L.push(`cnf-file location: system:`, `cnf-file option: PER-PHONETYPE`, ts.cnf ? `cnf-files version-stamp ${ts.cnf}` : 'cnf-files not created');
  L.push(`Number of ephones configured ${Object.keys(V.ephones).length}, registered ${(d.rt.voiceReg || new Map()).size}`);
  if (what === 'all') L.push('', showEphoneDn(net, d, false), '', showEphone(net, d));
  return L.join('\n');
}

// -------------------------------------------------------------- dial-peer ----
export function showDialPeer(d, summary, only) {
  const V = d.cfg.voice;
  const peers = V?.peers || {};
  if (summary) {
    const L = ['dial-peer hunt 0', '             AD                                    PRE PASS                OUT', 'TAG    TYPE  MIN  OPER PREFIX    DEST-PATTERN      FER THRU SESS-TARGET    STAT PORT'];
    // CME builds one POTS dial-peer per ephone-dn number
    let k = 20001;
    for (const tag of sorted(V?.dns)) {
      const n = V.dns[tag];
      if (n.number == null) continue;
      L.push(`${pad(k++, 7)}${pad('pots', 6)}${pad('up', 5)}${pad('up', 5)}${pad('', 10)}${pad(n.number + '$', 18)}${pad(0, 4)}${pad('', 5)}${pad('', 15)}${pad('up', 5)}50/0/${tag}`);
    }
    for (const tag of sorted(peers)) {
      const p = peers[tag];
      const oper = p.shutdown ? 'down' : p.pattern && (p.kind === 'pots' ? p.port : p.target != null) ? 'up' : 'down';
      L.push(`${pad(tag, 7)}${pad(p.kind, 6)}${pad(p.shutdown ? 'down' : 'up', 5)}${pad(oper, 5)}${pad('', 10)}${pad(p.pattern || '', 18)}${pad(p.preference ?? 0, 4)}${pad(p.kind === 'voip' ? 'syst' : '', 5)}${pad(p.target != null ? `ipv4:${ip(p.target)}` : '', 15)}${pad('', 5)}${p.port || ''}`);
    }
    return L.join('\n');
  }
  const out = [];
  for (const tag of sorted(peers)) {
    if (only != null && tag !== only) continue;
    const p = peers[tag];
    const L = [`VoiceOverIpPeer${tag}`.replace('VoiceOverIp', p.kind === 'voip' ? 'VoiceOverIp' : 'VoiceEncap'), `        peer type = voice, information type = voice,`, `        description = \`${p.description || ''}',`, `        tag = ${tag}, destination-pattern = \`${p.pattern || ''}',`, `        preference=${p.preference ?? 0}`, `        Admin state is ${p.shutdown ? 'down' : 'up'}, Operation state is ${p.shutdown ? 'down' : 'up'},`];
    if (p.kind === 'voip') L.push(`        session-target = \`${p.target != null ? `ipv4:${ip(p.target)}` : ''}', technology prefix: `, `        session-protocol = cisco, session-transport = system,`, `        codec = ${p.codec || DEFAULT_CODEC},   payload size =  ${/g711/.test(p.codec || '') ? 160 : 20} bytes,`);
    else L.push(`        port = ${p.port || ''},`);
    out.push(L.join('\n'));
  }
  return out.join('\n\n') || (only != null ? `% dial-peer ${only} not found` : '');
}

export function showCallActive(net, d) {
  const calls = activeCalls(net).filter((c) => [c.a, c.b].some((id) => net.devices.get(id)?.rt.voice?.cme === d.id));
  const L = ['<ID>: <CallID> <start>ms.<index> (<start>) +<connect> pid:<peer_id> <dir> <addr> <state>', '  dur hh:mm:ss tx:<packets>/<bytes> rx:<packets>/<bytes> dscp:<packets violation> media:<packets violation> audio tos:<audio tos value> video tos:<video tos value>', '  IP <ip>:<udp> rtt:<time>ms pl:<play>/<gap>ms lost:<lost>/<early>/<late>', '  delay:<last>/<min>/<max>ms <codec> <textrelay> <transcoded', ''];
  L.push(`Telephony call-legs: ${calls.length * 2}`, 'SIP call-legs: 0', 'H323 call-legs: 0', 'Call agent controlled call-legs: 0', 'SCCP call-legs: 0', 'Multicast call-legs: 0', `Total call-legs: ${calls.length * 2}`);
  calls.forEach((c, k) => {
    L.push(`${1000 + k * 2} : ${k + 1} 0ms.1 +0 pid:20001 Answer ${c.from ?? ''} active`, ` dur 00:00:${String(Math.min(59, Math.floor((Date.now() - c.t) / 1000))).padStart(2, '0')} tx:0/0 rx:0/0`);
    L.push(`${1001 + k * 2} : ${k + 1} 0ms.2 +0 pid:20002 Originate ${c.number} active`);
  });
  return L.join('\n');
}

// --------------------------------------------------------------- PoE / QoS ----
const isSwitch = (d) => d.type === 'switch' || d.type === 'l3switch';

function poweredDevice(net, d, i) {
  if (!i.rt.peer) return null;
  const pd = net.devices.get(i.rt.peer.dev);
  if (pd?.type !== 'phone' || pd.rt.power !== 'poe') return null;
  const up = phoneUplink(net, pd);
  return up && up.dev === d && up.iface === i ? pd : null;
}

export function showPowerInline(net, d, only) {
  if (!isSwitch(d)) return null;
  const rows = [];
  let used = 0;
  for (const i of d.physicalPorts()) {
    if (only && i.name !== only) continue;
    if (!/^FastEthernet/.test(i.name) && !only) continue;
    const mode = i.voip?.power?.mode || 'auto';
    const ph = poweredDevice(net, d, i);
    const w = ph ? 6.3 : 0;
    used += w;
    const max = i.voip?.power?.max != null ? (i.voip.power.max / 1000).toFixed(1) : '15.4';
    rows.push(`${pad(shortIf(i.name), 10)}${pad(mode, 7)}${pad(mode === 'never' ? 'off' : ph ? 'on' : 'off', 11)}${pad(w.toFixed(1), 8)}${pad(ph ? `IP Phone ${PHONE_MODEL}` : 'n/a', 20)}${pad('n/a', 6)}${max}`);
  }
  const total = 370;
  return [`Available:${total.toFixed(1)}(w)  Used:${used.toFixed(1)}(w)  Remaining:${(total - used).toFixed(1)}(w)`, '', 'Interface Admin  Oper       Power   Device              Class Max', '                           (Watts)                            ', '--------- ------ ---------- ------- ------------------- ----- ----', ...rows].join('\n');
}

export function showMlsQos(d) {
  if (!isSwitch(d)) return null;
  return d.cfg.voice?.mlsQos ? 'QoS is enabled\nQoS ip packet dscp rewrite is enabled' : 'QoS is disabled\nQoS ip packet dscp rewrite is enabled';
}

export function showMlsQosIf(net, d, only) {
  if (!isSwitch(d)) return null;
  const out = [];
  for (const i of d.physicalPorts()) {
    if (only && i.name !== only) continue;
    const v = i.voip || {};
    const cfgTrust = v.trust ? `trust ${v.trust}` : 'not trusted';
    // with "trust device cisco-phone" the port trusts only while a phone is seen over CDP
    const phone = i.rt.peer && net.devices.get(i.rt.peer.dev)?.type === 'phone' && d.cfg.cdpRun && i.cdp !== false;
    const state = !d.cfg.voice?.mlsQos ? 'not trusted' : v.trustDevice && !phone ? 'not trusted' : cfgTrust;
    out.push([i.name, `trust state: ${state}`, `trust mode: ${cfgTrust}`, `trust enabled flag: ${v.trust ? 'ena' : 'dis'}`, 'COS override: dis', 'default COS: 0', 'DSCP Mutation Map: Default DSCP Mutation Map', `Trust device: ${v.trustDevice || 'none'}`, 'qos mode: port-based'].join('\n'));
  }
  return out.join('\n\n');
}

// --------------------------------------------------------------- CDP rows ----
// a phone answers CDP on its switch port (used by show cdp neighbors)
export function cdpPhoneLines(net, d, i, pd, detail) {
  const up = phoneUplink(net, pd);
  if (!up || up.dev !== d || up.iface !== i) return [];
  const mac = pd.iface('Switch').mac;
  if (detail) {
    return ['', `Device ID: ${sep(mac)}`, 'Entry address(es): ', `  IP address : ${pd.host.ip != null ? ip(pd.host.ip) : '0.0.0.0'}`, `Platform: Cisco IP Phone ${PHONE_MODEL},  Capabilities: Host Phone Two-port Mac Relay`, `Interface: ${i.name},  Port ID (outgoing port): Port 1`, 'Holdtime: 163', '', 'Version :', 'P0030801SR02', '', 'advertisement version: 2', `Native VLAN: ${i.accessVlan}`, `Voice VLAN: ${i.voiceVlan ?? 'none'}`, ''];
  }
  return [`${pad(sep(mac), 17)}${pad(shortIf(i.name), 12)}${pad(163, 11)}${pad('H P M', 13)}${pad('IP Phone', 12)}Port 1`];
}
