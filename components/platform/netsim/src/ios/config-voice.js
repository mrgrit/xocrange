// [voip] CLI for Cisco Unified CME and voice-ready access ports:
//   telephony-service (max-ephones, max-dn, ip source-address, auto assign, system message,
//   create cnf-files), ephone-dn, ephone, dial-peer voice, voice service voip,
//   DHCP "option 150 ip", switch "mls qos", "mls qos trust", "power inline", "auto qos voip",
//   and the matching show commands.
// registerVoice(G) adds the commands and returns the prompts of its submodes.
import { parseIPv4 } from '../util/ip.js';
import { HELP } from './help.js';
import { voiceCfg, newTelephony, normMac } from '../engine/voice.js';
import * as V from './show-voice.js';

const C = 'config';
const SH = ['user', 'exec'];
const TS = 'telephony';
const DN = 'ephone-dn';
const EP = 'ephone';
const DP = 'dial-peer';
const VS = 'voice-service';

const PROMPTS = {
  [TS]: '(config-telephony)#',
  [DN]: '(config-ephone-dn)#',
  [EP]: '(config-ephone)#',
  [DP]: '(config-dial-peer)#',
  [VS]: '(conf-voi-serv)#',
};

const MORE_HELP = {
  'telephony-service': 'Configure Cisco IP Phone Telephony Service',
  'ephone-dn': 'Configure Cisco IP Phone Directory Number',
  ephone: 'Configure Cisco IP Phone',
  'dial-peer': 'Dial Map (Peer) configuration commands',
  'max-ephones': 'Define max number of IP phones',
  'max-dn': 'Maximum number of directory numbers supported',
  'source-address': 'Define IP address and port for SCCP',
  assign: 'Define ephone-dn tag range for auto assignment',
  'auto-reg-ephone': 'Allow Auto-Registration for ephones',
  'cnf-files': 'Build XML configuration files for SCCP phones',
  message: 'Define system text message for IP phones',
  number: 'Define E.164 telephone number',
  'mac-address': 'Define MAC address of the IP phone',
  button: 'Configure button-number:dn-tag association',
  'destination-pattern': 'A full E.164 telephone number prefix',
  session: 'The session for this peer',
  target: 'Target of the session for this peer',
  codec: 'The codec rate to be attempted',
  qos: 'Quality of Service',
  trust: 'Trust state for the port',
  device: 'Trusted device class',
  'cisco-phone': 'Cisco IP Phone',
  power: 'Power configuration',
  inline: 'Inline power configuration',
  option: 'Raw DHCP options',
  voice: 'Voice configuration',
  ephones: 'Cisco IP phones',
  registered: 'Registered phones',
  auto: 'Define automatic assignment',
  create: 'Create configuration files',
  system: 'Define system parameters',
  keepalive: 'Define keepalive timeout period',
  'max-conferences': 'Define max number of three-party conferences',
  'transfer-system': 'Define call transfer method',
  'transfer-pattern': 'Define valid call transfer destinations',
  voicemail: 'Define voicemail access number',
  'dialplan-pattern': 'Define E.164 telephone number prefix',
  'time-format': 'Define time display format on IP phones',
  'date-format': 'Define date display format on IP phones',
  load: 'Define phone firmware file name',
  url: 'Define service URLs for IP phones',
  'secondary-dialtone': 'Define secondary dial tone digit',
  timeouts: 'Define timeout values',
  web: 'Define web administration parameters',
  reset: 'Reset IP phones',
  restart: 'Restart IP phones',
  'answer-address': 'The calling number to match for incoming calls',
  'dtmf-relay': 'Transport DTMF digits separately',
  'forward-digits': 'Number of digits to forward',
  incoming: 'Incoming called number',
  port: 'The voice port of this peer',
  preference: 'Preference order of this peer',
  prefix: 'Digits to prefix before dialing',
  vad: 'Voice activity detection',
  label: 'Define label text for this directory number',
  'dual-line': 'Dual-line directory number',
  'octo-line': 'Octo-line directory number',
  'ip-precedence': 'Trust IP precedence',
  extend: 'Priority of frames from the attached device',
};

const ifs = (s) => (s.ctx.ifaces || []).map((n) => s.dev.iface(n)).filter(Boolean);
const isSwitch = (d) => d.type === 'switch' || d.type === 'l3switch';
const isRouter = (d) => d.type === 'router';
const ts = (s) => voiceCfg(s.dev).ts;
const VALID_CODECS = ['g711ulaw', 'g711alaw', 'g729r8', 'g729br8', 'g726r16', 'g726r24', 'g726r32', 'g723r53', 'g723r63', 'g728', 'ilbc', 'clear-channel'];

function rawStore(list, raw, neg) {
  const base = raw.trim().replace(/^no\s+/, '').replace(/\s+/g, ' ');
  const k = list.findIndex((x) => x.split(' ')[0] === base.split(' ')[0]);
  if (k >= 0) list.splice(k, 1);
  if (!neg) list.push(base);
}

export function registerVoice(G) {
  for (const [k, v] of Object.entries(MORE_HELP)) if (!(k in HELP)) HELP[k] = v;

  // ================= global =================
  G.add(C, 'telephony-service', (s, a, neg) => {
    if (!isRouter(s.dev)) return { invalidAt: 0 };
    const v = voiceCfg(s.dev);
    if (neg) { v.ts = null; return; }
    v.ts ||= newTelephony();
    s.setMode(TS, {});
  });
  G.add(C, 'ephone-dn <t:1-1000> [(dual-line|octo-line)]', (s, a, neg) => {
    if (!isRouter(s.dev)) return { invalidAt: 0 };
    const v = voiceCfg(s.dev);
    if (neg) {
      delete v.dns[a.t];
      for (const e of Object.values(v.ephones)) e.buttons = e.buttons.filter((b) => b.dn !== a.t);
      return;
    }
    const max = v.ts?.maxDn ?? 0;
    if (!v.dns[a.t] && a.t > max) return `% ephone-dn ${a.t} exceeds max-dn (${max}) configured under telephony-service`;
    const lines = a.has('dual-line') ? 'dual-line' : a.has('octo-line') ? 'octo-line' : null;
    const fresh = !v.dns[a.t];
    v.dns[a.t] ||= { number: null, name: null };
    if (lines) v.dns[a.t].lines = lines;
    s.setMode(DN, { dn: a.t });
    if (fresh && !s.net.quiet) s.net.log(s.dev, `%LINK-3-UPDOWN: Interface ephone_dsp DN ${a.t}.1, changed state to up`);
  });
  G.add(C, 'ephone <t:1-1000>', (s, a, neg) => {
    if (!isRouter(s.dev)) return { invalidAt: 0 };
    const v = voiceCfg(s.dev);
    if (neg) { delete v.ephones[a.t]; return; }
    const max = v.ts?.maxEphones ?? 0;
    if (!v.ephones[a.t] && a.t > max) return `% ephone ${a.t} exceeds max-ephones (${max}) configured under telephony-service`;
    v.ephones[a.t] ||= { mac: null, type: null, buttons: [] };
    s.setMode(EP, { ephone: a.t });
  });
  G.add(C, 'dial-peer voice <t:1-2147483647> (voip|pots)', (s, a, neg) => {
    if (!isRouter(s.dev)) return { invalidAt: 0 };
    const v = voiceCfg(s.dev);
    const kind = a.has('voip') ? 'voip' : 'pots';
    if (neg) { delete v.peers[a.t]; return; }
    if (v.peers[a.t] && v.peers[a.t].kind !== kind) return `% dial-peer ${a.t} is already configured as ${v.peers[a.t].kind}`;
    v.peers[a.t] ||= { kind, pattern: null, target: null, codec: null, extra: [] };
    s.setMode(DP, { peer: a.t });
  });
  G.add(C, 'dial-peer voice <t:1-2147483647>', (s, a, neg) => { delete voiceCfg(s.dev).peers[a.t]; }, { noOnly: true });
  G.add(C, 'voice service voip', (s, a, neg) => {
    if (!isRouter(s.dev)) return { invalidAt: 0 };
    const v = voiceCfg(s.dev);
    if (neg) { v.service = null; return; }
    v.service ||= [];
    s.setMode(VS, {});
  });
  G.add(VS, '(allow-connections|h323|sip|fax|modem|supplementary-service) [<x:LINE>]', (s, a, neg, raw) => rawStore(voiceCfg(s.dev).service, raw, neg));
  G.add(C, 'tftp-server <x:LINE>', (s, a, neg, raw) => {
    if (!isRouter(s.dev)) return { invalidAt: 0 };
    const list = voiceCfg(s.dev).extra;
    const base = raw.trim().replace(/^no\s+/, '').replace(/\s+/g, ' ');
    const k = list.indexOf(base);
    if (k >= 0) list.splice(k, 1);
    if (!neg) list.push(base);
  });
  G.add(C, 'mls qos', (s, a, neg) => {
    if (!isSwitch(s.dev)) return { invalidAt: 0 };
    voiceCfg(s.dev).mlsQos = !neg;
  });

  // ================= telephony-service =================
  G.add(TS, 'max-ephones <n:1-1000>', (s, a, neg) => { ts(s).maxEphones = neg ? 0 : a.n; });
  G.add(TS, 'max-dn <n:1-1000> [(preference|no-reg) <x:LINE>]', (s, a, neg) => {
    const v = voiceCfg(s.dev);
    const top = Math.max(0, ...Object.keys(v.dns).map(Number));
    if (!neg && a.n < top) return `% max-dn ${a.n} is less than the highest configured ephone-dn (${top})`;
    ts(s).maxDn = neg ? 0 : a.n;
  });
  G.add(TS, 'ip source-address <a:A.B.C.D> [port <p:2000-9999>] [secondary <b:A.B.C.D>]', (s, a, neg) => {
    const t = ts(s);
    if (neg) { t.srcIp = null; t.port = 2000; return; }
    t.srcIp = a.a;
    t.port = a.p ?? 2000;
  });
  G.add(TS, 'ip source-address', (s, a, neg) => { ts(s).srcIp = null; ts(s).port = 2000; }, { noOnly: true });
  G.add(TS, 'auto assign <a:1-1000> to <b:1-1000> [type <t:WORD>]', (s, a, neg) => {
    const t = ts(s);
    if (a.b < a.a) return '% Invalid range';
    t.autoAssign = t.autoAssign.filter((r) => !(r.from === a.a && r.to === a.b));
    if (!neg) t.autoAssign.push({ from: a.a, to: a.b, type: a.t || null });
  });
  G.add(TS, 'auto assign', (s, a, neg) => { ts(s).autoAssign = []; }, { noOnly: true });
  G.add(TS, 'auto-reg-ephone', (s, a, neg) => { ts(s).autoReg = !neg; });
  G.add(TS, 'create cnf-files [version-stamp <x:LINE>]', (s, a, neg) => {
    if (neg) { ts(s).cnf = null; return; }
    ts(s).cnf = a.x?.trim() || 'Jan 01 2002 00:00:00';
    return s.net.quiet ? '' : 'Creating CNF files';
  });
  G.add(TS, 'system message <t:LINE>', (s, a, neg) => { ts(s).message = neg ? null : a.t.trim(); });
  G.add(TS, 'system message', (s, a, neg) => { ts(s).message = null; }, { noOnly: true });
  G.add(TS, '(keepalive|max-conferences|transfer-system|transfer-pattern|voicemail|dialplan-pattern|time-format|date-format|load|url|secondary-dialtone|timeouts|web) <x:LINE>', (s, a, neg, raw) => rawStore(ts(s).extra, raw, neg));
  G.add(TS, '(reset|restart) (all|<x:LINE>)', () => '');

  // ================= ephone-dn =================
  const dn = (s) => voiceCfg(s.dev).dns[s.ctx.dn];
  G.add(DN, 'number <n:WORD> [secondary <x:WORD>] [no-reg [(both|primary)]]', (s, a, neg) => {
    if (neg) { dn(s).number = null; return; }
    if (!/^[0-9*#+]{1,32}$/.test(a.n)) return { invalidAt: 1 };
    const v = voiceCfg(s.dev);
    const other = Object.entries(v.dns).find(([t, x]) => Number(t) !== s.ctx.dn && x.number === a.n);
    if (other) return `% Number ${a.n} is already assigned to ephone-dn ${other[0]}`;
    dn(s).number = a.n;
  });
  G.add(DN, 'number', (s) => { dn(s).number = null; }, { noOnly: true });
  G.add(DN, 'name <t:LINE>', (s, a, neg) => { dn(s).name = neg ? null : a.t.trim(); });
  G.add(DN, 'name', (s) => { dn(s).name = null; }, { noOnly: true });
  G.add(DN, 'label <t:LINE>', (s, a, neg) => { dn(s).label = neg ? null : a.t.trim(); });
  G.add(DN, 'description <t:LINE>', (s, a, neg) => { dn(s).description = neg ? null : a.t.trim(); });

  // ================= ephone =================
  const ep = (s) => voiceCfg(s.dev).ephones[s.ctx.ephone];
  G.add(EP, 'mac-address <m:MAC>', (s, a, neg) => {
    if (neg) { ep(s).mac = null; return; }
    const m = normMac(a.m);
    const v = voiceCfg(s.dev);
    const other = Object.entries(v.ephones).find(([t, e]) => Number(t) !== s.ctx.ephone && e.mac && normMac(e.mac) === m);
    if (other) return `% MAC address ${m.toUpperCase()} is already configured on ephone ${other[0]}`;
    ep(s).mac = m;
  });
  G.add(EP, 'mac-address', (s) => { ep(s).mac = null; }, { noOnly: true });
  G.add(EP, 'type <t:WORD> [addon <x:LINE>]', (s, a, neg) => { ep(s).type = neg ? null : a.t; });
  G.add(EP, 'type', (s) => { ep(s).type = null; }, { noOnly: true });
  G.add(EP, 'button <x:LINE>', (s, a, neg) => {
    const e = ep(s);
    if (neg) { e.buttons = []; return; }
    const v = voiceCfg(s.dev);
    const list = [];
    for (const tok of a.x.trim().split(/\s+/)) {
      const m = /^(\d+):(\d+)$/.exec(tok);
      if (!m) return { invalidAt: 1 };
      const b = { btn: Number(m[1]), dn: Number(m[2]) };
      if (!v.dns[b.dn]) return `% ephone-dn ${b.dn} is not configured`;
      if (b.btn < 1 || b.btn > 34) return { invalidAt: 1 };
      list.push(b);
    }
    for (const b of list) e.buttons = [...e.buttons.filter((x) => x.btn !== b.btn), b];
  });
  G.add(EP, 'button', (s) => { ep(s).buttons = []; }, { noOnly: true });
  G.add(EP, '(username|device-security-mode|description|keep-conference|codec) <x:LINE>', (s, a, neg, raw) => { const e = ep(s); e.extra ||= []; rawStore(e.extra, raw, neg); });
  G.add(EP, '(reset|restart)', () => '');

  // ================= dial-peer =================
  const dp = (s) => voiceCfg(s.dev).peers[s.ctx.peer];
  G.add(DP, 'destination-pattern <p:WORD>', (s, a, neg) => {
    if (neg) { dp(s).pattern = null; return; }
    if (!/^\+?[0-9.T*#$\[\]\-^,]+$/i.test(a.p)) return { invalidAt: 1 };
    dp(s).pattern = a.p.toUpperCase().replace(/[^0-9.T*#$\[\]\-^,+]/g, '');
  });
  G.add(DP, 'destination-pattern', (s) => { dp(s).pattern = null; }, { noOnly: true });
  G.add(DP, 'session target <t:WORD>', (s, a, neg) => {
    const p = dp(s);
    if (p.kind !== 'voip') return { invalidAt: 0 };
    if (neg) { p.target = null; p.targetPort = null; return; }
    const m = /^ipv4:(\d+\.\d+\.\d+\.\d+)(?::(\d+))?$/i.exec(a.t);
    const addr = m ? parseIPv4(m[1]) : null;
    if (addr == null) return { invalidAt: 2 };
    p.target = addr;
    p.targetPort = m[2] ? Number(m[2]) : null;
  });
  G.add(DP, 'session target', (s) => { dp(s).target = null; }, { noOnly: true });
  G.add(DP, 'codec <c:WORD> [bytes <b:10-320>]', (s, a, neg) => {
    const p = dp(s);
    if (p.kind !== 'voip') return { invalidAt: 0 };
    if (neg) { p.codec = null; p.bytes = null; return; }
    if (!VALID_CODECS.includes(a.c.toLowerCase())) return { invalidAt: 1 };
    p.codec = a.c.toLowerCase();
    p.bytes = a.b ?? null;
  });
  G.add(DP, 'codec', (s) => { dp(s).codec = null; }, { noOnly: true });
  G.add(DP, 'port <x:LINE>', (s, a, neg) => { const p = dp(s); if (p.kind !== 'pots') return { invalidAt: 0 }; p.port = neg ? null : a.x.trim(); });
  G.add(DP, 'description <t:LINE>', (s, a, neg) => { dp(s).description = neg ? null : a.t.trim(); });
  G.add(DP, 'preference <n:0-10>', (s, a, neg) => { dp(s).preference = neg ? null : a.n; });
  G.add(DP, 'shutdown', (s, a, neg) => { dp(s).shutdown = !neg; });
  G.add(DP, '(dtmf-relay|vad|forward-digits|prefix|incoming|answer-address|session protocol|ip qos) [<x:LINE>]', (s, a, neg, raw) => { const p = dp(s); p.extra ||= []; rawStore(p.extra, raw, neg); });

  // DHCP pool "option 150 ip A.B.C.D" is the generic option command in wireless/ios.js

  // ================= access port: QoS trust, PoE =================
  const vo = (i) => (i.voip ||= {});
  const swPorts = (s) => { const l = ifs(s); return isSwitch(s.dev) && l.every((i) => i.kind === 'eth') ? l : null; };
  G.add('if', 'mls qos trust (cos|dscp|ip-precedence)', (s, a, neg) => {
    const l = swPorts(s);
    if (!l) return { invalidAt: 0 };
    for (const i of l) vo(i).trust = neg ? null : a.$kw[a.$kw.length - 1];
  });
  G.add('if', 'mls qos trust device cisco-phone', (s, a, neg) => {
    const l = swPorts(s);
    if (!l) return { invalidAt: 0 };
    for (const i of l) vo(i).trustDevice = neg ? null : 'cisco-phone';
  });
  G.add('if', 'mls qos trust', (s, a, neg) => { const l = swPorts(s); if (!l) return { invalidAt: 0 }; for (const i of l) { vo(i).trust = null; vo(i).trustDevice = null; } }, { noOnly: true });
  G.add('if', 'power inline (auto|never|static) [max <m:4000-30000>]', (s, a, neg) => {
    const l = swPorts(s);
    if (!l) return { invalidAt: 0 };
    const mode = a.has('never') ? 'never' : a.has('static') ? 'static' : 'auto';
    for (const i of l) vo(i).power = neg ? null : { mode, max: a.m ?? null };
  });
  G.add('if', 'power inline', (s, a, neg) => { const l = swPorts(s); if (!l) return { invalidAt: 0 }; for (const i of l) vo(i).power = null; }, { noOnly: true });
  G.add('if', 'auto qos voip (cisco-phone|cisco-softphone|trust)', (s, a, neg) => {
    const l = swPorts(s);
    if (!l) return { invalidAt: 0 };
    for (const i of l) vo(i).autoQos = neg ? null : a.$kw[a.$kw.length - 1];
    if (!neg) voiceCfg(s.dev).mlsQos = true; // auto qos turns QoS on globally
  });
  G.add('if', 'switchport priority extend (cos <n:0-7>|trust)', (s, a, neg) => {
    const l = swPorts(s);
    if (!l) return { invalidAt: 0 };
    for (const i of l) vo(i).priorityExtend = neg ? null : a.n != null ? `cos ${a.n}` : 'trust';
  });

  // ================= show =================
  const sh = (pat, fn) => G.add(SH, `show ${pat}`, (s, a) => fn(s, a) ?? '% Invalid input detected');
  const cmeOnly = (fn) => (s, a) => (isRouter(s.dev) ? fn(s, a) : null);
  sh('ephone [(registered|unregistered)]', cmeOnly((s, a) => V.showEphone(s.net, s.dev, a.has('registered') ? 'registered' : a.has('unregistered') ? 'unregistered' : null)));
  sh('ephone summary', cmeOnly((s) => V.showEphoneSummary(s.net, s.dev)));
  sh('ephone-dn [summary]', cmeOnly((s, a) => V.showEphoneDn(s.net, s.dev, a.has('summary'))));
  sh('telephony-service [(ephone-dn|ephone|all)]', cmeOnly((s, a) => V.showTelephony(s.net, s.dev, ['ephone-dn', 'ephone', 'all'].find((x) => a.has(x)))));
  sh('dial-peer voice [summary]', cmeOnly((s, a) => V.showDialPeer(s.dev, a.has('summary'))));
  sh('dial-peer voice <t:1-2147483647>', cmeOnly((s, a) => V.showDialPeer(s.dev, false, a.t)));
  sh('call active voice [(brief|compact)]', cmeOnly((s) => V.showCallActive(s.net, s.dev)));
  sh('power inline [<if:INTF>]', (s, a) => V.showPowerInline(s.net, s.dev, a.if));
  sh('mls qos', (s) => V.showMlsQos(s.dev));
  sh('mls qos interface [<if:INTF>]', (s, a) => V.showMlsQosIf(s.net, s.dev, a.if));

  return PROMPTS;
}
