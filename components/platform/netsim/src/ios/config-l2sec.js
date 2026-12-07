// CLI for Layer-2 security and MST: DHCP snooping, DAI, ARP ACLs, IP Source Guard,
// storm control, protected ports, err-disable recovery, MST region/instances.
// Registered from cli.js with registerL2Sec(G).
import { parseVlist } from './config.js';
import { HELP } from './help.js';
import { sec, isec, ERR_CAUSES } from '../engine/l2sec.js';
import * as SH from './show-l2sec.js';

export const L2SEC_PROMPTS = { mst: '(config-mst)#', 'arp-nacl': '(config-arp-nacl)#' };

const NEW_HELP = {
  snooping: 'DHCP Snooping',
  inspection: 'Arp Inspection configuration',
  trust: 'Configure trust',
  trusted: 'Received DHCP packets may contain relay info option with zero giaddr',
  'trust-all': 'Received DHCP packets may contain relay info option with zero giaddr',
  validate: 'Validate addresses',
  filter: 'Specify ARP acl to be applied',
  binding: 'Binding entries',
  recovery: 'Error disable recovery',
  cause: 'Enable error disable recovery for application',
  interval: 'Error disable recovery timer value',
  mst: 'Multiple spanning tree configuration',
  configuration: 'Enter MST configuration submode',
  instance: 'Map vlans to an MST instance',
  revision: 'Set configuration revision number',
  pending: 'Display the new MST configuration to be applied',
  current: 'Display the MST configuration currently used',
  abort: 'Exit region configuration mode, aborting changes',
  'storm-control': 'Storm configuration',
  broadcast: 'Broadcast address storm control',
  level: 'Filter level',
  protected: 'Configure an interface to be a protected port',
  verify: 'verify',
  source: 'source',
  relay: 'DHCP relay agent parameters',
  information: 'DHCP relay information option',
  option: 'DHCP option',
  name: 'Configure a name',
  permit: 'Specify packets to forward',
  deny: 'Specify packets to reject',
  any: 'Any address',
  host: 'A single host',
  limit: 'Rate limit',
  action: 'Action to take when a storm occurs',
  multicast: 'Multicast address storm control',
  unicast: 'Unicast address storm control',
  'port-security': 'Also filter on the source MAC address',
};

const isSw = (d) => d.type === 'switch' || d.type === 'l3switch';
const ifs = (s) => s.ctx.ifaces.map((n) => s.dev.iface(n)).filter(Boolean);

// instance lists such as "1", "1-3", "0,2"
export function parseInstList(str) {
  const out = [];
  for (const part of String(str).split(',')) {
    const m = /^(\d+)(?:-(\d+))?$/.exec(part.trim());
    if (!m) return null;
    const a = Number(m[1]), b = m[2] ? Number(m[2]) : a;
    if (b < a || b > 4094) return null;
    for (let k = a; k <= b; k++) out.push(k);
  }
  return out;
}

const fmtMac = (m) => {
  const hx = m.replace(/\./g, '').padStart(12, '0').toLowerCase();
  return `${hx.slice(0, 4)}.${hx.slice(4, 8)}.${hx.slice(8)}`;
};

function cloneMst(m) {
  return { name: m.name, revision: m.revision, map: new Map(m.map), prio: { ...m.prio } };
}

export function registerL2Sec(G) {
  for (const [k, v] of Object.entries(NEW_HELP)) if (!(k in HELP)) HELP[k] = v;
  const C = 'config';
  const I = 'if';
  const swOnly = (s, at) => (isSw(s.dev) ? null : { invalidAt: at });

  // ---------------- DHCP snooping ----------------
  G.add(C, 'ip dhcp snooping', (s, a, neg) => swOnly(s, 2) || void (sec(s.dev).snooping = !neg));
  G.add(C, 'ip dhcp snooping vlan <v:VLIST>', (s, a, neg) => {
    const bad = swOnly(s, 2);
    if (bad) return bad;
    const list = parseVlist(a.v);
    if (!list) return { invalidAt: 4 };
    const set = sec(s.dev).snoopVlans;
    for (const v of list) if (neg) set.delete(v); else set.add(v);
  });
  G.add(C, 'ip dhcp snooping information option', (s, a, neg) => swOnly(s, 2) || void (sec(s.dev).option82 = !neg));
  G.add(C, 'ip dhcp snooping database <x:LINE>', () => {}, { hidden: true });
  G.add(C, 'ip dhcp relay information trust-all', (s, a, neg) => { sec(s.dev).relayTrustAll = !neg; });
  G.add(C, 'ip source binding <m:MAC> vlan <v:1-4094> <ip:A.B.C.D> interface <if:INTF>', (s, a, neg) => {
    const bad = swOnly(s, 1);
    if (bad) return bad;
    const list = sec(s.dev).staticBindings;
    const mac = fmtMac(a.m);
    for (let k = list.length - 1; k >= 0; k--) if (list[k].mac === mac && list[k].vlan === a.v) list.splice(k, 1);
    if (!neg) list.push({ mac, vlan: a.v, ip: a.ip, port: a.if });
  });
  G.add(I, 'ip dhcp snooping trust', (s, a, neg) => { for (const i of ifs(s)) isec(i).snoopTrust = !neg; });
  G.add(I, 'ip dhcp snooping limit rate <r:1-2048>', (s, a, neg) => { for (const i of ifs(s)) isec(i).snoopRate = neg ? null : a.r; });
  G.add(I, 'ip dhcp snooping limit rate', (s, a, neg) => { if (neg) for (const i of ifs(s)) isec(i).snoopRate = null; }, { noOnly: true });
  G.add(I, 'ip dhcp relay information trusted', (s, a, neg) => { for (const i of ifs(s)) isec(i).relayTrusted = !neg; });

  // ---------------- Dynamic ARP Inspection ----------------
  G.add(C, 'ip arp inspection vlan <v:VLIST>', (s, a, neg) => {
    const bad = swOnly(s, 1);
    if (bad) return bad;
    const list = parseVlist(a.v);
    if (!list) return { invalidAt: 4 };
    const set = sec(s.dev).daiVlans;
    for (const v of list) if (neg) set.delete(v); else set.add(v);
  });
  const VAL = '(src-mac|dst-mac|ip)';
  G.add(C, `ip arp inspection validate ${VAL} [${VAL}] [${VAL}]`, (s, a, neg) => {
    const bad = swOnly(s, 1);
    if (bad) return bad;
    const set = sec(s.dev).daiValidate;
    const kws = a.$kw.slice(3);
    if (neg) { for (const k of kws) set.delete(k); return; }
    set.clear();
    for (const k of kws) set.add(k);
  });
  G.add(C, 'ip arp inspection validate', (s, a, neg) => { if (neg) sec(s.dev).daiValidate.clear(); }, { noOnly: true });
  G.add(C, 'ip arp inspection filter <n:WORD> vlan <v:VLIST> [static]', (s, a, neg) => {
    const bad = swOnly(s, 1);
    if (bad) return bad;
    const list = parseVlist(a.v);
    if (!list) return { invalidAt: 5 };
    const f = sec(s.dev).daiFilters;
    for (const v of list) {
      if (neg) { if (f[v]?.acl === a.n) delete f[v]; } else f[v] = { acl: a.n, static: a.has('static') };
    }
  });
  G.add(C, 'ip arp inspection log-buffer <x:LINE>', () => {}, { hidden: true });
  G.add(I, 'ip arp inspection trust', (s, a, neg) => { for (const i of ifs(s)) isec(i).daiTrust = !neg; });
  G.add(I, 'ip arp inspection limit (rate <r:0-2048>|none)', (s, a, neg) => { for (const i of ifs(s)) isec(i).daiRate = neg || a.has('none') ? null : a.r; });
  G.add(C, 'arp access-list <n:WORD>', (s, a, neg) => {
    const bad = swOnly(s, 0);
    if (bad) return bad;
    const acls = sec(s.dev).arpAcls;
    if (neg) { delete acls[a.n]; return; }
    if (!acls[a.n]) acls[a.n] = { entries: [] };
    s.setMode('arp-nacl', { arpAcl: a.n });
  });
  G.add('arp-nacl', '(permit|deny) ip (host <ip:A.B.C.D>|any) mac (host <m:MAC>|any) [log]', (s, a, neg) => {
    const acl = sec(s.dev).arpAcls[s.ctx.arpAcl];
    if (!acl) return;
    const e = { action: a.$kw[0], ip: a.ip ?? null, mac: a.m ? fmtMac(a.m) : null, log: a.has('log') };
    const same = (x) => x.action === e.action && x.ip === e.ip && x.mac === e.mac;
    acl.entries = acl.entries.filter((x) => !same(x));
    if (!neg) acl.entries.push(e);
  });

  // ---------------- IP Source Guard ----------------
  G.add(I, 'ip verify source [port-security]', (s, a, neg) => { for (const i of ifs(s)) isec(i).verifySource = neg ? null : a.has('port-security') ? 'ip-mac' : 'ip'; });

  // ---------------- storm control / protected ports ----------------
  G.add(I, 'storm-control (broadcast|multicast|unicast) level <x:WORD> [<y:WORD>]', (s, a, neg) => {
    const kind = a.$kw[1];
    const num = (t) => (t != null && /^\d+(\.\d+)?$/.test(t) && Number(t) <= 100 ? Number(t).toFixed(2) : null);
    const hi = num(a.x), lo = a.y != null ? num(a.y) : null;
    if (!neg && (hi == null || (a.y != null && lo == null))) return { invalidAt: 3 };
    for (const i of ifs(s)) { const st = isec(i).storm; if (neg) delete st[kind]; else st[kind] = { hi, lo }; }
  });
  G.add(I, 'storm-control (broadcast|multicast|unicast) level', (s, a, neg) => { if (neg) for (const i of ifs(s)) delete isec(i).storm[a.$kw[1]]; }, { noOnly: true });
  G.add(I, 'storm-control action (shutdown|trap)', (s, a, neg) => { for (const i of ifs(s)) isec(i).stormAction = neg ? null : a.$kw[2]; });
  G.add(I, 'switchport protected', (s, a, neg) => {
    for (const i of ifs(s)) { if (!i.switchport) return { invalidAt: 0 }; isec(i).protected = !neg; }
  });

  // ---------------- err-disable recovery ----------------
  G.add(C, 'errdisable recovery cause <c:WORD>', (s, a, neg) => {
    const c = a.c.toLowerCase();
    if (!ERR_CAUSES.includes(c)) return { invalidAt: 3 };
    const set = sec(s.dev).errRecovery.causes;
    if (c === 'all' && neg) { set.clear(); return; }
    if (neg) set.delete(c); else set.add(c);
  });
  G.add(C, 'errdisable recovery interval <n:30-86400>', (s, a, neg) => { sec(s.dev).errRecovery.interval = neg ? 300 : a.n; });

  // ---------------- MST ----------------
  G.add(C, 'spanning-tree mst configuration', (s, a, neg) => {
    const bad = swOnly(s, 0);
    if (bad) return bad;
    const m = sec(s.dev).mst;
    if (neg) { m.name = ''; m.revision = 0; m.map = new Map(); return; }
    s.setMode('mst', { mstSnap: cloneMst(m) });
  });
  const M = 'mst';
  G.add(M, 'name <n:WORD>', (s, a, neg) => { sec(s.dev).mst.name = neg ? '' : a.n; });
  G.add(M, 'revision <r:0-65535>', (s, a, neg) => { sec(s.dev).mst.revision = neg ? 0 : a.r; });
  G.add(M, 'instance <i:0-4094> vlan <v:VLIST>', (s, a, neg) => {
    const list = parseVlist(a.v);
    if (!list) return { invalidAt: 3 };
    const map = sec(s.dev).mst.map;
    for (const v of list) {
      if (neg) { if (map.get(v) === a.i) map.delete(v); } else if (a.i === 0) map.delete(v); else map.set(v, a.i);
    }
  });
  G.add(M, 'instance <i:1-4094>', (s, a, neg) => {
    if (!neg) return;
    const map = sec(s.dev).mst.map;
    for (const [v, k] of [...map]) if (k === a.i) map.delete(v);
  }, { noOnly: true });
  G.add(M, 'show [(current|pending)]', (s, a) => {
    const live = sec(s.dev).mst;
    if (a.has('current')) return SH.mstConfigText(s.ctx.mstSnap || live, 'Current');
    return SH.mstConfigText(live, 'Pending');
  }, { noForbidden: true });
  G.add(M, 'abort', (s) => {
    if (s.ctx.mstSnap) sec(s.dev).mst = cloneMst(s.ctx.mstSnap);
    s.setMode('config');
  }, { noForbidden: true });
  G.add(C, 'spanning-tree mst <l:VLIST> priority <p:0-61440>', (s, a, neg) => {
    const bad = swOnly(s, 0);
    if (bad) return bad;
    const list = parseInstList(a.l);
    if (!list) return { invalidAt: 2 };
    if (!neg && a.p % 4096) return '% Bridge Priority must be in increments of 4096.\n% Allowed values are:\n  0     4096  8192  12288 16384 20480 24576 28672\n  32768 36864 40960 45056 49152 53248 57344 61440';
    const pr = sec(s.dev).mst.prio;
    for (const k of list) { if (neg) delete pr[k]; else pr[k] = a.p; }
  });
  G.add(C, 'spanning-tree mst <l:VLIST> root (primary|secondary)', (s, a, neg) => {
    const bad = swOnly(s, 0);
    if (bad) return bad;
    const list = parseInstList(a.l);
    if (!list) return { invalidAt: 2 };
    const pr = sec(s.dev).mst.prio;
    for (const k of list) { if (neg) delete pr[k]; else pr[k] = a.has('primary') ? 24576 : 28672; }
  });
  G.add(C, 'spanning-tree mst (max-hops|hello-time|forward-time|max-age) <x:NUM>', () => {}, { hidden: true });
  G.add(I, 'spanning-tree mst <l:VLIST> cost <c:1-200000000>', (s, a, neg) => {
    const list = parseInstList(a.l);
    if (!list) return { invalidAt: 2 };
    for (const i of ifs(s)) for (const k of list) { const m = isec(i).mstCost; if (neg) delete m[k]; else m[k] = a.c; }
  });
  G.add(I, 'spanning-tree mst <l:VLIST> port-priority <p:0-240>', (s, a, neg) => {
    const list = parseInstList(a.l);
    if (!list) return { invalidAt: 2 };
    if (!neg && a.p % 16) return '% Port Priority in increments of 16 is required';
    for (const i of ifs(s)) for (const k of list) { const m = isec(i).mstPrio; if (neg) delete m[k]; else m[k] = a.p; }
  });

  // ---------------- show ----------------
  const SHM = ['user', 'exec'];
  const sh = (pat, fn) => G.add(SHM, `show ${pat}`, (s, a) => fn(s, a) ?? '% Invalid input detected');
  sh('ip dhcp snooping', (s) => SH.showSnooping(s.dev));
  sh('ip dhcp snooping binding', (s) => SH.showSnoopBinding(s.dev));
  sh('ip source binding', (s) => SH.showSnoopBinding(s.dev));
  sh('ip arp inspection [vlan <v:VLIST>]', (s, a) => SH.showDai(s.dev, a.v ? parseVlist(a.v) : null));
  sh('ip arp inspection interfaces', (s) => SH.showDaiInterfaces(s.dev));
  sh('ip verify source', (s) => SH.showVerifySource(s.dev));
  sh('spanning-tree mst configuration', (s) => (isSw(s.dev) ? SH.mstConfigText(sec(s.dev).mst) : null));
  sh('spanning-tree mst [<i:0-4094>]', (s, a) => SH.showMst(s.dev, a.i));
  sh('errdisable recovery', (s) => SH.showErrRecovery(s.net, s.dev));
  sh('storm-control [<if:INTF>]', (s, a) => SH.showStorm(s.dev, a.if));
}
