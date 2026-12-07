// "show" command output.
import { fmtIPv4, prefixToMask, classfulPrefix, networkOf, fmtIPv6, linkLocal } from '../util/ip.js';
import { shortIf, ifType } from '../model.js';
import { runningConfig, renderInterface, vlistStr } from './runconfig.js';
import { fmtAclEntry } from '../engine/acl.js';
import { addrOf, ifBw, ifDelay, l3Ifaces, routingEnabled, ribFor } from '../engine/l3.js';
import { vlanExists, allowedHas, isSwitching } from '../engine/l2.js';
import { cdpPhoneLines } from './show-voice.js'; // [voip]

const ip = fmtIPv4;
const mask = (l) => fmtIPv4(prefixToMask(l));
const pad = (s, n) => String(s).padEnd(n);
const lpad = (s, n) => String(s).padStart(n);
const up = (s) => s.toUpperCase();
const macDot = (m) => m;

function statusOf(i) {
  if (i.rt.err) return 'down';
  return i.rt.status;
}

export function showIpIntBrief(d) {
  const L = ['Interface              IP-Address      OK? Method Status                Protocol '];
  const list = [...d.cfg.interfaces.values()];
  for (const i of sortIf(list)) {
    const a = addrOf(d, i);
    const addr = a && !(i.switchport && d.type !== 'router') ? ip(a.addr) : 'unassigned';
    const method = i.dhcpClient ? 'DHCP' : a ? 'manual' : 'unset';
    L.push(`${pad(i.name, 23)}${pad(addr, 16)}${pad('YES', 4)}${pad(a ? method : 'unset', 7)}${pad(statusOf(i), 22)}${i.rt.proto} `);
  }
  return L.join('\n');
}

export function sortIf(list) {
  const order = ['FastEthernet', 'GigabitEthernet', 'TenGigabitEthernet', 'Serial', 'Port-channel', 'Loopback', 'Tunnel', 'Vlan'];
  const o = (n) => { const k = order.findIndex((x) => n.startsWith(x)); return k < 0 ? 99 : k; };
  const nums = (n) => (n.match(/\d+/g) || []).map(Number);
  return list.slice().sort((a, b) => {
    if (o(a.name) !== o(b.name)) return o(a.name) - o(b.name);
    const x = nums(a.name), y = nums(b.name);
    for (let k = 0; k < Math.max(x.length, y.length); k++) if ((x[k] ?? -1) !== (y[k] ?? -1)) return (x[k] ?? -1) - (y[k] ?? -1);
    return 0;
  });
}

export function showInterfaces(d, only) {
  const out = [];
  for (const i of sortIf([...d.cfg.interfaces.values()])) {
    if (only && i.name !== only) continue;
    const st = i.rt.err ? `down (err-disabled)` : statusOf(i);
    const t = ifType(i.name);
    const hw = i.kind === 'serial' ? 'HD64570' : i.kind === 'loopback' ? 'Loopback' : i.kind === 'svi' ? 'CPU Interface' : i.kind === 'po' ? 'EtherChannel' : i.kind === 'tunnel' ? 'Tunnel' : t?.full === 'GigabitEthernet' ? 'CN Gigabit Ethernet' : 'Lance';
    const L = [`${i.name} is ${st}, line protocol is ${i.rt.proto}${i.rt.err ? ' (err-disabled)' : ''}`];
    L.push(`  Hardware is ${hw}${i.mac && i.kind !== 'loopback' && i.kind !== 'serial' ? `, address is ${i.mac} (bia ${i.mac})` : ''}`);
    if (i.description) L.push(`  Description: ${i.description}`);
    const a = addrOf(d, i);
    if (a) L.push(`  Internet address is ${ip(a.addr)}/${a.prefix}`);
    L.push(`  MTU ${i.mtu || 1500} bytes, BW ${ifBw(i)} Kbit/sec, DLY ${ifDelay(i) * 10} usec,`);
    L.push('     reliability 255/255, txload 1/255, rxload 1/255');
    if (i.kind === 'serial' && i.encapsulation === 'ppp') {
      // [labs-a] PPP: LCP state (Open when the link negotiated, including CHAP/PAP), NCPs
      const open = i.rt.status === 'up' && i.rt.proto === 'up';
      L.push(`  Encapsulation PPP, LCP ${open ? 'Open' : i.rt.status === 'up' ? 'Listen' : 'Closed'}`);
      L.push(`  ${open ? 'Open: IPCP, CDPCP, ' : ''}loopback not set`, '  Keepalive set (10 sec)');
    } else if (i.kind === 'serial') L.push(`  Encapsulation ${(i.encapsulation || 'hdlc').toUpperCase()}, loopback not set, keepalive set (10 sec)`);
    else if (i.kind === 'tunnel') {
      // [labs-a] GRE tunnel source/destination
      const t = i.tunnel || {};
      const sIf = t.source ? d.iface(t.source) : null;
      const sAddr = sIf ? addrOf(d, sIf)?.addr : t.sourceIp;
      L.push('  Encapsulation TUNNEL, loopback not set');
      L.push(`  Tunnel source ${sAddr != null ? ip(sAddr) : 'UNKNOWN'}${t.source ? ` (${t.source})` : ''}, destination ${t.destination != null ? ip(t.destination) : 'UNKNOWN'}`);
      L.push('  Tunnel protocol/transport GRE/IP');
    } else if (i.dot1q) L.push(`  Encapsulation 802.1Q Virtual LAN, Vlan ID  ${i.dot1q.vlan}`);
    else L.push('  Encapsulation ARPA, loopback not set');
    if (i.kind === 'eth') L.push(`  ${i.name.startsWith('Gig') ? 'Full-duplex, 1000Mb/s' : 'Full-duplex, 100Mb/s'}`);
    L.push('  Last input 00:00:08, output 00:00:05, output hang never');
    L.push('  5 minute input rate 0 bits/sec, 0 packets/sec');
    L.push('  5 minute output rate 0 bits/sec, 0 packets/sec');
    out.push(L.join('\n'));
  }
  if (only && !out.length) return null;
  return out.join('\n');
}

export function showIfStatus(d) {
  const L = ['Port      Name               Status       Vlan       Duplex  Speed Type'];
  for (const i of d.physicalPorts()) {
    const st = i.rt.err ? 'err-disabled' : i.shutdown ? 'disabled' : i.rt.proto === 'up' ? 'connected' : 'notconnect';
    const vlan = !i.switchport ? 'routed' : i.rt.op === 'trunk' || i.mode === 'trunk' ? 'trunk' : i.accessVlan;
    const speed = i.name.startsWith('Gig') && !(i.rt.proto === 'up' && /^Fa/i.test(i.rt.peer?.if || '')) ? 'a-1000' : 'a-100'; // [labs-b] negotiated speed
    // a fixed "speed"/"duplex" shows as set; auto keeps the existing columns
    const dup = i.duplex && i.duplex !== 'auto' ? i.duplex : 'auto';
    const spd = i.speed && i.speed !== 'auto' ? i.speed : speed;
    L.push(`${pad(shortIf(i.name), 10)}${pad(i.description.slice(0, 18), 19)}${pad(st, 13)}${pad(vlan, 11)}${pad(dup, 8)}${pad(spd, 7)}${i.name.startsWith('Gig') ? '10/100/1000BaseTX' : '10/100BaseTX'}`);
  }
  return L.join('\n');
}

export function showVlan(d, brief) {
  if (!isSwitching(d)) return null;
  const L = ['', 'VLAN Name                             Status    Ports', '---- -------------------------------- --------- -------------------------------'];
  const ids = [...d.cfg.vlans.keys()].sort((a, b) => a - b);
  for (const v of ids) {
    const e = d.cfg.vlans.get(v);
    // an access port is listed under its access VLAN and under its voice VLAN, as IOS does
    const ports = d.physicalPorts().filter((i) => i.switchport && i.rt.op !== 'trunk' && i.mode !== 'trunk' && !i.rt.bundled && i.accessVlan === v).map((i) => shortIf(i.name));
    for (const po of [...d.cfg.interfaces.values()].filter((i) => i.kind === 'po' && i.switchport && i.rt.op !== 'trunk' && i.mode !== 'trunk' && i.accessVlan === v)) ports.push(shortIf(po.name));
    const st = e.reserved ? 'act/unsup' : e.suspended ? 'suspended' : 'active';
    const chunks = [];
    for (let k = 0; k < ports.length; k += 4) chunks.push(ports.slice(k, k + 4).join(', ') + (k + 4 < ports.length ? ',' : ''));
    L.push(`${pad(v, 5)}${pad(e.name, 33)}${pad(e.reserved ? 'active' : st, 10)}${chunks[0] || ''}`);
    for (const c of chunks.slice(1)) L.push(`${' '.repeat(48)}${c}`);
  }
  if (!brief) {
    L.push('', 'VLAN Type  SAID       MTU   Parent RingNo BridgeNo Stp  BrdgMode Trans1 Trans2', '---- ----- ---------- ----- ------ ------ -------- ---- -------- ------ ------');
    for (const v of ids) L.push(`${pad(v, 5)}${pad(v >= 1002 && v <= 1005 ? (v === 1003 ? 'tr' : v === 1002 ? 'fddi' : v === 1004 ? 'fdnet' : 'trnet') : 'enet', 6)}${pad(100000 + v, 11)}${pad(1500, 6)}-      -      -        -    -        0      0`);
  }
  return L.join('\n');
}

export function showTrunk(d) {
  const trunks = (d.rt.l2 || []).filter((p) => p.op === 'trunk');
  if (!trunks.length) return '';
  const L = ['Port        Mode         Encapsulation  Status        Native vlan'];
  for (const p of trunks) {
    const mode = p.cfg.mode === 'trunk' ? 'on' : p.cfg.mode === 'dynamic desirable' ? 'desirable' : 'auto';
    const enc = d.type === 'l3switch' && p.cfg.trunkEncap !== 'dot1q' ? 'n-802.1q' : '802.1q';
    L.push(`${pad(shortIf(p.name), 12)}${pad(mode, 13)}${pad(enc, 15)}${pad('trunking', 14)}${p.native}`);
  }
  L.push('', 'Port        Vlans allowed on trunk');
  for (const p of trunks) L.push(`${pad(shortIf(p.name), 12)}${p.cfg.allowed ? (p.cfg.allowed.size ? vlistStr(p.cfg.allowed) : 'none') : '1-4094'}`);
  L.push('', 'Port        Vlans allowed and active in management domain');
  const active = (p) => [...d.cfg.vlans.keys()].filter((v) => v < 1002 && allowedHas(p.cfg, v) && vlanExists(d, v));
  for (const p of trunks) L.push(`${pad(shortIf(p.name), 12)}${vlistStr(new Set(active(p))) || 'none'}`);
  L.push('', 'Port        Vlans in spanning tree forwarding state and not pruned');
  for (const p of trunks) L.push(`${pad(shortIf(p.name), 12)}${vlistStr(new Set(active(p).filter((v) => p.cfg.rt.stp[v]?.state !== 'BLK'))) || 'none'}`);
  return L.join('\n');
}

export function showSwitchport(d, only) {
  const out = [];
  for (const i of [...d.physicalPorts(), ...[...d.cfg.interfaces.values()].filter((x) => x.kind === 'po')]) {
    if (only && i.name !== only) continue;
    const L = [`Name: ${shortIf(i.name)}`, `Switchport: ${i.switchport ? 'Enabled' : 'Disabled'}`];
    if (i.switchport) {
      const adm = i.mode === 'trunk' ? 'trunk' : i.mode === 'access' ? 'static access' : i.mode;
      const op = i.rt.proto !== 'up' ? 'down' : i.rt.op === 'trunk' ? 'trunk' : 'static access';
      L.push(`Administrative Mode: ${adm}`, `Operational Mode: ${op}`);
      L.push(`Administrative Trunking Encapsulation: ${d.type === 'l3switch' ? (i.trunkEncap === 'dot1q' ? 'dot1q' : 'negotiate') : 'dot1q'}`);
      if (i.rt.op === 'trunk') L.push('Operational Trunking Encapsulation: dot1q');
      else if (op === 'static access') L.push('Operational Trunking Encapsulation: native');
      // DTP is not sent on a static access port (switchport mode access), as with nonegotiate
      L.push(`Negotiation of Trunking: ${i.nonegotiate || i.mode === 'access' ? 'Off' : 'On'}`);
      L.push(`Access Mode VLAN: ${i.accessVlan} (${d.cfg.vlans.get(i.accessVlan)?.name ?? 'Inactive'})`);
      L.push(`Trunking Native Mode VLAN: ${i.nativeVlan} (${d.cfg.vlans.get(i.nativeVlan)?.name ?? 'Inactive'})`);
      L.push(`Voice VLAN: ${i.voiceVlan != null ? `${i.voiceVlan} (${d.cfg.vlans.get(i.voiceVlan)?.name ?? 'Inactive'})` : 'none'}`); // [voip] with VLAN name
      L.push(`Trunking VLANs Enabled: ${i.allowed ? (i.allowed.size ? vlistStr(i.allowed) : 'NONE') : 'ALL'}`);
    }
    out.push(L.join('\n'));
  }
  return out.join('\n\n');
}

// filter: { type: 'DYNAMIC'|'STATIC', port, vlan, mac } (show mac address-table dynamic|static|interface|vlan|address)
export function showMac(d, filter = {}) {
  const L = ['          Mac Address Table', '-------------------------------------------', '', 'Vlan    Mac Address       Type        Ports', '----    -----------       --------    -----'];
  let rows = [...d.rt.mac.values()];
  for (const i of d.physicalPorts()) for (const m of i.portSecurity?.macs || []) if (i.portSecurity.enabled) rows.push({ vlan: i.accessVlan, mac: m.mac, type: 'STATIC', port: i.name });
  rows = rows.filter((r) => (!filter.type || r.type === filter.type) && (!filter.port || r.port === filter.port) && (filter.vlan == null || r.vlan === filter.vlan) && (!filter.mac || r.mac === filter.mac));
  rows.sort((a, b) => a.vlan - b.vlan || a.mac.localeCompare(b.mac));
  for (const r of rows) L.push(`${lpad(r.vlan, 4)}    ${pad(r.mac, 18)}${pad(r.type, 12)}${shortIf(r.port)}`);
  return L.join('\n');
}

function bidStr(b) {
  return b.mac;
}

export function showSpanningTree(d, vlan) {
  if (!isSwitching(d)) return null;
  const vs = Object.keys(d.rt.stp || {}).map(Number).filter((v) => vlan == null || v === vlan).sort((a, b) => a - b);
  if (vlan != null && !vs.length) return `Spanning tree instance(s) for vlan ${vlan} does not exist.`;
  const out = [];
  for (const v of vs) {
    const s = d.rt.stp[v];
    const L = [`VLAN${String(v).padStart(4, '0')}`, `  Spanning tree enabled protocol ${s.mode === 'rapid-pvst' ? 'rstp' : s.mode === 'mst' ? 'mstp' : 'ieee'}`];
    L.push(`  Root ID    Priority    ${s.root.prio}`, `             Address     ${bidStr(s.root)}`);
    if (s.isRoot) L.push('             This bridge is the root');
    else {
      const rp = d.iface(s.rootPort);
      L.push(`             Cost        ${s.cost}`, `             Port        ${rp?.rt?.l2?.num ?? ''}(${s.rootPort})`);
    }
    L.push('             Hello Time  2 sec  Max Age 20 sec  Forward Delay 15 sec', '');
    const base = s.basePrio ?? d.cfg.stp.priority[v] ?? 32768; // basePrio/sysId: set by MST
    L.push(`  Bridge ID  Priority    ${s.bid.prio}  (priority ${base} sys-id-ext ${s.sysId ?? v})`, `             Address     ${bidStr(s.bid)}`);
    L.push('             Hello Time  2 sec  Max Age 20 sec  Forward Delay 15 sec', '             Aging Time  20', '');
    L.push('Interface        Role Sts Cost      Prio.Nbr Type', '---------------- ---- --- --------- -------- --------------------------------');
    for (const p of d.rt.l2) {
      const st = p.cfg.rt.stp[v];
      if (!st) continue;
      L.push(`${pad(shortIf(p.name), 17)}${pad(st.role, 5)}${pad(st.rootInc ? 'BKN*' : st.state, 4)}${pad(st.cost, 10)}${pad(`${st.prio}.${st.num}`, 9)}P2p${st.edge ? ' Edge' : ''}${st.rootInc ? ' *ROOT_Inc' : ''}`); // [threat] root guard
    }
    out.push(L.join('\n'));
  }
  return out.join('\n\n');
}

// show spanning-tree summary (Catalyst 2960-X command reference example)
export function showSpanningTreeSummary(d) {
  if (!isSwitching(d)) return null;
  const vs = Object.keys(d.rt.stp || {}).map(Number).sort((a, b) => a - b);
  const vn = (v) => `VLAN${String(v).padStart(4, '0')}`;
  const roots = vs.filter((v) => d.rt.stp[v].isRoot).map(vn);
  const dis = (x) => (x ? 'enabled' : 'disabled');
  const L = [`Switch is in ${d.cfg.stp.mode || 'pvst'} mode`, `Root bridge for: ${roots.length ? roots.join(', ') : 'none'}`, 'EtherChannel misconfiguration guard is enabled', 'Extended system ID   is enabled',
    `Portfast             is ${dis(d.cfg.stp.portfastDefault)} by default`, `PortFast BPDU Guard  is ${dis(d.cfg.stp.bpduguardDefault)} by default`, 'Portfast BPDU Filter is disabled by default', 'Loopguard            is disabled by default',
    'UplinkFast           is disabled', 'BackboneFast         is disabled', 'Pathcost method used is short', '',
    'Name                   Blocking Listening Learning Forwarding STP Active', '---------------------- -------- --------- -------- ---------- ----------'];
  for (const v of vs) {
    const n = { BLK: 0, LIS: 0, LRN: 0, FWD: 0 };
    for (const p of d.rt.l2 || []) { const st = p.cfg.rt.stp?.[v]; if (st && !st.rootInc && n[st.state] != null) n[st.state]++; else if (st) n.BLK++; }
    const all = n.BLK + n.LIS + n.LRN + n.FWD;
    L.push(`${pad(vn(v), 22)}${lpad(n.BLK, 9)}${lpad(n.LIS, 10)}${lpad(n.LRN, 9)}${lpad(n.FWD, 11)}${lpad(all, 11)}`);
  }
  return L.join('\n');
}

export function showEtherchannel(d) {
  const groups = new Map();
  for (const i of d.cfg.interfaces.values()) if (i.channel) { if (!groups.has(i.channel.group)) groups.set(i.channel.group, []); groups.get(i.channel.group).push(i); }
  const L = ['Flags:  D - down        P - in port-channel', '        I - stand-alone s - suspended', '        H - Hot-standby (LACP only)', '        R - Layer3      S - Layer2', '        U - in use      f - failed to allocate aggregator', '        u - unsuitable for bundling', '        w - waiting to be aggregated', '        d - default port', '', ''];
  L.push(`Number of channel-groups in use: ${groups.size}`, `Number of aggregators:           ${groups.size}`, '');
  L.push('Group  Port-channel  Protocol    Ports', '------+-------------+-----------+----------------------------------------------');
  for (const [g, m] of [...groups].sort((a, b) => a[0] - b[0])) {
    const po = d.iface(`Port-channel${g}`);
    const l3 = po && po.switchport === false;
    const flags = (l3 ? 'R' : 'S') + (po?.rt.proto === 'up' ? 'U' : 'D');
    L.push(`${pad(g, 7)}${pad(`Po${g}(${flags})`, 18)}${pad(po?.rt.protocol || '-', 9)}${m.map((i) => `${shortIf(i.name)}(${i.rt.chFlag || 'D'})`).join(' ')}`);
  }
  return L.join('\n');
}

const CODES = `Codes: L - local, C - connected, S - static, R - RIP, M - mobile, B - BGP
       D - EIGRP, EX - EIGRP external, O - OSPF, IA - OSPF inter area
       N1 - OSPF NSSA external type 1, N2 - OSPF NSSA external type 2
       E1 - OSPF external type 1, E2 - OSPF external type 2, E - EGP
       i - IS-IS, L1 - IS-IS level-1, L2 - IS-IS level-2, ia - IS-IS inter area
       * - candidate default, U - per-user static route, o - ODR
       P - periodic downloaded static route`;

function routeLine(r, d) {
  const code = r.code;
  const pfx = `${ip(r.net)}/${r.len}`;
  const c = pad(code, 8);
  if (code === 'C' || code === 'L') return [`${c}${pfx} is directly connected, ${r.nh[0].ifname}`];
  if (r.nh[0]?.ifname === 'Null0' && r.discard) return [`${c}${pfx} is a summary, 00:00:10, Null0`];
  if (r.nh[0]?.ifname === 'Null0') return [`${c}${pfx} is directly connected, Null0`];
  const metric = `[${r.ad}/${r.metric}]`;
  const out = [];
  r.nh.forEach((h, k) => {
    const head = k === 0 ? `${c}${pfx} ${metric} ` : `${' '.repeat(8 + pfx.length)} ${metric} `;
    const age = code.startsWith('S') ? '' : ', 00:00:12';
    if (h.ip != null) out.push(`${head}via ${ip(h.ip)}${age}${!code.startsWith('S') || !h.recursive ? (h.ifname && !code.startsWith('S') && !code.startsWith('B') ? `, ${h.ifname}` : '') : ''}`);
    else out.push(`${c}${pfx} is directly connected, ${h.ifname}`);
  });
  return out;
}

export function showIpRoute(d, filter) {
  if (d.isHost) return null;
  let rib = ribFor(d, filter?.vrf || '');
  const L = [];
  if (filter?.vrf) L.push('', `Routing Table: ${filter.vrf}`);
  if (filter?.full) filter = null;
  if (filter?.addr != null) {
    // an address covered only by the default route is "not in table", as IOS answers (show ip route 0.0.0.0 shows it)
    const r = [...ribFor(d, filter.vrf || '')].filter((x) => x.code !== 'L' || x.net === filter.addr).filter((x) => x.len > 0 || filter.addr === 0).filter((x) => networkOf(filter.addr, x.len) === x.net).sort((a, b) => b.len - a.len)[0];
    if (!r) return '% Network not in table';
    // [labs-b] IOS names the process: Known via "ospf 10", "eigrp 100", "bgp 65001"
    const via = r.code.startsWith('O') ? (r.pid != null ? `ospf ${r.pid}` : 'ospf') : r.code.startsWith('D') ? (r.as != null ? `eigrp ${r.as}` : 'eigrp') : r.code.startsWith('R') ? 'rip' : r.code.startsWith('B') ? (d.cfg.bgp ? `bgp ${d.cfg.bgp.asn}` : 'bgp') : r.code.startsWith('S') ? 'static' : 'connected';
    return `Routing entry for ${ip(r.net)}/${r.len}\n  Known via "${via}", distance ${r.ad}, metric ${r.metric}\n  Routing Descriptor Blocks:\n${r.nh.map((h) => `  * ${h.ip != null ? ip(h.ip) : 'directly connected'}${h.ifname ? ', via ' + h.ifname : ''}`).join('\n')}`;
  }
  if (filter?.code) rib = rib.filter((r) => filter.code.includes(r.code.replace('*', '').split(' ')[0].replace('O', 'O')) || filter.code.includes(r.code));
  if (!filter) L.push(CODES, '');
  if (!filter) {
    const def = rib.find((r) => r.net === 0 && r.len === 0);
    if (def) L.push(`Gateway of last resort is ${def.nh[0]?.ip != null ? ip(def.nh[0].ip) : '0.0.0.0'} to network 0.0.0.0`, '');
    else L.push('Gateway of last resort is not set', '');
  }
  // group by classful network
  const groups = new Map();
  for (const r of rib) {
    const cl = Math.min(classfulPrefix(r.net), 32);
    const major = r.len >= cl ? networkOf(r.net, cl) : null;
    const k = major != null && r.len > 0 ? `${major}/${cl}` : `x${r.net}/${r.len}`;
    if (!groups.has(k)) groups.set(k, { major, cl, list: [] });
    groups.get(k).list.push(r);
  }
  const keys = [...groups.keys()].sort((a, b) => {
    const na = groups.get(a).major ?? groups.get(a).list[0].net, nb = groups.get(b).major ?? groups.get(b).list[0].net;
    return na - nb || a.localeCompare(b);
  });
  const isDefault = (r) => r.net === 0 && r.len === 0;
  const defaults = [];
  for (const k of keys) {
    const g = groups.get(k);
    if (g.list.every(isDefault)) { defaults.push(...g.list); continue; }
    if (g.major != null && k[0] !== 'x' && !(g.list.length === 1 && g.list[0].len === g.cl)) {
      const masks = new Set(g.list.map((r) => r.len));
      const n = g.list.length;
      if (masks.size > 1) L.push(`     ${ip(g.major)}/${g.cl} is variably subnetted, ${n} subnets, ${masks.size} masks`);
      else L.push(`     ${ip(g.major)}/${[...masks][0]} is subnetted, ${n} subnets`);
    }
    for (const r of g.list) L.push(...routeLine(r, d));
  }
  for (const r of defaults) L.push(...routeLine(r, d));
  return L.join('\n');
}

export function showOspfNeighbor(d) {
  const L = ['', 'Neighbor ID     Pri   State           Dead Time   Address         Interface'];
  for (const [pid, p] of Object.entries(d.cfg.ospf)) {
    const s = p.rt?.inst;
    if (!s) continue;
    for (const o of s.ois) {
      for (const n of o.nbrs) {
        let state;
        if (o.netType !== 'broadcast') state = 'FULL/  -';
        else if (o.dr?.rid === n.rid) state = 'FULL/DR';
        else if (o.bdr?.rid === n.rid) state = 'FULL/BDR';
        else if (o.dr?.rid === s.rid || o.bdr?.rid === s.rid) state = 'FULL/DROTHER';
        else state = '2WAY/DROTHER';
        // a point-to-point neighbour has no DR election: IOS shows priority 0
        L.push(`${pad(ip(n.rid), 16)}${pad(o.netType === 'broadcast' ? n.oi.i.ospf.priority ?? 1 : 0, 6)}${pad(state, 16)}${pad('00:00:3' + (n.rid % 10), 12)}${pad(ip(n.ip), 16)}${o.i.name}`);
      }
    }
  }
  return L.join('\n');
}

export function showOspfInterface(d, brief, only) {
  const L = [];
  if (brief) L.push('Interface    PID   Area            IP Address/Mask    Cost  State Nbrs F/C');
  for (const [pid, p] of Object.entries(d.cfg.ospf)) {
    const s = p.rt?.inst;
    if (!s) continue;
    for (const o of s.ois) {
      if (only && o.i.name !== only) continue;
      const state = !o.up ? 'DOWN' : o.netType === 'loopback' ? 'LOOP' : o.netType === 'point-to-point' ? 'P2P' : o.dr?.rid === s.rid ? 'DR' : o.bdr?.rid === s.rid ? 'BDR' : 'DROTH';
      const full = o.nbrs.length;
      if (brief) L.push(`${pad(shortIf(o.i.name), 13)}${pad(pid, 6)}${pad(o.area, 16)}${pad(`${ip(o.a.addr)}/${o.a.prefix}`, 19)}${pad(o.cost, 6)}${pad(state, 6)}${full}/${full}`);
      else {
        L.push(`${o.i.name} is ${o.i.rt.status}, line protocol is ${o.i.rt.proto}`);
        L.push(`  Internet address is ${ip(o.a.addr)}/${o.a.prefix}, Area ${o.area}`);
        L.push(`  Process ID ${pid}, Router ID ${ip(s.rid)}, Network Type ${o.netType.toUpperCase().replace(/-/g, '_')}, Cost: ${o.cost}`); // [labs-b] IOS prints POINT_TO_POINT
        if (o.netType === 'broadcast') {
          L.push(`  Transmit Delay is 1 sec, State ${state}, Priority ${o.i.ospf.priority ?? 1}`);
          if (o.dr) L.push(`  Designated Router (ID) ${ip(o.dr.rid)}, Interface address ${ip(o.dr.ip)}`);
          if (o.bdr) L.push(`  Backup Designated Router (ID) ${ip(o.bdr.rid)}, Interface address ${ip(o.bdr.ip)}`);
        }
        const h = o.i.ospf.hello ?? 10;
        L.push(`  Timer intervals configured, Hello ${h}, Dead ${o.i.ospf.dead ?? h * 4}, Wait ${o.i.ospf.dead ?? h * 4}, Retransmit 5`);
        if (o.passive) L.push('    No Hellos (Passive interface)');
        L.push(`  Neighbor Count is ${full}, Adjacent neighbor count is ${full}`);
        // authentication in effect: the interface setting, else the area's
        const auth = o.i.ospf.auth ?? p.areas?.[o.area]?.auth;
        if (auth === 'md5') {
          L.push('  Message digest authentication enabled');
          const keys = Object.keys(o.i.ospf.md5 || {});
          L.push(keys.length ? `    Youngest key id is ${keys[keys.length - 1]}` : '    No key configured, using default key id 0');
        } else if (auth === 'plain') L.push('  Simple password authentication enabled');
      }
    }
  }
  return L.join('\n');
}

export function showOspf(d) {
  const out = [];
  for (const [pid, p] of Object.entries(d.cfg.ospf)) {
    const s = p.rt?.inst;
    if (!s) { out.push(`%OSPF: Router process ${pid} is not running, please configure a router-id`); continue; }
    const L = [` Routing Process "ospf ${pid}" with ID ${ip(s.rid)}`];
    if (p.rt.isAbr) L.push(' It is an area border router');
    if (p.rt.isAsbr) L.push(' It is an autonomous system boundary router');
    L.push(` Reference bandwidth unit is ${p.refBw || 100} mbps`);
    const areas = new Map();
    for (const o of s.ois) { if (!areas.has(o.area)) areas.set(o.area, []); areas.get(o.area).push(o); }
    L.push(` Number of areas in this router is ${areas.size}. ${[...areas.keys()].filter((a) => !p.areas?.[a]?.stub && !p.areas?.[a]?.nssa).length} normal ${[...areas.keys()].filter((a) => p.areas?.[a]?.stub).length} stub ${[...areas.keys()].filter((a) => p.areas?.[a]?.nssa).length} nssa`);
    for (const [a, list] of areas) {
      L.push(`    Area ${a === 0 ? 'BACKBONE(0)' : a}`, `        Number of interfaces in this area is ${list.length}`);
      const ac = p.areas?.[a];
      if (ac?.stub) L.push(`        It is a stub area${ac.noSummary ? ', no summary LSA in this area' : ''}`);
      if (ac?.auth) L.push(`        Area has ${ac.auth === 'md5' ? 'message digest' : 'simple password'} authentication`);
    }
    out.push(L.join('\n'));
  }
  return out.join('\n');
}

export function showOspfDatabase(d) {
  const out = [];
  for (const [pid, p] of Object.entries(d.cfg.ospf)) {
    const s = p.rt?.inst;
    if (!s) continue;
    out.push(`            OSPF Router with ID (${ip(s.rid)}) (Process ID ${pid})`, '');
    const areas = new Set(s.ois.map((o) => o.area));
    for (const a of areas) {
      out.push(`                Router Link States (Area ${a})`, '', 'Link ID         ADV Router      Age         Seq#       Checksum Link count');
      const seen = new Map([[s.rid, s.ois.filter((o) => o.area === a).length]]);
      for (const o of s.ois) for (const n of o.nbrs) if (o.area === a) seen.set(n.rid, n.inst.ois.filter((x) => x.area === a).length);
      for (const [rid, cnt] of seen) out.push(`${pad(ip(rid), 16)}${pad(ip(rid), 16)}${pad('12', 12)}0x80000004 0x00ab12 ${cnt}`);
      out.push('');
    }
  }
  return out.join('\n');
}

export function showEigrpNeighbors(d) {
  const out = [];
  for (const [as, e] of Object.entries(d.cfg.eigrp)) {
    const s = e.rt?.inst;
    out.push(`EIGRP-IPv4 Neighbors for AS(${as})`, 'H   Address         Interface      Hold Uptime   SRTT   RTO  Q  Seq', '                                   (sec)         (ms)       Cnt Num');
    let h = 0;
    for (const f of s?.ifs || []) for (const n of f.nbrs) out.push(`${pad(h++, 4)}${pad(ip(n.ip), 16)}${pad(shortIf(f.i.name), 15)}${pad(12, 5)}${pad('00:01:15', 9)}${pad(40, 7)}${pad(1000, 5)}${pad(0, 3)}${20 + h}`);
  }
  return out.join('\n');
}

export function showEigrpTopology(d) {
  const out = [];
  for (const [as, e] of Object.entries(d.cfg.eigrp)) {
    const s = e.rt?.inst;
    out.push(`EIGRP-IPv4 Topology Table for AS(${as})/ID(${ip(e.rt?.rid ?? 0)})`, '', 'Codes: P - Passive, A - Active, U - Update, Q - Query, R - Reply,', '       r - Reply status, s - sia Status', '');
    const own = (s?.ifs || []).map((f) => ({ net: networkOf(f.a.addr, f.a.prefix), len: f.a.prefix, f }));
    const routes = d.rt.rib.filter((r) => r.code.startsWith('D') && r.as == Number(as));
    const all = [...own.map((o) => ({ ...o, own: true })), ...routes];
    all.sort((a, b) => a.net - b.net);
    for (const r of all) {
      if (r.own) { out.push(`P ${ip(r.net)}/${r.len}, 1 successors, FD is ${256 * (Math.floor(1e7 / ifBw(r.f.i)) + ifDelay(r.f.i))}`, `         via Connected, ${r.f.i.name}`); continue; }
      out.push(`P ${ip(r.net)}/${r.len}, ${r.nh.length} successors, FD is ${r.metric}`);
      for (const h of r.nh) out.push(`         via ${ip(h.ip)} (${r.metric}/${h.rd ?? 0}), ${h.ifname}`);
    }
  }
  return out.join('\n');
}

export function showIpProtocols(d) {
  const out = [];
  for (const [pid, p] of Object.entries(d.cfg.ospf)) {
    out.push(`Routing Protocol is "ospf ${pid}"`, '  Outgoing update filter list for all interfaces is not set', '  Incoming update filter list for all interfaces is not set');
    out.push(`  Router ID ${p.rt?.inst ? ip(p.rt.inst.rid) : '0.0.0.0'}`);
    out.push('  Maximum path: 4', '  Routing for Networks:');
    for (const n of p.networks) out.push(`    ${ip(n.ip)} ${ip(n.wc)} area ${n.areaStr ?? n.area}`);
    // interfaces enabled with "ip ospf <pid> area <a>", grouped by area as IOS lists them
    const byArea = new Map();
    for (const i of d.cfg.interfaces.values()) {
      if (i.ospf?.pid !== Number(pid) || i.ospf.area == null) continue;
      if (!byArea.has(i.ospf.area)) byArea.set(i.ospf.area, []);
      byArea.get(i.ospf.area).push(i.name);
    }
    for (const [a, list] of byArea) out.push(`  Routing on Interfaces Configured Explicitly (Area ${a}):`, ...list.map((x) => `    ${x}`));
    const pas = p.passiveDefault ? [...(p.rt?.inst?.ois || [])].filter((o) => o.passive).map((o) => o.i.name) : [...p.passive];
    if (pas.length) { out.push('  Passive Interface(s):'); for (const x of pas) out.push(`    ${x}`); }
    out.push('  Routing Information Sources:', '    Gateway         Distance      Last Update');
    for (const o of p.rt?.inst?.ois || []) for (const n of o.nbrs) out.push(`    ${pad(ip(n.rid), 16)}${pad(110, 14)}00:00:15`);
    out.push(`  Distance: (default is ${p.distance || 110})`, '');
  }
  for (const [as, e] of Object.entries(d.cfg.eigrp)) {
    out.push(`Routing Protocol is "eigrp ${as}"`, '  Default networks flagged in outgoing updates', '  Default networks accepted from incoming updates');
    out.push('  EIGRP-IPv4 Protocol for AS(' + as + ')', '    Metric weight K1=1, K2=0, K3=1, K4=0, K5=0', `    Router-ID: ${ip(e.rt?.rid ?? 0)}`);
    out.push(`  Automatic Summarization: ${e.autoSummary ? 'enabled' : 'disabled'}`, '  Maximum path: 4', '  Routing for Networks:');
    for (const n of e.networks) out.push(`     ${ip(n.ip)}${n.wc != null ? '/' + (32 - Math.log2(n.wc + 1)) : ''}`);
    const pas = [...e.passive];
    if (pas.length) { out.push('  Passive Interface(s):'); for (const x of pas) out.push(`    ${x}`); }
    out.push('  Routing Information Sources:', '    Gateway         Distance      Last Update');
    for (const f of e.rt?.inst?.ifs || []) for (const n of f.nbrs) out.push(`    ${pad(ip(n.ip), 16)}${pad(90, 14)}00:00:15`);
    out.push('  Distance: internal 90 external 170', '');
  }
  if (d.cfg.rip) {
    const r = d.cfg.rip;
    out.push('Routing Protocol is "rip"', 'Sending updates every 30 seconds, next due in 12 seconds', 'Invalid after 180 seconds, hold down 180, flushed after 240');
    out.push(`Default version control: send version ${r.version || 1}, receive ${r.version ? 'version ' + r.version : 'any version'}`);
    // [labs-a] interfaces that send/receive, passive list under passive-interface default, real information sources
    const ifs = r.rt?.inst?.ifs || [];
    const sv = r.version || 1, rv = r.version ? String(r.version) : '1 2';
    out.push('  Interface             Send  Recv  Triggered RIP  Key-chain');
    for (const f of ifs) if (!f.passive) out.push(`  ${pad(f.i.name, 22)}${pad(sv, 6)}${pad(rv, 6)}`);
    out.push(`Automatic network summarization is ${r.autoSummary ? 'in effect' : 'not in effect'}`, 'Maximum path: 4', 'Routing for Networks:');
    for (const n of r.networks) out.push(`\t${ip(n)}`);
    const pas = r.passiveDefault ? ifs.filter((f) => f.passive).map((f) => f.i.name) : [...r.passive];
    if (pas.length) { out.push('Passive Interface(s):'); for (const x of pas) out.push(`\t${x}`); }
    out.push('Routing Information Sources:', '\tGateway         Distance      Last Update');
    for (const a of new Set(ifs.flatMap((f) => f.srcs || []))) out.push(`\t${pad(ip(a), 16)}${pad(r.distance ?? 120, 14)}00:00:12`);
    out.push(`Distance: (default is ${r.distance ?? 120})`, '');
  }
  if (d.cfg.bgp) out.push(`Routing Protocol is "bgp ${d.cfg.bgp.asn}"`, '  IGP synchronization is disabled', '  Automatic route summarization is disabled', '');
  return out.join('\n');
}

export function showBgpSummary(d) {
  const b = d.cfg.bgp;
  if (!b) return '% BGP not active';
  const L = [`BGP router identifier ${ip(b.rt?.rid ?? 0)}, local AS number ${b.asn}`, `BGP table version is 5, main routing table version 6`, `${b.rt?.inst?.best?.size ?? 0} network entries using ${(b.rt?.inst?.best?.size ?? 0) * 120} bytes of memory`, ''];
  L.push('Neighbor        V    AS MsgRcvd MsgSent   TblVer  InQ OutQ Up/Down  State/PfxRcd');
  for (const [nip, n] of Object.entries(b.neighbors)) {
    const est = n.rt?.state === 'Established';
    L.push(`${pad(ip(Number(nip)), 16)}${pad(4, 5)}${pad(n.remoteAs, 6)}${pad(12, 8)}${pad(12, 8)}${pad(5, 9)}${pad(0, 5)}${pad(0, 5)}${pad(est ? '00:05:12' : 'never', 9)}${est ? n.rt.pfx : n.rt?.state || 'Active'}`);
  }
  return L.join('\n');
}

export function showBgp(d) {
  const b = d.cfg.bgp;
  if (!b) return '% BGP not active';
  const s = b.rt?.inst;
  const L = [`BGP table version is 5, local router ID is ${ip(b.rt?.rid ?? 0)}`, 'Status codes: s suppressed, d damped, h history, * valid, > best, i - internal,', '              r RIB-failure, S Stale', 'Origin codes: i - IGP, e - EGP, ? - incomplete', '', '   Network          Next Hop            Metric LocPrf Weight Path'];
  if (!s) return L.join('\n');
  for (const [k, paths] of [...s.rib].sort()) {
    const best = s.best.get(k);
    for (const p of paths) {
      const flag = `*${p === best ? '>' : ' '}${p.ebgp === false ? 'i' : ' '}`;
      const net = `${ip(p.net)}${p.len !== classfulPrefix(p.net) ? '/' + p.len : ''}`;
      L.push(`${flag}${pad(net, 17)}${pad(ip(p.nh), 20)}${lpad(0, 6)}${lpad(p.ebgp === false ? 100 : '', 7)}${lpad(p.weight || 0, 7)} ${[...p.path, p.origin].join(' ')}`);
    }
  }
  return L.join('\n');
}

export function showNat(d) {
  const L = ['Pro  Inside global         Inside local          Outside local         Outside global'];
  for (const t of d.rt.nat) {
    const port = (a, p) => (p != null ? `${ip(a)}:${p}` : ip(a));
    if (t.static) { L.push(`${pad(t.proto || '---', 5)}${pad(port(t.ig, t.igp), 22)}${pad(port(t.il, t.ilp), 22)}${pad('---', 22)}---`); continue; }
    if (t.dynAddr) { L.push(`${pad('---', 5)}${pad(ip(t.ig), 22)}${pad(ip(t.il), 22)}${pad('---', 22)}---`); continue; }
    L.push(`${pad(t.proto, 5)}${pad(port(t.ig, t.igp), 22)}${pad(port(t.il, t.ilp), 22)}${pad(port(t.og, t.ogp), 22)}${port(t.og, t.ogp)}`);
  }
  // [labs-b] "static tcp ... interface X port" shows the interface's address, as IOS does
  const gAddr = (r) => r.global ?? addrOf(d, d.iface(r.globalIf))?.addr;
  for (const r of d.cfg.nat.rules) if (r.kind === 'static' && !d.rt.nat.some((t) => t.static && t.il === r.local)) L.push(`${pad(r.proto || '---', 5)}${pad(gAddr(r) != null ? ip(gAddr(r)) + (r.globalPort ? ':' + r.globalPort : '') : r.globalIf, 22)}${pad(ip(r.local) + (r.localPort ? ':' + r.localPort : ''), 22)}${pad('---', 22)}---`);
  return L.join('\n');
}

// show ip nat statistics (Cisco NAT configuration guide, "Monitoring and Maintaining NAT")
export function showNatStats(d) {
  const ins = [...d.cfg.interfaces.values()].filter((i) => i.nat === 'inside').map((i) => i.name);
  const outs = [...d.cfg.interfaces.values()].filter((i) => i.nat === 'outside').map((i) => i.name);
  const statics = d.cfg.nat.rules.filter((r) => r.kind === 'static');
  const dyn = d.rt.nat.filter((t) => !t.static); // every line of show ip nat translations besides the static mappings
  const ext = d.rt.nat.filter((t) => t.igp != null && !t.static).length + statics.filter((r) => r.proto).length;
  const L = [`Total active translations: ${statics.length + dyn.length} (${statics.length} static, ${dyn.length} dynamic; ${ext} extended)`];
  L.push('Outside interfaces:', `  ${outs.join(', ')}`, 'Inside interfaces:', `  ${ins.join(', ')}`);
  L.push(`Hits: ${d.rt.natHits || 0}  Misses: ${d.rt.natMisses || 0}`, 'CEF Translated packets: 0, CEF Punted packets: 0', 'Expired translations: 0', 'Dynamic mappings:');
  const lists = d.cfg.nat.rules.filter((r) => r.kind === 'list');
  if (lists.length) L.push('-- Inside Source');
  lists.forEach((r, k) => {
    const pool = r.pool != null ? d.cfg.nat.pools[r.pool] : null;
    const mine = (t) => !t.static && !t.viaStatic && (pool ? t.ig >= pool.start && t.ig <= pool.end : t.ig === addrOf(d, d.iface(r.iface))?.addr);
    const refs = d.rt.nat.filter((t) => mine(t) && !t.dynAddr).length || d.rt.nat.filter(mine).length;
    L.push(`[Id: ${k + 1}] access-list ${r.acl} ${pool ? `pool ${r.pool}` : `interface ${r.iface}`} refcount ${refs}`);
    if (pool) {
      const total = pool.end - pool.start + 1;
      const alloc = new Set(d.rt.nat.filter(mine).map((t) => t.ig)).size;
      L.push(`  pool ${r.pool}: netmask ${ip(prefixToMask(pool.prefix))}`, `    start ${ip(pool.start)} end ${ip(pool.end)}`, `    type generic, total addresses ${total}, allocated ${alloc} (${Math.floor((alloc * 100) / total)}%), misses ${d.rt.natPoolMisses?.[r.pool] || 0}`);
    }
  });
  return L.join('\n');
}

export function showAcl(d, name) {
  const L = [];
  for (const [n, a] of Object.entries(d.cfg.acls)) {
    if (name && n !== name) continue;
    const numbered = /^\d+$/.test(n);
    L.push(`${a.type === 'standard' ? 'Standard' : 'Extended'} IP access list ${n}`);
    for (const e of a.entries) {
      if (e.remark != null) continue; // remarks are only in the running-config
      // a standard entry with a wildcard reads "10.1.1.0, wildcard bits 0.0.0.255" here (not in the running-config)
      const text = a.type === 'standard' && !e.src.any && e.src.wc !== 0 && (e.src.wc >>> 0) !== 0xffffffff ? `${e.action} ${ip(e.src.ip)}, wildcard bits ${ip(e.src.wc)}${e.log ? ' log' : ''}` : fmtAclEntry(a.type, { ...e, numberedStyle: numbered });
      L.push(`    ${e.seq} ${text}${e.hits ? ` (${e.hits} match${e.hits === 1 ? '' : 'es'})` : ''}`);
    }
  }
  return L.join('\n');
}

// show ip dhcp binding [<address>]: with an address only that client's binding (IOS ipaddr command reference)
// the binding database is kept in address order (a lease that was released and renewed does not move to the end)
export function showDhcpBinding(d, only = null) {
  const L = ['IP address       Client-ID/              Lease expiration        Type', '                 Hardware address'];
  for (const b of [...d.rt.dhcpBindings].sort((x, y) => (x.ip >>> 0) - (y.ip >>> 0))) if (only == null || b.ip === only) L.push(`${pad(ip(b.ip), 17)}${pad(b.mac.toUpperCase(), 24)}${pad('--', 24)}Automatic`);
  return L.join('\n');
}

// show ip dhcp conflict: the server does no ping/gratuitous-ARP conflict detection here, so the table is empty
export function showDhcpConflict() {
  return 'IP address        Detection method   Detection time          VRF';
}

// show ip dhcp server statistics: message counters kept by the pools on this router
export function showDhcpServerStats(d) {
  const c = d.rt.dhcpStats || {};
  const n = (k) => c[k] || 0;
  const bind = d.rt.dhcpBindings.length;
  const L = [['Memory usage', 22000 + bind * 200], ['Address pools', Object.keys(d.cfg.dhcp.pools).length], ['Database agents', 0], ['Automatic bindings', bind], ['Manual bindings', 0], ['Expired bindings', 0], ['Malformed messages', 0], ['Secure arp entries', 0], ['Renew messages', 0]].map(([k, v]) => `${pad(k, 22)}${v}`);
  L.push(`${pad('Message', 22)}Received`);
  for (const k of ['BOOTREQUEST', 'DHCPDISCOVER', 'DHCPREQUEST', 'DHCPDECLINE', 'DHCPRELEASE', 'DHCPINFORM']) L.push(`${pad(k, 22)}${n(k)}`);
  L.push(`${pad('Message', 22)}Sent`);
  for (const k of ['BOOTREPLY', 'DHCPOFFER', 'DHCPACK', 'DHCPNAK']) L.push(`${pad(k, 22)}${n(k)}`);
  return L.join('\n');
}

export function showDhcpPool(d, only = null) {
  const L = [];
  for (const [n, p] of Object.entries(d.cfg.dhcp.pools)) {
    if (only != null && n !== only) continue; // a pool name shows only that pool
    const used = d.rt.dhcpBindings.filter((b) => b.pool === n).length;
    const total = p.prefix != null ? Math.max(0, 2 ** (32 - p.prefix) - 2) : 0;
    // excluded addresses = addresses of this pool's range covered by "ip dhcp excluded-address" (not the number of lines)
    let excl = 0;
    if (p.network != null) for (let a = p.network + 1; a <= p.network + total; a++) if (d.cfg.dhcp.excluded.some(([x, y]) => a >= x && a <= (y ?? x))) excl++;
    L.push('', `Pool ${n} :`, ' Utilization mark (high/low)    : 100 / 0', ` Subnet size (first/next)       : 0 / 0`, ` Total addresses                : ${total}`, ` Leased addresses               : ${used}`, ` Excluded addresses             : ${excl}`, ' Pending event                  : none');
    if (p.network != null) L.push(` 1 subnet is currently in the pool :`, ` Current index        IP address range                    Leased/Excluded/Total`, ` ${pad(ip(p.network + 1), 21)}${pad(`${ip(p.network + 1)}        - ${ip((p.network + total) >>> 0)}`, 36)}${used} / ${excl} / ${total}`);
  }
  return L.join('\n');
}

// "3 sec, hold time 10 sec" from "standby timers" (seconds, or the msec form kept as text)
function hsrpTimers(t) {
  if (!t) return '3 sec, hold time 10 sec';
  if (t.hello != null) return `${t.hello} sec, hold time ${t.hold} sec`;
  const w = t.text.split(/\s+/);
  const v = [];
  for (let k = 0; k < w.length; k++) { if (w[k] === 'msec') { v.push(`${w[k + 1]} msec`); k++; } else v.push(`${w[k]} sec`); }
  return v.length === 2 ? `${v[0]}, hold time ${v[1]}` : '3 sec, hold time 10 sec';
}

// show standby [<interface> [<group>]] [brief]
export function showStandby(d, brief, onlyIf, onlyGroup) {
  const L = [];
  if (brief) L.push('                     P indicates configured to preempt.', '                     |', 'Interface   Grp  Pri P State    Active          Standby         Virtual IP');
  for (const i of l3Ifaces(d)) {
    if (onlyIf && i.name !== onlyIf) continue;
    for (const [g, cfg] of Object.entries(i.standby || {})) {
      if (onlyGroup != null && Number(g) !== onlyGroup) continue;
      const h = i.rt.hsrp?.[g];
      const state = h ? h.state : 'Init';
      const act = h ? (h.active === 'local' ? 'local' : ip(h.active)) : 'unknown';
      const sb = h ? (h.standby === 'local' ? 'local' : h.standby === 'unknown' ? 'unknown' : ip(h.standby)) : 'unknown';
      const prio = h?.prio ?? cfg.priority ?? 100;
      if (brief) L.push(`${pad(shortIf(i.name), 12)}${pad(g, 5)}${pad(prio, 4)}${cfg.preempt ? 'P' : ' '} ${pad(state, 9)}${pad(act, 16)}${pad(sb, 16)}${cfg.ip != null ? ip(cfg.ip) : 'unknown'}`);
      else {
        // local virtual MAC, timers from "standby timers", group name (Cisco 13780-6 / FHRP guide show standby examples)
        const v2 = i.standbyVersion === 2;
        const lmac = v2 ? `0000.0c9f.f${Number(g).toString(16).padStart(3, '0')}` : `0000.0c07.ac${Number(g).toString(16).padStart(2, '0')}`;
        L.push(`${i.name} - Group ${g}${v2 ? ' (version 2)' : ''}`, `  State is ${state}`, `  Virtual IP address is ${cfg.ip != null ? ip(cfg.ip) : 'unknown'}`, `  Active virtual MAC address is ${h?.vmac ?? 'unknown'}`, `    Local virtual MAC address is ${lmac} (${v2 ? 'v2' : 'v1'} default)`, `  Hello time ${hsrpTimers(cfg.timers)}`, `  Preemption ${cfg.preempt ? 'enabled' : 'disabled'}`, `  Active router is ${act}`, `  Standby router is ${sb}`, `  Priority ${prio} (configured ${cfg.priority ?? 100})`);
        for (const t of cfg.track || []) {
          if (t.if) L.push(`    Track interface ${t.if} state ${d.iface(t.if)?.rt.proto === 'up' ? 'Up' : 'Down'} decrement ${t.dec ?? 10}`);
          else if (t.obj != null) L.push(`    Track object ${t.obj} state ${d.rt.track?.[t.obj] === false ? 'Down' : d.cfg.tracks?.[t.obj] ? 'Up' : 'Init'} decrement ${t.dec ?? 10}`);
        }
        L.push(cfg.name ? `  Group name is "${cfg.name}" (cfgd)` : `  Group name is "hsrp-${shortIf(i.name)}-${g}" (default)`);
      }
    }
  }
  return L.join('\n');
}

export function showPortSecurity(d, only) {
  if (only) {
    const i = d.iface(only);
    if (!i) return null;
    const ps = i.portSecurity || { enabled: false, max: 1, violation: 'shutdown', macs: [] };
    const total = (ps.macs || []).length + i.st.secureMacs.length;
    return [`Port Security              : ${ps.enabled ? 'Enabled' : 'Disabled'}`, `Port Status                : ${i.rt.err === 'psecure-violation' ? 'Secure-shutdown' : ps.enabled ? (i.rt.proto === 'up' ? 'Secure-up' : 'Secure-down') : 'Secure-down'}`, `Violation Mode             : ${up(ps.violation[0]) + ps.violation.slice(1)}`, 'Aging Time                 : 0 mins', 'Aging Type                 : Absolute', 'SecureStatic Address Aging : Disabled', `Maximum MAC Addresses      : ${ps.max}`, `Total MAC Addresses        : ${total}`, `Configured MAC Addresses   : ${(ps.macs || []).filter((m) => !m.sticky).length}`, `Sticky MAC Addresses       : ${(ps.macs || []).filter((m) => m.sticky).length}`, `Last Source Address:Vlan   : ${i.st.lastViolator || (ps.macs?.[0]?.mac ?? '0000.0000.0000')}:${i.accessVlan}`, `Security Violation Count   : ${i.st.violations || 0}`].join('\n');
  }
  const L = ['Secure Port MaxSecureAddr CurrentAddr SecurityViolation Security Action', '               (Count)       (Count)        (Count)', '--------------------------------------------------------------------'];
  for (const i of d.physicalPorts()) {
    const ps = i.portSecurity;
    if (!ps?.enabled) continue;
    L.push(`${lpad(shortIf(i.name), 11)}${lpad(ps.max, 14)}${lpad((ps.macs || []).length + i.st.secureMacs.length, 12)}${lpad(i.st.violations || 0, 18)}${lpad(ps.violation[0].toUpperCase() + ps.violation.slice(1), 16)}`);
  }
  L.push('----------------------------------------------------------------------');
  return L.join('\n');
}

export function showCdp(net, d, detail) {
  const L = detail ? [] : ['Capability Codes: R - Router, T - Trans Bridge, B - Source Route Bridge', '                  S - Switch, H - Host, I - IGMP, r - Repeater, P - Phone', 'Device ID    Local Intrfce   Holdtme    Capability   Platform    Port ID'];
  if (!d.cfg.cdpRun) return '% CDP is not enabled';
  for (const i of sortIf(d.physicalPorts())) {
    if (i.rt.status !== 'up' || !i.rt.peer || i.cdp === false) continue;
    const pd = net.devices.get(i.rt.peer.dev);
    if (pd.type === 'phone') { L.push(...cdpPhoneLines(net, d, i, pd, detail)); continue; } // [voip] IP phones speak CDP
    if (pd.isHost || !pd.cfg.cdpRun) continue;
    if (pd.iface(i.rt.peer.if)?.cdp === false) continue; // "no cdp enable" on the far port: it sends no advertisements
    const cap = pd.type === 'router' ? 'R' : pd.type === 'l3switch' ? 'R S' : 'S';
    const plat = pd.type === 'router' ? 'ISR' : pd.type === 'l3switch' ? 'MLS' : 'L2SW';
    if (detail) {
      const pi = pd.iface(i.rt.peer.if);
      const a = l3Ifaces(pd).map((x) => addrOf(pd, x)).find(Boolean);
      L.push('', `Device ID: ${pd.cfg.hostname}`, 'Entry address(es): ', `  IP address : ${a ? ip(a.addr) : '0.0.0.0'}`, `Platform: ${plat},  Capabilities: ${cap === 'R' ? 'Router' : cap === 'S' ? 'Switch' : 'Router Switch'}`, `Interface: ${i.name},  Port ID (outgoing port): ${pi.name}`, 'Holdtime: 171', '', 'Version :', 'xOC NetSim IOS-compatible Software, Version 15.4', '', 'advertisement version: 2', '');
    } else L.push(`${pad(pd.cfg.hostname, 13)}${pad(shortIf(i.name), 16)}${pad(171, 11)}${pad(cap, 13)}${pad(plat, 12)}${shortIf(i.rt.peer.if)}`);
  }
  if (!detail) L.push('', `Total cdp entries displayed : ${L.length - 3}`);
  return L.join('\n');
}

export function showArp(d) {
  const L = ['Protocol  Address          Age (min)  Hardware Addr   Type   Interface'];
  const rows = [];
  for (const i of l3Ifaces(d)) {
    const a = addrOf(d, i);
    if (a && i.rt.proto === 'up' && i.kind !== 'loopback' && i.kind !== 'serial') rows.push({ ip: a.addr, age: '-', mac: i.mac, ifname: i.name });
    for (const h of Object.values(i.rt.hsrp || {})) if (h.state === 'Active') rows.push({ ip: h.vip, age: '-', mac: h.vmac, ifname: i.name });
  }
  for (const e of d.rt.arp.values()) rows.push({ ip: e.ip, age: '0', mac: e.mac, ifname: e.ifname });
  rows.sort((a, b) => a.ip - b.ip);
  for (const r of rows) L.push(`${pad('Internet', 10)}${pad(ip(r.ip), 17)}${pad(r.age, 11)}${pad(r.mac, 16)}${pad('ARPA', 7)}${r.ifname}`);
  return L.join('\n');
}

export function showVtp(d) {
  const v = d.cfg.vtp;
  const nVlans = [...d.cfg.vlans.keys()].length;
  return [`VTP Version capable             : 1 to 2`, `VTP version running             : ${v.version}`, `VTP Domain Name                 : ${v.domain}`, `VTP Pruning Mode                : Disabled`, `VTP Traps Generation            : Disabled`, `Device ID                       : ${d.baseMac}`, `Configuration last modified by 0.0.0.0 at 3-1-93 00:00:00`, `Local updater ID is 0.0.0.0 (no valid interface found)`, '', 'Feature VLAN :', '--------------', `VTP Operating Mode                : ${v.mode[0].toUpperCase() + v.mode.slice(1)}`, `Maximum VLANs supported locally   : 255`, `Number of existing VLANs          : ${nVlans}`, `Configuration Revision            : ${v.revision}`].join('\n');
}

export function showVersion(d) {
  const kind = d.type === 'router' ? 'ISR' : d.type === 'l3switch' ? 'MLS' : 'L2SW';
  return [`xOC NetSim IOS-compatible Software (${kind}), Version 15.4, RELEASE`, 'This is a simulator. Command syntax follows common IOS conventions.', '', `${d.cfg.hostname} uptime is 1 hours, 12 minutes`, 'System image file is "flash:netsim.bin"', '', `${d.ports.length} interfaces`, `Base ethernet MAC Address       : ${d.baseMac}`, '', 'Configuration register is 0x2102'].join('\n');
}

export function showControllers(d, name) {
  const i = d.iface(name);
  if (!i || i.kind !== 'serial') return null;
  const dce = i.rt.dce;
  return `Interface ${name}\nHardware is PowerQUICC MPC860\n${i.rt.peer ? (dce ? 'DCE V.35, clock rate ' + (i.clockRate || 2000000) : 'DTE V.35 TX and RX clocks detected') : 'No serial cable attached'}`;
}

export function showIpv6IntBrief(d) {
  const L = [];
  for (const i of sortIf([...d.cfg.interfaces.values()])) {
    if (i.switchport) continue;
    L.push(`${pad(i.name, 23)}[${i.rt.status === 'administratively down' ? 'administratively down/down' : `${i.rt.status}/${i.rt.proto}`}]`);
    const addrs = v6Addrs(d, i);
    if (!addrs.length) L.push('    unassigned');
    for (const a of addrs) L.push(`    ${fmtIPv6(a.addr)}`);
  }
  return L.join('\n');
}

export function v6Addrs(d, i) {
  const list = i.ipv6 || [];
  if (!list.length && !i.ipv6Enabled && !i.ipv6Autoconfig && !(i.rt.slaac)) return [];
  const ll = list.find((x) => x.linkLocal) || { addr: linkLocal(i.mac), linkLocal: true };
  const out = [ll, ...list.filter((x) => !x.linkLocal)];
  if (i.rt.slaac) out.push(i.rt.slaac);
  return out;
}

export function showIpv6Route(d) {
  const L = ['IPv6 Routing Table - default - ' + d.rt.rib6.length + ' entries', 'Codes: C - Connected, L - Local, S - Static, U - Per-user Static route', '       O - OSPF Intra, OI - OSPF Inter, OE1 - OSPF ext 1, OE2 - OSPF ext 2', ''];
  for (const r of d.rt.rib6) {
    L.push(`${pad(r.code, 3)}${fmtIPv6(r.net)}/${r.len} [${r.ad}/${r.metric}]`);
    for (const h of r.nh) L.push(`     ${h.ip != null ? 'via ' + fmtIPv6(h.ip) + (h.ifname ? ', ' + h.ifname : '') : 'via ' + h.ifname + ', directly connected'}`);
  }
  return L.join('\n');
}

export function showRun(net, d, ifname) {
  if (ifname) {
    const i = d.iface(ifname);
    if (!i) return null;
    return `Building configuration...\n\nCurrent configuration : 120 bytes\n!\n${renderInterface(d, i).join('\n')}\nend`;
  }
  const t = runningConfig(net, d);
  return `Building configuration...\n\nCurrent configuration : ${t.length} bytes\n${t}`;
}
