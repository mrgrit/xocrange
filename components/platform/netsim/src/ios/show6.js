// "show ipv6 ..." output.
import { fmtIPv4, fmtIPv6, v6Network } from '../util/ip.js';
import { shortIf } from '../model.js';
import { sortIf } from './show.js';
import { fmtAcl6Entry } from '../engine/acl6.js';
import { v6On, v6Addrs, v6Globals, v6LinkLocal, routingV6, lookup6, solicitedNode, ospf6Of, eigrp6Of } from '../engine/l3v6.js';
import { ndCache } from '../engine/forward6.js';

const pad = (s, n) => String(s).padEnd(n);
const lpad = (s, n) => String(s).padStart(n);
const v6 = fmtIPv6;
const pfx = (net, len) => `${v6(net)}/${len}`;
const ifIndex = (d, i) => [...d.cfg.interfaces.keys()].indexOf(i.name) + 1;
const areaS = (a) => (a > 4294967295 || a < 0 ? String(a) : String(a));

function stateStr(i) {
  if (i.rt.status === 'administratively down') return 'administratively down';
  return i.rt.status;
}

function candidates(d) {
  return sortIf([...d.cfg.interfaces.values()]).filter((i) => !(i.switchport && d.type !== 'router'));
}

export function showIpv6IntBrief(d) {
  const L = [];
  for (const i of candidates(d)) {
    L.push(`${pad(i.name, 23)}[${i.rt.status === 'administratively down' ? 'administratively down' : i.rt.status}/${i.rt.proto}]`);
    const a = v6Addrs(d, i);
    if (!a.length) L.push('    unassigned');
    for (const x of a) L.push(`    ${v6(x.addr)}`);
  }
  return L.join('\n');
}

function groupsOf(net, d, i) {
  const g = [0xff020000000000000000000000000001n];
  if (routingV6(d)) g.push(0xff020000000000000000000000000002n);
  for (const s of ospf6Of(net, d)) {
    const o = s.active && s.ois.find((x) => x.i === i && x.up);
    if (!o) continue;
    g.push(0xff020000000000000000000000000005n);
    if (o.dr === s.rid || o.bdr === s.rid) g.push(0xff020000000000000000000000000006n);
  }
  for (const s of eigrp6Of(net, d)) if (s.active && s.ifs.some((f) => f.i === i && f.up)) g.push(0xff02000000000000000000000000000an);
  for (const a of v6Addrs(d, i)) g.push(solicitedNode(a.addr));
  return [...new Set(g)];
}

function oneIface(net, d, i) {
  const L = [`${i.name} is ${stateStr(i)}, line protocol is ${i.rt.proto}`];
  if (!v6On(d, i)) { L.push('  IPv6 is disabled'); return L; }
  const ll = v6LinkLocal(d, i);
  const tent = i.rt.proto === 'up' ? '' : ' [TEN]';
  L.push(`  IPv6 is ${i.rt.proto === 'up' ? 'enabled' : 'tentative'}, link-local address is ${v6(ll)}${tent}`);
  L.push('  No Virtual link-local address(es):');
  const gl = v6Globals(d, i);
  if (gl.length) {
    L.push('  Global unicast address(es):');
    for (const g of gl) L.push(`    ${v6(g.addr)}, subnet is ${pfx(v6Network(g.addr, g.len), g.len)}${g.auto ? ' [EUI/CAL/PRE]' : g.eui64 ? ' [EUI]' : ''}${tent}`);
  } else L.push('  No global unicast address is configured');
  L.push('  Joined group address(es):');
  for (const g of groupsOf(net, d, i)) L.push(`    ${v6(g)}`);
  L.push(`  MTU is ${i.mtu || 1500} bytes`, '  ICMP error messages limited to one every 100 milliseconds', '  ICMP redirects are enabled', '  ICMP unreachables are sent');
  if (i.ipv6TrafficIn) L.push(`  Inbound access list ${i.ipv6TrafficIn}`);
  if (i.ipv6TrafficOut) L.push(`  Outgoing access list ${i.ipv6TrafficOut}`);
  L.push('  ND DAD is enabled, number of DAD attempts: 1', '  ND reachable time is 30000 milliseconds (using 30000)');
  if (routingV6(d) && !i.ipv6RaSuppress && i.kind !== 'loopback') {
    L.push('  ND advertised reachable time is 0 (unspecified)', '  ND advertised retransmit interval is 0 (unspecified)', '  ND router advertisements are sent every 200 seconds', '  ND router advertisements live for 1800 seconds', '  ND advertised default router preference is Medium');
    L.push('  Hosts use stateless autoconfig for addresses.');
  } else if (i.ipv6Autoconfig) L.push('  Default router is ' + (i.rt.v6ra ? `${v6(i.rt.v6ra.gw)} on ${i.name}` : 'not known'));
  return L;
}

export function showIpv6Interface(net, d, name) {
  if (name) {
    const i = d.iface(name);
    if (!i) return null;
    return oneIface(net, d, i).join('\n');
  }
  return candidates(d).filter((i) => v6On(d, i)).map((i) => oneIface(net, d, i).join('\n')).join('\n');
}

const CODES = [
  'Codes: C - Connected, L - Local, S - Static, U - Per-user Static route',
  '       B - BGP, R - RIP, D - EIGRP, EX - EIGRP external, ND - ND Default',
  '       O - OSPF Intra, OI - OSPF Inter, OE1 - OSPF ext 1, OE2 - OSPF ext 2',
];

function viaLines(r) {
  return r.nh.map((h) => {
    if (h.receive) return `     via ${h.ifname}, receive`;
    if (h.ip == null) return `     via ${h.ifname}, directly connected`;
    if (h.recursive || !h.ifname) return `     via ${v6(h.ip)}`;
    return `     via ${v6(h.ip)}, ${h.ifname}`;
  });
}

export function showIpv6Route(d, filter) {
  const rib = d.rt.rib6 || [];
  if (filter?.addr != null) {
    const r = lookup6(rib, filter.addr);
    if (!r) return '% Route not found';
    const src = { C: 'connected', L: 'local', LC: 'local', S: 'static', O: 'ospf', OI: 'ospf', OE1: 'ospf', OE2: 'ospf', D: 'eigrp', ND: 'ND' }[r.code] || r.code;
    const L = [`Routing entry for ${pfx(r.net, r.len)}`, `  Known via "${src}", distance ${r.ad}, metric ${r.metric}${r.code === 'OI' ? ', type inter area' : r.code === 'O' ? ', type intra area' : r.code.startsWith('OE') ? `, type extern ${r.code[2]}` : ''}`, `  Route count is ${r.nh.length}/${r.nh.length}, share count 0`, '  Routing paths:'];
    for (const h of r.nh) L.push(`    ${h.ip != null ? v6(h.ip) + (h.ifname ? ', ' + h.ifname : '') : h.ifname + (h.receive ? ', receive' : ', directly connected')}`);
    return L.join('\n');
  }
  const list = filter?.codes ? rib.filter((r) => filter.codes.includes(r.code)) : rib;
  const L = [`IPv6 Routing Table - default - ${rib.length} entries`, ...CODES];
  for (const r of list) {
    L.push(`${pad(r.code, 4)}${pfx(r.net, r.len)} [${r.ad}/${r.metric}]`);
    L.push(...viaLines(r));
  }
  return L.join('\n');
}

export function showIpv6RouteSummary(d) {
  const rib = d.rt.rib6 || [];
  const count = (f) => rib.filter(f).length;
  return [
    'IPv6 routing table name is default(0) global scope - ' + rib.length + ' entries',
    'Route Source    Networks    Overhead    Memory (bytes)',
    `connected       ${pad(count((r) => r.code === 'C'), 12)}0           0`,
    `local           ${pad(count((r) => r.code === 'L' || r.code === 'LC'), 12)}0           0`,
    `static          ${pad(count((r) => r.code === 'S'), 12)}0           0`,
    `ospf            ${pad(count((r) => r.code.startsWith('O')), 12)}0           0`,
    `eigrp           ${pad(count((r) => r.code === 'D'), 12)}0           0`,
  ].join('\n');
}

export function showIpv6Neighbors(d, only) {
  const L = ['IPv6 Address                              Age Link-layer Addr State Interface'];
  for (const e of ndCache(d).values()) {
    if (only && e.ifname !== only) continue;
    L.push(`${pad(v6(e.ip), 40)}${lpad(0, 5)} ${pad(e.mac, 15)} ${pad('REACH', 5)} ${shortIf(e.ifname)}`);
  }
  return L.join('\n');
}

// ---------- OSPFv3 ----------
function notRunning(s) {
  if (s.reason === 'no router-id') return `%OSPFv3: Router process ${s.pid} is not running, please configure a router-id`;
  if (s.reason === 'IPv6 routing not enabled') return `%OSPFv3: Router process ${s.pid} is not running, IPv6 unicast routing is disabled`;
  return `%OSPFv3: Router process ${s.pid} is shut down`;
}

function nbrState(o, s, n) {
  if (o.netType !== 'broadcast') return 'FULL/  -';
  const role = n.rid === o.dr ? 'DR' : n.rid === o.bdr ? 'BDR' : 'DROTHER';
  const meDr = s.rid === o.dr || s.rid === o.bdr;
  if (role === 'DROTHER' && !meDr) return '2WAY/DROTHER';
  return `FULL/${role}`;
}

export function showOspf6Neighbor(net, d) {
  const out = [];
  for (const s of ospf6Of(net, d)) {
    if (!s.active) { out.push(notRunning(s)); continue; }
    out.push('', `            OSPFv3 Router with ID (${fmtIPv4(s.rid)}) (Process ID ${s.pid})`, '');
    out.push('Neighbor ID     Pri   State           Dead Time   Interface ID    Interface');
    for (const o of s.ois) for (const n of o.nbrs) {
      out.push(`${pad(fmtIPv4(n.rid), 16)}${lpad(n.oi.priority, 3)}   ${pad(nbrState(o, s, n), 16)}00:00:${String(n.oi.dead - 4).padStart(2, '0')}    ${pad(ifIndex(n.s.d, n.oi.i), 16)}${o.i.name}`);
    }
  }
  return out.join('\n');
}

function oiState(o, s) {
  if (!o.up) return 'DOWN';
  if (o.netType === 'loopback') return 'LOOP';
  if (o.netType === 'point-to-point') return 'P2P';
  if (o.dr === s.rid) return 'DR';
  if (o.bdr === s.rid) return 'BDR';
  return 'DROTH';
}

export function showOspf6IntBrief(net, d) {
  const L = ['Interface    PID   Area            Intf ID    Cost  State Nbrs F/C'];
  for (const s of ospf6Of(net, d)) {
    if (!s.active) continue;
    for (const o of s.ois) {
      const full = o.nbrs.filter((n) => !nbrState(o, s, n).startsWith('2WAY')).length;
      L.push(`${pad(shortIf(o.i.name), 13)}${pad(s.pid, 6)}${pad(o.i.ospfv3.areaStr ?? areaS(o.area), 16)}${pad(ifIndex(d, o.i), 11)}${pad(o.cost, 6)}${pad(oiState(o, s), 6)}${full}/${o.nbrs.length}`);
    }
  }
  return L.join('\n');
}

export function showOspf6Interface(net, d, name) {
  const L = [];
  for (const s of ospf6Of(net, d)) {
    if (!s.active) continue;
    for (const o of s.ois) {
      if (name && o.i.name !== name) continue;
      const i = o.i;
      L.push(`${i.name} is ${stateStr(i)}, line protocol is ${i.rt.proto}`);
      L.push(`  Link Local Address ${v6(o.ll)}, Interface ID ${ifIndex(d, i)}`);
      L.push(`  Area ${i.ospfv3.areaStr ?? areaS(o.area)}, Process ID ${s.pid}, Instance ID 0, Router ID ${fmtIPv4(s.rid)}`);
      L.push(`  Network Type ${o.netType.toUpperCase().replace('-', '_')}, Cost: ${o.cost}`);
      if (o.netType === 'loopback') { L.push('  Loopback interface is treated as a stub Host'); continue; }
      L.push(`  Transmit Delay is 1 sec, State ${oiState(o, s) === 'DROTH' ? 'DROTHER' : oiState(o, s)}, Priority ${o.priority}`);
      if (o.netType === 'broadcast') {
        const who = (rid) => (rid === s.rid ? o.ll : o.nbrs.find((n) => n.rid === rid)?.ll);
        if (o.dr != null) L.push(`  Designated Router (ID) ${fmtIPv4(o.dr)}, local address ${v6(who(o.dr))}`);
        if (o.bdr != null) L.push(`  Backup Designated router (ID) ${fmtIPv4(o.bdr)}, local address ${v6(who(o.bdr))}`);
      }
      L.push(`  Timer intervals configured, Hello ${o.hello}, Dead ${o.dead}, Wait ${o.dead}, Retransmit 5`);
      if (o.passive) L.push('    No Hellos (Passive interface)');
      L.push(`  Neighbor Count is ${o.nbrs.length}, Adjacent neighbor count is ${o.nbrs.filter((n) => !nbrState(o, s, n).startsWith('2WAY')).length}`);
      for (const n of o.nbrs) L.push(`    Adjacent with neighbor ${fmtIPv4(n.rid)}${n.rid === o.dr ? '  (Designated Router)' : n.rid === o.bdr ? '  (Backup Designated Router)' : ''}`);
      L.push('  Suppress hello for 0 neighbor(s)');
    }
  }
  return L.join('\n');
}

export function showOspf6(net, d) {
  const L = [];
  for (const s of ospf6Of(net, d)) {
    if (!s.active) { L.push(notRunning(s)); continue; }
    const areas = [...new Set(s.ois.filter((o) => o.up).map((o) => o.area))].sort((a, b) => a - b);
    L.push(` Routing Process "ospfv3 ${s.pid}" with ID ${fmtIPv4(s.rid)}`);
    const roles = [s.isAbr && 'an area border router', s.isAsbr && 'an autonomous system boundary router'].filter(Boolean);
    if (roles.length) L.push(` It is ${roles.join(' and ')}`);
    if (s.p.defaultOriginate) L.push(' Default information originate' + (s.p.defaultOriginate.always ? ' always' : ''));
    L.push(` Number of areas in this router is ${areas.length}. ${areas.length} normal 0 stub 0 nssa`);
    for (const a of areas) {
      const ois = s.ois.filter((o) => o.area === a);
      L.push(` Area ${a === 0 ? 'BACKBONE(0)' : areaS(a)}`, `     Number of interfaces in this area is ${ois.length}`);
    }
  }
  return L.join('\n');
}

export function showIpv6Protocols(net, d) {
  const L = ['IPv6 Routing Protocol is "connected"', 'IPv6 Routing Protocol is "application"', 'IPv6 Routing Protocol is "ND"'];
  if ((d.cfg.static6 || []).length) L.push('IPv6 Routing Protocol is "static"');
  for (const s of ospf6Of(net, d)) {
    if (!s.active) continue;
    L.push(`IPv6 Routing Protocol is "ospf ${s.pid}"`, `  Router ID ${fmtIPv4(s.rid)}`);
    if (s.isAbr) L.push('  Area border router');
    if (s.isAsbr) L.push('  Autonomous system boundary router');
    const areas = [...new Set(s.ois.map((o) => o.area))].sort((a, b) => a - b);
    L.push(`  Number of areas: ${areas.length} normal, 0 stub, 0 nssa`);
    for (const a of areas) {
      L.push(`  Interfaces (Area ${areaS(a)}):`);
      for (const o of s.ois.filter((x) => x.area === a)) L.push(`    ${o.i.name}`);
    }
    L.push('  Redistribution:');
    if (!s.p.redistribute.length) L.push('    None');
    for (const r of s.p.redistribute) L.push(`    Redistributing protocol ${r.source}`);
  }
  for (const s of eigrp6Of(net, d)) {
    if (!s.active) continue;
    L.push(`IPv6 Routing Protocol is "eigrp ${s.as}"`, `EIGRP-IPv6 Protocol for AS(${s.as})`, '  Metric weight K1=1, K2=0, K3=1, K4=0, K5=0', `  Router-ID: ${fmtIPv4(s.rid)}`, '  Interfaces:');
    for (const f of s.ifs) L.push(`    ${f.i.name}${f.passive ? ' (passive)' : ''}`);
    L.push('  Redistribution:', '    None');
  }
  return L.join('\n');
}

export function showIpv6Acl(d, name) {
  const L = [];
  for (const [n, a] of Object.entries(d.cfg.acls6 || {})) {
    if (name && n !== name) continue;
    L.push(`IPv6 access list ${n}`);
    for (const e of a.entries) {
      if (e.remark != null) continue;
      L.push(`    ${fmtAcl6Entry(e)}${e.hits ? ` (${e.hits} match${e.hits === 1 ? '' : 'es'})` : ''} sequence ${e.seq}`);
    }
  }
  return L.join('\n');
}

// ---------- EIGRP for IPv6 ----------
export function showEigrp6Neighbors(net, d) {
  const L = [];
  for (const s of eigrp6Of(net, d)) {
    if (!s.active) continue;
    L.push(`EIGRP-IPv6 Neighbors for AS(${s.as})`, 'H   Address                 Interface              Hold Uptime   SRTT   RTO  Q  Seq', '                                                   (sec)         (ms)       Cnt Num');
    let k = 0;
    for (const f of s.ifs) for (const n of f.nbrs) {
      L.push(`${pad(k++, 4)}${pad('Link-local address:', 24)}${pad(shortIf(f.i.name), 23)}${lpad(13, 4)} 00:10:00${lpad(1, 5)}${lpad(100, 6)}  0  ${k + 2}`);
      L.push(`    ${v6(n.ll)}`);
    }
  }
  return L.join('\n');
}

export function showEigrp6Interfaces(net, d) {
  const L = [];
  for (const s of eigrp6Of(net, d)) {
    if (!s.active) continue;
    L.push(`EIGRP-IPv6 Interfaces for AS(${s.as})`, '                              Xmit Queue   PeerQ        Mean   Pacing Time   Multicast    Pending', 'Interface              Peers  Un/Reliable  Un/Reliable  SRTT   Un/Reliable   Flow Timer   Routes');
    for (const f of s.ifs) if (!f.passive && f.up) L.push(`${pad(shortIf(f.i.name), 23)}${lpad(f.nbrs.length, 5)}        0/0       0/0           1       0/0           50           0`);
  }
  return L.join('\n');
}

export function showEigrp6Topology(net, d) {
  const L = [];
  for (const s of eigrp6Of(net, d)) {
    if (!s.active) continue;
    L.push(`EIGRP-IPv6 Topology Table for AS(${s.as})/ID(${fmtIPv4(s.rid)})`, 'Codes: P - Passive, A - Active, U - Update, Q - Query, R - Reply,', '       r - reply Status, s - sia Status', '');
    for (const v of s.table?.values() || []) {
      const fd = v.local ? 256 * (Math.floor(10000000 / v.bw) + v.delay) : v.metric;
      L.push(`P ${pfx(v.net, v.len)}, 1 successors, FD is ${fd}`);
      if (v.local) {
        const f = s.ifs.find((x) => v6Globals(s.d, x.i).some((g) => v6Network(g.addr, g.len) === v.net || g.addr === v.net));
        L.push(`        via Connected, ${f ? f.i.name : ''}`);
      } else for (const h of v.hops) L.push(`        via ${v6(h.ip)} (${v.metric}/${v.rd}), ${h.ifname}`);
    }
  }
  return L.join('\n');
}

