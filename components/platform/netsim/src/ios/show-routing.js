// show output for routing policy, VRF, FHRP, tracking, BGP detail, OSPF DB, EIGRP topology.
import { fmtIPv4, prefixToMask, classfulPrefix } from '../util/ip.js';
import { shortIf } from '../model.js';
import { l3Ifaces, addrOf, ribFor, vrfOf } from '../engine/l3.js';
import { describeTrack } from '../engine/track.js';

const ip = fmtIPv4;
const pad = (s, n) => String(s ?? '').padEnd(n);
const lpad = (s, n) => String(s ?? '').padStart(n);
const mask = (l) => fmtIPv4(prefixToMask(l));

export function showPrefixLists(d, name) {
  const L = [];
  for (const [n, pl] of Object.entries(d.cfg.prefixLists || {})) {
    if (name && n !== name) continue;
    L.push(`ip prefix-list ${n}: ${pl.entries.length} entries`);
    if (pl.desc) L.push(`   Description: ${pl.desc}`);
    for (const e of pl.entries) L.push(`   seq ${e.seq} ${e.action} ${ip(e.net)}/${e.len}${e.ge != null ? ' ge ' + e.ge : ''}${e.le != null ? ' le ' + e.le : ''}`);
  }
  return L.join('\n');
}

export function showRouteMaps(d, name) {
  const L = [];
  for (const [n, rm] of Object.entries(d.cfg.routeMaps || {})) {
    if (name && n !== name) continue;
    for (const e of rm) {
      L.push(`route-map ${n}, ${e.action}, sequence ${e.seq}`);
      L.push('  Match clauses:');
      const m = e.match || {};
      if (m.prefix?.length) L.push(`    ip address prefix-lists: ${m.prefix.join(' ')}`);
      if (m.acl?.length) L.push(`    ip address (access-lists): ${m.acl.join(' ')}`);
      if (m.tag?.length) L.push(`    tag ${m.tag.join(' ')}`);
      if (m.iface?.length) L.push(`    interface ${m.iface.map(shortIf).join(' ')}`);
      if (m.metric != null) L.push(`    metric ${m.metric}`);
      if (m.routeType?.length) L.push(`    route-type ${m.routeType.join(' ')}`);
      if (m.length) L.push(`    length ${m.length[0]} ${m.length[1]}`);
      L.push('  Set clauses:');
      for (const line of setLines(e.set || {})) L.push(`    ${line}`);
      L.push(`  Policy routing matches: ${e.pbrHits || 0} packets, ${(e.pbrHits || 0) * 100} bytes`);
    }
  }
  return L.join('\n');
}

export function setLines(s) {
  const L = [];
  if (s.metric != null) L.push(`metric ${s.metric}`);
  if (s.eigrpMetric) L.push(`metric ${s.eigrpMetric.bw} ${s.eigrpMetric.delay} ${s.eigrpMetric.rel} ${s.eigrpMetric.load} ${s.eigrpMetric.mtu}`);
  if (s.metricType) L.push(`metric-type type-${s.metricType}`);
  if (s.tag != null) L.push(`tag ${s.tag}`);
  if (s.localPref != null) L.push(`local-preference ${s.localPref}`);
  if (s.weight != null) L.push(`weight ${s.weight}`);
  if (s.prepend?.length) L.push(`as-path prepend ${s.prepend.join(' ')}`);
  if (s.community) L.push(`community ${s.community.join(' ')}${s.communityAdditive ? ' additive' : ''}`);
  if (s.nextHop?.length) L.push(`ip next-hop ${s.nextHop.map(ip).join(' ')}`);
  if (s.defaultNextHop?.length) L.push(`ip default next-hop ${s.defaultNextHop.map(ip).join(' ')}`);
  if (s.iface) L.push(`interface ${s.iface}`);
  if (s.origin) L.push(`origin ${s.origin}`);
  return L;
}

export function showIpPolicy(d) {
  const L = ['Interface      Route map'];
  for (const i of d.cfg.interfaces.values()) if (i.policy) L.push(`${pad(shortIf(i.name), 15)}${i.policy}`);
  return L.join('\n');
}

export function showVrf(d, brief) {
  const L = [brief ? '  Name                             Default RD            Protocols   Interfaces' : '  Name                             Default RD            Interfaces'];
  for (const [n, v] of Object.entries(d.cfg.vrfs || {})) {
    const ifs = [...d.cfg.interfaces.values()].filter((i) => i.vrf === n).map((i) => shortIf(i.name));
    const proto = v.style === 'def' ? (v.af4 ? 'ipv4' : '') : 'ipv4';
    L.push(`  ${pad(n, 33)}${pad(v.rd || '<not set>', 22)}${brief ? pad(proto, 12) : ''}${ifs[0] || ''}`);
    for (const x of ifs.slice(1)) L.push(`${' '.repeat(brief ? 69 : 57)}${x}`);
  }
  return L.join('\n');
}

export function showVrfInterfaces(d) {
  const L = ['Interface              IP-Address      VRF                              Protocol'];
  for (const i of d.cfg.interfaces.values()) {
    if (!i.vrf) continue;
    const a = addrOf(d, i);
    L.push(`${pad(shortIf(i.name), 23)}${pad(a ? ip(a.addr) : 'unassigned', 16)}${pad(i.vrf, 33)}${i.rt.proto}`);
  }
  return L.join('\n');
}

export function showVrrp(d, brief) {
  const L = [];
  if (brief) L.push('Interface          Grp Pri Time  Own Pre State   Master addr     Group addr');
  for (const i of l3Ifaces(d)) {
    for (const [g, c] of Object.entries(i.vrrp || {})) {
      const h = i.rt.vrrp?.[g];
      const state = h?.state || 'Init';
      const prio = h?.prio ?? c.priority ?? 100;
      const master = h ? (h.master === 'local' ? ip(addrOf(d, i)?.addr) : ip(h.master)) : '0.0.0.0';
      if (brief) L.push(`${pad(shortIf(i.name), 19)}${pad(g, 4)}${pad(prio, 4)}${pad(3609, 6)}${pad(h?.owner ? 'Y' : '', 4)}${pad(c.preempt !== false ? 'Y' : '', 4)}${pad(state, 8)}${pad(master, 16)}${c.ip != null ? ip(c.ip) : ''}`);
      else {
        L.push(`${i.name} - Group ${g}`, `  State is ${state}`, `  Virtual IP address is ${c.ip != null ? ip(c.ip) : 'unknown'}`, `  Virtual MAC address is ${h?.vmac ?? 'unknown'}`, '  Advertisement interval is 1.000 sec', `  Preemption ${c.preempt !== false ? 'enabled' : 'disabled'}`, `  Priority is ${prio}${h?.owner ? ' (owner)' : ''}`);
        for (const t of c.track || []) L.push(`    Track object ${t.obj} state ${d.rt.track?.[t.obj] === false ? 'Down' : 'Up'} decrement ${t.dec ?? 10}`);
        L.push(`  Master Router is ${master}${h?.master === 'local' ? ' (local)' : ''}, priority is ${prio}`);
      }
    }
  }
  return L.join('\n');
}

export function showGlbp(d, brief) {
  const L = [];
  if (brief) L.push('Interface   Grp  Fwd Pri State    Address         Active router   Standby router');
  for (const i of l3Ifaces(d)) {
    for (const [g, c] of Object.entries(i.glbp || {})) {
      const h = i.rt.glbp?.[g];
      const prio = h?.prio ?? c.priority ?? 100;
      const act = h ? (h.avg === 'local' ? 'local' : ip(h.avg)) : 'unknown';
      if (brief) {
        L.push(`${pad(shortIf(i.name), 12)}${pad(g, 5)}${pad('-', 4)}${pad(prio, 4)}${pad(h?.state || 'Init', 9)}${pad(c.ip != null ? ip(c.ip) : '', 16)}${pad(act, 16)}${h?.state === 'Standby' ? 'local' : 'unknown'}`);
        for (const [k, f] of (h?.forwarders || []).entries()) L.push(`${pad(shortIf(i.name), 12)}${pad(g, 5)}${pad(k + 1, 4)}${pad('-', 4)}${pad(f.ip === addrOf(d, i)?.addr ? 'Active' : 'Listen', 9)}${pad(f.vmac, 16)}${pad(f.ip === addrOf(d, i)?.addr ? 'local' : ip(f.ip), 16)}-`);
      } else {
        L.push(`${i.name} - Group ${g}`, `  State is ${h?.state || 'Init'}`, `  Virtual IP address is ${c.ip != null ? ip(c.ip) : 'unknown'}`, `  Priority ${prio}${c.preempt ? ', preempt enabled' : ''}`, `  Load balancing: ${c.lb || 'round-robin'}`, `  Active is ${act}`, `  There are ${h?.forwarders?.length || 0} forwarders`);
        for (const [k, f] of (h?.forwarders || []).entries()) L.push(`  Forwarder ${k + 1}`, `    MAC address is ${f.vmac}`, `    Owner ID is ${f.dev}`);
      }
    }
  }
  return L.join('\n');
}

export function showTrack(d, id) {
  const L = [];
  for (const [k, t] of Object.entries(d.cfg.tracks || {})) {
    if (id != null && Number(k) !== id) continue;
    const up = d.rt.track?.[k];
    L.push(`Track ${k}`, `  ${t.type === 'sla' ? `IP SLA ${t.sla} ${t.mode || 'reachability'}` : t.type === 'iface' ? `Interface ${t.if} ${t.what === 'ip-routing' ? 'ip routing' : 'line-protocol'}` : `IP route ${ip(t.net)} ${mask(t.len)} reachability`}`, `  ${t.type === 'iface' && t.what !== 'ip-routing' ? 'Line protocol' : t.type === 'sla' ? 'Reachability' : 'Reachability'} is ${up === false ? 'Down' : up ? 'Up' : 'Down'}`, '    1 change, last change 00:00:12');
    const users = [];
    for (const s of d.cfg.static) if (s.track === Number(k)) users.push('    STATIC-IP-ROUTING 0');
    for (const i of d.cfg.interfaces.values()) {
      for (const [g, x] of Object.entries(i.standby || {})) if ((x.track || []).some((t) => t.obj === Number(k))) users.push(`    HSRP ${shortIf(i.name)} ${g}`);
      for (const [g, x] of Object.entries(i.vrrp || {})) if ((x.track || []).some((t) => t.obj === Number(k))) users.push(`    VRRP ${shortIf(i.name)} ${g}`);
    }
    if (users.length) L.push('  Tracked by:', ...users);
    void describeTrack;
  }
  return L.join('\n');
}

export function showIpSla(d, what, id) {
  const L = [];
  for (const [k, s] of Object.entries(d.cfg.slas || {})) {
    if (id != null && Number(k) !== id) continue;
    const r = d.rt.sla?.[k] || {};
    if (what === 'configuration') {
      L.push(`IP SLAs Infrastructure Engine-III`, `Entry number: ${k}`, `Type of operation to perform: icmp-echo`, `Target address/Source address: ${s.target != null ? ip(s.target) : '0.0.0.0'}/${s.srcIp != null ? ip(s.srcIp) : '0.0.0.0'}`, `Schedule:`, `   Operation frequency (seconds): ${s.frequency || 60}`, `   Life (seconds): ${s.scheduled ? 'Forever' : 'n/a'}`);
    } else if (what === 'summary') {
      if (!L.length) L.push('IPSLAs Latest Operation Summary', 'Codes: * active, ^ inactive, ~ pending', '', 'ID           Type        Destination       Stats       Return      Last', '                                           (ms)        Code        Run', '-----------------------------------------------------------------------');
      L.push(`${pad((s.scheduled ? '*' : '^') + k, 13)}${pad('icmp-echo', 12)}${pad(s.target != null ? ip(s.target) : '', 18)}${pad(r.state ? 'RTT=1' : '-', 12)}${pad(r.code || 'Unknown', 12)}0 seconds ago`);
    } else {
      L.push(`IPSLA operation id: ${k}`, `        Latest RTT: ${r.state ? '1 milliseconds' : 'NoConnection/Busy/Timeout'}`, 'Latest operation start time: *00:00:12 UTC', `Latest operation return code: ${r.code || 'Unknown'}`, `Number of successes: ${r.ok || 0}`, `Number of failures: ${r.fail || 0}`, `Operation time to live: ${s.scheduled ? 'Forever' : '0'}`);
    }
  }
  return L.join('\n');
}

export function showBgpNeighbors(d, which) {
  const b = d.cfg.bgp;
  if (!b) return '% BGP not active';
  const L = [];
  for (const [nipS, n] of Object.entries(b.neighbors)) {
    const nip = Number(nipS);
    if (which != null && nip !== which) continue;
    const ebgp = n.remoteAs !== b.asn;
    L.push(`BGP neighbor is ${ip(nip)},  remote AS ${n.remoteAs}, ${ebgp ? 'external' : 'internal'} link`);
    if (n.description) L.push(` Description: ${n.description}`);
    L.push(`  BGP version 4, remote router ID ${n.rt?.peerRid != null ? ip(n.rt.peerRid) : '0.0.0.0'}`);
    L.push(`  BGP state = ${n.rt?.state || 'Idle'}${n.rt?.state === 'Established' ? ', up for 00:05:12' : ''}`);
    if (n.rrClient) L.push('  Route-Reflector Client');
    if (n.routeMapIn) L.push(`  Route map for incoming advertisements is ${n.routeMapIn}`);
    if (n.routeMapOut) L.push(`  Route map for outgoing advertisements is ${n.routeMapOut}`);
    if (n.prefixIn) L.push(`  Incoming update prefix filter list is ${n.prefixIn}`);
    if (n.prefixOut) L.push(`  Outgoing update prefix filter list is ${n.prefixOut}`);
    L.push(`    Prefixes Current: sent ${n.rt?.sent ?? 0}, received ${n.rt?.pfx ?? 0}`);
    if (n.updateSource) L.push(`  Update source is ${n.updateSource}`);
    if (n.multihop) L.push(`  External BGP neighbor may be up to ${n.multihop} hops away.`);
    L.push('');
  }
  return L.join('\n');
}

const pfxStr = (p) => `${ip(p.net)}${p.len !== classfulPrefix(p.net) ? '/' + p.len : ''}`;

export function showBgpTable(d, detailIp) {
  const b = d.cfg.bgp;
  if (!b) return '% BGP not active';
  const s = b.rt?.inst;
  if (detailIp != null) {
    if (!s) return '% Network not in table';
    const hit = [...s.rib.entries()].filter(([, ps]) => ps.length && (ps[0].net >>> 0) <= detailIp && detailIp <= ((ps[0].net | (~prefixToMask(ps[0].len) >>> 0)) >>> 0)).sort((a, c) => c[1][0].len - a[1][0].len)[0];
    if (!hit) return '% Network not in table';
    const [k, paths] = hit;
    const best = s.best.get(k);
    const L = [`BGP routing table entry for ${ip(paths[0].net)}/${paths[0].len}, version 5`, `Paths: (${paths.length} available, best #${paths.indexOf(best) + 1}, table default)`];
    for (const p of paths) {
      L.push(`  ${p.path.length ? p.path.join(' ') : 'Local'}${p.aggregate ? ', (aggregated by ' + b.asn + ' ' + ip(b.rt.rid) + ')' : ''}`);
      L.push(`    ${p.local ? '0.0.0.0' : ip(p.nh)} from ${p.local ? '0.0.0.0' : ip(p.from)} (${p.local ? ip(b.rt.rid) : ip(p.peerRid ?? 0)})`);
      L.push(`      Origin ${p.origin === 'i' ? 'IGP' : p.origin === 'e' ? 'EGP' : 'incomplete'}, metric ${p.med ?? 0}, localpref ${p.lp ?? 100}, weight ${p.weight ?? 0}, valid, ${p.local ? 'sourced, local' : p.ebgp ? 'external' : 'internal'}${p === best ? ', best' : ''}`);
      if (p.community?.length) L.push(`      Community: ${p.community.join(' ')}`);
      if (p.fromClient === false && !p.ebgp && !p.local) void 0;
    }
    return L.join('\n');
  }
  const L = [`BGP table version is 5, local router ID is ${ip(b.rt?.rid ?? 0)}`, 'Status codes: s suppressed, d damped, h history, * valid, > best, i - internal,', '              r RIB-failure, S Stale', 'Origin codes: i - IGP, e - EGP, ? - incomplete', '', '     Network          Next Hop            Metric LocPrf Weight Path'];
  if (!s) return L.join('\n');
  const keys = [...s.rib.keys()].sort((a, c) => { const [na, la] = a.split('/').map(Number); const [nb, lb] = c.split('/').map(Number); return na - nb || la - lb; });
  for (const k of keys) {
    const paths = s.rib.get(k);
    const best = s.best.get(k);
    paths.forEach((p, n) => {
      const flags = `${p.suppressed ? 's' : ' '}${p.ribFailure ? 'r' : '*'}${p === best ? '>' : ' '}${!p.ebgp && !p.local ? 'i' : ' '}`;
      const net = n === 0 ? pfxStr(p) : '';
      const showLp = !p.ebgp && !p.local;
      // a network too long for its column (e.g. 192.168.100.128/25) goes on its own line, as IOS prints it
      if (net.length > 16) L.push(`${flags} ${net}`);
      L.push(`${net.length > 16 ? ' '.repeat(22) : `${flags} ${pad(net, 17)}`}${pad(p.local ? '0.0.0.0' : ip(p.nh), 20)}${lpad(p.med ?? (p.local ? 0 : ''), 6)}${lpad(showLp || p.lpSet ? p.lp ?? 100 : '', 7)}${lpad(p.weight ?? 0, 7)} ${[...p.path, p.origin].join(' ')}`);
    });
  }
  return L.join('\n');
}

export function showOspfVirtualLinks(d) {
  const L = [];
  for (const p of Object.values(d.cfg.ospf)) {
    for (const v of p.rt?.inst?.vls || []) {
      L.push(`Virtual Link OSPF_VL0 to router ${ip(v.peerRid)} is ${v.up ? 'up' : 'down'}`, `  Run as demand circuit`, `  Transit area ${v.area}, via interface ${v.hops[0]?.ifname || 'none'}, Cost of using ${v.cost}`, `  Transmit Delay is 1 sec, State ${v.up ? 'POINT_TO_POINT' : 'DOWN'},`, `  Timer intervals configured, Hello 10, Dead 40, Wait 40, Retransmit 5`, v.up ? '    Adjacency State FULL (Hello suppressed)' : '');
    }
  }
  return L.join('\n');
}

// link descriptions in a router LSA (RFC 2328 12.4.1): a point-to-point interface gives one
// point-to-point link per full neighbor and a stub link for its subnet, any other interface one
// link (transit or stub), an up virtual link one more
function routerLinkCount(m, a) {
  let n = 0;
  for (const o of m.ois) if (o.up && o.area === a) n += o.netType === 'point-to-point' ? o.nbrs.length + 1 : 1;
  if (a === 0) n += (m.vls || []).filter((v) => v.up).length;
  return n;
}

export function showOspfDb(d, type) {
  const out = [];
  for (const [pid, p] of Object.entries(d.cfg.ospf)) {
    const s = p.rt?.inst;
    if (!s) continue;
    out.push('', `            OSPF Router with ID (${ip(s.rid)}) (Process ID ${pid})`);
    const all = p.rt.db?.all || [];
    for (const a of p.rt.areas || []) {
      const members = all.filter((x) => x.vrf === s.vrf && x.ois.some((o) => o.up && o.area === a));
      if (!type || type === 'router') {
        out.push('', `                Router Link States (Area ${a})`, '', 'Link ID         ADV Router      Age         Seq#       Checksum Link count');
        for (const m of members) out.push(`${pad(ip(m.rid), 16)}${pad(ip(m.rid), 16)}${pad(42, 12)}0x80000003 0x00${(m.rid & 0xffff).toString(16).padStart(4, '0')} ${routerLinkCount(m, a)}`);
      }
      if (!type || type === 'network') {
        const nets = [];
        for (const m of members) for (const o of m.ois) if (o.area === a && o.netType === 'broadcast' && o.dr && o.dr.rid === m.rid && o.nbrs.length) nets.push({ ip: o.a.addr, rid: m.rid });
        if (nets.length) {
          out.push('', `                Net Link States (Area ${a})`, '', 'Link ID         ADV Router      Age         Seq#       Checksum');
          for (const n of nets) out.push(`${pad(ip(n.ip), 16)}${pad(ip(n.rid), 16)}${pad(42, 12)}0x80000001 0x00a1b2`);
        }
      }
      if (!type || type === 'summary') {
        const sums = [];
        for (const m of members) if (m.p.rt?.isAbr) {
          for (const r of m.p.rt.routes || []) void r;
          const other = all.filter((x) => x.vrf === s.vrf && x !== m);
          void other;
          for (const o of (m.p.rt.routes || []).filter((r) => r.code === 'O' || r.code === 'O IA')) sums.push({ net: o.net, rid: m.rid, area: a });
        }
        const seen = new Set();
        const rows = sums.filter((x) => { const k = `${x.net}|${x.rid}`; if (seen.has(k)) return false; seen.add(k); return true; });
        if (rows.length) {
          out.push('', `                Summary Net Link States (Area ${a})`, '', 'Link ID         ADV Router      Age         Seq#       Checksum');
          for (const r of rows) out.push(`${pad(ip(r.net), 16)}${pad(ip(r.rid), 16)}${pad(42, 12)}0x80000001 0x00c3d4`);
        }
      }
      if ((!type || type === 'nssa-external') && p.areas?.[a]?.nssa) {
        const ext = (p.rt.db?.externals || []).filter((e) => e.nssaArea === a);
        if (ext.length) {
          out.push('', `                Type-7 AS External Link States (Area ${a})`, '', 'Link ID         ADV Router      Age         Seq#       Checksum Tag');
          for (const e of ext) out.push(`${pad(ip(e.net), 16)}${pad(ip(e.asbr.rid), 16)}${pad(42, 12)}0x80000001 0x00e5f6 ${e.tag ?? 0}`);
        }
      }
    }
    if (!type || type === 'external') {
      const ext = (p.rt.db?.externals || []);
      if (ext.length) {
        out.push('', '                Type-5 AS External Link States', '', 'Link ID         ADV Router      Age         Seq#       Checksum Tag');
        for (const e of ext) out.push(`${pad(ip(e.net), 16)}${pad(ip(e.nssaArea != null ? (all.find((x) => x.p.rt?.isAbr && x.ois.some((o) => o.area === e.nssaArea))?.rid ?? e.asbr.rid) : e.asbr.rid), 16)}${pad(42, 12)}0x80000001 0x00e5f6 ${e.tag ?? 0}`);
      }
    }
  }
  return out.join('\n');
}

export function showEigrpTopology(d, all) {
  const out = [];
  for (const [as, e] of Object.entries(d.cfg.eigrp)) {
    const s = e.rt?.inst;
    out.push(`EIGRP-IPv4 Topology Table for AS(${as})/ID(${ip(e.rt?.rid ?? 0)})`, 'Codes: P - Passive, A - Active, U - Update, Q - Query, R - Reply,', '       r - reply Status, s - sia Status ', '');
    if (!s) continue;
    const rows = [...s.topo.values()].sort((a, b) => a.net - b.net || a.len - b.len);
    for (const t of rows) {
      if (t.origin) {
        out.push(`P ${ip(t.net)}/${t.len}, 1 successors, FD is ${t.fd}`);
        out.push(t.kind === 'connected' ? `        via Connected, ${s.ifs.find((f) => (f.a.addr & prefixToMask(t.len)) >>> 0 === t.net)?.i.name ?? ''}` : t.kind === 'summary' ? `        via Summary (${t.fd}/0), Null0` : '        via Redistributed');
        continue;
      }
      out.push(`P ${ip(t.net)}/${t.len}, ${t.succ} successors, FD is ${t.fd}`);
      for (const p of t.paths) {
        const feasible = p.metric === t.fd || p.rd < t.fd;
        if (!all && !feasible) continue;
        out.push(`        via ${ip(p.ip)} (${p.metric}/${p.rd}), ${p.ifname}`);
      }
    }
    out.push('');
  }
  return out.join('\n');
}

export function showEigrpInterfaces(d) {
  const out = [];
  for (const [as, e] of Object.entries(d.cfg.eigrp)) {
    const s = e.rt?.inst;
    out.push(`EIGRP-IPv4 Interfaces for AS(${as})`, '                              Xmit Queue   PeerQ        Mean   Pacing Time   Multicast    Pending', 'Interface              Peers  Un/Reliable  Un/Reliable  SRTT   Un/Reliable   Flow Timer   Routes');
    for (const f of s?.ifs || []) if (!f.passive) out.push(`${pad(shortIf(f.i.name), 23)}${pad(f.nbrs.length, 7)}${pad('0/0', 13)}${pad('0/0', 13)}${pad(40, 7)}${pad('0/0', 14)}${pad(50, 13)}0`);
  }
  return out.join('\n');
}

export function vrfRibHeader(name) {
  return `\nRouting Table: ${name}`;
}

export { ribFor, vrfOf };
