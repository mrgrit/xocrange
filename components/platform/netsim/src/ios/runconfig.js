// Renders a device's configuration as IOS-style running-config text.
import { fmtIPv4, prefixToMask, fmtIPv6 } from '../util/ip.js';
import { fmtAclEntry } from '../engine/acl.js';
import { encodeType7 } from './secrets.js';
import * as RR from './runconfig-routing.js';
import { l2secGlobalLines, l2secIfaceLines } from './runconfig-l2sec.js'; // [l2sec]
import { ifLines6, routerLines6, staticLines6, aclLines6 } from './runconfig6.js';
import { tsLines, mgmtBlocks, mgmtIfLines, mgmtLineLines } from './runconfig-mgmt.js'; // mgmt plane
import { poolVoiceLines, voiceGlobalLines, voiceIfLines, voiceBlocks } from './runconfig-voice.js'; // [voip]
import { cryptoGlobalLines, tunnelCryptoLines, ifaceCryptoLines } from './runconfig-crypto.js'; // [ipsec]
import { opsRunBlocks } from './runconfig-ops.js'; // [ops]
import { zpfGlobalLines, zpfIfaceLines } from './runconfig-zpf.js'; // [zpf]
import { poolOptionLines } from '../wireless/ios.js'; // [wifi]
import { asaRunningConfig } from '../asa/show.js'; // [asa]

const ip = fmtIPv4;
const mask = (len) => fmtIPv4(prefixToMask(len));

export function areaStr(a) {
  return typeof a === 'number' && a > 4294967295 ? String(a) : String(a);
}

export function vlistStr(set) {
  const v = [...set].sort((a, b) => a - b);
  const out = [];
  for (let i = 0; i < v.length;) {
    let j = i;
    while (j + 1 < v.length && v[j + 1] === v[j] + 1) j++;
    out.push(j > i + 1 ? `${v[i]}-${v[j]}` : j === i + 1 ? `${v[i]},${v[j]}` : `${v[i]}`);
    i = j + 1;
  }
  return out.join(',');
}

function pw(cfg, p, type7ok = true) {
  if (!p) return '';
  if (p.hash) return `5 ${p.hash}`;
  if (cfg.passwordEncryption && type7ok) return `7 ${encodeType7(p.plain)}`;
  return p.plain;
}

function sortIfaces(list) {
  const order = (n) => {
    const t = ['FastEthernet', 'GigabitEthernet', 'TenGigabitEthernet', 'Serial', 'Port-channel', 'Loopback', 'Tunnel', 'Vlan'];
    const k = t.findIndex((x) => n.startsWith(x));
    return k < 0 ? 99 : k;
  };
  const nums = (n) => (n.match(/\d+/g) || []).map(Number);
  return list.sort((a, b) => {
    const pa = a.name.startsWith('Port-channel') ? -1 : order(a.name);
    const pb = b.name.startsWith('Port-channel') ? -1 : order(b.name);
    if (pa !== pb) return pa - pb;
    const x = nums(a.name), y = nums(b.name);
    for (let k = 0; k < Math.max(x.length, y.length); k++) if ((x[k] ?? -1) !== (y[k] ?? -1)) return (x[k] ?? -1) - (y[k] ?? -1);
    return 0;
  });
}

export function renderInterface(d, i) {
  const L = [`interface ${i.name}`, ...RR.ifaceHead(d, i)];
  const sw = d.type === 'switch' || d.type === 'l3switch';
  if (i.description) L.push(` description ${i.description}`);
  if (i.dot1q) L.push(` encapsulation dot1Q ${i.dot1q.vlan}${i.dot1q.native ? ' native' : ''}`);
  if (i.kind === 'serial' && i.encapsulation === 'ppp') L.push(' encapsulation ppp');
  if (i.ppp?.auth) L.push(` ppp authentication ${i.ppp.auth}`);
  if (i.ppp?.papUser) L.push(` ppp pap sent-username ${i.ppp.papUser.user} password 0 ${i.ppp.papUser.password}`);
  if (sw && i.kind === 'eth' && !i.switchport && d.type === 'l3switch') L.push(' no switchport');
  if (i.kind === 'po' && d.type === 'l3switch' && i.switchport === false) L.push(' no switchport');
  if (i.switchport || (i.kind === 'po' && sw && i.switchport !== false)) {
    if (d.type === 'l3switch' && i.trunkEncap === 'dot1q') L.push(' switchport trunk encapsulation dot1q');
    if (i.nativeVlan !== 1) L.push(` switchport trunk native vlan ${i.nativeVlan}`);
    if (i.allowed) L.push(` switchport trunk allowed vlan ${i.allowed.size ? vlistStr(i.allowed) : 'none'}`);
    if (i.accessVlan !== 1) L.push(` switchport access vlan ${i.accessVlan}`);
    if (i.voiceVlan) L.push(` switchport voice vlan ${i.voiceVlan}`);
    if (i.mode && i.mode !== 'dynamic auto') L.push(` switchport mode ${i.mode}`);
    if (i.nonegotiate) L.push(' switchport nonegotiate');
    const ps = i.portSecurity;
    if (ps) {
      if (ps.enabled) L.push(' switchport port-security');
      if (ps.max && ps.max !== 1) L.push(` switchport port-security maximum ${ps.max}`);
      if (ps.violation && ps.violation !== 'shutdown') L.push(` switchport port-security violation ${ps.violation}`);
      if (ps.sticky) L.push(' switchport port-security mac-address sticky');
      for (const m of ps.macs || []) L.push(` switchport port-security mac-address ${m.sticky ? 'sticky ' : ''}${m.mac.toUpperCase()}`);
    }
  }
  if (i.channel) L.push(` channel-group ${i.channel.group} mode ${i.channel.mode}`);
  if (i.kind !== 'eth' || !i.switchport) {
    if (i.ip) L.push(` ip address ${ip(i.ip.addr)} ${mask(i.ip.prefix)}`);
    for (const s of i.secondary) L.push(` ip address ${ip(s.addr)} ${mask(s.prefix)} secondary`);
    if (i.dhcpClient) L.push(' ip address dhcp');
    if (!i.ip && !i.dhcpClient && (d.type === 'router' || i.kind === 'svi' || (d.type === 'l3switch' && !i.switchport)) && i.kind !== 'tunnel') L.push(' no ip address');
  }
  for (const h of i.helpers) L.push(` ip helper-address ${ip(h)}`);
  if (i.aclIn != null) L.push(` ip access-group ${i.aclIn} in`);
  if (i.aclOut != null) L.push(` ip access-group ${i.aclOut} out`);
  if (i.nat) L.push(` ip nat ${i.nat}`);
  L.push(...zpfIfaceLines(i)); // [zpf] zone-member security
  if (i.mtu) L.push(` ip mtu ${i.mtu}`);
  const o = i.ospf;
  if (o.pid != null) L.push(` ip ospf ${o.pid} area ${o.area}`);
  if (o.network) L.push(` ip ospf network ${o.network}`);
  if (o.cost != null) L.push(` ip ospf cost ${o.cost}`);
  if (o.priority !== 1) L.push(` ip ospf priority ${o.priority}`);
  if (o.hello != null) L.push(` ip ospf hello-interval ${o.hello}`);
  if (o.dead != null) L.push(` ip ospf dead-interval ${o.dead}`);
  if (o.auth) L.push(` ip ospf authentication${o.auth === 'md5' ? ' message-digest' : o.auth === 'null' ? ' null' : ''}`);
  if (o.key) L.push(` ip ospf authentication-key ${o.key}`);
  for (const [k, v] of Object.entries(o.md5 || {})) L.push(` ip ospf message-digest-key ${k} md5 ${v}`);
  for (const [as, a] of Object.entries(i.eigrp?.auth || {})) {
    if (a.mode) L.push(` ip authentication mode eigrp ${as} md5`);
    if (a.keychain) L.push(` ip authentication key-chain eigrp ${as} ${a.keychain}`);
  }
  for (const s of i.summaries || []) L.push(` ip summary-address eigrp ${s.as} ${ip(s.net)} ${mask(s.len)}`);
  L.push(...ifLines6(i));
  if (i.standbyVersion === 2) L.push(' standby version 2');
  for (const [g, s] of Object.entries(i.standby)) {
    const gp = Number(g) === 0 ? '' : `${g} `;
    if (s.ip != null) L.push(` standby ${gp}ip ${ip(s.ip)}`);
    if (s.timers) L.push(` standby ${gp}timers ${s.timers.text ?? `${s.timers.hello} ${s.timers.hold}`}`);
    if (s.priority != null && s.priority !== 100) L.push(` standby ${gp}priority ${s.priority}`);
    if (s.preempt) L.push(` standby ${gp}preempt`);
    if (s.auth) L.push(` standby ${gp}authentication ${s.auth}`);
    if (s.name) L.push(` standby ${gp}name ${s.name}`);
    for (const t of s.track || []) if (t.if) L.push(` standby ${gp}track ${t.if}${t.dec != null ? (t.kw ? ' decrement ' : ' ') + t.dec : ''}`); // object tracks: runconfig-routing.js
  }
  if (i.tunnel) {
    if (i.tunnel.source) L.push(` tunnel source ${i.tunnel.source}`);
    else if (i.tunnel.sourceIp != null) L.push(` tunnel source ${ip(i.tunnel.sourceIp)}`);
    if (i.tunnel.destination != null) L.push(` tunnel destination ${ip(i.tunnel.destination)}`);
  }
  L.push(...tunnelCryptoLines(i)); // [ipsec] tunnel mode ipsec ipv4, tunnel protection
  if (i.bandwidth) L.push(` bandwidth ${i.bandwidth}`);
  if (i.delay != null) L.push(` delay ${i.delay}`);
  if (i.clockRate) L.push(` clock rate ${i.clockRate}`);
  const st = i.stp;
  if (st.portfast === true) L.push(' spanning-tree portfast');
  if (st.portfast === 'trunk') L.push(' spanning-tree portfast trunk');
  if (st.portfast === 'disable') L.push(' spanning-tree portfast disable');
  if (st.bpduguard === true) L.push(' spanning-tree bpduguard enable');
  if (st.bpduguard === false) L.push(' spanning-tree bpduguard disable');
  if (st.guard === 'root') L.push(' spanning-tree guard root'); // [threat]
  if (st.cost != null) L.push(` spanning-tree cost ${st.cost}`);
  if (st.priority !== 128) L.push(` spanning-tree port-priority ${st.priority}`);
  for (const [v, c] of Object.entries(st.vlanCost || {})) L.push(` spanning-tree vlan ${v} cost ${c}`);
  for (const [v, p] of Object.entries(st.vlanPrio || {})) L.push(` spanning-tree vlan ${v} port-priority ${p}`);
  if (i.speed !== 'auto') L.push(` speed ${i.speed}`);
  if (i.duplex !== 'auto') L.push(` duplex ${i.duplex}`);
  if (i.cdp === false) L.push(' no cdp enable');
  L.push(...mgmtIfLines(i)); // mgmt plane: lldp, proxy-arp, service-policy
  L.push(...voiceIfLines(i)); // [voip] mls qos trust, power inline
  for (const u of i.unknown || []) L.push(` ${u}`);
  L.push(...RR.ifaceTail(d, i));
  L.push(...l2secIfaceLines(d, i)); // [l2sec]
  L.push(...ifaceCryptoLines(i)); // [ipsec] crypto map
  if (i.shutdown) L.push(' shutdown');
  return L;
}

export function runningConfig(net, d) {
  if (d.type === 'asa') return asaRunningConfig(net, d); // [asa]
  const c = d.cfg;
  const MB = mgmtBlocks(d); // mgmt plane blocks (runconfig-mgmt.js)
  const L = ['!', 'version 15.4', ...tsLines(c)];
  L.push(c.passwordEncryption ? 'service password-encryption' : 'no service password-encryption', '!');
  L.push(`hostname ${c.hostname}`, '!');
  const OB = opsRunBlocks(d); L.push(...OB.top); // [ops] boot system, config-register, ip tftp/ftp
  L.push(...RR.vrfBlocks(d));
  if (MB.top.length) L.push(...MB.top, '!');
  if (c.enableSecret) L.push(`enable secret 5 ${c.enableSecret.hash}`);
  if (c.enablePassword) L.push(`enable password ${pw(c, c.enablePassword)}`);
  if (c.enableSecret || c.enablePassword) L.push('!');
  L.push(...MB.aaa);
  for (const [a, b] of c.dhcp.excluded) L.push(`ip dhcp excluded-address ${ip(a)}${b != null && b !== a ? ' ' + ip(b) : ''}`);
  if (c.dhcp.excluded.length) L.push('!');
  for (const [name, p] of Object.entries(c.dhcp.pools)) {
    L.push(`ip dhcp pool ${name}`);
    if (p.network != null) L.push(` network ${ip(p.network)} ${mask(p.prefix)}`);
    if (p.defaultRouter?.length) L.push(` default-router ${p.defaultRouter.map(ip).join(' ')}`);
    L.push(...poolVoiceLines(p)); // [voip] option 150 ip
    if (p.dns?.length) L.push(` dns-server ${p.dns.map(ip).join(' ')}`);
    if (p.domain) L.push(` domain-name ${p.domain}`);
    if (p.lease) L.push(` lease ${p.lease}`);
    L.push(...poolOptionLines(p)); // [wifi]
    L.push('!');
  }
  if (!c.dhcp.service) L.push('no service dhcp', '!');
  if (d.type === 'l3switch' && c.ipRouting) L.push('ip routing', '!');
  if (d.type === 'router' && !c.ipRouting) L.push('no ip routing', '!');
  if (c.ipv6Routing) L.push('ipv6 unicast-routing', '!');
  for (const [name, u] of Object.entries(c.users)) {
    L.push(`username ${name}${u.privilege != null ? ` privilege ${u.privilege}` : ''} ${u.secret ? 'secret' : 'password'} ${u.secret ? `5 ${u.hash}` : pw(c, { plain: u.password })}`);
  }
  if (Object.keys(c.users).length) L.push('!');
  for (const [name, kc] of Object.entries(c.keychains)) {
    L.push(`key chain ${name}`);
    for (const [k, v] of Object.entries(kc.keys)) { L.push(` key ${k}`); if (v.string) L.push(`  key-string ${v.string}`); }
    L.push('!');
  }
  if (c.domainName) L.push(`ip domain-name ${c.domainName}`);
  if (!c.domainLookup) L.push('no ip domain-lookup');
  for (const n of c.nameServers) L.push(`ip name-server ${ip(n)}`);
  for (const [h, a] of Object.entries(c.hosts)) L.push(`ip host ${h} ${ip(a)}`);
  if (c.sshVersion) L.push(`ip ssh version ${c.sshVersion}`);
  if (c.sshTimeout) L.push(`ip ssh time-out ${c.sshTimeout}`);
  if (c.sshRetries) L.push(`ip ssh authentication-retries ${c.sshRetries}`);
  L.push('!');
  if (d.type === 'switch' || d.type === 'l3switch') {
    if (c.vtp.mode !== 'server' || c.vtp.domain) {
      // VTP lives in vlan.dat; IOS shows it only in transparent mode
      if (c.vtp.mode === 'transparent') { L.push('vtp mode transparent'); if (c.vtp.domain) L.push(`vtp domain ${c.vtp.domain}`); }
    }
    L.push(`spanning-tree mode ${c.stp.mode}`);
    if (c.stp.portfastDefault) L.push('spanning-tree portfast default');
    if (c.stp.bpduguardDefault) L.push('spanning-tree portfast bpduguard default');
    for (const [v, p] of Object.entries(c.stp.priority)) L.push(`spanning-tree vlan ${v} priority ${p}`);
    for (const v of c.stp.disabled) L.push(`no spanning-tree vlan ${v}`);
    L.push('!');
    if (c.vtp.mode === 'transparent') {
      for (const [id, v] of c.vlans) if (id > 1 && id < 1002) { L.push(`vlan ${id}`); if (v.name && v.name !== defaultVlanName(id)) L.push(` name ${v.name}`); L.push('!'); }
    }
  }
  L.push(...l2secGlobalLines(d)); // [l2sec] snooping, DAI, MST region, errdisable recovery
  L.push(...MB.preIf);
  L.push(...voiceGlobalLines(d)); // [voip] mls qos, tftp-server
  L.push(...zpfGlobalLines(d)); // [zpf] class-map/policy-map type inspect, zones, zone-pairs
  L.push(...cryptoGlobalLines(d)); // [ipsec] license boot, isakmp, transform-sets, profiles, crypto maps
  for (const i of sortIfaces([...c.interfaces.values()])) {
    L.push(...renderInterface(d, i), '!');
  }
  for (const [pid, p] of Object.entries(c.ospf)) {
    L.push(`router ospf ${pid}${p.vrf ? ' vrf ' + p.vrf : ''}`);
    if (p.routerId != null) L.push(` router-id ${ip(p.routerId)}`);
    L.push(' log-adjacency-changes');
    if (p.refBw) L.push(` auto-cost reference-bandwidth ${p.refBw}`);
    for (const [a, ar] of Object.entries(p.areas || {})) {
      if (ar.auth) L.push(` area ${a} authentication${ar.auth === 'md5' ? ' message-digest' : ''}`);
      if (ar.stub) L.push(` area ${a} stub${ar.noSummary ? ' no-summary' : ''}`);
      if (ar.nssa) L.push(` area ${a} nssa${ar.noSummary ? ' no-summary' : ''}${ar.nssaDefault ? ' default-information-originate' : ''}`);
      for (const v of ar.virtualLinks || []) L.push(` area ${a} virtual-link ${ip(v)}`);
      if (ar.defaultCost != null) L.push(` area ${a} default-cost ${ar.defaultCost}`);
      for (const r of ar.ranges || []) L.push(` area ${a} range ${ip(r.net)} ${mask(r.len)}${r.notAdvertise ? ' not-advertise' : ''}`);
    }
    for (const r of p.redistribute || []) L.push(RR.redistLine(r, 'ospf'));
    if (p.passiveDefault) { L.push(' passive-interface default'); for (const x of p.noPassive) L.push(` no passive-interface ${x}`); }
    else for (const x of p.passive) L.push(` passive-interface ${x}`);
    for (const n of p.networks) L.push(` network ${ip(n.ip)} ${ip(n.wc)} area ${n.areaStr ?? n.area}`);
    if (p.defaultOriginate) L.push(` default-information originate${p.defaultOriginate.always ? ' always' : ''}${p.defaultOriginate.metric != null ? ` metric ${p.defaultOriginate.metric}` : ''}${p.defaultOriginate.metricType ? ` metric-type ${p.defaultOriginate.metricType}` : ''}${p.defaultOriginate.routeMap ? ` route-map ${p.defaultOriginate.routeMap}` : ''}`);
    L.push(...RR.igpExtras('ospf', p));
    if (p.distance) L.push(` distance ${p.distance}`);
    if (p.shutdown) L.push(' shutdown');
    L.push('!');
  }
  for (const [as, e] of Object.entries(c.eigrp)) {
    if (e.named) continue;
    L.push(`router eigrp ${as}`);
    if (e.routerId != null) L.push(` eigrp router-id ${ip(e.routerId)}`);
    for (const r of e.redistribute || []) L.push(RR.redistLine(r, 'eigrp'));
    if (e.passiveDefault) { L.push(' passive-interface default'); for (const x of e.noPassive) L.push(` no passive-interface ${x}`); }
    else for (const x of e.passive) L.push(` passive-interface ${x}`);
    for (const n of e.networks) L.push(` network ${ip(n.ip)}${n.wc != null ? ' ' + ip(n.wc) : ''}`);
    if (e.defaultMetric) L.push(` default-metric ${e.defaultMetric.bw} ${e.defaultMetric.delay} ${e.defaultMetric.rel} ${e.defaultMetric.load} ${e.defaultMetric.mtu}`);
    if (e.variance) L.push(` variance ${e.variance}`);
    L.push(...RR.igpExtras('eigrp', e));
    L.push(e.autoSummary ? ' auto-summary' : ' no auto-summary');
    L.push('!');
  }
  L.push(...RR.eigrpNamedBlocks(d));
  if (c.rip) {
    const r = c.rip;
    L.push('router rip');
    if (r.version) L.push(` version ${r.version}`);
    for (const x of r.redistribute || []) L.push(RR.redistLine(x, 'rip'));
    if (r.passiveDefault) { L.push(' passive-interface default'); for (const x of r.noPassive) L.push(` no passive-interface ${x}`); }
    else for (const x of r.passive) L.push(` passive-interface ${x}`);
    for (const n of r.networks) L.push(` network ${ip(n)}`);
    if (r.defaultOriginate) L.push(' default-information originate');
    if (r.defaultMetric != null) L.push(` default-metric ${r.defaultMetric}`);
    L.push(...RR.igpExtras('rip', r));
    if (!r.autoSummary) L.push(' no auto-summary');
    L.push('!');
  }
  if (c.bgp) {
    const b = c.bgp;
    L.push(`router bgp ${b.asn}`);
    if (b.routerId != null) L.push(` bgp router-id ${ip(b.routerId)}`);
    L.push(' bgp log-neighbor-changes');
    L.push(...RR.bgpExtras(b));
    for (const [nip, n] of Object.entries(b.neighbors)) {
      const a = ip(Number(nip));
      L.push(` neighbor ${a} remote-as ${n.remoteAs}`);
      if (n.description) L.push(` neighbor ${a} description ${n.description}`);
      if (n.updateSource) L.push(` neighbor ${a} update-source ${n.updateSource}`);
      if (n.multihop) L.push(` neighbor ${a} ebgp-multihop ${n.multihop}`);
      if (n.nextHopSelf) L.push(` neighbor ${a} next-hop-self`);
      if (n.shutdown) L.push(` neighbor ${a} shutdown`);
      L.push(...RR.bgpNeighborExtras(a, n, c));
    }
    for (const nw of b.networks) L.push(` network ${ip(nw.net)}${nw.explicitMask ? ` mask ${mask(nw.len)}` : ''}`);
    for (const r of b.redistribute || []) L.push(RR.redistLine(r, 'bgp'));
    L.push(...RR.bgpTail(b));
    L.push('!');
  }
  L.push(...routerLines6(c));
  for (const r of c.nat.rules.filter((x) => x.kind === 'list')) void r;
  for (const [name, p] of Object.entries(c.nat.pools)) L.push(`ip nat pool ${name} ${ip(p.start)} ${ip(p.end)} netmask ${mask(p.prefix)}`);
  for (const r of c.nat.rules) {
    if (r.kind === 'list') L.push(`ip nat inside source list ${r.acl} ${r.iface ? `interface ${r.iface}` : `pool ${r.pool}`}${r.overload ? ' overload' : ''}`);
    else if (r.proto) L.push(`ip nat inside source static ${r.proto} ${ip(r.local)} ${r.localPort} ${r.globalIf ? `interface ${r.globalIf}` : ip(r.global)} ${r.globalPort}`);
    else L.push(`ip nat inside source static ${ip(r.local)} ${ip(r.global)}`);
  }
  if (d.type === 'router' || d.type === 'l3switch') L.push('ip classless');
  if (c.defaultGateway != null) L.push(`ip default-gateway ${ip(c.defaultGateway)}`);
  for (const s of c.static) L.push(RR.staticLine(s));
  L.push(...staticLines6(c));
  L.push('!');
  const names = Object.keys(c.acls);
  for (const n of names.filter((x) => !/^\d+$/.test(x))) {
    const a = c.acls[n];
    L.push(`ip access-list ${a.type} ${n}`);
    for (const e of a.entries) L.push(` ${fmtAclEntry(a.type, e)}`);
  }
  for (const n of names.filter((x) => /^\d+$/.test(x)).sort((a, b) => a - b)) {
    const a = c.acls[n];
    for (const e of a.entries) L.push(`access-list ${n} ${fmtAclEntry(a.type, { ...e, numberedStyle: true })}`);
  }
  L.push('!', ...RR.policyBlocks(d), ...RR.slaTrackBlocks(d));
  L.push(...aclLines6(c));
  L.push('!');
  if (MB.post.length) L.push(...MB.post, '!');
  L.push(...voiceBlocks(d)); // [voip] dial-peer, telephony-service, ephone-dn, ephone
  L.push(...OB.post); // [ops]
  for (const u of c.unknown) L.push(u);
  if (c.unknown.length) L.push('!');
  if (c.banner != null) L.push(`banner motd ^C${c.banner}^C`, '!');
  const con = c.lines.con;
  L.push('line con 0');
  if (con.execTimeout) L.push(` exec-timeout ${con.execTimeout}`);
  if (con.password) L.push(` password ${pw(c, con.password)}`);
  if (con.loggingSync) L.push(' logging synchronous');
  if (con.login === 'line') L.push(' login');
  if (con.login === 'local') L.push(' login local');
  L.push(...mgmtLineLines(con));
  L.push('!', 'line aux 0', '!');
  const vtyLines = (from, to) => {
    const l = c.lines.vty[from];
    const out = [`line vty ${from} ${to}`];
    if (l.accessClass != null) out.push(` access-class ${l.accessClass} in`);
    if (l.accessClassOut != null) out.push(` access-class ${l.accessClassOut} out`); // [labs-a]
    if (l.execTimeout) out.push(` exec-timeout ${l.execTimeout}`);
    if (l.password) out.push(` password ${pw(c, l.password)}`);
    if (l.loggingSync) out.push(' logging synchronous');
    if (l.login === 'line') out.push(' login');
    if (l.login === 'local') out.push(' login local');
    if (l.transport) out.push(` transport input ${l.transport}`);
    out.push(...mgmtLineLines(l));
    return out;
  };
  // group consecutive identical vty lines inside the usual 0-4 / 5-15 blocks
  for (const [a, b] of [[0, 4], [5, 15]]) {
    let s = a;
    for (let k = a + 1; k <= b + 1; k++) {
      if (k > b || JSON.stringify(c.lines.vty[k]) !== JSON.stringify(c.lines.vty[s])) {
        L.push(...vtyLines(s, k - 1));
        s = k;
      }
    }
  }
  L.push('!', ...MB.tail, '!', '!', 'end');
  // collapse runs of "!"
  const out = [];
  for (const x of L) if (!(x === '!' && out[out.length - 1] === '!')) out.push(x);
  return out.join('\n');
}

export function defaultVlanName(id) {
  return `VLAN${String(id).padStart(4, '0')}`;
}
