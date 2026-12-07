// Running-config lines for the Layer-2 security and MST commands (see config-l2sec.js).
// Kept apart from runconfig.js, which only calls the two functions below.
import { fmtIPv4 } from '../util/ip.js';

const ip = fmtIPv4;

function vlist(vs) {
  const v = [...vs].sort((a, b) => a - b);
  const out = [];
  for (let i = 0; i < v.length;) {
    let j = i;
    while (j + 1 < v.length && v[j + 1] === v[j] + 1) j++;
    out.push(j > i + 1 ? `${v[i]}-${v[j]}` : j === i + 1 ? `${v[i]},${v[j]}` : `${v[i]}`);
    i = j + 1;
  }
  return out.join(',');
}

export function l2secGlobalLines(d) {
  const s = d.cfg.l2sec;
  if (!s) return [];
  const L = [];
  if (s.relayTrustAll) L.push('ip dhcp relay information trust-all');
  if (s.snoopVlans.size) L.push(`ip dhcp snooping vlan ${vlist(s.snoopVlans)}`);
  if (!s.option82) L.push('no ip dhcp snooping information option');
  if (s.snooping) L.push('ip dhcp snooping');
  for (const b of s.staticBindings) L.push(`ip source binding ${b.mac} vlan ${b.vlan} ${ip(b.ip)} interface ${b.port}`);
  if (s.daiVlans.size) L.push(`ip arp inspection vlan ${vlist(s.daiVlans)}`);
  if (s.daiValidate.size) L.push(`ip arp inspection validate ${['src-mac', 'dst-mac', 'ip'].filter((k) => s.daiValidate.has(k)).join(' ')}`);
  // group VLANs that share the same filter
  const filters = new Map();
  for (const [v, f] of Object.entries(s.daiFilters)) {
    const k = `${f.acl}\u0000${f.static ? 1 : 0}`;
    if (!filters.has(k)) filters.set(k, { f, vs: [] });
    filters.get(k).vs.push(Number(v));
  }
  for (const { f, vs } of filters.values()) L.push(`ip arp inspection filter ${f.acl} vlan ${vlist(vs)}${f.static ? ' static' : ''}`);
  for (const c of s.errRecovery.causes) L.push(`errdisable recovery cause ${c}`);
  if (s.errRecovery.interval !== 300) L.push(`errdisable recovery interval ${s.errRecovery.interval}`);
  if (L.length) L.push('!');
  const m = s.mst;
  if (m.name || m.revision || m.map.size) {
    L.push('spanning-tree mst configuration');
    if (m.name) L.push(` name ${m.name}`);
    if (m.revision) L.push(` revision ${m.revision}`);
    const byInst = new Map();
    for (const [v, k] of m.map) { if (!byInst.has(k)) byInst.set(k, []); byInst.get(k).push(v); }
    for (const [k, vs] of [...byInst].sort((a, b) => a[0] - b[0])) L.push(` instance ${k} vlan ${vlist(vs)}`);
    L.push('!');
  }
  const pr = Object.entries(m.prio).sort((a, b) => a[0] - b[0]);
  for (const [k, p] of pr) L.push(`spanning-tree mst ${k} priority ${p}`);
  if (pr.length) L.push('!');
  for (const [name, a] of Object.entries(s.arpAcls)) {
    L.push(`arp access-list ${name}`);
    for (const e of a.entries) L.push(` ${e.action} ip ${e.ip == null ? 'any' : `host ${ip(e.ip)}`} mac ${e.mac == null ? 'any' : `host ${e.mac}`}${e.log ? ' log' : ''}`);
    L.push('!');
  }
  return L;
}

export function l2secIfaceLines(d, i) {
  const x = i.l2sec;
  if (!x) return [];
  const L = [];
  if (x.protected) L.push(' switchport protected');
  for (const k of ['broadcast', 'multicast', 'unicast']) {
    const st = x.storm[k];
    if (st) L.push(` storm-control ${k} level ${st.hi}${st.lo != null ? ' ' + st.lo : ''}`);
  }
  if (x.stormAction) L.push(` storm-control action ${x.stormAction}`);
  for (const [k, c] of Object.entries(x.mstCost)) L.push(` spanning-tree mst ${k} cost ${c}`);
  for (const [k, p] of Object.entries(x.mstPrio)) L.push(` spanning-tree mst ${k} port-priority ${p}`);
  if (x.daiTrust) L.push(' ip arp inspection trust');
  if (x.daiRate != null) L.push(` ip arp inspection limit rate ${x.daiRate}`);
  if (x.snoopTrust) L.push(' ip dhcp snooping trust');
  if (x.snoopRate != null) L.push(` ip dhcp snooping limit rate ${x.snoopRate}`);
  if (x.verifySource) L.push(` ip verify source${x.verifySource === 'ip-mac' ? ' port-security' : ''}`);
  if (x.relayTrusted) L.push(' ip dhcp relay information trusted');
  return L;
}
