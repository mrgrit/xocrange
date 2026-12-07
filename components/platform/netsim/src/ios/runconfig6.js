// IPv6 parts of the running-config (interface lines, routing processes,
// static routes, access lists). Called from runconfig.js.
import { fmtIPv4, fmtIPv6 } from '../util/ip.js';
import { fmtAcl6Entry } from '../engine/acl6.js';

export function ifLines6(i) {
  const L = [];
  for (const a of i.ipv6 || []) L.push(` ipv6 address ${a.linkLocal ? fmtIPv6(a.addr) + ' link-local' : `${fmtIPv6(a.cfgAddr ?? a.addr)}/${a.len}${a.eui64 ? ' eui-64' : ''}`}`);
  if (i.ipv6Autoconfig) L.push(` ipv6 address autoconfig${i.ipv6AutoconfigDefault ? ' default' : ''}`);
  if (i.ipv6Enabled) L.push(' ipv6 enable');
  if (i.ipv6RaSuppress) L.push(` ipv6 nd ra suppress${i.ipv6RaSuppress === 'all' ? ' all' : ''}`);
  if (i.ipv6TrafficIn) L.push(` ipv6 traffic-filter ${i.ipv6TrafficIn} in`);
  if (i.ipv6TrafficOut) L.push(` ipv6 traffic-filter ${i.ipv6TrafficOut} out`);
  if (i.eigrp6 != null) L.push(` ipv6 eigrp ${i.eigrp6}`);
  if (i.ospfv3) L.push(` ipv6 ospf ${i.ospfv3.pid} area ${i.ospfv3.areaStr ?? i.ospfv3.area}`);
  const o = i.ospf6 || {};
  if (o.network) L.push(` ipv6 ospf network ${o.network}`);
  if (o.cost != null) L.push(` ipv6 ospf cost ${o.cost}`);
  if (o.priority != null) L.push(` ipv6 ospf priority ${o.priority}`);
  if (o.hello != null) L.push(` ipv6 ospf hello-interval ${o.hello}`);
  if (o.dead != null) L.push(` ipv6 ospf dead-interval ${o.dead}`);
  return L;
}

function passiveLines(p) {
  const L = [];
  if (p.passiveDefault) { L.push(' passive-interface default'); for (const x of p.noPassive || []) L.push(` no passive-interface ${x}`); }
  else for (const x of p.passive || []) L.push(` passive-interface ${x}`);
  return L;
}

export function routerLines6(c) {
  const L = [];
  for (const [pid, p] of Object.entries(c.ospfv3 || {})) {
    L.push(`ipv6 router ospf ${pid}`);
    if (p.routerId != null) L.push(` router-id ${fmtIPv4(p.routerId)}`);
    L.push(' log-adjacency-changes');
    L.push(...passiveLines(p));
    const d = p.defaultOriginate;
    if (d) L.push(` default-information originate${d.always ? ' always' : ''}${d.metric != null ? ` metric ${d.metric}` : ''}${d.metricType ? ` metric-type ${d.metricType}` : ''}`);
    for (const r of p.redistribute || []) L.push(` redistribute ${r.source}${r.metric != null ? ` metric ${r.metric}` : ''}${r.metricType ? ` metric-type ${r.metricType}` : ''}`);
    if (p.distance) L.push(` distance ${p.distance}`);
    if (p.shutdown) L.push(' shutdown');
    L.push('!');
  }
  for (const [as, p] of Object.entries(c.eigrp6 || {})) {
    L.push(`ipv6 router eigrp ${as}`);
    if (p.routerId != null) L.push(` eigrp router-id ${fmtIPv4(p.routerId)}`);
    L.push(...passiveLines(p));
    if (p.shutdown) L.push(' shutdown');
    L.push('!');
  }
  return L;
}

export function staticLines6(c) {
  return (c.static6 || []).map((s) => `ipv6 route ${fmtIPv6(s.net)}/${s.len} ${[s.ifname, s.nh != null ? fmtIPv6(s.nh) : null, s.ad != null && s.ad !== 1 ? String(s.ad) : null].filter(Boolean).join(' ')}`);
}

export function aclLines6(c) {
  const L = [];
  for (const [n, a] of Object.entries(c.acls6 || {})) {
    L.push(`ipv6 access-list ${n}`);
    a.entries.forEach((e, k) => {
      if (e.text != null && !e.action && e.remark == null) { L.push(` ${e.text}`); return; }
      const seq = e.remark == null && e.seq != null && e.seq !== (k + 1) * 10 ? `sequence ${e.seq} ` : '';
      L.push(` ${seq}${fmtAcl6Entry(e)}`);
    });
  }
  return L;
}
