// running-config lines for VRF, policy, FHRP, tracking and routing extras.
import { fmtIPv4, prefixToMask } from '../util/ip.js';
import { setLines } from './show-routing.js';
import { encodeType7 } from './secrets.js';

const ip = fmtIPv4;
const mask = (l) => fmtIPv4(prefixToMask(l));

export function vrfBlocks(d) {
  const L = [];
  for (const [n, v] of Object.entries(d.cfg.vrfs || {})) {
    if (v.style === 'def') {
      L.push(`vrf definition ${n}`);
      if (v.desc) L.push(` description ${v.desc}`);
      if (v.rd) L.push(` rd ${v.rd}`);
      if (v.af4) { L.push(' !', ' address-family ipv4'); for (const r of v.rt || []) L.push(`  route-target ${r}`); L.push(' exit-address-family'); }
    } else {
      L.push(`ip vrf ${n}`);
      if (v.desc) L.push(` description ${v.desc}`);
      if (v.rd) L.push(` rd ${v.rd}`);
      for (const r of v.rt || []) L.push(` route-target ${r}`);
    }
    L.push('!');
  }
  return L;
}

// lines that IOS prints near the top of an interface block
export function ifaceHead(d, i) {
  if (!i.vrf) return [];
  const style = d.cfg.vrfs?.[i.vrf]?.style;
  return [style === 'def' ? ` vrf forwarding ${i.vrf}` : ` ip vrf forwarding ${i.vrf}`];
}

export function ifaceTail(d, i) {
  const L = [];
  if (i.policy) L.push(` ip policy route-map ${i.policy}`);
  if (i.ripOffset) L.push(` ip rip offset ${i.ripOffset}`);
  for (const [g, s] of Object.entries(i.standby || {})) {
    const gp = Number(g) === 0 ? '' : `${g} `;
    for (const t of s.track || []) if (t.obj != null) L.push(` standby ${gp}track ${t.obj} decrement ${t.dec}`);
  }
  for (const [g, v] of Object.entries(i.vrrp || {})) {
    if (v.desc) L.push(` vrrp ${g} description ${v.desc}`);
    if (v.ip != null) L.push(` vrrp ${g} ip ${ip(v.ip)}`);
    if (v.priority != null) L.push(` vrrp ${g} priority ${v.priority}`);
    if (v.preempt === false) L.push(` no vrrp ${g} preempt`);
    for (const t of v.track || []) L.push(` vrrp ${g} track ${t.obj}${t.dec != null ? ' decrement ' + t.dec : ''}`);
  }
  for (const [g, v] of Object.entries(i.glbp || {})) {
    if (v.ip != null) L.push(` glbp ${g} ip ${ip(v.ip)}`);
    if (v.priority != null) L.push(` glbp ${g} priority ${v.priority}`);
    if (v.preempt) L.push(` glbp ${g} preempt`);
    if (v.lb) L.push(` glbp ${g} load-balancing ${v.lb}`);
    if (v.weight != null) L.push(` glbp ${g} weighting ${v.weight}`);
  }
  return L;
}

const dl = (x) => ` distribute-list ${x.prefix != null ? 'prefix ' + x.prefix : x.acl}`;

export function igpExtras(kind, p) {
  const L = [];
  for (const x of p.distIn || []) L.push(`${dl(x)} in${x.iface ? ' ' + x.iface : ''}`);
  for (const x of p.distOut || []) L.push(`${dl(x)} out${x.iface ? ' ' + x.iface : ''}`);
  if (kind === 'ospf') for (const s of p.summaries || []) L.push(` summary-address ${ip(s.net)} ${mask(s.len)}${s.notAdvertise ? ' not-advertise' : ''}${s.tag != null ? ' tag ' + s.tag : ''}`);
  if (kind === 'eigrp' && p.stub) {
    const f = p.stub;
    const w = f.receiveOnly ? ['receive-only'] : ['connected', 'summary', 'static', 'redistributed'].filter((k) => f[k]);
    L.push(` eigrp stub${w.join(' ') === 'connected summary' ? '' : ' ' + w.join(' ')}`);
  }
  if (kind === 'eigrp' && p.distance != null) L.push(` distance eigrp ${p.distance} ${p.distanceExt}`);
  if (kind === 'rip' && p.distance != null) L.push(` distance ${p.distance}`);
  if (kind === 'ospf' && p.distanceExt != null) L.push(` distance ospf external ${p.distanceExt}`);
  if (p.maxPaths) L.push(` maximum-paths ${p.maxPaths}`);
  return L;
}

export function redistLine(r, kind) {
  let s = ` redistribute ${r.source}${r.pid != null ? ' ' + r.pid : ''}`;
  if (r.metric != null) s += kind === 'eigrp' && typeof r.metric === 'object' ? ` metric ${r.metric.bw} ${r.metric.delay} ${r.metric.rel} ${r.metric.load} ${r.metric.mtu}` : typeof r.metric === 'object' ? '' : ` metric ${r.metric}`;
  if (r.metricType) s += ` metric-type ${r.metricType}`;
  if (r.subnets) s += ' subnets';
  if (r.tag != null) s += ` tag ${r.tag}`;
  if (r.routeMap) s += ` route-map ${r.routeMap}`;
  return s;
}

export function bgpExtras(b) {
  const L = [];
  if (b.defaultLp != null) L.push(` bgp default local-preference ${b.defaultLp}`);
  for (const x of b.extra || []) L.push(` ${x}`);
  return L;
}

export function bgpNeighborExtras(a, n, c = {}) {
  const L = [];
  if (n.password) L.push(` neighbor ${a} password ${c.passwordEncryption ? `7 ${encodeType7(n.password)}` : n.password}`);
  if (n.rrClient) L.push(` neighbor ${a} route-reflector-client`);
  if (n.defaultOriginate) L.push(` neighbor ${a} default-originate`);
  if (n.sendCommunity) L.push(` neighbor ${a} send-community`);
  if (n.softIn) L.push(` neighbor ${a} soft-reconfiguration inbound`);
  if (n.allowasIn) L.push(` neighbor ${a} allowas-in ${n.allowasIn}`);
  if (n.weight != null) L.push(` neighbor ${a} weight ${n.weight}`);
  for (const dir of ['In', 'Out']) {
    if (n[`dist${dir}`]) L.push(` neighbor ${a} distribute-list ${n[`dist${dir}`].acl} ${dir.toLowerCase()}`);
    if (n[`prefix${dir}`]) L.push(` neighbor ${a} prefix-list ${n[`prefix${dir}`]} ${dir.toLowerCase()}`);
    if (n[`routeMap${dir}`]) L.push(` neighbor ${a} route-map ${n[`routeMap${dir}`]} ${dir.toLowerCase()}`);
  }
  return L;
}

export function bgpTail(b) {
  const L = [];
  for (const g of b.aggregates || []) L.push(` aggregate-address ${ip(g.net)} ${mask(g.len)}${g.asSet ? ' as-set' : ''}${g.summaryOnly ? ' summary-only' : ''}`);
  if (b.distance) L.push(` distance bgp ${b.distance.ext} ${b.distance.int} ${b.distance.local}`);
  if (b.maxPaths) L.push(` maximum-paths ${b.maxPaths}`);
  return L;
}

export function eigrpNamedBlocks(d) {
  const by = new Map();
  for (const [as, e] of Object.entries(d.cfg.eigrp)) if (e.named) { if (!by.has(e.named)) by.set(e.named, []); by.get(e.named).push([as, e]); }
  const L = [];
  for (const [name, list] of by) {
    L.push(`router eigrp ${name}`);
    for (const [as, e] of list) {
      L.push(' !', ` address-family ipv4 unicast${e.vrf ? ' vrf ' + e.vrf : ''} autonomous-system ${as}`);
      const ifs = new Set([...Object.keys(e.afIf || {}), ...e.passive, ...(e.passiveDefault ? ['default'] : [])]);
      for (const n of ifs) {
        const x = e.afIf?.[n] || {};
        L.push('  !', `  af-interface ${n}`);
        for (const s of x.summaries || []) L.push(`   summary-address ${ip(s.net)} ${mask(s.len)}`);
        if (x.authMode) L.push('   authentication mode md5');
        if (x.keychain) L.push(`   authentication key-chain ${x.keychain}`);
        if (n === 'default' ? e.passiveDefault : e.passive.has(n)) L.push('   passive-interface');
        if (e.passiveDefault && e.noPassive.has(n)) L.push('   no passive-interface');
        L.push('  exit-af-interface');
      }
      L.push('  !', '  topology base');
      for (const r of e.redistribute || []) L.push(` ${redistLine(r, 'eigrp')}`);
      if (e.variance) L.push(`   variance ${e.variance}`);
      for (const line of igpExtras('eigrp', { ...e, stub: null })) L.push(`  ${line}`);
      L.push('  exit-af-topology');
      for (const n of e.networks) L.push(`  network ${ip(n.ip)}${n.wc != null ? ' ' + ip(n.wc) : ''}`);
      if (e.routerId != null) L.push(`  eigrp router-id ${ip(e.routerId)}`);
      for (const line of igpExtras('eigrp', { stub: e.stub })) L.push(` ${line}`);
      L.push(' exit-address-family');
    }
    L.push('!');
  }
  return L;
}

export function policyBlocks(d) {
  const L = [];
  for (const [n, pl] of Object.entries(d.cfg.prefixLists || {})) {
    if (pl.desc) L.push(`ip prefix-list ${n} description ${pl.desc}`);
    for (const e of pl.entries) L.push(`ip prefix-list ${n} seq ${e.seq} ${e.action} ${ip(e.net)}/${e.len}${e.ge != null ? ' ge ' + e.ge : ''}${e.le != null ? ' le ' + e.le : ''}`);
  }
  if (Object.keys(d.cfg.prefixLists || {}).length) L.push('!');
  for (const [n, rm] of Object.entries(d.cfg.routeMaps || {})) {
    for (const e of rm) {
      L.push(`route-map ${n} ${e.action} ${e.seq}`);
      if (e.desc) L.push(` description ${e.desc}`);
      const m = e.match || {};
      if (m.prefix?.length) L.push(` match ip address prefix-list ${m.prefix.join(' ')}`);
      if (m.acl?.length) L.push(` match ip address ${m.acl.join(' ')}`);
      if (m.tag?.length) L.push(` match tag ${m.tag.join(' ')}`);
      if (m.iface?.length) L.push(` match interface ${m.iface.join(' ')}`);
      if (m.metric != null) L.push(` match metric ${m.metric}`);
      if (m.routeType?.length) L.push(` match route-type ${m.routeType.join(' ')}`);
      if (m.length) L.push(` match length ${m.length[0]} ${m.length[1]}`);
      for (const s of setLines(e.set || {})) L.push(` set ${s}`);
      L.push('!');
    }
  }
  return L;
}

export function slaTrackBlocks(d) {
  const L = [];
  for (const [id, t] of Object.entries(d.cfg.tracks || {})) {
    if (t.type === 'sla') L.push(`track ${id} ip sla ${t.sla} ${t.mode || 'reachability'}`);
    else if (t.type === 'iface') L.push(`track ${id} interface ${t.if} ${t.what === 'ip-routing' ? 'ip routing' : 'line-protocol'}`);
    else L.push(`track ${id} ip route ${ip(t.net)}/${t.len} reachability`);
    if (t.delay) L.push(` delay${t.delay.up != null ? ' up ' + t.delay.up : ''}${t.delay.down != null ? ' down ' + t.delay.down : ''}`);
    L.push('!');
  }
  for (const [id, s] of Object.entries(d.cfg.slas || {})) {
    L.push(`ip sla ${id}`);
    if (s.target != null) {
      L.push(` icmp-echo ${ip(s.target)}${s.srcIf ? ' source-interface ' + s.srcIf : s.srcIp != null ? ' source-ip ' + ip(s.srcIp) : ''}`);
      if (s.vrf) L.push(`  vrf ${s.vrf}`);
      for (const k of ['frequency', 'timeout', 'threshold']) if (s[k] != null) L.push(`  ${k} ${s[k]}`);
    }
    if (s.scheduled) L.push(`ip sla schedule ${id}${s.schedule ? ' ' + s.schedule : ' life forever start-time now'}`);
    L.push('!');
  }
  return L;
}

export function staticLine(s) {
  const via = s.null0 ? 'Null0' : [s.ifname, s.nh != null ? ip(s.nh) : null].filter(Boolean).join(' ');
  return `ip route ${s.vrf ? 'vrf ' + s.vrf + ' ' : ''}${ip(s.net)} ${mask(s.len)} ${via}${s.ad != null && s.ad !== 1 ? ' ' + s.ad : ''}${s.tag != null ? ' tag ' + s.tag : ''}${s.permanent ? ' permanent' : ''}${s.name ? ' name ' + s.name : ''}${s.track != null ? ' track ' + s.track : ''}`;
}
