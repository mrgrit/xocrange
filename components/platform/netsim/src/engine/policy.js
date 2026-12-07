// Routing policy: prefix-lists, route-maps, distribute-list filters, PBR.
import { inSubnet, prefixToMask } from '../util/ip.js';
import { aclMatch, getAcl } from './acl.js';

// ---- prefix-list ----
function plEntryMatches(e, net, len) {
  if (len < e.len) return false;
  if (!inSubnet(net, e.net, e.len)) return false;
  if (e.ge == null && e.le == null) return len === e.len;
  const lo = e.ge ?? e.len;
  const hi = e.le ?? 32;
  return len >= lo && len <= hi;
}

// A missing or empty prefix-list permits everything (IOS behaviour for references to it).
export function prefixListResult(d, name, net, len, count = false) {
  const pl = d.cfg.prefixLists?.[name];
  if (!pl || !pl.entries.length) return 'permit';
  for (const e of pl.entries) {
    if (plEntryMatches(e, net, len)) {
      if (count) e.hits = (e.hits || 0) + 1;
      return e.action;
    }
  }
  return 'deny';
}

// ACL used as a route filter: a standard ACL matches the network address;
// an extended ACL matches source = network and destination = mask.
export function aclRouteResult(d, name, net, len) {
  const acl = getAcl(d, name);
  if (!acl) return 'permit';
  return aclMatch(acl, { src: net, dst: prefixToMask(len), proto: 'ip' }, false);
}

// spec: {acl} | {prefix} | {routeMap}
export function listPermits(d, spec, net, len) {
  if (!spec) return true;
  if (spec.prefix != null) return prefixListResult(d, spec.prefix, net, len) === 'permit';
  if (spec.acl != null) return aclRouteResult(d, spec.acl, net, len) === 'permit';
  if (spec.routeMap != null) return !!routeMapEval(d, spec.routeMap, { net, len });
  return true;
}

// distribute-lists: [{acl|prefix, iface?}] ; route passes if every list that applies permits it
export function distPermits(d, lists, net, len, ifname) {
  for (const l of lists || []) {
    if (l.iface && ifname && l.iface !== ifname) continue;
    if (l.iface && !ifname) continue;
    if (!listPermits(d, l, net, len)) return false;
  }
  return true;
}

// ---- route-map on a route ----
// route: {net, len, tag, metric, nh:[{ifname}], code}
// returns null (denied) or the entry's "set" block
export function routeMapEval(d, name, r, opts = {}) {
  const rm = d.cfg.routeMaps?.[name];
  if (!rm) return null;
  for (const e of rm) {
    const m = e.match || {};
    let ok = true;
    if (ok && m.acl?.length) ok = m.acl.some((a) => aclRouteResult(d, a, r.net, r.len) === 'permit');
    if (ok && m.prefix?.length) ok = m.prefix.some((p) => prefixListResult(d, p, r.net, r.len) === 'permit');
    if (ok && m.tag?.length) ok = m.tag.includes(r.tag ?? 0);
    if (ok && m.iface?.length) ok = (r.nh || []).some((h) => m.iface.includes(h.ifname));
    if (ok && m.metric != null) ok = r.metric === m.metric;
    if (ok && m.routeType?.length) ok = m.routeType.some((t) => routeTypeIs(r, t));
    if (ok) {
      if (opts.count) e.hits = (e.hits || 0) + 1;
      return e.action === 'permit' ? e.set || {} : null;
    }
  }
  return null;
}

function routeTypeIs(r, t) {
  const c = r.code || '';
  if (t === 'internal') return c === 'O' || c === 'O IA' || c === 'D';
  if (t === 'external') return /E[12]|EX/.test(c);
  if (t === 'local') return c === 'C' || c === 'L';
  return false;
}

// ---- policy-based routing on a packet ----
// returns {nextHops:[ip], iface} | null (use normal routing)
export function pbrDecision(d, name, pkt) {
  const rm = d.cfg.routeMaps?.[name];
  if (!rm) return null;
  for (const e of rm) {
    const m = e.match || {};
    let ok = true;
    if (m.acl?.length) ok = m.acl.some((a) => { const acl = getAcl(d, a); return !acl || aclMatch(acl, pkt, false) === 'permit'; });
    if (m.length) ok = ok && pkt.size >= m.length[0] && pkt.size <= m.length[1];
    if (!ok) continue;
    e.pbrHits = (e.pbrHits || 0) + 1;
    if (e.action !== 'permit') return null; // deny entry: route normally
    const s = e.set || {};
    if (s.nextHop?.length || s.iface) return { nextHops: s.nextHop || [], iface: s.iface || null, defaultNh: s.defaultNextHop || [] };
    if (s.defaultNextHop?.length) return { nextHops: [], defaultNh: s.defaultNextHop };
    return null;
  }
  return null;
}
