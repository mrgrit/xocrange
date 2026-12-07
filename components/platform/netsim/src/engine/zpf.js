// [zpf] IOS Zone-Based Policy Firewall (Cisco "Zone-Based Policy Firewall" configuration guide behaviour).
// Interfaces join security zones; traffic between two zones passes only when a zone-pair policy
// (policy-map type inspect) lets it through. "inspect" keeps session state so the return traffic of that
// flow passes in the opposite direction; "pass" lets one direction through without state; "drop" (and the
// implicit class-default) discards. Rules decided here:
//   - both interfaces in the same zone: pass (unless an intrazone zone-pair exists),
//   - a zone member and a non-member: drop,
//   - two non-members: not the firewall's business,
//   - two different zones: zone-pair policy or matching session, otherwise drop,
//   - the router itself is the "self" zone: traffic to/from it passes unless a zone-pair with self exists
//     for that direction.
// The check runs after the input ACL and NAT outside->inside and before NAT inside->outside and the output
// ACL, so policies and sessions see inside-local (real) addresses in both directions. IPv6 packets
// (engine/forward6.js) go through the same check after the IPv6 traffic-filter in and before the one out.
// [zpf2] Sessions age out: each one keeps its creation and last-heard time on the network clock
// (zpfNow: real time plus the skew advanceClock / net.advanceTime pushes forward) and is removed when idle
// longer than its timeout (parameter-map type inspect: tcp/udp/icmp idle-time, dns-timeout, and
// tcp synwait-time for a TCP session still half-open). A session is half-open (SIS_OPENING) until the
// responder answers. The parameter-map also sets sessions maximum, max-incomplete (aggressive deletion of
// the oldest half-open sessions), audit-trail (%FW-6-SESS_AUDIT_TRAIL_START / %FW-6-SESS_AUDIT_TRAIL) and
// alert (%FW-4-ALERT_ON). HTTP application inspection (class-map/policy-map type inspect http under the
// L4 class with "service-policy http") looks at the request line the PC's curl carries (method, URI).
import { fmtIPv4, fmtIPv6 } from '../util/ip.js';
import { aclMatch, getAcl } from './acl.js';
import { acl6Match } from './acl6.js';
import { l2secNow } from './l2sec.js';

export const SELF = 'self';

// ---------------- configuration model ----------------
export function newZpf() {
  return { zones: {}, pairs: {}, classMaps: {}, policyMaps: {}, paramMaps: {}, global: null, regex: {}, httpClassMaps: {}, httpPolicyMaps: {} };
}
export function zpfCfg(d) {
  const c = d.cfg.zpf || (d.cfg.zpf = newZpf());
  c.paramMaps ||= {}; c.regex ||= {}; c.httpClassMaps ||= {}; c.httpPolicyMaps ||= {};
  if (c.global === undefined) c.global = null;
  return c;
}
// policy-map type inspect http: classes in order, class-default (allow) last
export function newHttpPolicy() {
  return { classes: [{ name: 'class-default', reset: false, log: false, allow: false }] };
}

// [zpf2] parameter-map type inspect: built-in values ("show parameter-map type inspect default" order).
// A class with "inspect NAME" uses NAME over these; a class with a bare "inspect" uses the global map.
export const PARAM_DEFAULTS = {
  alert: true, auditTrail: false, maxIncLow: 2147483647, maxIncHigh: 2147483647, oneMinLow: 2147483647, oneMinHigh: 2147483647,
  udpIdle: 30, icmpIdle: 10, dnsTimeout: 5, tcpIdle: 3600, tcpFinwait: 1, tcpSynwait: 30, sessionsMax: 2147483647, logDropped: false,
};
export function paramsFor(d, cl) {
  const c = d.cfg.zpf;
  const named = cl?.param && c?.paramMaps?.[cl.param];
  return { ...PARAM_DEFAULTS, ...((named || c?.global)?.set || {}) };
}

// network clock (ms): real time plus the skew tests, graders or the UI push forward
export const zpfNow = (net) => l2secNow(net);
// policy-map type inspect: classes in order, class-default always last with action drop unless changed
export function newInspectPolicy() {
  return { classes: [{ name: 'class-default', action: 'drop', log: false }], description: null };
}

// "match protocol X": base protocol or a well-known application port (initiator's destination port)
export const ZPF_PROTOCOLS = {
  icmp: { proto: ['icmp'] },
  tcp: { proto: ['tcp'] },
  udp: { proto: ['udp'] },
  http: { proto: ['tcp'], port: 80 },
  https: { proto: ['tcp'], port: 443 },
  dns: { proto: ['udp', 'tcp'], port: 53 },
  ssh: { proto: ['tcp'], port: 22 },
  telnet: { proto: ['tcp'], port: 23 },
  ftp: { proto: ['tcp'], port: 21 },
  tftp: { proto: ['udp'], port: 69 },
  smtp: { proto: ['tcp'], port: 25 },
  pop3: { proto: ['tcp'], port: 110 },
  imap: { proto: ['tcp'], port: 143 },
  ntp: { proto: ['udp'], port: 123 },
  snmp: { proto: ['udp'], port: 161 },
  syslog: { proto: ['udp'], port: 514 },
  bootps: { proto: ['udp'], port: 67 },
  bootpc: { proto: ['udp'], port: 68 },
  isakmp: { proto: ['udp'], port: 500 },
  ldap: { proto: ['tcp'], port: 389 },
  sip: { proto: ['udp', 'tcp'], port: 5060 },
  h323: { proto: ['tcp'], port: 1720 },
  skinny: { proto: ['tcp'], port: 2000 },
};
const APP_BY_PORT = Object.fromEntries(Object.entries(ZPF_PROTOCOLS).filter(([, v]) => v.port).map(([k, v]) => [v.port, k]));

export const zoneOf = (i) => (i && i.zone) || null;

// zone-pair for source/destination zone names (self included)
export function pairFor(d, zs, zd) {
  const c = d.cfg.zpf;
  if (!c) return null;
  for (const [name, p] of Object.entries(c.pairs)) if (p.src === zs && p.dst === zd) return { name, ...p };
  return null;
}

function rt(d) {
  return d.rt.zpf || (d.rt.zpf = { sessions: [], stats: {}, seq: 0x2a3b1000 });
}

const isV6 = (p) => typeof p.src === 'bigint';
const fmtA = (a) => (typeof a === 'bigint' ? fmtIPv6(a) : fmtIPv4(a));

// ---------------- class-map matching ----------------
function matchOne(d, m, p, depth) {
  if (m.kind === 'protocol') {
    const def = ZPF_PROTOCOLS[m.p];
    if (!def || !def.proto.includes(p.proto)) return false;
    return def.port == null || p.dport === def.port;
  }
  if (m.kind === 'acl') {
    if (isV6(p)) {
      // [zpf2] an IPv6 packet is checked against the IPv6 access list of that name (hit counters untouched)
      const a6 = m.named ? d.cfg.acls6?.[m.acl] : null;
      return !!a6 && acl6Match({ entries: a6.entries.map((e) => ({ ...e })) }, p) === 'permit';
    }
    const acl = getAcl(d, m.acl);
    return !!acl && aclMatch(acl, p, false) === 'permit';
  }
  if (m.kind === 'class') return depth < 4 && classMatch(d, m.name, p, depth + 1);
  return false;
}

export function classMatch(d, name, p, depth = 0) {
  if (name === 'class-default') return true;
  const cm = d.cfg.zpf?.classMaps[name];
  if (!cm || !cm.matches.length) return false;
  return cm.type === 'match-any' ? cm.matches.some((m) => matchOne(d, m, p, depth)) : cm.matches.every((m) => matchOne(d, m, p, depth));
}

// the "match protocol" line that classified the packet (session label)
function appOf(d, cls, p) {
  const cm = d.cfg.zpf?.classMaps[cls];
  const m = cm?.matches.find((x) => x.kind === 'protocol' && matchOne(d, x, p, 0));
  if (m) return m.p;
  return (p.proto === 'tcp' || p.proto === 'udp') && APP_BY_PORT[p.dport] ? APP_BY_PORT[p.dport] : p.proto;
}

// ---------------- sessions ----------------
const sameFlow = (s, p) => s.proto === p.proto && s.src === p.src && s.dst === p.dst
  && (p.proto === 'icmp' ? s.id === p.id : s.sport === p.sport && s.dport === p.dport);
const replyFlow = (s, p) => s.proto === p.proto && s.src === p.dst && s.dst === p.src
  && (p.proto === 'icmp' ? s.id === p.id : s.sport === p.dport && s.dport === p.sport);
const ICMP_ERR = new Set(['unreachable', 'time-exceeded']);

function liveSession(d, s) {
  const pr = d.cfg.zpf?.pairs[s.zp];
  return !!pr && pr.policy === s.policy;
}

const halfOpen = (s) => s.state === 'SIS_OPENING';
const pktBytes = (p) => p.size ?? (p.app ? p.app.length : 0);

// [zpf2] idle limit (seconds) of a session
function limitOf(s) {
  const t = s.t;
  if (s.proto === 'tcp') return halfOpen(s) ? t.tcpSynwait : t.tcpIdle;
  if (s.proto === 'udp') return s.app === 'dns' ? t.dnsTimeout : t.udpIdle;
  if (s.proto === 'icmp') return t.icmpIdle;
  return t.udpIdle;
}

function fmtEnd(a, port, proto) {
  return `${fmtA(a)}:${proto === 'icmp' ? 0 : port}`;
}

// [zpf2] session ends (idle timeout, reset, clear, max-incomplete): audit-trail stop line
function endSession(net, d, s) {
  if (net && s.t.auditTrail) {
    net.log(d, `%FW-6-SESS_AUDIT_TRAIL: (target:class)-(${s.zp}:${s.cls}):Stop ${s.app} session: initiator (${fmtEnd(s.src, s.sport, s.proto)}) sent ${s.bytesI} bytes -- responder (${fmtEnd(s.dst, s.dport, s.proto)}) sent ${s.bytesR} bytes`);
  }
}

// drop sessions of removed zone-pairs/policies and sessions idle past their timeout
export function expireZpf(net, d) {
  const st = d.rt.zpf;
  if (!st || !st.sessions.length) return;
  const now = net ? zpfNow(net) : null;
  const keep = [];
  for (const s of st.sessions) {
    if (!liveSession(d, s)) continue;
    if (now != null && now - s.last > limitOf(s) * 1000) { endSession(net, d, s); continue; }
    keep.push(s);
  }
  st.sessions = keep;
}

function removeSession(net, d, s) {
  const st = d.rt.zpf;
  st.sessions = st.sessions.filter((x) => x !== s);
  endSession(net, d, s);
}

function sessionFor(d, zs, zd, p) {
  const st = d.rt.zpf;
  if (!st) return null;
  for (const s of st.sessions) {
    if (!liveSession(d, s)) continue;
    if (s.zs === zs && s.zd === zd && sameFlow(s, p)) return { s, dir: 'i' };
    if (s.zs === zd && s.zd === zs) {
      if (replyFlow(s, p)) return { s, dir: 'r' };
      // ICMP errors about an inspected flow travel back to its initiator
      if (p.proto === 'icmp' && ICMP_ERR.has(p.icmpType) && p.dst === s.src) return { s, dir: 'e' };
    }
  }
  return null;
}

// sessions counted against a parameter-map: the class on its zone-pair for a named map, the whole router
// for the global one
const scopeOf = (d, pair, cl) => rt(d).sessions.filter((s) => liveSession(d, s) && (!cl.param || (s.zp === pair.name && s.cls === cl.name)));

// {s} | {fail: reason}
function addSession(net, d, pair, cl, p) {
  const st = rt(d);
  const t = paramsFor(d, cl);
  const now = zpfNow(net);
  const scope = scopeOf(d, pair, cl);
  if (scope.length >= t.sessionsMax) return { fail: `zone-pair ${pair.name} class ${cl.name}: sessions maximum ${t.sessionsMax} reached` };
  // max-incomplete: above "high" half-open sessions the router gets aggressive and deletes the oldest
  // half-open ones until the count is below "low"
  const half = scope.filter(halfOpen);
  if (half.length + 1 > t.maxIncHigh) {
    const rate = scope.filter((s) => now - s.created < 60000).length + 1;
    if (t.alert) net.log(d, `%FW-4-ALERT_ON: getting aggressive, count (${half.length + 1}/${t.maxIncHigh}) current 1-min rate: ${rate}`);
    const low = Math.min(t.maxIncLow, t.maxIncHigh);
    while (half.length && half.length + 1 > low) removeSession(net, d, half.shift());
  }
  const s = {
    sid: (st.seq += 0x60) >>> 0, zp: pair.name, policy: pair.policy, cls: cl.name, zs: pair.src, zd: pair.dst,
    proto: p.proto, src: p.src, dst: p.dst, sport: p.sport ?? 0, dport: p.dport ?? 0, id: p.id ?? 0,
    app: appOf(d, cl.name, p), pkts: 1, state: 'SIS_OPENING', created: now, last: now, bytesI: pktBytes(p), bytesR: 0, t,
  };
  st.sessions.push(s);
  if (st.sessions.length > 256) endSession(net, d, st.sessions.shift());
  if (t.auditTrail) net.log(d, `%FW-6-SESS_AUDIT_TRAIL_START: (target:class)-(${pair.name}:${cl.name}):Start ${s.app} session: initiator (${fmtEnd(s.src, s.sport, s.proto)}) -- responder (${fmtEnd(s.dst, s.dport, s.proto)})`);
  return { s };
}

function count(d, zp, cls, key) {
  const st = rt(d);
  const z = (st.stats[zp] ||= {});
  const c = (z[cls] ||= { pkts: 0, created: 0 });
  c[key] += 1;
}

function fmtFlow(p) {
  const port = (x) => (p.proto === 'icmp' ? '' : `:${x ?? 0}`);
  return `${fmtA(p.src)}${port(p.sport)} ${fmtA(p.dst)}${port(p.dport)}`;
}

// ---------------- HTTP application inspection [zpf2] ----------------
// parameter-map type regex pattern -> RegExp (unanchored search over the request URI)
function regexOf(pat) {
  try { return new RegExp(pat); } catch { return null; }
}

function httpMatchOne(d, m, req) {
  if (m.kind === 'method') return req.method === m.method.toUpperCase();
  if (m.kind === 'uri') {
    const rm = d.cfg.zpf.regex?.[m.regex];
    return !!rm && rm.patterns.some((x) => regexOf(x)?.test(req.uri));
  }
  return false;
}

function httpClassMatch(d, name, req) {
  if (name === 'class-default') return true;
  const cm = d.cfg.zpf.httpClassMaps?.[name];
  if (!cm || !cm.matches.length) return false;
  return cm.type === 'match-any' ? cm.matches.some((m) => httpMatchOne(d, m, req)) : cm.matches.every((m) => httpMatchOne(d, m, req));
}

// the request line curl carries ("HTTP GET /path") on a packet of an inspected session whose L4 class has
// "service-policy http NAME": first matching http class decides (log, reset; class-default allows)
function httpInspect(net, d, s, p) {
  const m = /^HTTP ([A-Za-z]+) (\S+)/.exec(p.app || '');
  if (!m) return null;
  const pm = d.cfg.zpf.policyMaps[s.policy];
  const l4 = pm?.classes.find((x) => x.name === s.cls);
  const hp = l4?.http && d.cfg.zpf.httpPolicyMaps?.[l4.http];
  if (!hp) return null;
  const req = { method: m[1].toUpperCase(), uri: m[2] };
  for (const hc of hp.classes) {
    if (!httpClassMatch(d, hc.name, req)) continue;
    const what = hc.reset ? 'resetting' : 'allowing';
    if (hc.log) {
      const cm = d.cfg.zpf.httpClassMaps?.[hc.name];
      const hit = cm?.matches.find((x) => httpMatchOne(d, x, req));
      const where = `session ${fmtFlow(p)} on zone-pair ${s.zp} class ${s.cls} appl-class ${hc.name}`;
      if (hit?.kind === 'uri') {
        const pat = d.cfg.zpf.regex[hit.regex].patterns.find((x) => regexOf(x)?.test(req.uri));
        net.log(d, `%APPFW-4-HTTP_URI_REGEX_MATCHED: URI regex (${pat}) matched - ${what} ${where}`);
      } else if (hit?.kind === 'method') net.log(d, `%APPFW-4-HTTP_REQ_METHOD_RFC: Method type ${req.method} detected - ${what} ${where}`);
      else net.log(d, `%APPFW-6-HTTP_SESSION_AUDIT_TRAIL: HTTP ${req.method} ${req.uri} - ${what} ${where}`);
    }
    if (hc.reset) {
      removeSession(net, d, s);
      return { fail: 'zpf', zpf: `zone-pair ${s.zp} class ${s.cls} http class ${hc.name}: reset`, reset: true };
    }
    return null;
  }
  return null;
}

// ---------------- decision ----------------
// policy for one packet on a zone-pair: {ok} | {ok:false, why}
function applyPolicy(net, d, pair, p) {
  const pm = d.cfg.zpf.policyMaps[pair.policy];
  if (!pair.policy || !pm) return { ok: false, why: `zone-pair ${pair.name}: no service-policy` };
  const logDrop = !!d.cfg.zpf.global?.set?.logDropped; // [zpf2] parameter-map type inspect global: log dropped-packets
  const dropLog = (cls) => net.log(d, `%FW-6-DROP_PKT: Dropping ${p.proto} session ${fmtFlow(p)} on zone-pair ${pair.name} class ${cls} with ip ident ${p.id ?? 0}`);
  for (const cl of pm.classes) {
    if (!classMatch(d, cl.name, p)) continue;
    count(d, pair.name, cl.name, 'pkts');
    const act = cl.action || 'drop';
    if (act === 'inspect') {
      const r = addSession(net, d, pair, cl, p);
      if (r.fail) { if (logDrop) dropLog(cl.name); return { ok: false, why: r.fail }; }
      count(d, pair.name, cl.name, 'created');
      return { ok: true };
    }
    if (act === 'pass') {
      if (cl.log) net.log(d, `%FW-6-PASS_PKT: (target:class)-(${pair.name}:${cl.name}) Passing ${p.proto} pkt ${fmtFlow(p).replace(' ', ' => ')} with ip ident ${p.id ?? 0}`);
      return { ok: true };
    }
    if (cl.log || logDrop) dropLog(cl.name);
    return { ok: false, why: `zone-pair ${pair.name} class ${cl.name}: drop` };
  }
  if (logDrop) dropLog('class-default');
  return { ok: false, why: `zone-pair ${pair.name} class class-default: drop` };
}

// inIf null = from the router itself, outIf null = to the router itself.
// Returns null when the packet may continue, or {fail:'zpf', zpf:'reason'[, reset:true]}.
export function zpfFilter(net, d, inIf, outIf, p) {
  const c = d.cfg.zpf;
  if (!c || d.isHost || (!inIf && !outIf)) return null;
  const zs = inIf ? zoneOf(inIf) : SELF;
  const zd = outIf ? zoneOf(outIf) : SELF;
  if (zs == null && zd == null) return null;
  const drop = (why) => ({ fail: 'zpf', zpf: why });
  // a zone member and an interface outside every zone never talk
  if (zs == null || zd == null) {
    if (zs === SELF || zd === SELF) return null; // non-member <-> router: no firewall
    return drop(`${zs ?? 'no zone'} -> ${zd ?? 'no zone'}: one interface is not a zone member`);
  }
  expireZpf(net, d); // [zpf2]
  const hit = sessionFor(d, zs, zd, p);
  if (hit) {
    const { s, dir } = hit;
    s.pkts += 1;
    s.last = zpfNow(net);
    if (dir === 'r') { s.bytesR += pktBytes(p); if (halfOpen(s)) s.state = 'SIS_OPEN'; }
    if (dir === 'i') {
      s.bytesI += pktBytes(p);
      const h = httpInspect(net, d, s, p);
      if (h) return h;
    }
    return null;
  }
  const pair = pairFor(d, zs, zd);
  if (!pair) {
    if (zs === zd) return null; // same zone: allowed without a zone-pair
    if (zs === SELF || zd === SELF) return null; // self zone: allowed until a zone-pair with self exists
    return drop(`${zs} -> ${zd}: no zone-pair`);
  }
  const r = applyPolicy(net, d, pair, p);
  return r.ok ? null : drop(r.why);
}

// ---------------- show helpers ----------------
// net given: idle sessions are aged out first
export function zpfSessions(d, zp, net) {
  expireZpf(net, d);
  return (d.rt.zpf?.sessions || []).filter((s) => liveSession(d, s) && (zp == null || s.zp === zp));
}
export function zpfStats(d, zp, cls) {
  return d.rt.zpf?.stats?.[zp]?.[cls] || { pkts: 0, created: 0 };
}
export function clearZpfSessions(d, zp, net) {
  if (!d.rt.zpf) return;
  const gone = d.rt.zpf.sessions.filter((s) => zp == null || s.zp === zp);
  d.rt.zpf.sessions = d.rt.zpf.sessions.filter((s) => zp != null && s.zp !== zp);
  for (const s of gone) if (liveSession(d, s)) endSession(net, d, s);
}
