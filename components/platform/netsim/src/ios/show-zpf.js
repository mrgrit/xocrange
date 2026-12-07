// [zpf] show zone security, show zone-pair security, show class-map/policy-map type inspect,
// show policy-map type inspect zone-pair [sessions].
// [zpf2] show parameter-map type inspect / regex, class-map/policy-map type inspect http, session age.
import { fmtIPv4, fmtIPv6 } from '../util/ip.js';
import { SELF, zpfSessions, zpfStats, zpfNow, PARAM_DEFAULTS } from '../engine/zpf.js';

const fmtA = (a) => (typeof a === 'bigint' ? fmtIPv6(a) : fmtIPv4(a));
const hms = (ms) => {
  const t = Math.max(0, Math.floor(ms / 1000));
  return [Math.floor(t / 3600), Math.floor(t / 60) % 60, t % 60].map((x) => String(x).padStart(2, '0')).join(':');
};
const httpMatchText = (m) => (m.kind === 'uri' ? `request uri regex ${m.regex}` : `request method ${m.method}`);
const httpActText = (cl) => [cl.reset ? 'Reset' : cl.allow ? 'Allow' : null, cl.log ? 'Log' : null].filter(Boolean);

const matchText = (m) => (m.kind === 'protocol' ? `protocol ${m.p}` : m.kind === 'class' ? `class-map ${m.name}` : m.named ? `access-group name ${m.acl}` : `access-group ${m.acl}`);
const actText = (cl) => {
  const a = cl.action || 'drop';
  return `${a[0].toUpperCase()}${a.slice(1)}${cl.log ? ' log' : ''}`;
};

export function showZones(d, name) {
  const c = d.cfg.zpf;
  const out = [];
  const zone = (n, desc, members) => {
    out.push(`zone ${n}`);
    if (desc) out.push(`  Description: ${desc}`);
    if (members.length) out.push('  Member Interfaces:', ...members.map((m) => `    ${m}`));
    out.push('');
  };
  if (name == null || name === SELF) zone(SELF, 'System defined zone', []);
  for (const [n, z] of Object.entries(c?.zones || {})) {
    if (name != null && n !== name) continue;
    zone(n, z.description, [...d.cfg.interfaces.values()].filter((i) => i.zone === n).map((i) => i.name));
  }
  if (name != null && name !== SELF && !c?.zones[name]) return `% Zone ${name} does not exist`;
  return out.join('\n').trimEnd();
}

export function showZonePairs(d, f = {}) {
  const out = [];
  for (const [n, p] of Object.entries(d.cfg.zpf?.pairs || {})) {
    if (f.zp != null && n !== f.zp) continue;
    if (f.src != null && p.src !== f.src) continue;
    if (f.dst != null && p.dst !== f.dst) continue;
    out.push(`Zone-pair name ${n}`);
    if (p.description) out.push(`    Description: ${p.description}`);
    out.push(`    Source-Zone ${p.src}  Destination-Zone ${p.dst} `);
    out.push(p.policy ? `    service-policy ${p.policy}` : '    service-policy not configured');
    out.push('');
  }
  return out.join('\n').trimEnd();
}

export function showInspectClassMaps(d, name, kind) {
  const out = [];
  let id = 0;
  if (kind !== 'http') {
    for (const [n, cm] of Object.entries(d.cfg.zpf?.classMaps || {})) {
      if (name != null && n !== name) continue;
      out.push(` Class Map type inspect ${cm.type} ${n} (id ${++id})`);
      if (cm.description) out.push(`   Description: ${cm.description}`);
      for (const m of cm.matches) out.push(`   Match ${matchText(m)}`);
      out.push('');
    }
  }
  for (const [n, cm] of Object.entries(d.cfg.zpf?.httpClassMaps || {})) {
    if (name != null && n !== name) continue;
    out.push(` Class Map type inspect http ${cm.type} ${n} (id ${++id})`);
    for (const m of cm.matches) out.push(`   Match ${httpMatchText(m)}`);
    out.push('');
  }
  if (name != null && !out.length) return `% Class map ${name} not configured`;
  return out.join('\n').trimEnd();
}

export function showInspectPolicyMaps(d, name, kind) {
  const out = [];
  if (kind !== 'http') {
    for (const [n, pm] of Object.entries(d.cfg.zpf?.policyMaps || {})) {
      if (name != null && n !== name) continue;
      out.push(`  Policy Map type inspect ${n}`);
      for (const cl of pm.classes) {
        out.push(`    Class ${cl.name}`);
        out.push(`      ${actText(cl)}${cl.param ? ' ' + cl.param : ''}`);
        if (cl.http) out.push(`      Service-policy inspect http ${cl.http}`);
      }
      out.push('');
    }
  }
  for (const [n, pm] of Object.entries(d.cfg.zpf?.httpPolicyMaps || {})) {
    if (name != null && n !== name) continue;
    out.push(`  Policy Map type inspect http ${n}`);
    for (const cl of pm.classes) {
      out.push(`    Class ${cl.name}`);
      const acts = httpActText(cl);
      for (const a of acts.length ? acts : ['Allow']) out.push(`      ${a}`);
    }
    out.push('');
  }
  if (name != null && !out.length) return `% Policy map ${name} not configured`;
  return out.join('\n').trimEnd();
}

function sessLines(s, now) {
  const port = (x) => (s.proto === 'icmp' ? 0 : x);
  const L = [`Session ${s.sid.toString(16).toUpperCase()} (${fmtA(s.src)}:${port(s.sport)})=>(${fmtA(s.dst)}:${port(s.dport)}) ${s.app}${s.app !== s.proto ? ':' + s.proto : ''} ${s.state || 'SIS_OPEN'}`];
  if (now != null && s.created != null) L.push(` Created ${hms(now - s.created)}, Last heard ${hms(now - s.last)}`);
  L.push(` Bytes sent (initiator:responder) [${s.bytesI ?? 0}:${s.bytesR ?? 0}]`);
  return L;
}

export function showZonePairPolicy(d, zp, sessions, net) {
  const c = d.cfg.zpf;
  const out = [];
  for (const [n, p] of Object.entries(c?.pairs || {})) {
    if (zp != null && n !== zp) continue;
    const pm = p.policy && c.policyMaps[p.policy];
    if (!pm) continue;
    out.push(`policy exists on zp ${n}`, `  Zone-pair: ${n}`, '', `  Service-policy inspect : ${p.policy}`, '');
    for (const cl of pm.classes) {
      const cm = c.classMaps[cl.name];
      const st = zpfStats(d, n, cl.name);
      out.push(`    Class-map: ${cl.name} (${cl.name === 'class-default' ? 'match-any' : cm?.type || 'match-all'})`);
      if (cl.name === 'class-default') out.push('      Match: any ');
      else for (const m of cm?.matches || []) out.push(`      Match: ${matchText(m)}`);
      const act = cl.action || 'drop';
      if (act === 'inspect') {
        const ss = zpfSessions(d, n, net).filter((s) => s.cls === cl.name);
        const est = ss.filter((s) => s.state !== 'SIS_OPENING');
        const half = ss.filter((s) => s.state === 'SIS_OPENING');
        const now = net ? zpfNow(net) : null;
        out.push(`      Inspect${cl.param ? ' ' + cl.param : ''}`);
        if (sessions) {
          out.push(`        Number of Established Sessions = ${est.length}`);
          if (est.length) out.push('        Established Sessions');
          for (const s of est) out.push(...sessLines(s, now).map((x) => `         ${x}`));
          if (half.length) {
            out.push(`        Number of Half-open Sessions = ${half.length}`, '        Half-open Sessions');
            for (const s of half) out.push(...sessLines(s, now).map((x) => `         ${x}`));
          }
        } else {
          out.push(`        Session creations since subsystem startup or last reset ${st.created}`);
          out.push(`        Current session counts (estab/half-open/terminating) [${est.length}:${half.length}:0]`);
        }
        if (cl.http) out.push(`        Service-policy inspect http : ${cl.http}`);
      } else {
        out.push(`      ${actText(cl)}`, `        ${st.pkts} packets, ${st.pkts * 64} bytes`);
      }
      out.push('');
    }
  }
  return out.join('\n').trimEnd();
}

// [zpf2] parameter-map type inspect: configured values, or the built-in ones for "default"
const PARAM_LINES = [
  ['auditTrail', (v) => `audit-trail ${v ? 'on' : 'off'}`],
  ['alert', (v) => `alert ${v ? 'on' : 'off'}`],
  ['maxIncLow', (v) => `max-incomplete low ${v}`],
  ['maxIncHigh', (v) => `max-incomplete high ${v}`],
  ['oneMinLow', (v) => `one-minute low ${v}`],
  ['oneMinHigh', (v) => `one-minute high ${v}`],
  ['udpIdle', (v) => `udp idle-time ${v}`],
  ['icmpIdle', (v) => `icmp idle-time ${v}`],
  ['dnsTimeout', (v) => `dns-timeout ${v}`],
  ['tcpIdle', (v) => `tcp idle-time ${v}`],
  ['tcpFinwait', (v) => `tcp finwait-time ${v}`],
  ['tcpSynwait', (v) => `tcp synwait-time ${v}`],
  ['sessionsMax', (v) => `sessions maximum ${v}`],
];
export { PARAM_LINES };

export function showParamMaps(d, name) {
  const c = d.cfg.zpf;
  const block = (title, vals) => [title, ...PARAM_LINES.map(([k, f]) => ` ${f(vals[k])}`)];
  const out = [];
  if (name === 'default') return block('parameter-map type inspect default values', PARAM_DEFAULTS).join('\n');
  if (name == null || name === 'global') {
    if (name === 'global' || c?.global) {
      const g = { ...PARAM_DEFAULTS, ...(c?.global?.set || {}) };
      out.push(...block('parameter-map type inspect global', g), ` log dropped-packets ${g.logDropped ? 'enable' : 'disable'}`, '');
    }
  }
  for (const [n, pm] of Object.entries(c?.paramMaps || {})) {
    if (name != null && n !== name) continue;
    out.push(...block(`parameter-map type inspect ${n}`, { ...PARAM_DEFAULTS, ...pm.set }), '');
  }
  if (name != null && name !== 'global' && !out.length) return `% Parameter-map ${name} not configured`;
  return out.join('\n').trimEnd();
}

export function showRegexMaps(d, name) {
  const out = [];
  for (const [n, rm] of Object.entries(d.cfg.zpf?.regex || {})) {
    if (name != null && n !== name) continue;
    out.push(`parameter-map type regex ${n}`, ...rm.patterns.map((x) => ` pattern ${x}`), '');
  }
  if (name != null && !out.length) return `% Parameter-map ${name} not configured`;
  return out.join('\n').trimEnd();
}
