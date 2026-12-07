// [zpf] running-config lines: class-map type inspect, policy-map type inspect, zone security and
// zone-pair security (before the interfaces, in IOS order) and the interface zone-member line.
// [zpf2] parameter-map type regex / inspect first, then class-maps and policy-maps type inspect http, so a
// saved configuration applies in order (each line only names things already defined above it).
import { PARAM_DEFAULTS } from '../engine/zpf.js';
import { PARAM_LINES } from './show-zpf.js';

function paramLines(set) {
  return PARAM_LINES.filter(([k]) => k in set && set[k] !== PARAM_DEFAULTS[k]).map(([k, f]) => ` ${f(set[k])}`);
}

export function zpfGlobalLines(d) {
  const c = d.cfg.zpf;
  if (!c) return [];
  const L = [];
  for (const [n, rm] of Object.entries(c.regex || {})) {
    L.push(`parameter-map type regex ${n}`, ...rm.patterns.map((x) => ` pattern ${/\s/.test(x) ? `"${x}"` : x}`), '!');
  }
  if (c.global) {
    L.push('parameter-map type inspect global', ...paramLines(c.global.set));
    if (c.global.set.logDropped) L.push(' log dropped-packets enable');
    L.push('!');
  }
  for (const [n, pm] of Object.entries(c.paramMaps || {})) {
    L.push(`parameter-map type inspect ${n}`);
    if (pm.description) L.push(` description ${pm.description}`);
    L.push(...paramLines(pm.set), '!');
  }
  for (const [n, cm] of Object.entries(c.httpClassMaps || {})) {
    L.push(`class-map type inspect http ${cm.type} ${n}`);
    for (const m of cm.matches) L.push(m.kind === 'uri' ? ` match request uri regex ${m.regex}` : ` match request method ${m.method}`);
    L.push('!');
  }
  for (const [n, cm] of Object.entries(c.classMaps)) {
    L.push(`class-map type inspect ${cm.type} ${n}`);
    if (cm.description) L.push(` description ${cm.description}`);
    for (const m of cm.matches) {
      if (m.kind === 'protocol') L.push(` match protocol ${m.p}`);
      else if (m.kind === 'class') L.push(` match class-map ${m.name}`);
      else L.push(` match access-group ${m.named ? 'name ' : ''}${m.acl}`);
    }
    L.push('!');
  }
  for (const [n, pm] of Object.entries(c.httpPolicyMaps || {})) {
    L.push(`policy-map type inspect http ${n}`);
    for (const cl of pm.classes) {
      const acts = [cl.reset ? 'reset' : null, cl.allow ? 'allow' : null, cl.log ? 'log' : null].filter(Boolean);
      if (cl.name === 'class-default' && !acts.length) continue;
      L.push(cl.name === 'class-default' ? ' class class-default' : ` class type inspect http ${cl.name}`, ...acts.map((a) => `  ${a}`));
    }
    L.push('!');
  }
  for (const [n, pm] of Object.entries(c.policyMaps)) {
    L.push(`policy-map type inspect ${n}`);
    if (pm.description) L.push(` description ${pm.description}`);
    for (const cl of pm.classes) {
      L.push(cl.name === 'class-default' ? ' class class-default' : ` class type inspect ${cl.name}`);
      if (cl.action) L.push(`  ${cl.action}${cl.action === 'inspect' && cl.param ? ' ' + cl.param : ''}${cl.log ? ' log' : ''}`);
      if (cl.action === 'inspect' && cl.http) L.push(`  service-policy http ${cl.http}`);
    }
    L.push('!');
  }
  for (const [n, z] of Object.entries(c.zones)) {
    L.push(`zone security ${n}`);
    if (z.description) L.push(` description ${z.description}`);
  }
  for (const [n, p] of Object.entries(c.pairs)) {
    L.push(`zone-pair security ${n} source ${p.src} destination ${p.dst}`);
    if (p.description) L.push(` description ${p.description}`);
    if (p.policy) L.push(` service-policy type inspect ${p.policy}`);
  }
  if (Object.keys(c.zones).length || Object.keys(c.pairs).length) L.push('!');
  return L;
}

export function zpfIfaceLines(i) {
  return i.zone ? [` zone-member security ${i.zone}`] : [];
}
