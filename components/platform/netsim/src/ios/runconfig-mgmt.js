// running-config lines for the management plane (NTP, logging, SNMP, AAA,
// LLDP, SPAN, QoS, privilege). runconfig.js splices these blocks in.
import { fmtIPv4 } from '../util/ip.js';
import { shortIf } from '../model.js';
import { LEVELS } from '../engine/services.js';
import { encodeType7 } from './secrets.js';

const ip = fmtIPv4;

function keyStr(c, k) {
  return c.passwordEncryption ? `7 ${encodeType7(k)}` : k;
}

// "service timestamps ..." lines (replace the fixed defaults at the top)
export function tsLines(c) {
  const ts = c.mgmt?.ts || {};
  return ['log', 'debug'].map((k) => (ts[k] ? `service timestamps ${k} ${ts[k]}`.trim() : `no service timestamps ${k} datetime msec`));
}

export function mgmtBlocks(d) {
  const c = d.cfg;
  const m = c.mgmt;
  const B = { top: [], aaa: [], preIf: [], post: [], tail: [] };
  if (c.lldpRun) B.post.push('lldp run');
  if (!m) return B;
  // ---- after hostname: logging buffer/console, enable level secrets
  const lg = m.logging;
  if (lg.buffered === false) B.top.push('no logging buffered');
  else if (lg.buffered != null || lg.bufSize != null) B.top.push(`logging buffered${lg.bufSize ? ' ' + lg.bufSize : ''}${lg.buffered != null && lg.buffered !== 7 ? ' ' + LEVELS[lg.buffered] : ''}`);
  if (lg.console === false) B.top.push('no logging console');
  else if (lg.console != null && lg.console !== 7) B.top.push(`logging console ${LEVELS[lg.console]}`);
  if (lg.monitor === false) B.top.push('no logging monitor');
  else if (lg.monitor != null && lg.monitor !== 7) B.top.push(`logging monitor ${LEVELS[lg.monitor]}`);
  if (!lg.on) B.top.push('no logging on');
  for (const [lvl, s] of Object.entries(m.enableLevels)) B.top.push(`enable secret level ${lvl} 5 ${s.hash}`);
  // ---- AAA
  const a = m.aaa;
  if (a.newModel) {
    B.aaa.push('aaa new-model', '!');
    for (const [name, g] of Object.entries(a.groups)) {
      B.aaa.push(`aaa group server ${g.proto === 'radius' ? 'radius' : 'tacacs+'} ${name}`);
      for (const mem of g.members) B.aaa.push(typeof mem === 'number' ? ` server ${ip(mem)}` : ` server name ${mem}`);
      B.aaa.push('!');
    }
    for (const [name, list] of Object.entries(a.login)) B.aaa.push(`aaa authentication login ${name} ${list.join(' ')}`);
    for (const x of a.extra) B.aaa.push(x);
    B.aaa.push('!');
  }
  if (m.clock.tz) B.aaa.push(`clock timezone ${m.clock.tz.name} ${m.clock.tz.h}${m.clock.tz.m ? ' ' + m.clock.tz.m : ''}`);
  // ---- QoS (config only) before the interfaces that reference it
  for (const [name, cm] of Object.entries(m.qos.classMaps)) {
    B.preIf.push(`class-map ${cm.type} ${name}`);
    if (cm.description) B.preIf.push(` description ${cm.description}`);
    for (const x of cm.matches) B.preIf.push(` match ${x}`);
    B.preIf.push('!');
  }
  for (const [name, pm] of Object.entries(m.qos.policyMaps)) {
    B.preIf.push(`policy-map ${name}`);
    if (pm.description) B.preIf.push(` description ${pm.description}`);
    for (const [cn, cl] of Object.entries(pm.classes)) {
      B.preIf.push(` class ${cn}`);
      for (const act of Object.values(cl.actions)) B.preIf.push(`  ${act}`);
    }
    B.preIf.push('!');
  }
  // ---- after access lists: logging hosts, SNMP, AAA servers
  if (lg.source) B.post.push(`logging source-interface ${lg.source}`);
  if (lg.trapOff) B.post.push('no logging trap');
  else if (lg.trap !== 6) B.post.push(`logging trap ${LEVELS[lg.trap]}`);
  for (const x of lg.extra) B.post.push(x);
  for (const h of lg.hosts) B.post.push(`logging host ${ip(h.ip)}${h.port && h.port !== 514 ? ` transport udp port ${h.port}` : ''}`);
  const sn = m.snmp;
  for (const x of sn.communities) B.post.push(`snmp-server community ${x.name} ${x.mode.toUpperCase()}${x.acl ? ' ' + x.acl : ''}`);
  if (sn.location) B.post.push(`snmp-server location ${sn.location}`);
  if (sn.contact) B.post.push(`snmp-server contact ${sn.contact}`);
  for (const t of sn.traps) B.post.push(`snmp-server enable traps${t ? ' ' + t : ''}`);
  for (const h of sn.hosts) B.post.push(`snmp-server host ${ip(h.ip)}${h.informs ? ' informs' : ''}${h.version !== '1' ? ` version ${h.version}` : ''} ${h.community}${h.types ? ' ' + h.types : ''}`);
  for (const x of sn.extra) B.post.push(x);
  if (a.radiusSource) B.post.push(`ip radius source-interface ${a.radiusSource}`);
  if (a.tacacsSource) B.post.push(`ip tacacs source-interface ${a.tacacsSource}`);
  for (const s of a.servers.filter((x) => !x.name)) {
    if (s.proto === 'radius') B.post.push(`radius-server host ${ip(s.ip)}${s.authPort != null ? ` auth-port ${s.authPort}` : ''}${s.acctPort != null ? ` acct-port ${s.acctPort}` : ''}${s.key != null ? ` key ${keyStr(c, s.key)}` : ''}`);
    else B.post.push(`tacacs-server host ${ip(s.ip)}${s.port != null ? ` port ${s.port}` : ''}${s.key != null ? ` key ${keyStr(c, s.key)}` : ''}`);
  }
  if (a.radiusKey != null) B.post.push(`radius-server key ${keyStr(c, a.radiusKey)}`);
  if (a.tacacsKey != null) B.post.push(`tacacs-server key ${keyStr(c, a.tacacsKey)}`);
  for (const s of a.servers.filter((x) => x.name)) {
    B.post.push('!');
    if (s.proto === 'radius') {
      B.post.push(`radius server ${s.name}`);
      if (s.ip != null) B.post.push(` address ipv4 ${ip(s.ip)}${s.authPort != null ? ` auth-port ${s.authPort}` : ''}${s.acctPort != null ? ` acct-port ${s.acctPort}` : ''}`);
    } else {
      B.post.push(`tacacs server ${s.name}`);
      if (s.ip != null) B.post.push(` address ipv4 ${ip(s.ip)}`);
      if (s.port != null) B.post.push(` port ${s.port}`);
    }
    if (s.key != null) B.post.push(` key ${keyStr(c, s.key)}`);
  }
  if (m.lldp.timer != null) B.post.push(`lldp timer ${m.lldp.timer}`);
  if (m.lldp.holdtime != null) B.post.push(`lldp holdtime ${m.lldp.holdtime}`);
  if (m.lldp.reinit != null) B.post.push(`lldp reinit ${m.lldp.reinit}`);
  for (const [id, s] of Object.entries(m.monitor)) {
    for (const x of s.sources) B.post.push(`monitor session ${id} source interface ${shortIf(x.if)}${x.dir !== 'both' ? ' ' + x.dir : ''}`);
    for (const x of s.vlans) B.post.push(`monitor session ${id} source vlan ${x.v}${x.dir !== 'both' ? ' ' + x.dir : ''}`);
    if (s.dest) B.post.push(`monitor session ${id} destination interface ${shortIf(s.dest)}${s.replicate ? ' encapsulation replicate' : ''}`);
  }
  for (const x of m.privCmds) B.post.push(x);
  // ---- after the lines: NTP
  const n = m.ntp;
  for (const [k, v] of Object.entries(n.keys)) B.tail.push(`ntp authentication-key ${k} md5 ${encodeType7(v)} 7`);
  if (n.authenticate) B.tail.push('ntp authenticate');
  for (const k of n.trusted) B.tail.push(`ntp trusted-key ${k}`);
  if (n.source) B.tail.push(`ntp source ${n.source}`);
  if (n.master != null) B.tail.push(`ntp master${n.master !== 8 ? ' ' + n.master : ''}`);
  if (n.updateCalendar) B.tail.push('ntp update-calendar');
  for (const x of n.extra) B.tail.push(x);
  for (const s of n.servers) B.tail.push(`ntp ${s.peer ? 'peer' : 'server'} ${ip(s.ip)}${s.key != null ? ` key ${s.key}` : ''}${s.prefer ? ' prefer' : ''}${s.source ? ` source ${s.source}` : ''}`);
  if (B.tail.length) B.tail.push('!');
  return B;
}

// extra lines inside "interface X"
export function mgmtIfLines(i) {
  const L = [];
  if (i.proxyArp === false) L.push(' no ip proxy-arp');
  if (i.lldpTx === false) L.push(' no lldp transmit');
  if (i.lldpRx === false) L.push(' no lldp receive');
  if (i.servicePolicy?.input) L.push(` service-policy input ${i.servicePolicy.input}`);
  if (i.servicePolicy?.output) L.push(` service-policy output ${i.servicePolicy.output}`);
  return L;
}

// extra lines inside "line con 0" / "line vty a b"
export function mgmtLineLines(l) {
  const L = [];
  if (l.privLevel != null) L.push(` privilege level ${l.privLevel}`);
  if (l.loginAuth) L.push(` login authentication ${l.loginAuth}`);
  return L;
}
