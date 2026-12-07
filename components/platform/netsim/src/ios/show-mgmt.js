// "show" output for the management plane: NTP, clock, logging, SNMP, LLDP,
// SPAN, QoS (config only), AAA servers, users/privilege, interface details.
import { fmtIPv4 } from '../util/ip.js';
import { shortIf } from '../model.js';
import { addrOf, allAddrs, l3Ifaces } from '../engine/l3.js';
import { LEVELS, ntpState, deviceNow, fmtClock } from '../engine/services.js';
import { sortIf } from './show.js';

const ip = fmtIPv4;
const pad = (s, n) => String(s).padEnd(n);
const lpad = (s, n) => String(s).padStart(n);
const statusOf = (i) => (i.rt.err ? 'down' : i.rt.status);

// ---------------------------------------------------------------- NTP ----
function ntpTs(ms) {
  const sec = Math.floor(ms / 1000) + 2208988800;
  const frac = Math.floor(((ms % 1000) / 1000) * 0x100000000);
  return `${(sec >>> 0).toString(16).toUpperCase().padStart(8, '0')}.${(frac >>> 0).toString(16).toUpperCase().padStart(8, '0')}`;
}

export function showNtpStatus(net, d) {
  const st = ntpState(net, d);
  if (!st.synced) {
    return ['Clock is unsynchronized, stratum 16, no reference clock', 'nominal freq is 250.0000 Hz, actual freq is 250.0000 Hz, precision is 2**24',
      'reference time is 00000000.00000000 (00:00:00.000 UTC Mon Jan 1 1900)', 'clock offset is 0.0000 msec, root delay is 0.00 msec', 'root dispersion is 0.00 msec, peer dispersion is 0.00 msec'].join('\n');
  }
  const now = deviceNow(net, d);
  return [`Clock is synchronized, stratum ${st.stratum}, reference is ${st.ref}`, 'nominal freq is 250.0000 Hz, actual freq is 250.0000 Hz, precision is 2**24',
    `reference time is ${ntpTs(now - 12000)} (${fmtClock(net, d).replace(/^\*/, '')})`, 'clock offset is 0.0000 msec, root delay is 1.00 msec',
    'root dispersion is 2.00 msec, peer dispersion is 0.12 msec'].join('\n');
}

export function showNtpAssociations(net, d) {
  const st = ntpState(net, d);
  const L = ['  address         ref clock       st   when   poll reach  delay  offset   disp'];
  const row = (mark, addr, ref, s, when, reach, disp) => `${mark}${pad(addr, 16)}${pad(ref, 16)}${lpad(s, 3)}${lpad(when, 7)}${lpad(64, 7)}${lpad(reach, 6)}${lpad('0.000', 7)}${lpad('0.000', 8)}${lpad(disp, 7)}`;
  if (st.master && !st.assoc.some((a) => a.sel)) L.push(row('*~', '127.127.1.1', '.LOCL.', st.stratum - 1, 10, 377, '0.240'));
  for (const a of st.assoc) {
    const mark = `${a.sel ? '*' : a.cand ? '+' : ' '}~`;
    L.push(row(mark, ip(a.ip), a.ref, a.st, a.ok ? 21 : '-', a.ok ? a.reach : 0, a.ok ? '0.190' : '15937.'));
  }
  L.push(' * sys.peer, # selected, + candidate, - outlyer, x falseticker, ~ configured');
  return L.join('\n');
}

export function showClock(net, d, detail) {
  const s = fmtClock(net, d);
  if (!detail) return s;
  const st = ntpState(net, d);
  return `${s}\nTime source is ${st.synced && !st.master ? 'NTP' : d.cfg.mgmt?.clock.set ? 'user configuration' : 'hardware calendar'}`;
}

// ------------------------------------------------------------ logging ----
export function showLogging(d) {
  const m = d.cfg.mgmt;
  const lg = m?.logging || { on: true, buffered: null, console: null, monitor: null, trap: 6, trapOff: false, hosts: [] };
  const rt = d.rt.mgmt || { logged: 0, trapLogged: 0, sent: {} };
  const lvl = (v) => (v === false ? 'disabled' : `level ${LEVELS[v ?? 7]}`);
  const bufLvl = lg.buffered === false ? null : lg.buffered ?? 7;
  const buf = bufLvl == null ? [] : d.rt.logs.filter((e) => (e.sev ?? 6) <= bufLvl);
  const L = [`Syslog logging: ${lg.on ? 'enabled' : 'disabled'} (0 messages dropped, 0 flushes, 0 overruns)`, '',
    `    Console logging: ${lvl(lg.console)}, ${lg.console === false ? 0 : rt.logged} messages logged`,
    `    Monitor logging: ${lvl(lg.monitor)}, 0 messages logged`,
    `    Buffer logging:  ${lvl(lg.buffered)}, ${buf.length} messages logged`,
    `    Timestamp logging messages: ${m?.ts.log ? 'enabled' : 'disabled'}`, '',
    `    Trap logging: ${lg.trapOff ? 'disabled' : `level ${LEVELS[lg.trap]}`}, ${rt.trapLogged} message lines logged`];
  for (const h of lg.hosts) L.push(`        Logging to ${ip(h.ip)}  (udp port ${h.port || 514}), ${rt.sent[h.ip] || 0} message lines logged`);
  if (lg.source) L.push(`        Logging Source-Interface: ${lg.source}`);
  L.push('', `Log Buffer (${lg.bufSize || 8192} bytes):`, '');
  for (const e of buf) L.push(e.text || e.msg);
  return L.join('\n');
}

// --------------------------------------------------------------- SNMP ----
export function showSnmp(d) {
  const sn = d.cfg.mgmt?.snmp;
  if (!sn || (!sn.communities.length && !sn.hosts.length)) return '%SNMP agent not enabled';
  const L = [`Chassis: ${d.baseMac.replace(/\./g, '').toUpperCase()}`];
  if (sn.contact) L.push(`Contact: ${sn.contact}`);
  if (sn.location) L.push(`Location: ${sn.location}`);
  L.push('0 SNMP packets input', '    0 Bad SNMP version errors', '    0 Unknown community name', '    0 Illegal operation for community name supplied',
    '0 SNMP packets output', '    0 Too big errors', '    0 No such name errors', '    0 Trap PDUs');
  if (sn.hosts.length) {
    L.push('', 'SNMP logging: enabled');
    for (const h of sn.hosts) L.push(`    Logging to ${ip(h.ip)}.162, 0/10, 0 sent, 0 dropped.`);
  } else L.push('', 'SNMP logging: disabled');
  return L.join('\n');
}

export function showSnmpCommunity(d) {
  const sn = d.cfg.mgmt?.snmp;
  if (!sn || !sn.communities.length) return '%SNMP agent not enabled';
  const L = [];
  for (const c of sn.communities) {
    L.push(`Community name: ${c.name}`, `Community Index: ${c.name}`, `Community SecurityName: ${c.name}`,
      `storage-type: nonvolatile\t active${c.acl ? `\taccess-list: ${c.acl}` : ''}\taccess: read-${c.mode === 'rw' ? 'write' : 'only'}`, '');
  }
  return L.join('\n');
}

export function showSnmpHost(d) {
  const sn = d.cfg.mgmt?.snmp;
  if (!sn) return '';
  const L = [];
  for (const h of sn.hosts) L.push(`Notification host: ${ip(h.ip)}\tudp-port: 162\ttype: ${h.informs ? 'inform' : 'trap'}`, `user: ${h.community}\tsecurity model: ${h.version === '2c' ? 'v2c' : 'v1'}`, '');
  return L.join('\n');
}

// --------------------------------------------------------------- LLDP ----
function lldpNeighbors(net, d) {
  const out = [];
  if (!d.cfg.lldpRun) return out;
  for (const i of sortIf(d.physicalPorts())) {
    if (i.rt.status !== 'up' || !i.rt.peer || i.lldpRx === false) continue;
    const pd = net.devices.get(i.rt.peer.dev);
    if (!pd || pd.isHost || !pd.cfg.lldpRun) continue;
    const pi = pd.iface(i.rt.peer.if);
    if (!pi || pi.lldpTx === false) continue;
    out.push({ i, pd, pi });
  }
  return out;
}

const capOf = (pd) => (pd.type === 'router' ? 'R' : pd.type === 'l3switch' ? 'B,R' : 'B');

export function showLldp(d) {
  if (!d.cfg.lldpRun) return '% LLDP is not enabled';
  const l = d.cfg.mgmt?.lldp || {};
  return ['', 'Global LLDP Information:', '    Status: ACTIVE', `    LLDP advertisements are sent every ${l.timer ?? 30} seconds`,
    `    LLDP hold time advertised is ${l.holdtime ?? 120} seconds`, `    LLDP interface reinitialisation delay is ${l.reinit ?? 2} seconds`].join('\n');
}

export function showLldpNeighbors(net, d, detail) {
  if (!d.cfg.lldpRun) return '% LLDP is not enabled';
  const list = lldpNeighbors(net, d);
  const hold = (pd) => pd.cfg.mgmt?.lldp.holdtime ?? 120;
  if (detail) {
    const L = [];
    for (const { i, pd, pi } of list) {
      const a = l3Ifaces(pd).map((x) => addrOf(pd, x)).find(Boolean);
      L.push('------------------------------------------------', `Local Intf: ${shortIf(i.name)}`, `Chassis id: ${pd.baseMac}`, `Port id: ${shortIf(pi.name)}`,
        `Port Description: ${pi.description || pi.name}`, `System Name: ${pd.cfg.hostname}`, '', 'System Description: ', 'xOC NetSim IOS-compatible Software, Version 15.4', '',
        `Time remaining: ${hold(pd) - 9} seconds`, `System Capabilities: ${pd.type === 'router' ? 'B,R' : capOf(pd)}`, `Enabled Capabilities: ${capOf(pd)}`,
        'Management Addresses:', `    IP: ${a ? ip(a.addr) : 'not advertised'}`, 'Auto Negotiation - not supported', 'Physical media capabilities - not advertised',
        'Media Attachment Unit type - not advertised', `Vlan ID: ${pi.switchport ? pi.accessVlan : '- not advertised'}`, '');
    }
    L.push('', `Total entries displayed: ${list.length}`);
    return L.join('\n');
  }
  const L = ['Capability codes:', '    (R) Router, (B) Bridge, (T) Telephone, (C) DOCSIS Cable Device', '    (W) WLAN Access Point, (P) Repeater, (S) Station, (O) Other', '',
    'Device ID           Local Intf     Hold-time  Capability      Port ID'];
  for (const { i, pd, pi } of list) L.push(`${pad(pd.cfg.hostname.slice(0, 19), 20)}${pad(shortIf(i.name), 15)}${pad(hold(pd), 11)}${pad(capOf(pd), 16)}${shortIf(pi.name)}`);
  L.push('', `Total entries displayed: ${list.length}`);
  return L.join('\n');
}

// --------------------------------------------------------------- SPAN ----
export function showMonitor(d, id) {
  const mon = d.cfg.mgmt?.monitor || {};
  const ids = id != null ? [String(id)] : Object.keys(mon);
  const L = [];
  for (const k of ids) {
    const s = mon[k];
    if (!s) continue;
    L.push(`Session ${k}`, '---------', `Type                     : Local Session`);
    const by = (dir) => s.sources.filter((x) => x.dir === dir).map((x) => shortIf(x.if)).join(',');
    if (s.sources.length) {
      L.push('Source Ports             : ');
      for (const [dir, label] of [['rx', 'RX Only'], ['tx', 'TX Only'], ['both', 'Both']]) if (by(dir)) L.push(`    ${pad(label, 21)}: ${by(dir)}`);
    }
    if (s.vlans.length) {
      L.push('Source VLANs             : ');
      for (const [dir, label] of [['rx', 'RX Only'], ['tx', 'TX Only'], ['both', 'Both']]) {
        const v = s.vlans.filter((x) => x.dir === dir).map((x) => x.v).join(',');
        if (v) L.push(`    ${pad(label, 21)}: ${v}`);
      }
    }
    if (s.dest) L.push(`Destination Ports        : ${shortIf(s.dest)}`, `    Encapsulation        : ${s.replicate ? 'Replicate' : 'Native'}`, '          Ingress        : Disabled');
    L.push('');
  }
  return L.join('\n');
}

// ---------------------------------------------------------------- QoS ----
export function fmtMatch(x) {
  const m = /^(ip )?dscp (.*)$/.exec(x);
  if (m) return `${m[1] || ''}dscp ${m[2].split(' ').map((v) => `${v} (${dscpNum(v)})`).join(' ')}`;
  return x;
}

const DSCP = { default: 0, ef: 46 };
for (let c = 1; c <= 4; c++) for (let p = 1; p <= 3; p++) DSCP[`af${c}${p}`] = c * 8 + p * 2;
for (let c = 0; c <= 7; c++) DSCP[`cs${c}`] = c * 8;
export function dscpNum(v) {
  const t = String(v).toLowerCase();
  if (/^\d+$/.test(t)) return +t <= 63 ? +t : null;
  return DSCP[t] ?? null;
}

export function showClassMap(d, name) {
  const q = d.cfg.mgmt?.qos || { classMaps: {} };
  const L = [];
  let id = 1;
  for (const [n, cm] of Object.entries(q.classMaps)) {
    const k = id++;
    if (name && n !== name) continue;
    L.push(` Class Map ${cm.type} ${n} (id ${k})`);
    if (cm.description) L.push(`   Description: ${cm.description}`);
    for (const x of cm.matches) L.push(`   Match ${fmtMatch(x)}`);
    L.push('');
  }
  if (!name || name === 'class-default') L.push(' Class Map match-any class-default (id 0)', '   Match any ', '');
  return L.join('\n');
}

function policyLines(pm, indent) {
  const L = [];
  for (const [cn, cl] of Object.entries(pm.classes)) {
    L.push(`${indent}Class ${cn}`);
    for (const a of Object.values(cl.actions)) L.push(`${indent}  ${a.replace(/^priority (\d+)$/, 'priority $1 (kbps)').replace(/^bandwidth (\d+)$/, 'bandwidth $1 (kbps)')}`);
  }
  return L;
}

export function showPolicyMap(d, name) {
  const q = d.cfg.mgmt?.qos || { policyMaps: {} };
  const L = [];
  for (const [n, pm] of Object.entries(q.policyMaps)) {
    if (name && n !== name) continue;
    L.push(`  Policy Map ${n}`, ...policyLines(pm, '    '), '');
  }
  return L.join('\n');
}

export function showPolicyMapIf(d, ifname, dir) {
  const q = d.cfg.mgmt?.qos || { policyMaps: {}, classMaps: {} };
  const L = [];
  for (const i of sortIf([...d.cfg.interfaces.values()])) {
    if (ifname && i.name !== ifname) continue;
    const sp = i.servicePolicy;
    if (!sp) continue;
    for (const k of ['input', 'output']) {
      if (!sp[k] || (dir && dir !== k)) continue;
      const pm = q.policyMaps[sp[k]];
      L.push(` ${i.name} `, '', `  Service-policy ${k}: ${sp[k]}`, '');
      const classes = { ...(pm?.classes || {}) };
      if (!classes['class-default']) classes['class-default'] = { actions: {} };
      for (const [cn, cl] of Object.entries(classes)) {
        const cm = q.classMaps[cn];
        L.push(`    Class-map: ${cn} (${cn === 'class-default' ? 'match-any' : cm?.type || 'match-all'})`, '      0 packets, 0 bytes', '      5 minute offered rate 0000 bps, drop rate 0000 bps');
        if (cn === 'class-default') L.push('      Match: any ');
        else for (const x of cm?.matches || []) L.push(`      Match: ${fmtMatch(x)}`);
        for (const a of Object.values(cl.actions)) L.push(`      ${a}`);
        L.push('');
      }
    }
  }
  return L.join('\n');
}

// ----------------------------------------------------------- AAA/users ----
export function showAaaServers(net, d) {
  const a = d.cfg.mgmt?.aaa;
  if (!a || !a.servers.length) return '';
  const st = d.rt.aaaStats || {};
  const L = [];
  for (const s of a.servers) {
    const k = `${s.proto}|${s.ip}`;
    const x = st[k] || { req: 0, acc: 0, rej: 0, err: 0 };
    L.push(`${s.proto === 'radius' ? 'RADIUS' : 'TACACS+'}: id ${a.servers.indexOf(s) + 1}, priority 1, host ${s.ip != null ? ip(s.ip) : 'unset'}, ${s.proto === 'radius' ? `auth-port ${s.authPort ?? 1645}, acct-port ${s.acctPort ?? 1646}` : `port ${s.port ?? 49}`}${s.name ? `, name ${s.name}` : ''}`,
      `     State: current ${x.err && !x.acc && !x.rej ? 'DEAD' : 'UP'}`, `     Authen: request ${x.req}, timeouts ${x.err}, failover 0`, `             Response: accept ${x.acc}, reject ${x.rej}`, '');
  }
  return L.join('\n');
}

export function levelOf(s) {
  if (s.mode === 'user') return s.privLevel != null && s.privLevel <= 1 ? s.privLevel : 1;
  return s.privLevel != null && s.privLevel >= 2 ? s.privLevel : 15;
}

export function showUsers(s) {
  const d = s.dev;
  const L = ['    Line       User       Host(s)              Idle       Location'];
  const me = s.via === 'console';
  L.push(`${me ? '*' : ' '}  0 con 0                idle                 00:00:00 `);
  const vty = (d.rt.vty || []).filter((x) => !x.closed);
  vty.forEach((x, k) => {
    L.push(`${x === s ? '*' : ' '}${lpad(2 + k, 3)} vty ${pad(k, 5)} ${pad(x.username || '', 10)} idle                 00:00:00 ${x.fromIp != null ? ip(x.fromIp) : ''}`);
  });
  L.push('', '  Interface    User               Mode         Idle     Peer Address');
  return L.join('\n');
}

// ------------------------------------------------------------ interfaces ----
export function showIfDescription(d) {
  const L = ['Interface                      Status         Protocol Description'];
  for (const i of sortIf([...d.cfg.interfaces.values()])) {
    const st = i.shutdown ? 'admin down' : statusOf(i);
    L.push(`${pad(shortIf(i.name), 31)}${pad(st, 15)}${pad(i.rt.proto || 'down', 9)}${i.description || ''}`);
  }
  return L.join('\n');
}

export function showIpInterface(d, only) {
  const out = [];
  for (const i of sortIf([...d.cfg.interfaces.values()])) {
    if (only && i.name !== only) continue;
    const L = [`${i.name} is ${i.rt.err ? 'down' : statusOf(i)}, line protocol is ${i.rt.proto}`];
    const a = addrOf(d, i);
    if (!a || (i.switchport && d.type !== 'router')) {
      L.push('  Internet protocol processing disabled');
      out.push(L.join('\n'));
      continue;
    }
    L.push(`  Internet address is ${ip(a.addr)}/${a.prefix}`, '  Broadcast address is 255.255.255.255', `  Address determined by ${i.dhcpClient ? 'DHCP' : 'setup command'}`, `  MTU is ${i.mtu || 1500} bytes`);
    for (const s2 of allAddrs(d, i).slice(1)) L.push(`  Secondary address ${ip(s2.addr)}/${s2.prefix}`);
    if (i.helpers?.length) L.push(`  Helper address${i.helpers.length > 1 ? 'es are' : ' is'} ${i.helpers.map(ip).join(', ')}`);
    else L.push('  Helper address is not set');
    L.push('  Directed broadcast forwarding is disabled');
    L.push(`  Outgoing access list is ${i.aclOut ?? 'not set'}`, `  Inbound  access list is ${i.aclIn ?? 'not set'}`);
    L.push(`  Proxy ARP is ${i.proxyArp === false ? 'disabled' : 'enabled'}`, '  Local Proxy ARP is disabled', '  Security level is default', '  Split horizon is enabled',
      '  ICMP redirects are always sent', '  ICMP unreachables are always sent');
    if (i.nat) L.push(`  IP NAT is enabled, interface in domain ${i.nat}`);
    else L.push('  IP NAT is disabled');
    L.push('  Policy routing is disabled');
    out.push(L.join('\n'));
  }
  if (only && !out.length) return null;
  return out.join('\n');
}
