// Configuration-mode commands.
import { parseIPv4, maskToPrefix, wildcardToPrefix, networkOf, inSubnet, classfulPrefix, prefixToMask, fmtIPv4, fmtIPv6, parseIPv6, eui64, linkLocal, v6Network } from '../util/ip.js';
import { normalizeIfName, ifType, shortIf } from '../model.js';
import { parseAclEntry } from '../engine/acl.js';
import { makeSecret, decodeType7 } from './secrets.js';
import { defaultVlanName } from './runconfig.js';

const IF_MODES = ['if'];
export const ROUTER_MODES = ['router-ospf', 'router-eigrp', 'router-rip', 'router-bgp'];

export function parseVlist(s) {
  const out = [];
  for (const part of String(s).split(',')) {
    if (!part) continue;
    const m = /^(\d+)(?:-(\d+))?$/.exec(part.trim());
    if (!m) return null;
    const a = Number(m[1]), b = m[2] ? Number(m[2]) : a;
    if (a < 1 || b > 4094 || b < a) return null;
    for (let v = a; v <= b; v++) out.push(v);
  }
  return out;
}

function areaVal(tok) {
  if (/^\d+$/.test(tok)) return { n: Number(tok), s: tok };
  const ip = parseIPv4(tok);
  if (ip != null) return { n: ip, s: tok };
  return null;
}

function secretArg(rest) {
  // "[0|5|7] value"
  const t = rest.trim().split(/\s+/);
  if (t.length >= 2 && (t[0] === '0' || t[0] === '5' || t[0] === '7')) return { type: t[0], value: t.slice(1).join(' ') };
  return { type: '0', value: rest.trim() };
}

function pwObj(rest) {
  const a = secretArg(rest);
  if (a.type === '7') return { plain: decodeType7(a.value) ?? a.value };
  if (a.type === '5') return { hash: a.value };
  return { plain: a.value };
}

export function parseIfRange(dev, spec) {
  const res = [];
  for (const part of spec.split(',')) {
    const p = part.trim().replace(/\s*-\s*/, '-');
    const m = /^([A-Za-z-]+\s*[\d/]*?)(\d+)(?:-(\d+))?$/.exec(p.replace(/\s+/g, ''));
    if (!m) return null;
    const base = m[1];
    const a = Number(m[2]), b = m[3] ? Number(m[3]) : a;
    for (let k = a; k <= b; k++) {
      const n = normalizeIfName(base + k);
      if (!n || !dev.cfg.interfaces.has(n)) return null;
      res.push(n);
    }
  }
  return res;
}

function vtpBump(d) {
  if (d.cfg.vtp.mode === 'server') d.cfg.vtp.revision++;
}

function ensureVlan(d, v) {
  if (!d.cfg.vlans.has(v)) {
    d.cfg.vlans.set(v, { name: defaultVlanName(v) });
    vtpBump(d);
    return true;
  }
  return false;
}

function ifs(s) {
  return s.ctx.ifaces.map((n) => s.dev.iface(n)).filter(Boolean);
}

const isSw = (d) => d.type === 'switch' || d.type === 'l3switch';

function sameRoutingProc(s) {
  const r = s.ctx.router;
  const c = s.dev.cfg;
  if (r.proto === 'ospf') return c.ospf[r.id];
  if (r.proto === 'eigrp') return c.eigrp[r.id];
  if (r.proto === 'rip') return c.rip;
  if (r.proto === 'bgp') return c.bgp;
  if (r.proto === 'ospfv3') return c.ospfv3[r.id];
  return null;
}

export function registerConfig(G) {
  const C = 'config';
  // ---------------- global ----------------
  G.add(C, 'hostname <name:WORD>', (s, a, neg) => { s.dev.cfg.hostname = neg ? (s.dev.type === 'router' ? 'Router' : 'Switch') : a.name; });
  G.add(C, 'enable secret <v:LINE>', (s, a, neg) => {
    if (neg) { s.dev.cfg.enableSecret = null; return; }
    const x = secretArg(a.v);
    s.dev.cfg.enableSecret = { hash: x.type === '5' ? x.value : makeSecret(x.value) };
    if (s.dev.cfg.enablePassword && s.dev.cfg.enablePassword.plain === x.value) return 'The enable secret you have chosen is the same as your enable password.\nThis is not recommended.  Re-enter the enable secret.';
  }, { id: 'ensec' });
  G.add(C, 'enable secret', (s, a, neg) => { if (neg) s.dev.cfg.enableSecret = null; }, { id: 'ensec', noOnly: true });
  G.add(C, 'enable password <v:LINE>', (s, a, neg) => { s.dev.cfg.enablePassword = neg ? null : pwObj(a.v); }, { id: 'enpw' });
  G.add(C, 'enable password', (s, a, neg) => { if (neg) s.dev.cfg.enablePassword = null; }, { id: 'enpw', noOnly: true });
  G.add(C, 'service password-encryption', (s, a, neg) => { s.dev.cfg.passwordEncryption = !neg; });
  G.add(C, 'service (timestamps|dhcp|config|tcp-keepalives-in|tcp-keepalives-out) [<x:LINE>]', (s, a, neg) => { if (a.has('dhcp')) s.dev.cfg.dhcp.service = !neg; });
  G.add(C, 'banner (motd|login|exec) <v:LINE>', (s, a, neg) => {
    if (neg) { s.dev.cfg.banner = null; return; }
    const v = a.v;
    const delim = v[0];
    const end = v.indexOf(delim, 1);
    if (end > 0) { s.dev.cfg.banner = v.slice(1, end); return; }
    s.dev.cfg.banner = v.slice(1);
    s.pending = { kind: 'banner', delim, buf: [v.slice(1)] };
    return `Enter TEXT message.  End with the character '${delim}'.`;
  });
  G.add(C, 'banner (motd|login|exec)', (s, a, neg) => { if (neg) s.dev.cfg.banner = null; }, { noOnly: true });
  G.add(C, 'ip (domain-name|domain name) <n:WORD>', (s, a, neg) => { s.dev.cfg.domainName = neg ? null : a.n; });
  G.add(C, 'ip (domain-lookup|domain lookup)', (s, a, neg) => { s.dev.cfg.domainLookup = !neg; });
  G.add(C, 'ip name-server <ip:A.B.C.D>', (s, a, neg) => { const c = s.dev.cfg; c.nameServers = c.nameServers.filter((x) => x !== a.ip); if (!neg) c.nameServers.push(a.ip); });
  G.add(C, 'ip host <n:WORD> <ip:A.B.C.D>', (s, a, neg) => { if (neg) delete s.dev.cfg.hosts[a.n.toLowerCase()]; else s.dev.cfg.hosts[a.n.toLowerCase()] = a.ip; });
  G.add(C, 'username <u:WORD> [privilege <p:0-15>] (secret|password) <v:LINE>', (s, a, neg) => {
    if (neg) { delete s.dev.cfg.users[a.u]; return; }
    const x = secretArg(a.v);
    const u = { privilege: a.p ?? null };
    if (a.has('secret')) { u.secret = true; u.hash = x.type === '5' ? x.value : makeSecret(x.value); u.password = x.type === '5' ? null : x.value; }
    else u.password = x.type === '7' ? decodeType7(x.value) : x.value;
    s.dev.cfg.users[a.u] = u;
  });
  G.add(C, 'username <u:WORD>', (s, a, neg) => { if (neg) delete s.dev.cfg.users[a.u]; }, { noOnly: true });
  G.add(C, 'crypto key generate rsa [general-keys] [modulus <m:360-4096>]', (s, a) => {
    const c = s.dev.cfg;
    if (/^(Router|Switch)$/.test(c.hostname)) return '% Please define a hostname other than Router.';
    if (!c.domainName) return '% Please define a domain-name first.';
    const fin = (bits) => {
      c.cryptoKey = { modulus: bits };
      if (!c.sshVersion && bits >= 768) c.sshVersionActive = 2;
      return `% Generating ${bits} bit RSA keys, keys will be non-exportable...[OK]\n*Mar 1 0:0:0.0: %SSH-5-ENABLED: SSH 1.99 has been enabled`;
    };
    const head = `The name for the keys will be: ${c.hostname}.${c.domainName}`;
    if (a.m) return `${head}\n\n${fin(a.m)}`;
    s.pending = { kind: 'ask', prompt: 'How many bits in the modulus [512]: ', cb: (v) => { const b = Number(v || 512); if (!(b >= 360 && b <= 4096)) return '% Key size must be between 360 and 4096'; return fin(b); } };
    return `${head}\nChoose the size of the key modulus in the range of 360 to 4096 for your\n  General Purpose Keys. Choosing a key modulus greater than 512 may take\n  a few minutes.\n`;
  });
  G.add(C, 'crypto key zeroize rsa', (s) => { s.dev.cfg.cryptoKey = null; });
  G.add(C, 'ip ssh version <v:1-2>', (s, a, neg) => { s.dev.cfg.sshVersion = neg ? null : a.v; });
  G.add(C, 'ip ssh time-out <v:1-120>', (s, a, neg) => { s.dev.cfg.sshTimeout = neg ? null : a.v; });
  G.add(C, 'ip ssh authentication-retries <v:0-5>', (s, a, neg) => { s.dev.cfg.sshRetries = neg ? null : a.v; });
  G.add(C, 'interface <if:INTF>', (s, a, neg) => enterInterface(s, a.if, neg));
  G.add(C, 'interface range <r:IFRANGE>', (s, a) => {
    const list = parseIfRange(s.dev, a.r);
    if (!list) return { invalidAt: 2 };
    s.setMode('if', { ifaces: list, range: true });
  });
  G.add(C, 'default interface <if:INTF>', (s, a) => {
    const i = s.dev.iface(a.if);
    if (!i) return { invalidAt: 2 };
    const fresh = s.makeIface(a.if);
    for (const k of Object.keys(fresh)) if (!['mac', 'rt', 'st', 'name'].includes(k)) i[k] = fresh[k];
    return `Interface ${a.if} set to default configuration`;
  });
  G.add(C, 'line (console|con|vty|aux) <a:0-15> [<b:0-15>]', (s, a) => {
    if (a.has('vty')) {
      const b = a.b ?? a.a;
      s.setMode('line', { line: { type: 'vty', from: a.a, to: b } });
    } else if (a.has('aux')) s.setMode('line', { line: { type: 'aux' } });
    else s.setMode('line', { line: { type: 'con' } });
  });
  G.add(C, 'ip routing', (s, a, neg) => {
    if (s.dev.type === 'switch') return { invalidAt: 1 };
    s.dev.cfg.ipRouting = !neg;
  });
  G.add(C, 'ipv6 unicast-routing', (s, a, neg) => { if (s.dev.type === 'switch') return { invalidAt: 1 }; s.dev.cfg.ipv6Routing = !neg; });
  G.add(C, 'ip default-gateway <ip:A.B.C.D>', (s, a, neg) => { s.dev.cfg.defaultGateway = neg ? null : a.ip; });
  G.add(C, 'ip default-gateway', (s, a, neg) => { if (neg) s.dev.cfg.defaultGateway = null; }, { noOnly: true });
  G.add(C, ['ip classless', 'ip cef', 'ip subnet-zero', 'ip http server', 'ip http secure-server'], () => {});
  G.add(C, 'ip route <net:A.B.C.D> <mask:A.B.C.D> <rest:LINE>', (s, a, neg) => ipRoute(s, a, neg));
  G.add(C, 'ip route <net:A.B.C.D> <mask:A.B.C.D>', (s, a, neg) => { if (neg) ipRoute(s, { ...a, rest: '' }, true); }, { noOnly: true });
  G.add(C, 'ipv6 route <p:X:X::X/n> <rest:LINE>', (s, a, neg) => {
    const t = a.rest.trim().split(/\s+/);
    let ifname = null, nh = null;
    const n1 = normalizeIfName(t[0]);
    if (n1 && s.dev.cfg.interfaces.has(n1)) { ifname = n1; if (t[1]) nh = parseIPv6(t[1]); } else nh = parseIPv6(t[0]);
    if (!ifname && nh == null) return { invalidAt: 3 };
    const c = s.dev.cfg;
    const net = v6Network(a.p.addr, a.p.len);
    c.static6 = c.static6.filter((x) => !(x.net === net && x.len === a.p.len && (x.nh === nh || x.ifname === ifname)));
    if (!neg) c.static6.push({ net, len: a.p.len, nh, ifname });
  });
  G.add(C, 'router ospf <id:1-65535> [vrf <vrf:WORD>]', (s, a, neg) => {
    const c = s.dev.cfg;
    if (!c.ipRouting && s.dev.type !== 'router') { if (s.dev.type === 'switch') return { invalidAt: 0 }; }
    if (neg) { delete c.ospf[a.id]; return; }
    if (a.vrf && !c.vrfs?.[a.vrf]) return `%VRF ${a.vrf} not configured`;
    if (!c.ospf[a.id]) c.ospf[a.id] = { networks: [], passive: new Set(), noPassive: new Set(), passiveDefault: false, routerId: null, areas: {}, redistribute: [], defaultOriginate: null, refBw: null, vrf: a.vrf || null };
    else if ((c.ospf[a.id].vrf || null) !== (a.vrf || null)) return `% Process ${a.id} is already configured ${c.ospf[a.id].vrf ? 'in VRF ' + c.ospf[a.id].vrf : 'in the global table'}`;
    s.setMode('router-ospf', { router: { proto: 'ospf', id: a.id } });
  });
  G.add(C, 'router eigrp <id:1-65535>', (s, a, neg) => {
    const c = s.dev.cfg;
    if (s.dev.type === 'switch') return { invalidAt: 0 };
    if (neg) { delete c.eigrp[a.id]; return; }
    if (!c.eigrp[a.id]) c.eigrp[a.id] = { networks: [], passive: new Set(), noPassive: new Set(), passiveDefault: false, routerId: null, redistribute: [], autoSummary: false };
    s.setMode('router-eigrp', { router: { proto: 'eigrp', id: a.id } });
  });
  G.add(C, 'router rip', (s, a, neg) => {
    const c = s.dev.cfg;
    if (s.dev.type === 'switch') return { invalidAt: 0 };
    if (neg) { c.rip = null; return; }
    if (!c.rip) c.rip = { version: null, networks: [], passive: new Set(), noPassive: new Set(), passiveDefault: false, redistribute: [], autoSummary: true, defaultOriginate: false };
    s.setMode('router-rip', { router: { proto: 'rip' } });
  });
  G.add(C, 'router bgp <as:1-4294967295>', (s, a, neg) => {
    const c = s.dev.cfg;
    if (s.dev.type === 'switch') return { invalidAt: 0 };
    if (neg) { if (c.bgp?.asn === a.as) c.bgp = null; return; }
    if (c.bgp && c.bgp.asn !== a.as) return `BGP is already running; AS is ${c.bgp.asn}`;
    if (!c.bgp) c.bgp = { asn: a.as, neighbors: {}, networks: [], redistribute: [], routerId: null };
    s.setMode('router-bgp', { router: { proto: 'bgp', id: a.as } });
  });
  G.add(C, 'ipv6 router ospf <id:1-65535>', (s, a, neg) => {
    const c = s.dev.cfg;
    if (neg) { delete c.ospfv3[a.id]; return; }
    if (!c.ospfv3[a.id]) c.ospfv3[a.id] = { routerId: null };
    s.setMode('router-ospfv3', { router: { proto: 'ospfv3', id: a.id } });
  });
  G.add(C, 'vlan <v:VLIST>', (s, a, neg) => {
    const d = s.dev;
    if (!isSw(d)) return { invalidAt: 0 };
    const list = parseVlist(a.v);
    if (!list) return { invalidAt: 1 };
    if (d.cfg.vtp.mode === 'client') return 'VTP VLAN configuration not allowed when device is in CLIENT mode.';
    if (neg) {
      for (const v of list) {
        if (v === 1 || (v >= 1002 && v <= 1005)) return `Default VLAN ${v} may not be deleted.`;
        if (d.cfg.vlans.delete(v)) vtpBump(d);
      }
      return;
    }
    for (const v of list) ensureVlan(d, v);
    s.setMode('vlan', { vlans: list });
  });
  G.add(C, 'vtp mode (server|client|transparent|off)', (s, a, neg) => {
    const v = s.dev.cfg.vtp;
    const m = neg ? 'server' : a.$kw[2];
    if (v.mode === m) return `Device mode already VTP ${m.toUpperCase()}.`;
    v.mode = m;
    if (m === 'transparent' || m === 'off') v.revision = 0;
    return `Setting device to VTP ${m.toUpperCase()} mode.`;
  });
  G.add(C, 'vtp domain <n:WORD>', (s, a) => {
    const v = s.dev.cfg.vtp;
    if (v.domain === a.n) return `Domain name already set to ${a.n}.`;
    const old = v.domain || 'NULL'; // the previous name, NULL when none was set
    v.domain = a.n;
    v.revision = 0;
    return `Changing VTP domain name from ${old} to ${a.n}`;
  });
  G.add(C, 'vtp password <p:WORD>', (s, a, neg) => { s.dev.cfg.vtp.password = neg ? null : a.p; return neg ? undefined : `Setting device VLAN database password to ${a.p}`; });
  G.add(C, 'vtp version <v:1-3>', (s, a) => { s.dev.cfg.vtp.version = a.v; });
  G.add(C, 'spanning-tree mode (pvst|rapid-pvst|mst)', (s, a, neg) => { s.dev.cfg.stp.mode = neg ? 'pvst' : a.$kw[2]; });
  G.add(C, 'spanning-tree vlan <v:VLIST> priority <p:0-61440>', (s, a, neg) => {
    const list = parseVlist(a.v);
    if (!list) return { invalidAt: 2 };
    if (!neg && a.p % 4096) return '% Bridge Priority must be in increments of 4096.\n% Allowed values are:\n  0     4096  8192  12288 16384 20480 24576 28672\n  32768 36864 40960 45056 49152 53248 57344 61440';
    for (const v of list) { if (neg) delete s.dev.cfg.stp.priority[v]; else s.dev.cfg.stp.priority[v] = a.p; }
  });
  G.add(C, 'spanning-tree vlan <v:VLIST> root (primary|secondary)', (s, a, neg) => {
    const list = parseVlist(a.v);
    if (!list) return { invalidAt: 2 };
    if (!neg && a.has('primary') && s.net.dirty) s.net.update(); // read the current root of each VLAN
    for (const v of list) {
      if (neg) { delete s.dev.cfg.stp.priority[v]; continue; }
      if (!a.has('primary')) { s.dev.cfg.stp.priority[v] = 28672; continue; }
      // Cisco: 24576, or 4096 less than the current root's priority when the root is already at 24576 or lower
      let p = 24576;
      const st = s.dev.rt.stp?.[v];
      if (st && !st.isRoot && st.root) {
        const rootBase = st.root.prio - v;
        if (rootBase < 24576 || (rootBase === 24576 && st.root.mac < st.bid.mac)) p = Math.max(0, rootBase - 4096);
      }
      s.dev.cfg.stp.priority[v] = p;
    }
  });
  G.add(C, 'spanning-tree vlan <v:VLIST>', (s, a, neg) => {
    const list = parseVlist(a.v);
    if (!list) return { invalidAt: 2 };
    for (const v of list) { if (neg) s.dev.cfg.stp.disabled.add(v); else s.dev.cfg.stp.disabled.delete(v); }
  });
  G.add(C, 'spanning-tree portfast default', (s, a, neg) => { s.dev.cfg.stp.portfastDefault = !neg; });
  G.add(C, 'spanning-tree portfast bpduguard default', (s, a, neg) => { s.dev.cfg.stp.bpduguardDefault = !neg; });
  G.add(C, 'access-list <n:1-2699> <rest:LINE>', (s, a, neg) => numberedAcl(s, a, neg));
  G.add(C, 'access-list <n:1-2699>', (s, a, neg) => { if (neg) delete s.dev.cfg.acls[String(a.n)]; }, { noOnly: true });
  // renumber the entries from <start> by <inc> (IP Access List Entry Sequence Numbering)
  G.add(C, 'ip access-list resequence <n:WORD> <start:1-2147483647> <inc:1-2147483647>', (s, a, neg) => {
    if (neg) return;
    const acl = s.dev.cfg.acls[a.n];
    if (!acl) return `%Access list ${a.n} does not exist`;
    let k = 0, last = 0;
    for (const e of acl.entries) {
      if (e.remark != null) { e.seq = last + 0.001; last = e.seq; continue; }
      e.seq = a.start + k * a.inc; last = e.seq; k++;
    }
  });
  G.add(C, 'ip access-list (standard|extended) <n:WORD>', (s, a, neg) => {
    const type = a.has('standard') ? 'standard' : 'extended';
    const c = s.dev.cfg;
    if (neg) { delete c.acls[a.n]; return; }
    if (/^\d+$/.test(a.n)) {
      const num = Number(a.n);
      const std = (num >= 1 && num <= 99) || (num >= 1300 && num <= 1999);
      if (std !== (type === 'standard')) return { invalidAt: 3 };
    }
    if (!c.acls[a.n]) c.acls[a.n] = { type, entries: [] };
    s.setMode(type === 'standard' ? 'std-nacl' : 'ext-nacl', { acl: a.n });
  });
  G.add(C, 'ipv6 access-list <n:WORD>', (s, a, neg) => {
    if (neg) { delete s.dev.cfg.acls6[a.n]; return; }
    if (!s.dev.cfg.acls6[a.n]) s.dev.cfg.acls6[a.n] = { entries: [] };
    s.setMode('ipv6-acl', { acl6: a.n });
  });
  G.add(C, 'ip nat pool <n:WORD> <a:A.B.C.D> <b:A.B.C.D> (netmask <m:A.B.C.D>|prefix-length <p:1-32>)', (s, a, neg) => {
    if (neg) { delete s.dev.cfg.nat.pools[a.n]; return; }
    const prefix = a.m != null ? maskToPrefix(a.m) : a.p;
    if (prefix < 0) return '%Pool ' + a.n + ' mask ' + fmtIPv4(a.m) + ' is invalid.';
    if (!inSubnet(a.a, a.b, prefix)) return `%Start and end addresses on different subnets`;
    s.dev.cfg.nat.pools[a.n] = { start: a.a, end: a.b, prefix };
  });
  G.add(C, 'ip nat pool <n:WORD>', (s, a, neg) => { if (neg) delete s.dev.cfg.nat.pools[a.n]; }, { noOnly: true });
  G.add(C, 'ip nat inside source <rest:LINE>', (s, a, neg) => natRule(s, a.rest, neg));
  G.add(C, 'ip nat translation timeout <t:NUM>', () => {});
  G.add(C, 'ip dhcp pool <n:WORD>', (s, a, neg) => {
    const c = s.dev.cfg;
    if (neg) { delete c.dhcp.pools[a.n]; return; }
    if (!c.dhcp.pools[a.n]) c.dhcp.pools[a.n] = { network: null, prefix: null, defaultRouter: [], dns: [], domain: null };
    s.setMode('dhcp', { pool: a.n });
  });
  G.add(C, 'ip dhcp excluded-address <a:A.B.C.D> [<b:A.B.C.D>]', (s, a, neg) => {
    const c = s.dev.cfg.dhcp;
    const b = a.b ?? a.a;
    c.excluded = c.excluded.filter(([x, y]) => !(x === a.a && (y ?? x) === b));
    if (!neg) c.excluded.push([a.a, b]);
  });
  G.add(C, 'cdp run', (s, a, neg) => { s.dev.cfg.cdpRun = !neg; });
  G.add(C, 'lldp run', (s, a, neg) => { s.dev.cfg.lldpRun = !neg; });
  G.add(C, 'key chain <n:WORD>', (s, a, neg) => {
    if (neg) { delete s.dev.cfg.keychains[a.n]; return; }
    if (!s.dev.cfg.keychains[a.n]) s.dev.cfg.keychains[a.n] = { keys: {} };
    s.setMode('keychain', { keychain: a.n });
  });
  // logging, ntp, snmp-server, aaa, clock timezone: real handlers in config-mgmt.js
  G.add(C, ['errdisable <x:LINE>', 'mac address-table <x:LINE>', 'license <x:LINE>', 'login <x:LINE>', 'archive', 'boot <x:LINE>', 'security <x:LINE>'], (s, a, neg, raw) => {
    const line = raw.trim();
    const c = s.dev.cfg;
    const base = line.replace(/^no\s+/, '');
    c.unknown = c.unknown.filter((x) => x !== base);
    if (!neg) c.unknown.push(base);
  });

  // ---------------- interface ----------------
  const I = IF_MODES;
  G.add(I, 'description <t:LINE>', (s, a, neg) => { for (const i of ifs(s)) i.description = neg ? '' : a.t; });
  G.add(I, 'description', (s, a, neg) => { if (neg) for (const i of ifs(s)) i.description = ''; }, { noOnly: true });
  G.add(I, 'shutdown', (s, a, neg) => { for (const i of ifs(s)) { i.shutdown = !neg; if (neg && i.st?.err) i.st.err = null; } });
  G.add(I, 'ip address <ip:A.B.C.D> <m:A.B.C.D> [secondary]', (s, a, neg) => ipAddress(s, a, neg));
  G.add(I, 'ip address dhcp', (s, a, neg) => { for (const i of ifs(s)) { if (i.switchport) return { invalidAt: 0 }; i.dhcpClient = !neg; if (!neg) i.ip = null; if (neg && i.st) i.st.dhcp = null; } });
  G.add(I, 'ip address', (s, a, neg) => { if (neg) for (const i of ifs(s)) { i.ip = null; i.secondary = []; i.dhcpClient = false; } }, { noOnly: true });
  G.add(I, 'switchport', (s, a, neg) => {
    for (const i of ifs(s)) {
      if (s.dev.type !== 'l3switch' && neg) return { invalidAt: 0 };
      if (s.dev.type === 'router') return { invalidAt: 0 };
      if (i.kind !== 'eth' && i.kind !== 'po') return { invalidAt: 0 };
      i.switchport = !neg;
      if (neg) { i.mode = null; } else { i.mode = i.mode || 'dynamic auto'; i.ip = null; }
    }
  });
  G.add(I, 'switchport mode (access|trunk|dynamic (auto|desirable))', (s, a, neg) => {
    for (const i of ifs(s)) {
      if (!i.switchport) return { invalidAt: 0 };
      if (neg) { i.mode = 'dynamic auto'; continue; }
      const m = a.has('access') ? 'access' : a.has('trunk') ? 'trunk' : a.has('desirable') ? 'dynamic desirable' : 'dynamic auto';
      if (m === 'trunk' && s.dev.type === 'l3switch' && i.trunkEncap !== 'dot1q') return 'Command rejected: An interface whose trunk encapsulation is "Auto" can not be configured to "trunk" mode.';
      if (m !== 'access' && i.portSecurity?.enabled) return `Command rejected: ${i.name} is a port-security enabled port.`;
      i.mode = m;
    }
  });
  G.add(I, 'switchport access vlan <v:1-4094>', (s, a, neg) => {
    const out = [];
    for (const i of ifs(s)) {
      if (!i.switchport) return { invalidAt: 0 };
      i.accessVlan = neg ? 1 : a.v;
    }
    if (!neg && !s.dev.cfg.vlans.has(a.v)) {
      if (s.dev.cfg.vtp.mode === 'client') return '% Access VLAN does not exist.';
      ensureVlan(s.dev, a.v);
      out.push(`% Access VLAN does not exist. Creating vlan ${a.v}`);
    }
    return out.join('\n') || undefined;
  });
  G.add(I, 'switchport access vlan', (s, a, neg) => { if (neg) for (const i of ifs(s)) i.accessVlan = 1; }, { noOnly: true });
  G.add(I, 'switchport voice vlan <v:1-4094>', (s, a, neg) => { for (const i of ifs(s)) i.voiceVlan = neg ? null : a.v; if (!neg) ensureVlan(s.dev, a.v); });
  G.add(I, 'switchport trunk native vlan <v:1-4094>', (s, a, neg) => { for (const i of ifs(s)) i.nativeVlan = neg ? 1 : a.v; });
  G.add(I, 'switchport trunk native vlan', (s, a, neg) => { if (neg) for (const i of ifs(s)) i.nativeVlan = 1; }, { noOnly: true });
  G.add(I, 'switchport trunk allowed vlan (add <x:VLIST>|remove <y:VLIST>|except <z:VLIST>|all|none|<w:VLIST>)', (s, a, neg) => {
    for (const i of ifs(s)) {
      if (neg || a.has('all')) { i.allowed = null; continue; }
      if (a.has('none')) { i.allowed = new Set(); continue; }
      const all = () => new Set(Array.from({ length: 4094 }, (_, k) => k + 1));
      if (a.x) { const l = parseVlist(a.x); if (!l) return { invalidAt: 4 }; if (i.allowed) for (const v of l) i.allowed.add(v); continue; }
      if (a.y) { const l = parseVlist(a.y); if (!l) return { invalidAt: 4 }; const cur = i.allowed || all(); for (const v of l) cur.delete(v); i.allowed = cur; continue; }
      if (a.z) { const l = parseVlist(a.z); if (!l) return { invalidAt: 4 }; const cur = all(); for (const v of l) cur.delete(v); i.allowed = cur; continue; }
      const l = parseVlist(a.w);
      if (!l) return { invalidAt: 4 };
      i.allowed = new Set(l);
    }
  });
  G.add(I, 'switchport trunk allowed vlan', (s, a, neg) => { if (neg) for (const i of ifs(s)) i.allowed = null; }, { noOnly: true });
  G.add(I, 'switchport trunk encapsulation (dot1q|isl|negotiate)', (s, a, neg) => {
    if (s.dev.type !== 'l3switch') return { invalidAt: 2 };
    for (const i of ifs(s)) {
      i.trunkEncap = neg ? 'negotiate' : a.has('dot1q') ? 'dot1q' : a.has('isl') ? 'isl' : 'negotiate';
      if (i.trunkEncap !== 'dot1q' && i.mode === 'trunk') { i.mode = 'dynamic auto'; }
    }
  });
  G.add(I, 'switchport nonegotiate', (s, a, neg) => {
    for (const i of ifs(s)) {
      if (!neg && (i.mode === 'dynamic auto' || i.mode === 'dynamic desirable')) return 'Command rejected: Conflict between \'nonegotiate\' and \'dynamic\' status.';
      i.nonegotiate = !neg;
    }
  });
  G.add(I, 'switchport port-security', (s, a, neg) => {
    for (const i of ifs(s)) {
      if (!i.switchport) return { invalidAt: 0 };
      if (!neg && i.mode !== 'access' && i.mode !== 'trunk') return `Command rejected: ${i.name} is a dynamic port.`;
      if (!i.portSecurity) i.portSecurity = { enabled: false, max: 1, violation: 'shutdown', sticky: false, macs: [] };
      i.portSecurity.enabled = !neg;
      if (neg) i.st.secureMacs = [];
    }
  });
  G.add(I, 'switchport port-security maximum <n:1-132>', (s, a, neg) => { for (const i of ifs(s)) { psec(i).max = neg ? 1 : a.n; } });
  G.add(I, 'switchport port-security violation (shutdown|restrict|protect)', (s, a, neg) => { for (const i of ifs(s)) psec(i).violation = neg ? 'shutdown' : a.$kw[3]; });
  G.add(I, 'switchport port-security mac-address sticky [<m:MAC>]', (s, a, neg) => {
    for (const i of ifs(s)) {
      const p = psec(i);
      if (a.m) { const m = fmtMac(a.m); p.macs = p.macs.filter((x) => x.mac !== m); if (!neg) p.macs.push({ mac: m, sticky: true }); }
      else { p.sticky = !neg; if (neg) p.macs = p.macs.filter((x) => !x.sticky); else { for (const m of i.st.secureMacs) p.macs.push({ mac: m, sticky: true }); i.st.secureMacs = []; } }
    }
  });
  G.add(I, 'switchport port-security mac-address <m:MAC>', (s, a, neg) => {
    for (const i of ifs(s)) { const p = psec(i); const m = fmtMac(a.m); p.macs = p.macs.filter((x) => x.mac !== m); if (!neg) p.macs.push({ mac: m, sticky: false }); }
  });
  G.add(I, 'spanning-tree portfast [(trunk|disable)]', (s, a, neg) => {
    for (const i of ifs(s)) i.stp.portfast = neg ? false : a.has('trunk') ? 'trunk' : a.has('disable') ? 'disable' : true;
    if (!neg && !a.has('disable')) return '%Warning: portfast should only be enabled on ports connected to a single\n host. Connecting hubs, concentrators, switches, bridges, etc... to this\n interface  when portfast is enabled, can cause temporary bridging loops.\n Use with CAUTION\n\n%Portfast has been configured on ' + s.ctx.ifaces.map(shortIf).join(', ') + ' but will only\n have effect when the interface is in a non-trunking mode.';
  });
  G.add(I, 'spanning-tree bpduguard (enable|disable)', (s, a, neg) => { for (const i of ifs(s)) i.stp.bpduguard = neg ? null : a.has('enable'); });
  G.add(I, 'spanning-tree bpduguard', (s, a, neg) => { if (neg) for (const i of ifs(s)) i.stp.bpduguard = null; }, { noOnly: true });
  G.add(I, 'spanning-tree guard (root|none)', (s, a, neg) => { for (const i of ifs(s)) i.stp.guard = !neg && a.has('root') ? 'root' : null; }); // [threat] root guard (src/engine/l2.js rogueBpdu)
  G.add(I, 'spanning-tree guard', (s, a, neg) => { if (neg) for (const i of ifs(s)) i.stp.guard = null; }, { noOnly: true });
  G.add(I, 'spanning-tree cost <c:1-200000000>', (s, a, neg) => { for (const i of ifs(s)) i.stp.cost = neg ? null : a.c; });
  G.add(I, 'spanning-tree port-priority <p:0-240>', (s, a, neg) => { for (const i of ifs(s)) i.stp.priority = neg ? 128 : a.p; });
  G.add(I, 'spanning-tree vlan <v:VLIST> cost <c:1-200000000>', (s, a, neg) => { const l = parseVlist(a.v) || []; for (const i of ifs(s)) for (const v of l) { if (neg) delete i.stp.vlanCost[v]; else i.stp.vlanCost[v] = a.c; } });
  // per-VLAN port priority (PVST+): only the listed VLANs change; the others keep "spanning-tree port-priority"
  G.add(I, 'spanning-tree vlan <v:VLIST> port-priority <p:0-240>', (s, a, neg) => {
    const l = parseVlist(a.v);
    if (!l) return { invalidAt: 2 };
    for (const i of ifs(s)) { i.stp.vlanPrio ||= {}; for (const v of l) { if (neg) delete i.stp.vlanPrio[v]; else i.stp.vlanPrio[v] = a.p; } }
  });
  G.add(I, 'channel-group <g:1-64> mode (on|active|passive|desirable|auto)', (s, a, neg) => {
    const out = [];
    for (const i of ifs(s)) {
      if (neg) { i.channel = null; continue; }
      i.channel = { group: a.g, mode: a.$kw[2] };
      const pn = `Port-channel${a.g}`;
      if (!s.dev.cfg.interfaces.has(pn)) {
        const po = s.dev.ensureIface(pn);
        po.switchport = i.switchport;
        po.mode = i.mode; po.accessVlan = i.accessVlan; po.nativeVlan = i.nativeVlan; po.allowed = i.allowed ? new Set(i.allowed) : null; po.trunkEncap = i.trunkEncap;
        po.nonegotiate = !!i.nonegotiate; // the new Port-channel takes the first member's switchport settings
        po.shutdown = false;
        out.push(`Creating a port-channel interface Port-channel ${a.g}`);
      }
    }
    return out.join('\n') || undefined;
  });
  G.add(I, 'channel-group', (s, a, neg) => { if (neg) for (const i of ifs(s)) i.channel = null; }, { noOnly: true });
  G.add(I, 'channel-protocol (lacp|pagp)', () => {});
  G.add(I, 'encapsulation (dot1q|dot1Q) <v:1-4094> [native]', (s, a, neg) => {
    for (const i of ifs(s)) {
      if (!i.sub) return { invalidAt: 1 };
      i.dot1q = neg ? null : { vlan: a.v, native: a.has('native') };
    }
  });
  G.add(I, 'encapsulation (hdlc|ppp)', (s, a, neg) => {
    for (const i of ifs(s)) {
      if (i.kind !== 'serial') return { invalidAt: 1 };
      i.encapsulation = neg ? 'hdlc' : a.$kw[1];
      if (i.encapsulation !== 'ppp') i.ppp = null;
    }
  });
  G.add(I, 'ppp authentication (chap|pap) [(chap|pap)]', (s, a, neg) => { for (const i of ifs(s)) { if (i.encapsulation !== 'ppp') return { invalidAt: 0 }; i.ppp = { ...(i.ppp || {}), auth: neg ? null : a.$kw[2] }; } });
  G.add(I, 'ppp pap sent-username <u:WORD> password [<t:0-7>] <p:WORD>', (s, a, neg) => { for (const i of ifs(s)) i.ppp = { ...(i.ppp || {}), papUser: neg ? null : { user: a.u, password: a.p } }; });
  G.add(I, 'clock rate <r:300-8000000>', (s, a, neg) => {
    for (const i of ifs(s)) {
      if (i.kind !== 'serial') return { invalidAt: 0 };
      i.clockRate = neg ? null : a.r;
    }
  });
  G.add(I, 'clockrate <r:300-8000000>', (s, a, neg) => { for (const i of ifs(s)) if (i.kind === 'serial') i.clockRate = neg ? null : a.r; }, { hidden: true });
  G.add(I, 'bandwidth <b:1-10000000>', (s, a, neg) => { for (const i of ifs(s)) i.bandwidth = neg ? null : a.b; });
  G.add(I, 'delay <d:1-16777215>', (s, a, neg) => { for (const i of ifs(s)) i.delay = neg ? null : a.d; });
  G.add(I, '(speed|duplex) <v:WORD>', (s, a, neg) => { for (const i of ifs(s)) { if (a.has('speed')) i.speed = neg ? 'auto' : a.v; else i.duplex = neg ? 'auto' : a.v; } });
  G.add(I, '(mtu|ip mtu) <m:68-9216>', (s, a, neg) => { for (const i of ifs(s)) i.mtu = neg ? null : a.m; });
  G.add(I, 'ip ospf cost <c:1-65535>', (s, a, neg) => { for (const i of ifs(s)) i.ospf.cost = neg ? null : a.c; });
  G.add(I, 'ip ospf priority <p:0-255>', (s, a, neg) => { for (const i of ifs(s)) i.ospf.priority = neg ? 1 : a.p; });
  G.add(I, 'ip ospf hello-interval <h:1-65535>', (s, a, neg) => { for (const i of ifs(s)) i.ospf.hello = neg ? null : a.h; });
  G.add(I, 'ip ospf dead-interval <h:1-65535>', (s, a, neg) => { for (const i of ifs(s)) i.ospf.dead = neg ? null : a.h; });
  // [labs-a] "no ip ospf hello-interval" etc. without the old value, as IOS accepts
  G.add(I, 'ip ospf (hello-interval|dead-interval|cost|priority|authentication-key)', (s, a, neg) => {
    if (!neg) return '% Incomplete command.';
    const k = { 'hello-interval': 'hello', 'dead-interval': 'dead', cost: 'cost', priority: 'priority', 'authentication-key': 'key' }[a.$kw[2]];
    for (const i of ifs(s)) i.ospf[k] = k === 'priority' ? 1 : null;
  }, { noOnly: true });
  G.add(I, 'ip ospf network (point-to-point|broadcast|non-broadcast|point-to-multipoint)', (s, a, neg) => { for (const i of ifs(s)) i.ospf.network = neg ? null : a.$kw[3]; });
  G.add(I, 'ip ospf authentication [(message-digest|null)]', (s, a, neg) => { for (const i of ifs(s)) i.ospf.auth = neg ? null : a.has('message-digest') ? 'md5' : a.has('null') ? 'null' : 'plain'; });
  G.add(I, 'ip ospf authentication-key <k:WORD>', (s, a, neg) => { for (const i of ifs(s)) i.ospf.key = neg ? null : a.k; });
  G.add(I, 'ip ospf message-digest-key <id:1-255> md5 [<t:0-7>] <k:WORD>', (s, a, neg) => { for (const i of ifs(s)) { if (neg) delete i.ospf.md5[a.id]; else i.ospf.md5[a.id] = a.k; } });
  G.add(I, 'ip ospf <pid:1-65535> area <ar:WORD>', (s, a, neg) => {
    const av = areaVal(a.ar);
    if (!av) return { invalidAt: 4 };
    for (const i of ifs(s)) { if (neg) { i.ospf.pid = null; i.ospf.area = null; } else { i.ospf.pid = a.pid; i.ospf.area = av.n; } }
    if (!neg && !s.dev.cfg.ospf[a.pid]) s.dev.cfg.ospf[a.pid] = { networks: [], passive: new Set(), noPassive: new Set(), passiveDefault: false, routerId: null, areas: {}, redistribute: [], defaultOriginate: null };
  });
  G.add(I, 'ip nat (inside|outside)', (s, a, neg) => { for (const i of ifs(s)) i.nat = neg ? null : a.$kw[2]; });
  G.add(I, 'ip access-group <n:WORD> (in|out)', (s, a, neg) => {
    for (const i of ifs(s)) {
      if (i.switchport && s.dev.type !== 'l3switch') return { invalidAt: 0 };
      if (a.has('in')) i.aclIn = neg ? null : a.n; else i.aclOut = neg ? null : a.n;
    }
  });
  G.add(I, 'ip helper-address <ip:A.B.C.D>', (s, a, neg) => { for (const i of ifs(s)) { i.helpers = i.helpers.filter((x) => x !== a.ip); if (!neg) i.helpers.push(a.ip); } });
  G.add(I, 'ip summary-address eigrp <as:1-65535> <n:A.B.C.D> <m:A.B.C.D>', (s, a, neg) => {
    for (const i of ifs(s)) { i.summaries = (i.summaries || []).filter((x) => !(x.as === a.as && x.net === a.n)); if (!neg) i.summaries.push({ as: a.as, net: a.n, len: maskToPrefix(a.m) }); }
  });
  G.add(I, 'ip authentication mode eigrp <as:1-65535> md5', (s, a, neg) => { for (const i of ifs(s)) { const e = (i.eigrp.auth ||= {}); e[a.as] = { ...(e[a.as] || {}), mode: neg ? null : 'md5' }; } });
  G.add(I, 'ip authentication key-chain eigrp <as:1-65535> <k:WORD>', (s, a, neg) => { for (const i of ifs(s)) { const e = (i.eigrp.auth ||= {}); e[a.as] = { ...(e[a.as] || {}), keychain: neg ? null : a.k }; } });
  G.add(I, 'standby version <v:1-2>', (s, a, neg) => { for (const i of ifs(s)) i.standbyVersion = neg ? 1 : a.v; });
  G.add(I, 'standby [<g:0-4095>] ip [<ip:A.B.C.D>]', (s, a, neg) => standby(s, a, neg, (g) => { g.ip = neg ? null : a.ip ?? null; }));
  G.add(I, 'standby [<g:0-4095>] priority <p:0-255>', (s, a, neg) => standby(s, a, neg, (g) => { g.priority = neg ? null : a.p; }));
  G.add(I, 'standby [<g:0-4095>] preempt [<x:LINE>]', (s, a, neg) => standby(s, a, neg, (g) => { g.preempt = !neg; }));
  // interface tracking: "standby 1 track Gi0/1 20" (older form) or "standby 1 track Gi0/1 decrement 20"
  G.add(I, 'standby [<g:0-4095>] track <t:INTF> [(decrement <kd:1-255>|<dec:1-255>)]', (s, a, neg) => standby(s, a, neg, (g) => {
    g.track = (g.track || []).filter((x) => x.if !== a.t);
    if (!neg) g.track.push(a.kd != null ? { if: a.t, dec: a.kd, kw: true } : { if: a.t, dec: a.dec ?? null });
  }));
  // hello/hold timers ("standby 10 timers 1 3", "timers msec 250 msec 750"), group name, authentication text
  G.add(I, 'standby [<g:0-4095>] timers <h:1-254> <hd:2-255>', (s, a, neg) => standby(s, a, neg, (g) => {
    if (!neg && a.hd <= a.h) return; // the hold time must be greater than the hello time
    g.timers = neg ? null : { hello: a.h, hold: a.hd };
  }));
  G.add(I, 'standby [<g:0-4095>] timers <x:LINE>', (s, a, neg) => standby(s, a, neg, (g) => { g.timers = neg ? null : { text: a.x.trim() }; }));
  G.add(I, 'standby [<g:0-4095>] name <x:WORD>', (s, a, neg) => standby(s, a, neg, (g) => { g.name = neg ? null : a.x; }));
  G.add(I, 'standby [<g:0-4095>] authentication <x:LINE>', (s, a, neg) => standby(s, a, neg, (g) => { g.auth = neg ? null : a.x.trim(); }));
  G.add(I, 'ipv6 enable', (s, a, neg) => { for (const i of ifs(s)) i.ipv6Enabled = !neg; });
  G.add(I, 'ipv6 address <p:X:X::X/n> [eui-64]', (s, a, neg) => {
    for (const i of ifs(s)) {
      if (i.switchport) return { invalidAt: 0 };
      const eui = a.has('eui-64');
      const addr = eui ? eui64(a.p.addr, i.mac) : a.p.addr;
      i.ipv6 = i.ipv6.filter((x) => !(x.cfgAddr === a.p.addr && x.len === a.p.len) && x.addr !== addr);
      if (!neg) i.ipv6.push({ addr, cfgAddr: a.p.addr, len: a.p.len, eui64: eui });
    }
  });
  G.add(I, 'ipv6 address <a:X:X::X> link-local', (s, a, neg) => { for (const i of ifs(s)) { i.ipv6 = i.ipv6.filter((x) => !x.linkLocal); if (!neg) i.ipv6.push({ addr: a.a, len: 64, linkLocal: true }); } });
  G.add(I, 'ipv6 address autoconfig [default]', (s, a, neg) => { for (const i of ifs(s)) i.ipv6Autoconfig = !neg; });
  G.add(I, 'ipv6 ospf <pid:1-65535> area <ar:WORD>', (s, a, neg) => {
    const av = areaVal(a.ar);
    if (!av) return { invalidAt: 4 };
    for (const i of ifs(s)) i.ospfv3 = neg ? null : { pid: a.pid, area: av.n };
    if (!neg && !s.dev.cfg.ospfv3[a.pid]) s.dev.cfg.ospfv3[a.pid] = { routerId: null };
  });
  G.add(I, 'ipv6 traffic-filter <n:WORD> (in|out)', (s, a, neg) => { for (const i of ifs(s)) i.ipv6TrafficIn = neg ? null : a.n; });
  G.add(I, 'tunnel source (<ip:A.B.C.D>|<if:INTF>)', (s, a, neg) => { for (const i of ifs(s)) { if (i.kind !== 'tunnel') return { invalidAt: 0 }; i.tunnel = { ...(i.tunnel || {}), source: neg ? null : a.if ?? null, sourceIp: neg ? null : a.ip ?? null }; } });
  G.add(I, 'tunnel destination <ip:A.B.C.D>', (s, a, neg) => { for (const i of ifs(s)) { if (i.kind !== 'tunnel') return { invalidAt: 0 }; i.tunnel = { ...(i.tunnel || {}), destination: neg ? null : a.ip }; } });
  // [ipsec] 'tunnel mode (gre ip|ipsec ipv4)' lives in config-crypto.js
  G.add(I, 'cdp enable', (s, a, neg) => { for (const i of ifs(s)) i.cdp = !neg; });
  G.add(I, 'negotiation auto', () => {});

  // ---------------- line ----------------
  const lines = (s) => {
    const L = s.dev.cfg.lines;
    const l = s.ctx.line;
    if (l.type === 'con') return [L.con];
    if (l.type === 'aux') return [{}];
    const out = [];
    for (let k = l.from; k <= l.to; k++) out.push(L.vty[k]);
    return out;
  };
  G.add('line', 'password <v:LINE>', (s, a, neg) => { for (const l of lines(s)) l.password = neg ? null : pwObj(a.v); });
  G.add('line', 'password', (s, a, neg) => { if (neg) for (const l of lines(s)) l.password = null; }, { noOnly: true });
  G.add('line', 'login [local]', (s, a, neg) => {
    for (const l of lines(s)) l.login = neg ? 'none' : a.has('local') ? 'local' : 'line';
    if (!neg && !a.has('local') && lines(s).some((l) => !l.password)) return '% Login disabled on line ' + (s.ctx.line.type === 'con' ? 0 : s.ctx.line.from + 1) + ', until \'password\' is set';
  });
  G.add('line', 'transport input (telnet|ssh|all|none) [(telnet|ssh)]', (s, a, neg) => {
    const kws = a.$kw.slice(2);
    for (const l of lines(s)) l.transport = neg ? null : kws.join(' ');
  });
  G.add('line', 'transport output <x:LINE>', () => {});
  // [labs-a] "in" filters connections to the router, "out" filters connections made from a vty session
  G.add('line', 'access-class <n:WORD> (in|out)', (s, a, neg) => { const k = a.has('out') ? 'accessClassOut' : 'accessClass'; for (const l of lines(s)) l[k] = neg ? null : a.n; });
  G.add('line', 'exec-timeout <m:0-35791> [<sec:0-2147483>]', (s, a, neg) => { for (const l of lines(s)) l.execTimeout = neg ? null : `${a.m} ${a.sec ?? 0}`; });
  G.add('line', 'logging synchronous', (s, a, neg) => { for (const l of lines(s)) l.loggingSync = !neg; });
  G.add('line', ['history size <n:0-256>', 'length <n:0-512>'], () => {}); // privilege level: config-mgmt.js

  // ---------------- routing ----------------
  const proc = sameRoutingProc;
  G.add('router-ospf', 'network <ip:A.B.C.D> <wc:A.B.C.D> area <ar:WORD>', (s, a, neg) => {
    const p = proc(s);
    const av = areaVal(a.ar);
    if (!av) return { invalidAt: 4 };
    p.networks = p.networks.filter((n) => !(n.ip === ((a.ip & ~a.wc) >>> 0) && n.wc === a.wc));
    if (!neg) p.networks.push({ ip: (a.ip & ~a.wc) >>> 0, wc: a.wc, area: av.n, areaStr: av.s });
  });
  G.add('router-ospf', 'router-id <ip:A.B.C.D>', (s, a, neg) => {
    const p = proc(s);
    p.routerId = neg ? null : a.ip;
    if (p.rt?.activeRid != null && p.rt.activeRid !== p.routerId) {
      // takes effect at once while the process has no neighbours, otherwise only after a clear
      const hasNbr = (p.rt.inst?.ois || []).some((o) => o.nbrs.length);
      if (!hasNbr) { p.rt.reset = true; return; }
      return '% OSPF: Reload or use "clear ip ospf process" command, for this to take effect';
    }
  });
  G.add('router-ospf', 'router-id', (s, a, neg) => { if (neg) proc(s).routerId = null; }, { noOnly: true });
  G.add(ROUTER_MODES, 'passive-interface (default|<if:INTF>)', (s, a, neg) => {
    const p = proc(s);
    if (a.has('default')) { p.passiveDefault = !neg; p.noPassive = new Set(); p.passive = new Set(); return; }
    if (!s.dev.cfg.interfaces.has(a.if)) return { invalidAt: 1 };
    if (p.passiveDefault) { if (neg) p.noPassive.add(a.if); else p.noPassive.delete(a.if); }
    else if (neg) p.passive.delete(a.if); else p.passive.add(a.if);
  });
  G.add('router-ospf', 'default-information originate [always] [metric <m:0-16777214>] [metric-type <t:1-2>] [route-map <rm:WORD>]', (s, a, neg) => { proc(s).defaultOriginate = neg ? null : { always: a.has('always'), metric: a.m ?? null, metricType: a.t ?? null, routeMap: a.rm ?? null }; });
  // IOS takes the keywords in any order ("metric-type 1 metric 20", "metric 20 always")
  G.add('router-ospf', 'default-information originate <rest:LINE>', (s, a, neg) => {
    const t = a.rest.trim().split(/\s+/);
    const o = { always: false, metric: null, metricType: null, routeMap: null };
    const kw = (w, full) => w.length >= 1 && full.startsWith(w.toLowerCase());
    for (let k = 0; k < t.length; k++) {
      const w = t[k].toLowerCase(), v = t[k + 1];
      if (kw(w, 'always')) o.always = true;
      else if (w === 'metric' && /^\d+$/.test(v ?? '') && Number(v) <= 16777214) { o.metric = Number(v); k++; }
      else if (w.length > 6 && kw(w, 'metric-type') && /^[12]$/.test(v ?? '')) { o.metricType = Number(v); k++; }
      else if (kw(w, 'route-map') && w.length > 1 && v) { o.routeMap = v; k++; }
      else return { invalidAt: 2 + k };
    }
    proc(s).defaultOriginate = neg ? null : o;
  }, { hidden: true });
  G.add(['router-ospf', 'router-rip', 'router-eigrp', 'router-bgp'], 'redistribute (static|connected|rip|ospf <pid:1-65535>|eigrp <as:1-65535>|bgp <asn:1-4294967295>) [<rest:LINE>]', (s, a, neg) => {
    const p = proc(s);
    const source = ['static', 'connected', 'rip', 'ospf', 'eigrp', 'bgp'].find((x) => a.has(x));
    const pid = a.pid ?? a.as ?? a.asn ?? null;
    p.redistribute = (p.redistribute || []).filter((r) => !(r.source === source && (r.pid ?? null) === pid));
    if (neg) return;
    const t = (a.rest || '').trim().split(/\s+/).filter(Boolean);
    const r = { source, pid };
    for (let k = 0; k < t.length; k++) {
      const w = t[k].toLowerCase();
      if (w === 'subnets') r.subnets = true;
      else if (w === 'metric-type') r.metricType = Number(t[++k]);
      else if (w === 'metric') {
        if (s.ctx.router.proto === 'eigrp') { r.metric = { bw: Number(t[k + 1]), delay: Number(t[k + 2]), rel: Number(t[k + 3]), load: Number(t[k + 4]), mtu: Number(t[k + 5]) }; k += 5; if (Object.values(r.metric).some((x) => !Number.isFinite(x))) return '% Incomplete command.'; }
        else r.metric = Number(t[++k]);
      } else if (w === 'route-map') r.routeMap = t[++k];
      else if (w === 'tag') r.tag = Number(t[++k]);
      else if (w === 'match') { while (k + 1 < t.length && /^(internal|external|1|2|nssa-external|external\s*[12])$/.test(t[k + 1])) k++; }
      else return { invalidAt: 2 + k + (pid != null ? 1 : 0) };
    }
    p.redistribute.push(r);
    if (s.ctx.router.proto === 'ospf' && !r.subnets && source !== 'bgp') return '% Only classful networks will be redistributed';
  });
  G.add('router-ospf', 'area <ar:WORD> (stub [no-summary]|nssa [no-summary] [default-information-originate]|virtual-link <vl:A.B.C.D>|range <n:A.B.C.D> <m:A.B.C.D> [not-advertise]|authentication [message-digest]|default-cost <c:0-16777215>)', (s, a, neg) => {
    const p = proc(s);
    const av = areaVal(a.ar);
    if (!av) return { invalidAt: 1 };
    const ar = (p.areas[av.n] ||= {});
    if (a.has('stub')) { ar.stub = !neg; ar.noSummary = !neg && a.has('no-summary'); }
    else if (a.has('nssa')) { ar.nssa = !neg; ar.noSummary = !neg && a.has('no-summary'); ar.nssaDefault = !neg && a.has('default-information-originate'); }
    else if (a.has('virtual-link')) {
      if (av.n === 0) return '% OSPF: Area 0 cannot be a transit area';
      ar.virtualLinks = (ar.virtualLinks || []).filter((x) => x !== a.vl);
      if (!neg) ar.virtualLinks.push(a.vl);
    }
    else if (a.has('range')) {
      const len = maskToPrefix(a.m);
      ar.ranges = (ar.ranges || []).filter((r) => !(r.net === networkOf(a.n, len) && r.len === len));
      if (!neg) ar.ranges.push({ net: networkOf(a.n, len), len, notAdvertise: a.has('not-advertise') });
    } else if (a.has('authentication')) ar.auth = neg ? null : a.has('message-digest') ? 'md5' : 'plain';
    else if (a.has('default-cost')) ar.defaultCost = neg ? null : a.c;
  });
  G.add('router-ospf', 'auto-cost reference-bandwidth <b:1-4294967>', (s, a, neg) => { proc(s).refBw = neg ? null : a.b; return neg ? undefined : '% OSPF: Reference bandwidth is changed.\n        Please ensure reference bandwidth is consistent across all routers.'; });
  G.add(['router-ospf', 'router-ospfv3', 'router-bgp'], ['log-adjacency-changes [detail]', 'bgp log-neighbor-changes'], () => {});
  G.add('router-ospf', 'distance <d:1-255>', (s, a, neg) => { proc(s).distance = neg ? null : a.d; });
  G.add(['router-ospf', 'router-eigrp', 'router-rip'], 'shutdown', (s, a, neg) => { proc(s).shutdown = !neg; });
  G.add('router-ospfv3', 'router-id <ip:A.B.C.D>', (s, a, neg) => { proc(s).routerId = neg ? null : a.ip; });
  // EIGRP
  G.add('router-eigrp', 'network <ip:A.B.C.D> [<wc:A.B.C.D>]', (s, a, neg) => {
    const p = proc(s);
    const ip = a.wc != null ? (a.ip & ~a.wc) >>> 0 : networkOf(a.ip, classfulPrefix(a.ip));
    p.networks = p.networks.filter((n) => !(n.ip === ip && (n.wc ?? null) === (a.wc ?? null)));
    if (!neg) p.networks.push({ ip, wc: a.wc ?? null });
  });
  G.add('router-eigrp', 'eigrp router-id <ip:A.B.C.D>', (s, a, neg) => { proc(s).routerId = neg ? null : a.ip; });
  G.add(['router-eigrp', 'router-rip', 'router-bgp'], 'auto-summary', (s, a, neg) => { const p = proc(s); p.autoSummary = !neg; });
  G.add(['router-bgp'], 'synchronization', () => {});
  G.add('router-eigrp', 'default-metric <bw:1-4294967295> <dl:0-4294967295> <rel:0-255> <ld:1-255> <mtu:1-65535>', (s, a, neg) => { proc(s).defaultMetric = neg ? null : { bw: a.bw, delay: a.dl, rel: a.rel, load: a.ld, mtu: a.mtu }; });
  G.add('router-eigrp', 'variance <v:1-128>', (s, a, neg) => { proc(s).variance = neg ? null : a.v; });
  G.add('router-eigrp', 'metric weights <tos:0-8> <k1:0-255> <k2:0-255> <k3:0-255> <k4:0-255> <k5:0-255>', (s, a, neg) => { proc(s).k = neg ? null : [a.k1, a.k2, a.k3, a.k4, a.k5]; });
  // RIP
  G.add('router-rip', 'version <v:1-2>', (s, a, neg) => { proc(s).version = neg ? null : a.v; });
  G.add('router-rip', 'network <ip:A.B.C.D>', (s, a, neg) => {
    const p = proc(s);
    const n = networkOf(a.ip, classfulPrefix(a.ip));
    p.networks = p.networks.filter((x) => x !== n);
    if (!neg) p.networks.push(n);
  });
  G.add('router-rip', 'default-information originate', (s, a, neg) => { proc(s).defaultOriginate = !neg; });
  G.add(['router-rip'], 'default-metric <m:1-16>', (s, a, neg) => { proc(s).defaultMetric = neg ? null : a.m; });
  // BGP
  G.add('router-bgp', 'neighbor <ip:A.B.C.D> remote-as <as:1-4294967295>', (s, a, neg) => {
    const b = proc(s);
    if (neg) { delete b.neighbors[a.ip]; return; }
    b.neighbors[a.ip] = { ...(b.neighbors[a.ip] || {}), remoteAs: a.as };
  });
  G.add('router-bgp', 'neighbor <ip:A.B.C.D> (update-source <if:INTF>|next-hop-self|ebgp-multihop [<h:1-255>]|shutdown|description <t:LINE>|activate|send-community)', (s, a, neg) => {
    const n = proc(s).neighbors[a.ip];
    if (!n) return '% Specify remote-as or peer-group commands first';
    if (a.has('update-source')) n.updateSource = neg ? null : a.if;
    if (a.has('next-hop-self')) n.nextHopSelf = !neg;
    if (a.has('ebgp-multihop')) n.multihop = neg ? null : a.h ?? 255;
    if (a.has('shutdown')) n.shutdown = !neg;
    if (a.has('description')) n.description = neg ? null : a.t;
  });
  G.add('router-bgp', 'neighbor <ip:A.B.C.D>', (s, a, neg) => { if (neg) delete proc(s).neighbors[a.ip]; }, { noOnly: true });
  G.add('router-bgp', 'network <n:A.B.C.D> [mask <m:A.B.C.D>]', (s, a, neg) => {
    const b = proc(s);
    const len = a.m != null ? maskToPrefix(a.m) : classfulPrefix(a.n);
    b.networks = b.networks.filter((x) => !(x.net === a.n && x.len === len));
    if (!neg) b.networks.push({ net: a.n, len, explicitMask: a.m != null });
  });
  G.add('router-bgp', 'bgp router-id <ip:A.B.C.D>', (s, a, neg) => { proc(s).routerId = neg ? null : a.ip; });
  // ---------------- vlan ----------------
  G.add('vlan', 'name <n:WORD>', (s, a, neg) => {
    for (const v of s.ctx.vlans) { const e = s.dev.cfg.vlans.get(v); if (e) e.name = neg ? defaultVlanName(v) : a.n; }
    vtpBump(s.dev);
  });
  G.add('vlan', 'state (active|suspend)', (s, a) => { for (const v of s.ctx.vlans) { const e = s.dev.cfg.vlans.get(v); if (e) e.suspended = a.has('suspend'); } });
  // ---------------- ACL modes ----------------
  G.add(['std-nacl', 'ext-nacl'], '[<seq:1-2147483647>] (permit|deny|remark) [<rest:LINE>]', (s, a, neg) => {
    const acl = s.dev.cfg.acls[s.ctx.acl];
    const kw = a.$kw[0];
    if (neg && a.seq != null && !a.has('permit') && !a.has('deny') && !a.has('remark')) { acl.entries = acl.entries.filter((e) => e.seq !== a.seq); return; }
    const e = parseAclEntry(acl.type, [kw, ...((a.rest || '').trim().split(/\s+/))]);
    if (e.error != null) return { invalidAt: (a.seq != null ? 1 : 0) + e.error };
    if (neg) { acl.entries = acl.entries.filter((x) => JSON.stringify({ ...x, seq: 0, hits: 0 }) !== JSON.stringify({ ...e, seq: 0, hits: 0 })); return; }
    // an entry with a sequence number already in the list is refused, not overwritten
    if (a.seq != null && acl.entries.some((x) => x.seq === a.seq)) return '% Duplicate sequence number';
    addAclEntry(acl, e, a.seq);
  });
  G.add(['std-nacl', 'ext-nacl'], '<seq:1-2147483647>', (s, a, neg) => { if (neg) { const acl = s.dev.cfg.acls[s.ctx.acl]; acl.entries = acl.entries.filter((e) => e.seq !== a.seq); } }, { noOnly: true });
  G.add('ipv6-acl', '(permit|deny) <rest:LINE>', (s, a, neg) => { const acl = s.dev.cfg.acls6[s.ctx.acl6]; const text = `${a.$kw[0]} ${a.rest}`; acl.entries = acl.entries.filter((e) => e.text !== text); if (!neg) acl.entries.push({ text }); });
  // ---------------- DHCP pool ----------------
  const pool = (s) => s.dev.cfg.dhcp.pools[s.ctx.pool];
  // mask or prefix length ("network 10.1.1.0 255.255.255.0" or "network 10.1.1.0 /24")
  G.add('dhcp', 'network <n:A.B.C.D> [(<m:A.B.C.D>|<pl:WORD>)]', (s, a, neg) => {
    const p = pool(s);
    if (a.pl != null && !(/^\/\d+$/.test(a.pl) && Number(a.pl.slice(1)) <= 32)) return { invalidAt: 2 };
    if (neg) { p.network = null; return; }
    const len = a.m != null ? maskToPrefix(a.m) : a.pl != null ? Number(a.pl.slice(1)) : classfulPrefix(a.n);
    if (len < 0) return '% Invalid mask';
    p.network = networkOf(a.n, len);
    p.prefix = len;
  });
  G.add('dhcp', 'default-router <r:LINE>', (s, a, neg) => { const p = pool(s); const l = a.r.trim().split(/\s+/).map(parseIPv4); if (l.some((x) => x == null)) return { invalidAt: 1 }; p.defaultRouter = neg ? [] : l; });
  G.add('dhcp', 'default-router', (s, a, neg) => { if (neg) pool(s).defaultRouter = []; }, { noOnly: true });
  G.add('dhcp', 'dns-server <r:LINE>', (s, a, neg) => { const p = pool(s); const l = a.r.trim().split(/\s+/).map(parseIPv4); if (l.some((x) => x == null)) return { invalidAt: 1 }; p.dns = neg ? [] : l; });
  G.add('dhcp', 'domain-name <n:WORD>', (s, a, neg) => { pool(s).domain = neg ? null : a.n; });
  G.add('dhcp', 'lease <x:LINE>', (s, a, neg) => { pool(s).lease = neg ? null : a.x; });
  // ---------------- key chain ----------------
  G.add('keychain', 'key <k:0-2147483647>', (s, a, neg) => {
    const kc = s.dev.cfg.keychains[s.ctx.keychain];
    if (neg) { delete kc.keys[a.k]; return; }
    kc.keys[a.k] ||= { string: null };
    s.setMode('keychain-key', { keychain: s.ctx.keychain, key: a.k });
  });
  G.add('keychain-key', 'key-string <v:LINE>', (s, a, neg) => { s.dev.cfg.keychains[s.ctx.keychain].keys[s.ctx.key].string = neg ? null : a.v.trim(); });
}

function psec(i) {
  if (!i.portSecurity) i.portSecurity = { enabled: false, max: 1, violation: 'shutdown', sticky: false, macs: [] };
  return i.portSecurity;
}

function fmtMac(m) {
  const hx = m.replace(/\./g, '').padStart(12, '0').toLowerCase();
  return `${hx.slice(0, 4)}.${hx.slice(4, 8)}.${hx.slice(8)}`;
}

function standby(s, a, neg, fn) {
  const g = a.g ?? 0;
  for (const i of ifs(s)) {
    if (!i.standby[g]) i.standby[g] = { ip: null, priority: null, preempt: false, track: [] };
    fn(i.standby[g]);
    const x = i.standby[g];
    if (x.ip == null && x.priority == null && !x.preempt && !x.track.length && !x.timers && !x.name && !x.auth) delete i.standby[g];
  }
}

function addAclEntry(acl, e, seq) {
  const last = acl.entries.length ? Math.max(...acl.entries.map((x) => x.seq)) : 0;
  // a remark takes no sequence number in IOS: it sits just after the last entry and
  // the next permit/deny still gets the next multiple of 10
  e.seq = seq ?? (e.remark != null ? last + 0.001 : (Math.floor(last / 10) + 1) * 10);
  e.hits = 0;
  acl.entries = acl.entries.filter((x) => x.seq !== e.seq);
  acl.entries.push(e);
  acl.entries.sort((x, y) => x.seq - y.seq);
}

function numberedAcl(s, a, neg) {
  const n = a.n;
  const std = (n >= 1 && n <= 99) || (n >= 1300 && n <= 1999);
  const ext = (n >= 100 && n <= 199) || (n >= 2000 && n <= 2699);
  if (!std && !ext) return { invalidAt: 1 };
  const c = s.dev.cfg;
  const key = String(n);
  if (neg) { delete c.acls[key]; return; }
  const type = std ? 'standard' : 'extended';
  const e = parseAclEntry(type, a.rest.trim().split(/\s+/));
  if (e.error != null) return { invalidAt: 2 + e.error };
  if (!c.acls[key]) c.acls[key] = { type, entries: [] };
  addAclEntry(c.acls[key], e);
}

function natRule(s, rest, neg) {
  const t = rest.trim().split(/\s+/);
  const c = s.dev.cfg.nat;
  let r;
  if (t[0] === 'list') {
    r = { kind: 'list', acl: t[1] };
    if (t[2] === 'pool') r.pool = t[3];
    else if (t[2] === 'interface') {
      const n = normalizeIfName(t[3] + (t[4] && /^\d/.test(t[4]) ? t[4] : ''));
      if (!n) return { invalidAt: 6 };
      r.iface = n;
    } else return { invalidAt: 5 };
    r.overload = t.includes('overload');
  } else if (t[0] === 'static') {
    if (t[1] === 'tcp' || t[1] === 'udp') {
      const local = parseIPv4(t[2]);
      const lp = Number(t[3]);
      let gi = 4, global = null, globalIf = null;
      if (t[4] === 'interface') { globalIf = normalizeIfName(t[5]); gi = 6; } else { global = parseIPv4(t[4]); gi = 5; }
      const gp = Number(t[gi]);
      if (local == null || !(lp > 0) || !(gp > 0) || (global == null && !globalIf)) return { invalidAt: 4 };
      r = { kind: 'static', proto: t[1], local, localPort: lp, global, globalIf, globalPort: gp };
    } else {
      const local = parseIPv4(t[1]), global = parseIPv4(t[2]);
      if (local == null || global == null) return { invalidAt: 4 };
      r = { kind: 'static', local, global };
    }
  } else return { invalidAt: 3 };
  const k = JSON.stringify(r);
  c.rules = c.rules.filter((x) => JSON.stringify(x) !== k && !(r.kind === 'list' && x.kind === 'list' && x.acl === r.acl));
  if (neg) { s.dev.rt.nat = s.dev.rt.nat.filter((x) => !x.static); return; }
  c.rules.push(r);
}

export function ipRoute(s, a, neg) {
  const len = maskToPrefix(a.mask);
  if (len < 0) return '%Inconsistent address and mask';
  if (networkOf(a.net, len) !== a.net) return '%Inconsistent address and mask';
  const t = a.rest.trim().split(/\s+/).filter(Boolean);
  let k = 0, ifname = null, nh = null, ad = null, permanent = false, name = null, null0 = false, track = null, tag = null;
  const vrf = a.vrf || '';
  if (vrf && !s.dev.cfg.vrfs?.[vrf]) return `% VRF ${vrf} does not exist`;
  if (t[k] && /^null0?$/i.test(t[k])) { null0 = true; k++; if (t[k] === '0') k++; }
  else if (t[k] && parseIPv4(t[k]) == null) {
    let n = normalizeIfName(t[k]);
    if (!n && t[k + 1] && /^\d/.test(t[k + 1])) { n = normalizeIfName(t[k] + t[k + 1]); if (n) k++; }
    if (!n || !s.dev.cfg.interfaces.has(n)) return { invalidAt: 4 + k };
    ifname = n;
    k++;
  }
  if (!null0 && t[k] && parseIPv4(t[k]) != null) { nh = parseIPv4(t[k]); k++; }
  for (; k < t.length; k++) {
    if (/^\d+$/.test(t[k])) ad = Number(t[k]);
    else if (t[k] === 'permanent') permanent = true;
    else if (t[k] === 'name') name = t[++k];
    else if (t[k] === 'track') track = Number(t[++k]);
    else if (t[k] === 'tag') tag = Number(t[++k]);
    else return { invalidAt: 4 + k };
  }
  const c = s.dev.cfg;
  if (neg) {
    c.static = c.static.filter((x) => !((x.vrf || '') === vrf && x.net === a.net && x.len === len && (t.length === 0 || ((x.nh ?? null) === nh && (x.ifname ?? null) === ifname))));
    return;
  }
  if (!null0 && nh == null && !ifname) return '% Incomplete command.';
  if (nh != null && ownIp(s.dev, nh)) return '%Invalid next hop address (it\'s this router)';
  c.static = c.static.filter((x) => !((x.vrf || '') === vrf && x.net === a.net && x.len === len && (x.nh ?? null) === nh && (x.ifname ?? null) === ifname));
  c.static.push({ net: a.net, len, nh, ifname, ad, permanent, name, null0, track, tag, vrf: vrf || undefined });
}

function ownIp(d, ip) {
  for (const i of d.cfg.interfaces.values()) if (i.ip?.addr === ip) return true;
  return false;
}

function ipAddress(s, a, neg) {
  const d = s.dev;
  for (const i of ifs(s)) {
    if (i.switchport || (d.type === 'switch' && i.kind === 'eth')) return { invalidAt: 0 };
    if (i.sub && !i.dot1q && !neg) return '% Configuring IP routing on a LAN subinterface is only allowed if that\nsubinterface is already configured as part of an IEEE 802.10, IEEE 802.1Q,\nor ISL vLAN.';
    if (neg) {
      if (a.has('secondary')) i.secondary = i.secondary.filter((x) => x.addr !== a.ip);
      else { i.ip = null; i.secondary = []; }
      continue;
    }
    const len = maskToPrefix(a.m);
    if (len < 0 || len === 0) return `Bad mask 0x${(a.m >>> 0).toString(16).toUpperCase()} for address ${fmtIPv4(a.ip)}`;
    if (len < 31 && (a.ip === networkOf(a.ip, len) || a.ip === (networkOf(a.ip, len) | (~prefixToMask(len) >>> 0)) >>> 0)) return `Bad mask /${len} for address ${fmtIPv4(a.ip)}`;
    // overlap check
    for (const o of d.cfg.interfaces.values()) {
      if (o === i || !o.ip || (o.vrf || "") !== (i.vrf || "")) continue;
      const p = Math.min(len, o.ip.prefix);
      if (networkOf(o.ip.addr, p) === networkOf(a.ip, p)) {
        if (i.kind === 'loopback' || o.kind === 'loopback') continue;
        return `% ${fmtIPv4(networkOf(a.ip, len))} overlaps with ${o.name}`;
      }
    }
    if (a.has('secondary')) { i.secondary = i.secondary.filter((x) => x.addr !== a.ip); i.secondary.push({ addr: a.ip, prefix: len }); }
    else { i.ip = { addr: a.ip, prefix: len }; i.dhcpClient = false; }
  }
}

function enterInterface(s, name, neg) {
  const d = s.dev;
  const t = ifType(name);
  if (!t) return { invalidAt: 1 };
  if (neg) {
    if (t.kind === 'loopback' || t.kind === 'tunnel' || name.includes('.') || t.kind === 'svi' || t.kind === 'po') {
      if (name === 'Vlan1') return '% Cannot remove VLAN1 interface';
      d.cfg.interfaces.delete(name);
      for (const i of d.cfg.interfaces.values()) if (t.kind === 'po' && i.channel?.group === Number(name.slice(12))) i.channel = null;
      return;
    }
    return { invalidAt: 1 };
  }
  if (!d.cfg.interfaces.has(name)) {
    if (t.kind === 'loopback' || t.kind === 'tunnel') d.ensureIface(name);
    else if (t.kind === 'svi') {
      if (!(d.type === 'switch' || d.type === 'l3switch')) return { invalidAt: 1 };
      const v = d.ensureIface(name);
      v.shutdown = false;
    } else if (t.kind === 'po') {
      if (!(d.type === 'switch' || d.type === 'l3switch' || d.type === 'router')) return { invalidAt: 1 };
      const po = d.ensureIface(name);
      po.shutdown = false;
      po.switchport = d.type !== 'router';
      po.mode = po.switchport ? 'dynamic auto' : null;
    } else if (name.includes('.')) {
      const parent = name.split('.')[0];
      const pi = d.iface(parent);
      if (!pi || pi.switchport || d.isHost) return { invalidAt: 1 };
      const sub = d.ensureIface(name);
      sub.shutdown = false;
    } else return { invalidAt: 1 };
  }
  s.setMode('if', { ifaces: [name] });
}
