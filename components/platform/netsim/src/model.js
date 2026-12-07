// Topology model: devices, interfaces, links. Pure data + small helpers.
import { macFrom } from './util/ip.js';

export const IF_TYPES = [
  { full: 'GigabitEthernet', short: 'Gi', kind: 'eth', bw: 1000000, delay: 10 },
  { full: 'FastEthernet', short: 'Fa', kind: 'eth', bw: 100000, delay: 100 },
  { full: 'TenGigabitEthernet', short: 'Te', kind: 'eth', bw: 10000000, delay: 10 },
  { full: 'Ethernet', short: 'Et', kind: 'eth', bw: 10000, delay: 1000 },
  { full: 'Serial', short: 'Se', kind: 'serial', bw: 1544, delay: 20000 },
  { full: 'Loopback', short: 'Lo', kind: 'loopback', bw: 8000000, delay: 5000 },
  { full: 'Vlan', short: 'Vl', kind: 'svi', bw: 1000000, delay: 10 },
  { full: 'Port-channel', short: 'Po', kind: 'po', bw: 1000000, delay: 10 },
  { full: 'Tunnel', short: 'Tu', kind: 'tunnel', bw: 100, delay: 50000 },
  { full: 'Wireless', short: 'Wl', kind: 'eth', bw: 54000, delay: 100 }, // [wifi] host wireless NIC
  { full: 'Dot11Radio', short: 'Do', kind: 'eth', bw: 54000, delay: 100 }, // [wifi] AP/WLC radio (no cable)
  { full: 'Internet', short: 'Inet', kind: 'eth', bw: 100000, delay: 100 }, // [wifi] SOHO router WAN port
  { full: 'Management', short: 'Ma', kind: 'eth', bw: 1000000, delay: 10 }, // [asa] ASA management port
];

export const DEVICE_TYPES = {
  router: { label: 'Router', l3: true, switching: false, prefix: 'R' },
  switch: { label: 'L2 Switch', l3: false, switching: true, prefix: 'SW' },
  l3switch: { label: 'L3 Switch', l3: true, switching: true, prefix: 'MLS' },
  pc: { label: 'PC', host: true, prefix: 'PC' },
  server: { label: 'Server', host: true, prefix: 'Server' },
  phone: { label: 'IP Phone', host: true, prefix: 'Phone' }, // [voip] switch port + PC port, SCCP to CUCME
  laptop: { label: 'Laptop', host: true, prefix: 'Laptop' }, // [wifi]
  wrouter: { label: 'Wireless Router', l3: true, prefix: 'WR', wireless: true }, // [wifi]
  ap: { label: 'Access Point', prefix: 'AP', wireless: true }, // [wifi]
  wlc: { label: 'Wireless LAN Controller', prefix: 'WLC', wireless: true }, // [wifi]
  lap: { label: 'Lightweight AP', prefix: 'LAP', wireless: true }, // [wifi]
  asa: { label: 'ASA Firewall', l3: true, prefix: 'ASA' }, // [asa] Cisco ASA 5506-X-like firewall (src/asa/)
  testhost: { label: '시험 단말 (위협 시뮬레이션)', host: true, prefix: 'TH' }, // [threat] PC whose prompt has `sim ...` (src/host/threat-sim.js)
};

const range = (a, b) => Array.from({ length: b - a + 1 }, (_, i) => a + i);

export function defaultPorts(type) {
  switch (type) {
    case 'router':
      return ['GigabitEthernet0/0', 'GigabitEthernet0/1', 'GigabitEthernet0/2', 'Serial0/1/0', 'Serial0/1/1'];
    case 'switch':
    case 'l3switch':
      return [...range(1, 24).map((i) => `FastEthernet0/${i}`), 'GigabitEthernet0/1', 'GigabitEthernet0/2'];
    case 'pc':
    case 'server':
    case 'testhost': // [threat]
      return ['FastEthernet0'];
    case 'phone': // [voip]
      return ['Switch', 'PC']; // [voip] first port is the phone's own NIC (hostIface)
    case 'laptop': return ['FastEthernet0', 'Wireless0']; // [wifi]
    case 'wrouter': return ['Internet0', 'Ethernet1', 'Ethernet2', 'Ethernet3', 'Ethernet4']; // [wifi]
    case 'ap': case 'lap': return ['GigabitEthernet0']; // [wifi]
    case 'wlc': return ['GigabitEthernet0/1']; // [wifi]
    case 'asa': return [...range(1, 8).map((i) => `GigabitEthernet1/${i}`), 'Management1/1']; // [asa]
    default:
      return [];
  }
}

export function ifType(name) {
  const m = /^([A-Za-z-]+)/.exec(name);
  if (!m) return null;
  return IF_TYPES.find((t) => t.full === m[1]) || null;
}

export function shortIf(name) {
  const t = ifType(name);
  if (!t) return name;
  return t.short + name.slice(t.full.length);
}

// Normalize user input like "g0/1", "gig 0/1", "fa0/1.10", "lo 0", "vlan 10", "po1"
export function normalizeIfName(input) {
  if (!input) return null;
  const s = String(input).replace(/\s+/g, '');
  const m = /^([A-Za-z-]+)(\d.*)$/.exec(s);
  if (!m) return null;
  const word = m[1].toLowerCase();
  const nums = m[2];
  if (!/^\d+(\/\d+)*(\.\d+)?$/.test(nums)) return null;
  const cands = IF_TYPES.filter((t) => t.full.toLowerCase().startsWith(word) || t.short.toLowerCase() === word);
  let t = cands.length === 1 ? cands[0] : cands.find((c) => c.short.toLowerCase() === word) || null;
  if (!t && cands.length > 1) {
    // prefer the common ones on ambiguity like "g" or "t"
    t = cands.find((c) => c.full === 'GigabitEthernet') || cands[0];
  }
  if (!t) return null;
  return t.full + nums;
}

export function newInterface(name, devType) {
  const t = ifType(name);
  const kind = t ? t.kind : 'eth';
  const isSwitchPort = (devType === 'switch' || devType === 'l3switch') && kind === 'eth';
  const iface = {
    name,
    kind,
    sub: name.includes('.'),
    shutdown: (devType === 'router' || devType === 'asa') && kind !== 'loopback' && !name.includes('.') && kind !== 'tunnel',
    description: '',
    ip: null, // {addr, prefix}
    secondary: [],
    dhcpClient: false,
    ipv6: [], // [{addr, len, eui64}]
    ipv6Enabled: false,
    ipv6Autoconfig: false,
    bandwidth: null,
    delay: null,
    clockRate: null,
    encapsulation: kind === 'serial' ? 'hdlc' : null,
    ppp: null, // {auth:'chap'|'pap', papUser, papPass}
    dot1q: null, // {vlan, native}
    switchport: isSwitchPort,
    mode: isSwitchPort ? 'dynamic auto' : null,
    trunkEncap: devType === 'l3switch' ? 'negotiate' : 'dot1q',
    nonegotiate: false,
    accessVlan: 1,
    voiceVlan: null,
    nativeVlan: 1,
    allowed: null, // null=all, else Set of vlan ids
    channel: null, // {group, mode}
    portSecurity: null,
    stp: { portfast: false, bpduguard: null, cost: null, priority: 128, vlanCost: {} },
    ospf: { cost: null, priority: 1, hello: null, dead: null, auth: null, key: null, md5: {}, network: null, area: null, pid: null },
    ospfv3: null, // {pid, area}
    eigrp: { helloInterval: null, auth: null },
    nat: null, // 'inside'|'outside'
    aclIn: null,
    aclOut: null,
    ipv6TrafficIn: null,
    helpers: [],
    standby: {}, // group -> {ip, priority, preempt, track:[{if, dec}], version}
    standbyVersion: 1,
    mtu: null,
    cdp: true,
    speed: 'auto',
    duplex: 'auto',
    tunnel: null, // {source, destination}
    rt: {},
  };
  if (devType === 'asa' && name.startsWith('Management')) iface.managementOnly = true; // [asa] 5506-X Management1/1
  return iface;
}

export function newDeviceConfig(type, name) {
  const cfg = {
    hostname: name,
    enableSecret: null,
    enablePassword: null,
    passwordEncryption: false,
    banner: null,
    domainName: null,
    domainLookup: true,
    nameServers: [],
    hosts: {}, // ip host name addr
    users: {},
    cryptoKey: null,
    sshVersion: null,
    sshTimeout: null,
    sshRetries: null,
    lines: { con: { login: 'none', password: null, loggingSync: false, execTimeout: null }, vty: [] },
    ipRouting: type === 'router' || type === 'asa', // [asa]
    ipv6Routing: false,
    defaultGateway: null,
    cdpRun: true,
    lldpRun: false,
    vlans: new Map(),
    vtp: { domain: '', mode: 'server', password: null, version: 1, revision: 0 },
    stp: { mode: 'pvst', priority: {}, portfastDefault: false, bpduguardDefault: false, disabled: new Set() },
    static: [],
    static6: [],
    ospf: {},
    ospfv3: {},
    eigrp: {},
    rip: null,
    bgp: null,
    acls: {},
    acls6: {},
    nat: { pools: {}, rules: [] },
    dhcp: { excluded: [], pools: {}, service: true },
    keychains: {},
    routeMaps: {},
    prefixLists: {},
    logging: [],
    ntp: [],
    snmp: [],
    clockTz: null,
    unknown: [], // config lines accepted but not modelled (kept for show run)
    interfaces: new Map(),
  };
  for (let i = 0; i < 16; i++) cfg.lines.vty.push({ login: 'line', password: null, transport: null, accessClass: null, execTimeout: null });
  if (type === 'switch' || type === 'l3switch') {
    cfg.vlans.set(1, { name: 'default' });
    for (const [id, n] of [[1002, 'fddi-default'], [1003, 'token-ring-default'], [1004, 'fddinet-default'], [1005, 'trnet-default']]) cfg.vlans.set(id, { name: n, reserved: true });
  }
  return cfg;
}

let devCounter = 0;

export class Device {
  constructor(type, name, opts = {}) {
    this.type = type;
    this.name = name;
    this.x = opts.x ?? 100;
    this.y = opts.y ?? 100;
    this.id = opts.id || `${name}`;
    this.seed = opts.seed || `${name}#${++devCounter}#${Date.now() % 100000}`;
    this.baseMac = macFrom(this.seed, 0);
    this.cfg = newDeviceConfig(type, name);
    this.ports = opts.ports || defaultPorts(type);
    this.isHost = !!DEVICE_TYPES[type]?.host;
    this.rt = { arp: new Map(), mac: new Map(), rib: [], rib6: [], nat: [], dhcpBindings: [], logs: [], hsrp: {}, ospfState: {}, counters: {} };
    this.startup = null; // startup-config text
    this.host = this.isHost ? newHostConfig(type) : null;
    let idx = 1;
    for (const p of this.ports) {
      const i = newInterface(p, type);
      i.mac = macFrom(this.seed, idx++);
      this.cfg.interfaces.set(p, i);
    }
    if (type === 'switch' || type === 'l3switch') {
      const v = newInterface('Vlan1', type);
      v.shutdown = true;
      v.mac = macFrom(this.seed, 200);
      this.cfg.interfaces.set('Vlan1', v);
    }
  }

  get hostname() {
    return this.isHost ? this.name : this.cfg.hostname;
  }

  iface(name) {
    return this.cfg.interfaces.get(name) || null;
  }

  ensureIface(name) {
    let i = this.cfg.interfaces.get(name);
    if (!i) {
      i = newInterface(name, this.type);
      const n = this.cfg.interfaces.size + 1;
      i.mac = name.includes('.') ? this.cfg.interfaces.get(name.split('.')[0])?.mac || macFrom(this.seed, n) : macFrom(this.seed, 100 + n);
      if (i.kind === 'svi') i.shutdown = false;
      this.cfg.interfaces.set(name, i);
    }
    return i;
  }

  physicalPorts() {
    return this.ports.map((p) => this.cfg.interfaces.get(p)).filter(Boolean);
  }
}

export function newHostConfig(type) {
  return {
    ipMode: type === 'phone' ? 'dhcp' : 'static', // [voip] phones boot with DHCP
    ip: null,
    prefix: 24,
    gateway: null,
    dns: null,
    ipv6Mode: 'off',
    ipv6: null,
    ipv6Len: 64,
    ipv6Gateway: null,
    lease: null,
    services: type === 'server'
      ? { http: { enabled: true, page: '<h1>Welcome</h1>' }, https: { enabled: true }, dns: { enabled: false, records: [] }, dhcp: { enabled: false, pools: [] }, ftp: { enabled: true }, telnet: false }
      : type === 'phone' ? { phone: { adapter: false, tftp: null } } // [voip] power adapter, manual TFTP server
      : { http: { enabled: false }, dns: { enabled: false, records: [] }, dhcp: { enabled: false, pools: [] } },
  };
}

export class Link {
  constructor(aDev, aIf, bDev, bIf, opts = {}) {
    this.id = opts.id || `${aDev}:${aIf}--${bDev}:${bIf}`;
    this.a = { dev: aDev, if: aIf };
    this.b = { dev: bDev, if: bIf };
    this.kind = opts.kind || 'copper';
    this.dce = opts.dce || 'a';
  }
  other(dev, ifn) {
    if (this.a.dev === dev && this.a.if === ifn) return this.b;
    if (this.b.dev === dev && this.b.if === ifn) return this.a;
    return null;
  }
}
