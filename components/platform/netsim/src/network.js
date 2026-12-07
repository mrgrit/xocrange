// Network: owns devices and links, runs the control plane after each change,
// emits events, and (de)serializes labs.
import { Device, Link, DEVICE_TYPES, normalizeIfName, defaultPorts, shortIf } from './model.js';
import { computePhysical, computeEtherChannel, buildL2Ports, computeDtp, computeVtp, computeStp, applyBpduGuard, computeSvi, floodFrom } from './engine/l2.js';
import { computeL3, addrOf } from './engine/l3.js';
import { computeTracks } from './engine/track.js';
import { tunnelLineStates } from './engine/tunnel.js';
import { computeL3v6 } from './engine/l3v6.js';
import { dhcpAcquire, hostIface } from './engine/forward.js';
import { parseIPv4, fmtIPv4, hashStr, parseIPv6, fmtIPv6 } from './util/ip.js';
import { onDeviceLog } from './engine/services.js';
import { computeVoice } from './engine/voice.js'; // [voip]
import { traceDhcp } from './engine/trace.js'; // [sim]
import { refreshIpsec } from './engine/ipsec.js'; // [ipsec]
import { opsToJSON, opsFromJSON } from './engine/storage.js'; // [ops]
import { computeWireless, leaseStale } from './engine/wireless.js'; // [wifi]
import { wlInit, wlToJSON, wlFromJSON } from './wireless/config.js'; // [wifi]
import { advanceClock } from './engine/l2sec.js'; // [zpf2]

export class Network {
  constructor(opts = {}) {
    this.devices = new Map();
    this.links = [];
    this.options = { strictClockRate: false, ...opts };
    this.cache = { flood: new Map() };
    this.state = {};
    this.rt = {};
    this.listeners = new Set();
    this.batchDepth = 0;
    this.dirty = false;
    this.quiet = false;
    this.prevIf = new Map();
    this.prevNbr = new Map();
    this.meta = { name: 'Untitled lab', notes: '' };
    this.cliFactory = null; // set by index.js to avoid import cycles
    this.tracer = null; // [sim] engine/trace.js Tracer while simulation mode records packets
  }

  on(fn) { this.listeners.add(fn); return () => this.listeners.delete(fn); }
  emit(type, data) { for (const fn of this.listeners) { try { fn({ type, ...data }); } catch (e) { /* listener errors are ignored */ } } }

  // [zpf2] push the network clock forward (err-disable recovery, firewall session ageing); real time keeps running
  advanceTime(seconds) { advanceClock(this, seconds); }

  log(dev, msg) {
    const e = { t: Date.now(), msg };
    dev.rt.logs.push(e);
    if (dev.rt.logs.length > 200) dev.rt.logs.shift();
    onDeviceLog(this, dev, e); // mgmt plane: timestamps + syslog delivery (engine/services.js)
    if (!this.quiet) this.emit('log', { device: dev.id, msg: e.text || msg });
  }

  // ---- devices & links ----
  nextName(type) {
    const pre = DEVICE_TYPES[type]?.prefix || 'D';
    for (let n = 1; ; n++) if (!this.devices.has(`${pre}${n}`)) return `${pre}${n}`;
  }

  addDevice(type, name, opts = {}) {
    if (!DEVICE_TYPES[type]) throw new Error(`unknown device type ${type}`);
    name = name || this.nextName(type);
    if (this.devices.has(name)) throw new Error(`device ${name} exists`);
    const d = new Device(type, name, { ...opts, id: name, seed: opts.seed || `${name}@${type}` });
    this.devices.set(name, d);
    wlInit(this, d); // [wifi] wireless devices get default settings and their generated config
    this.changed();
    this.emit('topology', {});
    return d;
  }

  removeDevice(id) {
    this.links = this.links.filter((l) => l.a.dev !== id && l.b.dev !== id);
    this.devices.delete(id);
    this.changed();
    this.emit('topology', {});
  }

  renameDevice(id, newId) {
    const d = this.devices.get(id);
    if (!d || this.devices.has(newId)) return false;
    this.devices.delete(id);
    d.id = newId;
    d.name = newId;
    this.devices.set(newId, d);
    for (const l of this.links) {
      if (l.a.dev === id) l.a.dev = newId;
      if (l.b.dev === id) l.b.dev = newId;
      l.id = `${l.a.dev}:${l.a.if}--${l.b.dev}:${l.b.if}`;
    }
    // keep the IOS hostname in step when it still matched the old label
    if (!d.isHost && d.cfg.hostname === id) d.cfg.hostname = newId;
    this.changed();
    this.emit('topology', {});
    return true;
  }

  linkOf(dev, ifname) {
    return this.links.find((l) => (l.a.dev === dev && l.a.if === ifname) || (l.b.dev === dev && l.b.if === ifname)) || null;
  }

  freePorts(devId) {
    const d = this.devices.get(devId);
    return d.ports.filter((p) => !this.linkOf(devId, p) && !p.startsWith('Wireless')); // [wifi] the wireless NIC takes no cable
  }

  connect(aDev, aIf, bDev, bIf, opts = {}) {
    const A = this.devices.get(aDev), B = this.devices.get(bDev);
    if (!A || !B) throw new Error('no such device');
    aIf = A.ports.includes(aIf) ? aIf : normalizeIfName(aIf);
    bIf = B.ports.includes(bIf) ? bIf : normalizeIfName(bIf);
    if (!A.ports.includes(aIf) || !B.ports.includes(bIf)) throw new Error('no such port');
    if (this.linkOf(aDev, aIf) || this.linkOf(bDev, bIf)) throw new Error('port in use');
    if (aIf.startsWith('Wireless') || bIf.startsWith('Wireless')) throw new Error('wireless port takes no cable'); // [wifi]
    const sa = aIf.startsWith('Serial'), sb = bIf.startsWith('Serial');
    if (sa !== sb) throw new Error('cable type mismatch');
    const l = new Link(aDev, aIf, bDev, bIf, { kind: sa ? 'serial' : 'copper', dce: opts.dce || 'a' });
    this.links.push(l);
    this.changed();
    this.emit('topology', {});
    return l;
  }

  disconnect(id) {
    this.links = this.links.filter((l) => l.id !== id);
    this.changed();
    this.emit('topology', {});
  }

  autoConnect(aDev, bDev) {
    const pa = this.freePorts(aDev), pb = this.freePorts(bDev);
    for (const x of pa) for (const y of pb) if (x.startsWith('Serial') === y.startsWith('Serial') && !x.startsWith('Serial')) return this.connect(aDev, x, bDev, y);
    throw new Error('no free compatible ports');
  }

  // ---- control plane ----
  batch(fn) {
    this.batchDepth++;
    try { return fn(); } finally { this.batchDepth--; if (this.batchDepth === 0 && this.dirty) this.update(); }
  }

  changed() {
    this.dirty = true;
    if (this.batchDepth === 0) this.update();
  }

  markDirty() { this.dirty = true; this.pendingErr = true; }
  markDirtyIfNeeded() { if (this.pendingErr) { this.pendingErr = false; this.update(); } }

  update() {
    this.dirty = false;
    if (this.rt) this.rt.recurTunnels = new Set(); // tunnels found recursive while the routing tables converge
    for (let wr = 0; ; wr++) { // [wifi] association depends on addresses (LAP join, RADIUS): run again when it changes
    for (let round = 0; round < 3; round++) {
      computePhysical(this);
      computeEtherChannel(this);
      buildL2Ports(this);
      computeDtp(this);
      computeVtp(this);
      computeStp(this);
      if (!applyBpduGuard(this)) break;
    }
    computeSvi(this);
    this.cache.flood = new Map();
    computeL3(this);
    // IP SLA / track objects can change tracked static routes and FHRP priorities
    if (this.tracer) this.tracer.muted++; // [sim] IP SLA probes are control plane: not recorded
    for (let k = 0; k < 2 && computeTracks(this); k++) computeL3(this);
    for (let k = 0; k < 2 && tunnelLineStates(this); k++) computeL3(this); // tunnels without a usable route to the destination go down
    if (this.tracer) this.tracer.muted--; // [sim]
    this.updateHosts();
    if (wr >= 3 || !computeWireless(this)) break; // [wifi]
    } // [wifi]
    refreshIpsec(this); // [ipsec] re-check SAs against the new config, bring up protected tunnels
    computeL3v6(this); // IPv6: addressing, SLAAC, RIB6, OSPFv3, EIGRPv6
    computeVoice(this); // [voip] IP phone TFTP / SCCP registration to CUCME
    this.flushTables();
    this.diffAndLog();
    this.pendingErr = false;
    this.emit('change', {});
  }

  updateHosts() {
    let again = false;
    for (const d of this.devices.values()) {
      const nic = d.isHost ? hostIface(d) : null;
      const targets = d.isHost ? (d.host.ipMode === 'dhcp' && !d.host.released ? [nic] : []) : [...d.cfg.interfaces.values()].filter((i) => i.dhcpClient); // a released lease stays released until /renew
      for (const i of targets) {
        if (!i || i.rt.proto !== 'up') {
          if (d.isHost && d.host.lease) { d.host.lease = null; d.host.ip = null; d.host.gateway = null; }
          continue;
        }
        const sig = floodFrom(this, d, i).map((e) => `${e.dev.id}|${e.iface.name}`).sort().join(',');
        const cur = d.isHost ? d.host.lease : i.st.dhcp;
        if (cur && cur.sig === sig && !cur.apipa && !cur.rogue && (d.isHost || !leaseStale(this, cur))) continue; // [threat] a lease from a test host is re-checked every time // [wifi] network devices renew when the pool's router option changes
        const b = this.tracer ? traceDhcp(this, d, i, dhcpAcquire) : dhcpAcquire(this, d, i); // [sim]
        if (d.isHost) {
          if (b) {
            d.host.ip = b.ip; d.host.prefix = b.prefix; d.host.gateway = b.gw; d.host.dns = b.dns;
            d.host.lease = { sig, server: b.server, domain: b.domain, pool: b.pool, serverDev: b.serverDev, ...(b.rogue ? { rogue: true } : {}) }; // [voip] pool kept for option 150 [threat] rogue
          } else {
            const h = hashStr(i.mac);
            d.host.ip = parseIPv4(`169.254.${(h >>> 8) & 255 || 1}.${h & 255 || 1}`);
            d.host.prefix = 16; d.host.gateway = null; d.host.dns = null;
            d.host.lease = { sig, apipa: true };
          }
        } else if (b) {
          i.st.dhcp = { addr: b.ip, prefix: b.prefix, gw: b.gw, sig, serverDev: b.serverDev ?? null, pool: b.pool ?? null }; // [wifi] server/pool kept for DHCP option 43
          again = true;
        }
      }
    }
    if (again) { this.cache.flood = new Map(); computeL3(this); }
  }

  flushTables() {
    for (const d of this.devices.values()) {
      for (const [k, e] of d.rt.arp) {
        const i = d.iface(e.ifname);
        if (!i || i.rt.proto !== 'up') d.rt.arp.delete(k);
      }
      for (const [k, e] of d.rt.mac) {
        const i = d.iface(e.port);
        if (!i || i.rt.proto !== 'up') d.rt.mac.delete(k);
      }
    }
  }

  diffAndLog() {
    const now = new Map();
    for (const d of this.devices.values()) {
      if (d.isHost) continue;
      for (const i of d.cfg.interfaces.values()) {
        const k = `${d.id}|${i.name}`;
        const cur = { s: i.rt.status, p: i.rt.proto };
        now.set(k, cur);
        const old = this.prevIf.get(k);
        if (!old || this.quiet) continue;
        if (old.s !== cur.s) {
          if (cur.s === 'up') this.log(d, `%LINK-3-UPDOWN: Interface ${i.name}, changed state to up`);
          else if (cur.s === 'administratively down') this.log(d, `%LINK-5-CHANGED: Interface ${i.name}, changed state to administratively down`);
          else this.log(d, `%LINK-3-UPDOWN: Interface ${i.name}, changed state to down`);
        }
        if (old.p !== cur.p) this.log(d, `%LINEPROTO-5-UPDOWN: Line protocol on Interface ${i.name}, changed state to ${cur.p}`);
      }
    }
    this.prevIf = now;
    // routing adjacencies
    const nb = new Map();
    const P = this.rt.protocols || {};
    // a neighbor lost while our interface stays up and in OSPF (hello parameters changed, the far
    // end stopped sending) goes down when the dead interval runs out
    const ospfOn = new Set();
    for (const s of P.ospf?.inst || []) for (const o of s.ois) if (o.up && !o.passive) ospfOn.add(`${s.d.id}|${s.pid}|${o.i.name}`);
    this.ospfOn = ospfOn; // read by the messages of the previous pass's neighbors
    const ospfWhy = (s, o) => (this.ospfOn.has(`${s.d.id}|${s.pid}|${o.i.name}`) ? 'Dead timer expired' : 'Interface down or detached');
    for (const s of P.ospf?.inst || []) for (const o of s.ois) for (const n of o.nbrs) nb.set(`ospf|${s.d.id}|${s.pid}|${n.rid}|${o.i.name}`, { d: s.d, msg: (up) => `%OSPF-5-ADJCHG: Process ${s.pid}, Nbr ${fmtIPv4(n.rid)} on ${o.i.name} from ${up ? 'LOADING to FULL, Loading Done' : `FULL to DOWN, Neighbor Down: ${ospfWhy(s, o)}`}` });
    for (const s of P.eigrp?.inst || []) for (const f of s.ifs) for (const n of f.nbrs) nb.set(`eigrp|${s.d.id}|${s.as}|${n.ip}`, { d: s.d, msg: (up) => `%DUAL-5-NBRCHANGE: EIGRP-IPv4 ${s.as}: Neighbor ${fmtIPv4(n.ip)} (${f.i.name}) is ${up ? 'up: new adjacency' : 'down: holding time expired'}` });
    for (const s of P.bgp?.inst || []) for (const ss of s.sessions) nb.set(`bgp|${s.d.id}|${ss.ip}`, { d: s.d, msg: (up) => `%BGP-5-ADJCHANGE: neighbor ${fmtIPv4(ss.ip)} ${up ? 'Up' : 'Down'}` });
    if (!this.quiet && this.prevNbr.size + nb.size) {
      for (const [k, v] of nb) if (!this.prevNbr.has(k)) this.log(v.d, v.msg(true));
      for (const [k, v] of this.prevNbr) if (!nb.has(k) && this.devices.has(v.d.id)) this.log(v.d, v.msg(false));
    }
    this.prevNbr = nb;
    // HSRP state changes: %HSRP-5-STATECHANGE: <if> Grp <g> state <old> -> <new> (Cisco 10583-62). A router
    // taking over from the standby role logs Standby -> Active; one coming up passes Speak -> Standby
    // first; one losing the active role goes Active -> Speak -> Standby.
    const hs = new Map();
    for (const d of this.devices.values()) {
      if (d.isHost) continue;
      for (const i of d.cfg.interfaces.values()) for (const [g, h] of Object.entries(i.rt?.hsrp || {})) hs.set(`${d.id}|${i.name}|${g}`, { d, i, g, st: h.state });
    }
    if (!this.quiet && this.prevHsrp) {
      const steps = (a, b) => {
        if (a === b) return [];
        if (b === 'Init') return [[a, 'Init']];
        if (a === 'Standby' && b === 'Active') return [['Standby', 'Active']];
        if (a === 'Active') return b === 'Standby' ? [['Active', 'Speak'], ['Speak', 'Standby']] : [['Active', 'Speak'], ['Speak', b]];
        if (b === 'Active') return [['Speak', 'Standby'], ['Standby', 'Active']];
        if (b === 'Standby') return [['Speak', 'Standby']];
        return a === 'Standby' ? [['Standby', b]] : [];
      };
      const all = new Set([...hs.keys(), ...this.prevHsrp.keys()]);
      for (const k of all) {
        const n = hs.get(k), o = this.prevHsrp.get(k);
        const x = n || o;
        if (!this.devices.has(x.d.id)) continue;
        for (const [a, b] of steps(o?.st ?? 'Init', n?.st ?? 'Init')) this.log(x.d, `%HSRP-5-STATECHANGE: ${x.i.name} Grp ${x.g} state ${a} -> ${b}`);
      }
    }
    this.prevHsrp = hs;
    // CDP notices a native VLAN mismatch on a trunk (logged once when it appears)
    const nm = new Set();
    for (const d of this.devices.values()) {
      if (d.isHost || !d.cfg.cdpRun) continue;
      for (const p of d.rt.l2 || []) {
        const pp = p.peer;
        if (p.op !== 'trunk' || !pp?.isL2 || pp.if.rt.op !== 'trunk' || !pp.dev.cfg.cdpRun) continue;
        const theirs = pp.if.nativeVlan || 1;
        if ((p.native || 1) === theirs) continue;
        const k = `${d.id}|${p.name}|${p.native}|${theirs}`;
        nm.add(k);
        if (!this.quiet && !this.prevNative?.has(k)) this.log(d, `%CDP-4-NATIVE_VLAN_MISMATCH: Native VLAN mismatch discovered on ${p.name} (${p.native}), with ${pp.dev.cfg.hostname} ${pp.if.name} (${theirs}).`);
      }
    }
    this.prevNative = nm;
  }

  // ---- (de)serialization ----
  toJSON() {
    const devices = [];
    for (const d of this.devices.values()) {
      const o = { id: d.id, type: d.type, x: Math.round(d.x), y: Math.round(d.y) };
      const dp = defaultPorts(d.type);
      if (dp.join() !== d.ports.join()) o.ports = d.ports;
      if (d.isHost) o.host = hostToJSON(d.host);
      else if (d.wl) o.wireless = wlToJSON(d); // [wifi] GUI devices are saved as settings, not IOS text
      else {
        o.config = this.cliFactory ? this.cliFactory.runningConfig(this, d) : '';
        if (d.startup != null) o.startup = d.startup;
        const vl = [...d.cfg.vlans.entries()].filter(([k]) => k > 1 && (k < 1002 || k > 1005));
        if (vl.length) o.vlanDb = vl.map(([k, v]) => ({ id: k, name: v.name }));
        if (d.cfg.vtp.revision) o.vtpRevision = d.cfg.vtp.revision;
        const vt = d.cfg.vtp; // [labs-a] VTP domain/mode/password live in vlan.dat, not in running-config
        if (vt.domain || vt.mode !== 'server' || vt.password || vt.version !== 1) o.vtp = { domain: vt.domain, mode: vt.mode, password: vt.password, version: vt.version };
        if (d.cfg.cryptoKey) o.cryptoKey = d.cfg.cryptoKey; // RSA keys live outside running-config, like NVRAM
        const ops = opsToJSON(d); if (ops) o.ops = ops; // [ops] flash files, configuration register, boot state
      }
      devices.push(o);
    }
    return {
      format: 'xoc-netsim',
      version: 1,
      meta: this.meta,
      devices,
      links: this.links.map((l) => ({ a: `${l.a.dev}|${l.a.if}`, b: `${l.b.dev}|${l.b.if}`, dce: l.dce })),
    };
  }

  load(json) {
    this.devices.clear();
    this.links = [];
    this.state = {};
    this.prevIf = new Map();
    this.prevNbr = new Map();
    this.meta = { name: 'Untitled lab', notes: '', ...(json.meta || {}) };
    this.quiet = true;
    this.batch(() => {
      for (const o of json.devices || []) {
        const d = this.addDevice(o.type, o.id, { x: o.x, y: o.y, ports: o.ports });
        if (o.host) Object.assign(d.host, hostFromJSON(o.host, d.type));
        if (o.wireless && d.wl) wlFromJSON(this, d, o.wireless); // [wifi]
      }
      for (const l of json.links || []) {
        const [ad, ai] = l.a.split('|');
        const [bd, bi] = l.b.split('|');
        this.connect(ad, ai, bd, bi, { dce: l.dce });
      }
      for (const o of json.devices || []) {
        const d = this.devices.get(o.id);
        if (d.isHost) continue;
        if (o.vlanDb) for (const v of o.vlanDb) d.cfg.vlans.set(v.id, { name: v.name });
        if (o.cryptoKey) d.cfg.cryptoKey = o.cryptoKey;
        if (o.vtp) Object.assign(d.cfg.vtp, o.vtp); // [labs-a]
        if (o.vtpRevision) d.cfg.vtp.revision = o.vtpRevision;
        if (o.config && this.cliFactory) this.cliFactory.applyConfig(this, d, o.config);
        if (o.startup != null) d.startup = o.startup;
        opsFromJSON(d, o.ops); // [ops]
      }
    });
    this.update();
    this.quiet = false;
    this.emit('topology', {});
    return this;
  }
}

function ipStr(v) { return v == null ? null : fmtIPv4(v); }
function v6Num(v) { return v == null || v === '' ? null : typeof v === 'bigint' ? v : parseIPv6(String(v).replace(/\/\d+$/, '')); }
function ipNum(v) { return v == null || v === '' ? null : typeof v === 'number' ? v : parseIPv4(v); }

export function hostToJSON(h) {
  const o = { ipMode: h.ipMode, ip: ipStr(h.ip), prefix: h.prefix, gateway: ipStr(h.gateway), dns: ipStr(h.dns) };
  if (h.ipMode === 'dhcp') { o.ip = null; o.gateway = null; o.dns = null; }
  if (h.ipv6Mode && h.ipv6Mode !== 'off') Object.assign(o, { ipv6Mode: h.ipv6Mode, ipv6: h.ipv6Mode === 'static' && h.ipv6 != null ? fmtIPv6(h.ipv6) : null, ipv6Len: h.ipv6Len ?? 64, ipv6Gateway: h.ipv6Mode === 'static' && h.ipv6Gateway != null ? fmtIPv6(h.ipv6Gateway) : null });
  if (h.wifi) o.wifi = { ...h.wifi }; // [wifi]
  o.services = JSON.parse(JSON.stringify(h.services, (k, v) => (['start', 'gateway', 'dns', 'addr'].includes(k) && typeof v === 'number' ? fmtIPv4(v) : v)));
  return o;
}

export function hostFromJSON(o, type) {
  const h = { ipMode: o.ipMode || 'static', ip: ipNum(o.ip), prefix: o.prefix ?? 24, gateway: ipNum(o.gateway), dns: ipNum(o.dns), lease: null };
  Object.assign(h, { ipv6Mode: o.ipv6Mode || 'off', ipv6: v6Num(o.ipv6), ipv6Len: o.ipv6Len ?? (Number(/\/(\d+)$/.exec(o.ipv6 || '')?.[1]) || 64), ipv6Gateway: v6Num(o.ipv6Gateway) });
  if (o.mask) { const m = parseIPv4(o.mask); if (m != null) { let p = 0; while (p < 32 && (m & (0x80000000 >>> p))) p++; h.prefix = p; } }
  if (o.wifi) h.wifi = { ...o.wifi }; // [wifi]
  if (o.services) {
    h.services = JSON.parse(JSON.stringify(o.services), (k, v) => (['start', 'gateway', 'dns'].includes(k) && typeof v === 'string' ? parseIPv4(v) : k === 'addr' && typeof v === 'string' && parseIPv4(v) != null ? parseIPv4(v) : v));
  }
  return h;
}

export { shortIf, addrOf };
