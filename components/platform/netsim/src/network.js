// Network: owns devices and links, runs the control plane after each change,
// emits events, and (de)serializes labs.
import { Device, Link, DEVICE_TYPES, normalizeIfName, defaultPorts, shortIf } from './model.js';
import { computePhysical, computeEtherChannel, buildL2Ports, computeDtp, computeVtp, computeStp, applyBpduGuard, computeSvi, floodFrom } from './engine/l2.js';
import { computeL3, addrOf } from './engine/l3.js';
import { dhcpAcquire, hostIface } from './engine/forward.js';
import { parseIPv4, fmtIPv4, hashStr } from './util/ip.js';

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
  }

  on(fn) { this.listeners.add(fn); return () => this.listeners.delete(fn); }
  emit(type, data) { for (const fn of this.listeners) { try { fn({ type, ...data }); } catch (e) { /* listener errors are ignored */ } } }

  log(dev, msg) {
    dev.rt.logs.push({ t: Date.now(), msg });
    if (dev.rt.logs.length > 200) dev.rt.logs.shift();
    if (!this.quiet) this.emit('log', { device: dev.id, msg });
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
    return d.ports.filter((p) => !this.linkOf(devId, p));
  }

  connect(aDev, aIf, bDev, bIf, opts = {}) {
    const A = this.devices.get(aDev), B = this.devices.get(bDev);
    if (!A || !B) throw new Error('no such device');
    aIf = A.ports.includes(aIf) ? aIf : normalizeIfName(aIf);
    bIf = B.ports.includes(bIf) ? bIf : normalizeIfName(bIf);
    if (!A.ports.includes(aIf) || !B.ports.includes(bIf)) throw new Error('no such port');
    if (this.linkOf(aDev, aIf) || this.linkOf(bDev, bIf)) throw new Error('port in use');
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
    this.updateHosts();
    this.flushTables();
    this.diffAndLog();
    this.pendingErr = false;
    this.emit('change', {});
  }

  updateHosts() {
    let again = false;
    for (const d of this.devices.values()) {
      const nic = d.isHost ? hostIface(d) : null;
      const targets = d.isHost ? (d.host.ipMode === 'dhcp' ? [nic] : []) : [...d.cfg.interfaces.values()].filter((i) => i.dhcpClient);
      for (const i of targets) {
        if (!i || i.rt.proto !== 'up') {
          if (d.isHost && d.host.lease) { d.host.lease = null; d.host.ip = null; d.host.gateway = null; }
          continue;
        }
        const sig = floodFrom(this, d, i).map((e) => `${e.dev.id}|${e.iface.name}`).sort().join(',');
        const cur = d.isHost ? d.host.lease : i.st.dhcp;
        if (cur && cur.sig === sig && !cur.apipa) continue;
        const b = dhcpAcquire(this, d, i);
        if (d.isHost) {
          if (b) {
            d.host.ip = b.ip; d.host.prefix = b.prefix; d.host.gateway = b.gw; d.host.dns = b.dns;
            d.host.lease = { sig, server: b.server, domain: b.domain };
          } else {
            const h = hashStr(i.mac);
            d.host.ip = parseIPv4(`169.254.${(h >>> 8) & 255 || 1}.${h & 255 || 1}`);
            d.host.prefix = 16; d.host.gateway = null; d.host.dns = null;
            d.host.lease = { sig, apipa: true };
          }
        } else if (b) {
          i.st.dhcp = { addr: b.ip, prefix: b.prefix, gw: b.gw, sig };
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
          if (cur.s === 'up') this.log(d, `%LINK-5-CHANGED: Interface ${i.name}, changed state to up`);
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
    for (const s of P.ospf?.inst || []) for (const o of s.ois) for (const n of o.nbrs) nb.set(`ospf|${s.d.id}|${s.pid}|${n.rid}|${o.i.name}`, { d: s.d, msg: (up) => `%OSPF-5-ADJCHG: Process ${s.pid}, Nbr ${fmtIPv4(n.rid)} on ${o.i.name} from ${up ? 'LOADING to FULL, Loading Done' : 'FULL to DOWN, Neighbor Down: Interface down or detached'}` });
    for (const s of P.eigrp?.inst || []) for (const f of s.ifs) for (const n of f.nbrs) nb.set(`eigrp|${s.d.id}|${s.as}|${n.ip}`, { d: s.d, msg: (up) => `%DUAL-5-NBRCHANGE: EIGRP-IPv4 ${s.as}: Neighbor ${fmtIPv4(n.ip)} (${f.i.name}) is ${up ? 'up: new adjacency' : 'down: holding time expired'}` });
    for (const s of P.bgp?.inst || []) for (const ss of s.sessions) nb.set(`bgp|${s.d.id}|${ss.ip}`, { d: s.d, msg: (up) => `%BGP-5-ADJCHANGE: neighbor ${fmtIPv4(ss.ip)} ${up ? 'Up' : 'Down'}` });
    if (!this.quiet && this.prevNbr.size + nb.size) {
      for (const [k, v] of nb) if (!this.prevNbr.has(k)) this.log(v.d, v.msg(true));
      for (const [k, v] of this.prevNbr) if (!nb.has(k) && this.devices.has(v.d.id)) this.log(v.d, v.msg(false));
    }
    this.prevNbr = nb;
  }

  // ---- (de)serialization ----
  toJSON() {
    const devices = [];
    for (const d of this.devices.values()) {
      const o = { id: d.id, type: d.type, x: Math.round(d.x), y: Math.round(d.y) };
      const dp = defaultPorts(d.type);
      if (dp.join() !== d.ports.join()) o.ports = d.ports;
      if (d.isHost) o.host = hostToJSON(d.host);
      else {
        o.config = this.cliFactory ? this.cliFactory.runningConfig(this, d) : '';
        if (d.startup != null) o.startup = d.startup;
        const vl = [...d.cfg.vlans.entries()].filter(([k]) => k > 1 && (k < 1002 || k > 1005));
        if (vl.length) o.vlanDb = vl.map(([k, v]) => ({ id: k, name: v.name }));
        if (d.cfg.vtp.revision) o.vtpRevision = d.cfg.vtp.revision;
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
        if (o.vtpRevision) d.cfg.vtp.revision = o.vtpRevision;
        if (o.config && this.cliFactory) this.cliFactory.applyConfig(this, d, o.config);
        if (o.startup != null) d.startup = o.startup;
      }
    });
    this.update();
    this.quiet = false;
    this.emit('topology', {});
    return this;
  }
}

function ipStr(v) { return v == null ? null : fmtIPv4(v); }
function ipNum(v) { return v == null || v === '' ? null : typeof v === 'number' ? v : parseIPv4(v); }

export function hostToJSON(h) {
  const o = { ipMode: h.ipMode, ip: ipStr(h.ip), prefix: h.prefix, gateway: ipStr(h.gateway), dns: ipStr(h.dns) };
  if (h.ipMode === 'dhcp') { o.ip = null; o.gateway = null; o.dns = null; }
  o.services = JSON.parse(JSON.stringify(h.services, (k, v) => (['start', 'gateway', 'dns', 'addr'].includes(k) && typeof v === 'number' ? fmtIPv4(v) : v)));
  return o;
}

export function hostFromJSON(o, type) {
  const h = { ipMode: o.ipMode || 'static', ip: ipNum(o.ip), prefix: o.prefix ?? 24, gateway: ipNum(o.gateway), dns: ipNum(o.dns), lease: null };
  if (o.mask) { const m = parseIPv4(o.mask); if (m != null) { let p = 0; while (p < 32 && (m & (0x80000000 >>> p))) p++; h.prefix = p; } }
  if (o.services) {
    h.services = JSON.parse(JSON.stringify(o.services), (k, v) => (['start', 'gateway', 'dns'].includes(k) && typeof v === 'string' ? parseIPv4(v) : k === 'addr' && typeof v === 'string' && parseIPv4(v) != null ? parseIPv4(v) : v));
  }
  return h;
}

export { shortIf, addrOf };
