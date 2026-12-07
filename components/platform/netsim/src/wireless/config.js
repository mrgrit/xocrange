// Settings of the GUI-configured wireless devices (SOHO wireless router, autonomous AP,
// WLC, lightweight AP) and of host wireless NICs. A device keeps its settings in d.wl;
// rebuildWireless() turns them into an internal IOS-style configuration so the existing
// L3 engine does the addressing, routing, NAT and DHCP work.
import { newDeviceConfig, newInterface } from '../model.js';
import { parseIPv4, fmtIPv4, prefixToMask, networkOf, broadcastOf, macFrom } from '../util/ip.js';

export const RADIO = 'Dot11Radio0';
export const WNIC = 'Wireless0';
export const SECURITY = ['open', 'wpa2-psk', 'wpa2-ent'];
export const SECURITY_LABEL = { open: '없음', 'wpa2-psk': 'WPA2-PSK', 'wpa2-ent': 'WPA2-Enterprise' };
export const DEFAULT_RANGE = 450;

export const isWirelessType = (t) => t === 'wrouter' || t === 'ap' || t === 'wlc' || t === 'lap';

// '192.168.0.1/24' -> {addr, prefix}; a bare address gets /24
export function cidr(s) {
  if (s == null || s === '') return null;
  const m = /^\s*([\d.]+)\s*(?:\/\s*(\d{1,2}))?\s*$/.exec(String(s));
  if (!m) return null;
  const addr = parseIPv4(m[1]);
  const prefix = m[2] != null ? Number(m[2]) : 24;
  if (addr == null || prefix < 1 || prefix > 32) return null;
  return { addr, prefix };
}
const mask = (p) => fmtIPv4(prefixToMask(p));
const wild = (p) => fmtIPv4(~prefixToMask(p) >>> 0);

export function defaultWl(type) {
  switch (type) {
    case 'wrouter':
      return {
        wan: { mode: 'dhcp', ip: '', gateway: '', dns: '' },
        lan: { ip: '192.168.0.1/24' },
        dhcp: { enabled: true, start: '192.168.0.100', count: 50, dns: '' },
        nat: true,
        radio: { enabled: true, ssid: 'Default', security: 'open', psk: '', radiusIp: '', radiusSecret: '', channel: 6, hidden: false, macFilter: 'off', macs: [] },
        range: DEFAULT_RANGE,
      };
    case 'ap':
      return {
        mgmt: { mode: 'none', ip: '', gateway: '' },
        enabled: true, channel: 1, nativeVlan: 1,
        ssids: [{ ssid: 'Default', security: 'open', psk: '', vlan: null, hidden: false }],
        radius: { ip: '', secret: '' },
        range: DEFAULT_RANGE,
      };
    case 'wlc':
      return { mgmt: { ip: '', gateway: '', vlan: 0 }, ifaces: [], wlans: [], radius: [] };
    case 'lap':
      return { mode: 'dhcp', ip: '', gateway: '', wlcIp: '', channel: null, range: DEFAULT_RANGE };
    default:
      return null;
  }
}

export function defaultHostWifi() {
  return { ssid: '', security: 'open', psk: '', user: '', password: '' };
}

const clone = (o) => JSON.parse(JSON.stringify(o));
const isObj = (x) => x && typeof x === 'object' && !Array.isArray(x);

// deep merge; arrays and scalars replace
export function mergeWl(base, patch) {
  const out = isObj(base) ? { ...base } : {};
  for (const [k, v] of Object.entries(patch || {})) out[k] = isObj(v) && isObj(out[k]) ? mergeWl(out[k], v) : clone(v ?? null);
  return out;
}

// ---- interface lists ----
function virtualIfaces(d) {
  if (d.type === 'wrouter' || d.type === 'ap') return ['Vlan1', RADIO];
  if (d.type === 'wlc') return [RADIO];
  return [];
}

// VLAN carried by a WLC interface ('management' or a dynamic interface name)
export function wlcIfaceVlan(w, name) {
  if (!name || name === 'management') return Number(w.mgmt.vlan) || 0;
  const x = w.ifaces.find((f) => f.name === name);
  return x ? Number(x.vlan) || 0 : null;
}

// IOS-style text for the device's settings. Applied to a fresh configuration.
export function genConfig(d) {
  const w = d.wl;
  const L = [`hostname ${d.id}`];
  if (d.type === 'wrouter') {
    const lan = cidr(w.lan.ip);
    const wan = w.wan.mode === 'static' ? cidr(w.wan.ip) : null;
    L.push('interface Internet0');
    if (w.wan.mode === 'dhcp') L.push(' ip address dhcp');
    else if (wan) L.push(` ip address ${fmtIPv4(wan.addr)} ${mask(wan.prefix)}`);
    if (w.nat) L.push(' ip nat outside');
    L.push('interface Vlan1');
    if (lan) L.push(` ip address ${fmtIPv4(lan.addr)} ${mask(lan.prefix)}`);
    if (w.nat) L.push(' ip nat inside');
    L.push('ip routing');
    const gw = parseIPv4(w.wan.gateway || '');
    if (wan && gw != null) L.push(`ip route 0.0.0.0 0.0.0.0 ${fmtIPv4(gw)}`);
    if (w.nat && lan) L.push(`access-list 1 permit ${fmtIPv4(networkOf(lan.addr, lan.prefix))} ${wild(lan.prefix)}`, 'ip nat inside source list 1 interface Internet0 overload');
    const start = parseIPv4(w.dhcp.start || '');
    if (w.dhcp.enabled && lan && start != null) {
      const net = networkOf(lan.addr, lan.prefix), bc = broadcastOf(lan.addr, lan.prefix);
      const count = Math.max(1, Number(w.dhcp.count) || 1);
      const last = Math.min(bc - 1, start + count - 1);
      if (start > net + 1) L.push(`ip dhcp excluded-address ${fmtIPv4(net + 1)} ${fmtIPv4(Math.min(start - 1, bc - 1))}`);
      if (last < bc - 1) L.push(`ip dhcp excluded-address ${fmtIPv4(Math.max(last + 1, net + 1))} ${fmtIPv4(bc - 1)}`);
      L.push('ip dhcp pool LAN', ` network ${fmtIPv4(net)} ${mask(lan.prefix)}`, ` default-router ${fmtIPv4(lan.addr)}`);
      const dns = parseIPv4(w.dhcp.dns || '') ?? parseIPv4(w.wan.dns || '');
      if (dns != null) L.push(` dns-server ${fmtIPv4(dns)}`);
    }
  } else if (d.type === 'ap' || d.type === 'lap') {
    const m = d.type === 'ap' ? w.mgmt : w;
    const ifn = d.type === 'ap' ? 'Vlan1' : d.ports[0];
    const a = m.mode === 'static' ? cidr(m.ip) : null;
    L.push(`interface ${ifn}`);
    if (m.mode === 'dhcp') L.push(' ip address dhcp');
    else if (a) L.push(` ip address ${fmtIPv4(a.addr)} ${mask(a.prefix)}`);
    const gw = parseIPv4(m.gateway || '');
    if (a && gw != null) L.push(`ip default-gateway ${fmtIPv4(gw)}`);
  } else if (d.type === 'wlc') {
    const port = d.ports[0];
    const add = (vlan, c, helper) => {
      if (!c) return;
      if (vlan) L.push(`interface ${port}.${vlan}`, ` encapsulation dot1Q ${vlan}`);
      else L.push(`interface ${port}`);
      L.push(` ip address ${fmtIPv4(c.addr)} ${mask(c.prefix)}`);
      if (helper != null) L.push(` ip helper-address ${fmtIPv4(helper)}`);
    };
    const used = new Set();
    const mv = Number(w.mgmt.vlan) || 0;
    add(mv, cidr(w.mgmt.ip), null);
    used.add(mv);
    for (const f of w.ifaces) {
      const v = Number(f.vlan) || 0;
      if (!v || used.has(v)) continue; // a dynamic interface needs its own VLAN
      used.add(v);
      add(v, cidr(f.ip), parseIPv4(f.dhcp || ''));
    }
    const gw = parseIPv4(w.mgmt.gateway || '');
    if (gw != null) L.push(`ip default-gateway ${fmtIPv4(gw)}`);
  }
  return L.join('\n');
}

// Replace the device configuration with one generated from d.wl.
export function rebuildWireless(net, d) {
  const old = d.cfg.interfaces;
  // a SOHO router that changes its LAN settings restarts its DHCP service: its clients ask again
  const oldLan = old.get('Vlan1')?.ip?.addr;
  if (d.type === 'wrouter' && oldLan != null) {
    const sig = JSON.stringify([d.wl.lan, d.wl.dhcp]);
    if (d.rt.wlLanSig && d.rt.wlLanSig !== sig) {
      for (const h of net.devices.values()) if (h.isHost && h.host.lease?.server === oldLan) h.host.lease = null;
      d.rt.dhcpBindings = [];
    }
    d.rt.wlLanSig = sig;
  } else if (d.type === 'wrouter') d.rt.wlLanSig = JSON.stringify([d.wl.lan, d.wl.dhcp]);
  const cfg = newDeviceConfig(d.type, d.id);
  let k = 0;
  for (const n of [...d.ports, ...virtualIfaces(d)]) {
    const o = old.get(n);
    const i = newInterface(n, d.type);
    i.mac = o?.mac || macFrom(d.seed, 150 + k);
    if (o?.st) i.st = o.st;
    cfg.interfaces.set(n, i);
    k++;
  }
  d.cfg = cfg;
  if (net.cliFactory) net.cliFactory.applyConfig(net, d, genConfig(d));
  else net.changed();
}

export function wlInit(net, d) {
  if (d.isHost) {
    if (d.cfg.interfaces.has(WNIC)) d.host.wifi ||= defaultHostWifi();
    return;
  }
  if (!isWirelessType(d.type)) return;
  d.wl = defaultWl(d.type);
  rebuildWireless(net, d);
}

export function wlToJSON(d) {
  return clone(d.wl);
}

export function wlFromJSON(net, d, o) {
  d.wl = mergeWl(defaultWl(d.type), o || {});
  rebuildWireless(net, d);
}

// Add or remove the wireless NIC of a PC (laptops always have one).
export function setHostNic(net, d, on) {
  const has = d.ports.includes(WNIC);
  if (on && !has) {
    d.ports = [...d.ports, WNIC];
    const i = newInterface(WNIC, d.type);
    i.mac = macFrom(d.seed, d.ports.length);
    d.cfg.interfaces.set(WNIC, i);
    d.host.wifi ||= defaultHostWifi();
  } else if (!on && has && d.type !== 'laptop') {
    d.ports = d.ports.filter((p) => p !== WNIC);
    d.cfg.interfaces.delete(WNIC);
  }
  net.changed();
  net.emit('topology', {});
}

// Public setter used by the GUI, the lab kit and tests.
// Hosts: { ssid, security, psk, user, password, nic:true }   Wireless devices: partial d.wl
export function configureWireless(net, id, patch) {
  const d = typeof id === 'string' ? net.devices.get(id) : id;
  if (!d) throw new Error(`no device ${id}`);
  if (d.isHost) {
    const { nic, ...rest } = patch || {};
    if (nic === false && d.type !== 'laptop') { setHostNic(net, d, false); return d; }
    if (nic && !d.ports.includes(WNIC)) setHostNic(net, d, true);
    if (!d.ports.includes(WNIC)) throw new Error(`${d.id} has no wireless NIC`);
    d.host.wifi = { ...(d.host.wifi || defaultHostWifi()), ...rest };
    net.changed();
    return d;
  }
  if (!d.wl) throw new Error(`${d.id} is not a wireless device`);
  d.wl = mergeWl(d.wl, patch);
  rebuildWireless(net, d);
  return d;
}
