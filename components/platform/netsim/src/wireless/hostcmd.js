// Command prompt additions for hosts with a wireless NIC:
//   netsh wlan show interfaces | networks, and the second adapter in ipconfig.
import { macWindows } from '../util/ip.js';
import { assocOf, scan, signalOf } from '../engine/wireless.js';
import { RADIO, WNIC } from './config.js';

const AUTH = { open: 'Open', 'wpa2-psk': 'WPA2-Personal', 'wpa2-ent': 'WPA2-Enterprise' };
const CIPHER = { open: 'None', 'wpa2-psk': 'CCMP', 'wpa2-ent': 'CCMP' };
const colon = (mac) => macWindows(mac).replace(/-/g, ':').toLowerCase();
const row = (k, v, w = 23) => `    ${k.padEnd(w)}: ${v}`;

function showInterfaces(net, d) {
  const nic = d.iface(WNIC);
  if (!nic) return 'There is no wireless interface on the system.';
  const a = assocOf(net, d.id);
  const L = ['', 'There is 1 interface on the system:', '', row('Name', WNIC), row('Description', 'Wireless Network Adapter'), row('Physical address', colon(nic.mac))];
  if (!a || nic.rt?.proto !== 'up') {
    L.push(row('State', 'disconnected'), row('Radio status', 'Hardware On', 23));
    return L.join('\n');
  }
  const ap = net.devices.get(a.ap);
  const bssid = ap?.iface(RADIO)?.mac || ap?.iface(ap.ports[0])?.mac || '0000.0000.0000';
  L.push(row('State', 'connected'), row('SSID', a.ssid), row('BSSID', colon(bssid)), row('Network type', 'Infrastructure'), row('Radio type', '802.11n'),
    row('Authentication', AUTH[a.security] || a.security), row('Cipher', CIPHER[a.security] || 'None'), row('Connection mode', 'Profile'), row('Channel', a.channel),
    row('Receive rate (Mbps)', '144'), row('Transmit rate (Mbps)', '144'), row('Signal', `${signalOf(net, d, a)}%`), row('Profile', a.ssid));
  return L.join('\n');
}

function showNetworks(net, d) {
  if (!d.iface(WNIC)) return 'There is no wireless interface on the system.';
  const list = scan(net, d);
  const L = ['', `Interface name : ${WNIC}`, `There ${list.length === 1 ? 'is 1 network' : `are ${list.length} networks`} currently visible.`];
  list.forEach((n, k) => {
    L.push('', `SSID ${k + 1} : ${n.ssid}`, row('Network type', 'Infrastructure', 24), row('Authentication', AUTH[n.security] || n.security, 24), row('Encryption', CIPHER[n.security] || 'None', 24), row('Signal', `${n.signal}%`, 24), row('Channel', n.channel, 24));
  });
  return L.join('\n');
}

export function netsh(net, d, args) {
  const a = args.map((x) => x.toLowerCase());
  if (a[0] === 'wlan' && a[1] === 'show' && /^interfaces?$/.test(a[2] || '')) return showInterfaces(net, d);
  if (a[0] === 'wlan' && a[1] === 'show' && a[2] === 'networks') return showNetworks(net, d);
  return 'Usage: netsh wlan show (interfaces | networks)';
}

// adapters other than the active one, shown by ipconfig on hosts with a wireless NIC
export function ipconfigOthers(net, d, nic, all) {
  if (!d.iface(WNIC)) return [];
  const L = [];
  for (const p of d.ports) {
    const i = d.iface(p);
    if (!i || i === nic) continue;
    L.push('', `${p} Connection:`, '', '   Media State.....................: Media disconnected');
    if (all) L.push(`   Physical Address................: ${macWindows(i.mac).toUpperCase()}`);
  }
  return L;
}
