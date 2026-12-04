// Public API of the simulator core (no UI, no grading, no AI).
import { Network } from './network.js';
import { CliSession, cliFactory, applyConfig, runningConfig, G } from './ios/cli.js';
import { HostSession } from './host/hostcli.js';
import { ping, traceroute, tcpConnect } from './engine/forward.js';
import { parseIPv4, fmtIPv4, prefixToMask, maskToPrefix } from './util/ip.js';
import { DEVICE_TYPES, shortIf } from './model.js';

export function createNetwork(json, opts) {
  const net = new Network(opts);
  net.cliFactory = cliFactory;
  if (json) net.load(typeof json === 'string' ? JSON.parse(json) : json);
  return net;
}

// Open an interactive terminal on a device (console for routers/switches, command prompt for hosts).
export function openTerminal(net, deviceId) {
  const d = net.devices.get(deviceId);
  if (!d) throw new Error(`no device ${deviceId}`);
  return d.isHost ? new HostSession(net, d) : new CliSession(net, d, { via: 'console' });
}

// Run a list of commands on a device as if typed at the console (privileged).
// Returns the transcript. Used by tests, graders and the AI agent.
export function runCommands(net, deviceId, commands, { privileged = true } = {}) {
  const t = openTerminal(net, deviceId);
  const out = [];
  if (!t.dev.isHost && privileged) { t.pending = null; t.mode = 'exec'; }
  const list = Array.isArray(commands) ? commands : String(commands).split(/\r?\n/);
  for (const c of list) {
    const p = t.prompt();
    const r = t.input(c);
    out.push(`${p}${t.isSecret?.() ? '' : c}`);
    if (r) out.push(r);
  }
  return out.join('\n');
}

export function pingIp(net, from, ip, count = 4) {
  const d = net.devices.get(from);
  const res = ping(net, d, typeof ip === 'string' ? parseIPv4(ip) : ip, { count, ignoreArpMiss: true });
  return res.map((r) => r.r);
}

export {
  Network, CliSession, HostSession, applyConfig, runningConfig, ping, traceroute, tcpConnect, parseIPv4, fmtIPv4, prefixToMask, maskToPrefix, shortIf, DEVICE_TYPES, G as grammar,
};
