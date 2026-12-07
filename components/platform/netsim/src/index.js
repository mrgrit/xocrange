// Public API of the simulator core (no UI, no grading, no AI).
import { Network } from './network.js';
import { CliSession, cliFactory, applyConfig, runningConfig, G } from './ios/cli.js';
import { HostSession } from './host/hostcli.js';
import { AsaSession } from './asa/cli.js'; // [asa]
import { ping, traceroute, tcpConnect } from './engine/forward.js';
import { parseIPv4, fmtIPv4, prefixToMask, maskToPrefix } from './util/ip.js';
import { DEVICE_TYPES, shortIf } from './model.js';
import { ping6, traceroute6 } from './engine/forward6.js';
import { parseIPv6, fmtIPv6 } from './util/ip.js';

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
  if (d.type === 'asa') return new AsaSession(net, d, { via: 'console' }); // [asa]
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
    const secret = t.isSecret?.();
    const r = t.input(c);
    out.push(`${p}${secret ? '' : c}`);
    if (r) out.push(r);
  }
  // the transcript ends: telnet/ssh sessions opened in it are disconnected (they free their vty line)
  for (let s = t.remote; s; s = s.remote) s.closed = true;
  return out.join('\n');
}

export function pingIp(net, from, ip, count = 4) {
  const d = net.devices.get(from);
  const v6 = typeof ip === 'bigint' ? ip : typeof ip === 'string' && parseIPv4(ip) == null ? parseIPv6(ip) : null;
  if (v6 != null) return ping6(net, d, v6, { count, ignoreNdMiss: true }).map((r) => r.r); // IPv6 target
  const res = ping(net, d, typeof ip === 'string' ? parseIPv4(ip) : ip, { count, ignoreArpMiss: true });
  return res.map((r) => r.r);
}

export { ping6, traceroute6, parseIPv6, fmtIPv6 };
export { placeCall, hangUp, phoneStatus, callCheck, activeCalls, CALL_RESULTS } from './engine/voice.js'; // [voip] phone calls for UI, tests and labs
export { startSim, stopSim, sendPdu, pduTarget, Tracer, untraced } from './sim.js'; // [sim]
export { sendBreak, powerCycle, syncSession, deviceState } from './ios/ops.js'; // [ops]
export {
  Network, CliSession, HostSession, applyConfig, runningConfig, ping, traceroute, tcpConnect, parseIPv4, fmtIPv4, prefixToMask, maskToPrefix, shortIf, DEVICE_TYPES, G as grammar,
};
