// Simulation mode helpers on top of engine/trace.js (no UI).
//   const t = startSim(net);           // net.tracer: forwarding now records events
//   sendPdu(net, 'PC1', 'R1');         // one ICMP echo, like a simple PDU
//   t.events                           // [{seq, time, proto, last, at, in, out, decisions, ...}]
//   stopSim(net);
import { attachTracer, detachTracer, untraced, Tracer, protoOf, summary } from './engine/trace.js';
import { echo, hostIface } from './engine/forward.js';
import { addrOf, l3Ifaces } from './engine/l3.js';
import { endpointUp } from './engine/l2.js';
import { parseIPv4, fmtIPv4 } from './util/ip.js';

export function startSim(net, opts) { return net.tracer || attachTracer(net, opts); }
export function stopSim(net) { return detachTracer(net); }

// Address a PDU aimed at a device goes to: a host's IP, else the first usable interface address.
export function pduTarget(net, devId) {
  const d = net.devices.get(devId);
  if (!d) return null;
  if (d.isHost) return endpointUp(hostIface(d)) ? d.host.ip ?? null : null;
  const ifs = l3Ifaces(d).filter((i) => endpointUp(i) && addrOf(d, i));
  const pick = ifs.find((i) => i.kind !== 'loopback') || ifs[0];
  return pick ? addrOf(d, pick).addr : null;
}

// One ICMP echo request (and its reply) from a device to a device or an IPv4 address.
// Returns {ok, r, dst, error}. Records events when a tracer is attached.
export function sendPdu(net, fromId, to) {
  const d = net.devices.get(fromId);
  if (!d) return { ok: false, error: `장비 ${fromId} 없음` };
  const dst = typeof to === 'number' ? to : parseIPv4(String(to)) ?? pduTarget(net, to);
  if (dst == null) return { ok: false, error: '목적지 주소가 없습니다' };
  const r = echo(net, d, dst, {});
  net.markDirtyIfNeeded?.();
  return { ok: r.r === '!', r: r.r, dst: fmtIPv4(dst), trace: r.trace };
}

export { Tracer, attachTracer, detachTracer, untraced, protoOf, summary };
