// IP SLA probes and track objects. Evaluated after the routing tables are
// built; when a track changes state the caller recomputes routing so tracked
// static routes and FHRP priority decrements take effect.
import { echo } from './forward.js';
import { endpointUp } from './l2.js';
import { addrOf, ribFor } from './l3.js';
import { fmtIPv4 } from '../util/ip.js';

function describe(t) {
  if (t.type === 'sla') return `ip sla ${t.sla} ${t.mode || 'reachability'}`;
  if (t.type === 'iface') return `interface ${t.if} ${t.what === 'ip-routing' ? 'ip routing' : 'line-protocol'}`;
  return `ip route ${fmtIPv4(t.net)}/${t.len} reachability`;
}

export function computeTracks(net) {
  let changed = false;
  for (const d of net.devices.values()) {
    if (d.isHost) continue;
    const slas = d.cfg.slas || {};
    const tracks = d.cfg.tracks || {};
    if (!Object.keys(slas).length && !Object.keys(tracks).length) { d.rt.track = {}; continue; }
    if (!d.rt.sla) d.rt.sla = {};
    for (const [id, sla] of Object.entries(slas)) {
      const prev = d.rt.sla[id] || { ok: 0, fail: 0 };
      if (!sla.scheduled || sla.target == null) { d.rt.sla[id] = { ...prev, state: null }; continue; }
      let src;
      if (sla.srcIf) { const i = d.iface(sla.srcIf); src = i ? addrOf(d, i)?.addr : undefined; }
      if (sla.srcIp != null) src = sla.srcIp;
      const r = echo(net, d, sla.target, { source: src ?? undefined, ignoreArpMiss: true, vrf: sla.vrf || '' });
      const ok = r.r === '!';
      d.rt.sla[id] = { state: ok, ok: prev.ok + (ok ? 1 : 0), fail: prev.fail + (ok ? 0 : 1), rtt: ok ? 1 : null, code: ok ? 'OK' : 'Timeout' };
    }
    const old = d.rt.track || {};
    const now = {};
    for (const [id, t] of Object.entries(tracks)) {
      let up = false;
      if (t.type === 'sla') up = d.rt.sla?.[t.sla]?.state === true;
      else if (t.type === 'iface') {
        const i = d.iface(t.if);
        up = !!i && endpointUp(i) && (t.what !== 'ip-routing' || !!addrOf(d, i));
      } else if (t.type === 'route') up = ribFor(d, t.vrf || '').some((r) => r.net === t.net && r.len === t.len && r.code !== 'L');
      now[id] = up;
      if (old[id] !== undefined && old[id] !== up) net.log(d, `%TRACK-6-STATE: ${id} ${describe(t)} ${up ? 'Down -> Up' : 'Up -> Down'}`);
      if (old[id] !== up) changed = true;
    }
    d.rt.track = now;
  }
  return changed;
}

export { describe as describeTrack };
