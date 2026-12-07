// [voip] Layer 1/2 behaviour of an IP phone.
// The phone is a small three-port bridge: the switch port ("Switch"), the PC port
// ("PC") and the phone itself. When the access switch announces a voice VLAN over
// CDP, the phone sends and receives its own traffic tagged with that VLAN and passes
// untagged frames between the PC port and the switch port (data VLAN). Without a
// voice VLAN the phone shares the untagged VLAN with the PC.
// This module imports nothing from l2.js; l2.js hands in its frame walker.

export const PHONE_SW = 'Switch';
export const PHONE_PC = 'PC';
const isSwitchDev = (d) => d && (d.type === 'switch' || d.type === 'l3switch');

// switch-side peer of the phone's switch port: { dev, iface } or null
export function phoneUplink(net, d) {
  const link = net.linkOf(d.id, PHONE_SW);
  if (!link) return null;
  const p = link.other(d.id, PHONE_SW);
  const pd = net.devices.get(p.dev);
  const pi = pd?.iface(p.if);
  return pd && pi ? { dev: pd, iface: pi } : null;
}

// voice VLAN the switch announces to this phone over CDP (null: untagged operation)
export function phoneVoiceVlan(net, d) {
  const up = phoneUplink(net, d);
  if (!up || !isSwitchDev(up.dev) || !up.iface.switchport) return null;
  if (!up.dev.cfg.cdpRun || up.iface.cdp === false) return null;
  return up.iface.voiceVlan ?? null;
}

// PoE from the switch port ("power inline never" turns it off) or the power adapter
export function phonePowerSource(net, d) {
  if (d.host?.services?.phone?.adapter) return 'adapter';
  const up = phoneUplink(net, d);
  if (!up || !isSwitchDev(up.dev) || up.dev.isHost) return null;
  if (up.iface.shutdown) return null;
  const mode = up.iface.voip?.power?.mode || 'auto';
  return mode === 'never' ? null : 'poe';
}

// before link state is computed: an unpowered phone keeps both ports dark
export function phonePower(net) {
  for (const d of net.devices.values()) {
    if (d.type !== 'phone') continue;
    const src = phonePowerSource(net, d);
    d.rt.power = src;
    for (const n of d.ports) { const i = d.iface(n); if (i) i.shutdown = !src; }
  }
}

// A frame enters the phone on port pi (tag: VLAN tag or null). wire(net, dev, port, tag, out, ctx, path)
// is l2.js's walker; reached L3 endpoints are pushed to out.
export function phoneWire(net, pd, pi, tag, out, ctx, path, wire) {
  const key = `phone|${pd.id}|${pi.name}|${tag}`;
  if (ctx.seen.has(key)) return;
  ctx.seen.add(key);
  const self = pd.iface(PHONE_SW);
  const vv = phoneVoiceVlan(net, pd);
  const here = [...path, { dev: pd.id, in: pi.name }];
  const toSelf = () => { if (self && self.rt.proto === 'up' && ctx.start !== self) out.push({ dev: pd, iface: self, path: here }); };
  if (pi.name === PHONE_PC) {
    if (tag != null) return; // the PC port carries untagged frames only
    wire(net, pd, PHONE_SW, null, out, ctx, here);
    if (vv == null) toSelf();
    return;
  }
  if (tag == null) {
    wire(net, pd, PHONE_PC, null, out, ctx, here);
    if (vv == null) toSelf();
  } else if (tag === vv) toSelf();
}

// broadcast domain of the phone itself
export function phoneFlood(net, d, out, ctx, wire) {
  const vv = phoneVoiceVlan(net, d);
  ctx.seen.add(`phone|${d.id}|self`);
  wire(net, d, PHONE_SW, vv ?? null, out, ctx, []);
  if (vv == null) wire(net, d, PHONE_PC, null, out, ctx, []);
}
