// [ops] Device storage and boot state: flash:/nvram: files, IOS images, the
// configuration register, and the TFTP/FTP file stores of servers. Transfers
// are carried by the simulated network (UDP 69 + data port, TCP 21), so routing,
// ACLs and NAT decide whether a copy works.
import { exchange } from './services.js';
import { tcpConnect, sourceFor } from './forward.js';
import { hashStr } from '../util/ip.js';

// Platform of each device type: model, file system sizes, factory image.
const PLATFORMS = {
  router: { family: 'c2900', model: 'CISCO2911/K9', flash: 256487424, nvram: 262136, image: 'c2900-universalk9-mz.SPA.151-4.M4.bin', confreg: 0x2102 },
  switch: { family: 'c2960', model: 'WS-C2960-24TT-L', flash: 64016384, nvram: 65536, image: 'c2960-lanbasek9-mz.150-2.SE4.bin', confreg: 0xf },
  l3switch: { family: 'c3560', model: 'WS-C3560-24PS', flash: 32514048, nvram: 524288, image: 'c3560-ipservicesk9-mz.150-2.SE4.bin', confreg: 0xf },
};

// Known images and their sizes (bytes). Servers offer these over TFTP/FTP by default.
export const IMAGE_SIZES = {
  'c2900-universalk9-mz.SPA.151-4.M4.bin': 33591768,
  'c2900-universalk9-mz.SPA.155-3.M4a.bin': 108140024,
  'c2960-lanbasek9-mz.150-2.SE4.bin': 4670455,
  'c2960-lanbasek9-mz.152-2.E6.bin': 12963328,
  'c3560-ipservicesk9-mz.150-2.SE4.bin': 13832269,
  'c3560-ipservicesk9-mz.150-2.SE11.bin': 18874368,
};

const IMAGE_DATE = Date.UTC(2014, 2, 6, 21, 33, 24);
const VLAN_DAT = 736;

export function platform(d) {
  return PLATFORMS[d.type] || PLATFORMS.router;
}

export const isSwitchType = (d) => d.type === 'switch' || d.type === 'l3switch';

export function byteLen(text) {
  return new TextEncoder().encode(String(text ?? '')).length;
}

export function textFile(name, content, date = Date.now()) {
  return { name, size: byteLen(content), kind: 'text', content: String(content), date };
}

export function imageFile(name, size, date = IMAGE_DATE) {
  return { name, size: size ?? IMAGE_SIZES[name] ?? 20000000, kind: 'image', date };
}

// "c2900-universalk9-mz.SPA.155-3.M4a.bin" -> family c2900, version 15.5(3)M4a
export function imageInfo(name) {
  const n = String(name || '');
  const parts = n.split('-');
  const family = (parts[0] || 'unknown').toLowerCase();
  const feature = (parts[1] || 'ipbase').toUpperCase();
  const m = /(\d)(\d)(\d?)-(\d+)\.([A-Za-z]+\d*[a-z]?)\.bin$/.exec(n);
  const version = m ? `${m[1]}${m[2]}.${m[3] || '0'}(${m[4]})${m[5]}` : '15.0(2)';
  const P = family.toUpperCase();
  return { family, version, platform: P, feature: `${P}-${feature}-M` };
}

// Only images built for the device's platform boot on it.
export function imageFits(d, f) {
  return f?.kind === 'image' && imageInfo(f.name).family === platform(d).family;
}

// Boot and storage state of a router/switch, created on first use.
export function ops(d) {
  if (d.isHost) return null;
  if (!d.ops) {
    const P = platform(d);
    d.ops = {
      flash: [imageFile(P.image)],
      confreg: P.confreg, // value used at the last boot
      confregNext: P.confreg, // value for the next boot ("config-register" / "confreg")
      state: 'run', // 'run' | 'rommon' (router ROM monitor) | 'bootldr' (switch boot loader)
      image: P.image, // running image
      bootTime: Date.now(),
      lastReset: 'power-on',
      bootWindow: false, // true right after a (re)boot until the next console input: Break is accepted
      setupPending: false, // booted without a configuration: initial configuration dialog
      vars: {}, // ROM monitor variables (IP_ADDRESS=...)
      prompt: 1, // ROM monitor prompt counter
      flashInit: false, // switch boot loader: flash_init done
      vlanDatGone: false,
      seq: 0, // incremented on every boot, so open sessions notice the restart
    };
  }
  return d.ops;
}

// ---------------------------------------------------------------- flash ----
// Real files plus the ones derived from other state on switches:
// vlan.dat (VLAN database) and config.text (the startup-config lives in flash).
export function flashFiles(d) {
  const o = ops(d);
  const list = o.flash.slice();
  if (isSwitchType(d)) {
    if (!o.vlanDatGone && !list.some((f) => f.name === 'vlan.dat')) list.push({ name: 'vlan.dat', size: VLAN_DAT, kind: 'vlandat', date: Date.UTC(1993, 2, 1, 0, 8, 8), synthetic: true });
    if (d.startup != null) list.push({ name: 'config.text', size: byteLen(d.startup), kind: 'text', content: d.startup, date: o.bootTime, synthetic: true });
  }
  return list;
}

export function normName(n) {
  return String(n || '').replace(/^flash\d?:/i, '').replace(/^\/+/, '');
}

export function findFlash(d, name) {
  const n = normName(name);
  return flashFiles(d).find((f) => f.name === n) || null;
}

export function flashUsed(d) {
  return flashFiles(d).reduce((a, f) => a + f.size, 0);
}

export function flashFree(d) {
  return platform(d).flash - flashUsed(d);
}

// Write (or replace) a file. Returns {ok} or {error:'space'|'name'}.
export function writeFlash(d, file) {
  const o = ops(d);
  const name = normName(file.name);
  if (!name || /[\s/]/.test(name)) return { error: 'name' };
  const old = findFlash(d, name);
  if (flashFree(d) + (old ? old.size : 0) < file.size) return { error: 'space' };
  if (isSwitchType(d) && name === 'config.text') { d.startup = file.content ?? ''; return { ok: true }; }
  if (isSwitchType(d) && name === 'vlan.dat') { o.vlanDatGone = false; return { ok: true }; }
  const f = { name, size: file.size, kind: file.kind || 'text', date: file.date ?? Date.now() };
  if (file.content != null) f.content = file.content;
  const k = o.flash.findIndex((x) => x.name === name);
  if (k >= 0) o.flash[k] = f;
  else o.flash.push(f);
  return { ok: true };
}

export function deleteFlash(d, name) {
  const o = ops(d);
  const n = normName(name);
  const f = findFlash(d, n);
  if (!f) return false;
  if (f.synthetic && n === 'config.text') d.startup = null;
  else if (f.synthetic && n === 'vlan.dat') { resetVlanDb(d); o.vlanDatGone = true; }
  else o.flash = o.flash.filter((x) => x.name !== n);
  return true;
}

export function renameFlash(d, from, to) {
  const f = findFlash(d, from);
  if (!f) return { error: 'missing' };
  const copy = { ...f, name: normName(to) };
  delete copy.synthetic;
  if (!copy.name || /[\s/]/.test(copy.name)) return { error: 'name' };
  if (normName(from) === copy.name) return { ok: true };
  deleteFlash(d, from); // frees the space the renamed file needs
  return writeFlash(d, copy);
}

export function eraseFlash(d) {
  const o = ops(d);
  o.flash = [];
  if (isSwitchType(d)) { d.startup = null; resetVlanDb(d); o.vlanDatGone = true; }
}

export function resetVlanDb(d) {
  for (const k of [...d.cfg.vlans.keys()]) if (k > 1 && k < 1002) d.cfg.vlans.delete(k);
  d.cfg.vtp = { domain: '', mode: 'server', password: null, version: 1, revision: 0 };
}

// "boot system flash:x" lines of a configuration text, in order
export function bootList(text) {
  const out = [];
  const re = /^boot system (?:flash\d?:\/?|flash\s+)?(\S+)\s*$/gm;
  let m;
  while ((m = re.exec(text || ''))) out.push(normName(m[1]));
  return out;
}

export function hexReg(v) {
  return `0x${(v >>> 0).toString(16).toUpperCase()}`;
}

export function boardId(d) {
  const h = hashStr(`${d.seed}|board`).toString(36).toUpperCase().padStart(7, '0').slice(-7);
  return `${d.type === 'router' ? 'FTX' : 'FOC'}${h.slice(0, 4)}${h.slice(4)}`;
}

// ------------------------------------------------------- server stores ----
export function defaultServerFiles() {
  return Object.entries(IMAGE_SIZES).map(([n, s]) => imageFile(n, s));
}

// TFTP service of a server (on by default, with the standard images).
export function tftpStore(S) {
  const sv = S.host.services;
  if (!sv.tftp) sv.tftp = { enabled: true, files: defaultServerFiles() };
  sv.tftp.files ||= [];
  return sv.tftp;
}

// FTP service of a server: accounts and its own file list.
export function ftpStore(S) {
  const sv = S.host.services;
  sv.ftp ||= { enabled: true };
  sv.ftp.users ||= [{ username: 'cisco', password: 'cisco' }];
  sv.ftp.files ||= [];
  return sv.ftp;
}

export function storeFind(store, name) {
  return store.files.find((f) => f.name === name) || null;
}

export function storePut(store, file) {
  const f = { name: file.name, size: file.size, kind: file.kind || 'text', date: file.date ?? Date.now() };
  if (file.content != null) f.content = file.content;
  const k = store.files.findIndex((x) => x.name === f.name);
  if (k >= 0) store.files[k] = f;
  else store.files.push(f);
}

// ------------------------------------------------------------ transfers ----
let tid = 0;
const nextTid = () => 49152 + (tid++ % 16000);
const isServer = (S) => S?.isHost && S.type === 'server';

// TFTP: the request goes to UDP 69, the data then flows between ephemeral ports
// chosen by both ends (so an ACL that only permits port 69 breaks the transfer).
function tftpExchange(net, d, ip, src, serve) {
  let srv = null;
  let ans = null;
  const r1 = exchange(net, d, ip, 'udp', 69, src, (S) => {
    if (!isServer(S) || !tftpStore(S).enabled) return null;
    srv = S;
    ans = serve(S) || { err: 'notfound' };
    return ans;
  });
  if (!r1.ok) return { ok: false, reason: 'timeout' };
  if (ans.err) return { ok: false, reason: ans.err };
  const r2 = exchange(net, d, ip, 'udp', nextTid(), src, (S) => S === srv);
  if (!r2.ok) return { ok: false, reason: 'timeout' };
  return { ok: true, server: srv, ...ans };
}

export function tftpGet(net, d, ip, name, src) {
  return tftpExchange(net, d, ip, src, (S) => {
    const f = storeFind(tftpStore(S), name);
    return f ? { file: f } : null;
  });
}

export function tftpPut(net, d, ip, name, file, src) {
  let stored = null;
  const r = tftpExchange(net, d, ip, src, (S) => { stored = { S, f: { ...file, name } }; return { put: true }; });
  // data reaches the server only when the data phase gets through
  if (r.ok && stored) storePut(tftpStore(stored.S), stored.f);
  return r;
}

// FTP: TCP 21 control connection, then login with the router's ftp credentials.
function ftpOpen(net, d, ip, user, pass) {
  const c = tcpConnect(net, d, ip, 21);
  if (!c.ok) return { ok: false, reason: c.reason === 'refused' ? 'refused' : 'timeout' };
  if (!isServer(c.dev)) return { ok: false, reason: 'refused' };
  const st = ftpStore(c.dev);
  const u = st.users.find((x) => x.username === user);
  if (!u || u.password !== pass) return { ok: false, reason: 'login' };
  return { ok: true, store: st, server: c.dev };
}

export function ftpGet(net, d, ip, name, user, pass) {
  const r = ftpOpen(net, d, ip, user, pass);
  if (!r.ok) return r;
  const f = storeFind(r.store, name);
  return f ? { ok: true, file: f, server: r.server } : { ok: false, reason: 'notfound' };
}

export function ftpPut(net, d, ip, name, file, user, pass) {
  const r = ftpOpen(net, d, ip, user, pass);
  if (!r.ok) return r;
  storePut(r.store, { ...file, name });
  return { ok: true, server: r.server };
}

export function defaultSource(net, d, ip) {
  return sourceFor(net, d, ip);
}

// ------------------------------------------------------------ save/load ----
const reg = (v) => hexReg(v);
const unreg = (s, def) => (typeof s === 'number' ? s : /^0x[0-9a-f]+$/i.test(String(s)) ? parseInt(String(s).slice(2), 16) : def);

// Only non-default state is saved, so labs without these features keep their JSON.
export function opsToJSON(d) {
  const o = d.ops;
  if (!o) return null;
  const P = platform(d);
  const plain = o.flash.length === 1 && o.flash[0].name === P.image && o.flash[0].kind === 'image' && o.flash[0].size === IMAGE_SIZES[P.image];
  if (plain && o.confreg === P.confreg && o.confregNext === P.confreg && o.state === 'run' && o.image === P.image && !o.vlanDatGone && (o.lastReset ?? 'power-on') === 'power-on') return null;
  const j = { flash: o.flash.map((f) => ({ ...f })), confreg: reg(o.confreg), confregNext: reg(o.confregNext), image: o.image };
  if (o.state !== 'run') j.state = o.state;
  if (o.vlanDatGone) j.vlanDatGone = true;
  if (o.lastReset && o.lastReset !== 'power-on') j.lastReset = o.lastReset; // "System returned to ROM by reload"
  return j;
}

export function opsFromJSON(d, j) {
  if (!j || d.isHost) return;
  const o = ops(d);
  const P = platform(d);
  if (Array.isArray(j.flash)) o.flash = j.flash.map((f) => ({ ...f }));
  o.confreg = unreg(j.confreg, P.confreg);
  o.confregNext = unreg(j.confregNext, o.confreg);
  if (j.image) o.image = j.image;
  o.state = j.state === 'rommon' || j.state === 'bootldr' ? j.state : 'run';
  o.vlanDatGone = !!j.vlanDatGone;
  if (j.lastReset === 'reload') o.lastReset = 'reload';
}
