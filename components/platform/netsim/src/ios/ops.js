// [ops] IOS file systems (flash:, nvram:), copy to and from TFTP/FTP servers,
// boot system, configuration register, the reload/boot sequence, the router
// ROM monitor (rommon) and the switch boot loader used for password recovery.
//
// cli.js calls registerOps(G) during an import cycle (ops.js imports cli.js for
// applyConfig), so registerOps uses only function declarations and "var".
import { tokenize } from './grammar.js';
import { versionWithLicense } from './config-crypto.js'; // [ipsec]
import { applyConfig } from './cli.js';
import { runningConfig } from './runconfig.js';
import { HELP } from './help.js';
import { decodeType7 } from './secrets.js';
import { newDeviceConfig, newInterface } from '../model.js';
import { parseIPv4, fmtIPv4, maskToPrefix } from '../util/ip.js';
import { l3Ifaces, addrOf } from '../engine/l3.js';
import * as ST from '../engine/storage.js';
import { asaPowerCycle } from '../asa/cli.js'; // [asa]

var GR = null; // the IOS grammar, for the ROM monitor parser

// ------------------------------------------------------------ helpers ----
function ask(s, prompt, cb, monitor) {
  s.pending = { kind: 'ask', prompt, cb, monitor: !!monitor };
  return '';
}

function confirm(s, prompt, cb) {
  s.pending = { kind: 'confirm', prompt, cb };
  return '';
}

function dropCmd(G, modes, patterns) {
  for (const m of [].concat(modes)) if (G.cmds[m]) G.cmds[m] = G.cmds[m].filter((c) => !patterns.includes(c.pattern));
}

function fmtDate(t) {
  const d = new Date(t);
  const M = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'][d.getUTCMonth()];
  const p = (n) => String(n).padStart(2, '0');
  return `${M} ${d.getUTCDate()} ${d.getUTCFullYear()} ${p(d.getUTCHours())}:${p(d.getUTCMinutes())}:${p(d.getUTCSeconds())} +00:00`;
}

function parseReg(t) {
  return /^0x[0-9a-f]{1,4}$/i.test(String(t)) ? parseInt(String(t).slice(2), 16) : null;
}

function uptime(ms) {
  let m = Math.max(0, Math.floor(ms / 60000));
  const days = Math.floor(m / 1440);
  m -= days * 1440;
  const h = Math.floor(m / 60);
  m -= h * 60;
  const out = [];
  if (days) out.push(`${days} day${days > 1 ? 's' : ''}`);
  if (h) out.push(`${h} hour${h > 1 ? 's' : ''}`);
  out.push(`${m} minute${m !== 1 ? 's' : ''}`);
  return out.join(', ');
}

function marks(size) {
  const n = size > 1000000 ? Math.min(210, Math.ceil(size / 1048576) * 2) : Math.max(1, Math.ceil(size / 1000));
  return '!'.repeat(n).match(/.{1,70}/g).join('\n');
}

function copied(size) {
  const secs = 0.05 + size / 1500000;
  return `${size} bytes copied in ${secs.toFixed(3)} secs (${Math.round(size / secs)} bytes/sec)`;
}

function counts(d) {
  const n = (re) => d.ports.filter((p) => re.test(p)).length;
  return { g: n(/^GigabitEthernet/), f: n(/^FastEthernet/), s: n(/^Serial/) };
}

// ---------------------------------------------------------- locations ----
// copy/dir/delete arguments: running-config, startup-config, flash:[file],
// tftp:[//host/file], ftp:[//user:pass@host/file], or a bare flash file name.
function parseLoc(tok) {
  if (tok == null) return null;
  const t = String(tok).toLowerCase();
  if (/^(system:\/?)?running-config$/.test(t) || (t.length >= 2 && 'running-config'.startsWith(t))) return { k: 'run' };
  if (/^(nvram:\/?)?startup-config$/.test(t) || (t.length >= 2 && 'startup-config'.startsWith(t))) return { k: 'start' };
  let m = /^tftp:(?:\/\/([^/]*)\/?(.*))?$/i.exec(tok);
  if (m) return { k: 'tftp', host: m[1] || null, file: m[2] || null };
  m = /^ftp:(?:\/\/(?:([^:@/]+)(?::([^@/]*))?@)?([^/]*)\/?(.*))?$/i.exec(tok);
  if (m) return { k: 'ftp', user: m[1] || null, pass: m[2] ?? null, host: m[3] || null, file: m[4] || null };
  m = /^flash\d?:\/?(.*)$/i.exec(tok);
  if (m) return { k: 'flash', file: m[1] || null };
  if (/^nvram:/i.test(tok)) return { k: 'nvram', file: tok.slice(6).replace(/^\/+/, '') };
  if (!tok.includes(':')) return { k: 'flash', file: tok };
  return null;
}

function locStr(L, name) {
  if (L.k === 'run') return 'system:running-config';
  if (L.k === 'start') return 'nvram:startup-config';
  if (L.k === 'flash') return `flash:/${name ?? L.file ?? ''}`;
  return `${L.k}://${L.host ?? ''}/${name ?? L.file ?? ''}`;
}

const REASON = { timeout: 'Timed out', notfound: 'No such file or directory', login: 'Incorrect Login/Password', refused: 'Connection refused by remote host' };

// ------------------------------------------------------------- listings ----
function dirFlash(d, only) {
  const P = ST.platform(d);
  const sw = ST.isSwitchType(d);
  const files = ST.flashFiles(d);
  const L = [`Directory of flash:/${only ? only : ''}`, ''];
  files.forEach((f, k) => {
    if (only && f.name !== only) return;
    L.push(`${String(k + 1).padStart(5)}  ${sw ? '-rwx' : '-rw-'}  ${String(f.size).padStart(10)}  ${fmtDate(f.date).padStart(26)}  ${f.name}`);
  });
  if (L.length === 2) L.push(only ? `%Error opening flash:/${only} (No such file or directory)` : 'No files in directory');
  L.push('', `${P.flash} bytes total (${ST.flashFree(d)} bytes free)`);
  return L.join('\n');
}

function showFlash(d) {
  if (ST.isSwitchType(d)) return dirFlash(d);
  const L = ['-#- --length-- -----date/time------ path'];
  ST.flashFiles(d).forEach((f, k) => L.push(`${String(k + 1).padEnd(3)} ${String(f.size).padStart(10)} ${fmtDate(f.date)} ${f.name}`));
  L.push('', `${ST.flashFree(d)} bytes available (${ST.flashUsed(d)} bytes used)`);
  return L.join('\n');
}

function dirNvram(d) {
  const P = ST.platform(d);
  const L = ['Directory of nvram:/', ''];
  let used = 0;
  if (d.startup != null) {
    const n = ST.byteLen(d.startup);
    used = n + 24;
    L.push(`  253  -rw-  ${String(n).padStart(10)}  ${'<no date>'.padStart(26)}  startup-config`);
    L.push(`  254  ----  ${'24'.padStart(10)}  ${'<no date>'.padStart(26)}  private-config`);
  }
  L.push('', `${P.nvram} bytes total (${P.nvram - used} bytes free)`);
  return L.join('\n');
}

function hwLines(d) {
  const P = ST.platform(d);
  const c = counts(d);
  if (d.type === 'router') {
    const L = [`Cisco ${P.model} (revision 1.0) with 491520K/32768K bytes of memory.`, `Processor board ID ${ST.boardId(d)}`];
    if (c.g) L.push(`${c.g} Gigabit Ethernet interfaces`);
    if (c.f) L.push(`${c.f} FastEthernet interfaces`);
    if (c.s) L.push(`${c.s} Low-speed serial(sync/async) network interface(s)`);
    L.push('DRAM configuration is 64 bits wide with parity disabled.', `${Math.floor(P.nvram / 1024)}K bytes of non-volatile configuration memory.`, `${Math.floor(P.flash / 1024)}K bytes of ATA System CompactFlash 0 (Read/Write)`);
    return L;
  }
  const L = [`cisco ${P.model} (PowerPC405) processor (revision B0) with 65536K bytes of memory.`, `Processor board ID ${ST.boardId(d)}`, `Last reset from ${ST.ops(d).lastReset}`, '1 Virtual Ethernet interface'];
  if (c.f) L.push(`${c.f} FastEthernet interfaces`);
  if (c.g) L.push(`${c.g} Gigabit Ethernet interfaces`);
  L.push('The password-recovery mechanism is enabled.', '', `${Math.floor(P.nvram / 1024)}K bytes of flash-simulated non-volatile configuration memory.`);
  return L;
}

function iosHead(name) {
  const im = ST.imageInfo(name);
  return [`Cisco IOS Software, ${im.platform} Software (${im.feature}), Version ${im.version}, RELEASE SOFTWARE (fc2)`, 'Technical Support: http://www.cisco.com/techsupport', 'Copyright (c) 1986-2016 by Cisco Systems, Inc.'];
}

function showVersion(d) {
  const o = ST.ops(d);
  const P = ST.platform(d);
  const im = ST.imageInfo(o.image);
  const sw = ST.isSwitchType(d);
  const L = [...iosHead(o.image), ''];
  if (sw) L.push(`ROM: Bootstrap program is ${im.platform} boot loader`, `BOOTLDR: ${P.family.toUpperCase()} Boot Loader (${P.family.toUpperCase()}-HBOOT-M) Version 12.2(44)SE6, RELEASE SOFTWARE (fc1)`);
  else L.push('ROM: System Bootstrap, Version 15.0(1r)M15, RELEASE SOFTWARE (fc1)');
  L.push('', `${d.cfg.hostname} uptime is ${uptime(Date.now() - o.bootTime)}`, `System returned to ROM by ${o.lastReset}`, `System image file is "flash:${o.image}"`);
  // ISR routers also name the reason; it survives save/load (storage.js opsToJSON)
  if (!sw) L.push('Last reload type: Normal Reload', `Last reload reason: ${o.lastReset === 'reload' ? 'Reload Command' : o.lastReset}`);
  L.push('');
  L.push(...hwLines(d));
  if (sw) {
    L.push(`Base ethernet MAC Address       : ${d.baseMac}`, '', 'Switch Ports Model              SW Version            SW Image', '------ ----- -----              ----------            ----------');
    L.push(`*    1 ${String(d.ports.length).padEnd(5)} ${P.model.padEnd(18)} ${im.version.padEnd(21)} ${im.feature}`);
  }
  const next = o.confregNext !== o.confreg ? ` (will be ${ST.hexReg(o.confregNext)} at next reload)` : '';
  L.push('', `Configuration register is ${ST.hexReg(o.confreg)}${next}`);
  return L.join('\n');
}

function showBoot(d) {
  const list = (d.cfg.bootSystem || []).map((f) => `flash:/${f}`).join(';');
  return [`BOOT path-list      : ${list}`, 'Config file         : flash:/config.text', 'Private Config file : flash:/private-config.text', 'Enable Break        : no', 'Manual Boot         : no', 'HELPER path-list    : ', 'Auto upgrade        : yes', 'NVRAM/Config file', `      buffer size:   ${ST.platform(d).nvram}`].join('\n');
}

// --------------------------------------------------------------- boot ----
function resetConfig(d) {
  const keepVlans = new Map(d.cfg.vlans);
  const vtp = { ...d.cfg.vtp };
  const ifs = d.cfg.interfaces;
  const sw = d.type !== 'router';
  d.cfg = newDeviceConfig(d.type, sw ? 'Switch' : 'Router');
  for (const p of d.ports) { const i = newInterface(p, d.type); i.mac = ifs.get(p)?.mac; d.cfg.interfaces.set(p, i); }
  if (sw) {
    const v = newInterface('Vlan1', d.type);
    v.shutdown = true;
    v.mac = ifs.get('Vlan1')?.mac || d.baseMac;
    d.cfg.interfaces.set('Vlan1', v);
    d.cfg.vlans = keepVlans;
    d.cfg.vtp = vtp;
  }
  d.rt.arp.clear(); d.rt.mac.clear(); d.rt.nat = []; d.rt.dhcpBindings = [];
}

function shutAll(d) {
  for (const i of d.cfg.interfaces.values()) i.shutdown = true;
}

// No IOS running: blank configuration, every port down.
function enterMonitor(net, d, flashReady = false) {
  const o = ST.ops(d);
  o.state = ST.isSwitchType(d) ? 'bootldr' : 'rommon';
  o.prompt = 1; o.vars = {}; o.flashInit = flashReady; o.setupPending = false; o.bootWindow = false; o.seq++;
  resetConfig(d);
  shutAll(d);
  net.changed();
}

function romLines(d) {
  const P = ST.platform(d);
  if (ST.isSwitchType(d)) return ['Boot Sector Filesystem (bs) installed, fsid: 2', `Base ethernet MAC Address: ${d.baseMac}`, 'Xmodem file system is available.', 'The password-recovery mechanism is enabled.', 'Initializing Flash...', '...done Initializing Flash.'];
  return ['System Bootstrap, Version 15.0(1r)M15, RELEASE SOFTWARE (fc1)', 'Technical Support: http://www.cisco.com/techsupport', 'Copyright (c) 2011 by cisco Systems, Inc.', '', `${P.model} platform with 524288 Kbytes of main memory`, '', 'Readonly ROMMON initialized'];
}

function loadLines(d, f) {
  if (ST.isSwitchType(d)) return [`Loading "flash:/${f.name}"...${'@'.repeat(48)}`, `File "flash:/${f.name}" uncompressed and installed, entry point: 0x3000`, 'executing...', ''];
  return [`program load complete, entry point: 0x80803000, size: 0x1b340`, `Self decompressing the image : ${'#'.repeat(48)} [OK]`, ''];
}

const SETUP_HEAD = ['', '         --- System Configuration Dialog ---', ''];

// Boot a router/switch. how: 'reload' | 'power-on'. opts.image boots one file (rommon "boot <file>").
function bootDevice(net, d, how, opts = {}) {
  const o = ST.ops(d);
  const sw = ST.isSwitchType(d);
  o.confreg = o.confregNext;
  o.lastReset = how;
  o.seq++;
  const L = ['', ...romLines(d), ''];
  const field = sw ? 2 : o.confreg & 0xf;
  const ignore = !sw && (o.confreg & 0x40) !== 0; // bit 6: ignore NVRAM contents
  const failed = (n, f) => [`boot of "flash:${n}" failed`, `error returned: ${f ? 'Invalid image for platform' : 'File not found'}`];
  let img = null;
  if (opts.image) {
    const f = ST.findFlash(d, opts.image);
    if (ST.imageFits(d, f)) img = f;
    else L.push(...failed(ST.normName(opts.image), f));
  } else if (field !== 0) {
    const list = field === 1 || ignore ? [] : ST.bootList(d.startup);
    for (const n of list) {
      const f = ST.findFlash(d, n);
      if (ST.imageFits(d, f)) { img = f; break; }
      L.push(...failed(n, f));
    }
    if (!img) img = ST.flashFiles(d).find((f) => ST.imageFits(d, f)) || null;
    if (!img) L.push(sw ? 'Error loading "flash:": no bootable image found' : 'boot: cannot determine first file name on device "flash:"');
  }
  if (!img) {
    enterMonitor(net, d, sw);
    if (sw) L.push('', 'The system is unable to boot automatically.  The BOOT', 'environment variable needs to be set to a bootable', 'image.', '');
    return L.join('\n');
  }
  L.push(...loadLines(d, img));
  Object.assign(o, { state: 'run', image: img.name, bootTime: Date.now(), vlanDatGone: false, prompt: 1, vars: {}, flashInit: false });
  resetConfig(d);
  const useStartup = !ignore && d.startup != null;
  if (useStartup) applyConfig(net, d, d.startup);
  net.changed();
  L.push(...iosHead(img.name), '', ...hwLines(d));
  o.setupPending = !useStartup;
  if (o.setupPending) L.push(...SETUP_HEAD);
  else L.push('', '', 'Press RETURN to get started!', '');
  o.bootWindow = true; // set last: applying the startup-config is console input too
  return L.join('\n');
}

function askSetup(s) {
  s.pending = {
    kind: 'ask',
    prompt: 'Would you like to enter the initial configuration dialog? [yes/no]: ',
    cb: (v) => {
      const o = ST.ops(s.dev);
      if (!/^(y|n)/i.test(v)) { askSetup(s); return "% Please answer 'yes' or 'no'."; }
      o.setupPending = false;
      s.mode = 'user';
      s.ctx = {};
      const note = /^y/i.test(v) ? '% 이 시뮬레이터는 초기 설정 대화를 제공하지 않는다. configure terminal로 설정한다.\n' : '';
      s.awaitReturn?.();
      return `${note}\n\nPress RETURN to get started!\n`;
    },
  };
}

// Bring a console session in line with the device after a boot or Break.
export function syncSession(s) {
  const o = ST.ops(s.dev);
  if (!o) return;
  s.opsSeq = o.seq;
  s.ctx = {};
  s.pending = null;
  s.remote = null;
  if (o.state !== 'run') { s.mode = o.state; return; }
  s.mode = 'user';
  if (o.setupPending) askSetup(s);
  else s.awaitReturn?.(); // "Press RETURN to get started!" → console login like a new session
}

// ----------------------------------------------------- session hooks ----
// CliSession.start(): ROM monitor prompt or the setup dialog; null = normal start
export function opsStart(s) {
  const o = s.dev.ops;
  if (!o) return null;
  s.opsSeq = o.seq;
  if (o.state !== 'run') { s.mode = o.state; s.pending = null; return ''; }
  if (o.setupPending && s.via === 'console') { askSetup(s); return SETUP_HEAD.join('\n'); }
  return null;
}

// CliSession.prompt(): "rommon 3 > " / "switch: "; null = normal prompt
export function opsPrompt(s) {
  const o = s.dev.ops;
  if (!o || o.state === 'run') return null;
  if (s.pending?.monitor) return s.pending.prompt;
  return o.state === 'rommon' ? `rommon ${o.prompt} > ` : 'switch: ';
}

// CliSession.input(): handles ROM monitor lines; null = normal processing
export function opsInput(s, raw) {
  const o = s.dev.ops;
  if (!o) return null;
  o.bootWindow = false; // any console input after boot: too late for Break
  if (s.opsSeq === undefined) s.opsSeq = o.seq;
  else if (s.opsSeq !== o.seq) {
    // the device restarted under this session
    s.opsSeq = o.seq;
    if (s.via === 'vty') { s.closed = true; return ''; }
    s.ctx = {};
    s.remote = null;
    if (!s.pending?.monitor) s.pending = null;
    s.mode = o.state === 'run' ? 'user' : o.state;
  }
  if (o.state === 'run') {
    if (o.setupPending && !s.pending) o.setupPending = false;
    return null;
  }
  if (s.pending && !s.pending.monitor) s.pending = null;
  if (s.pending) return null;
  s.mode = o.state;
  return monitorLine(s, raw);
}

function monitorLine(s, raw) {
  const o = ST.ops(s.dev);
  const line = raw.trim();
  if (o.state === 'rommon') o.prompt++;
  if (!line) return '';
  if (o.state === 'rommon') {
    const m = /^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/.exec(line);
    if (m) {
      const k = m[1].toUpperCase();
      if (m[2] === '') delete o.vars[k];
      else o.vars[k] = m[2].trim();
      return '';
    }
  }
  const p = GR.parse(o.state, line);
  if (p.cmd && !p.negate) {
    try { return p.cmd.handler(s, p.args, false, line) ?? ''; } catch (e) { return `% Internal simulator error: ${e.message}`; }
  }
  const w = tokenize(line)[0].s;
  return o.state === 'rommon' ? `monitor: command "${w}" not found` : `Unknown cmd: ${w}`;
}

// ------------------------------------------------------- public API ----
// Power the device off and on (no save prompt). Returns the console output.
export function powerCycle(net, id) {
  const d = net.devices.get(id);
  if (!d || d.isHost) return null;
  if (d.type === 'asa') return asaPowerCycle(net, d); // [asa]
  return bootDevice(net, d, 'power-on');
}

// Console Break (router) or Mode button (switch). Accepted while the device is
// booting (right after a reload or power cycle), or at any time when the
// configuration register enables Break (bit 8 clear). Returns the console text,
// or null when the signal is ignored.
export function sendBreak(net, id) {
  const d = net.devices.get(id);
  if (!d || d.isHost || d.type === 'asa') return null; // [asa] no ROM monitor model for the ASA
  const o = ST.ops(d);
  if (o.state !== 'run') return '';
  const sw = ST.isSwitchType(d);
  const anytime = !sw && (o.confreg & 0x100) === 0;
  if (!o.bootWindow && !anytime) return null;
  enterMonitor(net, d);
  if (sw) return ['', 'The system has been interrupted prior to initializing the', 'flash filesystem.  The following commands will initialize', 'the flash filesystem, and finish loading the operating', 'system software:', '', '    flash_init', '    boot', ''].join('\n');
  return '\nmonitor: command "boot" aborted due to user interrupt';
}

export function deviceState(d) {
  return d.isHost ? null : ST.ops(d);
}

// --------------------------------------------------------------- copy ----
function tftpSrc(s) {
  const n = s.dev.cfg.tftpSource;
  const i = n ? s.dev.iface(n) : null;
  return i ? addrOf(s.dev, i)?.addr ?? undefined : undefined;
}

function viaIf(net, d, ip, src) {
  const a = src ?? ST.defaultSource(net, d, ip);
  if (a == null) return null;
  return l3Ifaces(d).find((i) => addrOf(d, i)?.addr === a)?.name || null;
}

function ftpCreds(s, L) {
  const c = s.dev.cfg;
  return { user: L.user ?? c.ftpUser ?? 'anonymous', pass: L.pass ?? c.ftpPass ?? '' };
}

function readSource(s, S, name) {
  if (S.k === 'run') return { file: ST.textFile(name || 'running-config', runningConfig(s.net, s.dev)) };
  if (S.k === 'start') {
    if (s.dev.startup == null) return { error: '%Error opening nvram:/startup-config (No such file or directory)' };
    return { file: ST.textFile(name || 'startup-config', s.dev.startup) };
  }
  if (S.k === 'flash') {
    const f = name ? ST.findFlash(s.dev, name) : null;
    if (!f) return { error: `%Error opening flash:/${name ?? ''} (No such file or directory)` };
    return { file: { ...f } };
  }
  return { error: '%Error opening source (Invalid argument)' };
}

function askSave(s) {
  return ask(s, 'Destination filename [startup-config]? ', () => { s.save(); return 'Building configuration...\n[OK]'; });
}

function copyCmd(s, srcTok, dstTok) {
  const S = parseLoc(srcTok), D = parseLoc(dstTok);
  if (!S || S.k === 'nvram') return `%Error opening ${srcTok} (No such file or directory)`;
  if (!D || D.k === 'nvram') return `%Error opening ${dstTok} (Permission denied)`;
  const net = (L) => L.k === 'tftp' || L.k === 'ftp';
  if (S.k === 'run' && D.k === 'start') return askSave(s);
  if (net(S) && net(D)) return `%Error copying ${locStr(S)} (Invalid argument)`;
  if (net(D)) return upload(s, S, D);
  if (net(S)) return download(s, S, D);
  if (S.k === D.k && S.k !== 'flash') return `%Error copying ${locStr(S)} (Invalid argument)`;
  return localCopy(s, S, D);
}

function upload(s, S, D) {
  const next = (srcName) => {
    const src = readSource(s, S, srcName);
    if (src.error) return src.error;
    const defHost = D.host || '';
    return ask(s, `Address or name of remote host [${defHost}]? `, (h) => {
      const host = h || defHost;
      if (!host) return '%Error parsing filename (Bad IP address or host name)';
      const defName = D.file || (S.k === 'flash' ? srcName : `${s.dev.cfg.hostname}-confg`);
      return ask(s, `Destination filename [${defName}]? `, (f) => sendFile(s, D, host, f || defName, src.file));
    });
  };
  if (S.k === 'flash' && !S.file) return ask(s, 'Source filename []? ', (f) => (f ? next(ST.normName(f)) : '%Error opening flash:/ (Is a directory)'));
  return next(S.file);
}

function sendFile(s, D, host, name, file) {
  const t = s.resolveTarget(host);
  if (t.error) return t.error;
  const url = `${D.k}://${host}/${name}`;
  let r;
  if (D.k === 'tftp') r = ST.tftpPut(s.net, s.dev, t.ip, name, file, tftpSrc(s));
  else { const c = ftpCreds(s, D); r = ST.ftpPut(s.net, s.dev, t.ip, name, file, c.user, c.pass); }
  s.net.markDirtyIfNeeded?.();
  s.net.emit('change', {}); // server file lists changed
  if (!r.ok) return `%Error opening ${url} (${REASON[r.reason] || 'Timed out'})`;
  return `${D.k === 'ftp' ? `Writing ${name} ` : ''}${marks(file.size)}\n${copied(file.size)}`;
}

function download(s, S, D) {
  const defHost = S.host || '';
  return ask(s, `Address or name of remote host [${defHost}]? `, (h) => {
    const host = h || defHost;
    if (!host) return '%Error parsing filename (Bad IP address or host name)';
    const defSrc = S.file || '';
    return ask(s, `Source filename [${defSrc}]? `, (f) => {
      const name = f || defSrc;
      if (!name) return `%Error opening ${S.k}://${host}/ (No such file or directory)`;
      const defDst = D.k === 'run' ? 'running-config' : D.k === 'start' ? 'startup-config' : D.file || name;
      return ask(s, `Destination filename [${defDst}]? `, (g) => {
        const dst = ST.normName(g || defDst);
        if (D.k === 'flash' && ST.findFlash(s.dev, dst)) {
          confirm(s, 'Do you want to over write? [confirm]', (y) => (y ? fetchFile(s, S, D, host, name, dst) : ''));
          return '%Warning:There is a file already existing with this name';
        }
        return fetchFile(s, S, D, host, name, dst);
      });
    });
  });
}

function fetchFile(s, S, D, host, name, dst) {
  const t = s.resolveTarget(host);
  if (t.error) return t.error;
  const { net, dev: d } = s;
  const url = `${S.k}://${host}/${name}`;
  const src = S.k === 'tftp' ? tftpSrc(s) : undefined;
  let r;
  if (S.k === 'tftp') r = ST.tftpGet(net, d, t.ip, name, src);
  else { const c = ftpCreds(s, S); r = ST.ftpGet(net, d, t.ip, name, c.user, c.pass); }
  net.markDirtyIfNeeded?.();
  const L = [`Accessing ${url}...`];
  if (!r.ok) { L.push(`%Error opening ${url} (${REASON[r.reason] || 'Timed out'})`); return L.join('\n'); }
  const f = r.file;
  const via = viaIf(net, d, t.ip, src);
  const loading = `Loading ${name} from ${fmtIPv4(t.ip)}${via ? ` (via ${via})` : ''}: ${marks(f.size)}`;
  if (D.k === 'flash') {
    const w = ST.writeFlash(d, { ...f, name: dst, date: Date.now() });
    if (w.error) { L.push(`%Error copying ${url} (${w.error === 'space' ? 'Not enough space on device' : 'Invalid argument'})`); return L.join('\n'); }
    net.changed();
    L.push(loading, `[OK - ${f.size} bytes]`, '', copied(f.size));
    return L.join('\n');
  }
  if (f.kind !== 'text') { L.push(`%Error opening ${url} (Invalid argument)`); return L.join('\n'); }
  if (D.k === 'run') {
    applyConfig(net, d, f.content, { merge: true });
    L.push(loading, `[OK - ${f.size} bytes]`, '', copied(f.size), `%SYS-5-CONFIG_I: Configured from ${url} by console`);
  } else {
    d.startup = f.content;
    L.push(loading, `[OK - ${f.size} bytes]`, '[OK]', copied(f.size));
  }
  return L.join('\n');
}

function localCopy(s, S, D) {
  const next = (srcName) => {
    const src = readSource(s, S, srcName);
    if (src.error) return src.error;
    const defDst = D.k === 'run' ? 'running-config' : D.k === 'start' ? 'startup-config' : D.file || srcName || '';
    return ask(s, `Destination filename [${defDst}]? `, (g) => {
      const f = src.file;
      const from = locStr(S, srcName);
      if (D.k === 'run' || D.k === 'start') {
        if (f.kind !== 'text') return `%Error opening ${from} (Invalid argument)`;
        if (D.k === 'start') { s.dev.startup = f.content; return `[OK]\n${copied(f.size)}`; }
        applyConfig(s.net, s.dev, f.content, { merge: true });
        return `\n${copied(f.size)}\n%SYS-5-CONFIG_I: Configured from ${from} by console`;
      }
      const dst = ST.normName(g || defDst);
      if (!dst) return '%Error copying flash:/ (Is a directory)';
      const w = ST.writeFlash(s.dev, { ...f, name: dst, date: Date.now() });
      if (w.error) return `%Error copying flash:/${dst} (${w.error === 'space' ? 'Not enough space on device' : 'Invalid argument'})`;
      s.net.changed();
      return copied(f.size);
    });
  };
  if (S.k === 'flash' && !S.file) return ask(s, 'Source filename []? ', (f) => (f ? next(ST.normName(f)) : '%Error opening flash:/ (Is a directory)'));
  return next(S.file);
}

// --------------------------------------------------------- ROM monitor ----
function confregSummary(o) {
  const v = o.confregNext;
  const L = ['', '    Configuration Summary', `(Virtual Configuration Register: ${ST.hexReg(v)})`, 'enabled are:'];
  if (v & 0x2000) L.push('load rom after netboot fails');
  if (v & 0x40) L.push('ignore system config info');
  if (!(v & 0x100)) L.push('break/abort has effect');
  L.push('console baud: 9600');
  const f = v & 0xf;
  L.push(f === 0 ? 'boot: the ROM Monitor' : f === 1 ? 'boot: the boot helper image' : 'boot: image specified by the boot system commands', ...(f > 1 ? ['      or default to: cisco2-C2900'] : []));
  return L.join('\n');
}

function rommonDir(d, fs) {
  if (!/^flash\d?:\/?$/i.test(fs)) return `device does not contain a valid magic number\ndir: cannot open device "${fs}"`;
  const L = ['         File size           Checksum   File name'];
  for (const f of ST.flashFiles(d)) L.push(`${String(f.size).padStart(11)} bytes (0x${f.size.toString(16)})   0x${(f.size & 0xffff).toString(16).padStart(4, '0')}    ${f.name}`);
  return L.join('\n');
}

const TFTP_VARS = ['IP_ADDRESS', 'IP_SUBNET_MASK', 'DEFAULT_GATEWAY', 'TFTP_SERVER', 'TFTP_FILE'];
const TFTPDNLD_USAGE = ['usage: tftpdnld', '  Use this command for disaster recovery only to recover an image via TFTP.', '  Monitor variables are used to set up parameters for the transfer.', '  (Syntax: "VARIABLE_NAME=value" and use "set" to show current variables.)', '  "ctrl-c" or "break" stops the transfer before flash erase begins.', '', '  The following variables are REQUIRED to be set for tftpdnld:', '            IP_ADDRESS: The IP address for this unit', '        IP_SUBNET_MASK: The subnet mask for this unit', '       DEFAULT_GATEWAY: The default gateway for this unit', '           TFTP_SERVER: The IP address of the server to fetch from', '             TFTP_FILE: The filename to fetch'].join('\n');

function tftpdnld(s) {
  const v = ST.ops(s.dev).vars;
  for (const k of TFTP_VARS.slice(0, 4)) {
    const ip = parseIPv4(v[k] || '');
    if (ip == null || (k === 'IP_SUBNET_MASK' && maskToPrefix(ip) == null)) return `Missing or illegal ip address for variable ${k}\nIllegal IP address.\n\n${TFTPDNLD_USAGE}`;
  }
  if (!v.TFTP_FILE) return `Missing or illegal file name for variable TFTP_FILE\n\n${TFTPDNLD_USAGE}`;
  const L = TFTP_VARS.map((k) => `${k.padStart(20)}: ${v[k]}`);
  L.push('Invoke this command for disaster recovery only.', 'WARNING: all existing data in all partitions on flash will be lost!');
  ask(s, 'Do you wish to continue? y/n:  [n]:  ', (a) => (/^y/i.test(a) ? rommonDownload(s) : ''), true);
  return L.join('\n');
}

// The ROM monitor brings up the first Ethernet port with the monitor variables
// just for the transfer, then the device is back to "no IOS running".
function rommonDownload(s) {
  const { net, dev: d } = s;
  const o = ST.ops(d);
  const v = o.vars;
  const port = d.ports.find((p) => !/^Serial/.test(p));
  o.state = 'run'; // let applyConfig through the session hooks
  applyConfig(net, d, `interface ${port}\n ip address ${v.IP_ADDRESS} ${v.IP_SUBNET_MASK}\nip route 0.0.0.0 0.0.0.0 ${v.DEFAULT_GATEWAY}`);
  const r = ST.tftpGet(net, d, parseIPv4(v.TFTP_SERVER), v.TFTP_FILE, parseIPv4(v.IP_ADDRESS));
  resetConfig(d);
  shutAll(d);
  o.state = 'rommon';
  if (r.ok) { o.flash = []; ST.writeFlash(d, { ...r.file, date: Date.now() }); }
  net.changed();
  const head = `Receiving ${v.TFTP_FILE} from ${v.TFTP_SERVER} `;
  if (!r.ok) return `${head}\n${r.reason === 'notfound' ? 'File not found on the TFTP server' : 'ERROR: Timeout waiting for the TFTP server'}\nrommon: tftpdnld failed`;
  return [`${head}${marks(r.file.size)}`, 'File reception completed.', 'Validating checksum.', `Copying file ${v.TFTP_FILE} to flash.`, 'Erasing flash at 0x60000000', 'program flash location 0x60000000', ''].join('\n');
}

function monitorBoot(s, image) {
  const t = bootDevice(s.net, s.dev, 'reload', { image });
  syncSession(s);
  return t;
}

// ------------------------------------------------------- registration ----
export function registerOps(G) {
  GR = G;
  const more = {
    'flash:': 'display information about flash: file system', 'nvram:': 'NV memory', 'tftp:': 'Copy to/from tftp: file system', 'ftp:': 'Copy to/from ftp: file system',
    'config-register': 'Define the configuration register', system: 'System image file', 'boot-start-marker': 'Marker for boot section', 'boot-end-marker': 'Marker for boot section',
    dir: 'List files on a filesystem', rename: 'Rename a file', confreg: 'configuration register utility', tftpdnld: 'tftpdnld [-r]', flash_init: 'Initialize flash filesystem(s)',
    tftp: 'tftp configuration commands', 'source-interface': 'Specify interface for source address in connections', '/force': 'Forces the deletion without user confirmation',
  };
  for (const [k, v] of Object.entries(more)) if (!(k in HELP)) HELP[k] = v;
  const PRIV = ['exec'], SH = ['user', 'exec'], C = 'config', R = 'rommon', B = 'bootldr';

  // replace the simple versions in cli.js
  dropCmd(G, PRIV, ['copy running-config startup-config', 'copy run start', 'copy startup-config running-config', 'delete [flash:]<f:WORD>', 'reload']);
  dropCmd(G, SH, ['show flash:', 'show version']);

  // ---- show / dir
  G.add(SH, 'show flash:', (s) => showFlash(s.dev));
  G.add(SH, 'show version', (s) => versionWithLicense(s.dev, showVersion(s.dev))); // [ipsec] securityk9 table
  G.add(SH, 'show boot', (s) => (ST.isSwitchType(s.dev) ? showBoot(s.dev) : { invalidAt: 1 }));
  G.add(PRIV, 'dir [(flash:|nvram:|<fs:WORD>)]', (s, a, neg, line) => {
    const tok = tokenize(line)[1]?.s || 'flash:';
    if (/^nvram:\/?$/i.test(tok)) return dirNvram(s.dev);
    const m = /^flash\d?:\/?(.*)$/i.exec(tok);
    if (!m) return `%Error opening ${tok} (No such file or directory)`;
    return dirFlash(s.dev, m[1] || null);
  });

  // ---- files
  G.add(PRIV, 'delete [/force] [/recursive] <f:WORD>', (s, a) => {
    const L = parseLoc(a.f);
    if (L?.k === 'start') return '%Error deleting nvram:/startup-config (Permission denied); use erase startup-config';
    if (!L || L.k !== 'flash' || !L.file) return `%Error deleting ${a.f} (No such file or directory)`;
    const gone = (n) => `%Error deleting flash:/${n} (No such file or directory)`;
    const del = (n) => { ST.deleteFlash(s.dev, n); s.net.changed(); return ''; };
    if (a.has('/force')) return ST.findFlash(s.dev, L.file) ? del(L.file) : gone(L.file);
    return ask(s, `Delete filename [${L.file}]? `, (v) => {
      const n = ST.normName(v || L.file);
      if (!ST.findFlash(s.dev, n)) return gone(n);
      return confirm(s, `Delete flash:/${n}? [confirm]`, (y) => (y ? del(n) : ''));
    });
  });
  G.add(PRIV, ['erase flash:', 'format flash:'], (s) => confirm(s, 'Erasing the flash filesystem will remove all files! Continue? [confirm]', (y) => {
    if (!y) return '';
    ST.eraseFlash(s.dev);
    s.net.changed();
    return `Erasing device... ${'e'.repeat(48)} ...erased\nErase of flash: complete`;
  }));
  G.add(PRIV, 'rename <a:WORD> <b:WORD>', (s, a) => {
    const A = parseLoc(a.a), Bl = parseLoc(a.b);
    if (A?.k !== 'flash' || Bl?.k !== 'flash' || !A.file || !Bl.file) return `%Error renaming ${a.a} (Invalid argument)`;
    return ask(s, `Destination filename [${Bl.file}]? `, (v) => {
      const r = ST.renameFlash(s.dev, A.file, v || Bl.file);
      if (r.error) return `%Error renaming flash:/${A.file} (${r.error === 'missing' ? 'No such file or directory' : r.error === 'space' ? 'Not enough space on device' : 'Invalid argument'})`;
      s.net.changed();
      return '';
    });
  });
  G.add(PRIV, 'configure memory', (s) => {
    if (s.dev.startup == null) return '%Error opening nvram:/startup-config (No such file or directory)';
    applyConfig(s.net, s.dev, s.dev.startup, { merge: true });
    return '[OK]';
  });

  // ---- copy (every source/destination pair is handled by copyCmd)
  const copy = (s, a, neg, line) => { const t = tokenize(line); return copyCmd(s, t[1]?.s, t[2]?.s); };
  G.add(PRIV, 'copy (running-config|startup-config|flash:|tftp:|ftp:) (running-config|startup-config|flash:|tftp:|ftp:)', copy);
  G.add(PRIV, 'copy <src:WORD> <dst:WORD>', copy, { hidden: true });

  // ---- reload
  G.add(PRIV, 'reload', (s) => {
    const dirty = runningConfig(s.net, s.dev) !== (s.dev.startup ?? '');
    const go = (pre = '') => {
      confirm(s, 'Proceed with reload? [confirm]', (y) => {
        if (!y) return '';
        const t = bootDevice(s.net, s.dev, 'reload');
        if (s.via === 'vty') { s.closed = true; return ''; } // a telnet/ssh session ends with the reload
        syncSession(s);
        return t;
      });
      return pre;
    };
    if (dirty && s.dev.startup != null) return ask(s, 'System configuration has been modified. Save? [yes/no]: ', (v) => { if (/^y/i.test(v)) { s.save(); return go('Building configuration...\n[OK]'); } return go(); });
    return go();
  });

  // ---- global configuration
  G.add(C, 'boot system [flash] <f:WORD>', (s, a, neg) => {
    if (/^(tftp|ftp|rom|usb\d*):/i.test(a.f) || /^flash\d?:?\/?$/i.test(a.f)) return { invalidAt: 2 };
    const n = ST.normName(a.f);
    const c = s.dev.cfg;
    c.bootSystem = (c.bootSystem || []).filter((x) => x !== n);
    if (!neg) c.bootSystem.push(n);
  });
  G.add(C, 'boot system', (s, a, neg) => { if (neg) s.dev.cfg.bootSystem = []; }, { noOnly: true });
  G.add(C, ['boot-start-marker', 'boot-end-marker'], () => {});
  G.add(C, 'config-register <v:WORD>', (s, a, neg) => {
    if (s.dev.type !== 'router' || neg) return { invalidAt: 0 };
    const v = parseReg(a.v);
    if (v == null) return { invalidAt: 1 };
    ST.ops(s.dev).confregNext = v;
  });
  G.add(C, 'ip tftp source-interface <if:INTF>', (s, a, neg) => {
    if (!neg && !s.dev.cfg.interfaces.has(a.if)) return { invalidAt: 3 };
    s.dev.cfg.tftpSource = neg ? null : a.if;
  });
  G.add(C, 'ip ftp username <u:WORD>', (s, a, neg) => { s.dev.cfg.ftpUser = neg ? null : a.u; });
  G.add(C, 'ip ftp password [<t:0-7>] <p:WORD>', (s, a, neg) => { s.dev.cfg.ftpPass = neg ? null : a.t === 7 ? decodeType7(a.p) ?? a.p : a.p; });

  // ---- router ROM monitor
  G.add(R, 'confreg [<v:WORD>]', (s, a) => {
    const o = ST.ops(s.dev);
    if (a.v == null) return confregSummary(o);
    const v = parseReg(a.v);
    if (v == null) return `confreg: illegal value "${a.v}"`;
    o.confregNext = v;
    return '\nYou must reset or power cycle for new config to take effect';
  });
  G.add(R, 'reset', (s) => monitorBoot(s));
  G.add(R, 'i', (s) => monitorBoot(s), { hidden: true });
  G.add(R, 'boot [<f:WORD>]', (s, a) => monitorBoot(s, a.f));
  G.add(R, 'dir [<fs:WORD>]', (s, a) => rommonDir(s.dev, a.fs ?? 'flash:'));
  G.add(R, 'set', (s) => ['PS1=rommon ! > ', ...Object.entries(ST.ops(s.dev).vars).map(([k, v]) => `${k}=${v}`)].join('\n'));
  G.add(R, 'tftpdnld', (s) => tftpdnld(s));
  G.add(R, 'help', () => [['boot', 'boot up an external process'], ['confreg', 'configuration register utility'], ['dir', 'list files in file system'], ['help', 'monitor builtin command help'], ['reset', 'system reset'], ['set', 'display the monitor variables'], ['tftpdnld', 'tftpdnld [-r]']].map(([k, v]) => `${k.padEnd(20)}${v}`).join('\n'));

  // ---- switch boot loader (Mode button)
  const ready = (s, fn) => (ST.ops(s.dev).flashInit ? fn() : 'flash: not initialized; use flash_init first');
  G.add(B, 'flash_init', (s) => {
    const d = s.dev;
    const o = ST.ops(d);
    o.flashInit = true;
    const files = ST.flashFiles(d);
    return ['Initializing Flash...', `flashfs[0]: ${files.length} files, 1 directories`, 'flashfs[0]: 0 orphaned files, 0 orphaned directories', `flashfs[0]: Total bytes: ${ST.platform(d).flash}`, `flashfs[0]: Bytes used: ${ST.flashUsed(d)}`, `flashfs[0]: Bytes available: ${ST.flashFree(d)}`, 'flashfs[0]: flashfs fsck took 1 seconds.', '...done Initializing Flash.'].join('\n');
  });
  G.add(B, 'dir [<fs:WORD>]', (s, a) => ready(s, () => {
    if (a.fs && !/^flash\d?:\/?$/i.test(a.fs)) return `unable to stat ${a.fs}: no such device`;
    const d = s.dev;
    const L = ['Directory of flash:/', ''];
    ST.flashFiles(d).forEach((f, k) => L.push(`${String(k + 2).padEnd(5)}-rwx  ${String(f.size).padEnd(10)}<date>               ${f.name}`));
    L.push('', `${ST.flashFree(d)} bytes available (${ST.flashUsed(d)} bytes used)`);
    return L.join('\n');
  }));
  G.add(B, 'rename <a:WORD> <b:WORD>', (s, a) => ready(s, () => {
    const r = ST.renameFlash(s.dev, a.a, a.b);
    if (r.error) return `rename: cannot rename "${a.a}": ${r.error === 'missing' ? 'no such file or directory' : 'invalid argument'}`;
    return '';
  }));
  G.add(B, 'delete <f:WORD>', (s, a) => ready(s, () => {
    if (!ST.findFlash(s.dev, a.f)) return `delete: cannot delete "${a.f}": no such file or directory`;
    return ask(s, `Are you sure you want to delete "${a.f}" (y/n)?`, (v) => { if (/^y/i.test(v)) { ST.deleteFlash(s.dev, a.f); return `File "${a.f}" deleted`; } return `File "${a.f}" not deleted`; }, true);
  }));
  G.add(B, 'boot [<f:WORD>]', (s, a) => monitorBoot(s, a.f));
  G.add(B, 'reset', (s) => ask(s, 'Are you sure you want to reset the system (y/n)?', (v) => (/^y/i.test(v) ? monitorBoot(s) : ''), true));
  G.add(B, 'set', (s) => [`BOOT=${(ST.bootList(s.dev.startup)).map((f) => `flash:/${f}`).join(';')}`, 'SWITCH_NUMBER=1', `MAC_ADDR=${s.dev.baseMac}`].join('\n'));
  G.add(B, 'load_helper', () => '');
  G.add(B, 'help', () => [['boot', 'Load and boot an executable image'], ['delete', 'Delete file(s)'], ['dir', 'List files in directories'], ['flash_init', 'Initialize flash filesystem(s)'], ['help', 'Present list of available commands'], ['rename', 'Rename a file'], ['reset', 'Reset the system'], ['set', 'Set or display environment variables']].map(([k, v]) => `${k.padEnd(20)}${v}`).join('\n'));
}
