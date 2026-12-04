// IOS-style CLI sessions: modes, login, exec commands, show, telnet/ssh.
import { Grammar, tokenize } from './grammar.js';
import { registerConfig } from './config.js';
import * as S from './show.js';
import { runningConfig } from './runconfig.js';
import { pwMatch, checkSecret } from './secrets.js';
import { parseIPv4, fmtIPv4 } from '../util/ip.js';
import { newInterface, newDeviceConfig, shortIf } from '../model.js';
import { ping, traceroute, tcpConnect, dnsResolve } from '../engine/forward.js';

export const G = new Grammar();
registerConfig(G);

const EXEC = ['user', 'exec'];
const PRIV = ['exec'];

const PROMPT = {
  user: '>', exec: '#', config: '(config)#', if: '(config-if)#', line: '(config-line)#',
  'router-ospf': '(config-router)#', 'router-eigrp': '(config-router)#', 'router-rip': '(config-router)#', 'router-bgp': '(config-router)#', 'router-ospfv3': '(config-rtr)#',
  vlan: '(config-vlan)#', 'std-nacl': '(config-std-nacl)#', 'ext-nacl': '(config-ext-nacl)#', 'ipv6-acl': '(config-ipv6-acl)#', dhcp: '(dhcp-config)#', keychain: '(config-keychain)#', 'keychain-key': '(config-keychain-key)#',
};

const CONFIG_MODES = Object.keys(PROMPT).filter((m) => m !== 'user' && m !== 'exec');

// ---------------- exec commands ----------------
G.add(EXEC, 'enable', (s) => s.enable());
G.add(PRIV, 'disable', (s) => { s.mode = 'user'; });
G.add(EXEC, ['exit', 'logout', 'quit'], (s) => s.logout());
G.add(PRIV, 'configure [terminal]', (s) => { s.setMode('config', {}); return 'Enter configuration commands, one per line.  End with CNTL/Z.'; });
G.add(EXEC, 'terminal (length <n:0-512>|monitor|width <w:0-512>|no <x:LINE>)', () => {});
G.add(PRIV, ['copy running-config startup-config', 'copy run start'], (s) => {
  s.pending = { kind: 'ask', prompt: 'Destination filename [startup-config]? ', cb: () => { s.save(); return 'Building configuration...\n[OK]'; } };
});
G.add(PRIV, 'copy startup-config running-config', (s) => { if (s.dev.startup) applyConfig(s.net, s.dev, s.dev.startup); return `${(s.dev.startup || '').length} bytes copied`; });
G.add(PRIV, 'write [memory]', (s) => { s.save(); return 'Building configuration...\n[OK]'; });
G.add(PRIV, ['write erase', 'erase startup-config', 'erase nvram:'], (s) => {
  s.pending = { kind: 'confirm', prompt: 'Erasing the nvram filesystem will remove all configuration files! Continue? [confirm]', cb: (yes) => { if (!yes) return ''; s.dev.startup = null; return '[OK]\nErase of nvram: complete\n%SYS-7-NV_BLOCK_INIT: Initialized the geometry of nvram'; } };
});
G.add(PRIV, 'delete [flash:]<f:WORD>', (s, a) => {
  if (!/vlan\.dat$/i.test(a.f)) return `%Error deleting flash:/${a.f} (No such file or directory)`;
  s.pending = { kind: 'ask', prompt: 'Delete filename [vlan.dat]? ', cb: () => { s.pending = { kind: 'confirm', prompt: 'Delete flash:/vlan.dat? [confirm]', cb: (y) => { if (y) resetVlanDb(s.dev); return ''; } }; return ''; } };
});
G.add(PRIV, 'reload', (s) => {
  const dirty = runningConfig(s.net, s.dev) !== (s.dev.startup ?? '');
  const go = () => { s.pending = { kind: 'confirm', prompt: 'Proceed with reload? [confirm]', cb: (y) => (y ? s.reload() : '') }; return ''; };
  if (dirty && s.dev.startup != null) { s.pending = { kind: 'ask', prompt: 'System configuration has been modified. Save? [yes/no]: ', cb: (v) => { if (/^y/i.test(v)) s.save(); return go(); } }; return; }
  go();
});
G.add(PRIV, 'clear ip ospf [<pid:1-65535>] process', (s) => {
  s.pending = { kind: 'ask', prompt: 'Reset ALL OSPF processes? [no]: ', cb: (v) => { if (/^y/i.test(v)) { for (const p of Object.values(s.dev.cfg.ospf)) if (p.rt) p.rt.reset = true; s.net.changed(); } return ''; } };
});
G.add(PRIV, 'clear ip nat translation (*|<x:LINE>)', (s) => { s.dev.rt.nat = s.dev.rt.nat.filter((t) => t.static); });
G.add(PRIV, ['clear mac address-table [dynamic]', 'clear mac-address-table [dynamic]'], (s) => { s.dev.rt.mac.clear(); });
G.add(PRIV, ['clear arp-cache', 'clear ip arp [<x:LINE>]'], (s) => { s.dev.rt.arp.clear(); });
G.add(PRIV, ['clear ip bgp (*|<x:LINE>)', 'clear counters [<x:LINE>]', 'clear ip route *', 'clear ip eigrp neighbors', 'clear spanning-tree <x:LINE>'], (s) => { s.net.changed(); });
G.add(PRIV, 'clear port-security (all|sticky|dynamic) [<x:LINE>]', (s) => { for (const i of s.dev.physicalPorts()) { i.st.secureMacs = []; if (i.portSecurity) i.portSecurity.macs = i.portSecurity.macs.filter((m) => !m.sticky); } });
G.add(PRIV, 'debug <x:LINE>', (s, a) => `${a.x.replace(/^ip /, '').toUpperCase()} debugging is on`);
G.add(PRIV, ['undebug all', 'no debug all'], () => 'All possible debugging has been turned off');
G.add(PRIV, 'clock set <x:LINE>', () => {});
G.add(EXEC, 'ping <t:WORD> [repeat <n:1-1000>] [size <sz:36-18024>] [source (<sip:A.B.C.D>|<sif:INTF>)]', (s, a) => s.ping(a));
G.add(EXEC, 'ping', () => '% Incomplete command.');
G.add(EXEC, 'traceroute <t:WORD> [source (<sip:A.B.C.D>|<sif:INTF>)]', (s, a) => s.trace(a));
G.add(EXEC, 'telnet <t:WORD> [<port:1-65535>]', (s, a) => s.telnet(a.t, a.port ?? 23));
G.add(EXEC, 'ssh -l <u:WORD> <t:WORD>', (s, a) => s.ssh(a.u, a.t));
G.add(EXEC, 'ssh [-v <v:1-2>] -l <u:WORD> <t:WORD>', (s, a) => s.ssh(a.u, a.t), { hidden: true });

// ---------------- show ----------------
const SH = ['user', 'exec'];
const sh = (pat, fn) => G.add(SH, `show ${pat}`, (s, a) => fn(s, a) ?? '% Invalid input detected');
sh('running-config [interface <if:INTF>]', (s, a) => (s.mode === 'user' ? null : S.showRun(s.net, s.dev, a.if)));
sh('startup-config', (s) => (s.dev.startup ? `Using ${s.dev.startup.length} bytes\n${s.dev.startup}` : 'startup-config is not present'));
sh('version', (s) => S.showVersion(s.dev));
sh('ip interface brief', (s) => S.showIpIntBrief(s.dev));
sh('ip interface [<if:INTF>]', (s, a) => S.showInterfaces(s.dev, a.if));
sh('interfaces status', (s) => S.showIfStatus(s.dev));
sh('interfaces trunk', (s) => S.showTrunk(s.dev));
sh('interfaces switchport', (s) => S.showSwitchport(s.dev));
sh('interfaces <if:INTF> switchport', (s, a) => S.showSwitchport(s.dev, a.if));
sh('interfaces [<if:INTF>]', (s, a) => S.showInterfaces(s.dev, a.if));
sh('vlan [brief]', (s, a) => S.showVlan(s.dev, a.has('brief')));
sh('(mac address-table|mac-address-table) [(dynamic|static)] [<x:LINE>]', (s) => S.showMac(s.dev));
sh('spanning-tree [vlan <v:1-4094>]', (s, a) => S.showSpanningTree(s.dev, a.v));
sh('etherchannel [summary]', (s) => S.showEtherchannel(s.dev));
sh('ip route [(connected|static|ospf|eigrp|rip|bgp|<addr:A.B.C.D>)]', (s, a) => {
  if (a.addr != null) return S.showIpRoute(s.dev, { addr: a.addr });
  const map = { connected: ['C', 'L'], static: ['S', 'S*'], ospf: ['O', 'O IA', 'O E1', 'O E2', 'O*E2', 'O*IA', 'O*E1'], eigrp: ['D', 'D EX', 'D*', 'D*EX'], rip: ['R', 'R*'], bgp: ['B'] };
  const k = Object.keys(map).find((x) => a.has(x));
  return S.showIpRoute(s.dev, k ? { code: map[k] } : null);
});
sh('ip protocols', (s) => S.showIpProtocols(s.dev));
sh('ip ospf neighbor [detail]', (s) => S.showOspfNeighbor(s.dev));
sh('ip ospf interface [brief]', (s, a) => S.showOspfInterface(s.dev, a.has('brief')));
sh('ip ospf database', (s) => S.showOspfDatabase(s.dev));
sh('ip ospf', (s) => S.showOspf(s.dev));
sh('ip eigrp neighbors', (s) => S.showEigrpNeighbors(s.dev));
sh('ip eigrp topology [all-links]', (s) => S.showEigrpTopology(s.dev));
sh('ip eigrp interfaces', (s) => S.showEigrpNeighbors(s.dev));
sh('ip bgp summary', (s) => S.showBgpSummary(s.dev));
sh('ip bgp', (s) => S.showBgp(s.dev));
sh('ip nat translations [verbose]', (s) => S.showNat(s.dev));
sh('ip nat statistics', (s) => S.showNatStats(s.dev));
sh('(access-lists|ip access-lists) [<n:WORD>]', (s, a) => S.showAcl(s.dev, a.n));
sh('ip dhcp binding', (s) => S.showDhcpBinding(s.dev));
sh('ip dhcp pool [<n:WORD>]', (s) => S.showDhcpPool(s.dev));
sh('standby [brief]', (s, a) => S.showStandby(s.dev, a.has('brief')));
sh('port-security [interface <if:INTF>]', (s, a) => S.showPortSecurity(s.dev, a.if));
sh('port-security address', (s) => S.showMac(s.dev));
sh('cdp neighbors [detail]', (s, a) => S.showCdp(s.net, s.dev, a.has('detail')));
sh('cdp', (s) => (s.dev.cfg.cdpRun ? 'Global CDP information:\n\tSending CDP packets every 60 seconds\n\tSending a holdtime value of 180 seconds\n\tSending CDPv2 advertisements is  enabled' : '% CDP is not enabled'));
sh('(arp|ip arp)', (s) => S.showArp(s.dev));
sh('vtp status', (s) => S.showVtp(s.dev));
sh('vtp password', (s) => `VTP Password: ${s.dev.cfg.vtp.password ?? ''}`);
sh('controllers <if:INTF>', (s, a) => S.showControllers(s.dev, a.if));
sh('ipv6 interface brief', (s) => S.showIpv6IntBrief(s.dev));
sh('ipv6 route', (s) => S.showIpv6Route(s.dev));
sh('ip ssh', (s) => (s.dev.cfg.cryptoKey ? `SSH Enabled - version ${s.dev.cfg.sshVersion === 2 ? '2.0' : '1.99'}\nAuthentication timeout: ${s.dev.cfg.sshTimeout || 120} secs; Authentication retries: ${s.dev.cfg.sshRetries ?? 3}` : 'SSH Disabled - version 1.99\n%Please create RSA keys to enable SSH (and of atleast 768 bits for SSH v2).'));
sh('history', (s) => s.history.slice(-10).map((h) => `  ${h}`).join('\n'));
sh('users', () => '    Line       User       Host(s)              Idle       Location\n*  0 con 0                idle                 00:00:00 ');
sh('clock', () => `*${new Date().toUTCString()}`);
sh('logging', (s) => s.dev.rt.logs.map((l) => l.msg).join('\n'));
sh('flash:', (s) => `Directory of flash:/\n\n    1  -rw-     33591768          <no date>  netsim.bin\n${s.dev.type !== 'router' ? '    2  -rw-          736          <no date>  vlan.dat\n' : ''}\n64016384 bytes total`);
sh('ip ospf border-routers', () => '');

// ---------------- session ----------------
export class CliSession {
  constructor(net, dev, opts = {}) {
    this.net = net;
    this.dev = dev;
    this.mode = 'user';
    this.ctx = {};
    this.pending = null;
    this.history = [];
    this.remote = null;
    this.via = opts.via || 'console';
    this.line = opts.line || null;
    this.parent = opts.parent || null;
    this.closed = false;
    this.secret = false;
    this.username = opts.username || null;
  }

  // text shown when the console is opened
  start() {
    const c = this.dev.cfg;
    const out = [];
    if (c.banner != null) out.push(c.banner);
    const login = this.via === 'console' ? c.lines.con.login : this.line?.login;
    if (login === 'line' || login === 'local') {
      if (login === 'line' && !(this.via === 'console' ? c.lines.con.password : this.line.password)) {
        if (this.via !== 'console') { this.closed = true; out.push('', 'Password required, but none set'); return out.join('\n'); }
      } else {
        out.push('', 'User Access Verification', '');
        this.beginLogin(login);
      }
    }
    return out.join('\n');
  }

  beginLogin(kind) {
    const lineCfg = this.via === 'console' ? this.dev.cfg.lines.con : this.line;
    let tries = 0;
    const fail = () => {
      tries++;
      if (tries >= 3) { this.closed = this.via !== 'console'; this.pending = this.via === 'console' ? null : null; if (this.via === 'console') { this.beginLogin(kind); return '% Bad passwords\n'; } return '% Bad passwords'; }
      return null;
    };
    if (kind === 'local') {
      const askUser = () => {
        this.pending = { kind: 'ask', prompt: 'Username: ', cb: (u) => {
          this.pending = { kind: 'secret', prompt: 'Password: ', cb: (p) => {
            const user = this.dev.cfg.users[u];
            const ok = user && (user.hash ? checkSecret(user.hash, p) || user.password === p : user.password === p);
            if (ok) { this.username = u; if (user.privilege === 15) this.mode = 'exec'; return ''; }
            const f = fail();
            if (f) return f;
            askUser();
            return '% Login invalid\n';
          } };
          return '';
        } };
      };
      askUser();
    } else {
      const ask = () => {
        this.pending = { kind: 'secret', prompt: 'Password: ', cb: (p) => {
          if (pwMatch(lineCfg.password, p)) return '';
          const f = fail();
          if (f) return f;
          ask();
          return '';
        } };
      };
      ask();
    }
  }

  prompt() {
    if (this.remote) return this.remote.prompt();
    if (this.pending) return this.pending.prompt;
    return `${this.dev.cfg.hostname}${PROMPT[this.mode] || '#'}`;
  }

  isSecret() {
    if (this.remote) return this.remote.isSecret();
    return this.pending?.kind === 'secret';
  }

  setMode(mode, ctx) {
    this.mode = mode;
    this.ctx = ctx || {};
  }

  makeIface(name) {
    return newInterface(name, this.dev.type);
  }

  // main entry point: returns output text (may be '')
  input(raw) {
    if (this.remote) {
      const out = this.remote.input(raw);
      if (this.remote.closed) {
        const r = this.remote;
        this.remote = null;
        return `${out ? out + '\n' : ''}\n[Connection to ${r.peerLabel} closed by foreign host]`;
      }
      return out;
    }
    if (this.pending) {
      const p = this.pending;
      this.pending = null;
      if (p.kind === 'banner') {
        const k = raw.indexOf(p.delim);
        if (k >= 0) { p.buf.push(raw.slice(0, k)); this.dev.cfg.banner = p.buf.join('\n').replace(/^\n/, ''); this.net.changed(); return ''; }
        p.buf.push(raw);
        this.pending = p;
        return '';
      }
      if (p.kind === 'confirm') return p.cb(raw.trim() === '' || /^y/i.test(raw.trim())) || '';
      return p.cb(raw.trim()) || '';
    }
    const line = raw.replace(/\t/g, ' ');
    if (!line.trim()) return '';
    if (line.trim().startsWith('!')) return '';
    this.history.push(line.trim());
    if (this.history.length > 50) this.history.shift();
    return this.run(line);
  }

  run(line) {
    // output modifiers: "| include x"
    let pipe = null;
    const pm = /^(.*?)\s\|\s*(include|inc|i|exclude|exc|e|begin|beg|b|section|sec|s)\s+(.*)$/.exec(line);
    if (pm && /^\s*(do\s+)?sh/i.test(line)) { line = pm[1]; pipe = { kind: pm[2][0], re: safeRe(pm[3].trim()) }; }
    let out = this.dispatch(line);
    if (pipe && typeof out === 'string') out = applyPipe(out, pipe);
    return out;
  }

  dispatch(line) {
    const inConfig = CONFIG_MODES.includes(this.mode);
    const toks = tokenize(line);
    if (inConfig && toks[0] && /^do$/i.test(toks[0].s) && toks.length > 1) {
      const saved = this.mode;
      const savedCtx = this.ctx;
      this.mode = 'exec';
      const out = this.dispatch(line.slice(toks[1].at));
      if (this.mode === 'exec') { this.mode = saved; this.ctx = savedCtx; }
      return out;
    }
    if (inConfig && /^\s*end\s*$/i.test(line)) { this.setMode('exec'); this.net.changed(); return this.via === 'console' ? '%SYS-5-CONFIG_I: Configured from console by console' : ''; }
    if (inConfig && /^\s*exit\s*$/i.test(line)) {
      if (this.mode === 'config') this.setMode('exec');
      else if (this.mode === 'keychain-key') this.setMode('keychain', { keychain: this.ctx.keychain });
      else this.setMode('config');
      return '';
    }
    let p = G.parse(this.mode, line);
    let fellBack = false;
    if (p.error && inConfig && this.mode !== 'config') {
      const p2 = G.parse('config', line);
      if (p2.cmd) { p = p2; fellBack = true; }
    }
    if (p.empty) return '';
    if (p.error) {
      if (p.unknownFirst && !inConfig && toks.length === 1) {
        const ip = parseIPv4(toks[0].s);
        if (ip != null) return this.telnet(toks[0].s, 23);
        const head = this.dev.cfg.domainLookup ? `Translating "${toks[0].s}"...domain server (255.255.255.255)\n` : '';
        return `${head}% Unknown command or computer name, or unable to find computer address`;
      }
      if (p.caret != null) return `${' '.repeat(this.prompt().length + p.caret)}^\n${p.error}`;
      return p.error;
    }
    if (fellBack) this.setMode('config');
    const before = this.mode;
    let res;
    try {
      res = p.cmd.handler(this, p.args, p.negate, line);
    } catch (e) {
      res = `% Internal simulator error: ${e.message}`;
    }
    if (res && typeof res === 'object' && res.invalidAt != null) {
      const at = toks[Math.min(res.invalidAt + (p.negate ? 1 : 0), toks.length - 1)]?.at ?? 0;
      return `${' '.repeat(this.prompt().length + at)}^\n% Invalid input detected at '^' marker.`;
    }
    if (inConfig || CONFIG_MODES.includes(before)) this.net.changed();
    return res == null ? '' : String(res);
  }

  help(line) {
    if (this.remote) return this.remote.help(line);
    const toks = tokenize(line);
    if (CONFIG_MODES.includes(this.mode) && toks[0] && /^do$/i.test(toks[0].s) && (toks.length > 1 || /\s$/.test(line))) return G.help('exec', line.slice((toks[1]?.at) ?? line.length));
    return G.help(this.mode, line);
  }

  complete(line) {
    if (this.remote) return this.remote.complete(line);
    return G.complete(this.mode, line);
  }

  enable() {
    const c = this.dev.cfg;
    if (this.mode === 'exec') return '';
    const pw = c.enableSecret || c.enablePassword;
    if (!pw) {
      if (this.via !== 'console') return '% No password set';
      this.mode = 'exec';
      return '';
    }
    let tries = 0;
    const ask = () => {
      this.pending = { kind: 'secret', prompt: 'Password: ', cb: (v) => {
        const ok = c.enableSecret ? checkSecret(c.enableSecret.hash, v) : pwMatch(c.enablePassword, v);
        if (ok) { this.mode = 'exec'; return ''; }
        if (++tries >= 3) return '% Bad secrets\n';
        ask();
        return '';
      } };
    };
    ask();
    return '';
  }

  logout() {
    if (this.via !== 'console') { this.closed = true; return ''; }
    this.mode = 'user';
    this.ctx = {};
    const s = this.start();
    return `\n${this.dev.cfg.hostname} con0 is now available\n\n\n\n\nPress RETURN to get started.\n${s ? '\n' + s : ''}`;
  }

  save() {
    this.dev.startup = runningConfig(this.net, this.dev);
  }

  reload() {
    const d = this.dev;
    const keepVlans = new Map(d.cfg.vlans);
    const vtp = { ...d.cfg.vtp };
    const ifs = d.cfg.interfaces;
    d.cfg = newDeviceConfig(d.type, d.type === 'router' ? 'Router' : 'Switch');
    for (const p of d.ports) { const i = newInterface(p, d.type); i.mac = ifs.get(p).mac; d.cfg.interfaces.set(p, i); }
    if (d.type !== 'router') { const v = newInterface('Vlan1', d.type); v.shutdown = true; v.mac = ifs.get('Vlan1')?.mac || d.baseMac; d.cfg.interfaces.set('Vlan1', v); }
    if (d.type !== 'router') { d.cfg.vlans = keepVlans; d.cfg.vtp = vtp; }
    d.rt.arp.clear(); d.rt.mac.clear(); d.rt.nat = []; d.rt.dhcpBindings = [];
    if (d.startup) applyConfig(this.net, d, d.startup);
    this.net.changed();
    this.mode = 'user';
    this.ctx = {};
    return `\nSystem Bootstrap, Version 15.4\n\nRestarting...\n\nPress RETURN to get started!\n`;
  }

  srcFrom(a) {
    if (a.sip != null) return a.sip;
    if (a.sif) { const i = this.dev.iface(a.sif); return i?.ip?.addr ?? null; }
    return undefined;
  }

  resolveTarget(t) {
    const ip = parseIPv4(t);
    if (ip != null) return { ip };
    const h = this.dev.cfg.hosts[t.toLowerCase()];
    if (h != null) return { ip: h };
    if (!this.dev.cfg.domainLookup) return { error: `% Unrecognized host or address, or protocol not running.` };
    const r = dnsResolve(this.net, this.dev, t);
    if (r.ip != null) return { ip: r.ip };
    return { error: `Translating "${t}"...domain server (255.255.255.255)\n% Unrecognized host or address, or protocol not running.` };
  }

  ping(a) {
    const t = this.resolveTarget(a.t);
    if (t.error) return t.error;
    const count = a.n ?? 5;
    const src = this.srcFrom(a);
    const res = ping(this.net, this.dev, t.ip, { count, source: src ?? undefined, size: a.sz ?? 100 });
    this.net.markDirtyIfNeeded();
    const marks = res.map((r) => (r.r === '!' ? '!' : r.r === 'U' ? 'U' : r.r === 'TTL' ? '&' : '.')).join('');
    const ok = res.filter((r) => r.r === '!').length;
    const L = ['Type escape sequence to abort.', `Sending ${count}, ${a.sz ?? 100}-byte ICMP Echos to ${fmtIPv4(t.ip)}, timeout is 2 seconds:`];
    if (src != null) L.push(`Packet sent with a source address of ${fmtIPv4(src)} `);
    L.push(marks.match(/.{1,70}/g).join('\n'));
    L.push(`Success rate is ${Math.floor((ok * 100) / count)} percent (${ok}/${count})${ok ? ', round-trip min/avg/max = 0/0/1 ms' : ''}`);
    this.lastTrace = res;
    return L.join('\n');
  }

  trace(a) {
    const t = this.resolveTarget(a.t);
    if (t.error) return t.error;
    const hops = traceroute(this.net, this.dev, t.ip, { source: this.srcFrom(a) ?? undefined, maxHops: 30, stopOnTimeout: true });
    const L = ['Type escape sequence to abort.', `Tracing the route to ${fmtIPv4(t.ip)}`, 'VRF info: (vrf in name/id, vrf out name/id)'];
    hops.forEach((h, k) => {
      const n = String(k + 1).padStart(3);
      if (h.r === '.') L.push(`${n}  *    *    * `);
      else L.push(`${n} ${fmtIPv4(h.from)} 0 msec 0 msec 0 msec${h.r === 'U' ? ' !H' : ''}`);
    });
    return L.join('\n');
  }

  openRemote(target, ipStr, conn, opts) {
    const line = conn.svc.line;
    const r = new CliSession(this.net, target, { via: 'vty', line, parent: this, username: opts.username });
    r.peerLabel = ipStr;
    return r;
  }

  telnet(t, port) {
    const r = this.resolveTarget(t);
    if (r.error) return r.error;
    const ipStr = fmtIPv4(r.ip);
    const conn = tcpConnect(this.net, this.dev, r.ip, port);
    if (!conn.ok) return `Trying ${ipStr} ...\n% Connection ${conn.reason === 'refused' ? 'refused by remote host' : 'timed out; remote host not responding'}`;
    if (conn.dev.isHost) return `Trying ${ipStr} ...Open\n\n[Connection to ${ipStr} closed by foreign host]`;
    const remote = this.openRemote(conn.dev, ipStr, conn, {});
    const banner = remote.start();
    if (remote.closed) return `Trying ${ipStr} ...Open${banner}\n\n[Connection to ${ipStr} closed by foreign host]`;
    this.remote = remote;
    return `Trying ${ipStr} ...Open${banner ? '\n' + banner : ''}`;
  }

  ssh(user, t) {
    const r = this.resolveTarget(t);
    if (r.error) return r.error;
    const ipStr = fmtIPv4(r.ip);
    const conn = tcpConnect(this.net, this.dev, r.ip, 22);
    if (!conn.ok) return `% Connection ${conn.reason === 'refused' ? 'refused by remote host' : 'timed out; remote host not responding'}`;
    const remote = this.openRemote(conn.dev, ipStr, conn, { username: user });
    const target = conn.dev;
    let tries = 0;
    const ask = () => {
      remote.pending = { kind: 'secret', prompt: 'Password: ', cb: (p) => {
        const u = target.cfg.users[user];
        const ok = u && (u.hash ? checkSecret(u.hash, p) || u.password === p : u.password === p);
        if (ok) { remote.username = user; if (u.privilege === 15) remote.mode = 'exec'; return target.cfg.banner ?? ''; }
        if (++tries >= 3) { remote.closed = true; return '% Authentication failed.'; }
        ask();
        return '% Authentication failed.\n';
      } };
    };
    ask();
    this.remote = remote;
    return '';
  }
}

function safeRe(s) {
  try { return new RegExp(s, 'i'); } catch { return new RegExp(s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'i'); }
}

function applyPipe(out, pipe) {
  const lines = out.split('\n');
  if (pipe.kind === 'i') return lines.filter((l) => pipe.re.test(l)).join('\n');
  if (pipe.kind === 'e') return lines.filter((l) => !pipe.re.test(l)).join('\n');
  if (pipe.kind === 'b') { const k = lines.findIndex((l) => pipe.re.test(l)); return k < 0 ? '' : lines.slice(k).join('\n'); }
  if (pipe.kind === 's') {
    const res = [];
    for (let k = 0; k < lines.length; k++) {
      if (!/^\s/.test(lines[k]) && pipe.re.test(lines[k])) { res.push(lines[k]); while (k + 1 < lines.length && /^\s/.test(lines[k + 1])) res.push(lines[++k]); }
    }
    return res.join('\n');
  }
  return out;
}

function resetVlanDb(d) {
  for (const k of [...d.cfg.vlans.keys()]) if (k > 1 && k < 1002) d.cfg.vlans.delete(k);
  d.cfg.vtp = { domain: '', mode: 'server', password: null, version: 1, revision: 0 };
}

// Apply a block of config text (as in show run) to a device.
export function applyConfig(net, d, text) {
  const s = new CliSession(net, d, { via: 'console' });
  s.mode = 'config';
  const errors = [];
  net.batch(() => {
    for (const raw of text.split(/\r?\n/)) {
      const line = raw.replace(/\s+$/, '');
      if (s.pending?.kind === 'banner') { s.input(line); continue; }
      if (!line.trim() || /^\s*!/.test(line) || /^(version|end|Building configuration|Current configuration|no service timestamps|service timestamps)/.test(line.trim())) continue;
      if (/^banner\s+\w+\s+\^C/.test(line.trim())) {
        const m = /^banner\s+\w+\s+\^C([\s\S]*?)(\^C)?$/.exec(line.trim());
        if (m[2]) { d.cfg.banner = m[1]; continue; }
        s.pending = { kind: 'banner', delim: '^', buf: [m[1]] };
        continue;
      }
      if (s.pending) s.pending = null;
      // a non-indented line always starts from global config
      if (!/^\s/.test(line) && s.mode !== 'config' && s.mode !== 'exec') {
        const p = G.parse(s.mode, line.trim());
        if (!p.cmd) s.setMode('config');
      }
      if (s.mode === 'exec') s.setMode('config');
      const out = s.input(line.trim());
      // a saved config lists every interface; those without "shutdown" are up
      if (/^interface\s/i.test(line.trim()) && s.mode === 'if') for (const n of s.ctx.ifaces) { const i = d.iface(n); if (i) i.shutdown = false; }
      if (s.pending && s.pending.kind !== 'banner') s.pending = null;
      if (/% Invalid|% Incomplete|% Ambiguous/.test(out)) errors.push({ line: line.trim(), out });
    }
  });
  net.changed();
  return errors;
}

export { runningConfig };
export const cliFactory = { runningConfig, applyConfig };
export { shortIf };
