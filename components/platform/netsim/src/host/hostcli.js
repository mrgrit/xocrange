// PC / server "Command Prompt".
import { fmtIPv4, parseIPv4, prefixToMask, fmtIPv6, linkLocal, macWindows } from '../util/ip.js';
import { ping, traceroute, tcpConnect, dnsResolve, hostIface } from '../engine/forward.js';
import { CliSession } from '../ios/cli.js';
import { asaRemote } from '../asa/cli.js'; // [asa]
import { aaaCheck } from '../ios/config-mgmt.js';
import { checkSecret } from '../ios/secrets.js';
import { parseIPv6 } from '../util/ip.js';
import { hostV6 } from '../engine/l3v6.js';
import { ping6, traceroute6 } from '../engine/forward6.js';
import { curl } from './web.js'; // [sim]
import { netsh, ipconfigOthers } from '../wireless/hostcmd.js'; // [wifi]
import { threatCommand, THREAT_HELP } from './threat-sim.js'; // [threat] test host "sim ..." commands

const HELP = `Available Commands
?          Display the list of available commands
arp        Display the arp table
curl       Request a web page (HTTP)
dir        Display the list of files in the current directory
help       Display the list of available commands
ipconfig   Display network configuration
ipv6config Display IPv6 network configuration
netsh      Wireless LAN status (netsh wlan show interfaces | networks)
nslookup   DNS Lookup
ping       Send echo messages
ssh        Ssh client
telnet     Telnet client
tracert    Trace route to destination`;

export class HostSession {
  constructor(net, dev) {
    this.net = net;
    this.dev = dev;
    this.remote = null;
    this.closed = false;
    this.history = [];
  }

  start() { return 'Command Prompt\n'; }

  prompt() {
    if (this.remote) return this.remote.prompt();
    return 'C:\\>';
  }

  isSecret() { return this.remote ? this.remote.isSecret() : false; }

  get helpText() { return this.dev.type === 'testhost' ? HELP + THREAT_HELP : HELP; } // [threat]
  help(line) { return this.remote ? this.remote.help(line) : this.helpText; }
  complete(line) { return this.remote ? this.remote.complete(line) : null; }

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
    const line = raw.trim();
    if (!line) return '';
    this.history.push(line);
    const [cmd, ...args] = line.split(/\s+/);
    switch (cmd.toLowerCase()) {
      case '?': case 'help': return this.helpText;
      case 'sim': if (this.dev.type === 'testhost') return threatCommand(this.net, this.dev, args); return 'Invalid Command.'; // [threat]
      case 'ipconfig': return this.ipconfig(args);
      case 'ipv6config': return this.ipv6config(args);
      case 'ping': return this.ping(args);
      case 'tracert': case 'traceroute': return this.tracert(args);
      case 'arp': return this.arp(args);
      case 'nslookup': return this.nslookup(args);
      case 'telnet': return this.telnet(args);
      case 'ssh': return this.ssh(args);
      case 'curl': return curl(this.net, this.dev, args); // [sim] web request
      case 'netsh': return netsh(this.net, this.dev, args); // [wifi]
      case 'dir': return ' Volume in drive C has no label.\n Directory of C:\\\n\n0 File(s)';
      case 'cls': return '\x0c';
      default: return 'Invalid Command.';
    }
  }

  ipconfig(args) {
    const h = this.dev.host;
    const nic = hostIface(this.dev);
    const a = (args[0] || '').toLowerCase();
    if (a === '/release') {
      if (h.ipMode !== 'dhcp') return 'IP address is not configured for DHCP.';
      // DHCPRELEASE: the server frees the binding (Microsoft ipconfig /release, RFC 2131 4.4.6)
      if (h.ip != null && !h.lease?.apipa) {
        for (const d of this.net.devices.values()) {
          const n = d.rt?.dhcpBindings?.length;
          if (!n) continue;
          d.rt.dhcpBindings = d.rt.dhcpBindings.filter((b) => !(b.ip === h.ip && b.mac === nic.mac));
          if (d.rt.dhcpBindings.length < n) { const c = (d.rt.dhcpStats ||= {}); c.DHCPRELEASE = (c.DHCPRELEASE || 0) + 1; }
        }
      }
      h.ip = null; h.gateway = null; h.dns = null; h.lease = null; h.released = true;
      return `\n   IP Address......................: 0.0.0.0\n   Subnet Mask.....................: 0.0.0.0\n   Default Gateway.................: 0.0.0.0\n   DNS Server......................: 0.0.0.0`;
    }
    if (a === '/renew') {
      if (h.ipMode !== 'dhcp') return 'IP address is not configured for DHCP.';
      h.lease = null; h.released = false;
      this.net.changed();
      if (h.lease?.apipa || h.ip == null) return 'DHCP request failed.';
    }
    const ip = h.ip != null ? fmtIPv4(h.ip) : '0.0.0.0';
    const mask = h.ip != null ? fmtIPv4(prefixToMask(h.prefix)) : '0.0.0.0';
    const gw = h.gateway != null ? fmtIPv4(h.gateway) : '0.0.0.0';
    const L = ['', `${nic.name} Connection:(default port)`, ''];
    if (a === '/all') {
      L.push(`   Connection-specific DNS Suffix..: ${h.lease?.domain || ''}`, `   Physical Address................: ${macWindows(nic.mac).toUpperCase()}`);
    } else L.push(`   Connection-specific DNS Suffix..: ${h.lease?.domain || ''}`);
    const v6 = hostV6(this.dev);
    if (v6.ll != null) L.push(`   Link-local IPv6 Address.........: ${fmtIPv6(v6.ll)}`, `   IPv6 Address....................: ${v6.addr != null ? fmtIPv6(v6.addr) : '::'}`);
    L.push(`   IPv4 Address....................: ${ip}`, `   Subnet Mask.....................: ${mask}`);
    if (v6.ll != null) L.push(`   Default Gateway.................: ${v6.gw != null ? fmtIPv6(v6.gw) : '::'}`, `                                     ${gw}`);
    else L.push(`   Default Gateway.................: ${gw}`);
    if (a === '/all') {
      L.push(`   DHCP Servers....................: ${h.lease?.server != null ? fmtIPv4(h.lease.server) : '0.0.0.0'}`);
      L.push(`   DNS Servers.....................: ::`, `                                     ${h.dns != null ? fmtIPv4(h.dns) : '0.0.0.0'}`);
    }
    L.push(...ipconfigOthers(this.net, this.dev, nic, a === '/all')); // [wifi] the adapter not in use
    return L.join('\n');
  }

  resolve(t) {
    const ip = parseIPv4(t);
    if (ip != null) return { ip, name: null };
    const r = dnsResolve(this.net, this.dev, t);
    if (r.ip != null) return { ip: r.ip, name: t };
    return { error: `Ping request could not find host ${t}. Please check the name and try again.` };
  }

  ping(args) {
    let count = 4, target = null;
    for (let k = 0; k < args.length; k++) {
      if (args[k] === '-n') count = Number(args[++k]) || 4;
      else if (args[k] === '-t') count = 10;
      else if (args[k].startsWith('-')) { if (args[k] === '-l') k++; }
      else target = args[k];
    }
    if (!target) return 'Cannot ping 0.0.0.0';
    if (parseIPv6(target) != null) return this.ping6(parseIPv6(target), count);
    const r = this.resolve(target);
    if (r.error) return r.error;
    const ip = fmtIPv4(r.ip);
    if (this.dev.host.ip == null) return `\nPinging ${ip} with 32 bytes of data:\n\nPING: transmit failed. General failure.`;
    const res = ping(this.net, this.dev, r.ip, { count });
    this.net.markDirtyIfNeeded();
    const L = ['', `Pinging ${r.name ? `${r.name} [${ip}]` : ip} with 32 bytes of data:`, ''];
    let recv = 0;
    for (const p of res) {
      if (p.r === '!') { recv++; L.push(`Reply from ${ip}: bytes=32 time<1ms TTL=${p.ttl}`); }
      else if (p.r === 'U') L.push(`Reply from ${fmtIPv4(p.from)}: Destination host unreachable.`);
      else if (p.r === 'TTL') L.push(`Reply from ${fmtIPv4(p.from)}: TTL expired in transit.`);
      else L.push('Request timed out.');
    }
    const lost = count - recv;
    L.push('', `Ping statistics for ${ip}:`, `    Packets: Sent = ${count}, Received = ${recv}, Lost = ${lost} (${Math.round((lost * 100) / count)}% loss),`);
    if (recv) L.push('Approximate round trip times in milli-seconds:', '    Minimum = 0ms, Maximum = 0ms, Average = 0ms');
    this.lastTrace = res;
    return L.join('\n');
  }

  tracert(args) {
    const target = args.find((x) => !x.startsWith('-'));
    if (!target) return 'Invalid Command.';
    if (parseIPv6(target) != null) return this.tracert6(parseIPv6(target));
    const r = this.resolve(target);
    if (r.error) return r.error.replace('Ping request', 'Unable to resolve target system name').replace(/ Please.*$/, '.');
    const ip = fmtIPv4(r.ip);
    const hops = traceroute(this.net, this.dev, r.ip, { maxHops: 30 });
    const L = ['', `Tracing route to ${ip} over a maximum of 30 hops: `, ''];
    hops.forEach((h, k) => {
      const n = String(k + 1).padStart(3);
      // three probes per hop: one column each (Windows tracert)
      const cols = (h.probes || [h, h, h]).map((x) => (x.r === '.' ? '*' : '0 ms').padEnd(10)).join('');
      if (h.r === '.') L.push(`${n}   *         *         *         Request timed out.`);
      else if (h.r === 'U') L.push(`${n}   ${cols}${fmtIPv4(h.from)}\n      Destination host unreachable.`);
      else L.push(`${n}   ${cols}${fmtIPv4(h.from)}`);
    });
    L.push('', 'Trace complete.');
    return L.join('\n');
  }

  ipv6config(args) {
    const nic = hostIface(this.dev);
    const h = this.dev.host;
    const v6 = hostV6(this.dev);
    const L = ['', `${nic.name} Connection:(default port)`, ''];
    if ((args[0] || '').toLowerCase() === '/all') L.push(`   Physical Address................: ${macWindows(nic.mac).toUpperCase()}`);
    if (v6.ll == null) { L.push('   IPv6 is disabled on this interface.'); return L.join('\n'); }
    L.push(`   Autoconfiguration...............: ${h.ipv6Mode === 'auto' ? 'Enabled' : 'Disabled'}`);
    L.push(`   Link-local IPv6 Address.........: ${fmtIPv6(v6.ll)}`);
    L.push(`   IPv6 Address....................: ${v6.addr != null ? `${fmtIPv6(v6.addr)}/${v6.len}` : '::'}`);
    L.push(`   Default Gateway.................: ${v6.gw != null ? fmtIPv6(v6.gw) : '::'}`);
    if (h.ipv6Mode === 'auto' && !v6.ra) L.push('', '   No router advertisement received.');
    return L.join('\n');
  }

  ping6(dst, count) {
    const ip = fmtIPv6(dst);
    if (hostV6(this.dev).ll == null) return `\nPinging ${ip} with 32 bytes of data:\n\nPING: transmit failed. General failure.`;
    const res = ping6(this.net, this.dev, dst, { count });
    this.net.markDirtyIfNeeded();
    const L = ['', `Pinging ${ip} with 32 bytes of data:`, ''];
    let recv = 0;
    for (const p of res) {
      if (p.r === '!') { recv++; L.push(`Reply from ${ip}: time<1ms`); }
      else if (p.r === 'U') L.push(`Reply from ${fmtIPv6(p.from)}: Destination host unreachable.`);
      else if (p.r === 'TTL') L.push(`Reply from ${fmtIPv6(p.from)}: TTL expired in transit.`);
      else L.push(p.reason === 'noip' || p.reason === 'noroute' ? 'PING: transmit failed. General failure.' : 'Request timed out.');
    }
    const lost = count - recv;
    L.push('', `Ping statistics for ${ip}:`, `    Packets: Sent = ${count}, Received = ${recv}, Lost = ${lost} (${Math.round((lost * 100) / count)}% loss),`);
    if (recv) L.push('Approximate round trip times in milli-seconds:', '    Minimum = 0ms, Maximum = 0ms, Average = 0ms');
    this.lastTrace = res;
    return L.join('\n');
  }

  tracert6(dst) {
    const ip = fmtIPv6(dst);
    const hops = traceroute6(this.net, this.dev, dst, { maxHops: 30 });
    const L = ['', `Tracing route to ${ip} over a maximum of 30 hops: `, ''];
    hops.forEach((h, k) => {
      const n = String(k + 1).padStart(3);
      if (h.r === '.') L.push(`${n}   *         *         *         Request timed out.`);
      else if (h.r === 'U') L.push(`${n}   0 ms      0 ms      0 ms      ${fmtIPv6(h.from)}\n      Destination host unreachable.`);
      else L.push(`${n}   0 ms      0 ms      0 ms      ${fmtIPv6(h.from)}`);
    });
    L.push('', 'Trace complete.');
    return L.join('\n');
  }

  arp(args) {
    if (args[0] === '-d') { this.dev.rt.arp.clear(); return ''; }
    const rows = [...this.dev.rt.arp.values()];
    if (!rows.length) return 'No ARP Entries Found';
    const L = ['  Internet Address      Physical Address      Type'];
    for (const e of rows) L.push(`  ${fmtIPv4(e.ip).padEnd(22)}${e.mac.padEnd(22)}dynamic`);
    return L.join('\n');
  }

  nslookup(args) {
    const name = args[0];
    const h = this.dev.host;
    const server = h.dns != null ? fmtIPv4(h.dns) : '0.0.0.0';
    if (!name) return `Server: [${server}]\nAddress:  ${server}`;
    const r = dnsResolve(this.net, this.dev, name);
    if (r.ip != null) return `Server: [${server}]\nAddress:  ${server}\n\nNon-authoritative answer:\nName:   ${name}\nAddress:  ${fmtIPv4(r.ip)}`;
    if (r.fail === 'nxdomain') return `Server: [${server}]\nAddress:  ${server}\n\n*** ${server} can't find ${name}: Non-existent domain`;
    return `Server: [${server}]\nAddress:  ${server}\n\nDNS request timed out.\n    timeout was 15000 milli seconds.\n*** Request to [${server}] timed-out`;
  }

  telnet(args) {
    if (!args[0]) return 'Invalid Command.';
    const r = this.resolve(args[0]);
    if (r.error) return `Trying ${args[0]} ...\n% Unknown host`;
    const ipStr = fmtIPv4(r.ip);
    // [labs-b] "telnet <host> <port>" opens that TCP port (e.g. 80 to test a web server)
    const port = args[1] != null ? Number(args[1]) : 23;
    if (!(port >= 1 && port <= 65535)) return 'Invalid Command.';
    if (port !== 23) {
      const c = tcpConnect(this.net, this.dev, r.ip, port);
      if (!c.ok) return `Trying ${ipStr} ...\n% Connection ${c.reason === 'refused' ? 'refused by remote host' : 'timed out; remote host not responding'}`;
      return `Trying ${ipStr} ...Open\n\n[Connection to ${ipStr} closed by foreign host]`;
    }
    const conn = tcpConnect(this.net, this.dev, r.ip, 23);
    if (!conn.ok) return `Trying ${ipStr} ...\n% Connection ${conn.reason === 'refused' ? 'refused by remote host' : 'timed out; remote host not responding'}`;
    if (conn.dev.isHost) return `Trying ${ipStr} ...Open\n\n[Connection to ${ipStr} closed by foreign host]`;
    const s = conn.dev.type === 'asa' ? asaRemote(this.net, conn, ipStr, 'telnet').session : new CliSession(this.net, conn.dev, { via: 'vty', line: conn.svc.line, fromIp: conn.srcIp }); // [asa]
    s.peerLabel = ipStr;
    const banner = s.start();
    if (s.closed) return `Trying ${ipStr} ...Open${banner}\n\n[Connection to ${ipStr} closed by foreign host]`;
    this.remote = s;
    return `Trying ${ipStr} ...Open${banner ? '\n' + banner : ''}`;
  }

  ssh(args) {
    const li = args.indexOf('-l');
    if (li < 0 || !args[li + 1]) return 'Invalid Command.';
    const user = args[li + 1];
    const target = args.find((x, k) => k !== li && k !== li + 1 && !x.startsWith('-'));
    if (!target) return 'Invalid Command.';
    const r = this.resolve(target);
    if (r.error) return '% Unknown host';
    const ipStr = fmtIPv4(r.ip);
    const conn = tcpConnect(this.net, this.dev, r.ip, 22);
    if (!conn.ok) return `% Connection ${conn.reason === 'refused' ? 'refused by remote host' : 'timed out; remote host not responding'}`;
    if (conn.dev.type === 'asa') { this.remote = asaRemote(this.net, conn, ipStr, 'ssh', user).session; return ''; } // [asa]
    // reuse the router-side ssh logic through a proxy session
    const proxy = new CliSession(this.net, conn.dev, { via: 'vty', line: conn.svc.line, fromIp: conn.srcIp });
    proxy.peerLabel = ipStr;
    const target2 = conn.dev;
    let tries = 0;
    const ask = () => {
      proxy.pending = { kind: 'secret', prompt: 'Password: ', cb: (p) => {
        const A = aaaCheck(proxy, user, p); // AAA when "aaa new-model" is on, else null
        const u = target2.cfg.users[user];
        const ok = A ? A.ok : u && (u.password === p || (u.hash && checkSecret(u.hash, p)));
        if (ok) { proxy.username = user; if (!A && u.privilege === 15) proxy.mode = 'exec'; return target2.cfg.banner ?? ''; }
        if (++tries >= 3) { proxy.closed = true; return '% Authentication failed.'; }
        ask();
        return '% Authentication failed.\n';
      } };
    };
    ask();
    this.remote = proxy;
    return '';
  }
}
