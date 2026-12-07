// PC "curl": a minimal web request (DNS lookup, TCP handshake, HTTP GET, response),
// each segment carried by sendPacket so routing, ACLs and NAT decide whether it gets through.
import { sendPacket, sourceFor, dnsResolve } from '../engine/forward.js';
import { parseIPv4 } from '../util/ip.js';

let seq = 1;

export function curl(net, d, args) {
  // [zpf2] -X/--request METHOD (default GET): the request line travels on the data segment
  let method = 'GET';
  const rest = [];
  for (let k = 0; k < args.length; k++) {
    if ((args[k] === '-X' || args[k] === '--request') && args[k + 1]) { method = args[++k].toUpperCase(); continue; }
    rest.push(args[k]);
  }
  args = rest;
  const url = args.find((a) => !a.startsWith('-'));
  if (!url) return "curl: try 'curl http://<host>/'";
  const m = /^(?:(https?):\/\/)?([^/:\s]+)(?::(\d+))?(\/\S*)?$/i.exec(url);
  if (!m) return `curl: (3) URL rejected: ${url}`;
  const host = m[2], path = m[4] || '/';
  const port = m[3] ? Number(m[3]) : m[1]?.toLowerCase() === 'https' ? 443 : 80;
  let dst = parseIPv4(host);
  if (dst == null) {
    const r = dnsResolve(net, d, host);
    if (r.ip == null) return `curl: (6) Could not resolve host: ${host}`;
    dst = r.ip;
  }
  const src = sourceFor(net, d, dst);
  const fail = (why) => `curl: (${why === 'refused' ? 7 : 28}) Failed to connect to ${host} port ${port}: ${why === 'refused' ? 'Connection refused' : 'Timed out'}`;
  if (src == null) return fail('timeout');
  const sport = 49152 + (seq++ % 16000);
  const ttl = d.isHost ? 128 : 255;
  const syn = { src, dst, proto: 'tcp', sport, dport: port, ttl, id: sport, flags: 'SYN' };
  const r = sendPacket(net, d, syn, { ignoreArpMiss: true });
  if (!r.delivered) return fail('timeout');
  const srv = r.delivered.dev, q = r.delivered.pkt;
  const sttl = srv.isHost ? 128 : 255;
  const open = srv.isHost && ((port === 80 && srv.host.services.http?.enabled) || (port === 443 && srv.host.services.https?.enabled));
  const back = (flags, extra = {}) => sendPacket(net, srv, { src: q.dst, dst: q.src, proto: 'tcp', sport: q.dport, dport: q.sport, ttl: sttl, ack: true, id: 0, flags, ...extra }, { ignoreArpMiss: true });
  if (!open) { back('RST, ACK'); return fail('refused'); }
  const sa = back('SYN, ACK');
  if (!sa.delivered || sa.delivered.dev !== d) return fail('timeout');
  const get = sendPacket(net, d, { ...syn, ack: true, flags: 'ACK, PSH', app: `HTTP ${method} ${path}` }, { ignoreArpMiss: true });
  if (get.reset) return 'curl: (56) Recv failure: Connection reset by peer'; // [zpf2] firewall HTTP inspection reset the session
  if (!get.delivered || get.delivered.dev !== srv) return `curl: (28) Operation timed out`;
  const res = back('ACK, PSH', { app: 'HTTP/1.1 200 OK' });
  if (!res.delivered || res.delivered.dev !== d) return `curl: (28) Operation timed out`;
  return `HTTP/1.1 200 OK\nServer: ${srv.hostname}\nContent-Type: text/html\n\n<html><body><h1>${srv.hostname}</h1></body></html>`;
}
