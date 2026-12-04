// IPv4 / IPv6 / MAC helpers. IPv4 addresses are uint32 numbers, IPv6 are BigInt.

export function parseIPv4(s) {
  if (typeof s !== 'string') return null;
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s.trim());
  if (!m) return null;
  let n = 0;
  for (let i = 1; i <= 4; i++) {
    const o = Number(m[i]);
    if (o > 255) return null;
    n = n * 256 + o;
  }
  return n >>> 0;
}

export function fmtIPv4(n) {
  if (n == null) return '';
  n = n >>> 0;
  return [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.');
}

export function prefixToMask(p) {
  if (p <= 0) return 0;
  if (p >= 32) return 0xffffffff;
  return (0xffffffff << (32 - p)) >>> 0;
}

// Returns prefix length or -1 if the mask is not contiguous.
export function maskToPrefix(mask) {
  mask = mask >>> 0;
  let p = 0;
  while (p < 32 && (mask & (0x80000000 >>> p))) p++;
  return prefixToMask(p) === mask ? p : -1;
}

export function wildcardToPrefix(wc) {
  return maskToPrefix((~wc) >>> 0);
}

export function networkOf(ip, prefix) {
  return (ip & prefixToMask(prefix)) >>> 0;
}

export function broadcastOf(ip, prefix) {
  return (networkOf(ip, prefix) | (~prefixToMask(prefix) >>> 0)) >>> 0;
}

export function inSubnet(ip, net, prefix) {
  return networkOf(ip, prefix) === networkOf(net, prefix);
}

// wildcard match as used by ACLs and routing "network" statements
export function wcMatch(ip, base, wc) {
  return ((ip & ~wc) >>> 0) === ((base & ~wc) >>> 0);
}

export function classfulPrefix(ip) {
  const a = ip >>> 24;
  if (a < 128) return 8;
  if (a < 192) return 16;
  if (a < 224) return 24;
  return 32;
}

export function isHostAddr(ip, prefix) {
  if (prefix >= 31) return true;
  const net = networkOf(ip, prefix);
  return ip !== net && ip !== broadcastOf(ip, prefix);
}

export function fmtPrefix(net, len) {
  return `${fmtIPv4(net)}/${len}`;
}

// ---------- IPv6 ----------
const V6MASK = (1n << 128n) - 1n;

export function parseIPv6(s) {
  if (typeof s !== 'string') return null;
  s = s.trim().toLowerCase();
  if (!/^[0-9a-f:.]+$/.test(s)) return null;
  const dbl = s.split('::');
  if (dbl.length > 2) return null;
  const part = (x) => (x === '' ? [] : x.split(':'));
  const head = part(dbl[0]);
  const tail = dbl.length === 2 ? part(dbl[1]) : [];
  const groups = head.length + tail.length;
  if (dbl.length === 1 && groups !== 8) return null;
  if (dbl.length === 2 && groups > 7) return null;
  const all = [...head, ...Array(8 - groups).fill('0'), ...tail];
  let v = 0n;
  for (const g of all) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    v = (v << 16n) | BigInt(parseInt(g, 16));
  }
  return v;
}

export function fmtIPv6(v) {
  const g = [];
  for (let i = 7; i >= 0; i--) g.push(Number((v >> BigInt(i * 16)) & 0xffffn));
  // longest run of zeros
  let bs = -1, bl = 0;
  for (let i = 0; i < 8;) {
    if (g[i] === 0) {
      let j = i;
      while (j < 8 && g[j] === 0) j++;
      if (j - i > bl && j - i > 1) { bs = i; bl = j - i; }
      i = j;
    } else i++;
  }
  const hex = g.map((x) => x.toString(16).toUpperCase());
  if (bs < 0) return hex.join(':');
  const left = hex.slice(0, bs).join(':');
  const right = hex.slice(bs + bl).join(':');
  return `${left}::${right}`;
}

export function v6PrefixMask(p) {
  if (p <= 0) return 0n;
  return (V6MASK << BigInt(128 - p)) & V6MASK;
}

export function v6Network(v, p) {
  return v & v6PrefixMask(p);
}

export function v6InSubnet(v, net, p) {
  return v6Network(v, p) === v6Network(net, p);
}

// "2001:db8::1/64" -> {addr, len}
export function parseIPv6Prefix(s) {
  const m = /^(.+)\/(\d{1,3})$/.exec(String(s).trim());
  if (!m) return null;
  const a = parseIPv6(m[1]);
  const l = Number(m[2]);
  if (a == null || l > 128) return null;
  return { addr: a, len: l };
}

export function eui64(prefix, mac) {
  // mac like "0001.4a2b.3c01"
  const hex = mac.replace(/[^0-9a-f]/gi, '').padStart(12, '0');
  const b = hex.match(/../g).map((x) => parseInt(x, 16));
  b[0] ^= 0x02;
  const iid = [b[0], b[1], b[2], 0xff, 0xfe, b[3], b[4], b[5]];
  let v = 0n;
  for (const x of iid) v = (v << 8n) | BigInt(x);
  return v6Network(prefix, 64) | v;
}

export function linkLocal(mac) {
  return eui64(0xfe80n << 112n, mac);
}

// ---------- MAC ----------
export function hashStr(s) {
  let h = 2166136261;
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return h >>> 0;
}

export function macFrom(seed, index) {
  const h = hashStr(seed);
  const b = [0x00, (h >>> 24) & 0xfe, (h >>> 16) & 255, (h >>> 8) & 255, h & 255, index & 255];
  b[1] = (b[1] | 0x02) & 0xfe; // keep it unicast
  b[0] = 0x00;
  const hx = b.map((x) => x.toString(16).padStart(2, '0')).join('');
  return `${hx.slice(0, 4)}.${hx.slice(4, 8)}.${hx.slice(8, 12)}`;
}

export function macWindows(mac) {
  const hx = mac.replace(/\./g, '');
  return hx.match(/../g).join('-');
}
