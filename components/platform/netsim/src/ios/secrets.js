// Password storage for the simulator. These are NOT real Cisco algorithms:
// "secret" values are a salted one-way hash shown in "5 $1$salt$hash" form,
// "password 7" values are a reversible obfuscation. Good enough for labs.
import { hashStr } from '../util/ip.js';

const B64 = './0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz';

function enc(n, len) {
  let s = '';
  for (let i = 0; i < len; i++) { s += B64[n & 63]; n >>>= 6; }
  return s;
}

export function makeSecret(plain, salt) {
  salt = salt || enc(hashStr(plain + ':salt'), 4);
  let h = '';
  let x = hashStr(salt + plain);
  for (let k = 0; k < 4; k++) { x = hashStr(x.toString(36) + plain + k); h += enc(x, 5) + enc(x >>> 7, 1); }
  return `$1$${salt}$${h.slice(0, 22)}`;
}

export function checkSecret(hash, plain) {
  const m = /^\$1\$([^$]+)\$/.exec(hash || '');
  if (!m) return false;
  return makeSecret(plain, m[1]) === hash;
}

const KEY = 'xocnetsimlabkey';
export function encodeType7(plain) {
  const seed = plain.length % 10;
  let s = String(seed).padStart(2, '0');
  for (let i = 0; i < plain.length; i++) s += ((plain.charCodeAt(i) ^ KEY.charCodeAt((i + seed) % KEY.length)) & 255).toString(16).toUpperCase().padStart(2, '0');
  return s;
}

export function decodeType7(s) {
  if (!/^\d\d([0-9A-F]{2})*$/i.test(s)) return null;
  const seed = Number(s.slice(0, 2));
  let out = '';
  for (let i = 2, k = 0; i < s.length; i += 2, k++) out += String.fromCharCode(parseInt(s.slice(i, i + 2), 16) ^ KEY.charCodeAt((k + seed) % KEY.length));
  return out;
}

// password objects: {plain} or {hash}
export function pwMatch(p, input) {
  if (!p) return false;
  if (p.hash) return checkSecret(p.hash, input);
  return p.plain === input;
}
