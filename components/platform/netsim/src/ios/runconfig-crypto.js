// [ipsec] running-config lines: license boot, ISAKMP policies and keys, transform sets,
// IPsec profiles, crypto maps (global block) and the interface-level crypto lines.
import { fmtIPv4 } from '../util/ip.js';
import { policyList, mapEntries } from '../engine/ipsec.js';

const ip = fmtIPv4;

export function cryptoGlobalLines(d) {
  const L = [];
  const lic = d.cfg.license;
  if (lic?.packages?.length) {
    for (const p of lic.packages) L.push(`license boot module ${lic.module || 'c2900'} technology-package ${p}`);
    L.push('!');
  }
  const c = d.cfg.crypto;
  if (!c) return L;
  const pols = policyList(d);
  for (const p of pols) {
    L.push(`crypto isakmp policy ${p.prio}`);
    if (p.enc !== 'des') L.push(` encr ${p.enc}${p.enc === 'aes' && p.bits ? ' ' + p.bits : ''}`);
    if (p.hash !== 'sha') L.push(` hash ${p.hash}`);
    if (p.auth !== 'rsa-sig') L.push(` authentication ${p.auth}`);
    if (p.group !== 1) L.push(` group ${p.group}`);
    if (p.lifetime !== 86400) L.push(` lifetime ${p.lifetime}`);
  }
  for (const k of c.keys) L.push(`crypto isakmp key ${k.key} address ${ip(k.addr)}${k.mask != null && k.mask !== 0xffffffff ? ' ' + ip(k.mask) : ''}`);
  if (pols.length || c.keys.length) L.push('!');
  for (const [n, t] of Object.entries(c.transformSets)) {
    L.push(`crypto ipsec transform-set ${n} ${t.transforms.join(' ')}`, ` mode ${t.mode}`);
  }
  if (Object.keys(c.transformSets).length) L.push('!');
  for (const [n, p] of Object.entries(c.profiles)) {
    L.push(`crypto ipsec profile ${n}`);
    if (p.desc) L.push(` description ${p.desc}`);
    if (p.life != null) L.push(` set security-association lifetime seconds ${p.life}`);
    if (p.ts.length) L.push(` set transform-set ${p.ts.join(' ')}`);
    if (p.pfs) L.push(` set pfs ${p.pfs}`);
    L.push('!');
  }
  for (const [n, m] of Object.entries(c.maps)) {
    if (m.localIf) L.push(`crypto map ${n} local-address ${m.localIf}`);
    for (const e of mapEntries(d, n)) {
      L.push(`crypto map ${n} ${e.seq} ipsec-isakmp`);
      if (e.desc) L.push(` description ${e.desc}`);
      for (const p of e.peers) L.push(` set peer ${ip(p)}`);
      if (e.life != null) L.push(` set security-association lifetime seconds ${e.life}`);
      if (e.ts.length) L.push(` set transform-set ${e.ts.join(' ')}`);
      if (e.pfs) L.push(` set pfs ${e.pfs}`);
      if (e.acl != null) L.push(` match address ${e.acl}`);
    }
    L.push('!');
  }
  return L;
}

// right after "tunnel source/destination"
export function tunnelCryptoLines(i) {
  const L = [];
  if (i.kind !== 'tunnel') return L;
  if (i.tunnelMode === 'ipsec') L.push(' tunnel mode ipsec ipv4');
  if (i.tunnelProtection) L.push(` tunnel protection ipsec profile ${i.tunnelProtection}`);
  return L;
}

// near the end of an interface block
export function ifaceCryptoLines(i) {
  return i.cryptoMap ? [` crypto map ${i.cryptoMap}`] : [];
}
