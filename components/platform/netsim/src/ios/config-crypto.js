// [ipsec] IPsec / ISAKMP configuration, show and clear commands, securityk9 license.
// registerCrypto(G) adds the commands and returns the prompts of its submodes.
import { HELP } from './help.js';
import { cryptoCfg, newPolicy, newMapEntry, parseTransforms, tsOf, clearSas, clearIke } from '../engine/ipsec.js';
import * as SC from './show-crypto.js';

const C = 'config';
const SH = ['user', 'exec'];
const PRIV = ['exec'];

export const CRYPTO_PROMPTS = {
  isakmp: '(config-isakmp)#',
  'crypto-trans': '(cfg-crypto-trans)#',
  'crypto-map': '(config-crypto-map)#',
  'ipsec-profile': '(ipsec-profile)#',
};

const MORE_HELP = {
  crypto: 'Encryption module',
  isakmp: 'Configure ISAKMP policy',
  ipsec: 'Configure IPSEC policy',
  'transform-set': 'Define transform and settings',
  map: 'Enter a crypto map',
  profile: 'Configure an ipsec policy profile',
  protection: 'Enable tunnel protection',
  peer: 'Allowed Encryption/Decryption peer.',
  pfs: 'Specify pfs settings',
  'security-association': 'Security association duration',
  'ipsec-isakmp': 'IPSEC w/ISAKMP',
  'pre-share': 'Pre-Shared Key',
  encryption: 'Set encryption algorithm for protection suite.',
  hash: 'Set hash algorithm for protection suite.',
  group: 'Set the Diffie-Hellman group.',
  lifetime: 'Set lifetime for ISAKMP security association.',
  sa: 'IPSEC SA table',
  'technology-package': 'Technology Package',
  policy: 'Set policy for an ISAKMP protection suite',
  identity: 'Set the identity which ISAKMP will use',
  keepalive: 'Set a keepalive interval for use with IOS peers',
  match: 'Match values.',
  set: 'Set values for encryption/decryption',
};

const DH = [1, 2, 5, 14, 15, 16, 19, 20, 21, 24];
const PFS = DH.map((g) => `group${g}`);
const words = (t) => String(t || '').trim().split(/\s+/).filter(Boolean);
const ifs = (s) => s.ctx.ifaces.map((n) => s.dev.iface(n)).filter(Boolean);

function setTs(s, target, line, neg) {
  if (neg) { target.ts = []; return; }
  const names = words(line);
  for (const n of names) if (!tsOf(s.dev, n) || n === 'default') return `ERROR: transform set with tag "${n}" does not exist.`;
  target.ts = names.slice(0, 6);
}

function setPfs(target, g, neg) {
  if (neg) { target.pfs = null; return; }
  if (g != null && !PFS.includes(g.toLowerCase())) return { invalidAt: 2 };
  target.pfs = (g || 'group1').toLowerCase();
}

export function registerCrypto(G) {
  for (const [k, v] of Object.entries(MORE_HELP)) if (!(k in HELP)) HELP[k] = v;

  // ---------------- ISAKMP ----------------
  G.add(C, 'crypto isakmp policy <p:1-10000>', (s, a, neg) => {
    const c = cryptoCfg(s.dev);
    if (neg) { delete c.policies[a.p]; return; }
    if (!c.policies[a.p]) c.policies[a.p] = newPolicy();
    s.setMode('isakmp', { policy: a.p });
  });
  const pol = (s) => cryptoCfg(s.dev).policies[s.ctx.policy];
  G.add('isakmp', 'encryption (des|3des|aes [<b:128-256>])', (s, a, neg) => {
    const p = pol(s);
    if (neg) { p.enc = 'des'; p.bits = null; return; }
    if (a.b != null && ![128, 192, 256].includes(a.b)) return { invalidAt: 2 };
    p.enc = a.has('aes') ? 'aes' : a.has('3des') ? '3des' : 'des';
    p.bits = p.enc === 'aes' && a.b && a.b !== 128 ? a.b : null;
  });
  G.add('isakmp', 'hash (md5|sha|sha256|sha384|sha512)', (s, a, neg) => { pol(s).hash = neg ? 'sha' : a.$kw[1]; });
  G.add('isakmp', 'authentication (pre-share|rsa-sig|rsa-encr)', (s, a, neg) => { pol(s).auth = neg ? 'rsa-sig' : a.$kw[1]; });
  G.add('isakmp', 'group <g:1-24>', (s, a, neg) => {
    if (neg) { pol(s).group = 1; return; }
    if (!DH.includes(a.g)) return { invalidAt: 1 };
    pol(s).group = a.g;
  });
  G.add('isakmp', 'lifetime <t:60-86400>', (s, a, neg) => { pol(s).lifetime = neg ? 86400 : a.t; });
  G.add('isakmp', ['encryption', 'hash', 'authentication', 'group', 'lifetime'], (s, a, neg) => {
    if (!neg) return;
    const p = pol(s), d = newPolicy();
    const k = { encryption: ['enc', 'bits'], hash: ['hash'], authentication: ['auth'], group: ['group'], lifetime: ['lifetime'] }[a.$kw[0]];
    for (const f of k) p[f] = d[f];
  }, { noOnly: true });

  const keyCmd = (s, a, neg) => {
    const c = cryptoCfg(s.dev);
    const mask = a.m ?? 0xffffffff;
    c.keys = c.keys.filter((k) => !(k.addr === a.a && (k.mask ?? 0xffffffff) === mask));
    if (!neg) c.keys.push({ key: a.k, addr: a.a, mask: a.m ?? null });
  };
  G.add(C, 'crypto isakmp key <k:WORD> address <a:A.B.C.D> [<m:A.B.C.D>] [no-xauth]', keyCmd);
  G.add(C, 'crypto isakmp key <enc:0-6> <k:WORD> address <a:A.B.C.D> [<m:A.B.C.D>] [no-xauth]', (s, a, neg) => (a.enc === 0 ? keyCmd(s, a, neg) : '% Invalid encrypted keystring'));
  G.add(C, 'crypto isakmp (enable|identity address|keepalive <x:LINE>|nat keepalive <y:LINE>)', () => {});

  // ---------------- IPsec transform sets / profiles ----------------
  G.add(C, 'crypto ipsec transform-set <n:WORD> <t:LINE>', (s, a, neg) => {
    const c = cryptoCfg(s.dev);
    if (neg) { delete c.transformSets[a.n]; return; }
    const r = parseTransforms(words(a.t));
    if (r.error != null) return { invalidAt: 4 + r.error };
    const old = c.transformSets[a.n];
    c.transformSets[a.n] = { transforms: r.transforms, mode: old?.mode || 'tunnel' };
    s.setMode('crypto-trans', { ts: a.n });
  });
  G.add(C, 'crypto ipsec transform-set <n:WORD>', (s, a, neg) => { if (neg) delete cryptoCfg(s.dev).transformSets[a.n]; }, { noOnly: true });
  G.add('crypto-trans', 'mode (tunnel|transport) [require]', (s, a, neg) => {
    const t = cryptoCfg(s.dev).transformSets[s.ctx.ts];
    t.mode = neg ? 'tunnel' : a.$kw[1];
  });
  G.add(C, 'crypto ipsec security-association lifetime (seconds <sec:120-86400>|kilobytes <kb:2560-4294967295>)', () => {});
  G.add(C, 'crypto ipsec profile <n:WORD>', (s, a, neg) => {
    const c = cryptoCfg(s.dev);
    if (neg) { delete c.profiles[a.n]; return; }
    if (!c.profiles[a.n]) c.profiles[a.n] = { ts: [], pfs: null, life: null, desc: null };
    s.setMode('ipsec-profile', { profile: a.n });
  });
  const prof = (s) => cryptoCfg(s.dev).profiles[s.ctx.profile];
  G.add('ipsec-profile', 'set transform-set <l:LINE>', (s, a, neg) => setTs(s, prof(s), a.l, neg));
  G.add('ipsec-profile', 'set transform-set', (s, a, neg) => { if (neg) prof(s).ts = []; }, { noOnly: true });
  G.add('ipsec-profile', 'set pfs [<g:WORD>]', (s, a, neg) => setPfs(prof(s), a.g, neg));
  G.add('ipsec-profile', 'set security-association lifetime seconds <t:120-86400>', (s, a, neg) => { prof(s).life = neg ? null : a.t; });
  G.add('ipsec-profile', 'description <t:LINE>', (s, a, neg) => { prof(s).desc = neg ? null : a.t; });

  // ---------------- crypto map ----------------
  G.add(C, 'crypto map <n:WORD> <seq:1-65535> [ipsec-isakmp]', (s, a, neg) => {
    const c = cryptoCfg(s.dev);
    if (neg) {
      if (c.maps[a.n]) delete c.maps[a.n].entries[a.seq];
      if (c.maps[a.n] && !Object.keys(c.maps[a.n].entries).length) delete c.maps[a.n];
      return;
    }
    const m = (c.maps[a.n] ||= { entries: {}, localIf: null });
    const fresh = !m.entries[a.seq];
    if (fresh) m.entries[a.seq] = newMapEntry(a.n, a.seq);
    s.setMode('crypto-map', { map: a.n, seq: a.seq });
    if (fresh) return '% NOTE: This new crypto map will remain disabled until a peer\n        and a valid access list have been configured.';
  });
  G.add(C, 'crypto map <n:WORD>', (s, a, neg) => { if (neg) delete cryptoCfg(s.dev).maps[a.n]; }, { noOnly: true });
  G.add(C, 'crypto map <n:WORD> local-address <if:INTF>', (s, a, neg) => {
    const m = (cryptoCfg(s.dev).maps[a.n] ||= { entries: {}, localIf: null });
    m.localIf = neg ? null : a.if;
  });
  const ent = (s) => cryptoCfg(s.dev).maps[s.ctx.map].entries[s.ctx.seq];
  const CM = 'crypto-map';
  G.add(CM, 'set peer <ip:A.B.C.D> [default]', (s, a, neg) => {
    const e = ent(s);
    e.peers = e.peers.filter((x) => x !== a.ip);
    if (neg) return;
    if (a.has('default')) e.peers.unshift(a.ip);
    else e.peers.push(a.ip);
  });
  G.add(CM, 'set peer', (s, a, neg) => { if (neg) ent(s).peers = []; }, { noOnly: true });
  G.add(CM, 'set transform-set <l:LINE>', (s, a, neg) => setTs(s, ent(s), a.l, neg));
  G.add(CM, 'set transform-set', (s, a, neg) => { if (neg) ent(s).ts = []; }, { noOnly: true });
  G.add(CM, 'match address <acl:WORD>', (s, a, neg) => { ent(s).acl = neg ? null : a.acl; });
  G.add(CM, 'match address', (s, a, neg) => { if (neg) ent(s).acl = null; }, { noOnly: true });
  G.add(CM, 'set pfs [<g:WORD>]', (s, a, neg) => setPfs(ent(s), a.g, neg));
  G.add(CM, 'set security-association lifetime (seconds <t:120-86400>|kilobytes <k:2560-4294967295>)', (s, a, neg) => {
    if (a.t != null || neg) ent(s).life = neg ? null : a.t;
  });
  G.add(CM, 'description <t:LINE>', (s, a, neg) => { ent(s).desc = neg ? null : a.t; });

  // ---------------- interface ----------------
  G.add('if', 'crypto map <n:WORD>', (s, a, neg) => {
    for (const i of ifs(s)) {
      if (i.kind === 'tunnel' || i.switchport) return { invalidAt: 0 };
      i.cryptoMap = neg ? null : a.n;
    }
    if (!neg && !s.dev.rt.isakmpOn) { s.dev.rt.isakmpOn = true; s.net.log(s.dev, '%CRYPTO-6-ISAKMP_ON_OFF: ISAKMP is ON'); }
  });
  G.add('if', 'crypto map', (s, a, neg) => { if (neg) for (const i of ifs(s)) i.cryptoMap = null; }, { noOnly: true });
  G.add('if', 'tunnel mode (gre ip|ipsec ipv4)', (s, a, neg) => {
    for (const i of ifs(s)) {
      if (i.kind !== 'tunnel') return { invalidAt: 0 };
      i.tunnelMode = neg || a.has('gre') ? null : 'ipsec';
    }
  });
  G.add('if', 'tunnel protection ipsec profile <n:WORD> [shared]', (s, a, neg) => {
    for (const i of ifs(s)) {
      if (i.kind !== 'tunnel') return { invalidAt: 0 };
      i.tunnelProtection = neg ? null : a.n;
    }
  });
  G.add('if', 'tunnel protection ipsec profile', (s, a, neg) => { if (neg) for (const i of ifs(s)) i.tunnelProtection = null; }, { noOnly: true });

  // ---------------- license ----------------
  G.add(C, 'license boot module <m:WORD> technology-package <p:WORD>', (s, a, neg) => {
    const pk = a.p.toLowerCase();
    if (!['securityk9', 'datak9', 'uck9'].includes(pk)) return { invalidAt: 5 };
    const lic = (s.dev.cfg.license ||= { module: a.m, packages: [] });
    lic.module = a.m;
    lic.packages = lic.packages.filter((x) => x !== pk);
    if (!neg) lic.packages.push(pk);
    if (!neg) return "% use 'write' command to make license boot config take effect on next boot";
  });

  // ---------------- show / clear ----------------
  const sh = (pat, fn) => G.add(SH, `show ${pat}`, (s, a) => fn(s, a) ?? '% Invalid input detected');
  sh('crypto isakmp sa [detail]', (s) => SC.showIsakmpSa(s.dev));
  sh('crypto isakmp policy', (s) => SC.showIsakmpPolicy(s.dev));
  sh('crypto isakmp key', (s) => SC.showIsakmpKey(s.dev));
  sh('crypto ipsec sa [(peer <p:A.B.C.D>|interface <if:INTF>|detail)]', (s, a) => SC.showIpsecSa(s.net, s.dev, { peer: a.p ?? null, iface: a.if ?? null }));
  sh('crypto ipsec transform-set [tag <n:WORD>]', (s, a) => SC.showTransformSets(s.dev, a.n));
  sh('crypto ipsec profile [<n:WORD>]', (s, a) => SC.showProfiles(s.dev, a.n));
  sh('crypto map [(tag <n:WORD>|interface <if:INTF>)]', (s, a) => SC.showCryptoMap(s.dev, a.n, a.if));
  sh('crypto session [(detail|brief)]', (s) => SC.showCryptoSession(s.dev));
  sh('license [(all|detail|feature|udi)]', (s, a) => SC.showLicense(s.dev, a.has('feature')));
  G.add(PRIV, 'clear crypto isakmp [<c:1-32766>]', (s, a) => { clearIke(s.net, s.dev, a.c ?? null); });
  G.add(PRIV, 'clear crypto sa [peer <p:A.B.C.D>]', (s, a) => { clearSas(s.net, s.dev, a.p ?? null); });
  G.add(PRIV, 'clear crypto session [remote <p:A.B.C.D>]', (s, a) => {
    clearSas(s.net, s.dev, a.p ?? null);
    for (const ike of [...(s.dev.rt.ipsec?.ike || [])]) if (a.p == null || ike.peer === a.p) clearIke(s.net, s.dev, ike.connId);
  });

  return CRYPTO_PROMPTS;
}

// "show version": securityk9 technology package table
export function versionWithLicense(d, text) {
  if (d.type !== 'router') return text;
  return text.replace(/^Configuration register is /m, (m) => `${SC.licenseTable(d)}\n\n${m}`);
}

