// [ipsec] show output for ISAKMP / IPsec, crypto maps and the license table.
import { fmtIPv4 } from '../util/ip.js';
import { fmtAclEntry, getAcl } from '../engine/acl.js';
import { mapEntries, entryReady, mapLocal, proxyOf, sameProxy, policyList, tsOf, SA_LIFETIME, SA_KB, DEFAULT_TS } from '../engine/ipsec.js';
import { tunnelSrc, tunnelMode } from '../engine/tunnel.js';

const ip = (v) => (v == null ? '0.0.0.0' : fmtIPv4(v));
const pad = (s, n) => String(s ?? '').padEnd(n);
const lpad = (s, n) => String(s ?? '').padStart(n);
const hex = (n) => `0x${(n >>> 0).toString(16).toUpperCase()}(${n >>> 0})`;

export function showIsakmpSa(d) {
  const L = ['IPv4 Crypto ISAKMP SA', 'dst             src             state          conn-id status'];
  for (const x of d.rt.ipsec?.ike || []) {
    const status = x.ok ? 'ACTIVE' : x.state === 'MM_NO_STATE' ? 'ACTIVE (deleted)' : 'ACTIVE';
    L.push(`${pad(ip(x.dst), 16)}${pad(ip(x.src), 16)}${pad(x.state, 15)}${lpad(x.connId, 7)} ${status}`);
  }
  L.push('', 'IPv6 Crypto ISAKMP SA', '');
  return L.join('\n');
}

const ENC = { des: 'DES - Data Encryption Standard (56 bit keys).', '3des': 'Three key triple DES' };
const HASH = { md5: 'Message Digest 5', sha: 'Secure Hash Standard', sha256: 'Secure Hash Standard 2 (256 bit)', sha384: 'Secure Hash Standard 2 (384 bit)', sha512: 'Secure Hash Standard 2 (512 bit)' };
const AUTH = { 'pre-share': 'Pre-Shared Key', 'rsa-sig': 'Rivest-Shamir-Adleman Signature', 'rsa-encr': 'Rivest-Shamir-Adleman Encryption' };
const GROUP = { 1: '768 bit', 2: '1024 bit', 5: '1536 bit', 14: '2048 bit', 15: '3072 bit', 16: '4096 bit', 19: '256 bit ecp', 20: '384 bit ecp', 21: '521 bit ecp', 24: '2048 bit, 256 bit subgroup' };

function suite(p) {
  const enc = p.enc === 'aes' ? `AES - Advanced Encryption Standard (${p.bits || 128} bit keys).` : ENC[p.enc];
  return [
    `\tencryption algorithm:\t${enc}`,
    `\thash algorithm:\t\t${HASH[p.hash]}`,
    `\tauthentication method:\t${AUTH[p.auth]}`,
    `\tDiffie-Hellman group:\t#${p.group} (${GROUP[p.group]})`,
    `\tlifetime:\t\t${p.lifetime} seconds, no volume limit`,
  ];
}

export function showIsakmpPolicy(d) {
  const L = ['', 'Global IKE policy'];
  for (const p of policyList(d)) L.push(`Protection suite of priority ${p.prio}`, ...suite(p));
  L.push('Default protection suite', ...suite({ enc: 'des', hash: 'sha', auth: 'rsa-sig', group: 1, lifetime: 86400 }));
  return L.join('\n');
}

export function showIsakmpKey(d) {
  const L = ['Keyring      Hostname/Address                            Preshared Key', ''];
  for (const k of d.cfg.crypto?.keys || []) L.push(`${pad('default', 13)}${pad(ip(k.addr) + (k.mask != null && k.mask !== 0xffffffff ? ` [${ip(k.mask)}]` : ''), 44)}${k.key}`);
  return L.join('\n');
}

const tsText = (t) => `{ ${t.transforms.join(' ')}  }`;

export function showTransformSets(d, name) {
  const L = [];
  for (const [n, t] of Object.entries(d.cfg.crypto?.transformSets || {})) {
    if (name && n !== name) continue;
    L.push(`Transform set ${n}: ${tsText(t)} `, `   will negotiate = { ${t.mode === 'transport' ? 'Transport' : 'Tunnel'},  },`, '   ');
  }
  if (!name) L.push(`Transform set #$!default_transform_set_1: ${tsText(DEFAULT_TS)} `, '   will negotiate = { Transport,  },', '   ');
  return L.join('\n');
}

export function showProfiles(d, name) {
  const L = [];
  for (const [n, p] of Object.entries(d.cfg.crypto?.profiles || {})) {
    if (name && n !== name) continue;
    L.push(`IPSEC profile ${n}`);
    L.push(`\tSecurity association lifetime: ${SA_KB} kilobytes/${p.life ?? SA_LIFETIME} seconds`);
    L.push('\tResponder-Only (Y/N): N');
    L.push(`\tPFS (Y/N): ${p.pfs ? 'Y' : 'N'}`);
    L.push('\tMixed-mode : Disabled');
    L.push('\tTransform sets={ ');
    for (const t of (p.ts.length ? p.ts : ['default']).map((x) => tsOf(d, x)).filter(Boolean)) L.push(`\t\t${t.name === 'default' ? '#$!default_transform_set_1' : t.name}:  ${tsText(t)} , `);
    L.push('\t}', '');
  }
  return L.join('\n');
}

function aclLines(d, name) {
  const acl = getAcl(d, name);
  if (!acl) return [`\tExtended IP access list ${name} (does not exist)`];
  return [`\t${acl.type === 'standard' ? 'Standard' : 'Extended'} IP access list ${name}`, ...acl.entries.filter((e) => e.remark == null).map((e) => `\t    access-list ${name} ${fmtAclEntry(acl.type, e)}`)];
}

export function showCryptoMap(d, tag, ifname) {
  const L = [];
  const used = (n) => [...d.cfg.interfaces.values()].filter((i) => i.cryptoMap === n).map((i) => i.name);
  for (const n of Object.keys(d.cfg.crypto?.maps || {})) {
    if (tag && n !== tag) continue;
    if (ifname && d.iface(ifname)?.cryptoMap !== n) continue;
    for (const e of mapEntries(d, n)) {
      L.push(`Crypto Map IPv4 "${n}" ${e.seq} ipsec-isakmp`);
      if (e.desc) L.push(`\tDescription: ${e.desc}`);
      for (const p of e.peers) L.push(`\tPeer = ${ip(p)}`);
      if (e.acl != null) L.push(...aclLines(d, e.acl));
      else L.push('\tNo matching address list set.');
      const cur = (d.rt.ipsec?.sas || []).find((s) => s.tag === n && s.seq === e.seq);
      if (cur || e.peers.length) L.push(`\tCurrent peer: ${ip(cur ? cur.peer : e.peers[0])}`);
      L.push(`\tSecurity association lifetime: ${SA_KB} kilobytes/${e.life ?? SA_LIFETIME} seconds`);
      L.push('\tResponder-Only (Y/N): N');
      L.push(`\tPFS (Y/N): ${e.pfs ? 'Y' : 'N'}`);
      if (e.pfs) L.push(`\tDH group:  ${e.pfs}`);
      L.push('\tMixed-mode : Disabled');
      L.push('\tTransform sets={ ');
      for (const t of e.ts.map((x) => tsOf(d, x)).filter(Boolean)) L.push(`\t\t${t.name}:  ${tsText(t)} , `);
      L.push('\t}');
      const u = used(n);
      if (u.length) L.push(`\tInterfaces using crypto map ${n}:`, ...u.map((x) => `\t\t${x}`));
      L.push('');
    }
  }
  for (const t of d.cfg.interfaces.values()) {
    if (t.kind !== 'tunnel' || !t.tunnelProtection || tag || (ifname && ifname !== t.name)) continue;
    const p = d.cfg.crypto?.profiles?.[t.tunnelProtection];
    L.push(`Crypto Map IPv4 "${t.name}-head-0" 65536 ipsec-isakmp`, `\tProfile name: ${t.tunnelProtection}`);
    L.push(`\tSecurity association lifetime: ${SA_KB} kilobytes/${p?.life ?? SA_LIFETIME} seconds`, '\tResponder-Only (Y/N): N', `\tPFS (Y/N): ${p?.pfs ? 'Y' : 'N'}`, '\tMixed-mode : Disabled', '\tTransform sets={ ');
    for (const x of (p?.ts?.length ? p.ts : ['default']).map((y) => tsOf(d, y)).filter(Boolean)) L.push(`\t\t${x.name === 'default' ? '#$!default_transform_set_1' : x.name}:  ${tsText(x)} , `);
    L.push('\t}', '');
    const peer = t.tunnel?.destination;
    L.push(`Crypto Map IPv4 "${t.name}-head-0" 65537 ipsec-isakmp`, '\tMap is a PROFILE INSTANCE.', `\tPeer = ${ip(peer)}`, '\tExtended IP access list ', tunnelMode(t) === 'ipsec' ? '\t    access-list  permit ip any any' : `\t    access-list  permit gre host ${ip(tunnelSrc(d, t.tunnel))} host ${ip(peer)}`, `\tCurrent peer: ${ip(peer)}`, `\tInterfaces using crypto map ${t.name}-head-0:`, `\t\t${t.name}`, '');
  }
  return L.join('\n');
}

const maskOfWc = (wc) => ip((~wc) >>> 0);
const ident = (sp, proto) => `(${ip(sp.ip)}/${maskOfWc(sp.wc)}/${proto}/0)`;
const ivSize = (sa) => (sa.transforms.some((t) => t.startsWith('esp-aes') || t.startsWith('esp-gcm')) ? 16 : 8);

function saBlock(sa, tag) {
  const tr = sa.transforms.join(' ');
  const mode = sa.mode === 'transport' ? 'Transport' : 'Tunnel';
  const one = (spi, conn, flow) => [
    `      spi: ${hex(spi)}`,
    `        transform: ${tr} ,`,
    `        in use settings ={${mode}, }`,
    `        conn id: ${conn}, flow_id: SW:${flow}, sibling_flags 80000040, crypto map: ${tag}`,
    `        sa timing: remaining key lifetime (k/sec): (${SA_KB}/${sa.life})`,
    `        IV size: ${ivSize(sa)} bytes`,
    '        replay detection support: Y',
    '        Status: ACTIVE(ACTIVE)',
    '',
  ];
  return {
    spi: sa.outSpi,
    inbound: one(sa.inSpi, sa.connIn, sa.connIn - 2000),
    outbound: one(sa.outSpi, sa.connOut, sa.connOut - 2000),
  };
}

function identBlock(o) {
  const sa = o.sa;
  const enc = sa ? sa.encaps : 0, dec = sa ? sa.decaps : 0;
  const auth = sa ? sa.transforms.some((t) => /hmac/.test(t)) : true;
  const b = sa ? saBlock(sa, o.tag) : null;
  const L = [
    '',
    '   protected vrf: (none)',
    `   local  ident (addr/mask/prot/port): ${ident(o.lid, o.proto)}`,
    `   remote ident (addr/mask/prot/port): ${ident(o.rid, o.proto)}`,
    `   current_peer ${ip(o.peer)} port 500`,
    `     PERMIT, flags={origin_is_acl,}`,
    `    #pkts encaps: ${enc}, #pkts encrypt: ${enc}, #pkts digest: ${auth ? enc : 0}`,
    `    #pkts decaps: ${dec}, #pkts decrypt: ${dec}, #pkts verify: ${auth ? dec : 0}`,
    '    #pkts compressed: 0, #pkts decompressed: 0',
    '    #pkts not compressed: 0, #pkts compr. failed: 0',
    '    #pkts not decompressed: 0, #pkts decompress failed: 0',
    `    #send errors ${(sa ? sa.sendErr : o.sendErr) || 0}, #recv errors ${sa ? sa.recvErr : 0}`,
    '',
    `     local crypto endpt.: ${ip(o.local)}, remote crypto endpt.: ${ip(o.peer)}`,
    `     plaintext mtu 1438, path mtu 1500, ip mtu 1500, ip mtu idb ${o.mtuIdb}`,
    `     current outbound spi: ${sa ? hex(sa.outSpi) : '0x0(0)'}`,
    `     PFS (Y/N): ${sa?.pfs ? 'Y' : 'N'}, DH group: ${sa?.pfs || 'none'}`,
    '',
    '     inbound esp sas:',
    ...(b ? b.inbound : []),
    '',
    '     inbound ah sas:',
    '',
    '     inbound pcp sas:',
    '',
    '     outbound esp sas:',
    ...(b ? b.outbound : []),
    '',
    '     outbound ah sas:',
    '',
    '     outbound pcp sas:',
  ];
  return L;
}

export function showIpsecSa(net, d, f = {}) {
  const L = [];
  const sas = d.rt.ipsec?.sas || [];
  const errs = d.rt.ipsec?.errs || {};
  for (const i of d.cfg.interfaces.values()) {
    if (f.iface && i.name !== f.iface) continue;
    const rows = [];
    if (i.cryptoMap && d.cfg.crypto?.maps?.[i.cryptoMap]) {
      const tag = i.cryptoMap;
      const local = mapLocal(d, i);
      const mine = sas.filter((s) => s.kind === 'map' && s.iface === i.name && s.tag === tag);
      const seen = new Set();
      for (const e of mapEntries(d, tag)) {
        if (!entryReady(d, e)) continue;
        for (const ace of getAcl(d, e.acl).entries) {
          if (ace.remark != null || ace.action !== 'permit') continue;
          const prox = proxyOf(ace);
          const sa = mine.find((s) => s.seq === e.seq && sameProxy(s, prox));
          if (sa) seen.add(sa);
          const ek = `${i.name}|${tag}|${e.seq}|${JSON.stringify([prox.lid, prox.rid, prox.proto])}`;
          rows.push({ sa, lid: prox.lid, rid: prox.rid, proto: prox.proto, peer: sa ? sa.peer : e.peers[0], local: sa ? sa.local : local, sendErr: errs[ek] || 0 });
        }
      }
      for (const sa of mine) if (!seen.has(sa)) rows.push({ sa, lid: sa.lid, rid: sa.rid, proto: sa.proto, peer: sa.peer, local: sa.local });
      if (!rows.length) continue;
      L.push(`interface: ${i.name}`, `    Crypto map tag: ${tag}, local addr ${ip(local)}`);
      for (const r of rows) {
        if (f.peer != null && r.peer !== f.peer) continue;
        L.push(...identBlock({ ...r, tag, ifname: i.name, mtuIdb: i.name }));
      }
      L.push('');
    } else if (i.kind === 'tunnel' && i.tunnelProtection) {
      const tag = `${i.name}-head-0`;
      const local = tunnelSrc(d, i.tunnel);
      const peer = i.tunnel?.destination;
      if (f.peer != null && peer !== f.peer) continue;
      const sa = sas.find((s) => s.kind === 'tunnel' && s.iface === i.name);
      const vti = tunnelMode(i) === 'ipsec';
      const host = (v) => ({ ip: v ?? 0, wc: 0 });
      const any = { ip: 0, wc: 0xffffffff };
      const under = i.tunnel?.source && d.iface(i.tunnel.source) ? i.tunnel.source : i.name;
      L.push(`interface: ${i.name}`, `    Crypto map tag: ${tag}, local addr ${ip(local)}`);
      L.push(...identBlock({ sa, lid: vti ? any : host(local), rid: vti ? any : host(peer), proto: vti ? 0 : 47, peer, local, tag, ifname: i.name, mtuIdb: under }));
      L.push('');
    }
  }
  return L.join('\n');
}

export function showCryptoSession(d) {
  const L = ['Crypto session current status', ''];
  const ike = d.rt.ipsec?.ike || [];
  const sas = d.rt.ipsec?.sas || [];
  const add = (ifname, local, peer, flows, origin) => {
    const k = ike.find((x) => x.ok && ((x.local === local && x.peer === peer)));
    const n = sas.filter((s) => s.iface === ifname && s.peer === peer).length;
    const st = k && n ? 'UP-ACTIVE' : k ? 'UP-IDLE' : n ? 'UP-NO-IKE' : 'DOWN';
    L.push(`Interface: ${ifname}`, `Session status: ${st}     `, `Peer: ${ip(peer)} port 500 `);
    if (k) L.push(`  IKEv1 SA: local ${ip(local)}/500 remote ${ip(peer)}/500 Active `);
    for (const f of flows) L.push(`  IPSEC FLOW: ${f} `, `        Active SAs: ${n * 2}, origin: ${origin}`);
    L.push('');
  };
  for (const i of d.cfg.interfaces.values()) {
    if (i.cryptoMap && d.cfg.crypto?.maps?.[i.cryptoMap]) {
      const local = mapLocal(d, i);
      for (const e of mapEntries(d, i.cryptoMap)) {
        if (!entryReady(d, e)) continue;
        const flows = getAcl(d, e.acl).entries.filter((x) => x.remark == null && x.action === 'permit').map((x) => {
          const p = proxyOf(x);
          return `permit ${x.proto} ${ip(p.lid.ip)}/${maskOfWc(p.lid.wc)} ${ip(p.rid.ip)}/${maskOfWc(p.rid.wc)}`;
        });
        const peer = (sas.find((s) => s.iface === i.name && s.seq === e.seq) || {}).peer ?? e.peers[0];
        add(i.name, local, peer, flows, 'crypto map');
      }
    } else if (i.kind === 'tunnel' && i.tunnelProtection) {
      const local = tunnelSrc(d, i.tunnel), peer = i.tunnel?.destination;
      add(i.name, local, peer, [tunnelMode(i) === 'ipsec' ? 'permit ip 0.0.0.0/0.0.0.0 0.0.0.0/0.0.0.0' : `permit 47 host ${ip(local)} host ${ip(peer)}`], 'crypto map');
    }
  }
  return L.join('\n');
}

// ---------------- license ----------------
const hasPkg = (d, p) => !!d.cfg.license?.packages?.includes(p);

export function licenseTable(d) {
  const mod = d.cfg.license?.module || 'c2900';
  const row = (tech, pkg, on, perm) => `${pad(tech, 14)}${pad(on ? pkg : 'None', 14)}${pad(on ? (perm ? 'Permanent' : 'EvalRightToUse') : 'None', 15)}${on ? pkg : 'None'}`;
  return [
    `Technology Package License Information for Module:'${mod}'`,
    '',
    '-----------------------------------------------------------------',
    'Technology    Technology-package           Technology-package',
    '              Current       Type           Next reboot',
    '------------------------------------------------------------------',
    row('ipbase', 'ipbasek9', true, true),
    row('security', 'securityk9', hasPkg(d, 'securityk9')),
    row('uc', 'uck9', hasPkg(d, 'uck9')),
    row('data', 'datak9', hasPkg(d, 'datak9')),
  ].join('\n');
}

export function showLicense(d, featureOnly) {
  if (d.type !== 'router') return null;
  const feats = [['ipbasek9', true, true], ['securityk9', hasPkg(d, 'securityk9')], ['uck9', hasPkg(d, 'uck9')], ['datak9', hasPkg(d, 'datak9')]];
  if (featureOnly) {
    const L = ['Feature name             Enforcement  Evaluation  Subscription   Enabled  RightToUse'];
    for (const [f, on, perm] of feats) L.push(`${pad(f, 25)}${pad('yes', 13)}${pad(perm ? 'no' : 'yes', 12)}${pad('no', 15)}${pad(on ? 'yes' : 'no', 9)}${perm ? 'no' : 'yes'}`);
    return L.join('\n');
  }
  const L = [];
  feats.forEach(([f, on, perm], k) => {
    L.push(`Index ${k + 1} Feature: ${f}`);
    if (perm) L.push('        Period left: Life time', '        License Type: Permanent', '        License State: Active, In Use');
    else if (on) L.push('        Period left: 8  weeks 4  days', '        Period Used: 0  minute  0  second', '        License Type: EvalRightToUse', '        License State: Active, In Use');
    else L.push('        Period left: Not Activated', '        Period Used: 0  minute  0  second', '        License Type: EvalRightToUse', '        License State: Not in Use, EULA not accepted');
    L.push('        License Count: Non-Counted', `        License Priority: ${perm ? 'Medium' : on ? 'Low' : 'None'}`);
  });
  return L.join('\n');
}
