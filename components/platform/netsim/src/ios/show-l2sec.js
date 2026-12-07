// "show" output for DHCP snooping, DAI, IP Source Guard, MST, err-disable recovery
// and storm control. Column layouts follow the usual IOS tables; the text is our own.
import { fmtIPv4 } from '../util/ip.js';
import { shortIf } from '../model.js';
import { vlistStr } from './runconfig.js';
import { bindingsOf, colonMac, causeEnabled, ERR_CAUSES, l2secNow } from '../engine/l2sec.js';
import { mstInstances } from '../engine/mst.js';

const pad = (s, n) => String(s).padEnd(n);
const lpad = (s, n) => String(s).padStart(n);
const isSw = (d) => d.type === 'switch' || d.type === 'l3switch';
const yn = (b) => (b ? 'yes' : 'no');
const vstr = (set) => (set && set.size ? vlistStr(set) : '');

export function showSnooping(d) {
  if (!isSw(d)) return null;
  const s = d.cfg.l2sec;
  const on = !!s?.snooping;
  const L = [`Switch DHCP snooping is ${on ? 'enabled' : 'disabled'}`, 'DHCP snooping is configured on following VLANs:', vstr(s?.snoopVlans) || 'none'];
  const oper = on ? [...(s?.snoopVlans || [])].filter((v) => d.cfg.vlans.has(v)) : [];
  L.push('DHCP snooping is operational on following VLANs:', oper.length ? vlistStr(new Set(oper)) : 'none');
  L.push(`Insertion of option 82 is ${s?.option82 === false ? 'disabled' : 'enabled'}`);
  L.push(`   circuit-id format: vlan-mod-port`, `    remote-id format: MAC`);
  L.push(`Option 82 on untrusted port is not allowed`);
  L.push('Verification of hwaddr field is enabled');
  L.push('Interface                    Trusted     Rate limit (pps)', '------------------------     -------     ----------------');
  for (const i of d.cfg.interfaces.values()) {
    const x = i.l2sec;
    if (!x || (!x.snoopTrust && x.snoopRate == null)) continue;
    L.push(`${pad(i.name, 29)}${pad(yn(x.snoopTrust), 12)}${x.snoopRate ?? 'unlimited'}`);
  }
  return L.join('\n');
}

export function showSnoopBinding(d) {
  if (!isSw(d)) return null;
  const list = bindingsOf(d);
  const L = ['MacAddress          IpAddress        Lease(sec)  Type           VLAN  Interface', '------------------  ---------------  ----------  -------------  ----  --------------------'];
  for (const b of list) L.push(`${pad(colonMac(b.mac), 20)}${pad(fmtIPv4(b.ip), 17)}${pad(b.lease, 12)}${pad(b.type, 15)}${pad(b.vlan, 6)}${b.port}`);
  L.push(`Total number of bindings: ${list.length}`);
  return L.join('\n');
}

export function showDai(d, vlans) {
  if (!isSw(d)) return null;
  const s = d.cfg.l2sec;
  const val = s?.daiValidate || new Set();
  const en = (k) => (val.has(k) ? 'Enabled' : 'Disabled');
  const L = [`Source Mac Validation      : ${en('src-mac')}`, `Destination Mac Validation : ${en('dst-mac')}`, `IP Address Validation      : ${en('ip')}`, ''];
  const list = vlans || [...(s?.daiVlans || [])].sort((a, b) => a - b);
  L.push(' Vlan     Configuration    Operation   ACL Match          Static ACL', ' ----     -------------    ---------   ---------          ----------');
  for (const v of list) {
    const cfg = s?.daiVlans.has(v);
    const f = s?.daiFilters[v];
    L.push(`${lpad(v, 5)}     ${pad(cfg ? 'Enabled' : 'Disabled', 17)}${pad(cfg && d.cfg.vlans.has(v) ? 'Active' : 'Inactive', 12)}${pad(f?.acl ?? '', 19)}${f ? (f.static ? 'Yes' : 'No') : ''}`);
  }
  L.push('', ' Vlan      Forwarded        Dropped     DHCP Drops      ACL Drops', ' ----      ---------        -------     ----------      ---------');
  for (const v of list) {
    const c = d.rt.dai?.[v] || { forwarded: 0, dropped: 0, dhcpDrops: 0, aclDrops: 0 };
    L.push(`${lpad(v, 5)}${lpad(c.forwarded, 15)}${lpad(c.dropped, 15)}${lpad(c.dhcpDrops, 15)}${lpad(c.aclDrops, 15)}`);
  }
  L.push('', ' Vlan   DHCP Permits    ACL Permits', ' ----   ------------    -----------');
  for (const v of list) {
    const c = d.rt.dai?.[v] || { dhcpPermits: 0, aclPermits: 0 };
    L.push(`${lpad(v, 5)}${lpad(c.dhcpPermits, 15)}${lpad(c.aclPermits, 15)}`);
  }
  return L.join('\n');
}

export function showDaiInterfaces(d) {
  if (!isSw(d)) return null;
  const L = [' Interface        Trust State     Rate (pps)', ' ---------------  -----------     ----------'];
  for (const i of d.physicalPorts()) {
    const x = i.l2sec;
    L.push(` ${pad(shortIf(i.name), 17)}${pad(x?.daiTrust ? 'Trusted' : 'Untrusted', 16)}${x?.daiTrust ? 'None' : x?.daiRate ?? 15}`);
  }
  return L.join('\n');
}

export function showVerifySource(d) {
  if (!isSw(d)) return null;
  const L = ['Interface  Filter-type  Filter-mode  IP-address       Mac-address        Vlan', '---------  -----------  -----------  ---------------  -----------------  ----'];
  const binds = bindingsOf(d);
  for (const i of d.physicalPorts()) {
    const mode = i.l2sec?.verifySource;
    if (!mode) continue;
    const mine = binds.filter((b) => b.port === i.name);
    const name = shortIf(i.name);
    if (!mine.length) { L.push(`${pad(name, 11)}${pad(mode, 13)}${pad('active', 13)}${pad('deny-all', 17)}`); continue; }
    for (const b of mine) L.push(`${pad(name, 11)}${pad(mode, 13)}${pad('active', 13)}${pad(fmtIPv4(b.ip), 17)}${pad(mode === 'ip-mac' ? colonMac(b.mac) : '', 19)}${b.vlan}`);
  }
  return L.join('\n');
}

// ---- MST ----
export function mstConfigText(m, label) {
  const byInst = new Map([[0, new Set()]]);
  const mapped = new Set(m.map.keys());
  for (const [v, k] of m.map) { if (!byInst.has(k)) byInst.set(k, new Set()); byInst.get(k).add(v); }
  const rest = new Set();
  for (let v = 1; v <= 4094; v++) if (!mapped.has(v)) rest.add(v);
  byInst.set(0, rest);
  const L = [];
  if (label) L.push(`${label} MST configuration`);
  L.push(`Name      [${m.name}]`, `Revision  ${pad(m.revision, 6)}Instances configured ${byInst.size}`, '', 'Instance  Vlans mapped', '--------  ---------------------------------------------------------------------');
  for (const [k, vs] of [...byInst].sort((a, b) => a[0] - b[0])) L.push(`${pad(k, 10)}${vs.size ? vlistStr(vs) : ''}`);
  L.push('-------------------------------------------------------------------------------');
  return L.join('\n');
}

const bidStr = (b) => b.mac;

export function showMst(d, only) {
  if (!isSw(d)) return null;
  if (d.cfg.stp.mode !== 'mst' || !d.rt.mst) return '% Switch is not in mst mode';
  const insts = mstInstances(d).filter((k) => only == null || k === only);
  if (only != null && !insts.length) return `% MST instance ${only} does not exist`;
  const m = d.cfg.l2sec?.mst;
  const out = [];
  for (const k of insts) {
    const r = d.rt.mst[k];
    if (!r) continue;
    const vs = new Set();
    if (k === 0) { for (let v = 1; v <= 4094; v++) if (!m?.map.has(v)) vs.add(v); } else for (const [v, x] of m.map) if (x === k) vs.add(v);
    const L = [`##### MST${k}    vlans mapped:   ${vlistStr(vs)}`];
    const base = r.bid.prio - k;
    L.push(`Bridge        address ${bidStr(r.bid)}  priority      ${r.bid.prio} (${base} sysid ${k})`);
    if (r.isRoot) L.push(`Root          this switch for ${k === 0 ? 'the CIST' : `MST${k}`}`);
    else {
      L.push(`Root          address ${bidStr(r.root)}  priority      ${r.root.prio} (${r.root.prio - k} sysid ${k})`);
      L.push(`              port    ${pad(shortIf(r.rootPort || ''), 17)}cost          ${k === 0 ? r.extCost : r.cost}`);
      if (k === 0) {
        if (r.isRegionalRoot) L.push('Regional Root this switch');
        else L.push(`Regional Root address ${bidStr(r.regionalRoot)}  priority      ${r.regionalRoot.prio} (${r.regionalRoot.prio} sysid 0)`);
        L.push(`                                    internal cost ${r.intCost}`);
      }
    }
    if (k === 0) L.push('Operational   hello time 2 , forward delay 15, max age 20, txholdcount 6', 'Configured    hello time 2 , forward delay 15, max age 20, max hops    20');
    L.push('', 'Interface        Role Sts Cost      Prio.Nbr Type', '---------------- ---- --- --------- -------- --------------------------------');
    for (const p of d.rt.l2) {
      const st = p.cfg.rt.mst?.[k];
      if (!st) continue;
      L.push(`${pad(shortIf(p.name), 17)}${pad(st.role, 5)}${pad(st.state, 4)}${pad(st.cost, 10)}${pad(`${st.prio}.${st.num}`, 9)}P2p${st.boundary ? ' Bound' : ''}${st.edge ? ' Edge' : ''}`);
    }
    out.push(L.join('\n'));
  }
  return out.join('\n\n');
}

// ---- err-disable recovery ----
export function showErrRecovery(net, d) {
  if (d.isHost) return null;
  const rec = d.cfg.l2sec?.errRecovery;
  const iv = rec?.interval ?? 300;
  const L = ['ErrDisable Reason            Timer Status', '-----------------            --------------'];
  for (const c of ERR_CAUSES) if (c !== 'all') L.push(`${pad(c, 29)}${causeEnabled(d, c) ? 'Enabled' : 'Disabled'}`);
  L.push('', `Timer interval: ${iv} seconds`, '', 'Interfaces that will be enabled at the next timeout:', '');
  L.push('Interface       Errdisable reason       Time left(sec)', '---------       -----------------       --------------');
  const now = l2secNow(net);
  for (const i of d.cfg.interfaces.values()) {
    if (!i.st?.err || !causeEnabled(d, i.st.err)) continue;
    const left = Math.max(0, Math.ceil(iv - (now - (i.st.errAt ?? now)) / 1000));
    L.push(`${pad(shortIf(i.name), 16)}${pad(i.st.err, 24)}${lpad(left, 14)}`);
  }
  return L.join('\n');
}

export function showStorm(d, only) {
  if (!isSw(d)) return null;
  const L = ['Interface  Filter State   Upper        Lower        Current', '---------  -------------  -----------  -----------  ----------'];
  for (const i of d.physicalPorts()) {
    if (only && i.name !== only) continue;
    const b = i.l2sec?.storm?.broadcast;
    if (!b && !only) continue;
    const state = !b ? 'inactive' : i.rt.proto === 'up' ? 'Forwarding' : 'Link Down';
    L.push(`${pad(shortIf(i.name), 11)}${pad(state, 15)}${lpad(b ? `${b.hi}%` : '100.00%', 11)}  ${lpad(b ? `${b.lo ?? b.hi}%` : '100.00%', 11)}  ${lpad('0.00%', 10)}`);
  }
  return L.join('\n');
}
