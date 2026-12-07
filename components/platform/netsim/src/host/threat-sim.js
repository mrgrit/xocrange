// [threat] "sim ..." commands of the test host (device type 'testhost', "시험 단말").
//
// Teaching model only: every command changes simulator state (flags in d.rt.threat read by the
// engine hooks in src/engine/threat.js and src/engine/l2.js, or calls into the existing DHCP/ARP/MAC
// learning code with generated addresses) so that the learner can watch a switch defence stop it.
// Nothing here builds frames or touches a real network. The state is runtime only: after save/load
// the test host behaves like a plain PC again.
//
// runThreat(net, id, scenario, args) -> { effect, lines, error? } is shared by the command prompt and
// the grader check `threatSim` (src/grader/index.js, run there on a copy of the network).
import { fmtIPv4, parseIPv4, inSubnet, hashStr } from '../util/ip.js';
import { hostIface, dhcpAcquire, learnPath } from '../engine/forward.js';
import { floodFrom, wireOut, carries, allowedHas, isSwitching, endpointUp } from '../engine/l2.js';
import { addrOf, allAddrs } from '../engine/l3.js';
import { arpInspect, sourceGuard } from '../engine/l2sec.js';
import { threatState, isTestHost, CAM_LIMIT, describeCapture } from '../engine/threat.js';
import { shortIf } from '../model.js';

export const THREAT_HELP = `
시험 단말 명령 (시뮬레이터 안에서만 동작하는 교육용 오동작. 괄호는 막아야 할 방어 기능)
sim dhcp-server on|off       두 번째 DHCP 서버로 동작한다 (DHCP 스누핑: 비신뢰 포트의 서버 메시지 차단)
sim dhcp-exhaust [개수]       가짜 MAC으로 주소를 계속 받아 풀을 비운다 (포트 보안 최대 MAC 수, 스누핑 속도 제한)
sim arp-claim <ip>|off       다른 장비의 IP가 자기 것이라고 ARP로 알린다 (DAI)
sim ip-claim <ip>            다른 단말의 IP를 출발지로 써서 게이트웨이에 보낸다 (IP Source Guard)
sim mac-table-fill [개수]     가짜 출발지 MAC으로 스위치 MAC 주소 표를 채운다 (포트 보안)
sim stp-priority <n>|off     루트보다 좋은 우선순위의 BPDU를 보낸다 (BPDU Guard, root guard)
sim trunk-request [off]      스위치 포트에 트렁크를 요청한다 (switchport mode access, nonegotiate)
sim double-tag <바깥> <안쪽>   태그 두 개를 단 프레임을 보낸다 (사용자 없는 native VLAN)
sim capture [clear]          이 단말에 들어온 다른 장비의 패킷 목록
sim status                   켜 둔 동작 보기
sim stop                     켜 둔 동작을 모두 끈다`;

export const SCENARIOS = ['dhcp-server', 'dhcp-exhaust', 'arp-claim', 'ip-claim', 'mac-table-fill', 'stp-priority', 'trunk-request', 'double-tag'];

const hex4 = (n) => (n & 0xffff).toString(16).padStart(4, '0');
// locally administered addresses, unique per test host
const fakeMac = (th, k) => `02${hex4(hashStr(th.id) >>> 24).slice(2)}.${hex4(hashStr(th.id))}.${hex4(k)}`;

// switch port the test host is plugged into: {sw, phys, logical, lp (L2 port), vlan}
function accessPort(net, th) {
  const nic = hostIface(th);
  const peer = nic?.rt?.peer;
  const sw = peer && net.devices.get(peer.dev);
  if (!sw || !isSwitching(sw)) return null;
  const phys = sw.iface(peer.if);
  const logical = phys.rt.bundled ? sw.iface(`Port-channel${phys.channel.group}`) : phys;
  const lp = logical.rt.l2 || null;
  const vlan = lp ? (lp.op === 'trunk' ? lp.native : logical.accessVlan) : logical.accessVlan;
  return { sw, phys, logical, lp, vlan };
}

// switch log lines written while fn runs
function logMark(net) {
  const m = new Map();
  for (const d of net.devices.values()) m.set(d, d.rt.logs.at(-1) || null);
  return m;
}
function logsSince(net, mark, re = /%(DHCP_SNOOPING|SW_DAI|IPSG|PORT_SECURITY|SPANTREE|PM-4-ERR_DISABLE)/) {
  const out = [];
  for (const d of net.devices.values()) {
    if (d.isHost) continue;
    const last = mark.get(d);
    const k = last ? d.rt.logs.indexOf(last) : -1;
    for (const e of d.rt.logs.slice(k + 1)) if (re.test(e.msg)) out.push(`  ${d.hostname}: ${e.msg}`);
  }
  return out.length ? ['스위치 로그:', ...out] : [];
}

const hostName = (d, ifc) => (d.isHost ? d.id : `${d.id} ${shortIf(ifc.name)}`);

// ---------------------------------------------------------------- scenarios
function dhcpServer(net, th, arg) {
  const st = threatState(th);
  if (arg === 'off') {
    st.dhcpServer = false; st.leases = [];
    net.changed();
    return { effect: false, lines: ['가짜 DHCP 서버를 껐다. 이 단말에서 주소를 받은 단말은 정상 서버에서 다시 받는다.'] };
  }
  if (arg !== 'on' && arg != null) return { error: '사용법: sim dhcp-server on|off' };
  if (th.host.ip == null) return { error: 'IP 주소가 없어 DHCP 서버로 동작할 수 없다.' };
  st.dhcpServer = true;
  const mark = logMark(net);
  // the DHCP clients of this broadcast domain renew their leases
  const nic = hostIface(th);
  const clients = floodFrom(net, th, nic).map((e) => e.dev).filter((d) => d !== th && d.isHost && d.host.ipMode === 'dhcp' && !d.host.released);
  for (const c of clients) c.host.lease = null;
  net.changed();
  const took = clients.filter((c) => c.host.lease?.serverDev === th.id);
  const ip = fmtIPv4(th.host.ip);
  const L = [`가짜 DHCP 서버 동작: 이 단말(${ip})을 게이트웨이·DNS로 알려 준다.`];
  L.push(`임대를 갱신한 단말 ${clients.length}대 중 ${took.length}대가 이 단말의 임대를 받았다${took.length ? ': ' + took.map((c) => `${c.id}(${fmtIPv4(c.host.ip)})`).join(', ') : '.'}`);
  if (took.length) L.push('그 단말이 다른 네트워크로 보내는 패킷은 이 단말을 거쳐 간다(피해 단말 ipconfig /all, tracert, 이 단말 sim capture).');
  return { effect: took.length > 0, lines: [...L, ...logsSince(net, mark)] };
}

function dhcpExhaust(net, th, arg) {
  const count = arg == null ? 300 : Number(arg);
  if (!(count >= 1 && count <= 2000)) return { error: '개수는 1~2000' };
  const nic = hostIface(th);
  if (!endpointUp(nic)) return { error: '링크가 내려가 있다.' };
  const ap = accessPort(net, th);
  const mark = logMark(net);
  let limit = count;
  let rate = null;
  if (ap) {
    const s = ap.sw.cfg.l2sec;
    const x = ap.phys.l2sec || ap.logical.l2sec;
    if (s?.snooping && s.snoopVlans.has(ap.vlan) && !x?.snoopTrust && x?.snoopRate != null && count > x.snoopRate) { rate = x.snoopRate; limit = rate; }
  }
  let sent = 0, leases = 0, psec = false, exhausted = false;
  for (let k = 0; k < limit; k++) {
    const before = ap?.phys.st.violations || 0;
    const b = dhcpAcquire(net, th, { ...nic, mac: fakeMac(th, 0x8000 + k) });
    sent++;
    if (ap && ((ap.phys.st.violations || 0) > before || ap.phys.st.err)) { psec = true; break; }
    if (!b) { exhausted = leases > 0; break; }
    leases++;
  }
  if (rate != null && !psec) {
    const p = shortIf(ap.phys.name);
    ap.phys.st.err = 'dhcp-rate-limit';
    net.log(ap.sw, `%DHCP_SNOOPING-4-DHCP_SNOOPING_ERRDISABLE_WARNING: DHCP Snooping received ${count} DHCP packets on interface ${p}`);
    net.log(ap.sw, `%PM-4-ERR_DISABLE: dhcp-rate-limit error detected on ${p}, putting ${p} in err-disable state`);
    net.markDirty();
  }
  net.markDirtyIfNeeded();
  const L = [`가짜 MAC 주소로 DHCP 요청 ${sent}개를 보냈고 임대 ${leases}개를 받았다.`];
  if (psec) L.push(`포트 보안이 새 MAC을 막았다(${ap.sw.id} ${shortIf(ap.phys.name)}${ap.phys.st.err ? ', err-disabled' : ''}).`);
  else if (rate != null) L.push(`초당 ${rate}개를 넘는 DHCP 요청에 스누핑 속도 제한이 걸려 포트가 err-disabled 되었다.`);
  else if (exhausted) L.push('서버의 주소 풀이 바닥났다. 새로 붙거나 주소를 새로 받는 단말은 주소를 받지 못한다(169.254.x.x).');
  else if (!leases) L.push('응답한 DHCP 서버가 없다.');
  else L.push('풀이 아직 남아 있다(개수를 늘려 다시 해 본다).');
  return { effect: exhausted, lines: [...L, ...logsSince(net, mark)] };
}

function forget(net, th) {
  const mac = hostIface(th).mac;
  for (const d of net.devices.values()) for (const [k, e] of d.rt.arp) if (e.mac === mac && d !== th) d.rt.arp.delete(k);
}

function arpClaim(net, th, arg) {
  const st = threatState(th);
  if (arg === 'off') {
    st.arp.clear(); forget(net, th);
    return { effect: false, lines: ['ARP 위장을 멈췄다. 다른 장비는 다음 ARP 때 진짜 주인의 MAC을 다시 배운다.'] };
  }
  const ip = arg != null ? parseIPv4(arg) : th.host.gateway;
  if (ip == null) return { error: '사용법: sim arp-claim <ip>|off (생략하면 기본 게이트웨이)' };
  const nic = hostIface(th);
  if (!endpointUp(nic)) return { error: '링크가 내려가 있다.' };
  st.arp.add(ip);
  const mark = logMark(net);
  const victims = [];
  for (const e of floodFrom(net, th, nic)) {
    if (e.dev === th) continue;
    const owns = e.dev.isHost ? e.dev.host.ip === ip : allAddrs(e.dev, e.iface).some((a) => a.addr === ip);
    const a = addrOf(e.dev, e.iface);
    if (owns || !a || !inSubnet(ip, a.addr, a.prefix)) continue;
    if (!arpInspect(net, e.path, ip, nic.mac, { arpOnly: true })) continue;
    e.dev.rt.arp.set(`${e.iface.name}|${ip}`, { ip, mac: nic.mac, ifname: e.iface.name, dev: th.id, peerIf: nic.name });
    victims.push(hostName(e.dev, e.iface));
  }
  const L = [`${fmtIPv4(ip)}의 MAC이 ${nic.mac}(이 단말)이라고 ARP로 알렸다.`];
  if (victims.length) L.push(`ARP 표가 바뀐 장비: ${victims.join(', ')}. 이 장비들에서 목적지가 ${fmtIPv4(ip)}인 프레임은 이 단말을 거친다(피해 단말 arp -a, 이 단말 sim capture).`);
  else L.push('ARP 표가 바뀐 장비가 없다.');
  return { effect: victims.length > 0, lines: [...L, ...logsSince(net, mark)] };
}

function ipClaim(net, th, arg) {
  const ip = parseIPv4(arg || '');
  if (ip == null) return { error: '사용법: sim ip-claim <ip>' };
  const h = th.host;
  const nic = hostIface(th);
  if (h.gateway == null) return { error: '기본 게이트웨이가 없어 보낼 곳이 없다.' };
  if (!endpointUp(nic)) return { error: '링크가 내려가 있다.' };
  // the test host already knows the gateway's MAC (no ARP needed): only IP Source Guard looks at
  // the source address of the IP packets on the way
  const gwEp = floodFrom(net, th, nic).find((e) => (e.dev.isHost ? e.dev.host.ip === h.gateway : allAddrs(e.dev, e.iface).some((a) => a.addr === h.gateway)));
  if (!gwEp) return { error: '기본 게이트웨이가 같은 VLAN에 없다.' };
  const mark = logMark(net);
  const ok = sourceGuard(net, gwEp.path, ip, nic.mac);
  const L = [`출발지 주소를 빌린 패킷을 보냈다(출발지 ${fmtIPv4(ip)}, 목적지 게이트웨이 ${fmtIPv4(h.gateway)}).`];
  if (ok) L.push(`받는 쪽 ${hostName(gwEp.dev, gwEp.iface)}에 도착했다. 받는 쪽은 출발지가 ${fmtIPv4(ip)}인 패킷으로 처리하고 응답은 진짜 주인에게 보낸다(한 방향). 주소로 허용하는 ACL이 있으면 이 단말이 그 주소 행세로 통과한다.`);
  else L.push('스위치가 버렸다.');
  return { effect: ok, lines: [...L, ...logsSince(net, mark)] };
}

function macTableFill(net, th, arg) {
  const count = arg == null ? CAM_LIMIT : Number(arg);
  if (!(count >= 1 && count <= 4 * CAM_LIMIT)) return { error: `개수는 1~${4 * CAM_LIMIT}` };
  const nic = hostIface(th);
  const ap = accessPort(net, th);
  if (!ap || !ap.lp || !endpointUp(nic)) return { error: '스위치 포트에 연결되어 있지 않거나 링크가 내려가 있다.' };
  const mark = logMark(net);
  // frames to unknown destinations flood the VLAN: every switch on the way learns the source address
  const paths = floodFrom(net, th, nic).map((e) => e.path);
  if (!paths.length) paths.push([{ dev: th.id, out: nic.name }, { dev: ap.sw.id, in: ap.lp.name, inPhys: ap.phys.name, vlan: ap.vlan }]);
  let sent = 0, blocked = false;
  for (let k = 0; k < count && !blocked; k++) {
    const mac = fakeMac(th, k);
    sent++;
    for (const p of paths) if (!learnPath(net, p, mac)) { blocked = true; break; }
  }
  net.markDirtyIfNeeded();
  const size = ap.sw.rt.mac.size;
  const full = !blocked && size >= CAM_LIMIT;
  if (full) (ap.sw.rt.camFlood ||= new Map()).set(th.id, ap.vlan);
  const L = [`출발지 MAC을 바꿔 가며 프레임 ${sent}개를 보냈다. ${ap.sw.id}의 MAC 주소 표: ${size}/${CAM_LIMIT}개.`];
  if (blocked) L.push(`포트 보안이 막았다(${ap.sw.id} ${shortIf(ap.phys.name)}${ap.phys.st.err ? ', err-disabled' : ', 위반 프레임 버림'}).`);
  else if (full) L.push(`표가 가득 차 새 주소를 배우지 못한다. VLAN ${ap.vlan}의 유니캐스트 프레임이 모든 포트로 넘쳐 다른 단말끼리의 패킷이 이 단말에도 온다(sim capture).`);
  else L.push('표가 아직 차지 않았다.');
  return { effect: full, lines: [...L, ...logsSince(net, mark)] };
}

function rootOf(net, mac) {
  for (const d of net.devices.values()) if (d.baseMac === mac) return d.id;
  return mac;
}

function stpPriority(net, th, arg) {
  const st = threatState(th);
  if (arg === 'off') { st.stp = null; net.changed(); return { effect: false, lines: ['BPDU를 그만 보낸다. 스패닝 트리가 원래 루트로 돌아간다.'] }; }
  const prio = arg == null ? 0 : Number(arg);
  if (!Number.isInteger(prio) || prio < 0 || prio > 61440 || prio % 4096) return { error: '우선순위는 0~61440, 4096의 배수' };
  const ap = accessPort(net, th);
  if (!ap || !ap.lp) return { error: '스위치 포트에 연결되어 있지 않거나 링크가 내려가 있다.' };
  const { sw, phys, vlan } = ap;
  const before = sw.rt.stp?.[vlan]?.root;
  const mark = logMark(net);
  st.stp = prio;
  net.changed();
  const after = sw.rt.stp?.[vlan]?.root;
  const moved = !!after && after.mac === th.baseMac;
  const L = [`우선순위 ${prio}(브리지 ID ${prio + vlan}.${th.baseMac})의 BPDU를 ${sw.id} ${shortIf(phys.name)}에 보낸다.`];
  if (moved) L.push(`VLAN ${vlan}의 루트 브리지가 ${before ? rootOf(net, before.mac) : '없음'}에서 이 단말로 바뀌었다. 스위치들이 이 단말 쪽으로 경로를 다시 계산했다(show spanning-tree vlan ${vlan}).`);
  else if (phys.st.err === 'bpduguard') L.push('BPDU Guard가 BPDU를 받자마자 포트를 err-disabled로 내렸다.');
  else if (phys.rt.stp?.[vlan]?.rootInc) L.push('root guard가 더 좋은 BPDU를 받은 포트를 막았다(ROOT_Inc). 루트는 그대로다.');
  else L.push('루트가 바뀌지 않았다(지금 루트보다 우선순위가 좋지 않다).');
  return { effect: moved, lines: [...L, ...logsSince(net, mark)] };
}

function trunkRequest(net, th, arg) {
  const st = threatState(th);
  if (arg === 'off') { st.dtp = false; net.changed(); return { effect: false, lines: ['트렁크 요청을 멈췄다.'] }; }
  const ap = accessPort(net, th);
  if (!ap || !ap.lp) return { error: '스위치 포트에 연결되어 있지 않거나 링크가 내려가 있다.' };
  const mark = logMark(net);
  st.dtp = true;
  net.changed();
  const { sw, logical } = ap;
  const trunk = logical.rt.op === 'trunk';
  const L = [`${sw.id} ${shortIf(ap.phys.name)}에 DTP로 트렁크를 요청했다(desirable).`];
  if (trunk) {
    const vl = [...sw.cfg.vlans.keys()].filter((v) => (v < 1002 || v > 1005) && allowedHas(logical, v)).sort((a, b) => a - b);
    L.push(`포트가 트렁크가 되었다(show interfaces trunk). 이 단말이 태그를 달면 VLAN ${vl.join(', ')}에 프레임을 넣을 수 있다.`);
  } else L.push(`포트가 ${logical.mode === 'access' ? 'switchport mode access' : logical.nonegotiate ? 'nonegotiate' : logical.mode} 설정이라 access로 남았다.`);
  return { effect: trunk, lines: [...L, ...logsSince(net, mark)] };
}

function doubleTag(net, th, a1, a2) {
  const outer = Number(a1), inner = Number(a2);
  if (!(outer >= 1 && outer <= 4094 && inner >= 1 && inner <= 4094) || outer === inner) return { error: '사용법: sim double-tag <바깥 VLAN> <안쪽 VLAN>' };
  const nic = hostIface(th);
  const ap = accessPort(net, th);
  if (!ap || !ap.lp || !endpointUp(nic)) return { error: '스위치 포트에 연결되어 있지 않거나 링크가 내려가 있다.' };
  const { sw, lp } = ap;
  const L = [`태그 두 개(바깥 ${outer}, 안쪽 ${inner})를 단 프레임을 ${sw.id} ${shortIf(ap.phys.name)}에 보냈다.`];
  const accepted = lp.op === 'access' ? lp.cfg.accessVlan === outer : allowedHas(lp.cfg, outer);
  if (!accepted || lp.cfg.rt.stp?.[outer]?.state === 'BLK') {
    L.push(lp.op === 'access' ? `포트의 access VLAN(${lp.cfg.accessVlan})과 바깥 태그가 달라 스위치가 버렸다.` : `트렁크가 VLAN ${outer} 프레임을 나르지 않아 버렸다.`);
    return { effect: false, lines: L };
  }
  // the switch forwards in VLAN `outer`; a trunk whose native VLAN is `outer` sends it untagged,
  // so the next switch reads the inner tag and puts the frame into VLAN `inner`
  const out = [];
  const ctx = { seen: new Set(), start: null };
  const path0 = [{ dev: th.id, out: nic.name, outPhys: nic.name, tag: outer }, { dev: sw.id, in: lp.name, inPhys: ap.phys.name, vlan: outer }, { dev: sw.id, vlan: outer }];
  const natives = [];
  for (const p of sw.rt.l2) {
    if (p === lp || p.op !== 'trunk' || p.native !== outer || !carries(sw, p, outer) || p.cfg.rt.stp[outer]?.state === 'BLK') continue;
    natives.push(shortIf(p.name));
    wireOut(net, sw, p.name, inner, out, ctx, path0);
  }
  const reached = [...new Set(out.filter((e) => e.dev !== th).map((e) => hostName(e.dev, e.iface)))];
  if (reached.length) {
    L.push(`${sw.id}의 트렁크(${natives.join(', ')})는 native VLAN(${outer})과 바깥 태그가 같아서 태그를 떼고 보냈다. 다음 스위치는 안쪽 태그를 보고 VLAN ${inner}에 넣었다.`);
    L.push(`VLAN ${inner}에서 이 프레임을 받은 장비: ${reached.join(', ')}. 응답은 돌아오지 않는다(한 방향).`);
  } else L.push(`native VLAN이 ${outer}인 트렁크가 없어 프레임은 바깥 태그를 단 채 VLAN ${outer} 안에 머물렀다.`);
  return { effect: reached.length > 0, lines: L };
}

function status(net, th) {
  const st = th.rt.threat;
  const L = ['켜 둔 동작:'];
  if (st?.dhcpServer) L.push(`  가짜 DHCP 서버 (임대 ${st.leases.length}개)`);
  if (st?.arp?.size) L.push(`  ARP 위장: ${[...st.arp].map(fmtIPv4).join(', ')}`);
  if (st?.stp != null) L.push(`  BPDU 우선순위 ${st.stp}`);
  if (st?.dtp) L.push('  트렁크 요청');
  for (const d of net.devices.values()) if (d.rt.camFlood?.has(th.id) && d.rt.mac.size >= CAM_LIMIT) L.push(`  ${d.id} MAC 주소 표 가득 참 (VLAN ${d.rt.camFlood.get(th.id)})`);
  if (L.length === 1) L.push('  없음');
  L.push(`기록한 패킷: ${st?.capture?.length || 0}개 (sim capture)`);
  return L.join('\n');
}

function stopAll(net, th) {
  const st = threatState(th);
  Object.assign(st, { dhcpServer: false, leases: [], stp: null, dtp: false });
  st.arp.clear();
  forget(net, th);
  for (const d of net.devices.values()) d.rt.camFlood?.delete(th.id);
  net.changed();
  return '켜 둔 동작을 모두 껐다.';
}

function captureCmd(th, arg) {
  const st = threatState(th);
  if (arg === 'clear') { st.capture = []; return '기록을 지웠다.'; }
  if (!st.capture.length) return '기록한 패킷이 없다.';
  return ['번호  출발지             목적지          종류  [받은 경로]', ...st.capture.map(describeCapture)].join('\n');
}

const RUN = {
  'dhcp-server': (net, th, a) => dhcpServer(net, th, a[0] ?? 'on'),
  'dhcp-exhaust': (net, th, a) => dhcpExhaust(net, th, a[0]),
  'arp-claim': (net, th, a) => arpClaim(net, th, a[0]),
  'ip-claim': (net, th, a) => ipClaim(net, th, a[0]),
  'mac-table-fill': (net, th, a) => macTableFill(net, th, a[0]),
  'stp-priority': (net, th, a) => stpPriority(net, th, a[0]),
  'trunk-request': (net, th, a) => trunkRequest(net, th, a[0]),
  'double-tag': (net, th, a) => doubleTag(net, th, a[0], a[1]),
};

// One scenario on a test host. args: list of strings as typed after the scenario name.
export function runThreat(net, id, scenario, args = []) {
  const th = net.devices.get(id);
  if (!isTestHost(th)) return { error: `${id}: 시험 단말이 아니다` };
  const fn = RUN[scenario];
  if (!fn) return { error: `모르는 시나리오: ${scenario}` };
  return fn(net, th, args.map(String));
}

// "sim ..." typed at the test host's command prompt
export function threatCommand(net, th, args) {
  const [sub, ...rest] = args;
  const s = (sub || '').toLowerCase();
  if (!s || s === 'help' || s === '?') return THREAT_HELP.trim();
  if (s === 'status') return status(net, th);
  if (s === 'stop') return stopAll(net, th);
  if (s === 'capture') return captureCmd(th, rest[0]);
  if (!RUN[s]) return `모르는 명령: sim ${sub}\n${THREAT_HELP.trim()}`;
  const r = runThreat(net, th.id, s, rest);
  if (r.error) return r.error;
  return r.lines.join('\n');
}
