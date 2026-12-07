// Settings windows of the wireless devices (wireless router, AP, WLC, lightweight AP),
// the wireless tab of PCs/laptops, and the dashed association lines on the canvas.
import { h, s, TYPE_LABEL } from './dom.js';
import { parseIPv4, fmtIPv4, prefixToMask } from '../../src/util/ip.js';
import { addrOf } from '../../src/engine/l3.js';
import { configureWireless, setHostNic, cidr, SECURITY, SECURITY_LABEL, WNIC } from '../../src/wireless/config.js';
import { assocOf, joinOf, failOf, clientsOf, joinedAps, scan, hasWireless, wlcMgmt } from '../../src/engine/wireless.js';

export const WIFI_TYPES = ['laptop', 'wrouter', 'ap', 'wlc', 'lap'];
Object.assign(TYPE_LABEL, { laptop: '노트북', wrouter: '무선 공유기', ap: 'AP', wlc: 'WLC', lap: '경량 AP' });
export { hasWireless };

const FAIL = {
  noprofile: '무선 설정이 없습니다', wired: '유선 포트를 쓰는 중입니다', nossid: '수신 거리 안에 이 SSID가 없습니다', security: '보안 방식이 다릅니다',
  psk: '암호(PSK)가 다릅니다', macfilter: 'MAC 필터에 막혔습니다', reject: 'RADIUS 서버가 인증을 거부했습니다', radius: 'RADIUS 서버 응답이 없습니다(주소·공유 비밀·경로 확인)',
  noip: 'IP 주소가 없습니다', nocontroller: '컨트롤러 주소를 찾지 못했습니다(DHCP 옵션 43, 같은 서브넷, 수동 지정)', unreachable: '컨트롤러에 CAPWAP(UDP 5246/5247)로 닿지 않습니다',
};
const VIA = { dhcp: 'DHCP 옵션 43', broadcast: '서브넷 브로드캐스트', static: '수동 지정' };

// ---------- small form helpers ----------
const maskOf = (p) => fmtIPv4(prefixToMask(p));
function parseMask(v) {
  v = String(v).trim().replace(/^\//, '');
  if (/^\d{1,2}$/.test(v)) return +v >= 1 && +v <= 32 ? +v : null;
  const m = parseIPv4(v);
  if (m == null) return null;
  let p = 0;
  while (p < 32 && (m & (0x80000000 >>> p))) p++;
  return maskOf(p) === fmtIPv4(m) ? p : null;
}
const field = (label, input) => h('label', { class: 'ns-field' }, h('span', {}, label), input);
const inp = (value, attrs = {}) => h('input', { value: value ?? '', ...attrs });
const check = (on, label) => { const c = h('input', { type: 'checkbox', checked: !!on }); return [c, h('label', { class: 'ns-switch' }, c, ` ${label}`)]; };
const select = (value, opts) => h('select', {}, opts.map(([v, t]) => h('option', { value: v, selected: String(v) === String(value) }, t)));
const secSelect = (v) => select(v || 'open', SECURITY.map((x) => [x, SECURITY_LABEL[x]]));
const table = (head, rows) => h('div', { class: 'ns-scroll-x' }, h('table', { class: 'ns-table' }, h('thead', {}, h('tr', {}, head.map((x) => h('th', {}, x)))), h('tbody', {}, rows)));
const mini = (label, onclick) => h('button', { type: 'button', class: 'ns-mini', onclick }, label);
const ipOf = (v) => (v == null ? '' : fmtIPv4(v));

// address field pair (IP + mask) <-> 'a.b.c.d/len'
function addrPair(value, ph) {
  const c = cidr(value);
  const ip = inp(c ? fmtIPv4(c.addr) : '', { placeholder: ph || '192.168.0.1' });
  const mk = inp(c ? maskOf(c.prefix) : '', { placeholder: '255.255.255.0' });
  return {
    ip, mk,
    read(name, optional) {
      if (!ip.value.trim() && optional) return '';
      const a = parseIPv4(ip.value.trim()), p = parseMask(mk.value || '24');
      if (a == null) throw new Error(`${name}: IP 주소 형식이 올바르지 않습니다`);
      if (p == null) throw new Error(`${name}: 서브넷 마스크 형식이 올바르지 않습니다`);
      return `${fmtIPv4(a)}/${p}`;
    },
  };
}
function readIp(input, name, optional = true) {
  const v = input.value.trim();
  if (!v && optional) return '';
  if (parseIPv4(v) == null) throw new Error(`${name}: IP 주소 형식이 올바르지 않습니다`);
  return v;
}

// a settings form: draw() builds it from current settings; apply() reads it back
function formPane(ed, dev, build) {
  const el = h('div', { class: 'ns-pane ns-form ns-wifi' });
  const msg = h('div', { class: 'ns-msg-line' });
  function draw(note) {
    const f = build();
    const apply = h('button', { type: 'button', class: 'ns-primary', onclick: () => {
      try {
        const patch = f.read();
        configureWireless(ed.net, dev, patch);
        draw('적용했습니다');
      } catch (e) { msg.className = 'ns-msg-line err'; msg.textContent = e.message; }
    } }, '적용');
    msg.className = 'ns-msg-line';
    msg.textContent = note || '';
    el.replaceChildren(...f.nodes, h('div', { class: 'ns-row' }, apply, msg));
  }
  draw();
  return { el, refresh: () => {} };
}

// status pane refreshed on every network change
function statusPane(render) {
  const el = h('div', { class: 'ns-pane ns-form ns-wifi' });
  const draw = () => el.replaceChildren(...render());
  draw();
  return { el, refresh: draw, onShow: draw };
}

function clientRows(net, d) {
  const list = clientsOf(net, d);
  if (!list.length) return [h('div', { class: 'ns-msg-line' }, '연결된 클라이언트가 없습니다')];
  return [table(['장비', 'MAC', 'IP', 'SSID', '보안', ...(d.type === 'wlc' ? ['AP', 'VLAN', '사용자'] : d.type === 'ap' ? ['VLAN'] : [])],
    list.map((c) => h('tr', {}, [c.client, c.mac, ipOf(c.ip), c.ssid, SECURITY_LABEL[c.security], ...(d.type === 'wlc' ? [c.ap, c.vlan ?? '태그 없음', c.user || ''] : d.type === 'ap' ? [c.vlan ?? 'native'] : [])].map((x) => h('td', {}, x)))))];
}

// ---------- wireless router ----------
function wrouterInternet(ed, dev) {
  return formPane(ed, dev, () => {
    const w = dev.wl;
    const mode = select(w.wan.mode, [['dhcp', 'DHCP 자동'], ['static', '고정 IP']]);
    const wan = addrPair(w.wan.ip, '203.0.113.2');
    const gw = inp(w.wan.gateway, { placeholder: '203.0.113.1' });
    const dns = inp(w.wan.dns, { placeholder: '198.18.0.53' });
    const lan = addrPair(w.lan.ip);
    const [dOn, dOnL] = check(w.dhcp.enabled, 'DHCP 서버 사용');
    const start = inp(w.dhcp.start, { placeholder: '192.168.0.100' });
    const count = inp(w.dhcp.count, { size: 5, placeholder: '50' });
    const ddns = inp(w.dhcp.dns, { placeholder: '비우면 WAN의 DNS' });
    const [nat, natL] = check(w.nat, 'NAT 사용(WAN 주소로 PAT)');
    const cur = dev.iface('Internet0') && addrOf(dev, dev.iface('Internet0'));
    const lock = () => { for (const x of [wan.ip, wan.mk, gw, dns]) x.readOnly = mode.value !== 'static'; };
    mode.addEventListener('change', lock); lock();
    return {
      nodes: [
        h('h4', {}, '인터넷(WAN)'), field('연결 방식', mode), field('IP 주소', wan.ip), field('서브넷 마스크', wan.mk), field('기본 게이트웨이', gw), field('DNS 서버', dns),
        h('div', { class: 'ns-msg-line' }, `현재 WAN 주소: ${cur ? `${fmtIPv4(cur.addr)}/${cur.prefix}` : '없음'}`),
        h('h4', {}, 'LAN'), field('IP 주소', lan.ip), field('서브넷 마스크', lan.mk),
        h('h4', {}, 'DHCP 서버'), dOnL, field('시작 주소', start), field('최대 사용자 수', count), field('DNS 서버', ddns),
        h('h4', {}, 'NAT'), natL,
      ],
      read() {
        const n = Number(count.value);
        if (dOn.checked && !(n >= 1 && n <= 253)) throw new Error('최대 사용자 수는 1~253 입니다');
        return {
          wan: mode.value === 'static' ? { mode: 'static', ip: wan.read('WAN'), gateway: readIp(gw, 'WAN 게이트웨이'), dns: readIp(dns, 'WAN DNS') } : { mode: 'dhcp' },
          lan: { ip: lan.read('LAN') },
          dhcp: { enabled: dOn.checked, start: readIp(start, 'DHCP 시작 주소', !dOn.checked), count: n || 50, dns: readIp(ddns, 'DHCP DNS') },
          nat: nat.checked,
        };
      },
    };
  });
}

function radioFields(r) {
  const [on, onL] = check(r.enabled, '무선 사용');
  const ssid = inp(r.ssid, { maxlength: 32, placeholder: 'SSID' });
  const [hid, hidL] = check(r.hidden, 'SSID 숨김(브로드캐스트 안 함)');
  const ch = select(r.channel, Array.from({ length: 13 }, (_, k) => [k + 1, String(k + 1)]));
  const sec = secSelect(r.security);
  const psk = inp(r.psk, { placeholder: '8~63자' });
  const rip = inp(r.radiusIp, { placeholder: 'RADIUS 서버 IP' });
  const rkey = inp(r.radiusSecret, { placeholder: '공유 비밀' });
  const fPsk = field('암호(PSK)', psk), fRip = field('RADIUS 서버', rip), fKey = field('공유 비밀', rkey);
  const show = () => { fPsk.hidden = sec.value !== 'wpa2-psk'; fRip.hidden = fKey.hidden = sec.value !== 'wpa2-ent'; };
  sec.addEventListener('change', show);
  show();
  return { on, onL, ssid, hid, hidL, ch, sec, psk, rip, rkey, fPsk, fRip, fKey };
}
const checkPsk = (sec, psk) => { if (sec === 'wpa2-psk' && (psk.length < 8 || psk.length > 63)) throw new Error('WPA2-PSK 암호는 8~63자입니다'); };

function wrouterRadio(ed, dev) {
  return formPane(ed, dev, () => {
    const r = dev.wl.radio;
    const f = radioFields(r);
    const range = inp(dev.wl.range, { size: 6 });
    const mf = select(r.macFilter || 'off', [['off', '끔'], ['allow', '목록의 MAC만 허용'], ['deny', '목록의 MAC 차단']]);
    const macs = h('textarea', { rows: 3, placeholder: '한 줄에 하나 (예: 0002.c58c.7502)' });
    macs.value = (r.macs || []).join('\n');
    const nodes = [
      h('h4', {}, '무선'), f.onL, field('SSID', f.ssid), f.hidL, field('채널', f.ch), field('보안', f.sec), f.fPsk, f.fRip, f.fKey,
      field('수신 거리(캔버스 단위, 0=무제한)', range),
      h('h4', {}, 'MAC 필터'), field('동작', mf), field('MAC 목록', macs),
    ];
    return {
      nodes,
      read() {
        if (!f.ssid.value.trim()) throw new Error('SSID를 입력하세요');
        checkPsk(f.sec.value, f.psk.value);
        if (f.sec.value === 'wpa2-ent' && (parseIPv4(f.rip.value.trim()) == null || !f.rkey.value)) throw new Error('WPA2-Enterprise: RADIUS 서버 IP와 공유 비밀을 입력하세요');
        return {
          radio: { enabled: f.on.checked, ssid: f.ssid.value.trim(), hidden: f.hid.checked, channel: Number(f.ch.value), security: f.sec.value, psk: f.psk.value, radiusIp: f.rip.value.trim(), radiusSecret: f.rkey.value, macFilter: mf.value, macs: macs.value.split(/\s+/).filter(Boolean) },
          range: Math.max(0, Number(range.value) || 0),
        };
      },
    };
  });
}

// ---------- autonomous AP ----------
function apSettings(ed, dev) {
  return formPane(ed, dev, () => {
    const w = dev.wl;
    const mode = select(w.mgmt.mode, [['none', '없음'], ['dhcp', 'DHCP'], ['static', '고정 IP']]);
    const ip = addrPair(w.mgmt.ip, '10.1.1.5');
    const gw = inp(w.mgmt.gateway, { placeholder: '10.1.1.1' });
    const [on, onL] = check(w.enabled !== false, '무선 사용');
    const ch = select(w.channel, Array.from({ length: 13 }, (_, k) => [k + 1, String(k + 1)]));
    const nat = inp(w.nativeVlan, { size: 5 });
    const range = inp(w.range, { size: 6 });
    const rip = inp(w.radius?.ip, { placeholder: 'RADIUS 서버 IP' });
    const rkey = inp(w.radius?.secret, { placeholder: '공유 비밀' });
    const rows = w.ssids.map((x) => ({ ssid: inp(x.ssid, { size: 12 }), sec: secSelect(x.security), psk: inp(x.psk, { size: 12 }), vlan: inp(x.vlan ?? '', { size: 5, placeholder: 'native' }), hid: h('input', { type: 'checkbox', checked: !!x.hidden }) }));
    const body = h('tbody', {});
    const addRow = (r) => { const tr = h('tr', {}, h('td', {}, r.ssid), h('td', {}, r.sec), h('td', {}, r.psk), h('td', {}, r.vlan), h('td', {}, r.hid), h('td', {}, mini('삭제', () => { rows.splice(rows.indexOf(r), 1); tr.remove(); }))); body.append(tr); };
    rows.forEach(addRow);
    const add = mini('SSID 추가', () => { const r = { ssid: inp('', { size: 12 }), sec: secSelect('open'), psk: inp('', { size: 12 }), vlan: inp('', { size: 5, placeholder: 'native' }), hid: h('input', { type: 'checkbox' }) }; rows.push(r); addRow(r); });
    const cur = addrOf(dev, dev.iface('Vlan1'));
    return {
      nodes: [
        h('h4', {}, '관리 IP (BVI)'), field('주소 방식', mode), field('IP 주소', ip.ip), field('서브넷 마스크', ip.mk), field('기본 게이트웨이', gw),
        h('div', { class: 'ns-msg-line' }, `현재 관리 주소: ${cur ? `${fmtIPv4(cur.addr)}/${cur.prefix}` : '없음'}`),
        h('h4', {}, '무선'), onL, field('채널', ch), field('native VLAN(태그 없는 프레임)', nat), field('수신 거리(0=무제한)', range),
        h('h4', {}, 'SSID'),
        h('div', { class: 'ns-scroll-x' }, h('table', { class: 'ns-table' }, h('thead', {}, h('tr', {}, ['SSID', '보안', '암호(PSK)', 'VLAN', '숨김', ''].map((x) => h('th', {}, x)))), body)), h('div', { class: 'ns-row' }, add),
        h('h4', {}, 'RADIUS (WPA2-Enterprise SSID 용)'), field('서버 IP', rip), field('공유 비밀', rkey),
      ],
      read() {
        const ssids = rows.map((r) => {
          const v = r.vlan.value.trim();
          if (!r.ssid.value.trim()) throw new Error('비어 있는 SSID가 있습니다');
          if (v && !(+v >= 1 && +v <= 4094)) throw new Error('VLAN은 1~4094 입니다');
          checkPsk(r.sec.value, r.psk.value);
          return { ssid: r.ssid.value.trim(), security: r.sec.value, psk: r.psk.value, vlan: v ? +v : null, hidden: r.hid.checked };
        });
        if (ssids.some((x) => x.security === 'wpa2-ent') && (parseIPv4(rip.value.trim()) == null || !rkey.value)) throw new Error('WPA2-Enterprise SSID에는 RADIUS 서버 IP와 공유 비밀이 필요합니다');
        return {
          mgmt: mode.value === 'static' ? { mode: 'static', ip: ip.read('관리 IP'), gateway: readIp(gw, '게이트웨이') } : { mode: mode.value, ip: '', gateway: '' },
          enabled: on.checked, channel: Number(ch.value), nativeVlan: Number(nat.value) || 1, range: Math.max(0, Number(range.value) || 0),
          ssids, radius: { ip: rip.value.trim(), secret: rkey.value },
        };
      },
    };
  });
}

// ---------- WLC ----------
function wlcController(ed, dev) {
  return formPane(ed, dev, () => {
    const w = dev.wl;
    const ip = addrPair(w.mgmt.ip, '10.10.10.5');
    const gw = inp(w.mgmt.gateway, { placeholder: '10.10.10.1' });
    const vlan = inp(w.mgmt.vlan ?? 0, { size: 5 });
    const rows = (w.radius || []).map((r) => ({ ip: inp(r.ip, { size: 12 }), port: inp(r.port ?? 1812, { size: 5 }), key: inp(r.secret, { size: 12 }) }));
    const body = h('tbody', {});
    const addRow = (r) => { const tr = h('tr', {}, h('td', {}, r.ip), h('td', {}, r.port), h('td', {}, r.key), h('td', {}, mini('삭제', () => { rows.splice(rows.indexOf(r), 1); tr.remove(); }))); body.append(tr); };
    rows.forEach(addRow);
    const add = mini('서버 추가', () => { const r = { ip: inp('', { size: 12, placeholder: '10.10.10.10' }), port: inp(1812, { size: 5 }), key: inp('', { size: 12 }) }; rows.push(r); addRow(r); });
    const m = wlcMgmt(dev);
    return {
      nodes: [
        h('h4', {}, '관리 인터페이스'), field('IP 주소', ip.ip), field('서브넷 마스크', ip.mk), field('기본 게이트웨이', gw), field('VLAN (0 = 태그 없음)', vlan),
        h('div', { class: 'ns-msg-line' }, m ? `관리 인터페이스 동작 중 (${dev.ports[0]})` : `관리 인터페이스가 동작하지 않습니다 (${dev.ports[0]} 연결·주소 확인)`),
        h('h4', {}, 'RADIUS 인증 서버'),
        h('div', { class: 'ns-scroll-x' }, h('table', { class: 'ns-table' }, h('thead', {}, h('tr', {}, ['서버 IP', '포트', '공유 비밀', ''].map((x) => h('th', {}, x)))), body)), h('div', { class: 'ns-row' }, add),
      ],
      read() {
        const v = Number(vlan.value) || 0;
        if (v < 0 || v > 4094) throw new Error('VLAN은 0~4094 입니다');
        return {
          mgmt: { ip: ip.read('관리 인터페이스', true), gateway: readIp(gw, '게이트웨이'), vlan: v },
          radius: rows.map((r) => ({ ip: readIp(r.ip, 'RADIUS 서버', false), port: Number(r.port.value) || 1812, secret: r.key.value })),
        };
      },
    };
  });
}

function wlcInterfaces(ed, dev) {
  return formPane(ed, dev, () => {
    const rows = dev.wl.ifaces.map((f) => { const a = addrPair(f.ip, '10.10.30.5'); return { name: inp(f.name, { size: 9 }), vlan: inp(f.vlan, { size: 5 }), a, gw: inp(f.gateway, { size: 11 }), dhcp: inp(f.dhcp, { size: 11 }) }; });
    const body = h('tbody', {});
    const addRow = (r) => { const tr = h('tr', {}, h('td', {}, r.name), h('td', {}, r.vlan), h('td', {}, r.a.ip), h('td', {}, r.a.mk), h('td', {}, r.gw), h('td', {}, r.dhcp), h('td', {}, mini('삭제', () => { rows.splice(rows.indexOf(r), 1); tr.remove(); }))); body.append(tr); };
    rows.forEach(addRow);
    const add = mini('인터페이스 추가', () => { const a = addrPair('', '10.10.30.5'); a.ip.size = 11; a.mk.size = 11; const r = { name: inp('', { size: 9 }), vlan: inp('', { size: 5 }), a, gw: inp('', { size: 11 }), dhcp: inp('', { size: 11 }) }; rows.push(r); addRow(r); });
    for (const r of rows) { r.a.ip.size = 11; r.a.mk.size = 11; }
    return {
      nodes: [
        h('h4', {}, '동적 인터페이스'),
        h('div', { class: 'ns-msg-line' }, 'WLAN 사용자 트래픽이 나가는 VLAN과 컨트롤러 주소. VLAN은 관리 인터페이스와 겹치지 않아야 합니다. DHCP 서버를 적으면 그 주소로 DHCP를 중계합니다.'),
        h('div', { class: 'ns-scroll-x' }, h('table', { class: 'ns-table' }, h('thead', {}, h('tr', {}, ['이름', 'VLAN', 'IP 주소', '마스크', '게이트웨이', 'DHCP 서버', ''].map((x) => h('th', {}, x)))), body)), h('div', { class: 'ns-row' }, add),
      ],
      read() {
        const mv = Number(dev.wl.mgmt.vlan) || 0;
        const seen = new Set();
        return {
          ifaces: rows.map((r) => {
            const name = r.name.value.trim(), v = Number(r.vlan.value);
            if (!/^[A-Za-z0-9_-]+$/.test(name) || name === 'management') throw new Error('인터페이스 이름은 영문·숫자·_-로 쓰고 management는 쓸 수 없습니다');
            if (!(v >= 1 && v <= 4094)) throw new Error(`${name}: VLAN은 1~4094 입니다`);
            if (v === mv || seen.has(v)) throw new Error(`${name}: VLAN ${v} 은 다른 인터페이스가 쓰고 있습니다`);
            seen.add(v);
            return { name, vlan: v, ip: r.a.read(name), gateway: readIp(r.gw, `${name} 게이트웨이`), dhcp: readIp(r.dhcp, `${name} DHCP 서버`) };
          }),
        };
      },
    };
  });
}

function wlcWlans(ed, dev) {
  return formPane(ed, dev, () => {
    const ifOpts = () => [['management', 'management'], ...dev.wl.ifaces.map((f) => [f.name, `${f.name} (VLAN ${f.vlan})`])];
    const mk = (x = {}) => ({ id: inp(x.id ?? '', { size: 3 }), profile: inp(x.profile, { size: 9 }), ssid: inp(x.ssid, { size: 11 }), sec: secSelect(x.security), psk: inp(x.psk, { size: 11 }), iface: select(x.iface || 'management', ifOpts()), on: h('input', { type: 'checkbox', checked: x.enabled !== false }), hid: h('input', { type: 'checkbox', checked: !!x.hidden }) });
    const rows = dev.wl.wlans.map(mk);
    const body = h('tbody', {});
    const addRow = (r) => { const tr = h('tr', {}, [r.id, r.profile, r.ssid, r.sec, r.psk, r.iface, r.on, r.hid].map((x) => h('td', {}, x)), h('td', {}, mini('삭제', () => { rows.splice(rows.indexOf(r), 1); tr.remove(); }))); body.append(tr); };
    rows.forEach(addRow);
    const add = mini('WLAN 추가', () => { const r = mk({ id: Math.max(0, ...rows.map((x) => Number(x.id.value) || 0)) + 1 }); rows.push(r); addRow(r); });
    return {
      nodes: [
        h('h4', {}, 'WLAN'),
        h('div', { class: 'ns-msg-line' }, 'WPA2-Enterprise WLAN은 "컨트롤러" 탭의 RADIUS 서버로 사용자를 인증합니다. 조인한 모든 AP가 사용 중인 WLAN을 송출합니다.'),
        h('div', { class: 'ns-scroll-x' }, h('table', { class: 'ns-table' }, h('thead', {}, h('tr', {}, ['ID', '프로필', 'SSID', '보안', '암호(PSK)', '인터페이스', '사용', '숨김', ''].map((x) => h('th', {}, x)))), body)), h('div', { class: 'ns-row' }, add),
      ],
      read() {
        const ids = new Set();
        return {
          wlans: rows.map((r) => {
            const id = Number(r.id.value);
            if (!(id >= 1 && id <= 512) || ids.has(id)) throw new Error('WLAN ID는 1~512이고 겹치지 않아야 합니다');
            ids.add(id);
            if (!r.ssid.value.trim()) throw new Error(`WLAN ${id}: SSID를 입력하세요`);
            checkPsk(r.sec.value, r.psk.value);
            return { id, profile: r.profile.value.trim() || r.ssid.value.trim(), ssid: r.ssid.value.trim(), security: r.sec.value, psk: r.psk.value, iface: r.iface.value, enabled: r.on.checked, hidden: r.hid.checked };
          }),
        };
      },
    };
  });
}

function wlcStatus(ed, dev) {
  return statusPane(() => {
    const aps = joinedAps(ed.net, dev);
    return [
      h('h4', {}, `조인한 AP (${aps.length})`),
      aps.length ? table(['AP', 'IP', '찾은 방법'], aps.map((a) => h('tr', {}, [a.id, ipOf(a.dev && addrOf(a.dev, a.dev.iface(a.dev.ports[0]))?.addr), VIA[a.via] || a.via].map((x) => h('td', {}, x))))) : h('div', { class: 'ns-msg-line' }, '조인한 AP가 없습니다'),
      h('h4', {}, '클라이언트'), ...clientRows(ed.net, dev),
    ];
  });
}

// ---------- lightweight AP ----------
function lapSettings(ed, dev) {
  return formPane(ed, dev, () => {
    const w = dev.wl;
    const mode = select(w.mode, [['dhcp', 'DHCP'], ['static', '고정 IP']]);
    const ip = addrPair(w.ip, '10.10.20.10');
    const gw = inp(w.gateway, { placeholder: '10.10.20.1' });
    const wlc = inp(w.wlcIp, { placeholder: '비우면 DHCP 옵션 43·브로드캐스트' });
    const ch = select(w.channel ?? '', [['', '자동'], ...[1, 6, 11].map((c) => [c, String(c)])]);
    const range = inp(w.range, { size: 6 });
    const j = joinOf(ed.net, dev.id), f = failOf(ed.net, dev.id);
    const cur = addrOf(dev, dev.iface(dev.ports[0]));
    return {
      nodes: [
        h('h4', {}, '상태'),
        h('div', { class: 'ns-msg-line' }, `IP: ${cur ? `${fmtIPv4(cur.addr)}/${cur.prefix}` : '없음'} · ${j ? `${j.wlc} 에 조인 (${VIA[j.via]})` : `조인 안 됨${f?.fail ? ` — ${FAIL[f.fail] || f.fail}` : ''}`}`),
        h('h4', {}, 'IP'), field('주소 방식', mode), field('IP 주소', ip.ip), field('서브넷 마스크', ip.mk), field('기본 게이트웨이', gw),
        h('h4', {}, '컨트롤러'), field('컨트롤러 IP(수동)', wlc),
        h('h4', {}, '무선'), field('채널', ch), field('수신 거리(0=무제한)', range),
      ],
      read() {
        return {
          ...(mode.value === 'static' ? { mode: 'static', ip: ip.read('IP'), gateway: readIp(gw, '게이트웨이') } : { mode: 'dhcp', ip: '', gateway: '' }),
          wlcIp: readIp(wlc, '컨트롤러 IP'), channel: ch.value ? Number(ch.value) : null, range: Math.max(0, Number(range.value) || 0),
        };
      },
    };
  });
}

export function wirelessPanes(ed, dev) {
  const st = (fn) => statusPane(() => fn());
  switch (dev.type) {
    case 'wrouter': return [['인터넷·LAN', wrouterInternet(ed, dev)], ['무선', wrouterRadio(ed, dev)], ['클라이언트', st(() => [h('h4', {}, '무선 클라이언트'), ...clientRows(ed.net, dev)])]];
    case 'ap': return [['설정', apSettings(ed, dev)], ['클라이언트', st(() => [h('h4', {}, '무선 클라이언트'), ...clientRows(ed.net, dev)])]];
    case 'wlc': return [['컨트롤러', wlcController(ed, dev)], ['인터페이스', wlcInterfaces(ed, dev)], ['WLAN', wlcWlans(ed, dev)], ['AP·클라이언트', wlcStatus(ed, dev)]];
    case 'lap': return [['설정', lapSettings(ed, dev)]];
    default: return [];
  }
}

// ---------- PC / laptop wireless tab ----------
function hostWifi(ed, dev) {
  const el = h('div', { class: 'ns-pane ns-form ns-wifi' });
  const msg = h('div', { class: 'ns-msg-line' });
  const state = h('div', { class: 'ns-wifi-state' });
  const nets = h('div', {});
  let form = null;
  function status() {
    if (!dev.ports.includes(WNIC)) { state.textContent = '무선 랜카드가 없습니다'; nets.replaceChildren(); return; }
    const a = assocOf(ed.net, dev.id), f = failOf(ed.net, dev.id);
    state.className = `ns-wifi-state ${a ? 'on' : 'off'}`;
    state.textContent = a ? `연결됨: ${a.ssid} — ${a.ap}${a.ap !== a.bridge ? ` (컨트롤러 ${a.bridge})` : ''}, 채널 ${a.channel}, ${SECURITY_LABEL[a.security]}` : `연결 안 됨${f?.reason ? ` — ${FAIL[f.reason] || f.reason}` : ''}`;
    const list = scan(ed.net, dev);
    nets.replaceChildren(h('h4', {}, '주변 무선 네트워크'), list.length
      ? table(['SSID', '보안', '채널', '신호', ''], list.map((n) => h('tr', {}, [n.ssid, SECURITY_LABEL[n.security], n.channel, `${n.signal}%`].map((x) => h('td', {}, x)), h('td', {}, mini('선택', () => { if (form) { form.ssid.value = n.ssid; form.sec.value = n.security; form.show(); } })))))
      : h('div', { class: 'ns-msg-line' }, '보이는 네트워크가 없습니다(숨긴 SSID는 목록에 나오지 않습니다)'));
  }
  function draw(note) {
    const w = dev.host.wifi || {};
    const nodes = [];
    if (dev.type !== 'laptop') {
      const [nic, nicL] = check(dev.ports.includes(WNIC), '무선 랜카드(Wireless0) 장착');
      nic.addEventListener('change', () => { setHostNic(ed.net, dev, nic.checked); draw(); });
      nodes.push(nicL);
    }
    form = null;
    if (dev.ports.includes(WNIC)) {
      const ssid = inp(w.ssid, { maxlength: 32, placeholder: 'SSID' });
      const sec = secSelect(w.security);
      const psk = inp(w.psk, { placeholder: '8~63자' });
      const user = inp(w.user, { placeholder: '사용자 이름' });
      const pass = inp(w.password, { type: 'password', placeholder: '암호' });
      const fPsk = field('암호(PSK)', psk), fUser = field('사용자 이름(PEAP)', user), fPass = field('암호(PEAP)', pass);
      const show = () => { fPsk.hidden = sec.value !== 'wpa2-psk'; fUser.hidden = fPass.hidden = sec.value !== 'wpa2-ent'; };
      sec.addEventListener('change', show); show();
      form = { ssid, sec, show };
      const apply = h('button', { type: 'button', class: 'ns-primary', onclick: () => {
        try {
          checkPsk(sec.value, psk.value);
          configureWireless(ed.net, dev, { ssid: ssid.value.trim(), security: sec.value, psk: psk.value, user: user.value.trim(), password: pass.value });
          draw('적용했습니다');
        } catch (e) { msg.className = 'ns-msg-line err'; msg.textContent = e.message; }
      } }, '연결');
      nodes.push(h('h4', {}, '무선 연결'), state, field('SSID', ssid), field('보안', sec), fPsk, fUser, fPass, h('div', { class: 'ns-row' }, apply, msg), nets);
    }
    msg.className = 'ns-msg-line';
    msg.textContent = note || '';
    el.replaceChildren(...nodes);
    status();
  }
  draw();
  return { el, refresh: status, onShow: status };
}

export function hostWifiPanes(ed, dev) {
  return dev.type === 'laptop' || dev.type === 'pc' ? [['무선', hostWifi(ed, dev)]] : [];
}

// ---------- canvas: association (dashed) and CAPWAP join (dotted) lines ----------
export function wirelessLines(net) {
  const out = [];
  for (const [id, j] of net.wl?.joins || []) {
    const A = net.devices.get(id), B = net.devices.get(j.wlc);
    if (A && B) out.push(s('line', { class: 'ns-capwap', x1: A.x, y1: A.y, x2: B.x, y2: B.y }, s('title', {}, `CAPWAP: ${id} → ${j.wlc}`)));
  }
  for (const a of net.wl?.assoc?.values() || []) {
    const C = net.devices.get(a.client), P = net.devices.get(a.ap);
    if (C && P) out.push(s('line', { class: 'ns-wlink', x1: C.x, y1: C.y, x2: P.x, y2: P.y }, s('title', {}, `${a.client} — ${a.ssid} (${a.ap})`)));
  }
  return out;
}
