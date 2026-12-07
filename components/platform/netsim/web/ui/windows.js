// Floating device windows: CLI for routers/switches; desktop (IP config),
// command prompt and services for PCs/servers. Several can be open at once.
import { openTerminal, parseIPv4, fmtIPv4 } from '../../src/index.js';
import { parseIPv6, fmtIPv6 } from '../../src/util/ip.js';
import { hostV6 } from '../../src/engine/l3v6.js';
import { h, TYPE_LABEL } from './dom.js';
import { createTerminal } from './terminal.js';
import { severityOf } from '../../src/engine/services.js';
import { phonePane, softphonePane } from './phone.js'; // [voip]
import { opsCliPane, opsServerPanes } from './ops.js'; // [ops]
import { wirelessPanes, hostWifiPanes } from './wireless.js'; // [wifi]

const maskOf = (p) => fmtIPv4(p ? (0xffffffff << (32 - p)) >>> 0 : 0);
// Accepts "255.255.255.0", "/24" or "24"; returns the prefix length or null.
function parseMask(v) {
  v = String(v).trim().replace(/^\//, '');
  if (/^\d{1,2}$/.test(v)) return +v <= 32 ? +v : null;
  const m = parseIPv4(v);
  if (m == null) return null;
  let p = 0;
  while (p < 32 && (m & (0x80000000 >>> p))) p++;
  return maskOf(p) === fmtIPv4(m) ? p : null;
}
const ipOrNull = (v) => (v == null ? '' : fmtIPv4(v));

function field(label, input) { return h('label', { class: 'ns-field' }, h('span', {}, label), input); }

export function createWindows(ed) {
  const layer = h('div', { class: 'ns-wins' });
  const wins = new Map(); // Device -> window api
  let z = 10;

  function open(dev) {
    const existing = wins.get(dev);
    if (existing) { existing.front(); return existing; }
    const title = h('span', { class: 'ns-win-title' });
    const tabs = h('div', { class: 'ns-tabs', role: 'tablist' });
    const body = h('div', { class: 'ns-win-body' });
    const close = h('button', { type: 'button', class: 'ns-x', title: '닫기', 'aria-label': '닫기' }, '×');
    const bar = h('div', { class: 'ns-win-bar' }, title, close);
    const el = h('section', { class: 'ns-win' }, bar, tabs, body);
    const n = wins.size;
    el.style.left = `${24 + (n % 6) * 28}px`;
    el.style.top = `${16 + (n % 6) * 28}px`;

    const panes = [];
    let term = null; // terminal that receives syslog lines (console only)
    const api = {
      dev, el,
      front() { el.style.zIndex = ++z; },
      // closing the window ends telnet/ssh sessions opened from it (they free their vty line)
      close() { wins.delete(dev); el.remove(); for (const s of sessions) for (let r = s.remote; r; r = r.remote) r.closed = true; },
      setTitle() { title.textContent = `${dev.hostname} · ${TYPE_LABEL[dev.type]}`; },
      log(msg) { if (term && !dev.isHost && consoleShows(dev, msg)) term.log(msg); },
      refresh() { panes.forEach((p) => p.refresh?.()); },
    };

    function addPane(name, pane) {
      const btn = h('button', { type: 'button', role: 'tab', onclick: () => show(panes.indexOf(pane)) }, name);
      pane.btn = btn;
      tabs.append(btn);
      body.append(pane.el);
      panes.push(pane);
    }
    function show(i) {
      panes.forEach((p, k) => { p.el.hidden = k !== i; p.btn.setAttribute('aria-selected', String(k === i)); });
      panes[i].onShow?.();
    }

    const sessions = [];
    const makeTerm = () => {
      const s = openTerminal(ed.net, dev.id);
      sessions.push(s);
      const t = createTerminal(s, { onTrace: ed.flashTrace });
      t.start();
      return { el: t.el, onShow: () => t.focus(), t };
    };
    if (dev.type === 'phone') { addPane('전화기', phonePane(ed, dev)); addPane('네트워크', ipPane(ed, dev)); } // [voip]
    else if (dev.isHost) {
      addPane('데스크톱', ipPane(ed, dev));
      addPane('명령 프롬프트', makeTerm());
      if (dev.type === 'server') { addPane('서비스', servicesPane(ed, dev)); addPane('AAA', aaaPane(ed, dev)); addPane('Syslog', syslogPane(ed, dev)); }
      if (dev.type === 'pc') addPane('소프트폰', softphonePane(ed, dev)); // [voip] CIPC
      if (dev.type === 'server') for (const [n, p] of opsServerPanes(ed, dev)) addPane(n, p); // [ops] TFTP, FTP
      for (const [n, p] of hostWifiPanes(ed, dev)) addPane(n, p); // [wifi] PC/laptop wireless tab
    } else if (dev.wl) {
      for (const [n, p] of wirelessPanes(ed, dev)) addPane(n, p); // [wifi] GUI-configured wireless devices
    } else {
      const p = makeTerm();
      term = p.t;
      addPane('CLI', opsCliPane(ed, dev, p)); // [ops] power cycle / Break bar
    }
    if (panes.length < 2) tabs.hidden = true;

    // drag by title bar
    bar.addEventListener('pointerdown', (e) => {
      if (e.target === close) return;
      const r = el.getBoundingClientRect(), pr = layer.getBoundingClientRect();
      const ox = e.clientX - r.left, oy = e.clientY - r.top;
      bar.setPointerCapture(e.pointerId);
      const mv = (ev) => {
        el.style.left = `${Math.max(-r.width + 80, Math.min(pr.width - 60, ev.clientX - pr.left - ox))}px`;
        el.style.top = `${Math.max(0, Math.min(pr.height - 30, ev.clientY - pr.top - oy))}px`;
      };
      const up = () => { bar.removeEventListener('pointermove', mv); bar.removeEventListener('pointerup', up); };
      bar.addEventListener('pointermove', mv);
      bar.addEventListener('pointerup', up);
    });
    el.addEventListener('pointerdown', api.front);
    close.addEventListener('click', api.close);

    wins.set(dev, api);
    layer.append(el);
    api.setTitle();
    api.front();
    show(dev.isHost && (dev.type === 'pc' || dev.type === 'testhost') ? 1 : 0); // PCs open on the command prompt [threat] test host too
    return api;
  }

  return {
    el: layer,
    open,
    // close windows of removed devices, retitle renamed ones
    sync() { for (const [dev, w] of wins) { if (ed.net.devices.get(dev.id) !== dev) w.close(); else w.setTitle(); } },
    refresh() { for (const w of wins.values()) { w.setTitle(); w.refresh(); } }, // hostname changes retitle the window
    log(ev) { wins.get(ed.net.devices.get(ev.device))?.log(ev.msg); },
    closeAll() { for (const w of [...wins.values()]) w.close(); },
  };
}

// ---------- PC / server IP configuration ----------
function ipPane(ed, dev) {
  const H = dev.host;
  const mode = (v) => h('input', { type: 'radio', name: `ipm-${Math.random().toString(36).slice(2)}`, value: v });
  const rStatic = mode('static'), rDhcp = mode('dhcp');
  rDhcp.name = rStatic.name;
  const ip = h('input', { placeholder: '192.168.1.10' });
  const mask = h('input', { placeholder: '255.255.255.0' });
  const gw = h('input', { placeholder: '192.168.1.1' });
  const dns = h('input', { placeholder: '8.8.8.8' });
  const msg = h('div', { class: 'ns-msg-line' });
  const apply = h('button', { type: 'button', class: 'ns-primary' }, '적용');
  let dirty = false;

  function fill() {
    const dhcp = H.ipMode === 'dhcp';
    rDhcp.checked = dhcp; rStatic.checked = !dhcp;
    ip.value = ipOrNull(H.ip); mask.value = H.ip != null ? maskOf(H.prefix) : ''; gw.value = ipOrNull(H.gateway); dns.value = ipOrNull(H.dns);
    lock(dhcp);
    fill6();
    msg.className = 'ns-msg-line';
    msg.textContent = !dhcp ? '' : H.lease?.apipa ? 'DHCP 서버 응답 없음 — 자동 사설 주소(APIPA) 사용 중' : H.ip == null ? 'DHCP 주소 없음 (링크 확인)' : 'DHCP로 받은 주소입니다';
    dirty = false;
  }
  function lock(on) { for (const i of [ip, mask, gw, dns]) i.readOnly = on; }

  // IPv6: off / static / auto (SLAAC)
  const r6 = Object.fromEntries(['off', 'static', 'auto'].map((v) => [v, h('input', { type: 'radio', name: `ip6-${rStatic.name}`, value: v })]));
  const ip6 = h('input', { placeholder: '2001:db8:1::10/64' });
  const gw6 = h('input', { placeholder: 'fe80::1' });
  const mode6 = () => Object.keys(r6).find((k) => r6[k].checked) || 'off';
  function fill6() {
    const m = H.ipv6Mode || 'off';
    for (const k of Object.keys(r6)) r6[k].checked = k === m;
    const cur = hostV6(dev);
    if (m === 'static') { ip6.value = H.ipv6 != null ? `${fmtIPv6(H.ipv6)}/${H.ipv6Len ?? 64}` : ''; gw6.value = H.ipv6Gateway != null ? fmtIPv6(H.ipv6Gateway) : ''; }
    else { ip6.value = cur.addr != null ? `${fmtIPv6(cur.addr)}/${cur.len}` : ''; gw6.value = cur.gw != null ? fmtIPv6(cur.gw) : ''; }
    ip6.readOnly = gw6.readOnly = m !== 'static';
  }
  function apply6() {
    const m = mode6();
    if (m !== 'static') { Object.assign(H, { ipv6Mode: m }); return null; }
    const mm = /^\s*([^/\s]+)(?:\/(\d{1,3}))?\s*$/.exec(ip6.value);
    const a = mm ? parseIPv6(mm[1]) : null;
    const len = mm?.[2] != null ? +mm[2] : 64;
    if (ip6.value.trim() && (a == null || len > 128)) return 'IPv6 주소 형식이 올바르지 않습니다 (예: 2001:db8::10/64)';
    const g = gw6.value.trim() ? parseIPv6(gw6.value) : null;
    if (gw6.value.trim() && g == null) return 'IPv6 게이트웨이 형식이 올바르지 않습니다';
    Object.assign(H, { ipv6Mode: 'static', ipv6: ip6.value.trim() ? a : null, ipv6Len: len, ipv6Gateway: g });
    return null;
  }
  for (const k of Object.keys(r6)) r6[k].addEventListener('change', () => { dirty = true; ip6.readOnly = gw6.readOnly = k !== 'static'; });
  for (const i of [ip6, gw6]) i.addEventListener('input', () => { dirty = true; });

  for (const i of [ip, mask, gw, dns]) i.addEventListener('input', () => { dirty = true; });
  rDhcp.addEventListener('change', () => { lock(true); dirty = true; });
  rStatic.addEventListener('change', () => { lock(false); dirty = true; });

  apply.addEventListener('click', () => {
    const err = (t) => { msg.className = 'ns-msg-line err'; msg.textContent = t; };
    const e6 = apply6();
    if (e6) return err(e6);
    if (rDhcp.checked) {
      Object.assign(H, { ipMode: 'dhcp', lease: null, released: false });
      ed.net.changed();
      fill();
      return;
    }
    const v = { ip: null, gateway: null, dns: null, prefix: H.prefix ?? 24 };
    for (const [k, inp, name] of [['ip', ip, 'IP 주소'], ['gateway', gw, '기본 게이트웨이'], ['dns', dns, 'DNS 서버']]) {
      if (!inp.value.trim()) continue;
      v[k] = parseIPv4(inp.value);
      if (v[k] == null) return err(`${name} 형식이 올바르지 않습니다`);
    }
    if (v.ip != null) {
      v.prefix = parseMask(mask.value || '24');
      if (v.prefix == null) return err('서브넷 마스크 형식이 올바르지 않습니다');
    }
    Object.assign(H, { ipMode: 'static', lease: null, ...v });
    ed.net.changed();
    fill();
    msg.textContent = '적용했습니다';
  });

  const el = h('div', { class: 'ns-pane ns-form' },
    h('div', { class: 'ns-row' }, h('label', {}, rStatic, ' 고정 IP'), h('label', {}, rDhcp, ' DHCP')),
    field('IP 주소', ip), field('서브넷 마스크', mask), field('기본 게이트웨이', gw), field('DNS 서버', dns),
    h('div', { class: 'ns-row' }, h('label', {}, r6.off, ' IPv6 끔'), h('label', {}, r6.static, ' IPv6 고정'), h('label', {}, r6.auto, ' IPv6 자동(SLAAC)')),
    field('IPv6 주소/접두사', ip6), field('IPv6 게이트웨이', gw6),
    h('div', { class: 'ns-row' }, apply, msg));
  fill();
  // keep DHCP-acquired values live; don't clobber a half-edited static form
  return { el, refresh: () => { if (!dirty) fill(); } };
}

// ---------- server services ----------
function servicesPane(ed, dev) {
  const S = dev.host.services;
  const el = h('div', { class: 'ns-pane ns-form' });
  const changed = () => { ed.net.changed(); draw(); };
  const toggle = (obj, label) => h('label', { class: 'ns-switch' },
    h('input', { type: 'checkbox', checked: !!obj.enabled, onchange: (e) => { obj.enabled = e.target.checked; changed(); } }), ` ${label}`);
  const del = (arr, i) => h('button', { type: 'button', class: 'ns-mini', title: '삭제', onclick: () => { arr.splice(i, 1); changed(); } }, '삭제');
  const err = h('div', { class: 'ns-msg-line err' });

  function table(head, rows, addRow) {
    return h('table', { class: 'ns-table' },
      h('thead', {}, h('tr', {}, head.map((x) => h('th', {}, x)), h('th', {}))),
      h('tbody', {}, rows, addRow));
  }

  function draw() {
    S.dns ||= { enabled: false, records: [] };
    S.dhcp ||= { enabled: false, pools: [] };
    S.http ||= { enabled: false };
    S.https ||= { enabled: false };
    S.ntp ||= { enabled: false };
    err.textContent = '';
    // DNS add row
    const rn = h('input', { placeholder: 'www.example.com' });
    const rt = h('select', {}, h('option', {}, 'A'), h('option', {}, 'CNAME'));
    const ra = h('input', { placeholder: '주소 또는 이름' });
    const addRec = () => {
      const name = rn.value.trim().toLowerCase();
      const isA = rt.value === 'A';
      const addr = isA ? parseIPv4(ra.value) : ra.value.trim().toLowerCase();
      if (!name || addr == null || addr === '') { err.textContent = 'DNS 레코드: 이름과 주소(A는 IPv4)를 입력하세요'; return; }
      S.dns.records.push({ name, type: rt.value, addr });
      changed();
    };
    // DHCP add row
    const P = ['serverPool', '', '', '', '255.255.255.0', '100', ''].map((v, i) => h('input', { value: v, placeholder: ['이름', '게이트웨이', 'DNS', '시작 IP', '마스크', '최대', 'WLC 주소'][i], size: i === 5 ? 4 : 11 }));
    const addPool = () => {
      const [name, g, d, st, m, max, w] = P.map((i) => i.value.trim());
      const start = parseIPv4(st), prefix = parseMask(m);
      const gateway = g ? parseIPv4(g) : null, dnsIp = d ? parseIPv4(d) : null;
      if (!name || start == null || prefix == null || (g && gateway == null) || (d && dnsIp == null) || !(+max > 0) || (w && parseIPv4(w) == null)) { err.textContent = 'DHCP 풀: 시작 IP·마스크·최대 수·WLC 주소를 확인하세요'; return; }
      S.dhcp.pools.push({ name, gateway, dns: dnsIp, start, prefix, max: +max, ...(w ? { wlc: w } : {}) }); // wlc: DHCP option 43
      changed();
    };

    // NTP: optional MD5 key that clients using "ntp authenticate" must match
    const nk = h('input', { value: S.ntp.keyId ?? '', placeholder: '키 번호', size: 5 });
    const nv = h('input', { value: S.ntp.key ?? '', placeholder: 'MD5 키', size: 12 });
    const saveNtp = () => {
      const id = nk.value.trim();
      if (id && !/^\d+$/.test(id)) { err.textContent = 'NTP 키 번호는 숫자입니다'; return; }
      S.ntp.keyId = id ? +id : null; S.ntp.key = nv.value.trim() || null;
      changed();
    };

    el.replaceChildren(
      h('h4', {}, 'HTTP'), toggle(S.http, '웹 서버 사용'), toggle(S.https, 'HTTPS 사용'),
      h('h4', {}, 'NTP'), toggle(S.ntp, 'NTP 서버 사용 (stratum 1)'),
      h('div', { class: 'ns-row' }, h('span', { class: 'ns-msg-line' }, '인증 키(선택)'), nk, nv, h('button', { type: 'button', class: 'ns-mini', onclick: saveNtp }, '저장')),
      h('h4', {}, 'DNS'), toggle(S.dns, 'DNS 서버 사용'),
      table(['이름', '유형', '주소'],
        S.dns.records.map((r, i) => h('tr', {}, h('td', {}, r.name), h('td', {}, r.type), h('td', {}, typeof r.addr === 'number' ? fmtIPv4(r.addr) : r.addr), h('td', {}, del(S.dns.records, i)))),
        h('tr', {}, h('td', {}, rn), h('td', {}, rt), h('td', {}, ra), h('td', {}, h('button', { type: 'button', class: 'ns-mini', onclick: addRec }, '추가')))),
      h('h4', {}, 'DHCP'), toggle(S.dhcp, 'DHCP 서버 사용'),
      h('div', { class: 'ns-scroll-x' }, table(['풀 이름', '게이트웨이', 'DNS', '시작 IP', '마스크', '최대', 'WLC(옵션 43)'],
        S.dhcp.pools.map((p, i) => h('tr', {}, [p.name, ipOrNull(p.gateway), ipOrNull(p.dns), ipOrNull(p.start), maskOf(p.prefix ?? 24), p.max ?? 256, p.wlc || ''].map((x) => h('td', {}, x)), h('td', {}, del(S.dhcp.pools, i)))),
        h('tr', {}, P.map((i) => h('td', {}, i)), h('td', {}, h('button', { type: 'button', class: 'ns-mini', onclick: addPool }, '추가'))))),
      err);
  }
  draw();
  return { el };
}

// console shows a message unless "logging console <level>" filters it out
function consoleShows(dev, msg) {
  const lv = dev.cfg.mgmt?.logging.console;
  if (lv == null) return true;
  return lv !== false && severityOf(msg) <= lv;
}

// small shared pieces for the AAA / Syslog panes
function onOff(obj, label, changed) {
  return h('label', { class: 'ns-switch' },
    h('input', { type: 'checkbox', checked: !!obj.enabled, onchange: (e) => { obj.enabled = e.target.checked; changed(); } }), ` ${label}`);
}
function grid(head, rows, addRow) {
  return h('div', { class: 'ns-scroll-x' }, h('table', { class: 'ns-table' },
    h('thead', {}, h('tr', {}, head.map((x) => h('th', {}, x)), h('th', {}))),
    h('tbody', {}, rows, addRow)));
}
const miniBtn = (label, onclick) => h('button', { type: 'button', class: 'ns-mini', onclick }, label);

// ---------- server AAA (RADIUS / TACACS+) ----------
function aaaPane(ed, dev) {
  const el = h('div', { class: 'ns-pane ns-form' });
  const err = h('div', { class: 'ns-msg-line err' });
  const PROTO = { radius: 'RADIUS', tacacs: 'TACACS+' };
  function draw() {
    const S = dev.host.services;
    S.aaa ||= { enabled: false, clients: [], users: [] };
    const A = S.aaa;
    A.clients ||= []; A.users ||= [];
    const changed = () => { ed.net.changed(); draw(); };
    err.textContent = '';
    const cn = h('input', { placeholder: 'R1', size: 8 });
    const ci = h('input', { placeholder: '10.0.0.1', size: 12 });
    const ck = h('input', { placeholder: '공유 키', size: 10 });
    const ct = h('select', {}, Object.entries(PROTO).map(([v, t]) => h('option', { value: v }, t)));
    const addClient = () => {
      const ip = parseIPv4(ci.value);
      if (ip == null || !ck.value.trim()) { err.textContent = '클라이언트: IP와 공유 키를 입력하세요'; return; }
      A.clients = A.clients.filter((c) => !(c.ip === fmtIPv4(ip) && c.proto === ct.value));
      A.clients.push({ name: cn.value.trim(), ip: fmtIPv4(ip), key: ck.value.trim(), proto: ct.value });
      changed();
    };
    const un = h('input', { placeholder: '사용자', size: 10 });
    const up = h('input', { placeholder: '암호', size: 10 });
    const ul = h('input', { placeholder: '1-15', size: 4 });
    const addUser = () => {
      const lvl = ul.value.trim();
      if (!un.value.trim() || !up.value || (lvl && !(+lvl >= 0 && +lvl <= 15))) { err.textContent = '사용자: 이름·암호(권한은 0-15)를 확인하세요'; return; }
      A.users = A.users.filter((u) => u.username !== un.value.trim());
      A.users.push({ username: un.value.trim(), password: up.value, privilege: lvl ? +lvl : null });
      changed();
    };
    const del = (arr, i) => miniBtn('삭제', () => { arr.splice(i, 1); changed(); });
    el.replaceChildren(
      h('h4', {}, 'AAA'), onOff(A, 'AAA 서버 사용', changed),
      h('h4', {}, '클라이언트 (라우터·스위치)'),
      grid(['이름', 'IP', '키', '프로토콜'],
        A.clients.map((c, i) => h('tr', {}, h('td', {}, c.name || ''), h('td', {}, c.ip), h('td', {}, c.key), h('td', {}, PROTO[c.proto] || c.proto), h('td', {}, del(A.clients, i)))),
        h('tr', {}, h('td', {}, cn), h('td', {}, ci), h('td', {}, ck), h('td', {}, ct), h('td', {}, miniBtn('추가', addClient)))),
      h('h4', {}, '사용자'),
      grid(['이름', '암호', '권한'],
        A.users.map((u, i) => h('tr', {}, h('td', {}, u.username), h('td', {}, '•'.repeat(Math.min(8, String(u.password).length))), h('td', {}, u.privilege ?? ''), h('td', {}, del(A.users, i)))),
        h('tr', {}, h('td', {}, un), h('td', {}, up), h('td', {}, ul), h('td', {}, miniBtn('추가', addUser)))),
      err);
  }
  draw();
  return { el };
}

// ---------- server Syslog (received messages) ----------
function syslogPane(ed, dev) {
  const el = h('div', { class: 'ns-pane ns-form' });
  const pad2 = (n) => String(n).padStart(2, '0');
  const at = (t) => { const d = new Date(t); return `${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}`; };
  let shown = -1;
  function draw(force) {
    const S = dev.host.services;
    S.syslog ||= { enabled: false };
    const box = dev.rt.syslog || [];
    if (!force && shown === box.length && el.firstChild) return;
    shown = box.length;
    const changed = () => { ed.net.changed(); draw(true); };
    el.replaceChildren(
      h('h4', {}, 'Syslog'),
      h('div', { class: 'ns-row' }, onOff(S.syslog, 'Syslog 서버 사용 (UDP 514)', changed),
        miniBtn('비우기', () => { dev.rt.syslog = []; draw(true); })),
      box.length
        ? grid(['시각', '보낸 곳', '장비', '메시지'], box.slice().reverse().map((e) => h('tr', {}, h('td', {}, at(e.t)), h('td', {}, e.from), h('td', {}, e.host), h('td', {}, e.msg), h('td', {}))))
        : h('div', { class: 'ns-msg-line' }, '받은 로그가 없습니다'));
  }
  draw(true);
  return { el, refresh: () => draw(false) };
}
