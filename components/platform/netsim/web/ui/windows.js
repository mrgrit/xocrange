// Floating device windows: CLI for routers/switches; desktop (IP config),
// command prompt and services for PCs/servers. Several can be open at once.
import { openTerminal, parseIPv4, fmtIPv4 } from '../../src/index.js';
import { h, TYPE_LABEL } from './dom.js';
import { createTerminal } from './terminal.js';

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
      close() { wins.delete(dev); el.remove(); },
      setTitle() { title.textContent = `${dev.hostname} · ${TYPE_LABEL[dev.type]}`; },
      log(msg) { if (term && !dev.isHost) term.log(msg); },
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

    const makeTerm = () => {
      const t = createTerminal(openTerminal(ed.net, dev.id), { onTrace: ed.flashTrace });
      t.start();
      return { el: t.el, onShow: () => t.focus(), t };
    };
    if (dev.isHost) {
      addPane('데스크톱', ipPane(ed, dev));
      addPane('명령 프롬프트', makeTerm());
      if (dev.type === 'server') addPane('서비스', servicesPane(ed, dev));
    } else {
      const p = makeTerm();
      term = p.t;
      addPane('CLI', p);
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
    show(dev.isHost && dev.type === 'pc' ? 1 : 0); // PCs open on the command prompt
    return api;
  }

  return {
    el: layer,
    open,
    // close windows of removed devices, retitle renamed ones
    sync() { for (const [dev, w] of wins) { if (ed.net.devices.get(dev.id) !== dev) w.close(); else w.setTitle(); } },
    refresh() { for (const w of wins.values()) w.refresh(); },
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
    msg.className = 'ns-msg-line';
    msg.textContent = !dhcp ? '' : H.lease?.apipa ? 'DHCP 서버 응답 없음 — 자동 사설 주소(APIPA) 사용 중' : H.ip == null ? 'DHCP 주소 없음 (링크 확인)' : 'DHCP로 받은 주소입니다';
    dirty = false;
  }
  function lock(on) { for (const i of [ip, mask, gw, dns]) i.readOnly = on; }

  for (const i of [ip, mask, gw, dns]) i.addEventListener('input', () => { dirty = true; });
  rDhcp.addEventListener('change', () => { lock(true); dirty = true; });
  rStatic.addEventListener('change', () => { lock(false); dirty = true; });

  apply.addEventListener('click', () => {
    const err = (t) => { msg.className = 'ns-msg-line err'; msg.textContent = t; };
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
    const P = ['serverPool', '', '', '', '255.255.255.0', '100'].map((v, i) => h('input', { value: v, placeholder: ['이름', '게이트웨이', 'DNS', '시작 IP', '마스크', '최대'][i], size: i === 5 ? 4 : 11 }));
    const addPool = () => {
      const [name, g, d, st, m, max] = P.map((i) => i.value.trim());
      const start = parseIPv4(st), prefix = parseMask(m);
      const gateway = g ? parseIPv4(g) : null, dnsIp = d ? parseIPv4(d) : null;
      if (!name || start == null || prefix == null || (g && gateway == null) || (d && dnsIp == null) || !(+max > 0)) { err.textContent = 'DHCP 풀: 시작 IP·마스크·최대 수를 확인하세요'; return; }
      S.dhcp.pools.push({ name, gateway, dns: dnsIp, start, prefix, max: +max });
      changed();
    };

    el.replaceChildren(
      h('h4', {}, 'HTTP'), toggle(S.http, '웹 서버 사용'),
      h('h4', {}, 'DNS'), toggle(S.dns, 'DNS 서버 사용'),
      table(['이름', '유형', '주소'],
        S.dns.records.map((r, i) => h('tr', {}, h('td', {}, r.name), h('td', {}, r.type), h('td', {}, typeof r.addr === 'number' ? fmtIPv4(r.addr) : r.addr), h('td', {}, del(S.dns.records, i)))),
        h('tr', {}, h('td', {}, rn), h('td', {}, rt), h('td', {}, ra), h('td', {}, h('button', { type: 'button', class: 'ns-mini', onclick: addRec }, '추가')))),
      h('h4', {}, 'DHCP'), toggle(S.dhcp, 'DHCP 서버 사용'),
      h('div', { class: 'ns-scroll-x' }, table(['풀 이름', '게이트웨이', 'DNS', '시작 IP', '마스크', '최대'],
        S.dhcp.pools.map((p, i) => h('tr', {}, [p.name, ipOrNull(p.gateway), ipOrNull(p.dns), ipOrNull(p.start), maskOf(p.prefix ?? 24), p.max ?? 256].map((x) => h('td', {}, x)), h('td', {}, del(S.dhcp.pools, i)))),
        h('tr', {}, P.map((i) => h('td', {}, i)), h('td', {}, h('button', { type: 'button', class: 'ns-mini', onclick: addPool }, '추가'))))),
      err);
  }
  draw();
  return { el };
}
