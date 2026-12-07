// Simulation mode: event list, step player, protocol filter, "PDU 추가" tool and packet
// markers that travel along the links. Forwarding is computed at once by the core
// (src/engine/trace.js records it); this module only replays the recorded events.
import { h, s, shortIf } from './dom.js';
import { startSim, stopSim, sendPdu, untraced } from '../../src/sim.js';

const ORDER = ['ARP', 'ND', 'ICMP', 'ICMPv6', 'DHCP', 'DNS', 'TCP', 'HTTP', 'Telnet', 'SSH', 'UDP', 'GRE', 'NTP', 'Syslog', 'SNMP', 'RADIUS', 'TACACS+'];
const SPEEDS = [['0.5', '0.5배'], ['1', '1배'], ['2', '2배'], ['4', '4배']];
const STEP_MS = 650;
const RESULT_KO = { create: '생성', forward: '전달', flood: '플러딩', deliver: '수신', drop: '버림' };
const fmtTime = (t) => (t / 1000).toFixed(3);

/**
 * @param {object} ed editor context (net, hint, toast, ...)
 * @param {object} canvas canvas api (el)
 * @param {{sim?: boolean, onSim?: (events: object[]) => void}} opts
 */
export function createSim(ed, canvas, opts = {}) {
  const { net } = ed;
  let on = false;
  let tracer = null;
  let offTracer = null;
  let cursor = -1;          // index into groups(); -1 = before the first step
  let playing = false;
  let timer = 0;
  let speed = 1;
  let raf = 0;
  let listRaf = 0;
  let seen = 0;             // events already shown (auto-play starts at the new ones)
  let selected = null;      // event shown in the detail view
  let pdu = null;           // PDU tool state: {} waiting for source, {from} waiting for target
  let atEnd = true;         // cursor on the last step (new events then play automatically)
  let rows = new Map();     // event -> <tr>
  const hidden = new Set(); // protocols filtered out

  // ---------- packet layer on the canvas (inside the pan/zoom group) ----------
  const fx = s('g', { class: 'ns-fx', 'aria-hidden': 'true' });
  canvas.el.firstElementChild?.append(fx);

  // ---------- DOM ----------
  const button = h('button', { type: 'button', class: 'ns-sim-btn', 'aria-pressed': 'false', title: '시뮬레이션 모드: 패킷 흐름을 기록하고 단계별로 재생', onclick: () => setOn(!on) }, '시뮬레이션');
  const btn = (label, title, fn) => h('button', { type: 'button', class: 'ns-mini', title, 'aria-label': title, onclick: fn }, label);
  const playBtn = btn('▶', '재생', () => (playing ? pause() : play()));
  const speedSel = h('select', { 'aria-label': '재생 속도', title: '재생 속도' }, SPEEDS.map(([v, t]) => h('option', { value: v, selected: v === '1' }, t)));
  speedSel.addEventListener('change', () => { speed = Number(speedSel.value) || 1; });
  const pduBtn = h('button', { type: 'button', class: 'ns-mini', 'aria-pressed': 'false', title: '출발 장비와 목적지 장비를 차례로 눌러 ICMP 에코 하나를 보냅니다', onclick: () => setPdu(pdu ? null : {}) }, 'PDU 추가');
  const status = h('span', { class: 'ns-sim-status' });
  const filters = h('div', { class: 'ns-sim-filter', role: 'group', 'aria-label': '프로토콜 필터' });
  const tbody = h('tbody');
  const list = h('div', { class: 'ns-sim-list' },
    h('table', { class: 'ns-table ns-sim-table' },
      h('thead', {}, h('tr', {}, ['순번', '시간(초)', '이전 장비', '현재 장비', '종류'].map((x) => h('th', {}, x)))), tbody));
  const empty = h('div', { class: 'ns-sim-empty' }, 'PC 명령 프롬프트나 장비 CLI에서 ping, tracert, telnet, nslookup, curl을 실행하거나 "PDU 추가"로 패킷을 보내면 여기에 기록됩니다.');
  const detail = h('div', { class: 'ns-sim-detail', hidden: true });
  const panel = h('aside', { class: 'ns-sim', hidden: true, 'aria-label': '시뮬레이션' },
    h('div', { class: 'ns-sim-head' }, h('strong', {}, '시뮬레이션'), h('span', { class: 'ns-spacer' }),
      h('button', { type: 'button', class: 'ns-x', title: '실시간 모드로', 'aria-label': '시뮬레이션 끄기', onclick: () => setOn(false) }, '×')),
    h('p', { class: 'ns-sim-note' }, '제어 평면(OSPF hello, STP BPDU, 라우팅 갱신)은 설정 즉시 수렴한 것으로 계산하며 재생하지 않습니다.'),
    h('div', { class: 'ns-sim-ctl' },
      btn('⏮', '처음으로', () => reset()),
      btn('◀', '한 단계 뒤', () => { pause(); step(-1); }),
      playBtn,
      btn('▶|', '한 단계 앞', () => { pause(); step(1); }),
      speedSel, h('span', { class: 'ns-spacer' }), pduBtn,
      btn('지우기', '기록 지우기', () => clear())),
    status, filters, list, empty, detail);

  // ---------- events and steps ----------
  const events = () => tracer?.events || [];
  const visible = () => events().filter((e) => !hidden.has(e.proto));
  function groups() {
    const ts = [];
    for (const e of visible()) if (ts[ts.length - 1] !== e.time) ts.push(e.time);
    return [...new Set(ts)].sort((a, b) => a - b);
  }

  function setOn(v) {
    v = !!v;
    if (v === on) return;
    on = v;
    button.setAttribute('aria-pressed', String(on));
    button.classList.toggle('on', on);
    panel.hidden = !on;
    if (on) {
      tracer = startSim(net);
      offTracer = tracer.on(() => scheduleList());
      seen = tracer.events.length;
      cursor = groups().length - 1;
    } else {
      setPdu(null);
      pause();
      offTracer?.(); offTracer = null;
      stopSim(net);
      tracer = null;
      cursor = -1; selected = null;
      fx.replaceChildren();
    }
    renderList();
    report();
  }

  function clear() {
    pause();
    tracer?.clear();
    seen = 0; cursor = -1; selected = null;
    fx.replaceChildren();
    renderList();
    report();
  }

  function reset() { pause(); cursor = -1; fx.replaceChildren(); markRows(); }

  function play() {
    if (!groups().length) return;
    if (cursor >= groups().length - 1) { cursor = -1; fx.replaceChildren(); }
    playing = true;
    playBtn.textContent = '⏸'; playBtn.title = '일시정지'; playBtn.setAttribute('aria-label', '일시정지');
    tick();
  }
  function pause() {
    playing = false;
    clearTimeout(timer);
    playBtn.textContent = '▶'; playBtn.title = '재생'; playBtn.setAttribute('aria-label', '재생');
  }
  function tick() {
    if (!playing) return;
    if (!step(1)) { pause(); return; }
    timer = setTimeout(tick, STEP_MS / speed + 60);
  }

  // move the cursor one group; returns false at either end
  function step(dir) {
    const g = groups();
    const next = cursor + dir;
    if (next < -1 || next >= g.length) return false;
    cursor = next;
    if (cursor < 0) fx.replaceChildren();
    else showGroup(g[cursor], dir > 0);
    markRows();
    return true;
  }

  // ---------- canvas markers ----------
  function pos(id) { const d = net.devices.get(id); return d ? { x: d.x, y: d.y } : null; }
  function marker(e) {
    const m = s('g', { class: `ns-pkt ${e.result || ''}`, 'data-proto': e.proto },
      s('rect', { x: -9, y: -6.5, width: 18, height: 13, rx: 2 }),
      s('path', { d: 'M-9 -6.5 L0 1 L9 -6.5' }));
    if (e.result === 'drop') m.append(s('text', { class: 'ns-pkt-mark', x: 11, y: -6 }, '✕'));
    else if (e.result === 'deliver') m.append(s('text', { class: 'ns-pkt-mark', x: 11, y: -6 }, '✓'));
    m.append(s('title', {}, `${e.seq}. ${e.proto} ${e.info || ''}`));
    m.addEventListener('click', () => select(e));
    return m;
  }
  function showGroup(time, animate) {
    cancelAnimationFrame(raf);
    fx.replaceChildren();
    const items = [];
    for (const e of visible()) {
      if (e.time !== time) continue;
      const b = pos(e.at.dev);
      if (!b) continue;
      const a = e.last && e.last.dev !== e.at.dev ? pos(e.last.dev) : null;
      const m = marker(e);
      fx.append(m);
      items.push({ m, a: a || b, b, moving: !!a });
    }
    const place = (k) => {
      for (const it of items) {
        const x = it.a.x + (it.b.x - it.a.x) * k, y = it.a.y + (it.b.y - it.a.y) * k;
        it.m.setAttribute('transform', `translate(${x.toFixed(1)} ${y.toFixed(1)})`);
      }
    };
    if (!animate || !items.some((i) => i.moving)) { place(1); return; }
    const t0 = performance.now(), dur = STEP_MS / speed;
    const frame = (now) => {
      const k = Math.min(1, (now - t0) / dur);
      place(k < 0.5 ? 2 * k * k : 1 - 2 * (1 - k) * (1 - k));
      if (k < 1) raf = requestAnimationFrame(frame);
    };
    place(0);
    raf = requestAnimationFrame(frame);
  }

  // ---------- list, filter, detail ----------
  function scheduleList() {
    if (listRaf) return;
    listRaf = requestAnimationFrame(() => {
      listRaf = 0;
      const n = events().length;
      const firstNew = n > seen ? events()[seen]?.time : null;
      const idle = !playing && atEnd;
      seen = n;
      renderList();
      report();
      // new traffic plays at once when the player was idle at the end of the list
      if (firstNew != null && idle) {
        const k = groups().findIndex((t) => t >= firstNew);
        if (k >= 0) { cursor = k - 1; play(); }
      }
    });
  }

  function renderFilters() {
    const present = new Set(events().map((e) => e.proto));
    const protos = [...present].sort((a, b) => (ORDER.indexOf(a) + 1 || 99) - (ORDER.indexOf(b) + 1 || 99));
    filters.replaceChildren(
      ...(protos.length ? [h('button', { type: 'button', class: 'ns-mini', onclick: () => { const all = protos.every((p) => !hidden.has(p)); protos.forEach((p) => (all ? hidden.add(p) : hidden.delete(p))); cursor = -1; fx.replaceChildren(); renderList(); } }, '전체')] : []),
      ...protos.map((p) => {
        const cb = h('input', { type: 'checkbox', checked: !hidden.has(p) });
        cb.addEventListener('change', () => { if (cb.checked) hidden.delete(p); else hidden.add(p); cursor = -1; fx.replaceChildren(); renderList(); });
        return h('label', { class: 'ns-sim-chip', 'data-proto': p }, cb, h('span', { class: 'ns-sim-sw' }), p);
      }));
  }

  function renderList() {
    renderFilters();
    const all = events();
    const vis = visible();
    empty.hidden = all.length > 0;
    list.hidden = !all.length;
    rows = new Map();
    tbody.replaceChildren(...vis.map((e) => {
      const tr = h('tr', { tabindex: '0', 'data-seq': e.seq },
        h('td', {}, e.seq), h('td', {}, fmtTime(e.time)),
        h('td', {}, e.last ? e.last.dev : '-'), h('td', {}, e.at.dev),
        h('td', {}, h('span', { class: 'ns-sim-kind', 'data-proto': e.proto, title: e.info }, e.proto), e.result ? h('span', { class: `ns-sim-res ${e.result}` }, RESULT_KO[e.result] || '') : null));
      tr.addEventListener('click', () => select(e));
      tr.addEventListener('keydown', (ev) => { if (ev.key === 'Enter') select(e); });
      rows.set(e, tr);
      return tr;
    }));
    if (selected && !all.includes(selected)) selected = null;
    markRows();
    renderDetail();
  }

  // step highlight and counters without rebuilding the table
  function markRows() {
    const all = events();
    const g = groups();
    const curT = cursor >= 0 ? g[cursor] : null;
    atEnd = cursor >= g.length - 1;
    let first = null;
    for (const [e, tr] of rows) {
      const cur = curT === e.time;
      tr.className = `${cur ? 'cur' : curT != null && e.time < curT ? 'done' : ''}${selected === e ? ' sel' : ''}`;
      if (cur && !first) first = tr;
    }
    if (first && playing) first.scrollIntoView({ block: 'nearest' });
    status.textContent = all.length
      ? `이벤트 ${all.length}개${rows.size !== all.length ? ` (표시 ${rows.size}개)` : ''} · 단계 ${cursor + 1} / ${g.length}${tracer?.dropped ? ` · 한도를 넘어 ${tracer.dropped}개는 기록하지 않음` : ''}`
      : '';
  }

  function layerList(title, layers) {
    return h('div', { class: 'ns-sim-layers' }, h('h5', {}, title),
      layers?.length
        ? layers.map((l) => h('div', { class: 'ns-sim-layer' }, h('span', { class: 'ns-sim-lv' }, l.layer), h('span', {}, h('b', {}, l.name), ' ', l.text)))
        : h('div', { class: 'ns-msg-line' }, '없음'));
  }

  function renderDetail() {
    const e = selected;
    detail.hidden = !e;
    if (!e) { detail.replaceChildren(); return; }
    const where = e.last
      ? `${e.last.dev} ${shortIf(e.last.if || '')} → ${e.at.dev} ${shortIf(e.at.if || '')}`
      : `${e.at.dev}${e.at.if ? ` ${shortIf(e.at.if)}` : ''} (장비 안)`;
    detail.replaceChildren(
      h('div', { class: 'ns-sim-dhead' },
        h('span', { class: 'ns-sim-kind', 'data-proto': e.proto }, e.proto),
        h('strong', {}, `${e.seq}번 · ${fmtTime(e.time)}초`), h('span', { class: 'ns-spacer' }),
        h('button', { type: 'button', class: 'ns-x', 'aria-label': '상세 닫기', onclick: () => { selected = null; markRows(); renderDetail(); } }, '×')),
      h('div', { class: 'ns-sim-where' }, where),
      e.info ? h('div', { class: 'ns-msg-line' }, e.info) : null,
      h('div', { class: 'ns-sim-io' }, layerList('들어온 계층', e.in), layerList('나간 계층', e.out)),
      h('h5', {}, '장비 안 결정'),
      e.decisions.length ? h('ol', { class: 'ns-sim-dec' }, e.decisions.map((d) => h('li', {}, d))) : h('div', { class: 'ns-msg-line' }, '없음'));
  }

  function select(e) {
    selected = e;
    pause();
    const g = groups();
    const k = g.indexOf(e.time);
    if (k >= 0) { cursor = k; showGroup(e.time, false); }
    markRows();
    renderDetail();
  }

  // ---------- PDU tool ----------
  function setPdu(v) {
    pdu = v;
    pduBtn.setAttribute('aria-pressed', String(!!pdu));
    pduBtn.classList.toggle('on', !!pdu);
    ed.hint(pdu ? (pdu.from ? `PDU 추가: ${pdu.from} → 목적지 장비를 누르세요 (Esc 취소)` : 'PDU 추가: 출발 장비를 누르세요 (Esc 취소)') : '');
  }
  const onCanvasClick = (e) => {
    if (!pdu) return;
    const id = e.target.closest?.('[data-dev]')?.dataset.dev;
    if (!id) return;
    e.stopPropagation();
    if (!pdu.from) { setPdu({ from: id }); return; }
    if (id === pdu.from) { ed.toast('출발 장비와 다른 장비를 누르세요'); return; }
    const from = pdu.from;
    setPdu(null);
    const r = sendPdu(net, from, id);
    if (r.error) ed.toast(`PDU: ${r.error}`);
    else ed.toast(`PDU ${from} → ${id} (${r.dst}): ${r.ok ? '에코 응답 받음' : r.r === 'U' ? '목적지 도달 불가' : r.r === 'TTL' ? 'TTL 만료' : '응답 없음'}`);
  };
  canvas.el.addEventListener('click', onCanvasClick, true);
  const onKey = (e) => { if (e.key === 'Escape' && pdu) setPdu(null); };
  document.addEventListener('keydown', onKey);

  // ---------- host notifications ----------
  let reportTimer = 0;
  function report() {
    if (!opts.onSim) return;
    clearTimeout(reportTimer);
    reportTimer = setTimeout(() => { try { opts.onSim({ on, events: events().slice() }); } catch { /* host errors are ignored */ } }, 150);
  }

  if (opts.sim) setOn(true);

  return {
    button, panel,
    clear,
    // public API (editor.sim / mount().sim)
    api: {
      get on() { return on; },
      enable: (v = true) => setOn(v),
      events: () => events().slice(),
      clear,
      pdu: (from, to) => (on ? sendPdu(net, from, to) : untraced(net, () => sendPdu(net, from, to))),
    },
    destroy() {
      pause();
      cancelAnimationFrame(raf); cancelAnimationFrame(listRaf); clearTimeout(reportTimer);
      canvas.el.removeEventListener('click', onCanvasClick, true);
      document.removeEventListener('keydown', onKey);
      offTracer?.();
      if (on) stopSim(net);
      fx.remove();
    },
  };
}
