// [voip] IP phone window (status, keypad, call control) and the PC soft phone pane.
// The phone face is an original design: a status screen, a 12-key pad and two keys.
import { placeCall, hangUp, phoneStatus, fmtIPv4, parseIPv4, CALL_RESULTS } from '../../src/index.js';
import { h } from './dom.js';

const KEYS = ['1', '2', '3', '4', '5', '6', '7', '8', '9', '*', '0', '#'];
const ipStr = (v) => (v == null ? '—' : fmtIPv4(v));

// dev: an IP phone, or a PC (soft phone). Returns { el, refresh }.
function dialer(ed, dev) {
  const num = h('input', { class: 'ns-phone-num', inputmode: 'tel', autocomplete: 'off', placeholder: '번호', 'aria-label': '전화번호', maxlength: 24 });
  const line = h('span', { class: 'ns-phone-line' });
  const badge = h('span', { class: 'ns-phone-badge' });
  const main = h('div', { class: 'ns-phone-main', 'aria-live': 'polite' });
  const sub = h('div', { class: 'ns-phone-sub' });
  const result = h('div', { class: 'ns-phone-result' });
  const callBtn = h('button', { type: 'button', class: 'ns-phone-call', title: '통화 (Enter)' }, '통화');
  const endBtn = h('button', { type: 'button', class: 'ns-phone-end', title: '끊기 (Esc)' }, '끊기');
  const clrBtn = h('button', { type: 'button', class: 'ns-phone-clr', title: '한 자리 지우기' }, '←');
  let lastResult = null;

  const dial = () => {
    const n = num.value.replace(/[^0-9*#+]/g, '');
    if (!n) { num.focus(); return; }
    const r = placeCall(ed.net, dev.id, n);
    lastResult = r;
    refresh();
  };
  const end = () => { hangUp(ed.net, dev.id); lastResult = null; refresh(); };
  callBtn.addEventListener('click', dial);
  endBtn.addEventListener('click', end);
  clrBtn.addEventListener('click', () => { num.value = num.value.slice(0, -1); num.focus(); });
  num.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') { e.preventDefault(); dial(); }
    if (e.key === 'Escape') { e.preventDefault(); end(); }
  });
  const pad = h('div', { class: 'ns-phone-keys' }, KEYS.map((k) => h('button', { type: 'button', onclick: () => { num.value += k; num.focus(); } }, k)));

  function refresh() {
    const st = phoneStatus(ed.net, dev.id);
    const reg = !!st?.registered;
    line.textContent = reg ? (st.number ? `내선 ${st.number}` : '내선 없음') : '';
    badge.textContent = reg ? '등록됨' : '등록 안 됨';
    badge.className = `ns-phone-badge ${reg ? 'ok' : 'no'}`;
    sub.textContent = reg ? `${st.cme} · ephone-${st.ephone} · ${ipStr(st.ip)}` : st?.reasonText || '';
    result.className = 'ns-phone-result';
    if (st?.call) {
      const who = ed.net.devices.get(st.call.peer)?.hostname || st.call.peer;
      main.textContent = st.call.direction === 'out' ? `연결됨 · ${st.call.number} (${who})` : `연결됨 · ${st.call.number ?? ''}에서 수신 (${who})`;
      main.className = 'ns-phone-main live';
      result.textContent = '';
    } else {
      main.textContent = reg ? (st.number ? '대기' : '내선 번호가 없습니다 (ephone button)') : '전화를 걸 수 없습니다';
      main.className = 'ns-phone-main';
      if (lastResult && lastResult.result !== 'connected') {
        result.textContent = `${CALL_RESULTS[lastResult.result]}${lastResult.detail ? ` — ${lastResult.detail}` : ''}`;
        result.className = `ns-phone-result ${lastResult.result}`;
      } else result.textContent = '';
    }
    callBtn.disabled = !reg || !st.number;
    endBtn.disabled = !st?.call;
  }

  const el = h('div', { class: 'ns-phone' },
    h('div', { class: 'ns-phone-screen' }, h('div', { class: 'ns-phone-top' }, line, badge), main, sub),
    h('div', { class: 'ns-phone-entry' }, num, clrBtn),
    result,
    pad,
    h('div', { class: 'ns-phone-actions' }, callBtn, endBtn));
  refresh();
  return { el, refresh, focus: () => num.focus() };
}

// details next to the phone face
function infoList(ed, dev) {
  const dl = h('dl', { class: 'ns-phone-info' });
  function refresh() {
    const st = phoneStatus(ed.net, dev.id) || {};
    const rows = [
      ['상태', st.registered ? '등록됨' : `등록 안 됨${st.reasonText ? ` (${st.reasonText})` : ''}`],
      ['내선 번호', st.lines?.length ? st.lines.map((l) => `${l.btn}: ${l.number ?? '—'}${l.name ? ` ${l.name}` : ''}`).join(', ') : '—'],
      ['IP 주소', ipStr(dev.host.ip)],
      ['TFTP 서버', ipStr(st.tftp)],
      ['CUCME', st.cme || '—'],
    ];
    if (dev.type === 'phone') {
      rows.push(['음성 VLAN', st.voiceVlan ?? '없음 (태그 없이 동작)']);
      rows.push(['전원', dev.rt.power === 'poe' ? 'PoE (스위치 포트)' : dev.rt.power === 'adapter' ? '전원 어댑터' : '없음']);
      rows.push(['MAC', dev.iface('Switch')?.mac || '—']);
    }
    dl.replaceChildren(...rows.flatMap(([k, v]) => [h('dt', {}, k), h('dd', {}, String(v))]));
  }
  refresh();
  return { el: dl, refresh };
}

// manual TFTP server (empty: DHCP option 150)
function tftpField(ed, cfg) {
  const inp = h('input', { placeholder: 'DHCP 옵션 150 사용', value: cfg.tftp || '', size: 14 });
  const msg = h('span', { class: 'ns-msg-line' });
  const save = h('button', { type: 'button', class: 'ns-mini' }, '적용');
  save.addEventListener('click', () => {
    const v = inp.value.trim();
    if (v && parseIPv4(v) == null) { msg.className = 'ns-msg-line err'; msg.textContent = 'IPv4 주소 형식이 아닙니다'; return; }
    cfg.tftp = v || null;
    msg.className = 'ns-msg-line';
    msg.textContent = v ? '적용했습니다' : 'DHCP 옵션 150을 씁니다';
    ed.net.changed();
  });
  return h('div', { class: 'ns-row' }, h('span', { class: 'ns-msg-line' }, 'TFTP 서버(수동)'), inp, save, msg);
}

export function phonePane(ed, dev) {
  const S = (dev.host.services.phone ||= { adapter: false, tftp: null });
  const d = dialer(ed, dev);
  const info = infoList(ed, dev);
  const adapter = h('input', { type: 'checkbox', checked: !!S.adapter, onchange: (e) => { S.adapter = e.target.checked; ed.net.changed(); } });
  const el = h('div', { class: 'ns-pane ns-phone-pane' },
    d.el,
    h('div', { class: 'ns-phone-side' },
      info.el,
      h('h4', {}, '설정'),
      h('label', { class: 'ns-check' }, adapter, ' 전원 어댑터 사용 (PoE 없는 포트)'),
      tftpField(ed, S),
      h('div', { class: 'ns-msg-line' }, 'Switch 포트는 스위치에, PC 포트는 PC에 연결합니다.')));
  return { el, refresh: () => { adapter.checked = !!S.adapter; d.refresh(); info.refresh(); }, onShow: d.focus };
}

// PC: Cisco IP Communicator style soft phone (registers with the PC's own address)
export function softphonePane(ed, dev) {
  const el = h('div', { class: 'ns-pane ns-phone-pane' });
  let d = null, info = null;
  function draw() {
    const S = dev.host.services;
    const on = !!S.cipc?.enabled;
    const box = h('input', { type: 'checkbox', checked: on, onchange: (e) => {
      S.cipc = { ...(S.cipc || {}), enabled: e.target.checked };
      ed.net.changed();
      draw();
    } });
    const head = h('div', { class: 'ns-phone-side' },
      h('label', { class: 'ns-check' }, box, ' 소프트폰(CIPC) 사용'),
      h('div', { class: 'ns-msg-line' }, 'PC의 IP 주소로 CUCME에 등록합니다. TFTP 서버는 DHCP 옵션 150 또는 아래 주소를 씁니다.'));
    if (!on) { d = info = null; el.replaceChildren(head); return; }
    d = dialer(ed, dev);
    info = infoList(ed, dev);
    head.append(tftpField(ed, S.cipc), info.el);
    el.replaceChildren(d.el, head);
  }
  draw();
  return { el, refresh: () => { d?.refresh(); info?.refresh(); } };
}
