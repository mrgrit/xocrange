// [ops] Device window extras: power cycle and Break for the router/switch console,
// TFTP and FTP tabs for servers (file lists the routers copy to and from).
import { powerCycle, sendBreak, syncSession } from '../../src/index.js';
import { tftpStore, ftpStore, storePut, textFile } from '../../src/engine/storage.js';
import { h } from './dom.js';

// Wraps the CLI pane: a small bar above the terminal, Ctrl+Break (or Pause) in the terminal.
export function opsCliPane(ed, dev, pane) {
  const t = pane.t;
  const note = h('span', { class: 'ns-ops-note' });
  const say = (msg) => { note.textContent = msg || ''; };
  const doBreak = () => {
    const out = sendBreak(ed.net, dev.id);
    if (out == null) { say('Break를 무시했다. IOS가 이미 동작 중이다. 전원을 껐다 켠 직후(부팅 중)에 보낸다.'); return; }
    syncSession(t.session);
    t.write(`${out || ''}`);
    say(dev.type === 'router' ? 'ROM 모니터(rommon)로 들어갔다.' : '부트 로더(switch:)로 들어갔다.');
  };
  const doPower = () => {
    const out = powerCycle(ed.net, dev.id);
    syncSession(t.session);
    t.write(out);
    say('부팅 중이다. 지금 Break를 보내면 부팅을 멈춘다. 콘솔에 입력하면 부팅이 끝난 것으로 본다.');
    t.focus();
  };
  const bar = h('div', { class: 'ns-ops-bar' },
    h('button', { type: 'button', class: 'ns-mini', title: '저장하지 않고 전원을 껐다 켠다', onclick: doPower }, '전원 껐다 켜기'),
    h('button', { type: 'button', class: 'ns-mini', title: dev.type === 'router' ? 'Break 신호 (Ctrl+Break)' : 'Mode 단추 (Ctrl+Break)', onclick: doBreak }, dev.type === 'router' ? 'Break' : 'Mode 단추'),
    note);
  t.el.addEventListener('keydown', (e) => {
    if (e.key === 'Pause' || e.key === 'Cancel' || (e.ctrlKey && e.code === 'Pause')) { e.preventDefault(); doBreak(); }
  }, true);
  t.el.addEventListener('keydown', (e) => { if (e.key === 'Enter') say(''); });
  const el = h('div', { class: 'ns-ops-cli' }, bar, t.el);
  return { ...pane, el };
}

// ---------- server file stores ----------
const fmtSize = (n) => Number(n).toLocaleString('en-US');

function fileTable(store, changed, view) {
  const rows = store.files.map((f, i) => h('tr', {},
    h('td', {}, f.name), h('td', { class: 'ns-num' }, fmtSize(f.size)), h('td', {}, f.kind === 'image' ? 'IOS 이미지' : '텍스트'),
    h('td', {},
      f.content != null ? h('button', { type: 'button', class: 'ns-mini', onclick: () => view(f) }, '보기') : null,
      h('button', { type: 'button', class: 'ns-mini', onclick: () => { store.files.splice(i, 1); changed(); } }, '삭제'))));
  return h('div', { class: 'ns-scroll-x' }, h('table', { class: 'ns-table' },
    h('thead', {}, h('tr', {}, ['파일 이름', '크기(바이트)', '종류'].map((x) => h('th', {}, x)), h('th', {}))),
    h('tbody', {}, rows.length ? rows : h('tr', {}, h('td', { colspan: 4 }, '파일이 없습니다')))));
}

function filePane(ed, dev, kind) {
  const el = h('div', { class: 'ns-pane ns-form' });
  const err = h('div', { class: 'ns-msg-line err' });
  const pre = h('pre', { class: 'ns-ops-pre', hidden: true });
  let sig = '';
  const store = () => (kind === 'tftp' ? tftpStore(dev) : ftpStore(dev));
  const signature = () => { const s = store(); return JSON.stringify([s.enabled, s.files.map((f) => [f.name, f.size]), s.users?.map((u) => u.username)]); };
  function draw() {
    const S = store();
    sig = signature();
    const changed = () => { ed.net.changed(); draw(); };
    const view = (f) => { pre.hidden = false; pre.textContent = `${f.name}\n\n${f.content}`; };
    err.textContent = '';
    const fn = h('input', { placeholder: '파일 이름', size: 16 });
    const fc = h('textarea', { rows: 3, placeholder: '내용(설정 파일 등)', class: 'ns-ops-text' });
    const addFile = () => {
      const name = fn.value.trim();
      if (!name || /[\s/]/.test(name)) { err.textContent = '파일 이름에 공백이나 / 를 쓸 수 없습니다'; return; }
      storePut(S, textFile(name, fc.value));
      changed();
    };
    const parts = [
      h('h4', {}, kind === 'tftp' ? 'TFTP' : 'FTP'),
      h('label', { class: 'ns-switch' }, h('input', { type: 'checkbox', checked: !!S.enabled, onchange: (e) => { S.enabled = e.target.checked; changed(); } }),
        kind === 'tftp' ? ' TFTP 서버 사용 (UDP 69)' : ' FTP 서버 사용 (TCP 21)'),
    ];
    if (kind === 'ftp') {
      const un = h('input', { placeholder: '사용자', size: 10 });
      const up = h('input', { placeholder: '암호', size: 10 });
      const addUser = () => {
        if (!un.value.trim() || !up.value) { err.textContent = 'FTP 계정: 사용자와 암호를 입력하세요'; return; }
        S.users = S.users.filter((u) => u.username !== un.value.trim());
        S.users.push({ username: un.value.trim(), password: up.value });
        changed();
      };
      parts.push(h('h4', {}, '계정'), h('div', { class: 'ns-scroll-x' }, h('table', { class: 'ns-table' },
        h('thead', {}, h('tr', {}, h('th', {}, '사용자'), h('th', {}, '암호'), h('th', {}))),
        h('tbody', {}, S.users.map((u, i) => h('tr', {}, h('td', {}, u.username), h('td', {}, '•'.repeat(Math.min(8, String(u.password).length))),
          h('td', {}, h('button', { type: 'button', class: 'ns-mini', onclick: () => { S.users.splice(i, 1); changed(); } }, '삭제')))),
        h('tr', {}, h('td', {}, un), h('td', {}, up), h('td', {}, h('button', { type: 'button', class: 'ns-mini', onclick: addUser }, '추가')))))));
    }
    parts.push(h('h4', {}, '파일'), fileTable(S, changed, view),
      h('div', { class: 'ns-row' }, fn, h('button', { type: 'button', class: 'ns-mini', onclick: addFile }, '파일 추가')), fc, err, pre);
    el.replaceChildren(...parts);
  }
  draw();
  // redraw only when the store changed (a router copied a file), not while typing
  return { el, refresh: () => { if (signature() !== sig) draw(); } };
}

export function opsServerPanes(ed, dev) {
  return [['TFTP', filePane(ed, dev, 'tftp')], ['FTP', filePane(ed, dev, 'ftp')]];
}
