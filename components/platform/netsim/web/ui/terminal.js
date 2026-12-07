// Terminal component wrapping a core session (IOS CLI or host command prompt).
// IOS-like keys: ? = context help (line kept), Tab = complete, Ctrl+Z = end,
// Ctrl+L = clear, Ctrl+C = abort line, Up/Down = history. Multi-line paste runs line by line.
import { h } from './dom.js';

const MAX_NODES = 1500; // scrollback limit (text chunks)

export function createTerminal(session, { onTrace } = {}) {
  const out = h('div', { class: 'ns-term-out' });
  const pr = h('span', { class: 'ns-term-pr' });
  const inp = h('input', { class: 'ns-term-in', spellcheck: 'false', autocomplete: 'off', autocapitalize: 'off', 'aria-label': '명령 입력' });
  const row = h('div', { class: 'ns-term-row' }, pr, inp);
  const el = h('div', { class: 'ns-term' }, out, row);
  const hist = [];
  let hi = 0;
  let busy = false; // while true, syslog lines are queued so they print after the command output
  const queued = [];
  let seenTrace = null;

  function write(text) {
    if (text == null || text === '') return;
    String(text).split('\x0c').forEach((part, i) => {
      if (i > 0) out.textContent = ''; // form feed = clear screen
      if (part) out.append(part.endsWith('\n') ? part : `${part}\n`);
    });
    while (out.childNodes.length > MAX_NODES) out.firstChild.remove();
    el.scrollTop = el.scrollHeight;
  }

  // Refresh prompt / password masking / closed state from the session.
  function sync() {
    if (session.closed) { row.hidden = true; write('[세션이 종료되었습니다]'); return; }
    pr.textContent = session.prompt();
    inp.type = session.isSecret?.() ? 'password' : 'text';
    el.scrollTop = el.scrollHeight;
  }

  function exec(line, echo = true) {
    const secret = session.isSecret?.();
    if (echo) write(pr.textContent + (secret ? '' : line));
    if (!secret && line.trim()) { hist.push(line); if (hist.length > 100) hist.shift(); }
    hi = hist.length;
    busy = true;
    let res;
    try { res = session.input(line); } catch (e) { res = `% UI error: ${e.message}`; }
    busy = false;
    write(res);
    queued.splice(0).forEach(write);
    sync();
    const t = session.remote?.lastTrace || session.lastTrace;
    if (t && t !== seenTrace) { seenTrace = t; onTrace?.(t); }
  }

  const isIos = () => !session.dev?.isHost || !!session.remote;

  inp.addEventListener('keydown', (e) => {
    if (e.isComposing) return; // Korean IME composition in progress
    const k = e.key;
    if (k === 'Enter') { e.preventDefault(); const v = inp.value; inp.value = ''; exec(v); return; }
    if (k === 'Tab') {
      e.preventDefault();
      const r = session.complete?.(inp.value);
      if (r != null) inp.value = r;
      return;
    }
    if (k === 'ArrowUp' || k === 'ArrowDown') {
      e.preventDefault();
      if (session.isSecret?.() || !hist.length) return;
      hi = Math.max(0, Math.min(hist.length, hi + (k === 'ArrowUp' ? -1 : 1)));
      inp.value = hist[hi] ?? '';
      return;
    }
    if (e.ctrlKey && !e.altKey) {
      const c = k.toLowerCase();
      if (c === 'z' && isIos()) { e.preventDefault(); write(`${pr.textContent}${inp.value}^Z`); inp.value = ''; exec('end', false); }
      else if (c === 'l') { e.preventDefault(); out.textContent = ''; }
      else if (c === 'c' && inp.selectionStart === inp.selectionEnd) { e.preventDefault(); write(`${pr.textContent}${inp.value}^C`); inp.value = ''; }
    }
  });

  // '?' shows context help at once and keeps the line (IOS behaviour). Done on 'input'
  // so it also works for IME / synthetic typing that never produces a '?' keydown.
  inp.addEventListener('input', () => {
    const v = inp.value, i = v.indexOf('?');
    if (i < 0 || session.isSecret?.()) return;
    const line = v.slice(0, i);
    write(pr.textContent + line + '?');
    write(session.help?.(line) || '');
    inp.value = line + v.slice(i + 1);
    inp.setSelectionRange(i, i);
    sync();
  });

  // Pasting several lines (e.g. a config block) runs each complete line.
  inp.addEventListener('paste', (e) => {
    const text = e.clipboardData?.getData('text') || '';
    if (!/\r?\n/.test(text)) return;
    e.preventDefault();
    const lines = (inp.value + text).split(/\r?\n/);
    inp.value = lines.pop();
    for (const l of lines) exec(l);
  });

  // Click anywhere focuses the input, unless the user is selecting text to copy.
  el.addEventListener('click', () => { if (!String(window.getSelection?.() || '')) inp.focus({ preventScroll: true }); });

  return {
    el,
    session,
    start() { write(session.start?.()); sync(); },
    focus() { inp.focus({ preventScroll: true }); },
    log(msg) { if (busy) queued.push(msg); else write(msg); },
    run: exec,
    write(text) { write(text); sync(); }, // [ops] output from outside a command (Break, power cycle)
  };
}
