// Editor shell: palette, canvas, floating windows, optional top bar and AI panel.
// createEditor() is shared by index.html (full chrome) and the embed API (minimal chrome).
import { createNetwork } from '../../src/index.js';
import { h, debounce, TYPE_LABEL } from './dom.js';
import { iconSvg } from './icons.js';
import { createCanvas } from './canvas.js';
import { createWindows } from './windows.js';

const TYPES = ['router', 'switch', 'l3switch', 'pc', 'server'];

/**
 * @param {HTMLElement} root container (should have a height)
 * @param {{lab?:object|string, readonly?:boolean, assistant?:boolean, toolbar?:boolean, tools?:Node[], onChange?:(net)=>void}} opts
 *   tools: extra controls of the host page, placed in the top bar after "저장" (toolbar mode only)
 */
export function createEditor(root, opts = {}) {
  const readonly = !!opts.readonly;
  const net = createNetwork();
  const cleanups = [];

  // ---------- layout ----------
  const hintEl = h('div', { class: 'ns-hint', hidden: true });
  const toastEl = h('div', { class: 'ns-toast', role: 'status', hidden: true });
  const emptyEl = h('div', { class: 'ns-empty', hidden: true }, readonly ? '빈 랩입니다' : '왼쪽 팔레트에서 장비를 끌어다 놓거나 클릭한 뒤 캔버스를 클릭하세요');
  const popEl = h('div', { class: 'ns-pop', hidden: true });
  const zoomBar = h('div', { class: 'ns-zoom' });
  const stage = h('div', { class: 'ns-stage' });
  const aiPanel = h('aside', { class: 'ns-ai', hidden: true },
    h('div', { class: 'ns-ai-head' }, h('strong', {}, 'AI 어시스턴트'),
      h('button', { type: 'button', class: 'ns-x', title: '접기', onclick: () => toggleAi(false) }, '›')),
    h('div', { class: 'ns-ai-body' }));
  const aiTab = h('button', { type: 'button', class: 'ns-ai-tab', hidden: true, onclick: () => toggleAi(true) }, 'AI 어시스턴트');
  // The lab's task text (meta.notes): read by the learner, written by whoever makes the lab.
  const notesText = h('div', { class: 'ns-notes-text' });
  const notesEdit = h('textarea', { class: 'ns-notes-edit', hidden: true, 'aria-label': '과제 내용', maxlength: 20000, placeholder: '과제 내용을 적습니다. 이 랩을 여는 사람에게 보입니다.' });
  const notesEditBtn = h('button', { type: 'button', hidden: readonly, onclick: () => editNotes(notesEdit.hidden) }, '편집');
  const notesPanel = h('aside', { class: 'ns-notes closed', 'aria-label': '과제' },
    h('div', { class: 'ns-notes-head' }, h('strong', {}, '과제'), h('span', { class: 'ns-spacer' }), notesEditBtn,
      h('button', { type: 'button', class: 'ns-x', title: '접기', 'aria-label': '과제 접기', onclick: () => toggleNotes(false) }, '›')),
    notesText, notesEdit);
  const notesTab = h('button', { type: 'button', class: 'ns-notes-tab', onclick: () => toggleNotes(true) }, '과제');
  const main = h('div', { class: 'ns-main' });
  const el = h('div', { class: `nsim${readonly ? ' ro' : ''}`, tabindex: '-1' }, main);
  root.replaceChildren(el);

  let popTimer = 0;
  const ed = {
    net, readonly, stage,
    hint(t) { hintEl.textContent = t; hintEl.hidden = !t; },
    toast(t) { toastEl.textContent = t; toastEl.hidden = false; clearTimeout(popTimer); popTimer = setTimeout(() => { toastEl.hidden = true; }, 3200); },
    popup(cx, cy, content) {
      const r = stage.getBoundingClientRect();
      popEl.replaceChildren(content);
      popEl.hidden = false;
      const w = popEl.offsetWidth, ht = popEl.offsetHeight;
      popEl.style.left = `${Math.max(4, Math.min(r.width - w - 4, cx - r.left + 14))}px`;
      popEl.style.top = `${Math.max(4, Math.min(r.height - ht - 4, cy - r.top + 10))}px`;
    },
    closePopup() { popEl.hidden = true; popEl.replaceChildren(); },
    focusRoot() { if (!el.contains(document.activeElement) || document.activeElement.matches('input,textarea,select')) el.focus({ preventScroll: true }); },
    openDevice: (dev) => wins.open(dev),
    flashTrace: (t) => canvas.flashTrace(t),
    layoutChanged: () => notify(),
    onEmpty: (empty) => { emptyEl.hidden = !empty; },
    onTool: (t) => palette.querySelectorAll('[data-tool]').forEach((b) => b.classList.toggle('on', b.dataset.tool === (t.place || t))),
  };

  const canvas = createCanvas(ed);
  const wins = createWindows(ed);
  const zb = (label, title, fn) => h('button', { type: 'button', title, 'aria-label': title, onclick: fn }, label);
  zoomBar.append(zb('+', '확대', () => canvas.zoom(1.2)), zb('−', '축소', () => canvas.zoom(1 / 1.2)), zb('⤢', '전체 보기', () => canvas.fit()));
  stage.append(canvas.el, emptyEl, zoomBar, hintEl, toastEl, wins.el, popEl);

  // ---------- palette ----------
  const palette = h('aside', { class: 'ns-palette', 'aria-label': '장비 팔레트' },
    h('div', { class: 'ns-pal-title' }, '장비'),
    TYPES.map((t) => h('button', {
      type: 'button', class: 'ns-pal-item', draggable: 'true', 'data-tool': t, title: `${TYPE_LABEL[t]} 추가 (끌어다 놓기 또는 클릭 후 캔버스 클릭)`,
      onclick: () => canvas.setTool(canvas.tool.place === t ? 'select' : { place: t }),
      ondragstart: (e) => { e.dataTransfer.setData('text/x-netsim', t); e.dataTransfer.effectAllowed = 'copy'; },
    }, h('span', { html: iconSvg(t, 30) }), h('span', {}, TYPE_LABEL[t]))),
    h('div', { class: 'ns-pal-title' }, '도구'),
    h('button', { type: 'button', class: 'ns-pal-item on', 'data-tool': 'select', onclick: () => canvas.setTool('select') }, h('span', { class: 'ns-glyph' }, '↖'), h('span', {}, '선택')),
    h('button', { type: 'button', class: 'ns-pal-item', 'data-tool': 'link', onclick: () => canvas.setTool(canvas.tool === 'link' ? 'select' : 'link') }, h('span', { class: 'ns-glyph' }, '⌇'), h('span', {}, '케이블')),
    h('div', { class: 'ns-legend' }, [['up', '정상'], ['blk', 'STP 차단'], ['down', '다운']].map(([c, t]) => h('div', {}, h('span', { class: `ns-dot-k ${c}` }), t))));
  stage.addEventListener('dragover', (e) => { if (e.dataTransfer?.types.includes('text/x-netsim')) { e.preventDefault(); e.dataTransfer.dropEffect = 'copy'; } });
  stage.addEventListener('drop', (e) => {
    const t = e.dataTransfer?.getData('text/x-netsim');
    if (TYPES.includes(t) && !readonly) { e.preventDefault(); canvas.addAt(t, e.clientX, e.clientY); }
  });

  // ---------- top bar (full editor only) ----------
  let nameInput = null;
  if (opts.toolbar) {
    const file = h('input', { type: 'file', accept: '.json,application/json', hidden: true });
    file.addEventListener('change', async () => {
      const f = file.files?.[0];
      file.value = '';
      if (!f) return;
      try { load(JSON.parse(await f.text())); ed.toast(`"${net.meta.name}" 을(를) 열었습니다`); } catch (e) { ed.toast(`열기 실패: ${e.message}`); }
    });
    nameInput = h('input', { class: 'ns-labname', 'aria-label': '랩 이름', maxlength: 60 });
    nameInput.addEventListener('change', () => { net.meta.name = nameInput.value.trim() || 'Untitled lab'; notify(); });
    const btn = (label, fn, title) => h('button', { type: 'button', title: title || label, onclick: fn }, label);
    el.prepend(h('header', { class: 'ns-top' },
      h('span', { class: 'ns-brand' }, h('b', {}, 'xOC'), ' NetSim'),
      btn('새 랩', () => { if (confirm('현재 랩을 지우고 새로 시작할까요?')) load({ meta: { name: '새 랩' } }); }),
      btn('열기', () => file.click(), 'JSON 파일 열기'),
      btn('저장', () => download(), 'JSON 파일로 저장'),
      nameInput, file, ...(opts.tools || []),
      h('span', { class: 'ns-spacer' }),
      notesTab, aiTab));
  } else {
    stage.append(notesTab, aiTab);
    notesTab.classList.add('float');
    aiTab.classList.add('float');
  }

  if (!readonly) main.append(palette);
  main.append(stage, notesPanel, aiPanel);

  function toggleNotes(open) {
    notesPanel.classList.toggle('closed', !open);
    notesTab.hidden = open || (readonly && !net.meta.notes);
    if (!open) editNotes(false);
  }
  function editNotes(on) {
    if (readonly) return;
    if (!on && !notesEdit.hidden && notesEdit.value !== (net.meta.notes || '')) { net.meta.notes = notesEdit.value; notify(); }
    notesEdit.hidden = !on; notesText.hidden = on;
    notesEditBtn.textContent = on ? '완료' : '편집';
    if (on) { notesEdit.value = net.meta.notes || ''; notesEdit.focus(); } else showNotes();
  }
  function showNotes() { notesText.textContent = net.meta.notes || (readonly ? '' : '과제 내용이 없습니다. "편집"으로 적을 수 있습니다.'); notesText.classList.toggle('empty', !net.meta.notes); }

  function toggleAi(open, remember = true) {
    aiPanel.classList.toggle('closed', !open);
    aiTab.hidden = open;
    if (remember) try { localStorage.setItem('xoc-netsim:ai-open', open ? '1' : '0'); } catch { /* ignore */ }
  }
  if (opts.assistant !== false) {
    // Loaded only when wanted, so a host that leaves the assistant out need not ship assistant.js at all.
    import('./assistant.js').then((m) => m.createAssistant(ed, aiPanel)).then((a) => {
      if (!a) return;
      let open = true;
      try { open = localStorage.getItem('xoc-netsim:ai-open') !== '0'; } catch { /* ignore */ }
      toggleAi(open && window.innerWidth >= 700, false); // start collapsed on phones
    }).catch(() => { aiPanel.hidden = true; });
  }

  // ---------- events ----------
  const notify = debounce(() => opts.onChange?.(net), 400);
  cleanups.push(net.on((ev) => {
    if (ev.type === 'change') { canvas.schedule(); wins.refresh(); notify(); }
    else if (ev.type === 'topology') { canvas.schedule(); wins.sync(); notify(); }
    else if (ev.type === 'log') wins.log(ev);
  }));

  // keys reach us either inside the editor or on <body> (after a popup button disappears)
  const onKey = (e) => {
    if (!(el.contains(e.target) || e.target === document.body) || e.target.matches?.('input,textarea,select')) return;
    if ((e.key === 'Delete' || e.key === 'Backspace') && !readonly) { e.preventDefault(); canvas.deleteSelection(); }
    else if (e.key === 'Escape') canvas.cancel();
  };
  document.addEventListener('keydown', onKey);
  cleanups.push(() => document.removeEventListener('keydown', onKey));
  const onDocDown = (e) => { if (!popEl.hidden && !popEl.contains(e.target) && !canvas.el.contains(e.target)) ed.closePopup(); };
  document.addEventListener('pointerdown', onDocDown, true);
  cleanups.push(() => document.removeEventListener('pointerdown', onDocDown, true));

  // ---------- load / export ----------
  function load(json) {
    const data = typeof json === 'string' ? JSON.parse(json) : json;
    wins.closeAll();
    canvas.cancel();
    net.load(data || {});
    if (nameInput) nameInput.value = net.meta.name;
    editNotes(false);
    toggleNotes(!!net.meta.notes && window.innerWidth >= 900);   // a lab with a task opens with the task in view
    canvas.render();
    requestAnimationFrame(() => canvas.fit());
    notify();
  }
  function exportLab() { return net.toJSON(); }
  function download() {
    const blob = new Blob([JSON.stringify(exportLab(), null, 2)], { type: 'application/json' });
    const a = h('a', { href: URL.createObjectURL(blob), download: `${(net.meta.name || 'lab').replace(/[\\/:*?"<>|]+/g, '_')}.json` });
    document.body.append(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  }

  try { load(opts.lab || {}); } catch (e) { load({}); ed.toast(`랩을 불러오지 못했습니다: ${e.message}`); }

  return {
    net, el, load,
    export: exportLab,
    download,
    destroy() { cleanups.forEach((f) => f()); notify.cancel(); canvas.destroy(); wins.closeAll(); el.remove(); },
  };
}
