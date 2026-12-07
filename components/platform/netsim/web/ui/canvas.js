// Topology canvas: SVG with pan/zoom, draggable devices, cable tool, selection,
// context menus and link-state dots. Device nodes are keyed so they survive re-renders.
import { h, s, shortIf, TYPE_LABEL } from './dom.js';
import { ICONS } from './icons.js';
import { wirelessLines, hasWireless } from './wireless.js'; // [wifi]

const DOT = 46;   // distance of the link-end dot from the device centre
const LBL = 68;   // distance of the port label

// up/up = green, any VLAN blocked by STP = amber, otherwise red
export function portState(dev, ifn) {
  const rt = dev?.iface(ifn)?.rt || {};
  if (rt.err || rt.status !== 'up' || rt.proto !== 'up') return 'down';
  if (Object.values(rt.stp || {}).some((v) => v?.state === 'BLK')) return 'blk';
  return 'up';
}

export function createCanvas(ed) {
  const { net } = ed;
  const view = { x: 0, y: 0, k: 1 };
  const vp = s('g');
  const linksG = s('g');
  const nodesG = s('g');
  const rubber = s('line', { class: 'ns-rubber', visibility: 'hidden' });
  vp.append(linksG, rubber, nodesG);
  const svg = s('svg', { class: 'ns-canvas', role: 'application', 'aria-label': '네트워크 토폴로지' }, vp);
  const nodes = new Map(); // Device -> <g>
  let sel = null;          // {dev} | {link}
  let tool = 'select';     // 'select' | 'link' | {place: type}
  let linkA = null;        // first cable end {dev, if}
  let drag = null;         // {dev?, pan?, sx, sy, ox, oy, moved}
  let hot = new Set();     // link ids highlighted after a ping
  let hotTimer = null;
  let raf = 0;

  const toWorld = (cx, cy) => {
    const r = svg.getBoundingClientRect();
    return { x: (cx - r.left - view.x) / view.k, y: (cy - r.top - view.y) / view.k };
  };
  const devAt = (t) => net.devices.get(t.closest?.('[data-dev]')?.dataset.dev);
  const linkAt = (t) => { const id = t.closest?.('[data-link]')?.dataset.link; return id ? net.links.find((l) => l.id === id) : null; };

  function applyView() {
    vp.setAttribute('transform', `translate(${view.x} ${view.y}) scale(${view.k})`);
    const g = 24 * view.k;
    svg.style.backgroundSize = `${g}px ${g}px`;
    svg.style.backgroundPosition = `${view.x}px ${view.y}px`;
  }

  // ---------- rendering ----------
  function renderNode(d) {
    let g = nodes.get(d);
    if (!g) {
      g = s('g', { class: 'ns-node' });
      g.append(s('rect', { class: 'ns-halo', x: -30, y: -30, width: 60, height: 60, rx: 10 }), s('g', { html: ICONS[d.type] || '' }), s('text', { class: 'ns-label', y: 38 }), s('title'));
      nodes.set(d, g);
      nodesG.append(g);
    }
    g.dataset.dev = d.id;
    g.setAttribute('transform', `translate(${d.x} ${d.y})`);
    g.classList.toggle('sel', sel?.dev === d);
    g.classList.toggle('pick', !!linkA && linkA.dev === d.id);
    g.querySelector('text').textContent = d.hostname;
    g.lastChild.textContent = `${d.hostname} (${TYPE_LABEL[d.type]})`; // <title> tooltip
  }

  function renderLinks() {
    linksG.replaceChildren(...net.links.map((l) => {
      const A = net.devices.get(l.a.dev), B = net.devices.get(l.b.dev);
      if (!A || !B) return null;
      const dx = B.x - A.x, dy = B.y - A.y, len = Math.hypot(dx, dy) || 1, ux = dx / len, uy = dy / len;
      const end = (D, ifn, sign) => {
        const st = portState(D, ifn);
        const off = Math.min(len / 2 - 4, LBL);
        return [
          s('circle', { class: `ns-dot ${st}`, cx: D.x + sign * ux * Math.min(DOT, len / 3), cy: D.y + sign * uy * Math.min(DOT, len / 3), r: 4.5 }),
          s('text', { class: 'ns-port', x: D.x + sign * ux * off - uy * 9, y: D.y + sign * uy * off + ux * 9 + 3 }, shortIf(ifn)),
        ];
      };
      const cls = `ns-link${l.kind === 'serial' ? ' serial' : ''}${sel?.link === l ? ' sel' : ''}${hot.has(l.id) ? ' hot' : ''}`;
      return s('g', { class: cls, 'data-link': l.id },
        s('line', { class: 'ns-hit', x1: A.x, y1: A.y, x2: B.x, y2: B.y }),
        s('line', { class: 'ns-wire', x1: A.x, y1: A.y, x2: B.x, y2: B.y }),
        end(A, l.a.if, 1), end(B, l.b.if, -1));
    }));
    linksG.prepend(...wirelessLines(net)); // [wifi] association (dashed) and CAPWAP join (dotted) lines
  }

  function render() {
    cancelAnimationFrame(raf); raf = 0;
    for (const [d, g] of nodes) if (net.devices.get(d.id) !== d) { g.remove(); nodes.delete(d); }
    if (sel?.dev && net.devices.get(sel.dev.id) !== sel.dev) sel = null;
    if (sel?.link && !net.links.includes(sel.link)) sel = null;
    for (const d of net.devices.values()) renderNode(d);
    renderLinks();
    ed.onEmpty?.(net.devices.size === 0);
  }
  const schedule = () => { if (!raf) raf = requestAnimationFrame(render); };

  // ---------- tools ----------
  function hint() {
    if (tool === 'link') ed.hint(linkA ? `${linkA.dev} ${shortIf(linkA.if)} → 연결할 상대 장비를 클릭하세요 (Esc 취소)` : '케이블: 첫 번째 장비를 클릭하세요 (Esc 취소)');
    else if (tool.place) ed.hint(`${TYPE_LABEL[tool.place]}: 놓을 위치를 클릭하세요 (Esc 취소)`);
    else ed.hint('');
  }
  function setTool(t) {
    tool = t; linkA = null; rubber.setAttribute('visibility', 'hidden');
    svg.dataset.tool = t.place ? 'place' : t;
    hint(); ed.onTool?.(t); render();
  }
  function cancel() { ed.closePopup(); if (tool !== 'select') setTool('select'); }

  function addAt(type, cx, cy) {
    const p = toWorld(cx, cy);
    try { const d = net.addDevice(type, undefined, { x: Math.round(p.x), y: Math.round(p.y) }); sel = { dev: d }; render(); ed.layoutChanged(); } catch (e) { ed.toast(e.message); }
  }

  // Port chooser: one free port is picked automatically, otherwise a popup.
  function choosePort(dev, cx, cy, mustSerial, cb) {
    const free = net.freePorts(dev.id).filter((p) => mustSerial == null || p.startsWith('Serial') === mustSerial);
    if (!free.length) { ed.toast(`${dev.hostname}: 사용 가능한 포트가 없습니다`); return; }
    if (dev.ports.length === 1) { cb(free[0]); return; }
    const list = h('div', { class: 'ns-ports' }, dev.ports.map((p) => h('button', {
      type: 'button', disabled: !free.includes(p), title: p,
      onclick: () => { ed.closePopup(); ed.focusRoot(); cb(p); },
    }, shortIf(p))));
    ed.popup(cx, cy, h('div', {}, h('div', { class: 'ns-pop-title' }, `${dev.hostname} 포트 선택`), list));
  }

  function linkClick(dev, cx, cy) {
    if (!linkA) {
      choosePort(dev, cx, cy, null, (p) => { linkA = { dev: dev.id, if: p }; hint(); render(); });
      return;
    }
    if (dev.id === linkA.dev) { ed.toast('같은 장비끼리는 연결할 수 없습니다'); return; }
    choosePort(dev, cx, cy, linkA.if.startsWith('Serial'), (p) => {
      try { net.connect(linkA.dev, linkA.if, dev.id, p); } catch (e) { ed.toast(`연결 실패: ${e.message}`); }
      linkA = null; rubber.setAttribute('visibility', 'hidden'); hint(); render();
    });
  }

  function remove(target) {
    if (target?.dev) { net.removeDevice(target.dev.id); }
    else if (target?.link) { net.disconnect(target.link.id); }
    sel = null; render();
  }

  function rename(dev, cx, cy) {
    const inp = h('input', { value: dev.id, maxlength: 32, 'aria-label': '새 이름' });
    const ok = () => {
      const v = inp.value.trim();
      if (!v || v === dev.id) { ed.closePopup(); return; }
      if (!/^[A-Za-z0-9_.-]+$/.test(v)) { ed.toast('이름은 영문/숫자/_ . - 만 사용할 수 있습니다'); return; }
      if (!net.renameDevice(dev.id, v)) { ed.toast('이미 있는 이름입니다'); return; }
      // keep the IOS hostname in step with the device name
      if (!dev.isHost) { dev.cfg.hostname = v; net.changed(); }
      ed.closePopup(); render(); ed.layoutChanged();
    };
    inp.addEventListener('keydown', (e) => { if (e.key === 'Enter' && !e.isComposing) ok(); });
    ed.popup(cx, cy, h('div', { class: 'ns-rename' }, h('div', { class: 'ns-pop-title' }, '이름 변경'), inp, h('button', { type: 'button', onclick: ok }, '확인')));
    setTimeout(() => { inp.focus(); inp.select(); });
  }

  function menu(items, cx, cy) {
    ed.popup(cx, cy, h('div', { class: 'ns-menu' }, items.map(([label, fn]) => h('button', { type: 'button', onclick: () => { ed.closePopup(); fn(); } }, label))));
  }

  // ---------- pointer handling ----------
  svg.addEventListener('pointerdown', (e) => {
    if (e.button !== 0) return;
    ed.closePopup();
    ed.focusRoot();
    const dev = devAt(e.target), link = linkAt(e.target);
    if (tool.place) { addAt(tool.place, e.clientX, e.clientY); if (!e.shiftKey) setTool('select'); return; }
    if (dev) {
      sel = { dev }; render();
      if (tool === 'select' && !ed.readonly) { const p = toWorld(e.clientX, e.clientY); drag = { dev, ox: p.x - dev.x, oy: p.y - dev.y, sx: e.clientX, sy: e.clientY }; }
      return;
    }
    sel = link ? { link } : null; render();
    drag = { pan: true, sx: e.clientX, sy: e.clientY, ox: view.x, oy: view.y };
  });

  svg.addEventListener('pointermove', (e) => {
    if (linkA) {
      const A = net.devices.get(linkA.dev), p = toWorld(e.clientX, e.clientY);
      if (A) { rubber.setAttribute('x1', A.x); rubber.setAttribute('y1', A.y); rubber.setAttribute('x2', p.x); rubber.setAttribute('y2', p.y); rubber.setAttribute('visibility', 'visible'); }
    }
    if (!drag) return;
    if (!drag.moved) {
      if (Math.hypot(e.clientX - drag.sx, e.clientY - drag.sy) < 4) return;
      drag.moved = true;
      svg.setPointerCapture(e.pointerId); // capture only once a real drag starts so dblclick still targets the node
    }
    if (drag.pan) { view.x = drag.ox + e.clientX - drag.sx; view.y = drag.oy + e.clientY - drag.sy; applyView(); return; }
    const p = toWorld(e.clientX, e.clientY);
    drag.dev.x = Math.round(p.x - drag.ox); drag.dev.y = Math.round(p.y - drag.oy);
    renderNode(drag.dev); renderLinks();
  });

  const endDrag = () => {
    if (drag?.moved && drag.dev) { ed.layoutChanged(); if (hasWireless(net)) net.changed(); } // [wifi] distance decides association
    drag = null;
  };
  svg.addEventListener('pointerup', endDrag);
  svg.addEventListener('pointercancel', endDrag);

  svg.addEventListener('click', (e) => {
    const dev = devAt(e.target);
    if (tool === 'link' && dev && !ed.readonly) linkClick(dev, e.clientX, e.clientY);
  });
  svg.addEventListener('dblclick', (e) => { const dev = devAt(e.target); if (dev && tool === 'select') ed.openDevice(dev); });

  svg.addEventListener('contextmenu', (e) => {
    const dev = devAt(e.target), link = linkAt(e.target);
    if (!dev && !link) return;
    e.preventDefault();
    sel = dev ? { dev } : { link }; render();
    const items = [];
    if (dev) items.push(['열기', () => ed.openDevice(dev)]);
    if (!ed.readonly) {
      if (dev) items.push(['이름 변경', () => rename(dev, e.clientX, e.clientY)], ['케이블 연결', () => { setTool('link'); linkClick(dev, e.clientX, e.clientY); }], ['삭제', () => remove({ dev })]);
      else items.push(['연결 해제', () => remove({ link })]);
    }
    menu(items, e.clientX, e.clientY);
  });

  svg.addEventListener('wheel', (e) => {
    e.preventDefault();
    zoomAt(Math.exp(-e.deltaY * 0.0015), e.clientX, e.clientY);
  }, { passive: false });

  function zoomAt(f, cx, cy) {
    const r = svg.getBoundingClientRect();
    if (cx == null) { cx = r.left + r.width / 2; cy = r.top + r.height / 2; }
    const p = toWorld(cx, cy);
    view.k = Math.min(3, Math.max(0.25, view.k * f));
    view.x = cx - r.left - p.x * view.k; view.y = cy - r.top - p.y * view.k;
    applyView();
  }

  // Centre and scale so every device is visible.
  function fit() {
    const r = svg.getBoundingClientRect();
    const ds = [...net.devices.values()];
    if (!ds.length || !r.width) { view.x = 0; view.y = 0; view.k = 1; applyView(); return; }
    const xs = ds.map((d) => d.x), ys = ds.map((d) => d.y);
    const x0 = Math.min(...xs) - 70, x1 = Math.max(...xs) + 70, y0 = Math.min(...ys) - 60, y1 = Math.max(...ys) + 70;
    view.k = Math.min(1.4, Math.max(0.25, Math.min(r.width / (x1 - x0), r.height / (y1 - y0))));
    view.x = (r.width - (x0 + x1) * view.k) / 2; view.y = (r.height - (y0 + y1) * view.k) / 2;
    applyView();
  }

  // Highlight the links a ping travelled through (first successful probe).
  function flashTrace(probes) {
    const pr = (probes || []).find((p) => p.r === '!') || probes?.[0];
    const ids = new Set();
    for (const hop of pr?.trace || []) {
      const steps = hop.path?.length ? hop.path.filter((x) => x.outPhys).map((x) => [x.dev, x.outPhys]) : [[hop.from, hop.out]];
      for (const [d, i] of steps) {
        const l = net.links.find((k) => (k.a.dev === d && k.a.if === i) || (k.b.dev === d && k.b.if === i));
        if (l) ids.add(l.id);
      }
    }
    if (!ids.size) return;
    hot = ids; renderLinks();
    clearTimeout(hotTimer);
    hotTimer = setTimeout(() => { hot = new Set(); renderLinks(); }, 2500);
  }

  applyView();
  return {
    el: svg, render, schedule, setTool, cancel, fit, flashTrace, addAt,
    zoom: (f) => zoomAt(f),
    deleteSelection: () => { if (sel && !ed.readonly) remove(sel); },
    get tool() { return tool; },
    destroy() { cancelAnimationFrame(raf); clearTimeout(hotTimer); },
  };
}
