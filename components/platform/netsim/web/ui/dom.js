// Minimal DOM helpers: h() builds HTML elements, s() builds SVG elements.
const SVGNS = 'http://www.w3.org/2000/svg';

function build(el, attrs, kids) {
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2), v);
    else if (k === 'text') el.textContent = v;
    else if (k === 'html') el.innerHTML = v;
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const c of kids.flat(Infinity)) if (c != null && c !== false) el.append(c.nodeType ? c : String(c));
  return el;
}

export const h = (tag, attrs, ...kids) => build(document.createElement(tag), attrs, kids);
export const s = (tag, attrs, ...kids) => build(document.createElementNS(SVGNS, tag), attrs, kids);

export function debounce(fn, ms) {
  let t = null;
  const d = (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); };
  d.cancel = () => clearTimeout(t);
  return d;
}

// Short interface names for labels: GigabitEthernet0/1 -> Gi0/1
const SHORT = [['TenGigabitEthernet', 'Te'], ['GigabitEthernet', 'Gi'], ['FastEthernet', 'Fa'], ['Ethernet', 'Et'], ['Serial', 'Se']];
export function shortIf(name) {
  for (const [full, sh] of SHORT) if (name.startsWith(full)) return sh + name.slice(full.length);
  return name;
}

export const TYPE_LABEL = { router: '라우터', switch: 'L2 스위치', l3switch: 'L3 스위치', pc: 'PC', server: '서버', phone: 'IP 전화기' }; // [voip] phone
