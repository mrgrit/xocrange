// Renders a lab's task text. The text is plain with a few light conventions:
//   [제목] line          -> section heading
//   | a | b | rows        -> table (a |---| row is the header separator)
//   - item / 1. item      -> lists (indented items nest one level)
//   `code`                -> inline code
// Built with DOM nodes only (never innerHTML), so any text in a lab file stays inert.
import { h } from './dom.js';

function inline(text) {
  const out = [];
  const re = /`([^`]+)`/g;
  let last = 0, m;
  while ((m = re.exec(text))) {
    if (m.index > last) out.push(text.slice(last, m.index));
    out.push(h('code', {}, m[1]));
    last = re.lastIndex;
  }
  if (last < text.length) out.push(text.slice(last));
  return out;
}

const isRow = (l) => /^\s*\|.*\|\s*$/.test(l);
const isSep = (l) => /^\s*\|[\s:|-]+\|\s*$/.test(l) && l.includes('-');
const cells = (l) => l.trim().replace(/^\||\|$/g, '').split('|').map((c) => c.trim());

export function renderNotes(el, text) {
  el.replaceChildren();
  const lines = String(text).replace(/\r/g, '').split('\n');
  let list = null;
  const endList = () => { list = null; };
  for (let k = 0; k < lines.length; k++) {
    const line = lines[k];
    if (!line.trim()) { endList(); continue; }
    if (isRow(line)) {
      endList();
      const rows = [];
      while (k < lines.length && isRow(lines[k])) rows.push(lines[k++]);
      k--;
      const hasHead = rows.length > 1 && isSep(rows[1]);
      const body = rows.filter((r) => !isSep(r));
      const table = h('table', { class: 'ns-nt-table' });
      body.forEach((r, n) => {
        const tag = hasHead && n === 0 ? 'th' : 'td';
        table.append(h('tr', {}, ...cells(r).map((c) => h(tag, {}, ...inline(c)))));
      });
      el.append(h('div', { class: 'ns-nt-tablewrap' }, table));
      continue;
    }
    const head = /^\s*\[([^\]]+)\]\s*(.*)$/.exec(line);
    if (head) {
      endList();
      el.append(h('h4', { class: 'ns-nt-h' }, head[1]));
      if (head[2]) el.append(h('p', {}, ...inline(head[2])));
      continue;
    }
    const item = /^(\s*)(?:[-•*]|(\d+)[.)])\s+(.*)$/.exec(line);
    if (item) {
      const nested = item[1].length >= 2;
      const ordered = item[2] != null;
      if (!list || list.ordered !== ordered || (nested && !list.el.lastElementChild)) {
        if (!nested || !list) { list = { ordered, el: h(ordered ? 'ol' : 'ul', { class: 'ns-nt-list' }) }; el.append(list.el); }
      }
      const li = h('li', {}, ...inline(item[3]));
      if (nested && list.el.lastElementChild) {
        let sub = list.el.lastElementChild.querySelector(':scope > ul');
        if (!sub) { sub = h('ul', { class: 'ns-nt-list' }); list.el.lastElementChild.append(sub); }
        sub.append(li);
      } else {
        if (ordered && item[2]) list.el.start = list.el.children.length ? list.el.start : Number(item[2]);
        list.el.append(li);
      }
      continue;
    }
    endList();
    el.append(h('p', {}, ...inline(line.trim())));
  }
}
