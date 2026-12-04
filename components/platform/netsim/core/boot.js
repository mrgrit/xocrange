// The Core's page for the network simulator (ADR 0018).
// The simulator runs in this browser only: nothing is sent to the Core, and nothing here grades or calls a model
// (the assistant of the source project is not shipped; grading belongs to the Assessor module).
import { createEditor } from '../web/ui/app.js';

const app = document.getElementById('app');
const make = (tag, attrs = {}, ...kids) => {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs)) node.setAttribute(key, value);
  node.append(...kids);
  return node;
};

// The work in progress is kept in this browser, apart for each Core account that uses it.
async function account() {
  try {
    const response = await fetch('/core/api/session', { credentials: 'same-origin' });
    const session = await response.json();
    return session.authenticated && /^[a-z][a-z0-9_-]{2,31}$/.test(session.username) ? session.username : '';
  } catch { return ''; }
}
const read = (key) => { try { return JSON.parse(localStorage.getItem(key) || 'null'); } catch { return null; } };
const write = (key, value) => { try { localStorage.setItem(key, JSON.stringify(value)); return true; } catch { return false; } };

async function labs() {
  try {
    const response = await fetch('labs/index.json');
    const list = (await response.json()).labs;
    return Array.isArray(list) ? list.filter((lab) => /^[a-z0-9][a-z0-9-]{0,40}$/.test(lab.id)) : [];
  } catch { return []; }
}

const [name, examples] = await Promise.all([account(), labs()]);
const key = 'xoc-netsim:autosave:' + (name || 'guest');
const saved = make('span', { class: 'xc-saved', role: 'status' });
const picker = make('select', { class: 'xc-labs', 'aria-label': '예제 랩 열기' }, make('option', { value: '' }, '예제 랩 열기…'),
  ...examples.map((lab) => make('option', { value: lab.id }, `${lab.title} (장비 ${lab.devices}대)`)));
picker.hidden = !examples.length;

let editor = null;
picker.addEventListener('change', async () => {
  const lab = examples.find((item) => item.id === picker.value);
  picker.value = '';
  if (!lab || !editor) return;
  if (editor.net.devices.size && !confirm(`지금 랩 대신 "${lab.title}"을(를) 엽니다. 파일로 저장하지 않은 내용은 사라집니다.`)) return;
  try {
    const response = await fetch(`labs/${lab.id}.json`);
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    editor.load(await response.json());
  } catch (error) { saved.textContent = `예제 랩을 열지 못했습니다 (${error.message})`; }
});

editor = createEditor(app, {
  lab: read(key),
  toolbar: true,
  assistant: false,
  tools: [picker, saved],
  onChange: (net) => {
    saved.textContent = write(key, net.toJSON()) ? '이 브라우저에 자동 저장됨' : '자동 저장하지 못했습니다. "저장"으로 파일에 남기세요.';
  },
});
window.netsim = editor;
const brand = app.querySelector('.ns-brand');
if (brand) brand.textContent = '네트워크 시뮬레이터';      // the screen's name in the Core, not the source project's
if (window.parent !== window) document.documentElement.classList.add('xc-embedded');
