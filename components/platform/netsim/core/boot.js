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

const name = await account();
const key = 'xoc-netsim:autosave:' + (name || 'guest');
const saved = make('span', { class: 'xc-saved', role: 'status' });

// The labs that come with the Core are opened from the screen's own "실습" list (labs/index.json): tasks without
// their grading items. The grading button stays off whatever a lab file carries.
const editor = createEditor(app, {
  lab: read(key),
  theme: 'light',
  toolbar: true,
  assistant: false,
  grading: false,
  tools: [saved],
  onChange: (net) => {
    saved.textContent = write(key, net.toJSON()) ? '이 브라우저에 자동 저장됨' : '자동 저장하지 못했습니다. "저장"으로 파일에 남기세요.';
  },
});
window.netsim = editor;
const brand = app.querySelector('.ns-brand');
if (brand) brand.textContent = '네트워크 시뮬레이터';      // the screen's name in the Core, not the source project's
if (window.parent !== window) document.documentElement.classList.add('xc-embedded');
