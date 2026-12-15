// The Core's page for the network simulator (ADR 0018, ADR 0029).
// The simulator runs in this browser. Nothing here grades or calls a model (the assistant of the source project is not
// shipped; grading belongs to the Assessor module). A lab may be kept on the Core (ADR 0029): `#lab=<id>` opens one of
// the account's own labs and saves every change back; `#watch=<id>` shows an agent account's lab to an administrator,
// read only, and follows its changes. Without either, the work in progress stays in this browser as before.
import { createEditor } from '../web/ui/app.js';

const app = document.getElementById('app');
const make = (tag, attrs = {}, ...kids) => {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs)) node.setAttribute(key, value);
  node.append(...kids);
  return node;
};

let session = {};
try { session = await (await fetch('/core/api/session', { credentials: 'same-origin' })).json(); } catch { session = {}; }
const name = session.authenticated && /^[a-z][a-z0-9_-]{2,31}$/.test(session.username) ? session.username : '';
async function api(path, body) {
  const options = body === undefined ? { credentials: 'same-origin', headers: { Accept: 'application/json' } }
    : { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json', 'X-CSRFToken': session.csrf_token || '' }, body: JSON.stringify(body) };
  const response = await fetch('/core/api/' + path, options);
  const value = await response.json().catch(() => ({}));
  if (!response.ok) { const error = new Error(value.error || String(response.status)); error.value = value; error.status = response.status; throw error; }
  return value;
}
// Another lab is another page load: the editor is made once, for one lab.
const go = (hash) => { if (location.hash.slice(1) === hash) location.reload(); else location.hash = hash; };
window.addEventListener('hashchange', () => location.reload());
const read = (key) => { try { return JSON.parse(localStorage.getItem(key) || 'null'); } catch { return null; } };
const write = (key, value) => { try { localStorage.setItem(key, JSON.stringify(value)); return true; } catch { return false; } };
const when = (at) => { const d = new Date(at); return isNaN(d) ? '' : d.toLocaleTimeString('ko-KR', { hour12: false }); };

// In the hash, not the query: the ingress refuses a query string on /core/ paths.
const query = new URLSearchParams(location.hash.slice(1));
const ID = /^[0-9a-f-]{36}$/;
const wantOwn = ID.test(query.get('lab') || '') ? query.get('lab') : null;
const wantWatch = ID.test(query.get('watch') || '') ? query.get('watch') : null;
const key = 'xoc-netsim:autosave:' + (name || 'guest');
const saved = make('span', { class: 'xc-saved', role: 'status' });

// The list of labs on the Core: own labs, and for an administrator the labs of agent accounts.
let list = { labs: [], watch: [] };
if (name) { try { list = await api('netsim/labs'); } catch { /* the list stays empty; the browser copy still works */ } }
let current = null;          // {id, revision, title, read_only, owner, agent_module}
let document0 = null;
const openId = wantOwn || wantWatch;
if (openId) {
  try {
    const lab = await api('netsim/labs/' + openId);
    if (Boolean(wantWatch) === Boolean(lab.read_only)) { current = lab; document0 = lab.document; }
  } catch { current = null; }
}

const picker = make('select', { class: 'xc-labs', 'aria-label': 'Core에 저장한 랩' });
picker.append(make('option', { value: '' }, '이 브라우저의 작업(자동 저장)'));
const group = (label, rows, kind) => {
  if (!rows.length) return;
  const g = make('optgroup', { label });
  for (const row of rows) {
    const o = make('option', { value: kind + ':' + row.id }, row.read_only ? `${row.title} · ${row.owner}` : row.title);
    if (current && current.id === row.id) o.selected = true;
    g.append(o);
  }
  picker.append(g);
};
group('Core에 저장한 랩', list.labs, 'lab');
group('에이전트 랩 · 보기 전용', list.watch, 'watch');
picker.addEventListener('change', () => {
  const [kind, id] = picker.value.split(':');
  go(id ? `${kind}=${id}` : '');
});
const keep = make('button', { type: 'button', class: 'xc-keep', title: '지금 랩을 Core에 새 랩으로 저장합니다' }, current && !current.read_only ? 'Core에 저장됨' : 'Core에 저장');
const drop = make('button', { type: 'button', class: 'xc-drop', title: 'Core에서 이 랩을 지웁니다' }, '삭제');
keep.hidden = !name || Boolean(current && current.read_only);
keep.disabled = Boolean(current);
drop.hidden = !current || current.read_only;

let loading = false;
let timer = 0;
let stale = false;
function status(text) { saved.textContent = text; }
let last = document0 ? JSON.stringify(document0) : '';   // what the Core holds: protocol timers alone change nothing to save
async function push(net) {
  if (!current || current.read_only || stale) return;
  const doc = net.toJSON();
  const text = JSON.stringify(doc);
  if (text === last) { status(`Core에 저장됨 · r${current.revision}`); return; }
  try {
    const title = (net.meta.name || '').trim().slice(0, 80) || '이름 없는 랩';
    const result = await api(`netsim/labs/${current.id}/save`, { document: text, revision: current.revision, title });
    current.revision = result.revision;
    last = text;
    status(`Core에 저장됨 · r${current.revision} · ${when(new Date())}`);
  } catch (error) {
    if (error.status === 409) { stale = true; status('다른 곳에서 이 랩이 바뀌었습니다. 다시 열어 최신 상태를 불러오세요.'); }
    else status('Core에 저장하지 못했습니다: ' + error.message);
  }
}

const editor = createEditor(app, {
  lab: current ? document0 : read(key),
  readonly: Boolean(current && current.read_only),
  theme: 'light',
  toolbar: true,
  assistant: false,
  grading: false,
  tools: [picker, keep, drop, saved],
  onChange: (net) => {
    if (loading) return;
    if (current) {
      if (current.read_only) return;
      clearTimeout(timer);
      timer = setTimeout(() => push(net), 1200);
      return;
    }
    status(write(key, net.toJSON()) ? '이 브라우저에 자동 저장됨' : '자동 저장하지 못했습니다. "저장"으로 파일에 남기세요.');
  },
});
window.netsim = editor;

keep.addEventListener('click', async () => {
  keep.disabled = true;
  try {
    const doc = editor.export();
    delete doc.checks;
    const title = (editor.net.meta.name || '').trim().slice(0, 80) || '이름 없는 랩';
    const lab = await api('netsim/labs', { title, document: JSON.stringify(doc) });   // one string field: see ADR 0029
    go(`lab=${lab.id}`);
  } catch (error) {
    keep.disabled = false;
    status(error.message === 'too_many_labs' ? 'Core에 저장할 수 있는 랩은 50개까지입니다. 안 쓰는 랩을 지우세요.' : 'Core에 저장하지 못했습니다: ' + error.message);
  }
});
drop.addEventListener('click', async () => {
  if (!current || !confirm(`"${current.title}" 랩을 Core에서 지웁니다.`)) return;
  try { await api(`netsim/labs/${current.id}/delete`, {}); go(''); } catch (error) { status('지우지 못했습니다: ' + error.message); }
});

if (current && current.read_only) {
  // An agent's lab: follow its changes (the agent's tool server saves after every change).
  status(`보기 전용 · ${current.owner} · r${current.revision} · ${when(current.updated_at)}`);
  setInterval(async () => {
    if (document.hidden) return;
    try {
      const lab = await api('netsim/labs/' + current.id);
      if (lab.revision === current.revision) return;
      loading = true;
      try { editor.load(lab.document); } finally { loading = false; }
      current = lab;
      status(`보기 전용 · ${lab.owner} · r${lab.revision} · ${when(lab.updated_at)} 변경 반영`);
    } catch { status('에이전트 랩을 다시 읽지 못했습니다.'); }
  }, 3000);
} else if (current) {
  status(`Core에 저장된 랩 · r${current.revision}`);
} else if (openId) {
  status('그 랩을 열 수 없습니다. 이 브라우저의 작업을 엽니다.');
}

const brand = app.querySelector('.ns-brand');
if (brand) brand.textContent = '네트워크 시뮬레이터';      // the screen's name in the Core, not the source project's
if (window.parent !== window) document.documentElement.classList.add('xc-embedded');
