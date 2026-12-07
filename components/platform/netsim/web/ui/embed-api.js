// Embedding API.
//  1) Direct:  import { mount } from '.../web/ui/embed-api.js';
//              const lab = mount(el, { lab, readonly, assistant }); lab.net / lab.load(json) / lab.export() / lab.destroy()
//  2) iframe:  web/embed.html?lab=<url>&readonly=1  + postMessage protocol (all types prefixed "netsim:")
//       in : netsim:load {lab} | netsim:export | netsim:run {device, commands[]}   (optional `id` is echoed back)
//       out: netsim:ready | netsim:exported {lab} | netsim:result {output|error} | netsim:change {lab} (debounced)
//       sim: in netsim:sim {on?, clear?, pdu?: {from, to}} | netsim:sim-events  ->  out netsim:sim-events {on, events}  // [sim]
//            (also sent on its own, debounced, whenever new events are recorded; ?sim=1 starts in simulation mode)
import { runCommands } from '../../src/index.js';
import { createEditor } from './app.js';

// Inject netsim.css once (resolved relative to this module, so it works from any host page).
function ensureCss() {
  if (document.querySelector('link[data-netsim-css]')) return;
  const href = new URL('../netsim.css', import.meta.url).href;
  if ([...document.styleSheets].some((s) => s.href === href)) return;
  const l = document.createElement('link');
  l.rel = 'stylesheet'; l.href = href; l.dataset.netsimCss = '';
  document.head.append(l);
}

export function mount(element, { lab = null, readonly = false, assistant = false, theme = 'light', onChange, sim = false, onSim } = {}) {
  ensureCss();
  const ed = createEditor(element, { lab, readonly, assistant, theme, toolbar: false, onChange, sim, onSim }); // [sim] sim, onSim
  return { net: ed.net, load: ed.load, export: ed.export, destroy: ed.destroy, setTheme: ed.setTheme, sim: ed.sim }; // [sim] sim api
}

// Boot inside embed.html (iframe mode).
export async function bootIframe(element = document.getElementById('app')) {
  const q = new URLSearchParams(location.search);
  const allowed = q.get('origin') || '*'; // optionally pin the parent origin
  const post = (msg, target = window.parent, origin = allowed) => {
    if (target && target !== window) target.postMessage(msg, origin === 'null' ? '*' : origin);
  };
  const exportLab = () => api?.export();

  let api = null;
  let lab = null, loadErr = null;
  if (q.get('lab')) {
    try {
      const r = await fetch(q.get('lab'));
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      lab = await r.json();
    } catch (e) { loadErr = e; }
  }
  api = mount(element, {
    lab,
    readonly: q.get('readonly') === '1',
    assistant: q.get('assistant') === '1',
    theme: q.get('theme') || 'light',
    onChange: () => post({ type: 'netsim:change', lab: exportLab() }),
    sim: q.get('sim') === '1', // [sim]
    onSim: (st) => post({ type: 'netsim:sim-events', on: st.on, events: st.events }), // [sim]
  });
  if (loadErr) console.warn('netsim: could not load lab', loadErr);

  window.addEventListener('message', (e) => {
    const d = e.data;
    if (!d || typeof d.type !== 'string' || !d.type.startsWith('netsim:')) return;
    if (d.type === 'netsim:theme') { api.setTheme(d.theme); return; } // host switched light/dark
    if (allowed !== '*' && e.origin !== allowed) return;
    const reply = (m) => post({ ...m, ...(d.id != null ? { id: d.id } : {}) }, e.source, e.origin);
    try {
      switch (d.type) {
        case 'netsim:load': api.load(d.lab); break;
        case 'netsim:export': reply({ type: 'netsim:exported', lab: exportLab() }); break;
        case 'netsim:run': {
          if (!api.net.devices.has(d.device)) throw new Error(`no device ${d.device}`);
          reply({ type: 'netsim:result', device: d.device, output: runCommands(api.net, d.device, d.commands || []) });
          break;
        }
        case 'netsim:sim': // [sim]
          if (d.clear) api.sim.clear();
          if (d.on != null) api.sim.enable(!!d.on);
          if (d.pdu) reply({ type: 'netsim:sim-pdu', ...api.sim.pdu(d.pdu.from, d.pdu.to), trace: undefined });
          reply({ type: 'netsim:sim-events', on: api.sim.on, events: api.sim.events() });
          break;
        case 'netsim:sim-events': reply({ type: 'netsim:sim-events', on: api.sim.on, events: api.sim.events() }); break; // [sim]
        default: break;
      }
    } catch (err) {
      reply({ type: d.type === 'netsim:run' ? 'netsim:result' : 'netsim:error', error: err.message, output: '' });
    }
  });
  post({ type: 'netsim:ready' });
  return api;
}
