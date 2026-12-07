// Small IOS-style command grammar: abbreviations, "?" help, Tab completion,
// "% Invalid input detected at '^' marker.", "no" forms.
import { parseIPv4, parseIPv6, parseIPv6Prefix } from '../util/ip.js';
import { normalizeIfName } from '../model.js';
import { HELP } from './help.js';

// ---- pattern parsing ------------------------------------------------------
function parsePattern(src) {
  let pos = 0;
  const peek = () => src[pos];
  const skipWs = () => { while (pos < src.length && src[pos] === ' ') pos++; };
  function seq(stop) {
    const out = [];
    for (;;) {
      skipWs();
      if (pos >= src.length) break;
      const c = peek();
      if (stop.includes(c)) break;
      if (c === '[') { pos++; const s = seq([']']); pos++; out.push({ t: 'opt', seq: s }); continue; }
      if (c === '(') {
        pos++;
        const opts = [];
        for (;;) {
          opts.push(seq(['|', ')']));
          if (src[pos] === '|') { pos++; continue; }
          pos++;
          break;
        }
        out.push({ t: 'alt', opts });
        continue;
      }
      if (c === '<') {
        const end = src.indexOf('>', pos);
        const body = src.slice(pos + 1, end);
        pos = end + 1;
        const k = body.indexOf(':'); // split on the first ':' only (types like X:X::X contain more)
        const [name, type] = k >= 0 ? [body.slice(0, k), body.slice(k + 1)] : [body, 'WORD'];
        const node = { t: 'p', name, type };
        const r = /^(\d+)-(\d+)$/.exec(type);
        if (r) { node.lo = Number(r[1]); node.hi = Number(r[2]); node.type = 'RANGE'; }
        out.push(node);
        continue;
      }
      let w = '';
      while (pos < src.length && !' [](|)<'.includes(src[pos])) w += src[pos++];
      out.push({ t: 'kw', w: w.toLowerCase() });
    }
    return out;
  }
  return annotate(seq([]), '');
}

// each keyword remembers the keywords before it in its pattern ("channel-group mode active"),
// so "?" can show the description that belongs to this command, not another command's keyword of the same name
function annotate(list, prefix) {
  let pre = prefix;
  for (const n of list) {
    if (n.t === 'kw') { n.path = pre; pre = pre ? `${pre} ${n.w}` : n.w; }
    else if (n.t === 'opt') annotate(n.seq, pre);
    else if (n.t === 'alt') for (const o of n.opts) annotate(o, pre);
  }
  return list;
}

function helpText(n) {
  if (n.path) {
    const t = n.path.split(' ');
    for (let k = 0; k < t.length; k++) { const key = `${t.slice(k).join(' ')} ${n.w}`; if (key in HELP) return { d: HELP[key], ctx: true }; }
  }
  return { d: HELP[n.w] || '', ctx: false };
}

// ---- tokenizing -----------------------------------------------------------
export function tokenize(line) {
  const toks = [];
  const re = /\S+/g;
  let m;
  while ((m = re.exec(line))) toks.push({ s: m[0], at: m.index });
  return toks;
}

function kwMatch(tok, kw) {
  const t = tok.toLowerCase();
  return t.length > 0 && kw.startsWith(t);
}

function paramMatch(node, toks, i, raw) {
  const tok = toks[i]?.s;
  if (tok == null) return null;
  switch (node.type) {
    case 'A.B.C.D': { const v = parseIPv4(tok); return v == null ? null : { v, n: 1 }; }
    case 'X:X::X': { const v = parseIPv6(tok); return v == null ? null : { v, n: 1 }; }
    case 'X:X::X/n': { const v = parseIPv6Prefix(tok); return v == null ? null : { v, n: 1 }; }
    case 'WORD': return { v: tok, n: 1 };
    case 'LINE': return { v: raw.slice(toks[i].at), n: toks.length - i };
    case 'NUM': return /^\d+$/.test(tok) ? { v: Number(tok), n: 1 } : null;
    case 'RANGE': {
      if (!/^\d+$/.test(tok)) return null;
      const v = Number(tok);
      return v >= node.lo && v <= node.hi ? { v, n: 1 } : null;
    }
    case 'MAC': return /^[0-9a-f]{1,4}\.[0-9a-f]{1,4}\.[0-9a-f]{1,4}$/i.test(tok) ? { v: tok.toLowerCase(), n: 1 } : null;
    case 'VLIST': return /^[\d,-]+$/.test(tok) ? { v: tok, n: 1 } : null;
    case 'INTF': {
      const one = normalizeIfName(tok);
      if (one && /\d/.test(tok)) return { v: one, n: 1 };
      const nxt = toks[i + 1]?.s;
      if (/^[a-z-]+$/i.test(tok) && nxt && /^\d/.test(nxt)) {
        const two = normalizeIfName(tok + nxt);
        if (two) return { v: two, n: 2 };
      }
      return null;
    }
    case 'IFRANGE': return { v: raw.slice(toks[i].at), n: toks.length - i };
    default: return { v: tok, n: 1 };
  }
}

// ---- matching -------------------------------------------------------------
function* matchSeq(seq, i, toks, args, ctx) {
  if (seq.length === 0) { yield { i, args }; return; }
  const [node, ...rest] = seq;
  for (const r of matchNode(node, i, toks, args, ctx, rest)) yield* matchSeq(rest, r.i, toks, r.args, ctx);
}

function expect(ctx, i, node) {
  if (!ctx.expect[i]) ctx.expect[i] = [];
  ctx.expect[i].push(node);
}

function* matchNode(node, i, toks, args, ctx, rest) {
  if (node.t === 'kw') {
    expect(ctx, i, node);
    if (i < toks.length && kwMatch(toks[i].s, node.w)) {
      ctx.far = Math.max(ctx.far, i + 1);
      const exact = toks[i].s.toLowerCase() === node.w ? 1 : 0;
      yield { i: i + 1, args: { ...args, $kw: [...args.$kw, node.w], $exact: args.$exact + exact } };
    } else if (i >= toks.length && ctx.partial && i > 0) {
      yield { i, args: { ...args, $partial: true }, stop: true };
    }
    return;
  }
  if (node.t === 'p') {
    expect(ctx, i, node);
    const m = paramMatch(node, toks, i, ctx.raw);
    if (m) {
      ctx.far = Math.max(ctx.far, i + m.n);
      yield { i: i + m.n, args: { ...args, [node.name]: m.v } };
    } else if (i >= toks.length && ctx.partial && i > 0) {
      yield { i, args: { ...args, $partial: true } };
    }
    return;
  }
  if (node.t === 'alt') {
    for (const o of node.opts) yield* matchSeq(o, i, toks, args, ctx);
    return;
  }
  if (node.t === 'opt') {
    yield* matchSeq(node.seq, i, toks, args, ctx);
    yield { i, args };
  }
}

export class Grammar {
  constructor() {
    this.cmds = {}; // mode -> [{id, ast, handler, pattern}]
    this.seq = 0;
  }
  add(modes, pattern, handler, opts = {}) {
    const id = opts.id || `c${++this.seq}`;
    const pats = Array.isArray(pattern) ? pattern : [pattern];
    for (const mode of [].concat(modes)) {
      if (!this.cmds[mode]) this.cmds[mode] = [];
      for (const p of pats) this.cmds[mode].push({ id, ast: parsePattern(p), handler, pattern: p, noOnly: opts.noOnly, noForbidden: opts.noForbidden, hidden: opts.hidden });
    }
    return id;
  }

  // Returns {cmd, args, negate} or {error, caret}
  parse(mode, raw) {
    let toks = tokenize(raw);
    if (!toks.length) return { empty: true };
    let negate = false;
    if (toks[0].s.toLowerCase() === 'no' && toks.length > 1) {
      negate = true;
      toks = toks.slice(1);
    }
    const list = this.cmds[mode] || [];
    const ctx = { far: 0, expect: {}, raw, partial: negate };
    const full = [];
    for (const c of list) {
      if (negate && c.noForbidden) continue;
      if (!negate && c.noOnly) continue;
      for (const r of matchSeq(c.ast, 0, toks, { $kw: [], $exact: 0 }, ctx)) {
        if (r.i === toks.length) full.push({ c, args: r.args });
      }
    }
    if (full.length) {
      // prefer non-partial, then most exact keywords, then definition order
      const best = full.filter((f) => !f.args.$partial);
      const pool = best.length ? best : full;
      if (!best.length) {
        const ids = new Set(pool.map((p) => p.c.id));
        if (ids.size > 1) return { error: '% Incomplete command.' };
      }
      pool.sort((a, b) => b.args.$exact - a.args.$exact);
      const f = pool[0];
      return { cmd: f.c, args: wrapArgs(f.args), negate, toks };
    }
    const offset = negate ? 1 : 0;
    const allToks = tokenize(raw);
    if (ctx.far >= toks.length) return { error: '% Incomplete command.' };
    const bad = allToks[ctx.far + offset];
    // ambiguity: token is a prefix of several keywords at that position
    const exp = (ctx.expect[ctx.far] || []).filter((n) => n.t === 'kw' && kwMatch(toks[ctx.far].s, n.w));
    const distinct = new Set(exp.map((n) => n.w));
    if (distinct.size > 1) return { error: `% Ambiguous command:  "${raw.trim()}"` };
    return { error: "% Invalid input detected at '^' marker.", caret: bad ? bad.at : raw.length, unknownFirst: ctx.far === 0 && !negate };
  }

  // "?" help. raw is line without the trailing "?"
  help(mode, raw) {
    const endsWithSpace = raw.length === 0 || /\s$/.test(raw);
    let toks = tokenize(raw);
    let negate = false;
    if (toks.length && toks[0].s.toLowerCase() === 'no' && (toks.length > 1 || endsWithSpace)) { negate = true; toks = toks.slice(1); }
    const prefixTok = endsWithSpace ? null : toks[toks.length - 1];
    const base = prefixTok ? toks.slice(0, -1) : toks;
    const ctx = { far: 0, expect: {}, raw, partial: false };
    let complete = false;
    for (const c of this.cmds[mode] || []) {
      if (c.hidden) continue;
      for (const r of matchSeq(c.ast, 0, base, { $kw: [], $exact: 0 }, ctx)) {
        if (r.i === base.length && !prefixTok) {
          // matched base fully; peek what comes next
          if (!c.ast.length) complete = true;
        }
      }
    }
    // collect expectations at position base.length that are reachable
    const nodes = ctx.expect[base.length] || [];
    const items = new Map();
    for (const n of nodes) {
      if (n.t === 'kw') {
        if (prefixTok && !kwMatch(prefixTok.s, n.w)) continue;
        const h = helpText(n);
        if (!items.has(n.w) || h.ctx) items.set(n.w, h.d);
      } else if (!prefixTok) {
        const label = n.type === 'RANGE' ? `<${n.lo}-${n.hi}>` : n.type === 'INTF' ? 'interface' : n.type === 'NUM' ? '<0-4294967295>' : n.type;
        items.set(label, HELP['$' + n.name] || '');
      }
    }
    // is the base itself a complete command?
    if (!prefixTok) {
      const p = this.parse(mode, (negate ? 'no ' : '') + base.map((t) => t.s).join(' '));
      if (p.cmd && base.length) complete = true;
    }
    if (!items.size && !complete) return prefixTok ? '% Unrecognized command' : "% Unrecognized command";
    const w = Math.max(...[...items.keys()].map((k) => k.length), 4) + 2;
    const lines = [...items.entries()].sort((a, b) => a[0].localeCompare(b[0])).map(([k, d]) => (prefixTok ? k : `  ${k.padEnd(w)}${d}`));
    if (prefixTok) return lines.join('  ');
    if (complete) lines.push('  <cr>');
    return lines.join('\n');
  }

  complete(mode, raw) {
    if (/\s$/.test(raw) || !raw.trim()) return null;
    let toks = tokenize(raw);
    let lead = '';
    if (toks.length > 1 && toks[0].s.toLowerCase() === 'no') { lead = 'no '; toks = toks.slice(1); }
    const last = toks[toks.length - 1];
    const base = toks.slice(0, -1);
    const ctx = { far: 0, expect: {}, raw, partial: false };
    for (const c of this.cmds[mode] || []) for (const _ of matchSeq(c.ast, 0, base, { $kw: [], $exact: 0 }, ctx)) { /* collect */ }
    const kws = new Set((ctx.expect[base.length] || []).filter((n) => n.t === 'kw' && kwMatch(last.s, n.w)).map((n) => n.w));
    if (kws.size !== 1) return null;
    const w = [...kws][0];
    return raw.slice(0, raw.length - last.s.length) + w + ' ';
  }
}

function wrapArgs(a) {
  const kw = new Set(a.$kw);
  const out = { ...a };
  out.has = (w) => kw.has(w);
  return out;
}
