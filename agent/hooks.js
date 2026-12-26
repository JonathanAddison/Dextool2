// Method hook state machine. One entry per hooked overload; patch / hook / track /
// record are independent features that share the single installed implementation.
import Java from 'frida-java-bridge';
import { diag, emit, errStr, fastStr, safeStr, clip, guarded, dec, defRet } from './util.js';
import { useClass, resolveOv } from './reflect.js';

const state = new Map();   // "cls::name#ov" -> st

function keyOf(cls, name, ov) { return cls + '::' + name + '#' + ov; }

export function getSt(cls, name, ov) {
  const key = keyOf(cls, name, ov);
  let st = state.get(key);
  if (st) return st;
  const klass = useClass(cls);
  const ovf = klass[name].overloads[ov];
  if (!ovf) throw new Error('no such overload: ' + key);
  st = {
    key, cls, name, ov, klass, ovf,
    ret: ovf.returnType.className,
    types: ovf.argumentTypes.map(t => t.className),
    installed: false, patch: null, hook: null, track: null, record: false
  };
  state.set(key, st);
  return st;
}

function active(st) {
  return !!(st.patch || st.hook || st.track || st.record);
}

function release(st) {
  try { if (st.installed) st.ovf.implementation = null; } catch (e) { diag('release ' + st.key + ': ' + e); }
  st.installed = false;
  if (state.get(st.key) === st) state.delete(st.key);
}

// Install or remove the implementation depending on what is still active.
function refresh(st) {
  if (!active(st)) { release(st); return; }
  if (st.installed) return;
  try {
    st.ovf.implementation = makeImpl(st);
    st.installed = true;
  } catch (e) {
    st.patch = st.hook = st.track = null;
    st.record = false;
    release(st);
    throw e;
  }
}

// ------------------------------------------------------------------- logging
function stackOf(st) {
  try {
    const t = Java.use('java.lang.Thread').currentThread().getStackTrace();
    const out = [];
    let i = 0;
    for (; i < t.length; i++) {
      const c = t[i].getClassName();
      if (c.startsWith('dalvik.system.VMStack') || c === 'java.lang.Thread') continue;
      break;
    }
    // the replaced method's own frame comes first
    if (i < t.length && t[i].getClassName() === st.cls && t[i].getMethodName() === st.name) i++;
    for (; i < t.length && out.length < 12; i++) {
      const c = t[i].getClassName();
      if (c.startsWith('re.tool.')) continue;
      out.push({ s: clip(String(t[i]), 200), c });
    }
    return out;
  } catch (e) { return []; }
}

function logCall(st, ch, a, r, phase, err) {
  guarded(() => {
    const f = ch === 'record' ? fastStr : (v => safeStr(v, 200));
    let text = st.cls + '.' + st.name + '(' + a.map(f).join(', ') + ')';
    if (phase === 'enter') text = '>> ' + text;
    else if (phase === 'throw') text = '!! ' + text + ' threw ' + errStr(err);
    else {
      if (ch === 'track') text = '<< ' + text;
      if (st.ret !== 'void') text += ' = ' + f(r);
    }
    emit({
      t: 'log', ch,
      id: ch === 'track' ? (st.track ? st.track.id : st.key) : st.key,
      cls: st.cls, name: st.name, text: clip(text, 1000),
      stack: ch === 'track' ? stackOf(st) : []
    });
  });
}

// ----------------------------------------------------------- implementation
function runHook(st, h, self, a) {
  let called = false, res, origErr = null;
  const orig = () => {
    called = true;
    try { res = st.ovf.apply(self, a); } catch (e) { origErr = e; throw e; }
    return res;
  };
  try {
    return h.fn.call(self, a, orig);
  } catch (e) {
    if (origErr !== null && e === origErr) throw e;          // the app's own exception
    emit({ t: 'log', ch: 'script', text: 'hook error in ' + st.cls + '.' + st.name + ': ' + errStr(e) });
    return called ? res : st.ovf.apply(self, a);              // never break the app
  }
}

function invoke(st, self, a) {
  const h = st.hook;
  if (h) {
    if (h.mode === 'noop') return defRet(st.ret);
    if (h.fn) return runHook(st, h, self, a);
  }
  return st.ovf.apply(self, a);
}

function makeImpl(st) {
  return function (...args) {
    const self = this;
    let a = args;
    const p = st.patch;
    if (p && Array.isArray(p.args) && p.args.length) {
      a = args.map((v, i) => dec(p.args[i], st.types[i], v, false));
    }
    if (st.track) logCall(st, 'track', a, undefined, 'enter');
    let r;
    try {
      r = invoke(st, self, a);
    } catch (e) {
      if (st.track) logCall(st, 'track', a, undefined, 'throw', e);
      throw e;
    }
    if (p && p.ret && p.ret.k !== 'skip' && st.ret !== 'void') r = dec(p.ret, st.ret, r, false);
    if (st.track) logCall(st, 'track', a, r, 'exit');
    if (st.record) logCall(st, 'record', a, r, 'exit');
    return r;
  };
}

// ------------------------------------------------------------------ features
function stateFor(m) {
  const klass = useClass(m.cls);
  const ov = resolveOv(klass, m.member, m.ov, m.nargs | 0);
  return getSt(m.cls, m.member, ov);
}

// m: {id, cls, member, ov, nargs, enabled, args[], ret}
export function setPatch(m) {
  const st = stateFor(m);
  st.patch = m.enabled ? m : null;
  refresh(st);
}
export function delPatch(id) {
  for (const st of [...state.values()]) if (st.patch && st.patch.id === id) { st.patch = null; refresh(st); }
}

// m: {id, cls, member, ov, nargs, enabled, mode, code}
export function setHook(m) {
  let fn = null;
  if (m.enabled && m.mode === 'java') {
    // a syntax error leaves the hook switched off (not half-applied) and surfaces as a toast
    try { fn = new Function('a', 'orig', m.code); } catch (e) { delHook(m.id); throw e; }
  }
  const st = stateFor(m);
  st.hook = m.enabled ? { id: m.id, mode: m.mode, fn } : null;
  refresh(st);
}
export function delHook(id) {
  for (const st of [...state.values()]) if (st.hook && st.hook.id === id) { st.hook = null; refresh(st); }
}

// m: {id, cls, member, ov, nargs, on}
export function setTrack(m) {
  const st = stateFor(m);
  st.track = m.on ? { id: m.id } : null;
  refresh(st);
}
export function delTrack(id) {
  for (const st of [...state.values()]) if (st.track && st.track.id === id) { st.track = null; refresh(st); }
}

export function setRecord(cls, name, ov, on) {
  const st = getSt(cls, name, ov);
  st.record = !!on;
  refresh(st);
}
export function stopAllRecords() {
  let n = 0;
  for (const st of [...state.values()]) if (st.record) { st.record = false; n++; refresh(st); }
  return n;
}

export function activeCount() { return state.size; }
