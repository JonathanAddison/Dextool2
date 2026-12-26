// Command dispatcher and class-browser operations. The native UI is only a controller:
// every Java interaction happens here.
import Java from 'frida-java-bridge';
import {
  diag, emit, toast, scriptLog, errStr, safeStr, clip, retainObj, getObj, releaseHandles,
  dec, defRet, isPrim, onMain
} from './util.js';
import { useClass, choose, members, findMethod, resolveOv, fieldRef, readField, setField } from './reflect.js';
import * as hooks from './hooks.js';
import * as features from './features.js';

let appCtx = null;
export function init(ctx) { appCtx = ctx; }

// ------------------------------------------------------------- class search
const ENUM_SLICE_MS = 40;
const ENUM_SCAN_MAX = 40000;
let enumJob = null;

function appLoader() {
  try { return appCtx.getClassLoader(); } catch (e) { return null; }
}

function classObj(name, loaders) {
  const C = Java.use('java.lang.Class');
  for (const l of loaders) {
    try { return C.forName(name, false, l); } catch (e) { /* next loader */ }
  }
  return null;
}

function lc(s) { return String(s).toLowerCase(); }

// mode 1: methods (sub 0 name / 1 return type / 2 parameter type), mode 2: fields (sub 0 name / 1 type)
function classMatches(c, f, mode, sub) {
  if (mode === 1) {
    const ms = c.getDeclaredMethods();
    for (let i = 0; i < ms.length; i++) {
      const m = ms[i];
      if (sub === 0) { if (lc(m.getName()).indexOf(f) >= 0) return true; }
      else if (sub === 1) { if (lc(m.getReturnType().getName()).indexOf(f) >= 0) return true; }
      else {
        const ps = m.getParameterTypes();
        for (let j = 0; j < ps.length; j++) if (lc(ps[j].getName()).indexOf(f) >= 0) return true;
      }
    }
    return false;
  }
  const fl = c.getDeclaredFields();
  for (let i = 0; i < fl.length; i++) {
    const s = sub === 0 ? fl[i].getName() : fl[i].getType().getName();
    if (lc(s).indexOf(f) >= 0) return true;
  }
  return false;
}

function doEnum(m) {
  if (enumJob !== null) enumJob.cancel(false);
  const f = lc(m.filter || '');
  const mode = m.mode | 0, sub = m.sub | 0, ctx = m.ctx;
  const names = Java.enumerateLoadedClassesSync()
    .filter(n => n.charAt(0) !== '[' && !n.startsWith('re.tool.'))
    .sort();
  if (mode === 0) {
    const out = [];
    for (const n of names) {
      if (out.length >= 500) break;
      if (f === '' || lc(n).indexOf(f) >= 0) out.push(n);
    }
    emit({ t: 'classes', ctx, items: out, truncated: out.length >= 500 });
    return;
  }
  if (f === '') { toast('enter a filter first'); emit({ t: 'classes', ctx, items: [], truncated: false }); return; }

  // Member search reflects over every loaded class. Run it in slices so the JS
  // runtime lock is released regularly - touch events of the host app are
  // dispatched through JS too and would freeze otherwise.
  const loaders = [];
  const al = appLoader();
  if (al !== null) loaders.push(al);
  try { for (const l of Java.enumerateClassLoadersSync()) loaders.push(l); } catch (e) { /* ignore */ }

  const out = [];
  let i = 0, scanned = 0, lastProgress = Date.now();
  const job = { done: false };
  const finish = (reply, truncated) => {
    if (job.done) return;
    job.done = true;
    if (enumJob === job) enumJob = null;
    if (reply) emit({ t: 'classes', ctx, items: out, truncated });
  };
  job.cancel = reply => finish(reply, true);
  enumJob = job;

  const step = () => {
    if (job.done) return;
    const t0 = Date.now();
    try {
      Java.performNow(() => {
        while (i < names.length && Date.now() - t0 < ENUM_SLICE_MS) {
          if (out.length >= 300 || scanned >= ENUM_SCAN_MAX) { i = names.length; break; }
          const n = names[i++];
          scanned++;
          try {
            const c = classObj(n, loaders);
            if (c !== null && classMatches(c, f, mode, sub)) out.push(n);
          } catch (e) { /* unresolvable class */ }
        }
      });
    } catch (e) {
      toast('search: ' + errStr(e));
      finish(true, true);
      return;
    }
    if (i >= names.length) { finish(true, out.length >= 300 || scanned >= ENUM_SCAN_MAX); return; }
    if (Date.now() - lastProgress > 400) {
      lastProgress = Date.now();
      emit({ t: 'progress', ctx, pct: Math.floor(100 * i / names.length), hits: out.length });
    }
    setTimeout(step, 0);
  };
  setTimeout(step, 0);
}

// -------------------------------------------------------------- class info
function doInfo(m) {
  const info = members(m.cls);
  const k = useClass(m.cls);
  const inst = m.h ? Java.cast(getObj(m.h), k) : null;
  const fields = info.fields.map(f => {
    let v = '';
    try {
      if (inst !== null) v = safeStr(fieldRef(inst, f.n).value, 256);
      else if (f.st) v = safeStr(fieldRef(k, f.n).value, 256);
    } catch (e) { v = ''; }
    return { n: f.n, mods: f.mods, t: f.t, st: f.st, v };
  });
  let mods = '', sup = '';
  try { mods = String(Java.use('java.lang.reflect.Modifier').toString(k.class.getModifiers())); } catch (e) { /* ignore */ }
  try { const s = k.class.getSuperclass(); sup = s === null ? '' : String(s.getName()); } catch (e) { /* ignore */ }
  emit({ t: 'info', ctx: m.ctx, cls: m.cls, mods, sup, methods: info.methods, fields, ctors: info.ctors });
}

// -------------------------------------------------------------- instances
function doInst(m) {
  const items = [];
  choose(m.cls, {
    onMatch(o) {
      items.push({ h: retainObj(o), s: safeStr(o, 120) });
      if (items.length >= 200) return 'stop';
      return undefined;
    },
    onComplete() { /* reply below, choose() is synchronous */ }
  });
  emit({ t: 'inst', ctx: m.ctx, items });
}

function findInstance(cls) {
  let found = null;
  choose(cls, {
    onMatch(o) { found = Java.retain(o); return 'stop'; },
    onComplete() { /* synchronous */ }
  });
  return found;
}

// -------------------------------------------------------------------- call
function doCall(m) {
  const ctx = m.ctx, key = m.key;
  const reply = (ok, text) => emit({ t: 'callResult', ctx, key, ok, text: clip(text, 8000), cls: m.cls });
  const k = useClass(m.cls);
  const args0 = m.args || [];
  const ovi = resolveOv(k, m.name, m.ov, args0.length);
  const ovf = k[m.name].overloads[ovi];
  const info = findMethod(m.cls, m.name, ovi);
  const stat = info !== null && info.st;
  const types = ovf.argumentTypes.map(t => t.className);
  const args = args0.map((e, i) => dec(e, types[i], undefined, true));
  // run on the main thread: view / UI methods insist on it
  onMain(() => {
    try {
      let recv;
      if (stat) recv = k;
      else if (m.h) recv = Java.cast(getObj(m.h), k);
      else {
        recv = findInstance(m.cls);
        if (recv === null) throw new Error('no live instance of ' + m.cls + ' - open an instance first');
      }
      const r = ovf.apply(recv, args);
      reply(true, ovf.returnType.className === 'void' ? '(void)' : safeStr(r, 8000));
    } catch (e) {
      reply(false, errStr(e));
    }
  });
}

// ------------------------------------------------------------------ create
function defaultFor(type) {
  if (type === 'java.lang.String') return '';
  return isPrim(type) ? defRet(type) : null;
}

function doCreate(m) {
  const ctx = m.ctx;
  const k = useClass(m.cls);
  const ovs = k.$new.overloads;
  let ovf, args;
  if (m.defaults) {
    ovf = ovs.slice().sort((a, b) => a.argumentTypes.length - b.argumentTypes.length)[0];
    if (ovf === undefined) throw new Error('no constructor');
    args = ovf.argumentTypes.map(t => defaultFor(t.className));
  } else {
    ovf = ovs[m.sel];
    if (ovf === undefined) throw new Error('constructor is not addressable (overload index ' + m.sel + ')');
    const a0 = m.args || [];
    args = ovf.argumentTypes.map((t, i) => dec(a0[i], t.className, undefined, true));
  }
  onMain(() => {
    try {
      const obj = ovf.apply(k, args);
      emit({ t: 'created', ctx, ok: true, h: retainObj(obj), cls: m.cls, label: safeStr(obj, 120) });
    } catch (e) {
      emit({ t: 'created', ctx, ok: false, error: errStr(e) });
      toast('create: ' + errStr(e));
    }
  });
}

// ------------------------------------------------------------------ fields
function doFieldGet(m) {
  let ok = true, val;
  try { val = readField(m.cls, m.name, m.h || 0); } catch (e) { ok = false; val = errStr(e); }
  emit({ t: 'fieldVal', ctx: m.ctx, ok, val });
}

function doFieldSet(m) {
  onMain(() => {
    try { setField(m.cls, m.name, m.h || 0, m.type, m.val); toast('set ' + m.name); } catch (e) { toast('set ' + m.name + ': ' + errStr(e)); }
  });
}

// Field patch (lock) and field tracking use timers; one entry per static field.
const fieldState = new Map();   // "cls::member" -> { patchId, lock, track }

function fieldEntry(cls, member) {
  const key = cls + '::' + member;
  let fs = fieldState.get(key);
  if (fs === undefined) { fs = { patchId: null, lock: null, track: null, trackId: null }; fieldState.set(key, fs); }
  return fs;
}
function fieldGone(fs, cls, member) {
  if (fs.lock === null && fs.track === null) fieldState.delete(cls + '::' + member);
}

function patchField(m) {
  const fs = fieldEntry(m.cls, m.member);
  if (fs.lock !== null) { clearInterval(fs.lock); fs.lock = null; }
  fs.patchId = m.enabled ? m.id : null;
  if (m.enabled) {
    const apply = () => onMain(() => {
      try { setField(m.cls, m.member, 0, m.type, m.value); } catch (e) {
        if (fs.lock !== null) { clearInterval(fs.lock); fs.lock = null; }
        toast('field patch ' + m.member + ': ' + errStr(e));
      }
    });
    apply();
    if (m.lock) fs.lock = setInterval(apply, 1000);
  }
  fieldGone(fs, m.cls, m.member);
}

function trackField(m) {
  const fs = fieldEntry(m.cls, m.member);
  if (fs.track !== null) { clearInterval(fs.track); fs.track = null; }
  fs.trackId = m.on ? m.id : null;
  if (m.on) {
    let last, errors = 0;
    const poll = () => {
      try {
        Java.performNow(() => {
          const v = readField(m.cls, m.member, 0);
          if (v !== last) {
            last = v;
            emit({ t: 'log', ch: 'track', id: m.id, cls: m.cls, name: m.member, text: m.cls + '.' + m.member + ' = ' + v, stack: [] });
          }
        });
        errors = 0;
      } catch (e) {
        if (++errors >= 3) { clearInterval(fs.track); fs.track = null; toast('track stopped: ' + errStr(e)); }
      }
    };
    poll();
    fs.track = setInterval(poll, 1000);
  }
  fieldGone(fs, m.cls, m.member);
}

// ------------------------------------------------------- patch / hook / track
function doPatch(m) { if (m.isField) patchField(m); else hooks.setPatch(m); }
function doPatchDel(m) {
  hooks.delPatch(m.id);
  const fs = fieldState.get(m.id);                       // field patch ids are "cls::member"
  if (fs !== undefined && fs.patchId === m.id) {
    if (fs.lock !== null) { clearInterval(fs.lock); fs.lock = null; }
    fs.patchId = null;
    fieldState.delete(m.id);
  }
}
function doTrack(m) { if (m.isField) trackField(m); else hooks.setTrack(m); }
function doTrackDel(m) {
  hooks.delTrack(m.id);
  for (const [key, fs] of [...fieldState]) {
    if (fs.trackId === m.id) {
      if (fs.track !== null) { clearInterval(fs.track); fs.track = null; }
      fs.trackId = null;
      if (fs.lock === null) fieldState.delete(key);
    }
  }
}

// -------------------------------------------------------------------- script
function doEval(m) {
  // block scope: top-level let/const can be re-run; the completion value is the result
  const r = (0, eval)('{\n' + m.code + '\n}');
  if (r !== undefined) {
    if (r !== null && typeof r === 'object' && typeof r.then === 'function') {
      r.then(v => scriptLog('=> ' + safeStr(v, 2000)), e => scriptLog('ERROR ' + errStr(e)));
    } else scriptLog('=> ' + safeStr(r, 2000));
  }
}

// ----------------------------------------------------------------- dispatcher
const handlers = {
  enum: doEnum,
  enumCancel() { if (enumJob !== null) enumJob.cancel(true); },
  info: doInfo,
  inst: doInst,
  create: doCreate,
  call: doCall,
  fieldGet: doFieldGet,
  fieldSet: doFieldSet,
  patch: doPatch,
  patchDel: doPatchDel,
  hook: m => hooks.setHook(m),
  hookDel: m => hooks.delHook(m.id),
  track: doTrack,
  trackDel: doTrackDel,
  record: m => features.record(m.on, m.scope),
  monitor: m => features.monitor(m.on),
  dump: () => features.dumpDex(),
  eval: doEval,
  settings: m => features.setPublish(m.publish),
  publish: m => features.publishFile(m.path, m.name, m.mime),
  clip: m => features.copyText(m.text),
  release: m => releaseHandles(m.hs)
};

// Commands whose UI element waits for an answer get an error reply, so it never hangs.
function failReply(m, e) {
  const msg = errStr(e);
  switch (m.t) {
    case 'enum': emit({ t: 'classes', ctx: m.ctx, items: [], truncated: false, error: msg }); break;
    case 'info': emit({ t: 'info', ctx: m.ctx, cls: m.cls, error: msg }); break;
    case 'inst': emit({ t: 'inst', ctx: m.ctx, items: [], error: msg }); break;
    case 'create': emit({ t: 'created', ctx: m.ctx, ok: false, error: msg }); break;
    case 'call': emit({ t: 'callResult', ctx: m.ctx, key: m.key, ok: false, text: msg, cls: m.cls }); break;
    case 'fieldGet': emit({ t: 'fieldVal', ctx: m.ctx, ok: false, val: msg }); break;
    case 'record': emit({ t: 'status', k: 'recorder', on: false }); break;
    case 'monitor': emit({ t: 'status', k: 'monitor', on: false }); break;
    case 'eval': scriptLog('ERROR ' + msg); break;
    default: break;
  }
}

export function dispatch(m) {
  const h = handlers[m.t];
  if (h === undefined) return;
  try {
    h(m);
  } catch (e) {
    diag(m.t + ' failed: ' + e);
    toast(m.t + ': ' + errStr(e));
    failReply(m, e);
  }
}
