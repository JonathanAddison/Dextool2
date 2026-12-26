// Shared helpers for the agent: messaging, string sanitising, the Java object
// handle table, main-thread dispatch and wire-value decoding.
import Java from 'frida-java-bridge';

const MAX_STR = 4096;

export function diag(m) {
  try { send({ t: 'diag', msg: String(m) }); } catch (e) { /* ignore */ }
}

// ---------------------------------------------------------------- sanitising
// The native side parses every message with a strict UTF-8/JSON parser. A single
// lone surrogate (e.g. a truncated emoji in a field value) or a NUL would make
// the whole message be dropped or truncated, so strings are cleaned before send.
export function cleanStr(s) {
  if (typeof s !== 'string') return s;
  let bad = false;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c === 0 || (c >= 0xd800 && c <= 0xdfff)) { bad = true; break; }
  }
  if (!bad) return s;
  let out = '';
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c === 0) out += '\u2400';
    else if (c >= 0xd800 && c <= 0xdbff) {
      const d = s.charCodeAt(i + 1);
      if (d >= 0xdc00 && d <= 0xdfff) { out += s[i] + s[i + 1]; i++; } else out += '\ufffd';
    } else if (c >= 0xdc00 && c <= 0xdfff) out += '\ufffd';
    else out += s[i];
  }
  return out;
}

export function clean(v, depth = 0) {
  if (typeof v === 'string') return cleanStr(v);
  if (v === null || typeof v !== 'object' || depth > 8) return v;
  if (Array.isArray(v)) return v.map(x => clean(x, depth + 1));
  const o = {};
  for (const k of Object.keys(v)) o[k] = clean(v[k], depth + 1);
  return o;
}

export function clip(s, n = MAX_STR) {
  s = String(s);
  return s.length > n ? s.slice(0, n) + '\u2026(+' + (s.length - n) + ')' : s;
}

// Single exit point for messages to the UI.
export function emit(msg, data) {
  try {
    if (data === undefined) send(clean(msg)); else send(clean(msg), data);
  } catch (e) { /* ignore */ }
}
export function toast(msg) { emit({ t: 'toast', msg: clip(msg, 300) }); }
export function scriptLog(text) { emit({ t: 'log', ch: 'script', text: clip(text, 4000) }); }
export function errStr(e) { try { return clip(e && e.message !== undefined ? e.message : e, 400); } catch (x) { return 'error'; } }

export function safeStr(o, n = 512) {
  try { return clip(String(o), n); } catch (e) { return '<obj>'; }
}
export function fastStr(v) {
  if (v === null || v === undefined) return String(v);
  const t = typeof v;
  if (t === 'number' || t === 'boolean') return String(v);
  if (t === 'string') return clip(v, 200);
  try { if (v.$className) return '<' + v.$className + '>'; } catch (e) { /* ignore */ }
  return '<obj>';
}

// ------------------------------------------------------------ re-entrancy guard
// Logging a call stringifies arguments through Java toString(); if that call is
// itself hooked we would recurse forever. One guard per native thread.
const busy = new Set();
export function guarded(fn) {
  let tid = 0;
  try { tid = Process.getCurrentThreadId(); } catch (e) { /* ignore */ }
  if (busy.has(tid)) return undefined;
  busy.add(tid);
  try { return fn(); } finally { busy.delete(tid); }
}

// ------------------------------------------------------------------- handles
// Retained Java objects referenced by the UI by number. Bounded: the oldest
// entries are dropped (their global refs are released when the wrapper is GCed).
const MAX_HANDLES = 1000;
export const handles = new Map();
let nextH = 1;
export function retainObj(o) {
  const h = nextH++;
  handles.set(h, Java.retain(o));
  while (handles.size > MAX_HANDLES) handles.delete(handles.keys().next().value);
  return h;
}
export function getObj(h) {
  const o = handles.get(h);
  if (o === undefined) throw new Error('stale object handle #' + h + ' (released) - find/create it again');
  return o;
}
export function releaseHandles(list) {
  if (Array.isArray(list)) for (const h of list) handles.delete(h);
}

// ------------------------------------------------------------ main thread
let mainQ = [], MainRunner = null, mainHandler = null;
export function onMain(fn) {
  mainQ.push(fn);
  Java.performNow(() => {
    if (MainRunner === null) {
      MainRunner = Java.registerClass({
        name: 're.tool.MainRunner' + Date.now().toString(36),
        implements: [Java.use('java.lang.Runnable')],
        methods: {
          run() {
            while (mainQ.length) {
              const f = mainQ.shift();
              try { f(); } catch (e) { diag('main err ' + e); }
            }
          }
        }
      });
    }
    if (mainHandler === null) {
      mainHandler = Java.retain(Java.use('android.os.Handler').$new(Java.use('android.os.Looper').getMainLooper()));
    }
    mainHandler.post(MainRunner.$new());
  });
}

// ------------------------------------------------------- types / wire values
const PRIMS = ['int', 'long', 'short', 'byte', 'float', 'double', 'boolean', 'char'];
export function isPrim(t) { return PRIMS.indexOf(t) >= 0; }

const RANGES = { byte: [-128, 127], short: [-32768, 32767], int: [-2147483648, 2147483647] };
function parseIntStrict(t, s) {
  const m = /^([-+]?)0x([0-9a-f]+)$/i.exec(s);
  const n = m ? (m[1] === '-' ? -1 : 1) * parseInt(m[2], 16) : Number(s);
  if (!isFinite(n) || Math.floor(n) !== n) throw new Error('not an integer: ' + clip(s, 40));
  const r = RANGES[t];
  if (r && (n < r[0] || n > r[1])) throw new Error(t + ' out of range: ' + n);
  if (t === 'long' && !Number.isSafeInteger(n)) throw new Error('long beyond 2^53 is not supported: ' + clip(s, 40));
  return n;
}

// UI text -> value of Java type t. Throws on malformed input (never silently 0).
export function coerce(t, v) {
  if (t === 'boolean') return v === true || v === 'true' || v === '1';
  if (t === 'char') { const s = String(v); return s.length ? String.fromCharCode(s.charCodeAt(0)) : '\u0000'; }
  if (t === 'int' || t === 'long' || t === 'short' || t === 'byte') {
    const s = String(v).trim();
    return s === '' ? 0 : parseIntStrict(t, s);
  }
  if (t === 'float' || t === 'double') {
    const s = String(v).trim();
    if (s === '') return 0;
    const n = Number(s);
    if (isNaN(n)) throw new Error('not a number: ' + clip(s, 40));
    return n;
  }
  return v;
}

// The bridge only accepts a plain JS string where the declared type is String or
// Object; CharSequence / Comparable / Serializable need a real java.lang.String.
export function strFor(type, s) {
  if (type === undefined || type === 'java.lang.String' || type === 'java.lang.Object') return s;
  return Java.use('java.lang.String').$new(s);
}

// Wire value {k:'skip'|'null'|'prim'|'str'|'obj', v?, h?} -> JS value.
// strict=true (user-initiated calls) throws on bad input; strict=false (inside
// hooked app code) falls back to the original value so the app never crashes.
export function dec(enc, t, orig, strict) {
  if (!enc) return orig;
  try {
    switch (enc.k) {
      case 'skip': return orig;
      case 'null': return null;
      case 'str': return strFor(t, String(enc.v));
      case 'prim': return isPrim(t) ? coerce(t, enc.v) : strFor(t, String(enc.v));
      case 'obj': {
        const o = handles.get(enc.h);
        if (o === undefined) {
          if (strict) throw new Error('stale object #' + enc.h + ' - pick the object again');
          return orig === undefined ? null : orig;
        }
        return o;
      }
      default: return orig;
    }
  } catch (e) {
    if (strict) throw e;
    diag('arg decode: ' + e);
    return orig;
  }
}

export function defRet(t) {
  if (t === 'void') return undefined;
  if (t === 'boolean') return false;
  if (t === 'char') return '\u0000';
  if (isPrim(t)) return 0;
  return null;
}
