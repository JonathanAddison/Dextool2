// In-memory stand-in for frida-java-bridge, faithful to the behaviours the agent relies on:
//  * overload objects: argumentTypes / returnType / implementation; calling one runs the ORIGINAL
//  * overload order differs from reflection order (so index mapping bugs show up)
//  * a field whose name collides with a method is exposed as "_name"
//  * JS strings are only compatible with String / Object (not CharSequence), char is a 1-char string
//  * classes of a secondary class loader are invisible to the default Java.use()
import fs from 'node:fs';
import { host } from './frida-globals.mjs';

export const MOD = { PUBLIC: 1, PRIVATE: 2, PROTECTED: 4, STATIC: 8, FINAL: 16, ABSTRACT: 1024 };

const defs = new Map();
const instances = new Map();
const wrappers = new Map();
const builtins = new Map();
let hseq = 0;

export const model = {
  stack: [],              // StackTraceElement fallback: [{c, m, s}]
  backtrace: [],          // Frida Java.backtrace() frames with DEX origin and source metadata
  registered: [],         // specs passed to Java.registerClass
  sdk: 30,
  universal: false,
  uncaughtHandler: null,
  inserted: [], out: null, clipboard: null
};

export function resetModel() {
  defs.clear(); instances.clear(); wrappers.clear(); builtins.clear();
  model.stack = []; model.backtrace = []; model.registered.length = 0; model.universal = false;
  model.uncaughtHandler = null; model.inserted = []; model.out = null; model.clipboard = null;
  installBuiltins();
}
export function setBuiltin(name, obj) { builtins.set(name, obj); }

// ----------------------------------------------------------------- type rules
function compat(type, v) {
  switch (type) {
    case 'boolean': return typeof v === 'boolean';
    case 'byte': case 'short': case 'int': case 'long': case 'float': case 'double': return typeof v === 'number';
    case 'char': return typeof v === 'string' && v.length === 1;
    case 'void': return v === undefined;
    case 'java.lang.String': return v === null || typeof v === 'string' || (typeof v === 'object' && v.$jstr !== undefined);
    case 'java.lang.Object': return v === null || typeof v === 'string' || (typeof v === 'object' && v.$h !== undefined);
    default: return v === null || (typeof v === 'object' && v !== undefined && (v.$h !== undefined || v.$jstr !== undefined));
  }
}
function defaultValue(t) {
  if (t === 'void') return undefined;
  if (t === 'boolean') return false;
  if (t === 'char') return '\u0000';
  if (['byte', 'short', 'int', 'long', 'float', 'double'].includes(t)) return 0;
  return null;
}

// -------------------------------------------------------------- model classes
export function defineClass(d) {
  const def = {
    superName: 'java.lang.Object', mods: MOD.PUBLIC, fields: [], methods: [], ctors: [{ p: [] }], loader: 'app', ...d
  };
  defs.set(def.name, def);
  instances.set(def.name, []);
  wrappers.delete(def.name);
  return def;
}

export function newInstance(name, vals = {}) {
  const def = defs.get(name);
  const inst = { $className: name, $h: { h: ++hseq }, _vals: {} };
  for (const f of def.fields) if (!f.st) inst._vals[f.n] = f.v;
  Object.assign(inst._vals, vals);
  attachMembers(inst, def);
  inst.toString = () => (def.toStringImpl ? def.toStringImpl(inst) : name + '@' + inst.$h.h);
  instances.get(name).push(inst);
  return inst;
}

function makeOverload(def, m) {
  const o = function (...args) {
    if (args.length !== m.p.length) throw new Error('argument count mismatch for ' + m.n);
    args.forEach((a, i) => {
      if (!compat(m.p[i], a)) throw new Error(m.n + ': argument ' + i + ' is not compatible with ' + m.p[i]);
    });
    return m.impl ? m.impl(this, ...args) : defaultValue(m.ret);
  };
  o.argumentTypes = m.p.map(className => ({ className }));
  o.returnType = { className: m.ret };
  o._impl = null;
  Object.defineProperty(o, 'implementation', { get() { return o._impl; }, set(f) { o._impl = f; }, configurable: true });
  o._m = m;
  return o;
}

function overloadTable(def) {
  if (def._ov) return def._ov;
  const byName = new Map();
  for (const m of def.methods) {
    if (!byName.has(m.n)) byName.set(m.n, []);
    byName.get(m.n).push(m);
  }
  const table = new Map();
  for (const [n, ms] of byName) {
    const ovs = [...ms].reverse().map(m => makeOverload(def, m));     // reversed vs reflection order
    const d = function (...args) {
      const o = ovs.find(x => x.argumentTypes.length === args.length);
      if (!o) throw new Error(n + ': argument count mismatch');
      return o.apply(this, args);
    };
    d.overloads = ovs;
    table.set(n, d);
  }
  def._ov = table;
  return table;
}

function attachMembers(target, def) {
  const table = overloadTable(def);
  for (const [n, d] of table) target[n] = d;
  for (const f of def.fields) {
    const isClassWrapper = target._vals === undefined;
    if (!f.st && isClassWrapper) continue;
    const key = table.has(f.n) ? '_' + f.n : f.n;
    Object.defineProperty(target, key, {
      enumerable: true, configurable: true,
      value: {
        get value() { return f.st ? f.v : target._vals[f.n]; },
        set value(x) {
          if (!compat(f.t, x)) throw new Error('value is not compatible with ' + f.t);
          if (f.st) f.v = x; else target._vals[f.n] = x;
        }
      }
    });
  }
}

const typeObj = n => ({ getName: () => n });
function classObjOf(def) {
  return {
    getName: () => def.name,
    getModifiers: () => def.mods,
    getSuperclass: () => (def.superName ? typeObj(def.superName) : null),
    getDeclaredMethods: () => def.methods.map(m => ({
      getName: () => m.n,
      getParameterTypes: () => m.p.map(typeObj),
      getReturnType: () => typeObj(m.ret),
      getModifiers: () => (m.st ? MOD.STATIC : 0) | (m.abs ? MOD.ABSTRACT : 0) | MOD.PUBLIC
    })),
    getDeclaredFields: () => def.fields.map(f => ({
      getName: () => f.n, getType: () => typeObj(f.t), getModifiers: () => (f.st ? MOD.STATIC : 0) | MOD.PUBLIC
    })),
    getDeclaredConstructors: () => def.ctors.map(c => ({ getParameterTypes: () => c.p.map(typeObj) }))
  };
}

function classWrapper(def) {
  const W = { $className: def.name, class: classObjOf(def) };
  attachMembers(W, def);
  const ovs = [...def.ctors].reverse().map(c => {
    const o = function (...args) {
      if (def.mods & MOD.ABSTRACT) throw new Error('java.lang.InstantiationException: ' + def.name);
      const inst = newInstance(def.name);
      if (c.init) c.init(inst, ...args);
      return inst;
    };
    o.argumentTypes = c.p.map(className => ({ className }));
    o.returnType = { className: 'void' };
    return o;
  });
  const d = function (...args) { return ovs.find(x => x.argumentTypes.length === args.length).apply(this, args); };
  d.overloads = ovs;
  W.$new = d;
  return W;
}

// -------------------------------------------------------------- class loaders
const canLoad = (loaderKey, def) => def.loader === 'app' || def.loader === loaderKey;
const loaders = {
  app: { key: 'app', $h: {}, loadClass(n) { return loadVia('app', n); } },
  plugin: { key: 'plugin', $h: {}, loadClass(n) { return loadVia('plugin', n); } }
};
function loadVia(key, n) {
  const d = defs.get(n);
  if (!d || !canLoad(key, d)) throw new Error('java.lang.ClassNotFoundException: ' + n);
  return classObjOf(d);
}
function useVia(key, name) {
  if (builtins.has(name)) return builtins.get(name);
  const d = defs.get(name);
  if (!d || !canLoad(key, d)) {
    if (model.universal) return universal();
    throw new Error('java.lang.ClassNotFoundException: ' + name);
  }
  if (!wrappers.has(name)) wrappers.set(name, classWrapper(d));
  return wrappers.get(name);
}
function chooseVia(key, name, cb) {
  useVia(key, name);
  for (const inst of instances.get(name) || []) {
    if (cb.onMatch(inst) === 'stop') break;
  }
  cb.onComplete();
}

// ------------------------------------------------------------- universal stub
function universal() {
  const f = function () { /* callable */ };
  const u = new Proxy(f, {
    get(_, p) {
      if (p === Symbol.toPrimitive) return () => 0;
      if (p === 'then') return undefined;
      if (p === Symbol.iterator) return undefined;
      return u;
    },
    apply() { return u; },
    construct() { return u; }
  });
  return u;
}

// ------------------------------------------------------------------ builtins
function installBuiltins() {
  const strObj = s => ({ $jstr: s, $h: { s }, toString: () => s, getBytes: () => Array.from(Buffer.from(s, 'utf8')) });
  const frameObj = f => ({ getClassName: () => f.c, getMethodName: () => f.m, toString: () => f.s || (f.c + '.' + f.m + '(X.java)') });
  const mod = m => [m & MOD.PUBLIC ? 'public' : '', m & MOD.PRIVATE ? 'private' : '', m & MOD.STATIC ? 'static' : '',
    m & MOD.FINAL ? 'final' : '', m & MOD.ABSTRACT ? 'abstract' : ''].filter(Boolean).join(' ');

  builtins.set('java.lang.Class', {
    forName(name, init, loader) { return loadVia(loader.key, name); }
  });
  builtins.set('java.lang.reflect.Modifier', {
    toString: mod, isStatic: m => (m & MOD.STATIC) !== 0, isAbstract: m => (m & MOD.ABSTRACT) !== 0
  });
  builtins.set('java.lang.Runnable', { $className: 'java.lang.Runnable' });
  builtins.set('java.lang.Thread$UncaughtExceptionHandler', { $className: 'java.lang.Thread$UncaughtExceptionHandler' });
  builtins.set('android.os.Looper', { getMainLooper: () => ({}) });
  builtins.set('android.os.Handler', {
    $new: () => ({
      post: r => { setTimeout(() => r.run(), 0); return true; },
      postDelayed: (r, ms) => { setTimeout(() => r.run(), ms); return true; }
    })
  });
  builtins.set('java.lang.Thread', {
    currentThread: () => ({ getStackTrace: () => model.stack.map(frameObj) }),
    getDefaultUncaughtExceptionHandler: () => model.uncaughtHandler,
    setDefaultUncaughtExceptionHandler: h => { model.uncaughtHandler = h; }
  });
  builtins.set('java.util.IdentityHashMap', {
    $new: () => {
      const map = new Map();
      return {
        put(key, value) { const old = map.get(key); map.set(key, value); return old === undefined ? null : old; },
        get(key) { return map.has(key) ? map.get(key) : null; },
        remove(key) { const old = map.get(key); map.delete(key); return old === undefined ? null : old; },
        clear() { map.clear(); },
        size() { return map.size; }
      };
    }
  });
  builtins.set('java.lang.String', { $new: s => strObj(String(s)) });
  builtins.set('android.util.Log', { getStackTraceString: e => 'trace of ' + String(e) });
  builtins.set('android.os.Build$VERSION', { SDK_INT: { get value() { return model.sdk; } } });
  builtins.set('android.provider.MediaStore$Downloads', { EXTERNAL_CONTENT_URI: { value: 'content://downloads' } });
  builtins.set('android.content.ContentValues', {
    $new: () => {
      const cv = { values: {} };
      cv.put = { overload: () => ({ call: (self, k, v) => { cv.values[k] = v; } }) };
      return cv;
    }
  });
  builtins.set('java.io.File', {
    $new: (a, b) => {
      const p = b === undefined ? String(a) : String(a.path) + '/' + b;
      return { path: p, mkdirs: () => true, exists: () => true, getAbsolutePath: () => p };
    }
  });
  builtins.set('java.io.FileInputStream', {
    $new: file => {
      const data = fs.readFileSync(file.path);
      let pos = 0;
      return {
        read: buf => {
          if (pos >= data.length) return -1;
          const n = Math.min(buf.length, data.length - pos);
          for (let i = 0; i < n; i++) buf[i] = data[pos + i];
          pos += n;
          return n;
        },
        close() { this.closed = true; }
      };
    }
  });
  builtins.set('java.io.FileOutputStream', {
    $new: f => ({ file: f, write() { /* ignore */ }, close() { /* ignore */ } })
  });
  builtins.set('android.content.ClipboardManager', { $className: 'android.content.ClipboardManager' });
  builtins.set('android.content.ClipData', {
    newPlainText: (label, text) => ({ label: String(label), text: String(text) })
  });
}
installBuiltins();

// --------------------------------------------------------------- Java facade
const Java = {
  available: true,
  perform: fn => fn(),
  performNow: fn => fn(),
  use: name => useVia('app', name),
  choose: (name, cb) => chooseVia('app', name, cb),
  retain: o => o,
  cast: o => o,
  array: (type, arr) => arr,
  vm: { tryGetEnv: () => ({}) },
  backtrace: options => ({ id: 'mock-backtrace', frames: model.backtrace.slice(0, options && options.limit ? options.limit : 16) }),
  enumerateLoadedClassesSync: () => [...defs.keys()],
  enumerateClassLoadersSync: () => [loaders.app, loaders.plugin],
  ClassFactory: {
    get: loader => ({ use: n => useVia(loader.key, n), choose: (n, cb) => chooseVia(loader.key, n, cb) })
  },
  registerClass(spec) {
    model.registered.push(spec);
    return { spec, $new: () => spec.methods };
  }
};
export default Java;

// Simulate the app calling a method: runs the installed replacement, else the original.
export function appCall(className, name, paramTypes, thisObj, ...args) {
  const w = Java.use(className);
  const ovs = w[name].overloads;
  const o = ovs.find(x => x.argumentTypes.map(t => t.className).join(',') === paramTypes.join(','));
  if (!o) throw new Error('no such overload ' + name + '(' + paramTypes.join(',') + ')');
  if (o._impl === null) return o.apply(thisObj, args);
  const r = o._impl.apply(thisObj, args);
  if (!compat(o._m.ret, r)) throw new Error('implementation returned an incompatible value for ' + name + ': ' + String(r));
  return r;
}

export function flush(ms = 5) { return new Promise(r => setTimeout(r, ms)); }
export function lastHostMessages() { return host.sent.map(s => s.msg); }
