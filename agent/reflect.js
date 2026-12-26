// Reflection helpers shared by core / hooks / features.
import Java from 'frida-java-bridge';
import { getObj, safeStr, coerce, isPrim, strFor } from './util.js';

// ---------------------------------------------------------------- class lookup
// Classes of secondary class loaders (DexClassLoader, plugins...) are not found by
// Java.use() with the default loader. Remember which factory resolved a class.
const factories = new Map();
const memberCache = new Map();
const MEMBER_CACHE_MAX = 64;

export function useClass(name) {
  const f = factories.get(name);
  if (f !== undefined) return f.use(name);
  try {
    return Java.use(name);
  } catch (firstError) {
    let loaders = [];
    try { loaders = Java.enumerateClassLoadersSync(); } catch (e) { /* not supported */ }
    for (const loader of loaders) {
      try {
        loader.loadClass(name);
        const factory = Java.ClassFactory.get(loader);
        const klass = factory.use(name);
        factories.set(name, factory);
        return klass;
      } catch (e) { /* next loader */ }
    }
    throw firstError;
  }
}

// Forget cached member tables / loader choices (e.g. after a class was reloaded).
export function clearCaches() {
  memberCache.clear();
  factories.clear();
}

export function choose(name, callbacks) {
  useClass(name);
  (factories.get(name) || Java).choose(name, callbacks);
}

// ----------------------------------------------------------------- member table

function paramNames(types) {
  const p = [];
  for (let j = 0; j < types.length; j++) p.push(types[j].getName());
  return p;
}
function sameTypes(overload, p) {
  const at = overload.argumentTypes;
  if (at.length !== p.length) return false;
  for (let i = 0; i < p.length; i++) if (at[i].className !== p[i]) return false;
  return true;
}
function findOverload(overloads, p) {
  for (let o = 0; o < overloads.length; o++) if (sameTypes(overloads[o], p)) return o;
  return -1;
}

// Declared methods / fields / constructors of a class with the index of the matching
// frida overload ("ov"), so the UI can address exactly one overload.
export function members(cls) {
  const cached = memberCache.get(cls);
  if (cached) return cached;
  const klass = useClass(cls);
  const Mod = Java.use('java.lang.reflect.Modifier');
  const methods = [], fields = [], ctors = [];
  const ovCache = new Map();

  const ms = klass.class.getDeclaredMethods();
  for (let i = 0; i < ms.length; i++) {
    const m = ms[i];
    const n = m.getName();
    const p = paramNames(m.getParameterTypes());
    const mods = m.getModifiers();
    let ov = -1;
    try {
      let ovs = ovCache.get(n);
      if (ovs === undefined) { ovs = klass[n].overloads; ovCache.set(n, ovs); }
      ov = findOverload(ovs, p);
    } catch (e) { /* not addressable through the wrapper */ }
    methods.push({
      n, mods: Mod.toString(mods), ret: m.getReturnType().getName(), p,
      st: Mod.isStatic(mods), abs: Mod.isAbstract(mods), ov
    });
  }

  const fs = klass.class.getDeclaredFields();
  for (let i = 0; i < fs.length; i++) {
    const f = fs[i];
    const mods = f.getModifiers();
    fields.push({ n: f.getName(), mods: Mod.toString(mods), t: f.getType().getName(), st: Mod.isStatic(mods) });
  }

  let newOvs = null;
  try { newOvs = klass.$new.overloads; } catch (e) { /* no constructors exposed */ }
  const cs = klass.class.getDeclaredConstructors();
  for (let i = 0; i < cs.length; i++) {
    const p = paramNames(cs[i].getParameterTypes());
    ctors.push({ p, ov: newOvs ? findOverload(newOvs, p) : -1 });
  }

  const info = { methods, fields, ctors };
  if (memberCache.size >= MEMBER_CACHE_MAX) memberCache.delete(memberCache.keys().next().value);
  memberCache.set(cls, info);
  return info;
}

export function findMethod(cls, name, ov) {
  const ms = members(cls).methods;
  for (const m of ms) if (m.n === name && m.ov === ov) return m;
  return null;
}

// Pick the overload index: the one the UI addressed, else the first with nargs arguments.
export function resolveOv(klass, name, ov, nargs) {
  const ovs = klass[name].overloads;
  if (ov >= 0 && ovs[ov]) return ov;
  for (let i = 0; i < ovs.length; i++) if (ovs[i].argumentTypes.length === nargs) return i;
  return 0;
}

// ----------------------------------------------------------------------- fields
// frida-java-bridge (class-model.js, model_add_field) registers methods first and then fields;
// a field whose name is already taken - by a method of the same name - is exposed under
// "_name" (and "__name" if that is taken too). Plain obj[name] would return the method wrapper.
export function fieldRef(target, name) {
  let key = name;
  for (let i = 0; i < 4; i++) {
    const f = target[key];
    if (f !== undefined && f !== null && typeof f === 'object' && 'value' in f) return f;
    key = '_' + key;
  }
  throw new Error('field ' + name + ' is not accessible');
}

function isStaticField(cls, name) {
  for (const f of members(cls).fields) if (f.n === name) return f.st;
  throw new Error('no such field: ' + name);
}

export function readField(cls, name, h) {
  const k = useClass(cls);
  if (h) return safeStr(fieldRef(Java.cast(getObj(h), k), name).value, 256);
  if (!isStaticField(cls, name)) return '(needs instance)';
  return safeStr(fieldRef(k, name).value, 256);
}

function fieldValue(type, val) {
  if (type === 'java.lang.String' || type === 'java.lang.CharSequence') return strFor(type, String(val));
  if (isPrim(type)) return coerce(type, val);
  throw new Error('cannot set a field of type ' + type + ' from text');
}

export function setField(cls, name, h, type, val) {
  const k = useClass(cls);
  const v = fieldValue(type, val);
  if (h) { fieldRef(Java.cast(getObj(h), k), name).value = v; return; }
  if (!isStaticField(cls, name)) throw new Error('instance field: open an instance first');
  fieldRef(k, name).value = v;
}
