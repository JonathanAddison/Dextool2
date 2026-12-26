// Features that do not depend on the class browser: dex dumper, recorder, TLS/URL
// monitor, Java crash capture, publishing files to Downloads, clipboard.
import Java from 'frida-java-bridge';
import { diag, emit, toast, safeStr, clip, onMain } from './util.js';
import { members } from './reflect.js';
import { setRecord, stopAllRecords } from './hooks.js';

let ctxRef = null, dirPath = '', publishOn = true, inited = false;

export function init(ctx, dir, publish) {
  ctxRef = ctx;
  dirPath = dir;
  publishOn = publish !== false;
  if (inited) return;
  inited = true;
  try { installJavaCrash(); } catch (e) { diag('java crash handler: ' + e); }
}
export function setPublish(p) { publishOn = !!p; }

// -------------------------------------------------------------- file helpers
function writeText(name, text) {
  const File = Java.use('java.io.File');
  const dir = File.$new(dirPath);
  dir.mkdirs();
  const f = File.$new(dir, name);
  const fos = Java.use('java.io.FileOutputStream').$new(f);
  try {
    fos.write(Java.use('java.lang.String').$new(text).getBytes('UTF-8'));
  } finally {
    fos.close();
  }
  return String(f.getAbsolutePath());
}

// Copy a file into the public Downloads folder (MediaStore on Android 10+).
export function publishFile(path, name, mime) {
  if (!publishOn) return;
  if (!ctxRef) throw new Error('no application context yet');
  Java.performNow(() => {
    const sdk = Java.use('android.os.Build$VERSION').SDK_INT.value;
    const src = Java.use('java.io.FileInputStream').$new(Java.use('java.io.File').$new(path));
    let os = null;
    try {
      if (sdk >= 29) {
        const cv = Java.use('android.content.ContentValues').$new();
        const put = cv.put.overload('java.lang.String', 'java.lang.String');
        put.call(cv, '_display_name', name);
        put.call(cv, 'mime_type', mime || 'application/octet-stream');
        const uri = Java.use('android.provider.MediaStore$Downloads').EXTERNAL_CONTENT_URI.value;
        const resolver = ctxRef.getContentResolver();
        // Replace a previous export of the same name instead of letting Downloads fill up with
        // "(1)", "(2)" copies every time the same crash/dump is re-published.
        try {
          resolver.delete(uri, '_display_name=?', Java.array('java.lang.String', [Java.use('java.lang.String').$new(name)]));
        } catch (e) { /* nothing to replace */ }
        const out = resolver.insert(uri, cv);
        if (out === null) throw new Error('MediaStore insert failed');
        os = resolver.openOutputStream(out);
      } else {
        os = Java.use('java.io.FileOutputStream').$new('/sdcard/Download/' + name);
      }
      const buf = Java.array('byte', new Array(16384).fill(0));
      let n;
      while ((n = src.read(buf)) > 0) os.write(buf, 0, n);
    } finally {
      try { if (os !== null) os.close(); } catch (e) { /* ignore */ }
      try { src.close(); } catch (e) { /* ignore */ }
    }
  });
}

// ------------------------------------------------------------- crash capture
function installJavaCrash() {
  const Thread = Java.use('java.lang.Thread');
  const prev = Thread.getDefaultUncaughtExceptionHandler();
  const Crash = Java.registerClass({
    name: 're.tool.Crash' + Date.now().toString(36),
    implements: [Java.use('java.lang.Thread$UncaughtExceptionHandler')],
    methods: {
      uncaughtException(t, e) {
        try {
          const text = 'thread=' + t.getName() + '\n' + Java.use('android.util.Log').getStackTraceString(e);
          const name = 'jcrash_' + Date.now() + '.txt';
          const path = writeText(name, text);
          if (publishOn) publishFile(path, 'libtool_' + name, 'text/plain');
        } catch (x) { diag('jcrash save: ' + x); }
        if (prev !== null) prev.uncaughtException(t, e);
      }
    }
  });
  Thread.setDefaultUncaughtExceptionHandler(Crash.$new());
}

// ---------------------------------------------------------------- dex dumper
const DEX_PATTERN = '64 65 78 0a 30 33';          // "dex\n03"
const SCAN_CHUNK = 4 * 1024 * 1024;
let dumping = false;

function dexSizeAt(addr) {
  try {
    const v = addr.add(6).readU8();
    if (v < 0x35 || v > 0x39 || addr.add(7).readU8() !== 0) return 0;          // 035..039, NUL
    if (addr.add(36).readU32() !== 0x70) return 0;                                // header_size
    if (addr.add(40).readU32() !== 0x12345678) return 0;                          // endian_tag
    const size = addr.add(32).readU32();                                          // file_size
    return size >= 0x70 && size <= 0x10000000 ? size : 0;
  } catch (e) { return 0; }
}

function skipRange(r) {
  if (r.size < 0x70 || r.size > 0x40000000) return true;
  const p = r.file && r.file.path ? r.file.path : '';
  return /^\/(dev|proc|sys)\//.test(p);
}

export function dumpDex() {
  if (dumping) { toast('dump already running'); return; }
  const ranges = Process.enumerateRanges('r--').filter(r => !skipRange(r));
  dumping = true;
  emit({ t: 'status', k: 'dump', on: true });
  const seen = new Set();
  let ri = 0, off = 0, found = 0, errors = 0;

  const finish = () => {
    dumping = false;
    emit({ t: 'status', k: 'dump', on: false });
    toast(found + ' dex image(s) dumped' + (errors ? ', ' + errors + ' unreadable chunk(s)' : ''));
  };
  const step = () => {
    const t0 = Date.now();
    while (ri < ranges.length && Date.now() - t0 < 50) {     // keep the JS lock free between slices
      const r = ranges[ri];
      const len = Math.min(SCAN_CHUNK + 5, r.size - off);
      try {
        for (const m of Memory.scanSync(r.base.add(off), len, DEX_PATTERN)) {
          const key = m.address.toString();
          if (seen.has(key)) continue;
          seen.add(key);
          const size = dexSizeAt(m.address);
          if (size === 0) continue;
          const buf = m.address.readByteArray(size);
          if (buf === null) continue;
          found++;
          emit({ t: 'dex', name: 'classes_' + key.replace(/^0x/, '') + '.dex', size }, buf);
        }
      } catch (e) { errors++; }
      off += SCAN_CHUNK;
      if (off >= r.size) { ri++; off = 0; }
    }
    if (ri < ranges.length) setTimeout(step, 0); else finish();
  };
  setTimeout(step, 0);
}

// ------------------------------------------------------------------ recorder
const REC_MAX_CLASSES = 300;
const REC_MAX_METHODS = 3000;
let recording = false, recTimer = null;

function stopRecord() {
  recording = false;
  if (recTimer !== null) { clearTimeout(recTimer); recTimer = null; }
  const n = stopAllRecords();
  emit({ t: 'status', k: 'recorder', on: false });
  toast('recorder stopped (' + n + ' methods unhooked)');
}

export function record(on, scope) {
  if (!on) { stopRecord(); return; }
  if (recording) { toast('recorder already running'); return; }
  scope = String(scope || '').trim();
  if (scope.length < 3) throw new Error('scope too short (min 3 chars) - use your app package prefix');
  const all = Java.enumerateLoadedClassesSync()
    .filter(n => n.charAt(0) !== '[' && n.startsWith(scope) && !n.startsWith('re.tool.'))
    .sort();
  const names = all.slice(0, REC_MAX_CLASSES);
  let i = 0, methods = 0, failed = 0;
  recording = true;
  emit({ t: 'status', k: 'recorder', on: true });

  const step = () => {
    recTimer = null;
    if (!recording) return;
    Java.performNow(() => {
      const end = Math.min(i + 10, names.length);
      for (; i < end; i++) {
        try {
          for (const m of members(names[i]).methods) {
            if (methods >= REC_MAX_METHODS) break;
            if (m.ov < 0 || m.abs) continue;
            try { setRecord(names[i], m.n, m.ov, true); methods++; } catch (e) { failed++; }
          }
        } catch (e) { failed++; }
      }
    });
    if (i < names.length && methods < REC_MAX_METHODS) {
      recTimer = setTimeout(step, 0);
    } else {
      toast('recording ' + methods + ' methods in ' + names.length + ' classes' +
        (all.length > names.length ? ' (scope matched ' + all.length + ', capped)' : '') +
        (failed ? ', ' + failed + ' failed' : ''));
    }
  };
  recTimer = setTimeout(step, 0);
}

// ------------------------------------------------------------------- monitor
const TLS_LIBS = /libssl|libjavacrypto|conscrypt|boringssl|libcronet|wolfssl|mbedtls/i;
let monitorOn = false, listeners = [], urlOv = null;

function javaStack() {
  const out = [];
  try {
    if (Java.vm.tryGetEnv() === null) return out;
    Java.performNow(() => {
      const t = Java.use('java.lang.Thread').currentThread().getStackTrace();
      for (let i = 0; i < t.length && out.length < 12; i++) {
        const c = t[i].getClassName();
        if (c.startsWith('dalvik.system.VMStack') || c === 'java.lang.Thread' || c.startsWith('re.tool.')) continue;
        out.push({ s: clip(String(t[i]), 200), c });
      }
    });
  } catch (e) { /* not a Java thread */ }
  return out;
}

function preview(p, len) {
  try {
    const n = Math.min(len, 512);
    if (n <= 0) return '';
    const buf = p.readByteArray(n);
    if (buf === null) return '';
    const u = new Uint8Array(buf);
    let s = '';
    for (let i = 0; i < u.length; i++) {
      const c = u[i];
      s += (c >= 32 && c < 127) || c === 10 || c === 13 || c === 9 ? String.fromCharCode(c) : '.';
    }
    return s;
  } catch (e) { return ''; }
}

function findSym(mod, name) {
  try { const a = mod.findExportByName(name); if (a !== null) return a; } catch (e) { /* fall through */ }
  try {
    for (const s of mod.enumerateSymbols()) if (s.name === name) return s.address;
  } catch (e) { /* no symbol table */ }
  return null;
}

function logTraffic(dir, fd, len, p) {
  emit({
    t: 'log', ch: 'monitor',
    text: 'TLS ' + dir + ' fd=' + fd + ' len=' + len,
    preview: preview(p, len), stack: javaStack()
  });
}

function stopMonitor() {
  for (const l of listeners) { try { l.detach(); } catch (e) { /* ignore */ } }
  listeners = [];
  if (urlOv !== null) { try { urlOv.implementation = null; } catch (e) { /* ignore */ } urlOv = null; }
  try { Interceptor.flush(); } catch (e) { /* ignore */ }
  monitorOn = false;
  emit({ t: 'status', k: 'monitor', on: false });
  toast('monitor stopped');
}

export function monitor(on) {
  if (!on) { stopMonitor(); return; }
  if (monitorOn) { toast('monitor already running'); return; }
  let hooked = 0;
  const seen = new Set();
  const attach = (addr, cb) => {
    if (addr === null || seen.has(addr.toString())) return;
    seen.add(addr.toString());
    listeners.push(Interceptor.attach(addr, cb));
    hooked++;
  };
  for (const mod of Process.enumerateModules()) {
    if (!TLS_LIBS.test(mod.name)) continue;
    const wr = findSym(mod, 'SSL_write'), rd = findSym(mod, 'SSL_read'), gf = findSym(mod, 'SSL_get_fd');
    const getfd = gf !== null ? new NativeFunction(gf, 'int', ['pointer']) : null;
    const fdOf = ssl => { try { return getfd !== null ? getfd(ssl) : -1; } catch (e) { return -1; } };
    attach(wr, {
      onEnter(a) { try { logTraffic('write', fdOf(a[0]), a[2].toInt32(), a[1]); } catch (e) { /* ignore */ } }
    });
    attach(rd, {
      onEnter(a) { this.ssl = a[0]; this.buf = a[1]; },
      onLeave(ret) {
        try {
          const n = ret.toInt32();
          if (n > 0) logTraffic('read', fdOf(this.ssl), n, this.buf);
        } catch (e) { /* ignore */ }
      }
    });
  }
  let urlOk = false;
  try {
    const ov = Java.use('java.net.URL').openConnection.overload();
    ov.implementation = function () {
      try {
        emit({ t: 'log', ch: 'monitor', text: 'URL.openConnection ' + safeStr(this, 300), preview: '', stack: javaStack() });
      } catch (e) { /* ignore */ }
      return ov.call(this);
    };
    urlOv = ov;
    urlOk = true;
  } catch (e) { diag('monitor url hook: ' + e); }
  if (hooked === 0 && !urlOk) { stopMonitor(); throw new Error('nothing to hook'); }
  monitorOn = true;
  emit({ t: 'status', k: 'monitor', on: true });
  toast('monitor on: ' + hooked + ' TLS hook(s)' + (urlOk ? ' + URL.openConnection' : '') +
    (hooked === 0 ? ' (no TLS library exposes SSL_read/SSL_write)' : ''));
}

// ----------------------------------------------------------------- clipboard
export function copyText(text) {
  if (!ctxRef) throw new Error('no application context yet');
  onMain(() => {
    const cm = Java.cast(ctxRef.getSystemService('clipboard'), Java.use('android.content.ClipboardManager'));
    const clip2 = Java.use('android.content.ClipData').newPlainText(
      Java.use('java.lang.String').$new('libtool'), Java.use('java.lang.String').$new(String(text)));
    cm.setPrimaryClip(clip2);
    toast('copied');
  });
}
