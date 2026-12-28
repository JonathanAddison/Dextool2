// Features that do not depend on the class browser: dex dumper, recorder, TLS/URL
// monitor, Java crash capture, publishing files to Downloads, clipboard.
import Java from 'frida-java-bridge';
import { diag, emit, toast, safeStr, clip, onMain } from './util.js';
import { members } from './reflect.js';
import { setRecord, stopAllRecords } from './hooks.js';
import { startTlsMonitor, stopTlsMonitor } from './tls-monitor.js';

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
let monitorOn = false, urlHook = null;

function javaStack() {
  const out = [];
  try {
    if (Java.vm.tryGetEnv() === null) return out;
    const t = Java.use('java.lang.Thread').currentThread().getStackTrace();
    for (let i = 0; i < t.length && out.length < 12; i++) {
      const c = t[i].getClassName();
      if (c.startsWith('dalvik.system.VMStack') || c === 'java.lang.Thread' || c.startsWith('re.tool.')) continue;
      out.push({ s: clip(String(t[i]), 200), c });
    }
  } catch (e) { /* URL hook may run outside a Java-attached context */ }
  return out;
}

function stopMonitor() {
  stopTlsMonitor();
  if (urlHook !== null) {
    try {
      if (urlHook.ov.implementation === urlHook.replacement) {
        urlHook.ov.implementation = urlHook.previous || null;
      }
    } catch (e) { /* class loader may already be gone */ }
    urlHook = null;
  }
  try { Interceptor.flush(); } catch (e) { /* ignore */ }
  monitorOn = false;
  emit({ t: 'status', k: 'monitor', on: false });
  toast('monitor stopped');
}

export function monitor(on) {
  if (!on) { stopMonitor(); return; }
  if (monitorOn) { toast('monitor already running'); return; }

  const tls = startTlsMonitor(event => {
    if (event.network) {
      emit({ t: 'log', ch: 'network', direction: event.direction || '', protocol: event.protocol || '',
        text: event.text || 'Network event', preview: event.preview || '', stack: event.stack || [] });
    } else {
      emit({ t: 'log', ch: 'monitor', text: event.text, preview: event.preview || '', stack: event.stack || [] });
    }
  });

  let urlOk = false;
  try {
    const ov = Java.use('java.net.URL').openConnection.overload();
    const previous = ov.implementation;
    const replacement = function () {
      try {
        emit({ t: 'log', ch: 'monitor', text: 'URL.openConnection ' + safeStr(this, 300), preview: '', stack: javaStack() });
      } catch (e) { /* never affect the target app */ }
      return previous ? previous.apply(this, arguments) : ov.call(this);
    };
    ov.implementation = replacement;
    urlHook = { ov, previous, replacement };
    urlOk = true;
  } catch (e) { diag('monitor url hook: ' + e); }

  if (tls.nativeHooks === 0 && tls.javaHooks === 0 && !urlOk) {
    stopMonitor();
    throw new Error('nothing to hook');
  }
  monitorOn = true;
  emit({ t: 'status', k: 'monitor', on: true });
  const tlsCount = tls.nativeHooks + tls.javaHooks;
  toast('monitor on: ' + tlsCount + ' TLS API hook(s) in ' + tls.modules + ' module(s)' +
    (urlOk ? ' + URL.openConnection' : '') +
    (tlsCount === 0 ? ' (no supported TLS API exposed yet)' : ''));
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
