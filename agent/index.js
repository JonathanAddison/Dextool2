// Agent entry point. Bundled with esbuild into a single script that the native library embeds
// and runs inside the app through the embedded Frida GumJS runtime.
import './polyfill.js';
import Java from 'frida-java-bridge';
import { diag, emit, clip, errStr } from './util.js';
import * as core from './core.js';
import * as features from './features.js';
import * as overlay from './overlay.js';

// Use the bundled bridge everywhere (also for code typed into the Script tab) so there
// is exactly one bridge instance in the process.
try {
  Object.defineProperty(globalThis, 'Java', { value: Java, configurable: true, writable: true, enumerable: true });
} catch (e) { diag('could not publish Java global: ' + e); }

// console.* -> Script tab
function fmt(a) {
  return a.map(x => {
    if (typeof x === 'string') return x;
    try { return x !== null && typeof x === 'object' ? JSON.stringify(x) : String(x); } catch (e) { return String(x); }
  }).join(' ');
}
['log', 'info', 'debug', 'warn', 'error'].forEach(k => {
  console[k] = (...a) => {
    const s = fmt(a);
    emit({ t: 'log', ch: 'script', text: clip((k === 'log' || k === 'info' ? '' : k + ': ') + s, 4000) });
    if (k === 'warn' || k === 'error') diag('console.' + k + ': ' + clip(s, 300));
  };
});

// Capture the abort message and the abort() call itself: they explain many native aborts that
// otherwise kill the app silently.
try {
  const sam = Module.findExportByName('libc.so', 'android_set_abort_message');
  if (sam !== null) {
    Interceptor.attach(sam, {
      onEnter(a) { try { diag('ABORT MESSAGE: ' + a[0].readCString()); } catch (e) { /* ignore */ } }
    });
  }
  const ab = Module.findExportByName('libc.so', 'abort');
  if (ab !== null) Interceptor.attach(ab, { onEnter() { diag('ABORT called'); } });
} catch (e) { diag('abort hook: ' + e); }

let booted = false, recvInstalled = false, tries = 0, bootErrors = 0;

function loop(m) {
  try { Java.performNow(() => core.dispatch(m)); } catch (e) { diag('dispatch: ' + e); }
  recv('cmd', loop);
}

function boot(app) {
  const Build = Java.use('android.os.Build$VERSION');
  const File = Java.use('java.io.File');
  const ctx = app.getApplicationContext();
  let dir = null;
  try {
    const ext = ctx.getExternalFilesDir(null);
    if (ext !== null) dir = File.$new(ext, 'tool');
  } catch (e) { /* no external storage */ }
  if (dir === null || (!dir.exists() && !dir.mkdirs())) dir = File.$new(ctx.getFilesDir(), 'tool');
  dir.mkdirs();
  const dirPath = String(dir.getAbsolutePath());

  core.init(ctx);
  features.init(ctx, dirPath, true);
  overlay.start(app);
  if (!recvInstalled) { recvInstalled = true; recv('cmd', loop); }
  emit({ t: 'paths', dir: dirPath, pkg: String(ctx.getPackageName()), sdk: Build.SDK_INT.value });
  diag('agent ready');
  emit({ t: 'ready' });
}

function attempt() {
  if (booted) return;
  try {
    if (!Java.available) { diag('Java not available yet'); setTimeout(attempt, 500); return; }
    Java.perform(() => {
      try {
        const app = Java.use('android.app.ActivityThread').currentApplication();
        if (app === null) {
          if (tries++ < 40) diag('no application yet');
          setTimeout(attempt, 250);
          return;
        }
        boot(app);                      // every step is idempotent, so a retry is safe
        booted = true;
      } catch (e) {
        diag('boot err ' + errStr(e));
        if (++bootErrors < 20) setTimeout(attempt, 500); else diag('giving up after ' + bootErrors + ' errors');
      }
    });
  } catch (e) {
    diag('attempt err ' + errStr(e));
    setTimeout(attempt, 500);
  }
}

diag('agent loaded');
attempt();
