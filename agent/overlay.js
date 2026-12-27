// Hosts the native ImGui renderer in a translucent SurfaceView on top of the current
// Activity, forwards touches and bridges the soft keyboard through a hidden EditText.
import Java from 'frida-java-bridge';
import { diag as rawDiag, onMain } from './util.js';

function diag(m) { rawDiag('overlay: ' + m); }

// Release retained JNI global references deterministically. Frida also cleans them
// up during GC, but UI lifecycle callbacks can otherwise accumulate references.
function disposeJava(o) {
  try { if (o !== null && o !== undefined) o.$dispose(); } catch (e) { /* already disposed */ }
}

let NF = null;
let overlayView = null, proxy = null, currentDecor = null;
let lastText = '', imeShown = false, muteWatch = false;
let gen = 0, started = false, pollTimer = null;

function natives() {
  if (NF !== null) return NF;
  const g = n => Module.getExportByName('libdextool.so', n);
  NF = {
    surfaceJava: new NativeFunction(g('tool_surface_from_java'), 'void', ['pointer', 'int', 'int', 'float', 'int']),
    resize: new NativeFunction(g('tool_surface_resize'), 'void', ['int', 'int', 'int']),
    destroy: new NativeFunction(g('tool_surface_destroy'), 'void', ['int']),
    touch: new NativeFunction(g('tool_touch'), 'int', ['int', 'float', 'float']),
    text: new NativeFunction(g('tool_text'), 'void', ['pointer']),
    special: new NativeFunction(g('tool_special'), 'void', ['int']),
    wantText: new NativeFunction(g('tool_want_text'), 'int', [])
  };
  return NF;
}

// ------------------------------------------------------------------- keyboard
function sendText(s) { natives().text(Memory.allocUtf8String(s)); }

function resetProxyText() {
  muteWatch = true;
  try { if (proxy !== null) proxy.getText().clear(); } catch (e) { /* ignore */ } finally { muteWatch = false; }
  lastText = '';
}

// Apply the difference between the proxy's text and what ImGui already received:
// handles typing, backspace, replacement and auto-correct alike.
function syncText(s) {
  const N = natives();
  let cp = 0;
  const n = Math.min(s.length, lastText.length);
  while (cp < n && s.charCodeAt(cp) === lastText.charCodeAt(cp)) cp++;
  if (cp > 0) {
    const c = lastText.charCodeAt(cp - 1);
    if (c >= 0xd800 && c <= 0xdbff) cp--;                      // do not split a surrogate pair
  }
  const removed = Array.from(lastText.slice(cp)).length;       // ImGui deletes per code point
  for (let i = 0; i < removed; i++) N.special(1);
  let chunk = '';
  for (const ch of s.slice(cp)) {
    if (ch === '\n') { if (chunk !== '') { sendText(chunk); chunk = ''; } N.special(2); } else chunk += ch;
  }
  if (chunk !== '') sendText(chunk);
  lastText = s;
}

function showIME(on) {
  if (on === imeShown || proxy === null) return;
  imeShown = on;
  try {
    const imm = Java.cast(proxy.getContext().getSystemService('input_method'),
      Java.use('android.view.inputmethod.InputMethodManager'));
    if (on) {
      proxy.setFocusableInTouchMode(true);
      proxy.requestFocus();
      imm.showSoftInput(proxy, 0);
    } else {
      imm.hideSoftInputFromWindow(proxy.getWindowToken(), 0);
      proxy.clearFocus();
      resetProxyText();
    }
  } catch (e) { diag('IME err ' + e); }
}

// ImGui knows after the frame that processed a tap whether a text field is active,
// so the keyboard follows that state instead of guessing at touch-down time.
function startPoll() {
  if (pollTimer !== null) return;
  pollTimer = setInterval(() => {
    if (proxy === null) return;
    let want = false;
    try { want = natives().wantText() !== 0; } catch (e) { return; }
    if (want !== imeShown) onMain(() => showIME(want));
  }, 150);
}

// --------------------------------------------------------------------- attach
function detach() {
  const oldDecor = currentDecor, oldOverlay = overlayView, oldProxy = proxy;
  try {
    Java.performNow(() => {
      if (oldDecor !== null) {
        const vg = Java.cast(oldDecor, Java.use('android.view.ViewGroup'));
        if (oldOverlay !== null) vg.removeView(oldOverlay);
        if (oldProxy !== null) vg.removeView(oldProxy);
      }
    });
  } catch (e) { /* the decor may already be gone */ }
  finally {
    // Remove views first, then release the global refs that kept them alive.
    overlayView = null; proxy = null; currentDecor = null;
    disposeJava(oldOverlay);
    disposeJava(oldProxy);
    disposeJava(oldDecor);
    imeShown = false; lastText = '';
  }
}

function attach(activity) {
  try {
    Java.performNow(() => {
      const decor = activity.getWindow().getDecorView();
      if (currentDecor !== null && overlayView !== null && currentDecor.equals(decor)) return;
      diag('attach');
      detach();
      const N = natives();
      const myGen = ++gen;                     // lets native ignore callbacks of an older surface
      currentDecor = Java.retain(decor);
      activity.getWindow().setSoftInputMode(
        Java.use('android.view.WindowManager$LayoutParams').SOFT_INPUT_ADJUST_RESIZE.value);

      const v = Java.use('android.view.SurfaceView').$new(activity);
      v.setZOrderOnTop(true);
      v.getHolder().setFormat(Java.use('android.graphics.PixelFormat').TRANSLUCENT.value);
      const density = activity.getResources().getDisplayMetrics().density.value;

      const CB = Java.registerClass({
        name: 're.tool.CB' + Date.now().toString(36),
        implements: [Java.use('android.view.SurfaceHolder$Callback')],
        methods: {
          surfaceCreated(h) {
            try {
              const r = h.getSurfaceFrame();
              // getSurface() returns a short-lived wrapper. Promote it to an owned
              // JNI global reference before passing its handle to the native call;
              // ANativeWindow_fromSurface dereferences this jobject synchronously.
              const surface = Java.retain(h.getSurface());
              try {
                diag('surface ' + r.width() + 'x' + r.height() + ' gen ' + myGen);
                N.surfaceJava(surface.$h, r.width(), r.height(), density, myGen);
              } finally {
                disposeJava(surface);
              }
            } catch (e) { diag('surfaceCreated err ' + e); }
          },
          surfaceChanged(h, f, w, hh) { try { N.resize(w, hh, myGen); } catch (e) { diag('resize err ' + e); } },
          surfaceDestroyed(h) { diag('surfaceDestroyed gen ' + myGen); try { N.destroy(myGen); } catch (e) { diag('destroy err ' + e); } }
        }
      });
      v.getHolder().addCallback(CB.$new());

      const T = Java.registerClass({
        name: 're.tool.T' + Date.now().toString(36),
        implements: [Java.use('android.view.View$OnTouchListener')],
        methods: {
          onTouch(view, e) {
            try { return (N.touch(e.getActionMasked(), e.getX(), e.getY()) & 1) !== 0; } catch (x) { return false; }
          }
        }
      });
      v.setOnTouchListener(T.$new());

      // hidden single-line-size EditText that receives the soft keyboard input
      const ET = Java.use('android.widget.EditText');
      proxy = Java.retain(ET.$new(activity));
      proxy.setTextSize(1);
      proxy.setAlpha(0.0);
      proxy.setFocusable(true);
      proxy.setFocusableInTouchMode(true);
      const IT = Java.use('android.text.InputType');
      proxy.setInputType(IT.TYPE_CLASS_TEXT.value | IT.TYPE_TEXT_FLAG_NO_SUGGESTIONS.value | IT.TYPE_TEXT_FLAG_MULTI_LINE.value);
      const W = Java.registerClass({
        name: 're.tool.W' + Date.now().toString(36),
        implements: [Java.use('android.text.TextWatcher')],
        methods: {
          beforeTextChanged(s, a, b, c) { /* unused */ },
          onTextChanged(s, a, b, c) { /* unused */ },
          afterTextChanged(ed) {
            if (muteWatch) return;
            try {
              syncText(String(ed.toString()));
              if (lastText.length > 4000) resetProxyText();
            } catch (e) { diag('text err ' + e); }
          }
        }
      });
      proxy.addTextChangedListener(W.$new());
      // Backspace on an empty field produces no text change; it arrives as a key event.
      const K = Java.registerClass({
        name: 're.tool.K' + Date.now().toString(36),
        implements: [Java.use('android.view.View$OnKeyListener')],
        methods: {
          onKey(view, keyCode, ev) {
            try {
              if (keyCode === 67 && ev.getAction() === 0 && proxy !== null && proxy.getText().length() === 0) {
                N.special(1);
                return true;
              }
            } catch (e) { /* ignore */ }
            return false;
          }
        }
      });
      proxy.setOnKeyListener(K.$new());

      const LP = Java.use('android.widget.FrameLayout$LayoutParams');
      const vg = Java.cast(decor, Java.use('android.view.ViewGroup'));
      vg.addView(proxy, LP.$new(1, 1));
      vg.addView(v, LP.$new(-1, -1));
      overlayView = Java.retain(v);
      startPoll();

      try {                                    // some ROMs need a nudge before the first layout pass
        v.setVisibility(Java.use('android.view.View').VISIBLE.value);
        v.bringToFront(); v.requestLayout(); v.invalidate();
        decor.requestLayout(); decor.invalidate();
        const Kick = Java.registerClass({
          name: 're.tool.Kick' + Date.now().toString(36),
          implements: [Java.use('java.lang.Runnable')],
          methods: { run() { try { v.requestLayout(); v.invalidate(); decor.requestLayout(); decor.invalidate(); } catch (e) { /* ignore */ } } }
        });
        Java.use('android.os.Handler').$new(Java.use('android.os.Looper').getMainLooper()).postDelayed(Kick.$new(), 300);
      } catch (e) { /* cosmetic only */ }
      diag('attached gen ' + myGen);
    });
  } catch (e) { diag('attach err ' + e); }
}

// ------------------------------------------------------------ activity lookup
function currentActivityReflect() {
  try {
    const at = Java.use('android.app.ActivityThread').currentActivityThread();
    const f = at.getClass().getDeclaredField('mActivities');
    f.setAccessible(true);
    const map = Java.cast(f.get(at), Java.use('java.util.Map'));
    const it = map.values().iterator();
    const Activity = Java.use('android.app.Activity');
    while (it.hasNext()) {
      const rec = it.next();
      const rf = rec.getClass().getDeclaredField('activity');
      rf.setAccessible(true);
      const a = rf.get(rec);
      if (a !== null) {
        const act = Java.cast(a, Activity);
        if (!act.isFinishing()) return Java.retain(act);
      }
    }
  } catch (e) { diag('currentActivity (reflection) ' + e); }
  return null;
}

// Fallback when hidden-API restrictions block the reflection above.
function currentActivityHeap() {
  let found = null;
  try {
    Java.choose('android.app.Activity', {
      onMatch(a) {
        try { if (!a.isFinishing()) { found = Java.retain(a); return 'stop'; } } catch (e) { /* ignore */ }
        return undefined;
      },
      onComplete() { /* synchronous */ }
    });
  } catch (e) { diag('currentActivity (heap) ' + e); }
  return found;
}

export function start(app) {
  if (started) return;
  started = true;
  try {
    const LC = Java.registerClass({
      name: 're.tool.LC' + Date.now().toString(36),
      implements: [Java.use('android.app.Application$ActivityLifecycleCallbacks')],
      methods: {
        onActivityCreated(a, b) { /* unused */ },
        onActivityStarted(a) { /* unused */ },
        onActivityResumed(a) {
          const r = Java.retain(a);
          onMain(() => { try { attach(r); } finally { disposeJava(r); } });
        },
        onActivityPaused(a) { /* unused */ },
        onActivityStopped(a) { /* unused */ },
        onActivitySaveInstanceState(a, b) { /* unused */ },
        onActivityDestroyed(a) { /* unused */ }
      }
    });
    app.registerActivityLifecycleCallbacks(LC.$new());
    diag('lifecycle registered');

    // The first onResume usually happened before the agent was ready: look for the activity.
    let n = 0;
    const retry = () => {
      if (n++ >= 20 || (currentDecor !== null && overlayView !== null)) return;
      Java.performNow(() => {
        const x = currentActivityReflect() || (n > 2 ? currentActivityHeap() : null);
        if (x !== null) {
          diag('activity found (try ' + n + ')');
          onMain(() => { try { attach(x); } finally { disposeJava(x); } });
        } else setTimeout(retry, 500);
      });
    };
    retry();
  } catch (e) { diag('start err ' + e); started = false; }
}
