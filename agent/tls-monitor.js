// TLS plaintext observation for Dextool2.
// Hooks OpenSSL/BoringSSL-compatible SSL APIs and, when those symbols are hidden,
// Conscrypt's NativeCrypto direct-buffer entry points. It never changes return
// values or buffers and never calls Java from a native interceptor callback.
import Java from 'frida-java-bridge';
import { diag } from './util.js';
import { Http2Decoder } from './http2-monitor.js';
import { WebSocketDecoder } from './websocket-monitor.js';

const MAX_CAPTURE_BYTES = 64 * 1024;
const MAX_DISPLAY_BYTES = 4096;
const MAX_EVENTS_PER_SECOND = 96;
const MODULE_POLL_MS = 1000;
const TLS_HINT = /(ssl|crypto|conscrypt|cronet|boring|wolf|mbed|gnutls|tls|flutter|unity)/i;
const SSL_NAME_TYPE_HOST = 0;
const MBEDTLS_ERROR_NAMES = new Map([
  [-0x6900, 'WANT_READ'],
  [-0x6880, 'WANT_WRITE'],
  [-0x7880, 'PEER_CLOSE_NOTIFY'],
  [-0x7280, 'CONNECTION_EOF'],
  [-0x7000, 'CRYPTO_IN_PROGRESS'],
  [-0x6500, 'ASYNC_IN_PROGRESS']
]);
const SSL_ERROR_NAMES = {
  0: 'NONE', 1: 'SSL', 2: 'WANT_READ', 3: 'WANT_WRITE', 4: 'WANT_X509_LOOKUP',
  5: 'SYSCALL', 6: 'ZERO_RETURN', 7: 'WANT_CONNECT', 8: 'WANT_ACCEPT',
  9: 'WANT_ASYNC', 10: 'WANT_ASYNC_JOB', 11: 'WANT_CLIENT_HELLO_CB', 12: 'WANT_RETRY_VERIFY'
};

let state = null;
const symbolTables = new WeakMap();

function str(v, fallback = '') {
  try { return v === null || v === undefined ? fallback : String(v); }
  catch (e) { return fallback; }
}

function isNull(p) {
  try { return p === null || p === undefined || (typeof p.isNull === 'function' && p.isNull()); }
  catch (e) { return true; }
}

function boundedInt(v, max = 0x7fffffff) {
  try {
    if (typeof v === 'number') return Number.isFinite(v) ? Math.max(0, Math.min(max, Math.floor(v))) : 0;
    if (v && typeof v.toInt32 === 'function') return Math.max(0, Math.min(max, v.toInt32()));
    const s = str(v, '0').trim();
    let n;
    if (/^0x[0-9a-f]+$/i.test(s)) n = parseInt(s, 16);
    else n = Number(s);
    return Number.isFinite(n) ? Math.max(0, Math.min(max, Math.floor(n))) : 0;
  } catch (e) { return 0; }
}

// A size_t passed by value is represented by a NativePointer-sized argument.
function unsignedBounded(v, max = 0x7fffffff) {
  try {
    const s = str(v, '0').trim();
    if (/^-?\d+$/.test(s) || /^0x[0-9a-f]+$/i.test(s)) {
      let n = BigInt(s);
      if (n < 0n) return 0;
      return n > BigInt(max) ? max : Number(n);
    }
    const n = Number(v);
    return Number.isFinite(n) ? Math.max(0, Math.min(max, Math.floor(n))) : 0;
  } catch (e) { return boundedInt(v, max); }
}

// size_t is pointer-sized in the native ABI. Keep the cap below 2 GiB because
// the monitor never allocates the requested size (it snapshots at most 64 KiB).
function sizeTArg(v) { return unsignedBounded(v); }

function signedInt(v) {
  try {
    if (v && typeof v.toInt32 === 'function') return v.toInt32();
    const n = Number(str(v, '0'));
    return Number.isFinite(n) ? (n | 0) : 0;
  } catch (e) { return 0; }
}

function signedSizeT(v) {
  try {
    const bits = (Process.pointerSize || 4) * 8;
    const raw = BigInt(str(v, '0'));
    return Number(BigInt.asIntN(bits, raw));
  } catch (e) { return signedInt(v); }
}

function readSizeT(p) {
  try {
    if (isNull(p)) return 0;
    if (Process.pointerSize === 8 && typeof p.readU64 === 'function') return unsignedBounded(p.readU64().toString());
    return unsignedBounded(p.readU32());
  } catch (e) { return 0; }
}

function nativePtrFromJavaLong(v) {
  try {
    // Java long may be signed while the same bits represent an unsigned pointer.
    let n = BigInt(str(v, '0'));
    n = BigInt.asUintN((Process.pointerSize || 4) * 8, n);
    return ptr('0x' + n.toString(16));
  } catch (e) {
    try { return ptr(str(v, '0')); } catch (ignored) { return ptr('0'); }
  }
}

function findSymbol(mod, name) {
  try {
    if (typeof mod.findExportByName === 'function') {
      const p = mod.findExportByName(name);
      if (!isNull(p)) return p;
    }
  } catch (e) { /* try symbol enumeration */ }
  if (!TLS_HINT.test(str(mod.name)) || typeof mod.enumerateSymbols !== 'function') return null;
  try {
    let table = symbolTables.get(mod);
    if (!table) {
      table = new Map();
      for (const sym of mod.enumerateSymbols()) {
        const symbolName = str(sym.name);
        const versionAt = symbolName.indexOf('@');
        const unversioned = versionAt < 0 ? symbolName : symbolName.slice(0, versionAt);
        if (!table.has(unversioned)) table.set(unversioned, sym.address);
      }
      symbolTables.set(mod, table);
    }
    return table.get(name) || null;
  } catch (e) { /* stripped or inaccessible symbol table */ }
  return null;
}

function makeNative(mod, name, ret, args) {
  const p = findSymbol(mod, name);
  if (p === null) return null;
  try { return new NativeFunction(p, ret, args); }
  catch (e) { return null; }
}

// Read a bounded NUL-terminated C string without passing `limit` as the
// readCString(size) argument. In Frida, size means an exact byte count, not
// a maximum scan length; using readCString(128) can therefore append adjacent
// memory (including unrelated strings) after the first NUL byte.
function safeCString(p, limit = 128) {
  try {
    if (isNull(p) || typeof p.add !== 'function') return '';
    const max = Math.min(256, Math.max(1, boundedInt(limit, 256)));
    let value = '';
    let terminated = false;
    for (let i = 0; i < max; i++) {
      const byte = p.add(i).readU8();
      if (!Number.isInteger(byte)) return '';
      if (byte === 0) { terminated = true; break; }
      // These metadata values (SNI, TLS version and cipher name) are ASCII.
      // Reject non-ASCII/control bytes instead of leaking adjacent memory into
      // the event text or mislabelling arbitrary bytes as connection metadata.
      if (byte < 0x20 || byte > 0x7e) return '';
      value += String.fromCharCode(byte);
    }
    return terminated ? value : '';
  } catch (e) { return ''; }
}

function validSni(value) {
  if (!value || value.length > 253) return false;
  const host = value.endsWith('.') ? value.slice(0, -1) : value;
  if (!host || host.length > 253) return false;
  return host.split('.').every(label => label.length > 0 && label.length <= 63 &&
    /^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$/.test(label));
}

function validTlsVersion(value) {
  return /^(?:TLS|DTLS)v[0-9]+(?:\.[0-9]+)?$/.test(value);
}

function validCipherName(value) {
  return /^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/.test(value);
}

function copyBytes(p, length) {
  const n = Math.min(Math.max(0, length), MAX_CAPTURE_BYTES);
  if (n === 0 || isNull(p)) return new Uint8Array(0);
  try {
    const ab = p.readByteArray(n);
    return ab === null ? new Uint8Array(0) : new Uint8Array(ab);
  } catch (e) { return new Uint8Array(0); }
}

function formatPayload(bytes, totalLength) {
  const rows = [];
  const shown = bytes.subarray(0, MAX_DISPLAY_BYTES);
  let printable = 0;
  let hasNul = false;
  for (let i = 0; i < shown.length; i++) {
    const c = shown[i];
    if (c === 0) hasNul = true;
    if ((c >= 32 && c <= 126) || c === 9 || c === 10 || c === 13) printable++;
  }
  for (let off = 0; off < shown.length; off += 16) {
    const part = shown.subarray(off, Math.min(off + 16, shown.length));
    const hex = [];
    let ascii = '';
    for (let i = 0; i < 16; i++) {
      if (i < part.length) {
        const b = part[i];
        hex.push(b.toString(16).padStart(2, '0'));
        ascii += (b >= 32 && b <= 126) ? String.fromCharCode(b) : '.';
      } else {
        hex.push('  ');
        ascii += ' ';
      }
    }
    rows.push(off.toString(16).padStart(4, '0') + '  ' + hex.join(' ') + '  |' + ascii + '|');
  }
  const textLike = shown.length > 0 && !hasNul && printable / shown.length >= 0.82;
  const kind = bytes.length === 0 ? 'unavailable' : (textLike ? 'mostly-text' : 'binary');
  const truncated = totalLength > bytes.length;
  const head = 'payload=' + kind + ' captured=' + bytes.length + '/' + totalLength +
    (truncated ? ' (capture truncated)' : '') +
    (bytes.length > shown.length ? ' displayed=' + shown.length + ' (hex preview capped)' : '') +
    '\nHEX / ASCII (offsets are hexadecimal)';
  return head + (rows.length ? '\n' + rows.join('\n') : '\n<no readable bytes>');
}

function captureNativeStack(context) {
  try {
    if (typeof Thread === 'undefined' || typeof DebugSymbol === 'undefined') return [];
    const frames = Thread.backtrace(context, Backtracer.ACCURATE);
    const out = [];
    for (let i = 0; i < frames.length && i < 7; i++) {
      const sym = DebugSymbol.fromAddress(frames[i]);
      out.push({ c: str(sym.moduleName, ''), s: str(sym, str(frames[i])), role: 'native', confidence: 'medium', primary: false });
    }
    return out;
  } catch (e) { return []; }
}

function currentThreadId() {
  try { return Process.getCurrentThreadId(); } catch (e) { return 0; }
}

const JAVA_STACK_LIMIT = 48;
const STACK_OUTPUT_LIMIT = 48;
const ASYNC_TASK_ORIGIN_LIMIT = 256;
const ASYNC_TASK_ORIGIN_TTL_MS = 30000;
const ASYNC_RUN_HOOK_CLASS_LIMIT = 128;
const ASYNC_STACK_CAPTURE_LIMIT_PER_SECOND = 32;
const TRANSPORT_CLASS = /^(?:com\.android\.org\.conscrypt\.|org\.conscrypt\.|javax\.net\.|sun\.security\.ssl\.|com\.android\.okhttp\.|com\.android\.org\.apache\.http\.|org\.apache\.http\.)/;
const FRAMEWORK_CLASS = /^(?:java\.|javax\.|android\.|androidx\.|com\.android\.|dalvik\.|libcore\.|sun\.|jdk\.)/;
const DEPENDENCY_CLASS = /^(?:okhttp3\.|okio\.|retrofit2\.|com\.squareup\.|io\.reactivex\.|io\.ktor\.|io\.grpc\.|io\.netty\.|org\.chromium\.|kotlin\.|kotlinx\.|org\.jetbrains\.|com\.google\.(?:gson|firebase|android\.gms)\.|com\.fasterxml\.|org\.apache\.|org\.greenrobot\.|com\.facebook\.|com\.android\.volley\.)/;
const SEND_METHOD = /^(?:send|sendMessage|sendRequest|write|writeTo|emit|publish|enqueue|execute|newCall|request|post|put|connect|flush|dispatch|submit)(?:$|[A-Z_])/i;
const RECEIVE_METHOD = /^(?:onResponse|onMessage|onEvent|onNext|onSuccess|onData|onReceive|receive|handleMessage|handleEvent|accept|readResponse|parseResponse)(?:$|[A-Z_])/i;
const ASYNC_CLASS = /(?:ThreadPoolExecutor|ScheduledThreadPoolExecutor|ForkJoinPool|Handler|Looper|AsyncTask|RxJava|coroutines|DispatchedTask|Executor)/i;

function isAppDexOrigin(origin) {
  const value = str(origin, '');
  return /\/data\/app\/|\/data\/data\/|\/data\/user(?:_de)?\/|\/storage\/emulated\/\d+\/Android\/data\//.test(value) &&
    /\.(?:apk|dex|jar)(?:!|\/|$)/i.test(value);
}

function classifyJavaFrame(c, origin, source) {
  if (TRANSPORT_CLASS.test(c)) return { role: 'transport', confidence: 'high' };
  if (DEPENDENCY_CLASS.test(c)) return { role: 'dependency', confidence: 'high' };
  if (FRAMEWORK_CLASS.test(c)) return { role: 'framework', confidence: 'high' };
  if (isAppDexOrigin(origin)) return { role: 'application', confidence: 'medium' };
  // Older Frida bridges expose StackTraceElement only. Keep non-framework
  // frames visible as low-confidence candidates instead of asserting they are app code.
  if (source === 'thread-stack' && c) return { role: 'application-candidate', confidence: 'low' };
  return { role: 'unknown', confidence: 'low' };
}

function formatJavaFrame(frame) {
  const c = str(frame.c, 'unknown');
  const method = str(frame.m, '<unknown>');
  const file = str(frame.f, '');
  const line = Number.isFinite(frame.l) && frame.l > 0 ? frame.l : -1;
  const location = file ? file + (line > 0 ? ':' + line : '') : '';
  return (c + '.' + method + (location ? '(' + location + ')' : '()')).slice(0, 320);
}

function shouldSkipJavaFrame(frame, boundaryClass, boundaryMethod) {
  const c = str(frame.c, '');
  const method = str(frame.m, '');
  if (!c || c.startsWith('re.tool.') || c.startsWith('re.frida.') || c.startsWith('com.frida.') || c.startsWith('frida.')) return true;
  if ((c === 'java.lang.Thread' && method === 'getStackTrace') ||
      (c === 'dalvik.system.VMStack' && method === 'getThreadStackTrace')) return true;
  // Java.backtrace includes the hooked NativeCrypto method itself. The monitor
  // adds one normalized TLS-boundary row, so keeping this physical frame would
  // display the same method twice and make it look like an application caller.
  if (boundaryClass && c === boundaryClass && (!boundaryMethod || method === boundaryMethod)) return true;
  return false;
}

function choosePrimaryApplicationFrame(frames, direction) {
  const candidates = [];
  for (let i = 0; i < frames.length; i++) {
    if (frames[i].role === 'application' || frames[i].role === 'application-candidate') candidates.push({ frame: frames[i], index: i });
  }
  if (!candidates.length) return;

  let chosen = null;
  if (direction === 'read') {
    // The app callback/consumer is generally farther out than the stream/parser
    // methods. Prefer semantic callback names, scanning from the TLS boundary
    // toward the application entry point.
    for (let i = candidates.length - 1; i >= 0; i--) {
      if (RECEIVE_METHOD.test(candidates[i].frame.m)) { chosen = candidates[i]; break; }
    }
    if (!chosen) chosen = candidates[0];
  } else {
    // For synchronous writes the closest app DEX method is the immediate caller.
    // Prefer a method whose name describes sending when one is visible.
    chosen = candidates.find(x => SEND_METHOD.test(x.frame.m)) || candidates[0];
  }

  const frame = chosen.frame;
  frame.primary = true;
  const asyncBoundary = frames.some(f => ASYNC_CLASS.test(f.c));
  const semantic = direction === 'read' ? RECEIVE_METHOD.test(frame.m) : SEND_METHOD.test(frame.m);
  frame.reason = semantic
    ? (direction === 'read' ? 'Application callback name matches a receive/consume method.' : 'Application method name matches a send/dispatch method.')
    : (direction === 'read' ? 'Closest app-Dex candidate in the observed receive call chain; callback name is obfuscated or unavailable.' : 'Closest app-Dex candidate in the observed write call chain.');
  if (direction === 'write' && asyncBoundary && !semantic) {
    frame.reason += ' An asynchronous executor boundary is present; the earlier enqueue/request-construction method is not necessarily on this stack.';
  }
}

function captureJavaStack(direction, boundarySymbol, requestedLimit = JAVA_STACK_LIMIT) {
  const out = [];
  try {
    if (!Java || !Java.available || Java.vm.tryGetEnv() === null) return out;
    const boundaryDot = str(boundarySymbol, '').lastIndexOf('.');
    const boundaryClass = boundaryDot > 0 ? boundarySymbol.slice(0, boundaryDot) : '';
    const boundaryMethod = boundaryDot > 0 ? boundarySymbol.slice(boundaryDot + 1) : '';
    let rawFrames = [];
    let source = 'thread-stack';

    // Frida's ART-aware backtrace exposes DEX origin, method, source file and
    // line. Thread.getStackTrace() only exposes StackTraceElement and loses DEX
    // ownership, which made app methods indistinguishable from framework wrappers.
    try {
      if (typeof Java.backtrace === 'function') {
        const trace = Java.backtrace({ limit: Math.max(8, Math.min(JAVA_STACK_LIMIT, requestedLimit)) });
        if (trace && Array.isArray(trace.frames) && trace.frames.length) {
          source = 'frida-java-backtrace';
          rawFrames = trace.frames.map(f => ({
            c: str(f.className, '').slice(0, 256), m: str(f.methodName, '').slice(0, 160),
            f: str(f.fileName, '').slice(0, 256), l: Number(f.lineNumber),
            o: str(f.origin, '').slice(0, 768), signature: str(f.signature, '').slice(0, 1024)
          }));
        }
      }
    } catch (e) { /* Older bridge/runtime: use StackTraceElement fallback. */ }

    if (!rawFrames.length) {
      const elements = Java.use('java.lang.Thread').currentThread().getStackTrace();
      for (let i = 0; i < elements.length && rawFrames.length < Math.max(8, Math.min(JAVA_STACK_LIMIT, requestedLimit)); i++) {
        const element = elements[i];
        let c = '', method = '', file = '', line = -1;
        try { c = String(element.getClassName()); } catch (e) {}
        try { method = String(element.getMethodName()); } catch (e) {}
        try { file = String(element.getFileName() || ''); } catch (e) {}
        try { line = Number(element.getLineNumber()); } catch (e) {}
        rawFrames.push({ c, m: method, f: file, l: line, o: '', signature: '',
          s: str(element).slice(0, 240) });
      }
    }

    for (const raw of rawFrames) {
      if (shouldSkipJavaFrame(raw, boundaryClass, boundaryMethod)) continue;
      const classification = classifyJavaFrame(raw.c, raw.o, source);
      const frame = {
        c: raw.c,
        m: raw.m,
        f: raw.f,
        l: Number.isFinite(raw.l) ? raw.l : -1,
        o: raw.o,
        signature: raw.signature,
        role: classification.role,
        confidence: classification.confidence,
        source,
        primary: false,
        reason: '',
        s: (source === 'thread-stack' && raw.s) ? raw.s : formatJavaFrame(raw)
      };
      out.push(frame);
      if (out.length >= JAVA_STACK_LIMIT) break;
    }
    choosePrimaryApplicationFrame(out, direction);
  } catch (e) { /* Java stack unavailable on this TLS implementation */ }
  return out;
}

function appFramesFromStack(stack) {
  return (Array.isArray(stack) ? stack : [])
    .filter(frame => frame && (frame.role === 'application' || frame.role === 'application-candidate'))
    .slice(0, 8)
    .map(frame => ({
      c: str(frame.c).slice(0, 256), m: str(frame.m).slice(0, 160),
      f: str(frame.f).slice(0, 256), l: Number.isFinite(frame.l) ? frame.l : -1,
      o: str(frame.o).slice(0, 768), signature: str(frame.signature).slice(0, 1024),
      role: frame.role, confidence: frame.confidence, source: frame.source
    }));
}

function pruneAsyncTaskOrigins(st, timestamp = now()) {
  if (!st.asyncTaskOrigins || !st.asyncTaskQueue) return;
  while (st.asyncTaskQueue.length) {
    const first = st.asyncTaskQueue[0];
    if (st.asyncTaskQueue.length <= ASYNC_TASK_ORIGIN_LIMIT && timestamp - first.at <= ASYNC_TASK_ORIGIN_TTL_MS) break;
    st.asyncTaskQueue.shift();
    try {
      const current = st.asyncTaskOrigins.get(first.task);
      if (current !== null && current !== undefined && String(current) === first.serialized) {
        st.asyncTaskOrigins.remove(first.task);
      }
    } catch (e) { /* task/class loader may already be gone */ }
  }
}

function runnableClassDescriptor(task) {
  try {
    const classObject = task.getClass();
    const className = str(classObject.getName(), '').slice(0, 256);
    const loader = classObject.getClassLoader();
    const loaderKey = loader === null || loader === undefined ? 'boot' : str(loader.toString(), 'loader').slice(0, 256);
    return { className, loader, key: className + '|' + loaderKey };
  } catch (e) {
    const className = str(task && task.$className, '').slice(0, 256);
    return { className, loader: null, key: className + '|default' };
  }
}

function installRunnableRunHook(st, task) {
  if (!st.active || !task || st.asyncRunClasses.size >= ASYNC_RUN_HOOK_CLASS_LIMIT) return;
  const descriptor = runnableClassDescriptor(task);
  const className = descriptor.className;
  const classKey = descriptor.key;
  if (!className || st.asyncRunClasses.has(classKey) || className.startsWith('re.tool.')) return;
  st.asyncRunClasses.add(classKey);
  try {
    let RunnableClass = null;
    try {
      RunnableClass = descriptor.loader !== null && descriptor.loader !== undefined
        ? Java.ClassFactory.get(descriptor.loader).use(className)
        : Java.use(className);
    } catch (e) { RunnableClass = Java.use(className); }
    const method = RunnableClass.run;
    if (!method || !Array.isArray(method.overloads)) return;
    const overload = method.overloads.find(candidate => candidate.argumentTypes.length === 0);
    if (!overload) return;
    const previous = overload.implementation;
    const replacement = function () {
      const thread = currentThreadId();
      const previousContext = st.asyncActiveOrigins.get(thread) || null;
      let installedContext = false;
      try {
        const packed = st.asyncTaskOrigins ? st.asyncTaskOrigins.remove(this) : null;
        if (packed !== null && packed !== undefined) {
          const serialized = String(packed);
          const queueIndex = st.asyncTaskQueue.findIndex(item => item.serialized === serialized);
          if (queueIndex >= 0) st.asyncTaskQueue.splice(queueIndex, 1);
          try {
            const record = JSON.parse(serialized);
            if (record && Array.isArray(record.frames) && record.frames.length) {
              st.asyncActiveOrigins.set(thread, record);
              installedContext = true;
            }
          } catch (e) { /* malformed/stale correlation is ignored */ }
        }
      } catch (e) { /* identity map can fail for a torn-down class loader */ }
      try {
        return previous ? previous.apply(this, arguments) : overload.call(this, ...arguments);
      } finally {
        if (installedContext) {
          if (st.active && previousContext) st.asyncActiveOrigins.set(thread, previousContext);
          else st.asyncActiveOrigins.delete(thread);
        }
      }
    };
    overload.implementation = replacement;
    st.asyncRunHooks.push({ overload, previous, replacement, className, classKey });
  } catch (e) {
    diag('async Runnable.run hook skipped ' + className + ': ' + str(e));
  }
}

function installExecutorCorrelation(st) {
  if (!st || !st.active || st.asyncExecutorHook) return;
  try {
    Java.performNow(() => {
      if (!st.active || st.asyncExecutorHook) return;
      const ThreadPoolExecutor = Java.use('java.util.concurrent.ThreadPoolExecutor');
      const overload = ThreadPoolExecutor.execute.overload('java.lang.Runnable');
      const previous = overload.implementation;
      const replacement = function (task) {
        if (st.active && task !== null && task !== undefined && st.asyncTaskOrigins) {
          try {
            const captureTime = now();
            if (captureTime - st.asyncCaptureStart >= 1000) {
              st.asyncCaptureStart = captureTime;
              st.asyncCaptureCount = 0;
            }
            // Executor submission can be extremely hot in UI-heavy apps. Bound stack
            // sampling separately from TLS event capture so instrumentation stays predictable.
            if (st.asyncCaptureCount >= ASYNC_STACK_CAPTURE_LIMIT_PER_SECOND) {
              return previous ? previous.call(this, task) : overload.call(this, task);
            }
            st.asyncCaptureCount++;
            // Capture the submitting call chain before the executor switches threads.
            // Only app-Dex frames are retained; generic framework scheduling noise is not.
            const submittingStack = captureJavaStack('write', 'java.util.concurrent.ThreadPoolExecutor.execute', 28);
            const frames = appFramesFromStack(submittingStack);
            if (frames.length) {
              const primary = submittingStack.find(frame => frame.primary &&
                (frame.role === 'application' || frame.role === 'application-candidate'));
              const record = {
                at: now(),
                executor: 'java.util.concurrent.ThreadPoolExecutor',
                runnable: runnableClassDescriptor(task).className,
                frames,
                primary: primary ? {
                  c: primary.c, m: primary.m, f: primary.f, l: primary.l,
                  o: primary.o, signature: primary.signature, role: primary.role,
                  confidence: primary.confidence, source: primary.source
                } : frames[0]
              };
              const serialized = JSON.stringify(record);
              st.asyncTaskOrigins.put(task, serialized);
              st.asyncTaskQueue.push({ task, serialized, at: record.at });
              pruneAsyncTaskOrigins(st, record.at);
              installRunnableRunHook(st, task);
            }
          } catch (e) { /* executor monitoring must never affect task submission */ }
        }
        return previous ? previous.call(this, task) : overload.call(this, task);
      };
      overload.implementation = replacement;
      st.asyncExecutorHook = { overload, previous, replacement };
      diag('TLS async-origin correlation: ThreadPoolExecutor.execute + Runnable.run enabled');
    });
  } catch (e) {
    diag('TLS async-origin correlation unavailable: ' + str(e));
  }
}

function attachAsyncOrigin(st, stack, direction, thread) {
  const record = st && st.asyncActiveOrigins ? st.asyncActiveOrigins.get(thread) : null;
  if (!record || !Array.isArray(record.frames) || !record.frames.length) return stack;
  const output = Array.isArray(stack) ? stack : [];
  const related = record.frames.filter(frame => frame && frame.c && frame.m);
  if (!related.length) return output;
  const logicalPrimary = record.primary || related[0];
  if (direction === 'write') {
    // A worker's immediate TLS caller is often OkHttp/Conscrypt. The exact Runnable
    // identity connects this task to the app method that submitted it, which is the
    // better logical send origin. Keep all synchronous frames, but demote their heuristic.
    for (const frame of output) frame.primary = false;
  }
  let logicalPrimaryAssigned = false;
  for (const frame of related) {
    const isLogicalPrimary = direction === 'write' && !logicalPrimaryAssigned &&
      frame.c === logicalPrimary.c && frame.m === logicalPrimary.m;
    if (isLogicalPrimary) logicalPrimaryAssigned = true;
    output.push({
      c: frame.c, m: frame.m, f: frame.f, l: frame.l, o: frame.o,
      s: formatJavaFrame(frame), signature: frame.signature, role: 'application-origin',
      confidence: str(frame.confidence, 'low'),
      source: 'executor-runnable-correlation', primary: isLogicalPrimary,
      reason: 'Correlated to the exact Runnable by Java object identity: this app-Dex call chain submitted the task currently performing TLS I/O.'
    });
  }
  return output;
}

function stopExecutorCorrelation(st) {
  if (!st) return;
  const hooks = Array.isArray(st.asyncRunHooks) ? st.asyncRunHooks : [];
  for (const hook of hooks) {
    try { if (hook.overload.implementation === hook.replacement) hook.overload.implementation = hook.previous || null; }
    catch (e) { /* class loader may already be gone */ }
  }
  st.asyncRunHooks = [];
  if (st.asyncExecutorHook) {
    try {
      const hook = st.asyncExecutorHook;
      if (hook.overload.implementation === hook.replacement) hook.overload.implementation = hook.previous || null;
    } catch (e) { /* runtime may already be shutting down */ }
    st.asyncExecutorHook = null;
  }
  st.asyncRunClasses.clear();
  st.asyncActiveOrigins.clear();
  st.asyncTaskQueue.length = 0;
  if (st.asyncTaskOrigins) {
    try { st.asyncTaskOrigins.clear(); } catch (e) { /* ignore */ }
    st.asyncTaskOrigins = null;
  }
}

function makeModuleMeta(mod) {
  return {
    getFd: makeNative(mod, 'SSL_get_fd', 'int', ['pointer']),
    getSni: makeNative(mod, 'SSL_get_servername', 'pointer', ['pointer', 'int']),
    getVersion: makeNative(mod, 'SSL_get_version', 'pointer', ['pointer']),
    getCipher: makeNative(mod, 'SSL_get_current_cipher', 'pointer', ['pointer']),
    cipherName: makeNative(mod, 'SSL_CIPHER_get_name', 'pointer', ['pointer']),
    getError: makeNative(mod, 'SSL_get_error', 'int', ['pointer', 'int'])
  };
}

function connectionMeta(ssl, metaFns) {
  const out = { fd: -1, host: '', version: '', cipher: '' };
  try { if (metaFns.getFd) out.fd = metaFns.getFd(ssl); } catch (e) { /* optional metadata */ }
  try {
    if (metaFns.getSni) {
      const value = safeCString(metaFns.getSni(ssl, SSL_NAME_TYPE_HOST));
      if (validSni(value)) out.host = value;
    }
  } catch (e) { /* optional metadata */ }
  try {
    if (metaFns.getVersion) {
      const value = safeCString(metaFns.getVersion(ssl));
      if (validTlsVersion(value)) out.version = value;
    }
  } catch (e) { /* optional metadata */ }
  try {
    if (metaFns.getCipher && metaFns.cipherName) {
      const c = metaFns.getCipher(ssl);
      if (!isNull(c)) {
        const value = safeCString(metaFns.cipherName(c));
        if (validCipherName(value)) out.cipher = value;
      }
    }
  } catch (e) { /* optional metadata */ }
  return out;
}

function now() { return Date.now(); }

function observedStack(info) {
  const symbol = str(info.symbol, 'TLS API');
  const dot = symbol.lastIndexOf('.');
  const boundaryClass = dot > 0 ? symbol.slice(0, dot) : str(info.module, 'native TLS');
  const boundaryMethod = dot > 0 ? symbol.slice(dot + 1) : symbol;
  const boundary = { c: boundaryClass, m: boundaryMethod, s: 'TLS ' + info.direction + ' ' + symbol,
    role: 'boundary', confidence: 'high', primary: false };
  const out = [boundary];
  for (const frame of Array.isArray(info.stack) ? info.stack : []) {
    if (!frame || typeof frame.s !== 'string') continue;
    if (out.length >= STACK_OUTPUT_LIMIT + 1) break;
    if (frame.s === boundary.s || (frame.c === boundaryClass && frame.m === boundaryMethod)) continue;
    out.push({
      c: str(frame.c).slice(0, 256), s: frame.s.slice(0, 320), m: str(frame.m).slice(0, 160), f: str(frame.f).slice(0, 256),
      l: Number.isFinite(frame.l) ? frame.l : -1, o: str(frame.o).slice(0, 768), signature: str(frame.signature).slice(0, 1024),
      role: str(frame.role, 'unknown'), confidence: str(frame.confidence, 'low'),
      source: str(frame.source), primary: frame.primary === true, reason: str(frame.reason).slice(0, 384)
    });
  }
  return out;
}

function allowEvent(st) {
  const t = now();
  if (t - st.rateStart >= 1000) {
    if (st.rateDropped > 0) {
      try {
        st.onEvent({
          text: 'TLS monitor throttled ' + st.rateDropped + ' event(s) during the previous second',
          preview: 'The per-second event safety limit was reached. Increase the limit only if the target app can tolerate additional instrumentation overhead.',
          stack: []
        });
      } catch (e) { diag('TLS event callback failed: ' + str(e)); }
    }
    st.rateStart = t;
    st.rateCount = 0;
    st.rateDropped = 0;
  }
  if (st.rateCount >= MAX_EVENTS_PER_SECOND) {
    st.rateDropped++;
    // Missing a TLS plaintext chunk invalidates incremental HTTP/2 framing/HPACK.
    if (st.http2Decoder) st.http2Decoder.reset();
    if (st.webSocketDecoder) st.webSocketDecoder.reset();
    if (st.http2Queue) st.http2Queue.length = 0;
    return false;
  }
  st.rateCount++;
  return true;
}

function makeEvent(st, info, reserved = false) {
  if (!st.active || (!reserved && !allowEvent(st))) return;
  const meta = info.meta || { fd: -1, host: '', version: '', cipher: '' };
  const parts = [
    'TLS', info.direction,
    info.symbol,
    'fd=' + meta.fd,
    'len=' + info.length,
    'captured=' + info.bytes.length,
    'ssl=' + info.sslKey,
    'module=' + info.module,
    'time_ms=' + now(),
    'tid=' + (info.threadId === undefined ? -1 : info.threadId)
  ];
  if (meta.host) parts.push('sni=' + meta.host);
  if (meta.version) parts.push('version=' + meta.version);
  if (meta.cipher) parts.push('cipher=' + meta.cipher);
  if (info.transport) parts.push('transport=' + info.transport);
  if (info.result !== undefined) parts.push('result=' + info.result);
  if (info.error) parts.push('error=' + str(info.error).replace(/[\s\r\n]+/g, ' ').slice(0, 160));
  if (info.sslError !== undefined && info.sslError >= 0) {
    parts.push('ssl_error=' + info.sslError + ':' + (SSL_ERROR_NAMES[info.sslError] || 'UNKNOWN'));
  }
  if (info.libraryError !== undefined && info.libraryError !== null) parts.push('library_error=' + info.libraryError);
  const preview = info.failed
    ? 'No application plaintext bytes were transferred.\n' +
      'Native API result=' + info.result +
      (info.sslError !== undefined && info.sslError >= 0
        ? '\nSSL_get_error=' + info.sslError + ' (' + (SSL_ERROR_NAMES[info.sslError] || 'UNKNOWN') + ')' : '') +
      (info.libraryError !== undefined && info.libraryError !== null ? '\nTLS library error=' + info.libraryError : '') +
      (info.error ? '\n' + info.error : '')
    : formatPayload(info.bytes, info.length);
  const stack = observedStack(info);
  st.onEvent({ text: parts.join(' '), preview, stack });
  // Decode protocol bytes asynchronously so HPACK/Huffman work does not extend
  // the native TLS interceptor callback. Queue entries own bounded JS snapshots.
  if (!info.failed && info.bytes && info.length > 0 && st.http2Decoder) {
    if (st.http2Queue.length >= 128) {
      st.http2Queue.length = 0;
      st.http2Decoder.reset();
      if (st.webSocketDecoder) st.webSocketDecoder.reset();
      try {
        st.onEvent({ text: 'Protocol decoder queue overflow',
          preview: 'Protocol decoding fell behind TLS capture. HTTP/2/HPACK and WebSocket framing state were reset to avoid emitting misleading messages.', stack: [] });
      } catch (e) { /* instrumentation must not affect target */ }
    }
    st.http2Queue.push({
      sslKey: info.sslKey,
      fd: meta.fd,
      host: meta.host,
      direction: info.direction,
      bytes: info.bytes.slice(),
      totalLength: info.length,
      stack
    });
    if (!st.http2Scheduled) {
      st.http2Scheduled = true;
      setImmediate(() => drainHttp2Queue(st));
    }
  }
}

function drainHttp2Queue(st) {
  if (!st || !st.active) return;
  let count = 0;
  while (st.http2Queue.length && count < 16) {
    const item = st.http2Queue.shift();
    try { st.http2Decoder.feed(item); }
    catch (e) { diag('HTTP/2 decoder callback failed: ' + str(e)); }
    try { st.webSocketDecoder.feed(item); }
    catch (e) { diag('WebSocket decoder callback failed: ' + str(e)); }
    count++;
  }
  if (st.http2Queue.length) setImmediate(() => drainHttp2Queue(st));
  else st.http2Scheduled = false;
}

function installClassicApi(st, mod, metaFns, symbol, direction, extended, transport = 'OpenSSL-compatible', lengthIsSizeT = false, returnIsSizeT = false, zeroReadEofLabel = '') {
  const addr = findSymbol(mod, symbol);
  if (addr === null) return 0;
  const addrKey = str(addr);
  if (st.addresses.has(addrKey)) return 0;

  let listener;
  try { listener = Interceptor.attach(addr, {
    onEnter(args) {
      this._d2_active = false;
      if (!st.active) return;
      try {
        const ssl = args[0];
        if (isNull(ssl)) return;
        const thread = currentThreadId();
        const sslKey = str(ssl);
        const callKey = thread + ':' + sslKey + ':' + direction;
        const depth = st.depth.get(callKey) || 0;
        st.depth.set(callKey, depth + 1);
        this._d2_callKey = callKey;
        this._d2_outer = depth === 0;
        this._d2_active = true;
        this._d2_nativeHint = !this._d2_outer && st.javaCallKeys.has(callKey);
        this._d2_captureAllowed = this._d2_outer && allowEvent(st);
        this._d2_ssl = ssl;
        this._d2_sslKey = sslKey;
        this._d2_thread = thread;
        this._d2_meta = (this._d2_captureAllowed || this._d2_nativeHint)
          ? connectionMeta(ssl, metaFns) : { fd: -1, host: '', version: '', cipher: '' };
        if (this._d2_nativeHint) {
          st.metaHints.set(callKey, { meta: this._d2_meta, module: mod.name, transport, symbol });
        }
        this._d2_requested = (extended || lengthIsSizeT) ? sizeTArg(args[2]) : boundedInt(args[2]);
        this._d2_ptr = args[1];
        this._d2_stack = this._d2_captureAllowed
          ? attachAsyncOrigin(st, captureNativeStack(this.context), direction, this._d2_thread) : [];
        // A write buffer belongs to the caller. Snapshot it before the native call;
        // reading it later in onLeave would depend on the caller's buffer lifetime.
        this._d2_writeBytes = direction === 'write' && this._d2_captureAllowed ? copyBytes(this._d2_ptr, this._d2_requested) : null;
        this._d2_writtenPtr = extended ? args[3] : null;
      } catch (e) {
        if (this._d2_active && this._d2_callKey) {
          const d = st.depth.get(this._d2_callKey) || 1;
          if (d <= 1) st.depth.delete(this._d2_callKey); else st.depth.set(this._d2_callKey, d - 1);
        }
        this._d2_active = false;
      }
    },
    onLeave(retval) {
      if (!this._d2_active) return;
      try {
        const rawRet = returnIsSizeT && !extended ? signedSizeT(retval) : signedInt(retval);
        let transferred = 0;
        if (extended) {
          if (rawRet === 1) transferred = readSizeT(this._d2_writtenPtr);
        } else {
          transferred = rawRet > 0 ? rawRet : 0;
        }
        // SSL_read_ex / SSL_write_ex return 1 on success and report byte count
        // through size_t*. Classic SSL_read / SSL_write return the byte count.
        if (this._d2_captureAllowed && transferred > 0) {
          const total = Math.min(transferred, this._d2_requested || transferred);
          const bytes = direction === 'write'
            ? this._d2_writeBytes.subarray(0, Math.min(total, this._d2_writeBytes.length))
            : copyBytes(this._d2_ptr, total);
          makeEvent(st, {
            direction,
            symbol,
            length: total,
            bytes,
            sslKey: this._d2_sslKey,
            module: mod.name,
            meta: this._d2_meta,
            result: rawRet,
            threadId: this._d2_thread,
            stack: this._d2_stack,
            transport
          }, true);
        } else if (this._d2_captureAllowed && zeroReadEofLabel && direction === 'read' && rawRet === 0) {
          // Distinguish orderly GnuTLS EOF from mbedTLS transport EOF without CloseNotify.
          makeEvent(st, {
            direction,
            symbol,
            length: 0,
            bytes: new Uint8Array(0),
            sslKey: this._d2_sslKey,
            module: mod.name,
            meta: this._d2_meta,
            result: rawRet,
            error: zeroReadEofLabel,
            failed: true,
            threadId: this._d2_thread,
            stack: this._d2_stack,
            transport
          }, true);
        } else if ((this._d2_captureAllowed || this._d2_nativeHint) && rawRet <= 0) {
          // OpenSSL requires SSL_get_error() to be called on the same thread,
          // immediately after the failed I/O operation and before another TLS call.
          // Do this even for a nested Conscrypt->native call, then hand the result
          // to the Java boundary so the single coalesced event keeps real TLS status.
          let sslError = -1;
          let libraryError = null;
          let errorText = '';
          try { if (metaFns.getError) sslError = metaFns.getError(this._d2_ssl, rawRet); }
          catch (e) { /* SSL_get_error is optional */ }
          try { if (metaFns.getLibraryError) libraryError = metaFns.getLibraryError(this._d2_ssl, rawRet); }
          catch (e) { /* library-specific error helper is optional */ }
          try { if (metaFns.getErrorText) errorText = safeCString(metaFns.getErrorText(rawRet), 192); }
          catch (e) { /* textual error helper is optional */ }
          if (!errorText && transport === 'mbedTLS') errorText = MBEDTLS_ERROR_NAMES.get(rawRet) || '';
          const failure = { sslError, libraryError, error: errorText, result: rawRet };
          if (this._d2_nativeHint) {
            const hint = st.metaHints.get(this._d2_callKey) || {};
            st.metaHints.set(this._d2_callKey, { ...hint, ...failure });
          }
          if (this._d2_captureAllowed) {
            makeEvent(st, {
              direction,
              symbol,
              length: 0,
              bytes: new Uint8Array(0),
              sslKey: this._d2_sslKey,
              module: mod.name,
              meta: this._d2_meta,
              result: rawRet,
              sslError,
              libraryError,
              error: errorText,
              failed: true,
              threadId: this._d2_thread,
              stack: this._d2_stack,
              transport
            }, true);
          }
        }
      } catch (e) { /* never affect the target process */ }
      finally {
        const key = this._d2_callKey;
        if (key) {
          const d = st.depth.get(key) || 1;
          if (d <= 1) st.depth.delete(key); else st.depth.set(key, d - 1);
        }
      }
    }
  }); } catch (e) { diag('TLS attach failed ' + mod.name + '!' + symbol + ': ' + str(e)); return 0; }

  st.addresses.add(addrKey);
  const key = str(mod.base);
  if (!st.moduleHooks.has(key)) st.moduleHooks.set(key, []);
  st.moduleHooks.get(key).push(listener);
  if (!st.moduleAddresses.has(key)) st.moduleAddresses.set(key, []);
  st.moduleAddresses.get(key).push(addrKey);
  return 1;
}

function installTlsModule(st, mod) {
  if (!st.active) return;
  const baseKey = str(mod.base);
  if (st.modules.has(baseKey)) return;
  st.modules.add(baseKey);
  let count = 0;
  try {
    const meta = makeModuleMeta(mod);
    // Avoid duplicate events for wrapper implementations that call the _ex form
    // internally: per-thread/per-SSL nesting emits only the outermost API call.
    count += installClassicApi(st, mod, meta, 'SSL_write', 'write', false);
    count += installClassicApi(st, mod, meta, 'SSL_read', 'read', false);
    count += installClassicApi(st, mod, meta, 'SSL_write_ex', 'write', true);
    count += installClassicApi(st, mod, meta, 'SSL_read_ex', 'read', true);

    // Additional well-known TLS libraries use different public API names and
    // do not expose OpenSSL's SSL_get_error/metadata contract. Probe by symbol
    // rather than module filename so statically grouped vendor .so files work
    // whenever their dynamic symbols remain discoverable.
    const wolfMeta = {
      getFd: makeNative(mod, 'wolfSSL_get_fd', 'int', ['pointer']),
      getLibraryError: makeNative(mod, 'wolfSSL_get_error', 'int', ['pointer', 'int'])
    };
    count += installClassicApi(st, mod, wolfMeta, 'wolfSSL_write', 'write', false, 'wolfSSL');
    count += installClassicApi(st, mod, wolfMeta, 'wolfSSL_read', 'read', false, 'wolfSSL');

    const gnutlsMeta = {
      getFd: makeNative(mod, 'gnutls_transport_get_int', 'int', ['pointer']),
      getErrorText: makeNative(mod, 'gnutls_strerror', 'pointer', ['int'])
    };
    count += installClassicApi(st, mod, gnutlsMeta, 'gnutls_record_send', 'write', false, 'GnuTLS', true, true);
    count += installClassicApi(st, mod, gnutlsMeta, 'gnutls_record_recv', 'read', false, 'GnuTLS', true, true, 'EOF');

    count += installClassicApi(st, mod, {}, 'mbedtls_ssl_write', 'write', false, 'mbedTLS', true);
    count += installClassicApi(st, mod, {}, 'mbedtls_ssl_read', 'read', false, 'mbedTLS', true, false, 'UNCLEAN_EOF');
    if (count > 0) {
      st.hookCount += count;
      st.hookedModules++;
      st.nativeModules.set(baseKey, mod.name);
      st.moduleRefs.set(baseKey, mod);
      // Keep Conscrypt wrappers installed as well: an app can use more than one
      // TLS stack. Shared per-thread/session nesting suppresses duplicates when a
      // Java NativeCrypto call enters one of the native APIs hooked above.
      diag('TLS hooks: ' + mod.name + ' (' + count + ' API(s))');
    } else {
      st.modules.delete(baseKey);
    }
  } catch (e) {
    st.modules.delete(baseKey);
    diag('TLS module hook failed ' + str(mod.name) + ': ' + str(e));
  }
}

function detachModule(st, mod, rescan = true) {
  const key = str(mod.base);
  const list = st.moduleHooks.get(key) || [];
  for (const l of list) { try { l.detach(); } catch (e) { /* already detached */ } }
  st.hookCount = Math.max(0, st.hookCount - list.length);
  if (list.length) st.hookedModules = Math.max(0, st.hookedModules - 1);
  for (const a of st.moduleAddresses.get(key) || []) st.addresses.delete(a);
  st.moduleAddresses.delete(key);
  st.moduleHooks.delete(key);
  st.nativeModules.delete(key);
  st.moduleRefs.delete(key);
  st.modules.delete(key);
  if (st.active && rescan) {
    setImmediate(() => {
      if (!st.active) return;
      scanModules(st);
      if (st.active && st.hookCount === 0 && st.javaHooks === 0) installConscryptFallback(st);
    });
  }
}

function javaLongToNumber(v) { return unsignedBounded(v); }

function copyJavaBytes(array, offset, length) {
  const n = Math.min(Math.max(0, length), MAX_CAPTURE_BYTES);
  const out = new Uint8Array(n);
  try {
    if (array === null || array === undefined) return new Uint8Array(0);
    for (let i = 0; i < n; i++) out[i] = Number(array[offset + i]) & 0xff;
    return out;
  } catch (e) { return new Uint8Array(0); }
}

function installConscryptFallback(st) {
  if (st.javaHooks > 0) return;
  try {
    Java.performNow(() => {
      const classNames = ['com.android.org.conscrypt.NativeCrypto', 'org.conscrypt.NativeCrypto'];
      for (const className of classNames) {
        let K;
        try { K = Java.use(className); } catch (e) { continue; }

        // Direct ByteBuffer entry points. The address is a Java long; identify it
        // structurally instead of assuming one Android release's exact signature
        // (newer releases include a NativeSsl holder between the two longs).
        for (const methodName of ['ENGINE_SSL_read_direct', 'ENGINE_SSL_write_direct']) {
          let method;
          try { method = K[methodName]; } catch (e) { continue; }
          if (!method || !method.overloads) continue;
          for (const ov of method.overloads) {
            const types = ov.argumentTypes.map(t => t.className);
            const lenIndex = types.findIndex(t => t === 'int');
            const longs = [];
            for (let i = 0; i < types.length; i++) if (types[i] === 'long') longs.push(i);
            if (lenIndex < 0 || longs.length < 2) continue;
            const sslIndex = longs[0];
            const bufferIndex = longs[longs.length - 1];
            if (bufferIndex >= lenIndex) continue;
            const direction = methodName.indexOf('_read_') >= 0 ? 'read' : 'write';
            installJavaTlsOverload(st, className, methodName, ov, {
              direction,
              sslIndex,
              lengthIndex: lenIndex,
              pointerIndex: bufferIndex,
              kind: 'direct',
              returnsBytes: true
            });
          }
        }

        // OpenSSLEngineImpl versions also expose heap ByteBuffer paths as byte[] plus
        // offset/length. These return an int byte count, unlike legacy SSL_write().
        for (const methodName of ['ENGINE_SSL_read_heap', 'ENGINE_SSL_write_heap']) {
          let method;
          try { method = K[methodName]; } catch (e) { continue; }
          if (!method || !method.overloads) continue;
          for (const ov of method.overloads) {
            const types = ov.argumentTypes.map(t => t.className);
            const arrayIndex = types.indexOf('[B');
            const intIndices = [];
            for (let i = arrayIndex + 1; i < types.length; i++) if (types[i] === 'int') intIndices.push(i);
            if (arrayIndex < 0 || intIndices.length < 2) continue;
            installJavaTlsOverload(st, className, methodName, ov, {
              direction: methodName.indexOf('_read_') >= 0 ? 'read' : 'write',
              sslIndex: 0,
              arrayIndex,
              offsetIndex: intIndices[0],
              lengthIndex: intIndices[1],
              kind: 'array',
              returnsBytes: true
            });
          }
        }

        // Older Conscrypt socket implementations pass application data as byte[].
        // Their layouts vary by release (e.g. NativeSsl holder added in newer builds),
        // so locate byte[] plus the offset/length arguments by declared parameter type.
        for (const methodName of ['SSL_read', 'SSL_write']) {
          let method;
          try { method = K[methodName]; } catch (e) { continue; }
          if (!method || !method.overloads) continue;
          for (const ov of method.overloads) {
            const types = ov.argumentTypes.map(t => t.className);
            const arrayIndex = types.indexOf('[B');
            const intIndices = [];
            for (let i = arrayIndex + 1; i < types.length; i++) if (types[i] === 'int') intIndices.push(i);
            if (arrayIndex < 0 || intIndices.length < 2) continue;
            installJavaTlsOverload(st, className, methodName, ov, {
              direction: methodName === 'SSL_read' ? 'read' : 'write',
              sslIndex: 0,
              arrayIndex,
              offsetIndex: intIndices[0],
              lengthIndex: intIndices[1],
              kind: 'array',
              returnsBytes: methodName === 'SSL_read'
            });
          }
        }
      }
    });
  } catch (e) { diag('Conscrypt fallback unavailable: ' + str(e)); }
}

function leaveDepth(st, callKey) {
  if (!callKey) return;
  const d = st.depth.get(callKey) || 1;
  if (d <= 1) st.depth.delete(callKey); else st.depth.set(callKey, d - 1);
}

function installJavaTlsOverload(st, className, methodName, ov, cfg) {
  const previous = ov.implementation;
  const replacement = function (...args) {
    let callKey = null;
    let captureAllowed = false;
    let depthEntered = false;
    let javaOuter = false;
    const sslPointer = nativePtrFromJavaLong(args[cfg.sslIndex]);
    const sslKey = isNull(sslPointer) ? str(args[cfg.sslIndex], '0') : str(sslPointer);
    const thread = currentThreadId();
    if (st.active) {
      callKey = thread + ':' + sslKey + ':' + cfg.direction;
      const depth = st.depth.get(callKey) || 0;
      st.depth.set(callKey, depth + 1);
      depthEntered = true;
      javaOuter = depth === 0;
      captureAllowed = javaOuter && allowEvent(st);
      if (captureAllowed) st.javaCallKeys.add(callKey);
    }

    const requested = javaLongToNumber(args[cfg.lengthIndex]);
    const offset = cfg.offsetIndex !== undefined ? javaLongToNumber(args[cfg.offsetIndex]) : 0;
    const array = cfg.arrayIndex !== undefined ? args[cfg.arrayIndex] : null;
    const address = cfg.pointerIndex !== undefined ? nativePtrFromJavaLong(args[cfg.pointerIndex]) : null;
    let stack = [];
    if (captureAllowed) {
      const activeOrigin = st.asyncActiveOrigins.get(thread);
      const reservedOriginFrames = activeOrigin && Array.isArray(activeOrigin.frames)
        ? Math.min(8, activeOrigin.frames.length) : 0;
      const syncLimit = Math.max(16, JAVA_STACK_LIMIT - reservedOriginFrames);
      stack = attachAsyncOrigin(st, captureJavaStack(cfg.direction, className + '.' + methodName, syncLimit), cfg.direction, thread);
    }
    const before = cfg.direction === 'write' && captureAllowed
      ? (cfg.kind === 'array' ? copyJavaBytes(array, offset, requested) : copyBytes(address, requested))
      : null;

    try {
      let result;
      try {
        result = previous ? previous.apply(this, args) : ov.call(this, ...args);
      } catch (e) {
        if (captureAllowed) {
          try {
            makeEvent(st, {
              direction: cfg.direction,
              symbol: className + '.' + methodName,
              length: 0,
              bytes: new Uint8Array(0),
              sslKey,
              module: (st.metaHints.get(callKey) || {}).module || 'Conscrypt NativeCrypto',
              meta: (st.metaHints.get(callKey) || {}).meta || { fd: -1, host: '', version: '', cipher: '' },
              transport: (st.metaHints.get(callKey) || {}).transport || (cfg.kind === 'array' ? 'Conscrypt-byte-array' : 'Conscrypt-direct-buffer'),
              failed: true,
              result: 'exception',
              error: str(e),
              threadId: thread,
              stack
            }, true);
          } catch (ignored) { /* preserve the application's original exception */ }
        }
        throw e;
      }

      if (!captureAllowed) return result;
      try {
        let transferred;
        if (cfg.returnsBytes) transferred = signedInt(result);
        else if (cfg.direction === 'write') transferred = requested; // legacy void SSL_write() succeeds by returning normally
        else transferred = signedInt(result);
        if (transferred > 0) {
          const bytes = cfg.direction === 'write'
            ? before.subarray(0, Math.min(transferred, before.length))
            : (cfg.kind === 'array'
                ? copyJavaBytes(array, offset, transferred)
                : copyBytes(address, transferred));
          makeEvent(st, {
            direction: cfg.direction,
            symbol: className + '.' + methodName,
            length: Math.min(transferred, requested || transferred),
            bytes,
            sslKey,
            module: (st.metaHints.get(callKey) || {}).module || 'Conscrypt NativeCrypto',
            meta: (st.metaHints.get(callKey) || {}).meta || { fd: -1, host: '', version: '', cipher: '' },
            transport: (st.metaHints.get(callKey) || {}).transport || (cfg.kind === 'array' ? 'Conscrypt-byte-array' : 'Conscrypt-direct-buffer'),
            result: transferred,
            threadId: thread,
            stack
          }, true);
        } else {
          const hint = st.metaHints.get(callKey) || {};
          makeEvent(st, {
            direction: cfg.direction,
            symbol: className + '.' + methodName,
            length: 0,
            bytes: new Uint8Array(0),
            sslKey,
            module: hint.module || 'Conscrypt NativeCrypto',
            meta: hint.meta || { fd: -1, host: '', version: '', cipher: '' },
            transport: hint.transport || (cfg.kind === 'array' ? 'Conscrypt-byte-array' : 'Conscrypt-direct-buffer'),
            result: transferred,
            sslError: hint.sslError,
            libraryError: hint.libraryError,
            failed: true,
            error: hint.error || (transferred === -2 ? 'WANT_READ' : (transferred === -3 ? 'WANT_WRITE' : '')),
            threadId: thread,
            stack
          }, true);
        }
      } catch (e) { /* instrumentation must not change the result */ }
      return result;
    } finally {
      if (javaOuter && callKey) {
        st.javaCallKeys.delete(callKey);
        st.metaHints.delete(callKey);
      }
      if (depthEntered) leaveDepth(st, callKey);
    }
  };
  try {
    ov.implementation = replacement;
    st.javaHooksList.push({ ov, previous, replacement });
    st.javaHooks++;
  } catch (e) { diag('Conscrypt hook failed ' + className + '.' + methodName + ': ' + str(e)); }
}

function stopConscrypt(st) {
  for (const h of st.javaHooksList) {
    try { if (h.ov.implementation === h.replacement) h.ov.implementation = h.previous || null; }
    catch (e) { /* class loader may be gone */ }
  }
  st.javaHooksList = [];
  st.javaHooks = 0;
}

function scanModules(st) {
  let modules = [];
  try { modules = Process.enumerateModules(); }
  catch (e) { diag('TLS enumerate modules failed: ' + str(e)); return; }
  const live = new Set(modules.map(mod => str(mod.base)));
  let removed = false;
  // The polling fallback must also retire hooks for modules that disappeared.
  for (const [key, mod] of Array.from(st.moduleRefs.entries())) {
    if (!live.has(key)) { detachModule(st, mod, false); removed = true; }
  }
  for (const mod of modules) installTlsModule(st, mod);
  if (removed && st.active && st.hookCount === 0 && st.javaHooks === 0) installConscryptFallback(st);
}

export function startTlsMonitor(onEvent) {
  if (state && state.active) return stats();
  if (typeof onEvent !== 'function') throw new Error('TLS monitor requires an event callback');
  const st = {
    active: true,
    onEvent,
    modules: new Set(),
    nativeModules: new Map(),
    moduleRefs: new Map(),
    moduleHooks: new Map(),
    moduleAddresses: new Map(),
    addresses: new Set(),
    depth: new Map(),
    javaCallKeys: new Set(),
    metaHints: new Map(),
    hookCount: 0,
    hookedModules: 0,
    javaHooks: 0,
    javaHooksList: [],
    asyncTaskOrigins: null,
    asyncTaskQueue: [],
    asyncRunClasses: new Set(),
    asyncRunHooks: [],
    asyncExecutorHook: null,
    asyncCaptureStart: now(),
    asyncCaptureCount: 0,
    asyncActiveOrigins: new Map(),
    observer: null,
    pollTimer: null,
    rateStart: now(),
    rateCount: 0,
    rateDropped: 0,
    http2Decoder: null,
    webSocketDecoder: null,
    http2Queue: [],
    http2Scheduled: false
  };
  st.http2Decoder = new Http2Decoder(event => {
    if (st.active) st.onEvent(event);
  });
  st.webSocketDecoder = new WebSocketDecoder(event => {
    if (st.active) st.onEvent(event);
  });
  state = st;
  // Install existing-module hooks before enabling asynchronous discovery.
  scanModules(st);

  if (typeof Process.attachModuleObserver === 'function') {
    try {
      st.observer = Process.attachModuleObserver({
        onAdded(mod) {
          // Do not enumerate/resolve other modules from inside loader callbacks.
          // The module object is stable; scheduling keeps loader work minimal.
          setImmediate(() => {
            if (!st.active) return;
            installTlsModule(st, mod);
            if (st.javaHooks === 0 && /(ssl|crypto|conscrypt|boring)/i.test(str(mod.name))) {
              installConscryptFallback(st);
            }
          });
        },
        onRemoved(mod) {
          try { detachModule(st, mod); } catch (e) { diag('TLS detach module: ' + str(e)); }
        }
      });
    } catch (e) {
      diag('TLS module observer unavailable: ' + str(e));
    }
  }
  if (st.observer === null) {
    st.pollTimer = setInterval(() => { if (st.active) scanModules(st); }, MODULE_POLL_MS);
  }

  // Conscrypt often registers JNI methods dynamically and may expose no public SSL_*
  // symbols. Install its Java boundary hooks even when other TLS libraries are present;
  // shared session/thread nesting avoids duplicate events on native calls underneath.
  installConscryptFallback(st);
  try {
    Java.performNow(() => {
      const IdentityHashMap = Java.use('java.util.IdentityHashMap');
      st.asyncTaskOrigins = IdentityHashMap.$new();
    });
    installExecutorCorrelation(st);
  } catch (e) { diag('TLS async-origin map unavailable: ' + str(e)); }
  return stats();
}

export function stats() {
  const st = state;
  if (!st) return { active: false, nativeHooks: 0, javaHooks: 0, modules: 0 };
  return {
    active: st.active,
    nativeHooks: st.hookCount,
    javaHooks: st.javaHooks,
    modules: st.hookedModules,
    moduleObserver: st.observer !== null,
    asyncOrigin: !!st.asyncExecutorHook,
    asyncRunnableHooks: st.asyncRunHooks.length
  };
}

export function stopTlsMonitor() {
  const st = state;
  if (!st) return;
  st.active = false;
  st.http2Queue.length = 0;
  st.http2Scheduled = false;
  if (st.http2Decoder) st.http2Decoder.reset();
  if (st.webSocketDecoder) st.webSocketDecoder.reset();
  if (st.pollTimer !== null) { clearInterval(st.pollTimer); st.pollTimer = null; }
  if (st.observer !== null) {
    try { st.observer.detach(); } catch (e) { /* observer may already be detached */ }
    st.observer = null;
  }
  for (const list of st.moduleHooks.values()) {
    for (const l of list) { try { l.detach(); } catch (e) { /* ignore */ } }
  }
  st.moduleHooks.clear();
  st.moduleAddresses.clear();
  st.addresses.clear();
  st.modules.clear();
  st.depth.clear();
  st.javaCallKeys.clear();
  st.metaHints.clear();
  stopExecutorCorrelation(st);
  stopConscrypt(st);
  try { Interceptor.flush(); } catch (e) { /* ignore */ }
  state = null;
}
