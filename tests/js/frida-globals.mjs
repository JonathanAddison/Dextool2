// Minimal stand-ins for the Frida GumJS runtime globals, enough to drive the agent in Node.
// Imported first by every test entry so the globals exist before agent modules evaluate.

export const BASE = 0x10000;

export class Ptr {
  constructor(a, name) { this.a = a; this.name = name; }
  add(n) { return new Ptr(this.a + Number(n)); }
  toString(radix) { return radix ? this.a.toString(radix) : '0x' + this.a.toString(16); }
  toInt32() { return this.a | 0; }
  isNull() { return this.a === 0; }
  readU8() { return host.memory[this.a - BASE]; }
  readU32() { return host.memory.readUInt32LE(this.a - BASE); }
  readU64() { return { toString: () => host.memory.readBigUInt64LE(this.a - BASE).toString() }; }
  readCString() { return 'abort-text'; }
  readByteArray(n) {
    const off = this.a - BASE;
    if (off < 0 || off + n > host.memory.length) return null;
    const b = host.memory.subarray(off, off + n);
    return b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength);
  }
}

export const host = {
  sent: [],                // {msg, data}
  recv: new Map(),         // type -> callback
  attached: [],            // listeners created by Interceptor.attach
  nativeCalls: [],         // [name, ...args] for Dextool native-library exports
  memory: Buffer.alloc(0),
  ranges: [],
  modules: [],
  nativeReturn: {},        // name -> value returned by the fake Dextool native-library exports
  wantText: false,
  moduleObserver: null
};

export function resetHost() {
  host.sent.length = 0;
  host.attached.length = 0;
  host.nativeCalls.length = 0;
  host.ranges.length = 0;
  host.modules.length = 0;
  host.memory = Buffer.alloc(0);
  host.nativeReturn = {};
  host.wantText = false;
  host.moduleObserver = null;
}
export function sentOf(t) { return host.sent.filter(s => s.msg.t === t).map(s => s.msg); }

globalThis.send = (msg, data) => {
  // mimic the real transport: the message must survive JSON serialisation
  host.sent.push({ msg: JSON.parse(JSON.stringify(msg)), data });
};
globalThis.recv = (type, cb) => { host.recv.set(type, cb); };

globalThis.Process = {
  pointerSize: 4,
  getCurrentThreadId: () => 1,
  enumerateRanges: () => host.ranges,
  enumerateModules: () => host.modules,
  attachModuleObserver(callbacks) {
    host.moduleObserver = callbacks;
    for (const m of host.modules) if (callbacks.onAdded) callbacks.onAdded(m);
    return { detach() { if (host.moduleObserver === callbacks) host.moduleObserver = null; } };
  }
};

globalThis.ptr = value => {
  const s = String(value);
  return new Ptr(/^0x/i.test(s) ? parseInt(s, 16) : Number(s));
};

globalThis.Module = {
  getExportByName: (mod, name) => new Ptr(0x5000, name),
  findExportByName: (mod, name) => (name === 'android_set_abort_message' || name === 'abort' ? new Ptr(0x5001, name) : null)
};

globalThis.Memory = {
  allocUtf8String: s => ({ utf8: s }),
  scanSync(ptr, size, pattern) {
    const bytes = Buffer.from(pattern.replace(/\s+/g, ''), 'hex');
    const out = [];
    const start = ptr.a - BASE;
    const end = Math.min(start + size, host.memory.length);
    let i = host.memory.indexOf(bytes, start);
    while (i !== -1 && i + bytes.length <= end) {
      out.push({ address: new Ptr(BASE + i), size: bytes.length });
      i = host.memory.indexOf(bytes, i + 1);
    }
    return out;
  }
};

globalThis.Interceptor = {
  attach(addr, cb) {
    const l = { addr, cb, detached: false, detach() { this.detached = true; } };
    host.attached.push(l);
    return l;
  },
  flush() { /* nothing */ }
};

globalThis.NativeFunction = class {
  constructor(addr) {
    const name = addr && addr.name ? addr.name : 'fn@' + (addr && addr.a);
    return (...args) => {
      host.nativeCalls.push([name, ...args]);
      if (name === 'tool_want_text') return host.wantText ? 1 : 0;
      return host.nativeReturn[name] !== undefined ? host.nativeReturn[name] : 0;
    };
  }
};
