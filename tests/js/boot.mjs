// Boots the real agent entry point (agent/index.js) against the mock runtime.
import './frida-globals.mjs';
import assert from 'node:assert/strict';
import Java, { model, setBuiltin, flush, resetModel } from './mock-bridge.mjs';
import { host, sentOf } from './frida-globals.mjs';

const out = console.log.bind(console);          // index.js redirects console.* to the Script tab

resetModel();
model.universal = true;
const ctx = {
  getExternalFilesDir: () => ({ path: '/ext' }),
  getFilesDir: () => ({ path: '/int' }),
  getPackageName: () => 'com.test',
  getClassLoader: () => ({})
};
const app = { getApplicationContext: () => ctx, registerActivityLifecycleCallbacks() { /* unused */ } };
setBuiltin('android.app.ActivityThread', {
  currentApplication: () => app,
  currentActivityThread() { throw new Error('hidden api'); }
});

let failed = 0;
const check = (name, fn) => {
  try { fn(); out('PASS  ' + name); } catch (e) { failed++; out('FAIL  ' + name + '\n      ' + String(e.stack || e).split('\n').slice(0, 5).join('\n      ')); }
};

await import('../../agent/index.js');
await flush(80);

check('boot: publishes paths, then ready, and listens for commands', () => {
  const paths = sentOf('paths')[0];
  assert.deepEqual([paths.dir, paths.pkg, paths.sdk], ['/ext/tool', 'com.test', 30]);
  assert.equal(sentOf('ready').length, 1);
  const order = host.sent.map(s => s.msg.t);
  assert.ok(order.indexOf('paths') < order.indexOf('ready'));
  assert.equal(typeof host.recv.get('cmd'), 'function');
});

check('boot: the bundled bridge replaces the global Java', () => {
  assert.equal(globalThis.Java, Java);
});

check('boot: a command is dispatched and the receiver re-armed', () => {
  const cb = host.recv.get('cmd');
  host.recv.delete('cmd');
  cb({ type: 'cmd', t: 'enum', mode: 0, filter: 'zzz', sub: 0, ctx: { w: 7 } });
  const r = sentOf('classes').at(-1);
  assert.equal(r.ctx.w, 7);
  assert.deepEqual(r.items, []);
  assert.equal(typeof host.recv.get('cmd'), 'function');
});

check('boot: a throwing command does not kill the receive loop', () => {
  const cb = host.recv.get('cmd');
  host.recv.delete('cmd');
  cb({ type: 'cmd', t: 'info', cls: 'no.such.Class', h: 424242, ctx: { w: 1 } });
  assert.ok(sentOf('info').at(-1).error);
  assert.equal(typeof host.recv.get('cmd'), 'function');
});

check('boot: console.* goes to the Script tab as one message', () => {
  const n0 = host.sent.length;
  console.log('hello', { a: 1 });
  console.warn('careful');
  const logs = host.sent.slice(n0).map(s => s.msg).filter(m => m.t === 'log');
  assert.deepEqual(logs.map(l => l.text), ['hello {"a":1}', 'warn: careful']);
});

check('boot: abort messages are captured for diagnostics', () => {
  const l = host.attached.find(x => x.addr.name === 'android_set_abort_message');
  assert.ok(l);
  l.cb.onEnter([{ readCString: () => 'boom abort' }]);
  assert.ok(sentOf('diag').some(d => /ABORT MESSAGE: boom abort/.test(d.msg)));
});

check('boot: abort() itself is logged too', () => {
  const l = host.attached.find(x => x.addr.name === 'abort');
  assert.ok(l);
  l.cb.onEnter([]);
  assert.ok(sentOf('diag').some(d => /ABORT called/.test(d.msg)));
});

out('\n' + (7 - failed) + '/7 boot checks passed');
process.exit(failed ? 1 : 0);
