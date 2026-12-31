import './frida-globals.mjs';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import Java, { defineClass, newInstance, resetModel, model, appCall, flush, MOD, setBuiltin } from './mock-bridge.mjs';
import { host, resetHost, sentOf, Ptr, BASE } from './frida-globals.mjs';
import * as util from '../../agent/util.js';
import * as reflect from '../../agent/reflect.js';
import * as hooks from '../../agent/hooks.js';
import * as core from '../../agent/core.js';
import * as features from '../../agent/features.js';
import * as overlay from '../../agent/overlay.js';

const tests = [];
const test = (name, fn) => tests.push({ name, fn });

const FOO = 'com.ex.Foo';
const ctx = { w: 1, k: 'x' };
const counts = { n: 0 };

function world() {
  resetModel();
  resetHost();
  reflect.clearCaches();
  counts.n = 0;
  defineClass({
    name: FOO,
    fields: [
      { n: 'counter', t: 'int', v: 0 },
      { n: 'name', t: 'java.lang.String', v: 'n1' },                 // collides with method name()
      { n: 'SECRET', t: 'java.lang.String', st: true, v: 'hunter2' },
      { n: 'RATE', t: 'float', st: true, v: 1.5 },
      { n: 'CH', t: 'char', st: true, v: 'a' },
      { n: 'CS', t: 'java.lang.CharSequence', st: true, v: null },
      { n: 'LNG', t: 'long', st: true, v: 5 }
    ],
    methods: [
      { n: 'greet', p: ['java.lang.String', 'int'], ret: 'java.lang.String', impl: (s, a, n) => 'hi ' + a + n },
      { n: 'greet', p: ['java.lang.String'], ret: 'java.lang.String', impl: (s, a) => 'hi ' + a },
      { n: 'name', p: [], ret: 'java.lang.String', impl: s => s._vals.name },
      { n: 'add', p: ['int', 'int'], ret: 'int', st: true, impl: (s, a, b) => a + b },
      { n: 'flag', p: ['boolean'], ret: 'boolean', impl: (s, b) => !b },
      { n: 'initial', p: ['char'], ret: 'char', impl: (s, c) => c },
      { n: 'cs', p: ['java.lang.CharSequence'], ret: 'java.lang.String', impl: (s, c) => 'cs:' + String(c) },
      { n: 'boom', p: [], ret: 'void', impl: () => { throw new Error('java.lang.IllegalStateException: boom'); } },
      { n: 'todo', p: [], ret: 'void', abs: true },
      { n: 'bump', p: [], ret: 'void', impl: s => { s._vals.counter++; } },
      { n: 'counted', p: [], ret: 'int', impl: () => ++counts.n },
      { n: 'ident', p: [FOO], ret: FOO, impl: (s, o) => o }
    ],
    ctors: [{ p: [] }, { p: ['java.lang.String'], init: (i, s) => { i._vals.name = s; } }]
  });
  defineClass({
    name: 'com.ex.Plugin', loader: 'plugin',
    methods: [{ n: 'run', p: [], ret: 'int', st: true, impl: () => 42 }]
  });
  defineClass({ name: 'com.ex.Abs', mods: MOD.PUBLIC | MOD.ABSTRACT });
  defineClass({ name: 'com.ex.Lonely', methods: [{ n: 'hello', p: [], ret: 'java.lang.String', impl: () => 'x' }] });
  defineClass({ name: 're.tool.Hidden' });
  defineClass({ name: '[B' });
  core.init({ getClassLoader: () => Java.enumerateClassLoadersSync()[0] });
}

const ov = (cls, name, p) => reflect.members(cls).methods.find(m => m.n === name && m.p.join() === p.join()).ov;
const impl = (cls, name, p) => reflect.useClass(cls)[name].overloads[ov(cls, name, p)];

async function until(pred, ms = 3000) {
  const t0 = Date.now();
  while (!pred()) {
    if (Date.now() - t0 > ms) throw new Error('timeout waiting for condition');
    await flush(5);
  }
}

// ======================================================================= util
test('util: cleanStr / emit remove lone surrogates and NUL, keep valid pairs', () => {
  world();
  assert.equal(util.cleanStr('a\ud800b'), 'a\ufffdb');
  assert.equal(util.cleanStr('a\udc00'), 'a\ufffd');
  assert.equal(util.cleanStr('x\ud83d\ude00y'), 'x\ud83d\ude00y');
  assert.equal(util.cleanStr('a\u0000b'), 'a\u2400b');
  util.emit({ t: 'x', s: 'bad\ud800', nested: { l: ['\udc00'] } });
  assert.equal(sentOf('x')[0].s, 'bad\ufffd');
  assert.equal(sentOf('x')[0].nested.l[0], '\ufffd');
});

test('util: coerce is strict (no silent zeros), char is a 1-char string', () => {
  assert.equal(util.coerce('int', '12'), 12);
  assert.equal(util.coerce('int', '0x1f'), 31);
  assert.equal(util.coerce('int', '-0x10'), -16);
  assert.equal(util.coerce('int', ''), 0);
  assert.throws(() => util.coerce('int', 'abc'), /not an integer/);
  assert.throws(() => util.coerce('int', '3.5'), /not an integer/);
  assert.throws(() => util.coerce('byte', '300'), /out of range/);
  assert.throws(() => util.coerce('long', '9007199254740993'), /2\^53/);
  assert.equal(util.coerce('boolean', 'true'), true);
  assert.equal(util.coerce('boolean', 'no'), false);
  assert.equal(util.coerce('char', 'xyz'), 'x');
  assert.equal(util.coerce('char', ''), '\u0000');
  assert.equal(util.coerce('float', ' 1.5 '), 1.5);
  assert.throws(() => util.coerce('double', 'x'), /not a number/);
  assert.equal(util.defRet('char'), '\u0000');
  assert.equal(util.defRet('void'), undefined);
  assert.equal(util.defRet('java.lang.String'), null);
});

test('util: dec handles every wire kind; strict throws, lenient falls back', () => {
  world();
  const h = util.retainObj({ $h: {}, tag: 'o' });
  assert.equal(util.dec({ k: 'skip' }, 'int', 7, true), 7);
  assert.equal(util.dec({ k: 'null' }, 'x', 7, true), null);
  assert.equal(util.dec({ k: 'str', v: 'a' }, 'java.lang.String', 0, true), 'a');
  const cs = util.dec({ k: 'str', v: 'a' }, 'java.lang.CharSequence', 0, true);
  assert.equal(typeof cs, 'object');                       // a real java.lang.String wrapper
  assert.equal(String(cs), 'a');
  assert.equal(util.dec({ k: 'prim', v: '5' }, 'int', 0, true), 5);
  assert.equal(util.dec({ k: 'obj', h }, 'x', 0, true).tag, 'o');
  assert.throws(() => util.dec({ k: 'obj', h: 99999 }, 'x', 0, true), /stale/);
  assert.equal(util.dec({ k: 'obj', h: 99999 }, 'x', 'orig', false), 'orig');
  assert.equal(util.dec({ k: 'prim', v: 'zz' }, 'int', 'orig', false), 'orig');
  assert.throws(() => util.dec({ k: 'prim', v: 'zz' }, 'int', 'orig', true), /not an integer/);
});

test('util: handle table is bounded and reports stale handles', () => {
  world();
  const first = util.retainObj({ $h: {} });
  let last = 0;
  for (let i = 0; i < 1100; i++) last = util.retainObj({ $h: {}, i });
  assert.throws(() => util.getObj(first), /stale/);
  assert.equal(util.getObj(last).i, 1099);
  util.releaseHandles([last]);
  assert.throws(() => util.getObj(last), /stale/);
});

test('util: guarded blocks re-entrancy on the same thread', () => {
  let inner = 'unset';
  const outer = util.guarded(() => { inner = util.guarded(() => 'ran'); return 'outer'; });
  assert.equal(outer, 'outer');
  assert.equal(inner, undefined);
  assert.equal(util.guarded(() => 'again'), 'again');      // released afterwards
});

test('util: onMain runs queued work, a failing job does not stop the queue', async () => {
  world();
  const order = [];
  util.onMain(() => { order.push(1); throw new Error('x'); });
  util.onMain(() => order.push(2));
  await flush(20);
  assert.deepEqual(order, [1, 2]);
});

// ===================================================================== reflect
test('reflect: members maps reflection order onto wrapper overload indices', () => {
  world();
  const info = reflect.members(FOO);
  const k = reflect.useClass(FOO);
  for (const m of info.methods) {
    assert.ok(m.ov >= 0, m.n);
    const o = k[m.n].overloads[m.ov];
    assert.deepEqual(o.argumentTypes.map(t => t.className), m.p, m.n);
    assert.equal(o.returnType.className, m.ret);
  }
  assert.equal(info.methods.find(m => m.n === 'greet' && m.p.length === 2).ov, 1);   // order really differs
  assert.equal(info.methods.find(m => m.n === 'add').st, true);
  assert.equal(info.methods.find(m => m.n === 'todo').abs, true);
  for (const c of info.ctors) assert.deepEqual(k.$new.overloads[c.ov].argumentTypes.map(t => t.className), c.p);
  assert.equal(info.fields.find(f => f.n === 'SECRET').st, true);
});

test('reflect: a field named like a method is reached through _name', () => {
  world();
  const inst = newInstance(FOO, { name: 'zed' });
  assert.equal(reflect.fieldRef(inst, 'name').value, 'zed');
  const h = util.retainObj(inst);
  assert.equal(reflect.readField(FOO, 'name', h), 'zed');
  assert.equal(reflect.readField(FOO, 'SECRET', 0), 'hunter2');
  assert.equal(reflect.readField(FOO, 'counter', 0), '(needs instance)');
});

test('reflect: fieldRef follows the bridge naming rule for repeated collisions', () => {
  const holder = { x: () => 1, _x: () => 2, __x: { value: 'deep' }, plain: { value: 'p' } };
  assert.equal(reflect.fieldRef(holder, 'x').value, 'deep');
  assert.equal(reflect.fieldRef(holder, 'plain').value, 'p');
  assert.throws(() => reflect.fieldRef({ y: () => 1 }, 'y'), /not accessible/);
});

test('reflect: setField parses strictly and respects bridge type rules', () => {
  world();
  reflect.setField(FOO, 'RATE', 0, 'float', '2.25');
  assert.equal(reflect.readField(FOO, 'RATE', 0), '2.25');
  reflect.setField(FOO, 'CH', 0, 'char', 'z');
  assert.equal(reflect.readField(FOO, 'CH', 0), 'z');
  reflect.setField(FOO, 'CS', 0, 'java.lang.CharSequence', 'txt');     // needs a Java String wrapper
  assert.equal(reflect.readField(FOO, 'CS', 0), 'txt');
  reflect.setField(FOO, 'SECRET', 0, 'java.lang.String', 's2');
  assert.equal(reflect.readField(FOO, 'SECRET', 0), 's2');
  reflect.setField(FOO, 'LNG', 0, 'long', '12');
  assert.equal(reflect.readField(FOO, 'LNG', 0), '12');
  assert.throws(() => reflect.setField(FOO, 'RATE', 0, 'float', 'abc'), /not a number/);
  assert.throws(() => reflect.setField(FOO, 'counter', 0, 'int', '1'), /instance field/);
  assert.throws(() => reflect.setField(FOO, 'SECRET', 0, 'java.util.List', 'x'), /cannot set a field/);
  const h = util.retainObj(newInstance(FOO));
  reflect.setField(FOO, 'counter', h, 'int', '7');
  assert.equal(reflect.readField(FOO, 'counter', h), '7');
});

test('reflect: classes of another class loader are found by the loader fallback', () => {
  world();
  assert.throws(() => Java.use('com.ex.Plugin'), /ClassNotFound/);
  const k = reflect.useClass('com.ex.Plugin');
  assert.equal(k.run.overloads.length, 1);
  assert.equal(reflect.members('com.ex.Plugin').methods[0].ov, 0);
});

// ====================================================================== hooks
test('hooks: patch rewrites arguments and return values of every wire kind', () => {
  world();
  const P = (id, member, p, args, ret) => hooks.setPatch({
    id, cls: FOO, member, ov: ov(FOO, member, p), nargs: p.length, enabled: true, args, ret: ret || { k: 'skip' }
  });
  P('p1', 'add', ['int', 'int'], [{ k: 'prim', v: '10' }, { k: 'skip' }]);
  assert.equal(appCall(FOO, 'add', ['int', 'int'], null, 2, 3), 13);
  P('p1', 'add', ['int', 'int'], [{ k: 'skip' }, { k: 'skip' }], { k: 'prim', v: '99' });
  assert.equal(appCall(FOO, 'add', ['int', 'int'], null, 2, 3), 99);
  hooks.delPatch('p1');
  assert.equal(impl(FOO, 'add', ['int', 'int']).implementation, null);
  assert.equal(appCall(FOO, 'add', ['int', 'int'], null, 2, 3), 5);

  P('p2', 'greet', ['java.lang.String'], [{ k: 'str', v: 'bob' }]);
  assert.equal(appCall(FOO, 'greet', ['java.lang.String'], null, 'orig'), 'hi bob');
  P('p3', 'flag', ['boolean'], [{ k: 'prim', v: 'true' }]);
  assert.equal(appCall(FOO, 'flag', ['boolean'], null, false), false);
  P('p4', 'initial', ['char'], [{ k: 'prim', v: 'z' }], { k: 'prim', v: 'q' });
  assert.equal(appCall(FOO, 'initial', ['char'], null, 'a'), 'q');
  P('p5', 'cs', ['java.lang.CharSequence'], [{ k: 'str', v: 'xyz' }]);
  assert.equal(appCall(FOO, 'cs', ['java.lang.CharSequence'], null, { $jstr: 'orig', $h: {} }), 'cs:xyz');
  P('p6', 'bump', [], [], { k: 'prim', v: '1' });                       // ret patch on void is ignored
  appCall(FOO, 'bump', [], newInstance(FOO));
  const other = newInstance(FOO);
  P('p7', 'ident', [FOO], [{ k: 'obj', h: 424242 }]);                   // stale handle: keep the original argument
  assert.equal(appCall(FOO, 'ident', [FOO], null, other), other);
  P('p8', 'add', ['int', 'int'], [{ k: 'prim', v: 'oops' }, { k: 'skip' }]);   // bad number never crashes the app
  assert.equal(appCall(FOO, 'add', ['int', 'int'], null, 2, 3), 5);
  for (const id of ['p2', 'p3', 'p4', 'p5', 'p6', 'p7', 'p8']) hooks.delPatch(id);
  assert.equal(hooks.activeCount(), 0);
});

test('hooks: java hook code, orig(), user bugs never break the app', () => {
  world();
  const p1 = ['java.lang.String'];
  const setH = (code, mode = 'java') => hooks.setHook({
    id: 'h1', cls: FOO, member: 'greet', ov: ov(FOO, 'greet', p1), nargs: 1, enabled: true, mode, code
  });
  const call = () => appCall(FOO, 'greet', p1, null, 'bob');
  setH('return orig();');            assert.equal(call(), 'hi bob');
  setH("a[0] = 'X'; return orig();"); assert.equal(call(), 'hi X');
  setH("return 'forced';");           assert.equal(call(), 'forced');
  setH('return orig() + "!";');       assert.equal(call(), 'hi bob!');
  setH('nope.nothing(); return 1;');  assert.equal(call(), 'hi bob');                 // bug before orig(): run the original
  assert.ok(sentOf('log').some(l => l.ch === 'script' && /hook error/.test(l.text)));
  setH('', 'noop');                   assert.equal(call(), null);

  const cnt = ov(FOO, 'counted', []);
  hooks.setHook({ id: 'h3', cls: FOO, member: 'counted', ov: cnt, nargs: 0, enabled: true, mode: 'java', code: 'var r = orig(); nope(); return r;' });
  assert.equal(appCall(FOO, 'counted', [], null), 1);                                 // bug after orig(): result kept ...
  assert.equal(counts.n, 1);                                                          // ... and orig ran exactly once

  hooks.setHook({ id: 'h2', cls: FOO, member: 'boom', ov: ov(FOO, 'boom', []), nargs: 0, enabled: true, mode: 'java', code: 'return orig();' });
  assert.throws(() => appCall(FOO, 'boom', [], null), /boom/);                        // the app's own exception passes through

  assert.throws(() => setH('return (;'), SyntaxError);                                // compile error: hook ends up off
  assert.equal(call(), 'hi bob');
  hooks.delHook('h1'); hooks.delHook('h2'); hooks.delHook('h3');
  assert.equal(hooks.activeCount(), 0);
});

test('hooks: track logs enter/exit with a clean stack and reports exceptions', () => {
  world();
  model.stack = [
    { c: 'dalvik.system.VMStack', m: 'getThreadStackTrace' }, { c: 'java.lang.Thread', m: 'getStackTrace' },
    { c: FOO, m: 'add' }, { c: 'com.ex.Caller', m: 'go' }, { c: 're.tool.X', m: 'y' }, { c: 'com.ex.Main', m: 'main' }
  ];
  hooks.setTrack({ id: 't1', cls: FOO, member: 'add', ov: ov(FOO, 'add', ['int', 'int']), nargs: 2, on: true });
  assert.equal(appCall(FOO, 'add', ['int', 'int'], null, 2, 3), 5);
  const logs = sentOf('log').filter(l => l.ch === 'track');
  assert.equal(logs.length, 2);
  assert.equal(logs[0].text, '>> com.ex.Foo.add(2, 3)');
  assert.equal(logs[1].text, '<< com.ex.Foo.add(2, 3) = 5');
  assert.equal(logs[0].id, 't1');
  assert.deepEqual(logs[0].stack.map(f => f.c), ['com.ex.Caller', 'com.ex.Main']);
  hooks.setTrack({ id: 't2', cls: FOO, member: 'boom', ov: ov(FOO, 'boom', []), nargs: 0, on: true });
  assert.throws(() => appCall(FOO, 'boom', [], null), /boom/);
  assert.match(sentOf('log').at(-1).text, /^!! .*threw .*boom/);
  hooks.delTrack('t1'); hooks.delTrack('t2');
  assert.equal(hooks.activeCount(), 0);
});

test('hooks: patch + track + record share one implementation, released with the last one', () => {
  world();
  const a = ov(FOO, 'add', ['int', 'int']);
  const o = impl(FOO, 'add', ['int', 'int']);
  hooks.setTrack({ id: 't', cls: FOO, member: 'add', ov: a, nargs: 2, on: true });
  const first = o.implementation;
  assert.ok(first);
  hooks.setRecord(FOO, 'add', a, true);
  hooks.setPatch({ id: 'p', cls: FOO, member: 'add', ov: a, nargs: 2, enabled: true, args: [{ k: 'skip' }, { k: 'skip' }], ret: { k: 'skip' } });
  assert.equal(o.implementation, first);
  assert.equal(appCall(FOO, 'add', ['int', 'int'], null, 1, 2), 3);
  assert.equal(sentOf('log').filter(l => l.ch === 'track').length, 2);
  const rec = sentOf('log').filter(l => l.ch === 'record');
  assert.equal(rec.length, 1);
  assert.equal(rec[0].text, 'com.ex.Foo.add(1, 2) = 3');
  hooks.delTrack('t');
  assert.ok(o.implementation);
  assert.equal(hooks.stopAllRecords(), 1);
  assert.ok(o.implementation);
  hooks.delPatch('p');
  assert.equal(o.implementation, null);
  assert.equal(hooks.activeCount(), 0);
});

// ======================================================================= core
test('core: class search by name (case-insensitive; no arrays, no agent classes)', () => {
  world();
  core.dispatch({ t: 'enum', mode: 0, filter: 'FOO', sub: 0, ctx });
  const r = sentOf('classes').at(-1);
  assert.deepEqual(r.items, ['com.ex.Foo']);
  assert.equal(r.ctx.w, 1);
  assert.equal(r.truncated, false);
  core.dispatch({ t: 'enum', mode: 0, filter: '', sub: 0, ctx });
  const all = sentOf('classes').at(-1).items;
  assert.ok(!all.includes('[B') && !all.some(n => n.startsWith('re.tool.')));
  assert.deepEqual(all, [...all].sort());
});

test('core: method / field search runs in slices and reaches other class loaders', async () => {
  world();
  const search = async m => {
    const n0 = sentOf('classes').length;
    core.dispatch({ t: 'enum', ctx, ...m });
    await until(() => sentOf('classes').length > n0);
    return sentOf('classes').at(-1);
  };
  assert.deepEqual((await search({ mode: 1, sub: 0, filter: 'GREET' })).items, ['com.ex.Foo']);
  assert.deepEqual((await search({ mode: 1, sub: 2, filter: 'charsequence' })).items, ['com.ex.Foo']);
  assert.ok((await search({ mode: 1, sub: 1, filter: 'int' })).items.includes('com.ex.Foo'));
  assert.deepEqual((await search({ mode: 2, sub: 1, filter: 'float' })).items, ['com.ex.Foo']);
  assert.deepEqual((await search({ mode: 2, sub: 0, filter: 'secret' })).items, ['com.ex.Foo']);
  assert.deepEqual((await search({ mode: 1, sub: 0, filter: 'run' })).items, ['com.ex.Plugin']);
  const empty = await search({ mode: 1, sub: 0, filter: '' });
  assert.deepEqual(empty.items, []);
  assert.ok(sentOf('toast').some(t => /enter a filter/.test(t.msg)));
  // cancel before the first slice: partial (empty) result, marked truncated, nothing afterwards
  const n0 = sentOf('classes').length;
  core.dispatch({ t: 'enum', ctx, mode: 1, sub: 0, filter: 'greet' });
  core.dispatch({ t: 'enumCancel' });
  assert.equal(sentOf('classes').length, n0 + 1);
  assert.equal(sentOf('classes').at(-1).truncated, true);
  await flush(60);
  assert.equal(sentOf('classes').length, n0 + 1);
});

test('core: info returns members with overload indices, values and instance state', () => {
  world();
  core.dispatch({ t: 'info', cls: FOO, h: 0, ctx });
  const i = sentOf('info').at(-1);
  assert.equal(i.cls, FOO);
  assert.equal(i.sup, 'java.lang.Object');
  assert.equal(i.fields.find(f => f.n === 'SECRET').v, 'hunter2');
  assert.equal(i.fields.find(f => f.n === 'counter').v, '');           // instance field, no instance yet
  assert.ok(i.methods.every(m => m.ov >= 0));
  const h = util.retainObj(newInstance(FOO, { counter: 3, name: 'q' }));
  core.dispatch({ t: 'info', cls: FOO, h, ctx });
  const j = sentOf('info').at(-1);
  assert.equal(j.fields.find(f => f.n === 'counter').v, '3');
  assert.equal(j.fields.find(f => f.n === 'name').v, 'q');             // via _name: not the method wrapper
  core.dispatch({ t: 'info', cls: 'com.ex.Nope', h: 0, ctx });
  assert.ok(sentOf('info').at(-1).error);
  assert.ok(sentOf('toast').length > 0);
  core.dispatch({ t: 'info', cls: FOO, h: 123456, ctx });
  assert.match(sentOf('info').at(-1).error, /stale/);
});

test('core: inst lists live instances with handles; release invalidates them', () => {
  world();
  newInstance(FOO); newInstance(FOO); newInstance(FOO);
  core.dispatch({ t: 'inst', cls: FOO, ctx });
  const items = sentOf('inst').at(-1).items;
  assert.equal(items.length, 3);
  assert.ok(items.every(i => Number.isInteger(i.h) && /com\.ex\.Foo@/.test(i.s)));
  core.dispatch({ t: 'release', hs: [items[0].h] });
  core.dispatch({ t: 'info', cls: FOO, h: items[0].h, ctx });
  assert.match(sentOf('info').at(-1).error, /stale/);
  core.dispatch({ t: 'info', cls: FOO, h: items[1].h, ctx });
  assert.ok(!sentOf('info').at(-1).error);
});

test('core: call - static, instance, auto instance, argument types, errors', async () => {
  world();
  const call = async m => {
    const n0 = sentOf('callResult').length;
    core.dispatch({ t: 'call', ctx, h: 0, ...m });
    await until(() => sentOf('callResult').length > n0);
    return sentOf('callResult').at(-1);
  };
  const add = ov(FOO, 'add', ['int', 'int']);
  let r = await call({ cls: FOO, name: 'add', ov: add, key: 'k1', args: [{ k: 'prim', v: '2' }, { k: 'prim', v: '3' }] });
  assert.deepEqual([r.ok, r.text, r.key], [true, '5', 'k1']);
  const h = util.retainObj(newInstance(FOO));
  const g2 = ov(FOO, 'greet', ['java.lang.String', 'int']);
  r = await call({ cls: FOO, name: 'greet', ov: g2, key: 'k2', h, args: [{ k: 'str', v: 'bob' }, { k: 'prim', v: '7' }] });
  assert.equal(r.text, 'hi bob7');
  r = await call({ cls: FOO, name: 'greet', ov: g2, key: 'k3', args: [{ k: 'str', v: 'amy' }, { k: 'prim', v: '1' }] });
  assert.equal(r.text, 'hi amy1');                                          // instance found via heap search
  r = await call({ cls: FOO, name: 'cs', ov: ov(FOO, 'cs', ['java.lang.CharSequence']), key: 'k4', args: [{ k: 'str', v: 'abc' }] });
  assert.equal(r.text, 'cs:abc');                                          // CharSequence needs a Java String
  r = await call({ cls: FOO, name: 'initial', ov: ov(FOO, 'initial', ['char']), key: 'k5', args: [{ k: 'prim', v: 'z' }] });
  assert.equal(r.text, 'z');
  r = await call({ cls: FOO, name: 'flag', ov: ov(FOO, 'flag', ['boolean']), key: 'k6', args: [{ k: 'prim', v: 'true' }] });
  assert.equal(r.text, 'false');
  r = await call({ cls: FOO, name: 'bump', ov: ov(FOO, 'bump', []), key: 'k7', h, args: [] });
  assert.equal(r.text, '(void)');
  r = await call({ cls: FOO, name: 'boom', ov: ov(FOO, 'boom', []), key: 'k8', h, args: [] });
  assert.deepEqual([r.ok, /boom/.test(r.text)], [false, true]);
  r = await call({ cls: FOO, name: 'add', ov: add, key: 'k9', args: [{ k: 'prim', v: 'x' }, { k: 'prim', v: '3' }] });
  assert.deepEqual([r.ok, /not an integer/.test(r.text)], [false, true]);   // bad input: error reply, no zero
  r = await call({ cls: 'com.ex.Lonely', name: 'hello', ov: 0, key: 'k10', args: [] });
  assert.deepEqual([r.ok, /no live instance/.test(r.text)], [false, true]);
});

test('core: create - by constructor overload, with defaults, failures answer', async () => {
  world();
  const create = async m => {
    const n0 = sentOf('created').length;
    core.dispatch({ t: 'create', ctx, ...m });
    await until(() => sentOf('created').length > n0);
    return sentOf('created').at(-1);
  };
  const c1 = reflect.members(FOO).ctors.find(c => c.p.length === 1);
  let r = await create({ cls: FOO, sel: c1.ov, defaults: false, args: [{ k: 'str', v: 'zed' }] });
  assert.equal(r.ok, true);
  core.dispatch({ t: 'info', cls: FOO, h: r.h, ctx });
  assert.equal(sentOf('info').at(-1).fields.find(f => f.n === 'name').v, 'zed');
  r = await create({ cls: FOO, sel: -1, defaults: true, args: [] });
  assert.equal(r.ok, true);
  r = await create({ cls: 'com.ex.Abs', sel: -1, defaults: true, args: [] });
  assert.deepEqual([r.ok, /Instantiation/.test(r.error)], [false, true]);
  r = await create({ cls: FOO, sel: -1, defaults: false, args: [] });
  assert.deepEqual([r.ok, /not addressable/.test(r.error)], [false, true]);
});

test('core: field get/set, field patch with lock, field track', async () => {
  world();
  const get = (name, h = 0) => { core.dispatch({ t: 'fieldGet', cls: FOO, name, h, ctx }); return sentOf('fieldVal').at(-1); };
  assert.equal(get('SECRET').val, 'hunter2');
  core.dispatch({ t: 'fieldSet', cls: FOO, name: 'SECRET', h: 0, type: 'java.lang.String', val: 'x1' });
  await flush(20);
  assert.equal(get('SECRET').val, 'x1');
  core.dispatch({ t: 'fieldSet', cls: FOO, name: 'RATE', h: 0, type: 'float', val: 'oops' });
  await flush(20);
  assert.ok(sentOf('toast').some(t => /set RATE/.test(t.msg)));
  assert.equal(get('RATE').val, '1.5');
  assert.equal(get('nope').ok, false);
  assert.match(get('nope').val, /no such field/);
  assert.equal(get('counter').val, '(needs instance)');

  const pid = FOO + '::LNG';
  core.dispatch({ t: 'patch', isField: true, id: pid, cls: FOO, member: 'LNG', type: 'long', value: '77', lock: true, enabled: true });
  await flush(20);
  assert.equal(get('LNG').val, '77');
  reflect.setField(FOO, 'LNG', 0, 'long', '1');
  await flush(1150);                                                       // lock re-applies every second
  assert.equal(get('LNG').val, '77');
  core.dispatch({ t: 'patchDel', id: pid });
  reflect.setField(FOO, 'LNG', 0, 'long', '9');
  await flush(1150);
  assert.equal(get('LNG').val, '9');                                       // lock is gone

  const tid = FOO + '::RATE';
  core.dispatch({ t: 'track', isField: true, id: tid, cls: FOO, member: 'RATE', on: true });
  assert.equal(sentOf('log').filter(l => l.ch === 'track').at(-1).text, FOO + '.RATE = 1.5');
  core.dispatch({ t: 'trackDel', id: tid });
});

test('core: eval is re-runnable, reports results, promises and errors', async () => {
  world();
  core.dispatch({ t: 'eval', code: 'const x = 40; x + 2' });
  core.dispatch({ t: 'eval', code: 'const x = 41; x + 2' });               // same const again must not fail
  const texts = () => sentOf('log').filter(l => l.ch === 'script').map(l => l.text);
  assert.deepEqual(texts().slice(0, 2), ['=> 42', '=> 43']);
  core.dispatch({ t: 'eval', code: 'Promise.resolve(7)' });
  await flush(10);
  assert.equal(texts().at(-1), '=> 7');
  core.dispatch({ t: 'eval', code: 'throw new Error("bad")' });
  assert.match(texts().at(-1), /^ERROR .*bad/);
  core.dispatch({ t: 'eval', code: 'var gvar = 5; globalThis.gg = 1;' });
  assert.equal(globalThis.gg, 1);
});

test('core: unknown commands are ignored; failing requests are answered', () => {
  world();
  core.dispatch({ t: 'does-not-exist' });
  core.dispatch({ t: 'record', on: true, scope: 'x' });
  assert.ok(sentOf('status').some(s => s.k === 'recorder' && s.on === false));
  core.dispatch({ t: 'fieldGet', cls: 'com.ex.Nope', name: 'a', h: 0, ctx });
  assert.equal(sentOf('fieldVal').at(-1).ok, false);
  core.dispatch({ t: 'call', cls: 'com.ex.Nope', name: 'a', ov: 0, key: 'z', args: [], h: 0, ctx });
  assert.equal(sentOf('callResult').at(-1).ok, false);
  core.dispatch({ t: 'inst', cls: 'com.ex.Nope', ctx });
  assert.ok(sentOf('inst').at(-1).error);
});

// ==================================================================== features
test('features: dex dumper validates headers, spans chunk borders, skips device ranges', async () => {
  world();
  const SIZE = 9 * 1024 * 1024;
  const mem = Buffer.alloc(SIZE);
  const put = (off, fileSize, ok = true) => {
    mem.write('dex\n035\0', off, 'latin1');
    mem.writeUInt32LE(fileSize, off + 32);
    mem.writeUInt32LE(ok ? 0x70 : 0x71, off + 36);
    mem.writeUInt32LE(0x12345678, off + 40);
  };
  put(0x1000, 0x200);
  put(0x5000, 0x200, false);                          // wrong header_size: rejected
  put(4 * 1024 * 1024 - 3, 0x300);                    // straddles the first scan chunk
  host.memory = mem;
  host.ranges.push(
    { base: new Ptr(BASE), size: SIZE, file: { path: '/data/app/base.apk' } },
    { base: new Ptr(BASE), size: SIZE, file: { path: '/dev/kgsl-3d0' } });
  features.dumpDex();
  features.dumpDex();
  assert.ok(sentOf('toast').some(t => /already running/.test(t.msg)));
  await until(() => sentOf('status').some(s => s.k === 'dump' && s.on === false), 8000);
  const dex = host.sent.filter(s => s.msg.t === 'dex');
  assert.equal(dex.length, 2);
  assert.deepEqual(dex.map(d => d.msg.size).sort(), [0x200, 0x300]);
  dex.forEach(d => assert.equal(d.data.byteLength, d.msg.size));
  assert.match(dex[0].msg.name, /^classes_[0-9a-f]+\.dex$/);
  assert.match(sentOf('toast').at(-1).msg, /2 dex image/);
});

test('features: recorder honours the scope, skips abstract methods, releases on stop', async () => {
  world();
  assert.throws(() => features.record(true, 'co'), /scope too short/);
  features.record(true, 'com.ex.F');
  await until(() => sentOf('toast').some(t => /recording \d+ methods/.test(t.msg)));
  assert.ok(sentOf('status').some(s => s.k === 'recorder' && s.on === true));
  const o = impl(FOO, 'add', ['int', 'int']);
  assert.ok(o.implementation);
  assert.equal(impl(FOO, 'todo', []).implementation, null);                // abstract: not hooked
  assert.equal(impl('com.ex.Lonely', 'hello', []).implementation, null);   // outside the scope
  appCall(FOO, 'add', ['int', 'int'], null, 1, 2);
  assert.ok(sentOf('log').some(l => l.ch === 'record' && l.text === 'com.ex.Foo.add(1, 2) = 3'));
  features.record(false);
  assert.equal(o.implementation, null);
  assert.equal(hooks.activeCount(), 0);
  assert.ok(sentOf('status').some(s => s.k === 'recorder' && s.on === false));
});

test('features: TLS metadata reads stop at NUL and reject adjacent memory', () => {
  world();
  host.memory = Buffer.alloc(0x3000);
  host.memory.write('wss.speh.ir\0Vazir FD-WOL\0adjacent', 0x1000, 'ascii');
  host.memory.write('TLSv1.2\0HIGH\0FIPS\0unrelated', 0x1100, 'ascii');
  host.memory.write('ECDHE-ECDSA-AES128-GCM-SHA256\0TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256', 0x1200, 'ascii');
  host.memory.write('ABC', 0x1300, 'ascii');
  const symbols = {
    SSL_write: new Ptr(0x7001, 'SSL_write'),
    SSL_get_fd: new Ptr(0x7002, 'SSL_get_fd'),
    SSL_get_servername: new Ptr(0x7003, 'SSL_get_servername'),
    SSL_get_version: new Ptr(0x7004, 'SSL_get_version'),
    SSL_get_current_cipher: new Ptr(0x7005, 'SSL_get_current_cipher'),
    SSL_CIPHER_get_name: new Ptr(0x7006, 'SSL_CIPHER_get_name')
  };
  Object.assign(host.nativeReturn, {
    SSL_get_fd: 55,
    SSL_get_servername: new Ptr(BASE + 0x1000),
    SSL_get_version: new Ptr(BASE + 0x1100),
    SSL_get_current_cipher: new Ptr(BASE + 0x1200),
    SSL_CIPHER_get_name: new Ptr(BASE + 0x1200)
  });
  host.modules.push({ name: 'libssl.so', base: new Ptr(0x6000),
    findExportByName: n => symbols[n] || null, enumerateSymbols: () => [] });
  features.monitor(true);
  const write = host.attached.find(x => x.addr.name === 'SSL_write');
  assert.ok(write);
  const ctx = {};
  write.cb.onEnter.call(ctx, [new Ptr(1), new Ptr(BASE + 0x1300), new Ptr(3)]);
  write.cb.onLeave.call(ctx, new Ptr(3));
  const event = sentOf('log').at(-1);
  assert.match(event.text, /sni=wss\.speh\.ir/);
  assert.match(event.text, /version=TLSv1\.2/);
  assert.match(event.text, /cipher=ECDHE-ECDSA-AES128-GCM-SHA256/);
  assert.doesNotMatch(event.text, /Vazir|HIGH|FIPS|TLS_ECDHE_ECDSA/);
  features.monitor(false);
});

test('features: monitor captures SSL_read/write plaintext as bounded hex+ASCII and detaches', () => {
  world();
  assert.throws(() => features.monitor(true), /nothing to hook/);          // no TLS library, no URL class
  host.memory = Buffer.from('GET /index HTTP/1.1\r\n'.padEnd(64, '\0'));
  const buf = new Ptr(BASE);
  const urlOv = Object.assign(function () { return 'conn'; }, { implementation: null });
  setBuiltin('java.net.URL', { openConnection: { overload: () => urlOv } });
  const syms = { SSL_write: new Ptr(0x7001, 'w'), SSL_read: new Ptr(0x7002, 'r'), SSL_get_fd: new Ptr(0x7003, 'fd') };
  host.modules.push(
    { name: 'libssl.so', base: new Ptr(0x6000), findExportByName: n => syms[n] || null, enumerateSymbols: () => [] },
    { name: 'libc.so', base: new Ptr(0x8000), findExportByName: () => null, enumerateSymbols: () => [] });
  features.monitor(true);
  assert.equal(host.attached.length, 2);
  assert.ok(urlOv.implementation);
  const [wr, rd] = host.attached;
  wr.cb.onEnter([new Ptr(1), buf, { toInt32: () => 19 }]);
  wr.cb.onLeave({ toInt32: () => 19 });
  let l = sentOf('log').at(-1);
  assert.equal(l.ch, 'monitor');
  assert.match(l.text, /^TLS write SSL_write fd=0 len=19 captured=19/);
  assert.match(l.preview, /47 45 54 20 2f 69 6e 64 65 78/); // exact hex bytes
  assert.match(l.preview, /GET \/index/);                               // printable ASCII column
  const call = {};
  rd.cb.onEnter.call(call, [new Ptr(1), buf, {}]);
  rd.cb.onLeave.call(call, { toInt32: () => 10 });
  assert.match(sentOf('log').at(-1).text, /^TLS read SSL_read fd=0 len=10/);
  const last = sentOf('log').at(-1).preview;
  rd.cb.onLeave.call(call, { toInt32: () => -1 });                         // failed read is diagnosed, never presented as payload
  assert.notEqual(sentOf('log').at(-1).preview, last);
  assert.match(sentOf('log').at(-1).preview, /No application plaintext bytes were transferred/);
  assert.equal(urlOv.implementation.call({ toString: () => 'http://x' }), 'conn');
  assert.equal(sentOf('log').at(-1).text, 'URL.openConnection http://x');
  features.monitor(true);
  assert.ok(sentOf('toast').some(t => /already running/.test(t.msg)));
  features.monitor(false);
  assert.ok(host.attached.every(x => x.detached));
  assert.equal(urlOv.implementation, null);
  features.monitor(false);
  assert.ok(sentOf('status').some(s => s.k === 'monitor' && s.on === false));
});

test('features: monitor supports SSL_read_ex / SSL_write_ex byte counts', () => {
  world();
  host.memory = Buffer.alloc(0x3000);
  host.memory.write('POST /submit', 0x1000, 'ascii');
  host.memory.writeUInt32LE(10, 0x2000);
  const symbols = {
    SSL_write_ex: new Ptr(0x7101, 'write_ex'),
    SSL_read_ex: new Ptr(0x7102, 'read_ex'),
    SSL_get_fd: new Ptr(0x7103, 'fd')
  };
  host.modules.push({ name: 'libssl.so', base: new Ptr(0x6100),
    findExportByName: n => symbols[n] || null, enumerateSymbols: () => [] });
  features.monitor(true);
  assert.equal(host.attached.length, 2);
  const write = host.attached.find(x => x.addr.name === 'write_ex');
  const read = host.attached.find(x => x.addr.name === 'read_ex');
  write.cb.onEnter([new Ptr(7), new Ptr(BASE + 0x1000), new Ptr(13), new Ptr(BASE + 0x2000)]);
  write.cb.onLeave(new Ptr(1));
  let e = sentOf('log').at(-1);
  assert.match(e.text, /TLS write SSL_write_ex .*len=10 captured=10/);
  assert.match(e.preview, /50 4f 53 54 20 2f 73 75 62 6d/);

  host.memory.write('OK!', 0x1100, 'ascii');
  host.memory.writeUInt32LE(3, 0x2010);
  read.cb.onEnter([new Ptr(7), new Ptr(BASE + 0x1100), new Ptr(128), new Ptr(BASE + 0x2010)]);
  read.cb.onLeave(new Ptr(1));
  e = sentOf('log').at(-1);
  assert.match(e.text, /TLS read SSL_read_ex .*len=3 captured=3/);
  assert.match(e.preview, /4f 4b 21/);
  features.monitor(false);
  assert.ok(host.attached.every(x => x.detached));
});

test('features: Conscrypt fallback captures direct-buffer and heap ByteBuffer paths by return count', () => {
  world();
  host.memory = Buffer.alloc(0x3000);
  host.memory.write('DIRECT!!', 0x1000, 'ascii');
  const nativeOverload = (types, original) => {
    let implementation = null;
    return {
      argumentTypes: types.map(className => ({ className })),
      get implementation() { return implementation; },
      set implementation(fn) { implementation = fn; },
      call(self, ...args) { return original.apply(self, args); }
    };
  };
  const directWrite = nativeOverload(
    ['long', 'org.conscrypt.NativeSsl', 'long', 'int', 'org.conscrypt.SSLHandshakeCallbacks'],
    (ssl, holder, address, length, callbacks) => 5);
  const heapRead = nativeOverload(
    ['long', '[B', 'int', 'int', 'org.conscrypt.SSLHandshakeCallbacks'],
    (ssl, bytes, offset, length, callbacks) => { bytes[offset] = 0x4f; bytes[offset + 1] = 0x4b; bytes[offset + 2] = 0x21; return 3; });
  const taskRun = nativeOverload([], () => {
    model.backtrace = [
      { className: 'com.android.org.conscrypt.NativeCrypto', methodName: 'ENGINE_SSL_write_direct', origin: '/system/framework/conscrypt.jar' },
      { className: 'okhttp3.internal.http2.Http2Writer', methodName: 'data', origin: '/data/app/com.example.game/base.apk' },
      { className: 'java.util.concurrent.ThreadPoolExecutor', methodName: 'runWorker', origin: '/system/framework/core-oj.jar' }
    ];
    directWrite.implementation.call({}, '8738', {}, String(BASE + 0x1000), 8, {});
    model.backtrace = [
      { className: 'com.android.org.conscrypt.NativeCrypto', methodName: 'ENGINE_SSL_read_heap', origin: '/system/framework/conscrypt.jar' },
      { className: 'okio.RealBufferedSource', methodName: 'read', origin: '/data/app/com.example.game/base.apk' },
      { className: 'java.util.concurrent.ThreadPoolExecutor', methodName: 'runWorker', origin: '/system/framework/core-oj.jar' }
    ];
    heapRead.implementation.call({}, '8738', new Array(8).fill(0), 0, 8, {});
  });
  const task = {
    $className: 'com.example.NetworkTask',
    getClass() { return { getName: () => 'com.example.NetworkTask' }; },
    run() { return taskRun.implementation ? taskRun.implementation.call(this) : taskRun.call(this); }
  };
  const execute = nativeOverload(['java.lang.Runnable'], runnable => runnable.run());
  setBuiltin('com.example.NetworkTask', { run: { overloads: [taskRun] } });
  setBuiltin('java.util.concurrent.ThreadPoolExecutor', {
    execute: { overload: () => execute, overloads: [execute] }
  });
  const NativeCrypto = {
    ENGINE_SSL_write_direct: { overloads: [directWrite] },
    ENGINE_SSL_read_heap: { overloads: [heapRead] }
  };
  setBuiltin('com.android.org.conscrypt.NativeCrypto', NativeCrypto);
  const urlOv = Object.assign(function () { return 'conn'; }, { implementation: null });
  setBuiltin('java.net.URL', { openConnection: { overload: () => urlOv } });
  features.monitor(true);
  assert.ok(directWrite.implementation);
  assert.ok(heapRead.implementation);

  model.stack = [
    { c: 'java.lang.Thread', m: 'getStackTrace', s: 'java.lang.Thread.getStackTrace(Thread.java:1)' },
    { c: 'dalvik.system.VMStack', m: 'getThreadStackTrace', s: 'dalvik.system.VMStack.getThreadStackTrace(VMStack.java:1)' },
    { c: 'com.android.org.conscrypt.NativeCrypto', m: 'ENGINE_SSL_write_direct', s: 'com.android.org.conscrypt.NativeCrypto.ENGINE_SSL_write_direct(NativeCrypto.java:1)' },
    { c: 'com.example.ProfileApi', m: 'loadProfile', s: 'com.example.ProfileApi.loadProfile(ProfileApi.java:42)' }
  ];
  directWrite.implementation.call({}, '8738', {}, String(BASE + 0x1000), 8, {});
  let e = sentOf('log').filter(x => x.ch === 'monitor' && /ENGINE_SSL_write_direct/.test(x.text)).at(-1);
  assert.match(e.text, /len=5 captured=5/);
  assert.match(e.preview, /44 49 52 45 43/); // DIRECT
  assert.equal(e.stack[0].s, 'TLS write com.android.org.conscrypt.NativeCrypto.ENGINE_SSL_write_direct');
  assert.equal(e.stack.filter(f => f.role === 'boundary').length, 1);
  assert.ok(!e.stack.some(f => f.c === 'java.lang.Thread' || f.c === 'dalvik.system.VMStack'));
  assert.ok(!e.stack.some(f => f.c === 'com.android.org.conscrypt.NativeCrypto' && f.role !== 'boundary'));
  const legacyCandidate = e.stack.find(f => f.c === 'com.example.ProfileApi');
  assert.equal(legacyCandidate.role, 'application-candidate');
  assert.equal(legacyCandidate.confidence, 'low');
  assert.ok(e.stack.some(f => f.s === 'com.example.ProfileApi.loadProfile(ProfileApi.java:42)'));

  const bytes = new Array(16).fill(0);
  model.backtrace = [
    { className: 'java.lang.Thread', methodName: 'getStackTrace', origin: '/system/framework/core-oj.jar', fileName: 'Thread.java', lineNumber: 100 },
    { className: 'com.android.org.conscrypt.NativeCrypto', methodName: 'ENGINE_SSL_write_direct', origin: '/system/framework/conscrypt.jar', fileName: 'NativeCrypto.java', lineNumber: 120 },
    { className: 'okio.RealBufferedSink', methodName: 'write', origin: '/data/app/com.example.game/base.apk', fileName: 'RealBufferedSink.kt', lineNumber: 88 },
    { className: 'f7.e', methodName: 'v', origin: '/data/app/com.example.game/base.apk', fileName: 'SourceFile', lineNumber: -1 },
    { className: 'a0.t0', methodName: 'sendMessage', origin: '/data/app/com.example.game/base.apk', fileName: 'SourceFile', lineNumber: -1, signature: 'La0/t0;,sendMessage,([B)V' },
    { className: 'java.util.concurrent.ThreadPoolExecutor', methodName: 'runWorker', origin: '/system/framework/core-oj.jar', fileName: 'ThreadPoolExecutor.java', lineNumber: 1128 }
  ];
  directWrite.implementation.call({}, '8738', {}, String(BASE + 0x1000), 8, {});
  e = sentOf('log').filter(x => x.ch === 'monitor' && /ENGINE_SSL_write_direct/.test(x.text)).at(-1);
  assert.ok(!e.stack.some(f => f.c === 'java.lang.Thread'));
  assert.equal(e.stack.filter(f => f.role === 'boundary' && f.c === 'com.android.org.conscrypt.NativeCrypto').length, 1, 'one normalized TLS boundary, no duplicate physical NativeCrypto frame');
  assert.ok(!e.stack.some(f => f.c === 'dalvik.system.VMStack'));
  assert.equal(e.stack.find(f => f.c === 'okio.RealBufferedSink').role, 'dependency');
  assert.equal(e.stack.find(f => f.c === 'f7.e').role, 'application');
  const sendPrimary = e.stack.find(f => f.primary);
  assert.equal(sendPrimary.c, 'a0.t0');
  assert.equal(sendPrimary.m, 'sendMessage');
  assert.equal(sendPrimary.confidence, 'medium');
  assert.match(sendPrimary.o, /base.apk/);
  assert.match(sendPrimary.signature, /sendMessage/);
  assert.equal(sendPrimary.source, 'frida-java-backtrace');

  // If the send happens on an executor worker and the business method was
  // already returned, the TLS stack cannot invent that earlier caller.
  model.backtrace = [
    { className: 'com.android.org.conscrypt.NativeCrypto', methodName: 'ENGINE_SSL_write_direct', origin: '/system/framework/conscrypt.jar' },
    { className: 'f7.e', methodName: 'v', origin: '/data/app/com.example.game/base.apk', fileName: 'SourceFile', lineNumber: -1 },
    { className: 'java.util.concurrent.ThreadPoolExecutor', methodName: 'runWorker', origin: '/system/framework/core-oj.jar' }
  ];
  directWrite.implementation.call({}, '8738', {}, String(BASE + 0x1000), 8, {});
  e = sentOf('log').filter(x => x.ch === 'monitor' && /ENGINE_SSL_write_direct/.test(x.text)).at(-1);
  const asyncPrimary = e.stack.find(f => f.primary);
  assert.equal(asyncPrimary.c, 'f7.e');
  assert.match(asyncPrimary.reason, /earlier enqueue\/request-construction method is not necessarily on this stack/);

  model.backtrace = [
    { className: 'com.android.org.conscrypt.NativeCrypto', methodName: 'ENGINE_SSL_read_heap', origin: '/system/framework/conscrypt.jar' },
    { className: 'okio.RealBufferedSource', methodName: 'read', origin: '/data/app/com.example.game/base.apk', fileName: 'RealBufferedSource.kt', lineNumber: 90 },
    { className: 'f7.e', methodName: 'v', origin: '/data/app/com.example.game/base.apk', fileName: 'SourceFile', lineNumber: -1 },
    { className: 'a0.t0', methodName: 'onResponse', origin: '/data/app/com.example.game/base.apk', fileName: 'SourceFile', lineNumber: -1, signature: 'La0/t0;,onResponse,(Lokhttp3/Call;Lokhttp3/Response;)V' },
    { className: 'java.util.concurrent.ThreadPoolExecutor', methodName: 'runWorker', origin: '/system/framework/core-oj.jar' }
  ];
  heapRead.implementation.call({}, '8738', bytes, 2, 8, {});
  e = sentOf('log').filter(x => x.ch === 'monitor' && /ENGINE_SSL_read_heap/.test(x.text)).at(-1);
  assert.match(e.text, /len=3 captured=3/);
  assert.match(e.preview, /4f 4b 21/);
  const receivePrimary = e.stack.find(f => f.primary);
  assert.equal(receivePrimary.c, 'a0.t0');
  assert.equal(receivePrimary.m, 'onResponse');
  assert.match(receivePrimary.reason, /callback/);

  // Correlate an asynchronous send to the app-Dex method that submitted the
  // exact Runnable. The later TLS worker stack contains only transport/library
  // frames; timestamps alone are not used to manufacture an origin.
  model.backtrace = [
    { className: 'java.util.concurrent.ThreadPoolExecutor', methodName: 'execute', origin: '/system/framework/core-oj.jar' },
    { className: 'a0.t0', methodName: 'sendMessage', origin: '/data/app/com.example.game/base.apk', fileName: 'SourceFile', lineNumber: -1,
      signature: 'La0/t0;,sendMessage,([B)V' },
    { className: 'android.view.View', methodName: 'performClick', origin: '/system/framework/framework.jar' }
  ];
  const executeImplementation = execute.implementation;
  assert.equal(typeof executeImplementation, 'function');
  executeImplementation.call({}, task);
  e = sentOf('log').filter(x => x.ch === 'monitor' && /ENGINE_SSL_write_direct/.test(x.text)).at(-1);
  const logicalOrigin = e.stack.find(f => f.role === 'application-origin' && f.primary);
  assert.ok(logicalOrigin);
  assert.equal(logicalOrigin.c, 'a0.t0');
  assert.equal(logicalOrigin.m, 'sendMessage');
  assert.equal(logicalOrigin.confidence, 'medium');
  assert.equal(logicalOrigin.source, 'executor-runnable-correlation');
  assert.match(logicalOrigin.reason, /exact Runnable/);
  assert.ok(e.stack.some(f => f.c === 'okhttp3.internal.http2.Http2Writer' && f.role === 'dependency'));
  const asyncRead = sentOf('log').filter(x => x.ch === 'monitor' && /ENGINE_SSL_read_heap/.test(x.text)).at(-1);
  assert.ok(asyncRead);
  const relatedRequestOrigin = asyncRead.stack.find(f => f.role === 'application-origin');
  assert.ok(relatedRequestOrigin);
  assert.equal(relatedRequestOrigin.primary, false, 'a request submitter is not mislabeled as the receive callback');
  assert.equal(asyncRead.stack.some(f => f.primary), false);
  features.monitor(false);
  assert.equal(directWrite.implementation, null);
  assert.equal(heapRead.implementation, null);
  assert.equal(execute.implementation, null, 'executor hook is restored on Stop');
  assert.equal(taskRun.implementation, null, 'Runnable hook is restored on Stop');
});

test('features: Conscrypt Java and native TLS boundaries deduplicate by thread and session', () => {
  world();
  host.memory = Buffer.alloc(0x3000);
  host.memory.write('HELLO', 0x1000, 'ascii');
  const symbols = { SSL_write: new Ptr(0x7141, 'SSL_write'), SSL_get_fd: new Ptr(0x7142, 'SSL_get_fd'), SSL_get_error: new Ptr(0x7143, 'SSL_get_error') };
  host.nativeReturn.SSL_get_fd = 63;
  host.nativeReturn.SSL_get_error = 2;
  let nativeWriteResult = 5;
  host.modules.push({ name: 'libssl.so', base: new Ptr(0x6140),
    findExportByName: n => symbols[n] || null, enumerateSymbols: () => [] });
  const nativeOverload = (types, original) => {
    let implementation = null;
    return {
      argumentTypes: types.map(className => ({ className })),
      get implementation() { return implementation; },
      set implementation(fn) { implementation = fn; },
      call(self, ...args) { return original.apply(self, args); }
    };
  };
  const directWrite = nativeOverload(
    ['long', 'org.conscrypt.NativeSsl', 'long', 'int', 'org.conscrypt.SSLHandshakeCallbacks'],
    (ssl, holder, address, length) => {
      const h = host.attached.find(x => x.addr.name === 'SSL_write');
      const ctx = {};
      h.cb.onEnter.call(ctx, [new Ptr(0x2222), new Ptr(BASE + 0x1000), new Ptr(5)]);
      h.cb.onLeave.call(ctx, new Ptr(nativeWriteResult));
      return nativeWriteResult;
    });
  setBuiltin('com.android.org.conscrypt.NativeCrypto', {
    ENGINE_SSL_write_direct: { overloads: [directWrite] }
  });
  features.monitor(true);
  assert.ok(directWrite.implementation, 'Conscrypt hook stays active beside native hooks');
  directWrite.implementation.call({}, '8738', {}, String(BASE + 0x1000), 5, {});
  const events = sentOf('log').filter(x => x.ch === 'monitor' && /TLS write/.test(x.text));
  assert.equal(events.length, 1);
  assert.match(events[0].text, /transport=OpenSSL-compatible/);
  assert.match(events[0].text, /module=libssl\.so/);
  assert.match(events[0].text, /fd=63/);
  assert.match(events[0].preview, /48 45 4c 4c 4f/);
  nativeWriteResult = -1;
  directWrite.implementation.call({}, '8738', {}, String(BASE + 0x1000), 5, {});
  const failedEvents = sentOf('log').filter(x => x.ch === 'monitor' && /TLS write/.test(x.text));
  assert.equal(failedEvents.length, 2);
  assert.match(failedEvents[1].text, /ssl_error=2:WANT_READ/);
  assert.match(failedEvents[1].preview, /SSL_get_error=2 \(WANT_READ\)/);
  features.monitor(false);
  assert.equal(directWrite.implementation, null);
  assert.ok(host.attached.every(x => x.detached));
});

test('features: TLS events feed the incremental HTTP/2 decoder through the existing Monitor event path', async () => {
  world();
  host.memory = Buffer.alloc(0x6000);
  host.memory.set(Buffer.from('00001601050000004d82048a62bb0f29a82b0848d28fc987c8c7c6c5c4c1c0', 'hex'), 0x1000);
  const symbols = { SSL_write: new Ptr(0x7130, 'SSL_write') };
  host.modules.push({ name: 'libssl.so', base: new Ptr(0x6130),
    findExportByName: n => symbols[n] || null, enumerateSymbols: () => [] });
  features.monitor(true);
  const write = host.attached.find(x => x.addr.name === 'SSL_write');
  assert.ok(write);
  const ctx = {};
  write.cb.onEnter.call(ctx, [new Ptr(0x777), new Ptr(BASE + 0x1000), new Ptr(31)]);
  write.cb.onLeave.call(ctx, new Ptr(31));
  await flush(30);
  const logs = sentOf('log').filter(x => x.ch === 'monitor');
  assert.ok(logs.some(x => /TLS write SSL_write/.test(x.text)));
  assert.ok(logs.some(x => /HTTP\/2 REQUEST HEADERS stream=77 GET \/profile\/stats hpack=partial/.test(x.text)));
  const network = sentOf('log').filter(x => x.ch === 'network');
  assert.equal(network.length, 1);
  assert.equal(network[0].direction, 'send');
  assert.match(network[0].text, /SEND] HTTP\/2.*GET \/profile\/stats/);
  features.monitor(false);
  assert.ok(host.attached.every(x => x.detached));
});

test('features: TLS capture is capped at 64 KiB, hex preview at 4 KiB, and rate-limited to 96 events per second', () => {
  world();
  host.memory = Buffer.alloc(0x6000, 0x41);
  const symbols = { SSL_write: new Ptr(0x7131, 'SSL_write') };
  host.modules.push({ name: 'libssl.so', base: new Ptr(0x6130),
    findExportByName: n => symbols[n] || null, enumerateSymbols: () => [] });
  features.monitor(true);
  const write = host.attached.find(x => x.addr.name === 'SSL_write');
  assert.ok(write);
  for (let i = 0; i < 100; i++) {
    const ctx = {};
    write.cb.onEnter.call(ctx, [new Ptr(0x777), new Ptr(BASE + 0x1000), new Ptr(8192)]);
    write.cb.onLeave.call(ctx, new Ptr(8192));
  }
  const events = sentOf('log').filter(x => x.ch === 'monitor' && /^TLS write/.test(x.text));
  assert.equal(events.length, 96);
  assert.match(events[0].text, /len=8192 captured=8192/);
  assert.match(events[0].preview, /captured=8192\/8192 displayed=4096 \(hex preview capped\)/);
  assert.match(events[0].preview, /0000  41 41 41 41/);
  features.monitor(false);
  assert.ok(host.attached.every(x => x.detached));
});

test('features: monitor reports TLS errors and deduplicates nested native wrappers', () => {
  world();
  host.memory = Buffer.alloc(0x4000);
  host.memory.write('DATA1234', 0x1000, 'ascii');
  host.nativeReturn.SSL_get_error = 2; // SSL_ERROR_WANT_READ
  const symbols = {
    SSL_write: new Ptr(0x7151, 'SSL_write'),
    SSL_write_ex: new Ptr(0x7152, 'SSL_write_ex'),
    SSL_read: new Ptr(0x7153, 'SSL_read'),
    SSL_get_error: new Ptr(0x7154, 'SSL_get_error')
  };
  host.modules.push({ name: 'libssl.so', base: new Ptr(0x6150),
    findExportByName: n => symbols[n] || null, enumerateSymbols: () => [] });
  features.monitor(true);
  const write = host.attached.find(x => x.addr.name === 'SSL_write');
  const writeEx = host.attached.find(x => x.addr.name === 'SSL_write_ex');
  const read = host.attached.find(x => x.addr.name === 'SSL_read');

  const outer = {};
  const inner = {};
  write.cb.onEnter.call(outer, [new Ptr(9), new Ptr(BASE + 0x1000), new Ptr(8)]);
  writeEx.cb.onEnter.call(inner, [new Ptr(9), new Ptr(BASE + 0x1000), new Ptr(8), new Ptr(BASE + 0x2000)]);
  host.memory.writeUInt32LE(8, 0x2000);
  writeEx.cb.onLeave.call(inner, new Ptr(1));
  write.cb.onLeave.call(outer, new Ptr(8));
  assert.equal(sentOf('log').filter(x => x.ch === 'monitor' && /TLS write/.test(x.text)).length, 1);

  const readCall = {};
  read.cb.onEnter.call(readCall, [new Ptr(9), new Ptr(BASE + 0x1100), new Ptr(32)]);
  read.cb.onLeave.call(readCall, { toInt32: () => -1 });
  const failure = sentOf('log').at(-1);
  assert.match(failure.text, /result=-1 ssl_error=2:WANT_READ/);
  assert.match(failure.preview, /SSL_get_error=2 \(WANT_READ\)/);
  assert.ok(host.nativeCalls.some(x => x[0] === 'SSL_get_error' && x[2] === -1));
  features.monitor(false);
});

test('features: monitor observes TLS libraries loaded after Start', async () => {
  world();
  const urlOv = Object.assign(function () { return 'conn'; }, { implementation: null });
  setBuiltin('java.net.URL', { openConnection: { overload: () => urlOv } });
  features.monitor(true); // no native module is present yet, URL hook keeps monitor active
  const syms = { SSL_write: new Ptr(0x7201, 'late_write'), SSL_read: new Ptr(0x7202, 'late_read') };
  const mod = { name: 'libcustomssl.so', base: new Ptr(0x6200),
    findExportByName: n => syms[n] || null, enumerateSymbols: () => [] };
  host.modules.push(mod);
  host.moduleObserver.onAdded(mod);
  await flush(20);
  assert.equal(host.attached.length, 2);
  assert.equal(sentOf('toast').some(t => /no supported TLS API exposed yet/.test(t.msg)), true);
  host.modules.splice(host.modules.indexOf(mod), 1);
  host.moduleObserver.onRemoved(mod);
  await flush(20);
  assert.ok(host.attached.every(x => x.detached));
  features.monitor(false);
});

test('features: monitor supports wolfSSL, GnuTLS and mbedTLS API boundaries', () => {
  world();
  host.memory = Buffer.alloc(0x5000);
  host.memory.write('WOLF!!', 0x1000, 'ascii');
  host.memory.write('GNUTLS', 0x1100, 'ascii');
  host.memory.write('MBED!!', 0x1200, 'ascii');
  const symbols = {
    wolfSSL_write: new Ptr(0x7301, 'wolfSSL_write'),
    wolfSSL_read: new Ptr(0x7302, 'wolfSSL_read'),
    wolfSSL_get_fd: new Ptr(0x7303, 'wolfSSL_get_fd'),
    wolfSSL_get_error: new Ptr(0x7304, 'wolfSSL_get_error'),
    gnutls_record_send: new Ptr(0x7311, 'gnutls_record_send'),
    gnutls_record_recv: new Ptr(0x7312, 'gnutls_record_recv'),
    gnutls_transport_get_int: new Ptr(0x7313, 'gnutls_transport_get_int'),
    gnutls_strerror: new Ptr(0x7314, 'gnutls_strerror'),
    mbedtls_ssl_write: new Ptr(0x7321, 'mbedtls_ssl_write'),
    mbedtls_ssl_read: new Ptr(0x7322, 'mbedtls_ssl_read')
  };
  host.modules.push({ name: 'libtransport.so', base: new Ptr(0x6300),
    findExportByName: n => symbols[n] || null, enumerateSymbols: () => [] });
  features.monitor(true);
  assert.equal(host.attached.length, 6);

  const call = (name, args, result) => {
    const h = host.attached.find(x => x.addr.name === name);
    assert.ok(h, 'missing hook ' + name);
    const ctx = {};
    h.cb.onEnter.call(ctx, args);
    h.cb.onLeave.call(ctx, new Ptr(result));
  };
  call('wolfSSL_write', [new Ptr(1), new Ptr(BASE + 0x1000), new Ptr(6)], 6);
  call('gnutls_record_send', [new Ptr(2), new Ptr(BASE + 0x1100), new Ptr(6)], 6);
  call('mbedtls_ssl_write', [new Ptr(3), new Ptr(BASE + 0x1200), new Ptr(6)], 6);
  let events = sentOf('log').filter(x => x.ch === 'monitor' && /^TLS write/.test(x.text));
  assert.equal(events.length, 3);
  assert.ok(events.some(x => /transport=wolfSSL/.test(x.text) && /57 4f 4c 46/.test(x.preview)));
  assert.ok(events.some(x => /transport=GnuTLS/.test(x.text) && /47 4e 55 54/.test(x.preview)));
  assert.ok(events.some(x => /transport=mbedTLS/.test(x.text) && /4d 42 45 44/.test(x.preview)));

  call('wolfSSL_read', [new Ptr(1), new Ptr(BASE + 0x1300), new Ptr(32)], 4);
  call('gnutls_record_recv', [new Ptr(2), new Ptr(BASE + 0x1400), new Ptr(32)], 4);
  call('mbedtls_ssl_read', [new Ptr(3), new Ptr(BASE + 0x1500), new Ptr(32)], 4);
  events = sentOf('log').filter(x => x.ch === 'monitor' && /^TLS read/.test(x.text));
  assert.equal(events.length, 3);
  assert.ok(events.some(x => /transport=wolfSSL/.test(x.text)));
  assert.ok(events.some(x => /transport=GnuTLS/.test(x.text)));
  assert.ok(events.some(x => /transport=mbedTLS/.test(x.text)));

  host.nativeReturn.wolfSSL_get_error = 3;
  host.memory.write('abort-text\0', 0x3000, 'ascii');
  host.nativeReturn.gnutls_strerror = new Ptr(BASE + 0x3000, 'gnutls_error_text');
  call('wolfSSL_read', [new Ptr(1), new Ptr(BASE + 0x1600), new Ptr(32)], -1);
  let failure = sentOf('log').at(-1);
  assert.match(failure.text, /transport=wolfSSL .*library_error=3/);
  call('gnutls_record_recv', [new Ptr(2), new Ptr(BASE + 0x1700), new Ptr(32)], -12);
  failure = sentOf('log').at(-1);
  assert.match(failure.text, /transport=GnuTLS .*result=-12/);
  assert.match(failure.text, /error=abort-text/);
  call('gnutls_record_recv', [new Ptr(2), new Ptr(BASE + 0x1750), new Ptr(32)], 0);
  failure = sentOf('log').at(-1);
  assert.match(failure.text, /transport=GnuTLS .*result=0 .*error=EOF/);
  call('mbedtls_ssl_read', [new Ptr(3), new Ptr(BASE + 0x1800), new Ptr(32)], -0x6900);
  failure = sentOf('log').at(-1);
  assert.match(failure.text, /transport=mbedTLS .*result=-26880 .*error=WANT_READ/);
  call('mbedtls_ssl_read', [new Ptr(3), new Ptr(BASE + 0x1850), new Ptr(32)], 0);
  failure = sentOf('log').at(-1);
  assert.match(failure.text, /transport=mbedTLS .*result=0 .*error=UNCLEAN_EOF/);

  features.monitor(false);
  assert.ok(host.attached.every(x => x.detached));
});

test('features: publishFile streams into MediaStore; crash handler is installed once', () => {
  world();
  const tmp = path.join(os.tmpdir(), 'dextool-test-' + process.pid + '.bin');
  fs.writeFileSync(tmp, Buffer.alloc(40000, 7));
  const out = { sizes: [], write(b, off, n) { this.sizes.push(n); }, close() { this.closed = true; } };
  const deletes = [];
  const fakeCtx = {
    getContentResolver: () => ({
      insert: (uri, cv) => { model.inserted.push(cv.values); return 'u1'; },
      delete: (uri, where, args) => { deletes.push({ where, name: String(args[0]) }); return 1; },
      openOutputStream: () => out
    })
  };
  features.init(fakeCtx, '/tmp/tooldir', true);
  assert.ok(model.uncaughtHandler);
  const handler = model.uncaughtHandler;
  features.publishFile(tmp, 'x.dex', 'application/octet-stream');
  assert.equal(model.inserted[0]._display_name, 'x.dex');
  assert.equal(deletes[0].where, '_display_name=?');
  assert.equal(deletes[0].name, 'x.dex');
  features.publishFile(tmp, 'x.dex', 'application/octet-stream');   // re-publish: replaces, not duplicates
  assert.equal(deletes.length, 2);
  assert.equal(model.inserted.length, 2);
  assert.equal(model.inserted[0].mime_type, 'application/octet-stream');
  assert.equal(out.sizes.reduce((a, b) => a + b, 0), 80000);
  assert.ok(out.closed);
  features.setPublish(false);
  features.publishFile(tmp, 'y', 't');
  assert.equal(model.inserted.length, 2);
  features.init(fakeCtx, '/tmp/tooldir', true);                            // second init must not chain another handler
  assert.equal(model.uncaughtHandler, handler);
  handler.uncaughtException({ getName: () => 'main' }, new Error('x'));    // never throws out of the handler
  fs.unlinkSync(tmp);
});

test('features: copyText reaches the clipboard on the main thread', async () => {
  world();
  features.init({ getSystemService: () => ({ setPrimaryClip: c => { model.clipboard = c; } }) }, '/tmp/tooldir', true);
  features.copyText('hello');
  await until(() => model.clipboard !== null);
  assert.equal(model.clipboard.text, 'hello');
  assert.equal(sentOf('toast').at(-1).msg, 'copied');
});

// ===================================================================== overlay
test('overlay: surface generations, touch pass-through and IME text diffing', async () => {
  world();
  model.universal = true;
  setBuiltin('android.app.ActivityThread', { currentActivityThread() { throw new Error('hidden api'); } });
  const calls = [];
  const mkDecor = id => ({
    id, equals(o) { return o === this; }, requestLayout() {}, invalidate() {},
    addView() { calls.push(['addView', id]); }, removeView() { calls.push(['removeView', id]); }
  });
  const mkActivity = decor => ({
    getWindow: () => ({ getDecorView: () => decor, setSoftInputMode() {} }),
    getResources: () => ({ getDisplayMetrics: () => ({ density: { value: 2 } }) })
  });
  let proxyText = '';
  const imm = { shown: 0, hidden: 0, showSoftInput() { this.shown++; }, hideSoftInputFromWindow() { this.hidden++; } };
  const proxy = new Proxy({
    getContext: () => ({ getSystemService: () => imm }),
    getText: () => ({ length: () => proxyText.length, clear() { proxyText = ''; } }),
    getWindowToken: () => ({})
  }, { get: (t, p) => (p in t ? t[p] : () => undefined) });
  setBuiltin('android.widget.EditText', { $new: () => proxy });

  const app = { registerActivityLifecycleCallbacks(cb) { app.cb = cb; } };
  overlay.start(app);
  const LC = model.registered.find(s => s.name.startsWith('re.tool.LC'));
  assert.ok(LC);
  const regs = prefix => model.registered.filter(s => s.name.startsWith(prefix));
  const nat = name => host.nativeCalls.filter(c => c[0] === name);

  const d1 = mkDecor(1), a1 = mkActivity(d1);
  LC.methods.onActivityResumed(a1);
  await until(() => regs('re.tool.CB').length === 1);
  const holder = id => ({ getSurfaceFrame: () => ({ width: () => 1080, height: () => 2000 }), getSurface: () => ({ $h: 'SURF' + id }) });
  regs('re.tool.CB')[0].methods.surfaceCreated(holder(1));
  assert.deepEqual(nat('tool_surface_from_java')[0], ['tool_surface_from_java', 'SURF1', 1080, 2000, 2, 1]);
  regs('re.tool.CB')[0].methods.surfaceChanged(holder(1), 0, 1080, 1900);
  assert.deepEqual(nat('tool_surface_resize')[0], ['tool_surface_resize', 1080, 1900, 1]);

  LC.methods.onActivityResumed(a1);                       // same decor: nothing new
  await flush(30);
  assert.equal(regs('re.tool.CB').length, 1);

  const d2 = mkDecor(2), a2 = mkActivity(d2);
  LC.methods.onActivityResumed(a2);                       // new activity: new surface, new generation
  await until(() => regs('re.tool.CB').length === 2);
  assert.ok(calls.some(c => c[0] === 'removeView' && c[1] === 1));
  regs('re.tool.CB')[1].methods.surfaceCreated(holder(2));
  assert.deepEqual(nat('tool_surface_from_java')[1], ['tool_surface_from_java', 'SURF2', 1080, 2000, 2, 2]);
  regs('re.tool.CB')[0].methods.surfaceDestroyed(holder(1));      // late callback of the OLD surface
  assert.deepEqual(nat('tool_surface_destroy').at(-1), ['tool_surface_destroy', 1]);

  // touch: the verdict of the native hit test decides whether the app still gets the event
  const T = regs('re.tool.T').at(-1);
  const ev = (a, x, y) => ({ getActionMasked: () => a, getX: () => x, getY: () => y });
  assert.equal(T.methods.onTouch({}, ev(0, 10, 20)), false);
  host.nativeReturn.tool_touch = 1;
  assert.equal(T.methods.onTouch({}, ev(0, 10, 20)), true);
  assert.deepEqual(nat('tool_touch').at(-1), ['tool_touch', 0, 10, 20]);

  // IME: the proxy text is diffed against what ImGui already received
  const W = regs('re.tool.W').at(-1);
  const typed = s => {
    const n0 = host.nativeCalls.length;
    W.methods.afterTextChanged({ toString: () => s });
    return host.nativeCalls.slice(n0).map(c => (c[0] === 'tool_text' ? 'T:' + c[1].utf8 : 'S:' + c[1]));
  };
  assert.deepEqual(typed('ab'), ['T:ab']);
  assert.deepEqual(typed('abc'), ['T:c']);
  assert.deepEqual(typed('a'), ['S:1', 'S:1']);
  assert.deepEqual(typed('x'), ['S:1', 'T:x']);                  // replacement (auto-correct)
  assert.deepEqual(typed('x\n'), ['S:2']);                       // newline -> Enter key
  assert.deepEqual(typed('x\n\ud83d\ude00'), ['T:\ud83d\ude00']);
  assert.deepEqual(typed('x\n'), ['S:1']);                       // one backspace per code point, not per UTF-16 unit

  const K = model.registered.filter(x => x.methods.onKey).at(-1);
  const key = (code, down = 0) => K.methods.onKey({}, code, { getAction: () => down });
  proxyText = '';
  let n0 = host.nativeCalls.length;
  assert.equal(key(67), true);                                   // backspace on an empty proxy
  assert.deepEqual(host.nativeCalls.slice(n0), [['tool_special', 1]]);
  proxyText = 'q';
  assert.equal(key(67), false);                                  // non-empty: the TextWatcher handles it
  assert.equal(key(66), false);

  // keyboard follows ImGui's text-input state (polled), and the proxy is cleared on hide
  proxyText = 'left over';
  host.wantText = true;
  await until(() => imm.shown === 1, 2000);
  host.wantText = false;
  await until(() => imm.hidden === 1, 2000);
  assert.equal(proxyText, '');
});

// ======================================================================= runner
let failed = 0;
for (const { name, fn } of tests) {
  try {
    await fn();
    console.log('PASS  ' + name);
  } catch (e) {
    failed++;
    console.log('FAIL  ' + name + '\n      ' + String(e && e.stack ? e.stack : e).split('\n').slice(0, 6).join('\n      '));
  }
}
console.log('\n' + (tests.length - failed) + '/' + tests.length + ' agent scenarios passed');
process.exit(failed ? 1 : 0);
