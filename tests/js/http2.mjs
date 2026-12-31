import assert from 'node:assert/strict';
import { gzipSync, gunzipSync } from 'node:zlib';
import { Http2Decoder, __http2Internals } from '../../agent/http2-monitor.js';

const fromHex = value => new Uint8Array(value.match(/[0-9a-f]{2}/gi).map(x => parseInt(x, 16)));
const makeFrame = (type, flags, stream, payload = new Uint8Array(0)) => {
  const n = payload.length;
  const header = new Uint8Array([n >>> 16, (n >>> 8) & 255, n & 255, type, flags,
    (stream >>> 24) & 127, (stream >>> 16) & 255, (stream >>> 8) & 255, stream & 255]);
  const out = new Uint8Array(header.length + n); out.set(header); out.set(payload, 9); return out;
};

// RFC 7541 Appendix B Huffman example: "www.example.com".
assert.equal(String.fromCharCode(...__http2Internals.decodeHuffman(fromHex('f1e3c2e5f23a6ba0ab90f4ff'))), 'www.example.com');

// Dynamic table insertion and subsequent indexed lookup (index 62).
const hpack = new __http2Internals.HpackDecoder();
const inserted = fromHex('4006782d7465737403616263'); // literal with incremental indexing: x-test=abc
assert.deepEqual(hpack.decode(inserted), [['x-test', 'abc']]);
assert.deepEqual(hpack.decode(fromHex('be')), [['x-test', 'abc']]);

// A missed dynamic-table history is reported as partial until a size-zero update resets it.
const lateAttach = new __http2Internals.HpackDecoder();
assert.deepEqual(lateAttach.decode(fromHex('be')), []);
assert.equal(lateAttach.lastIncomplete, true);
assert.equal(lateAttach.desynced, true);
assert.deepEqual(lateAttach.decode(fromHex('20')), []);
assert.equal(lateAttach.desynced, false);
assert.deepEqual(lateAttach.decode(fromHex('3fe11f')), []); // restore the peer's table limit to 4096
assert.deepEqual(lateAttach.decode(inserted), [['x-test', 'abc']]);
assert.deepEqual(lateAttach.decode(fromHex('be')), [['x-test', 'abc']]);

// A late-attached decoder can still learn new entries. It resolves the known
// dynamic-table prefix while never guessing older entries that predate capture.
const recovering = new __http2Internals.HpackDecoder();
assert.deepEqual(recovering.decode(fromHex('be')), []);
assert.equal(recovering.desynced, true);
const encodeIndexedNameLiteral = value => {
  const bytes = new TextEncoder().encode(value);
  return new Uint8Array([0x44, bytes.length, ...bytes]); // incremental index, static name index 4 (:path)
};
const firstKnownValue = 'after-capture';
assert.deepEqual(recovering.decode(encodeIndexedNameLiteral(firstKnownValue)), [[':path', firstKnownValue]]);
assert.equal(recovering.desynced, true); // older, unobserved table entries still exist
assert.deepEqual(recovering.decode(fromHex('be')), [[':path', firstKnownValue]]);
assert.equal(recovering.lastIncomplete, false); // this block's reference is known
let newestValue = firstKnownValue;
for (let i = 0; i < 48; i++) {
  newestValue = 'observed-entry-' + String(i).padStart(2, '0') + '-'.repeat(48);
  recovering.decode(encodeIndexedNameLiteral(newestValue));
}
assert.equal(recovering.desynced, false); // enough observed inserts evicted all pre-capture state
assert.deepEqual(recovering.decode(fromHex('be')), [[':path', newestValue]]);

// An incremental literal with an unknown dynamic name still inserts an unknown
// slot; later known literals must not be assigned the wrong dynamic index.
const unknownName = new __http2Internals.HpackDecoder();
const unknownNameBlock = fromHex('7e036e6577'); // incremental index, unknown dynamic name at index 62, value "new"
assert.deepEqual(unknownName.decode(unknownNameBlock), []);
assert.equal(unknownName.lastIncomplete, true);
const knownAfterUnknown = 'safe-newest';
assert.deepEqual(unknownName.decode(encodeIndexedNameLiteral(knownAfterUnknown)), [[':path', knownAfterUnknown]]);
assert.deepEqual(unknownName.decode(fromHex('be')), [[':path', knownAfterUnknown]]);
assert.equal(unknownName.lastIncomplete, false);
assert.deepEqual(unknownName.decode(fromHex('bf')), []); // index 63 is still unknown
assert.equal(unknownName.lastIncomplete, true);

// A reduced SETTINGS_HEADER_TABLE_SIZE is applied when the peer ACK is seen;
// the encoder must then begin its next block with a size update.
const constrained = new __http2Internals.HpackDecoder();
constrained.setAllowedSize(0);
assert.throws(() => constrained.decode(fromHex('82')), /table size update required/);
assert.deepEqual(constrained.decode(fromHex('2082')), [[':method', 'GET']]);
assert.equal(constrained.currentMax, 0);

// SETTINGS_HEADER_TABLE_SIZE is enforced only after the peer ACK. The
// direction receiving the ACK is the encoder whose next header block must
// carry the size update.
const settingsEvents = [];
const settingsDecoder = new Http2Decoder(e => settingsEvents.push(e));
const settingsPreface = fromHex('505249202a20485454502f322e300d0a0d0a534d0d0a0d0a');
const emptySettings = makeFrame(4, 0, 0);
const zeroTableSetting = makeFrame(4, 0, 0, fromHex('000100000000'));
const settingsMeta = (direction, bytes) => ({ sslKey: 'settings-ssl', fd: 41, host: 'api.example.test', direction, bytes, totalLength: bytes.length, stack: [] });
settingsDecoder.feed(settingsMeta('write', new Uint8Array([...settingsPreface, ...emptySettings])));
settingsDecoder.feed(settingsMeta('read', zeroTableSetting));
// Before ACK, the old 4096-byte encoder limit remains valid.
settingsDecoder.feed(settingsMeta('write', makeFrame(1, 5, 1, fromHex('828784'))));
assert.ok(settingsEvents.some(e => /HTTP\/2 REQUEST HEADERS stream=1/.test(e.text)));
// Client ACK acknowledges the server's SETTINGS, constraining client->server HPACK.
settingsDecoder.feed(settingsMeta('write', makeFrame(4, 1, 0)));
settingsDecoder.feed(settingsMeta('write', makeFrame(1, 5, 3, fromHex('828784'))));
assert.ok(settingsEvents.some(e => /HTTP\/2 SETTINGS ACK write/.test(e.text) && /HEADER_TABLE_SIZE=0/.test(e.preview)));
assert.ok(settingsEvents.some(e => /table size update required after SETTINGS acknowledgement/.test(e.preview)));
// A size update at the start of the next header block re-establishes the table.
settingsDecoder.feed(settingsMeta('write', makeFrame(1, 5, 5, fromHex('20828784'))));
assert.ok(settingsEvents.some(e => /HTTP\/2 REQUEST HEADERS stream=5/.test(e.text)));
settingsDecoder.reset();

// Starting capture mid-connection must be marked unknown even when the first
// header block contains only static/literal fields and never touches an old
// dynamic entry. Otherwise the UI would falsely imply complete HPACK history.
const midAttachEvents = [];
const midAttachDecoder = new Http2Decoder(e => midAttachEvents.push(e));
const midAttachMeta = (direction, bytes) => ({ sslKey: 'mid-attach-ssl', fd: 40,
  host: 'api.example.test', direction, bytes, totalLength: bytes.length, stack: [] });
midAttachDecoder.feed(midAttachMeta('write', makeFrame(1, 5, 1, fromHex('828744052f6c617465'))));
assert.ok(midAttachEvents.some(e => /HTTP\/2 REQUEST HEADERS stream=1 GET \/late/.test(e.text)));
assert.equal(midAttachDecoder.connections.get('mid-attach-ssl|40').dirs.write.hpack.desynced, true);
midAttachDecoder.feed(midAttachMeta('write', makeFrame(1, 5, 3, fromHex('bf8287'))));
assert.ok(midAttachEvents.some(e => /hpack=partial/.test(e.text)));
midAttachDecoder.reset();

const events = [];
const decoder = new Http2Decoder(e => events.push(e));
const client = fromHex(
  '505249202a20485454502f322e300d0a0d0a534d0d0a0d0a' +
  '000000040000000000' +
  '0000260105000000018287418b1d665cbe474d7415749509448863b858aec3ca6a0b538b1d75d0620d263d4c7441ea'
);
const server = fromHex(
  '000000040000000000' +
  '000016010400000001885f8b1d75d0620d263d4c7441ea5886a8eb2127b0bf' +
  '00000b0001000000017b226f6b223a747275657d'
);
const meta = (direction, bytes) => ({ sslKey: '0x1234', fd: 42, host: 'api.example.test', direction, bytes, totalLength: bytes.length,
  stack: [{ c: 'com.example.ProfileApi', s: 'com.example.ProfileApi.loadProfile(ProfileApi.java:42)' }] });

// Split the client preface, SETTINGS, HPACK block and frame headers across arbitrary TLS reads.
for (let i = 0; i < client.length; i += 7) decoder.feed(meta('write', client.slice(i, i + 7)));
for (let i = 0; i < server.length; i += 5) decoder.feed(meta('read', server.slice(i, i + 5)));

const text = events.map(e => e.text + '\n' + e.preview).join('\n');
assert.match(text, /HTTP\/2 REQUEST HEADERS stream=1 GET \/v1\/profile/);
assert.match(text, /:authority: api\.example\.test/);
assert.match(text, /HTTP\/2 RESPONSE HEADERS stream=1 status=200/);
assert.match(text, /HTTP\/2 REQUEST END_STREAM stream=1/);
assert.match(text, /HTTP\/2 RESPONSE END_STREAM stream=1 status=200/);
assert.match(text, /HTTP\/2 EXCHANGE stream=1 GET \/v1\/profile -> 200/);
assert.match(text, /"ok": true/);
const outbound = events.find(e => e.network && e.direction === 'send');
const inbound = events.find(e => e.network && e.direction === 'receive');
assert.ok(outbound && inbound);
assert.match(outbound.text, /SEND.*GET \/v1\/profile/);
assert.match(inbound.text, /RECEIVE.*200/);
assert.equal(outbound.protocol, 'HTTP/2');
assert.equal(inbound.protocol, 'HTTP/2');
assert.equal(outbound.stack[0].s, 'com.example.ProfileApi.loadProfile(ProfileApi.java:42)');

// HEADERS blocks may span CONTINUATION frames; decode only after END_HEADERS.
const continuationEvents = [];
const continuationDecoder = new Http2Decoder(e => continuationEvents.push(e));
const preface = fromHex('505249202a20485454502f322e300d0a0d0a534d0d0a0d0a');
const settings = makeFrame(4, 0, 0);
const requestBlock = fromHex('8287418b1d665cbe474d7415749509448863b858aec3ca6a0b538b1d75d0620d263d4c7441ea');
const first = makeFrame(1, 0, 3, requestBlock.slice(0, 11));
const continuation = makeFrame(9, 4, 3, requestBlock.slice(11));
const split = new Uint8Array(preface.length + settings.length + first.length + continuation.length);
let cursor = 0;
for (const part of [preface, settings, first, continuation]) { split.set(part, cursor); cursor += part.length; }
continuationDecoder.feed(meta('write', split));
assert.ok(continuationEvents.some(e => /HTTP\/2 REQUEST HEADERS stream=3 GET \/v1\/profile/.test(e.text)));

// Regression fixtures from the supplied Dextool2 capture (stream 77, api.speh.ir).
const captureEvents = [];
const captureDecoder = new Http2Decoder(e => captureEvents.push(e));
const requestFrame = fromHex('00001601050000004d82048a62bb0f29a82b0848d28fc987c8c7c6c5c4c1c0');
captureDecoder.feed({ ...meta('write', requestFrame), sslKey: '0xc84d20c0', fd: 49, host: 'api.speh.ir' });
const responseHeaders = fromHex(`
  88 61 96 dd 6d 5f 4a 09 d5 2f 94 8a 08 02 71 41 06 e0 45 71 b1 29 8b
  46 ff 5f 8b 1d 75 d0 62 0d 26 3d 4c 74 41 ea 7b
  8b 84 84 2d 69 5b 05 44 3c 86 aa 6f 00 93 19 08
  54 21 62 1e a4 d8 7a 16 1d 14 1f c2 c7 b0 d3 1a
  af 01 2a 00 94 19 08 54 21 62 1e a4 d8 7a 16 1d
  14 1f c2 d3 94 72 16 c4 7f a8 bc 7a 92 5a 92 b6
  ff 55 97 e9 48 6d 4c e7 b0 de c6 93 1e af a5 3b
  8e c3 0e a4 fd 28 3a eb ee 5b 10 63 d5 f4 a5 03
  aa 6f 00 8c f2 b7 94 21 6a ec 3a 4a 44 98 f5 7f
  8a 0f da 94 9e 42 c1 1d 07 27 5f 00 85 41 6c ee
  5b 3f 88 86 ce e3 aa f5 07 b6 4f 00 8a 41 6c ee
  5b 16 49 a9 35 53 7f 8a 49 d2 3a 3e e4 b6 c8 02
  fb df 00 85 f2 b1 06 49 cb 06 42 59 50 41 53 53
  00 89 f2 b5 85 ed 69 50 95 8d 27 97 71 a0 46 d9
  25 71 c0 c8 46 8a 37 de 6c 92 10 85 6a 52 15 f7
  19 8c 7f 00 84 f2 b2 0d 27 83 13 4e 03 00 8b 21
  ea 49 6a 4a c5 a8 87 90 d5 4d 83 9b d9 ab
`);
const responseFrame = new Uint8Array(9 + responseHeaders.length);
responseFrame.set([0, 1, 0x15, 1, 4, 0, 0, 0, 0x4d]); responseFrame.set(responseHeaders, 9);
captureDecoder.feed({ ...meta('read', responseFrame), sslKey: '0xc84d20c0', fd: 49, host: 'api.speh.ir' });
const gzipData = makeFrame(0, 1, 77, fromHex('1f8b08'));
captureDecoder.feed({ ...meta('read', gzipData), sslKey: '0xc84d20c0', fd: 49, host: 'api.speh.ir' });
const captureText = captureEvents.map(e => e.text + '\n' + e.preview).join('\n');
assert.match(captureText, /GET \/profile\/stats/);
assert.match(captureText, /:status: 200/);
assert.match(captureText, /x-cache: BYPASS/);
assert.match(captureText, /content-encoding: gzip/);
assert.match(captureText, /content-encoding=gzip; decompression is not performed/);
assert.match(captureText, /hpack=partial/); // request dynamic table was populated before capture began

// Exact request HEADERS frames from the newer api.speh.ir capture. The first
// three pseudo-headers are independently decodable; dynamic references are
// omitted because the capture begins after the request-side table was seeded.
const userCaptureEvents = [];
const userCaptureDecoder = new Http2Decoder(e => userCaptureEvents.push(e));
const profile31 = fromHex('00001601050000001f82048a62bb0f29a82b0848d28fc787c6c5c4c3c2bfbe');
const coins33 = fromHex('0000150105000000218204896087354862bb0c42ffc787c6c5c4c3c2bfbe');
userCaptureDecoder.feed({ ...meta('write', profile31), sslKey: 'speh-new-ssl', fd: 47, host: 'api.speh.ir' });
userCaptureDecoder.feed({ ...meta('write', coins33), sslKey: 'speh-new-ssl', fd: 47, host: 'api.speh.ir' });
const userCaptureText = userCaptureEvents.map(e => e.text + '\n' + e.preview).join('\n');
assert.match(userCaptureText, /GET \/profile\/stats/);
assert.match(userCaptureText, /GET \/coins\/price/);
assert.match(userCaptureText, /HTTP\/2 REQUEST HEADERS stream=31/);
assert.match(userCaptureText, /HTTP\/2 REQUEST HEADERS stream=33/);
assert.match(userCaptureText, /hpack=partial/);
assert.equal(userCaptureDecoder.connections.get('speh-new-ssl|47').dirs.write.hpack.desynced, true);

// Losing one direction invalidates both HPACK histories' negotiation context,
// the pending SETTINGS/ACK pairing and stream correlation. The next frames
// are parsed afresh but cannot claim a synchronized compression table.
const gapEvents = [];
const gapDecoder = new Http2Decoder(e => gapEvents.push(e));
const gapMeta = (direction, bytes, totalLength = bytes.length) => ({
  sslKey: 'gap-ssl', fd: 48, host: 'api.example.test', direction, bytes, totalLength, stack: []
});
gapDecoder.feed(gapMeta('write', new Uint8Array([...settingsPreface, ...emptySettings])));
gapDecoder.feed(gapMeta('write', makeFrame(1, 5, 1, fromHex('828784'))));
gapDecoder.feed(gapMeta('write', fromHex('000000040000000000'), 99));
assert.ok(gapEvents.some(e => /capture gap/.test(e.text)));
const gapConn = gapDecoder.connections.get('gap-ssl|48');
assert.equal(gapConn.settingsSequenceKnown, false);
assert.equal(gapConn.dirs.write.hpack.desynced, true);
assert.equal(gapConn.dirs.read.hpack.limitUncertain, true);
gapDecoder.feed(gapMeta('write', makeFrame(1, 5, 3, fromHex('be828784'))));
assert.ok(gapEvents.some(e => /hpack=partial/.test(e.text)));
// Queue/rate-limit loss invalidates all live sessions but retains HTTP/2
// protocol ownership so following TLS chunks cannot fall through to WS.
gapDecoder.invalidateAll('test queue overflow');
assert.equal(gapDecoder.connections.size, 1);
assert.equal(gapDecoder.isHttp2({ sslKey: 'gap-ssl', fd: 48 }), true);
assert.equal(gapDecoder.connections.get('gap-ssl|48').dirs.write.hpack.limitUncertain, true);
gapDecoder.reset();

// GZIP response bodies are decompressed only after the HTTP/2 stream completes.
// The production Frida adapter uses Android GZIPInputStream; this Node fixture
// injects zlib so the protocol decoder remains runtime-independent and testable.
const gzipEvents = [];
const gzipDecoder = new Http2Decoder(e => gzipEvents.push(e), {
  decompressBody(bytes, coding, maxOutputBytes) {
    assert.equal(coding, 'gzip');
    const result = new Uint8Array(gunzipSync(bytes));
    if (result.length > maxOutputBytes) throw new Error('test output limit exceeded');
    return result;
  }
});
const gzipPreface = fromHex('505249202a20485454502f322e300d0a0d0a');
const gzipSettings = makeFrame(4, 0, 0);
const gzipRequest = makeFrame(1, 5, 5, fromHex('828784'));
const stringLiteral = value => {
  const b = new TextEncoder().encode(value);
  if (b.length >= 127) throw new Error('test HPACK literal too long');
  return [b.length, ...b];
};
const literalHeader = (name, value) => [0x00, ...stringLiteral(name), ...stringLiteral(value)];
const gzipResponseHeaders = new Uint8Array([
  0x88, ...literalHeader('content-encoding', 'gzip'),
  ...literalHeader('content-type', 'application/json')
]);
const jsonBody = new TextEncoder().encode(JSON.stringify({ balance: 12345, currency: 'IRR', active: true }));
const gzipBody = new Uint8Array(gzipSync(jsonBody));
const gzipMeta = (direction, bytes) => ({ sslKey: 'gzip-ssl', fd: 43, host: 'api.example.test', direction,
  bytes, totalLength: bytes.length, stack: [] });
gzipDecoder.feed(gzipMeta('write', new Uint8Array([...gzipPreface, ...gzipSettings, ...gzipRequest])));
gzipDecoder.feed(gzipMeta('read', makeFrame(1, 4, 5, gzipResponseHeaders)));
// Split the DATA frame across TLS reads to exercise reassembly before inflate.
const gzipDataFrame = makeFrame(0, 1, 5, gzipBody);
gzipDecoder.feed(gzipMeta('read', gzipDataFrame.slice(0, 13)));
gzipDecoder.feed(gzipMeta('read', gzipDataFrame.slice(13)));
const gzipText = gzipEvents.map(e => e.text + '\n' + e.preview).join('\n');
assert.match(gzipText, /raw compressed bytes/);
assert.match(gzipText, /decoded=\d+ bytes/);
assert.match(gzipText, /"balance": 12345/);
assert.match(gzipText, /"currency": "IRR"/);

// A decompression expansion beyond the cap is rejected without replacing the
// original captured body or allocating an unbounded output buffer.
const limitedEvents = [];
const limitedDecoder = new Http2Decoder(e => limitedEvents.push(e), {
  decompressBody(bytes, coding, maxOutputBytes) {
    const result = new Uint8Array(gunzipSync(bytes));
    if (result.length > maxOutputBytes) throw new Error('test output limit exceeded');
    return result;
  }
});
const hugeGzipBody = new Uint8Array(gzipSync(new Uint8Array(256 * 1024 + 1).fill(0x41)));
const limitedMeta = (direction, bytes) => ({ sslKey: 'limited-gzip-ssl', fd: 44, host: 'api.example.test', direction,
  bytes, totalLength: bytes.length, stack: [] });
limitedDecoder.feed(limitedMeta('write', new Uint8Array([...gzipPreface, ...gzipSettings, makeFrame(1, 5, 7, fromHex('828784'))])));
limitedDecoder.feed(limitedMeta('read', makeFrame(1, 4, 7, gzipResponseHeaders)));
limitedDecoder.feed(limitedMeta('read', makeFrame(0, 1, 7, hugeGzipBody)));
const limitedText = limitedEvents.map(e => e.preview).join('\n');
assert.match(limitedText, /decompression failed: test output limit exceeded/);
assert.match(limitedText, /original compressed bytes retained/);

// Truncated DATA must never be passed to the decompressor. Fill the 64 KiB
// capture budget with legal 16 KiB HTTP/2 DATA frames, then add one byte.
const truncatedEvents = [];
let truncatedDecompressCalls = 0;
const truncatedDecoder = new Http2Decoder(e => truncatedEvents.push(e), {
  decompressBody() { truncatedDecompressCalls++; throw new Error('must not be called for truncated body'); }
});
const truncatedMeta = (direction, bytes) => ({ sslKey: 'truncated-gzip-ssl', fd: 45,
  host: 'api.example.test', direction, bytes, totalLength: bytes.length, stack: [] });
truncatedDecoder.feed(truncatedMeta('write', new Uint8Array([...gzipPreface, ...gzipSettings, makeFrame(1, 4, 11, fromHex('828784'))])));
truncatedDecoder.feed(truncatedMeta('read', makeFrame(1, 4, 11, gzipResponseHeaders)));
const fullDataChunk = new Uint8Array(16384).fill(0x41);
for (let i = 0; i < 4; i++) truncatedDecoder.feed(truncatedMeta('read', makeFrame(0, 0, 11, fullDataChunk)));
truncatedDecoder.feed(truncatedMeta('read', makeFrame(0, 1, 11, fromHex('41'))));
assert.equal(truncatedDecompressCalls, 0);
assert.match(truncatedEvents.map(e => e.preview).join('\n'), /decompression skipped because the captured body is truncated/);
const truncatedPart = truncatedDecoder.connections.get('truncated-gzip-ssl|45').streams.get(11).read;
assert.equal(truncatedPart.body.length, 64 * 1024);
assert.equal('decodedBody' in truncatedPart, false);
assert.equal(typeof truncatedPart.bodyPreviewText, 'string');
truncatedDecoder.reset();

// Unsupported encodings remain explicit; they are never shown as decoded text.
const brEvents = [];
const brDecoder = new Http2Decoder(e => brEvents.push(e));
const brHeaders = new Uint8Array([0x88, ...literalHeader('content-encoding', 'br'),
  ...literalHeader('content-type', 'application/json')]);
brDecoder.feed({ ...gzipMeta('write', new Uint8Array([...gzipPreface, ...gzipSettings, makeFrame(1, 5, 9, fromHex('828784'))])), sslKey: 'br-ssl' });
brDecoder.feed({ ...gzipMeta('read', makeFrame(1, 4, 9, brHeaders)), sslKey: 'br-ssl' });
brDecoder.feed({ ...gzipMeta('read', makeFrame(0, 1, 9, fromHex('010203'))), sslKey: 'br-ssl' });
assert.match(brEvents.map(e => e.preview).join('\n'), /decompression unsupported: unsupported content-coding br/);
gzipDecoder.reset(); limitedDecoder.reset(); brDecoder.reset();

// Truncated TLS snapshots must invalidate framing/HPACK state, never decode across a gap.
const before = events.length;
decoder.feed({ ...meta('write', fromHex('000000040000000000')), totalLength: 99 });
assert.ok(events.slice(before).some(e => /capture gap/.test(e.text)));

decoder.reset();
assert.equal(decoder.connections.size, 0);
process.stdout.write('HTTP/2 decoder: request/response event and stack fixtures passed\n');

// WebSocket framing: server text is red/receive; client-masked text is green/send.
const { WebSocketDecoder } = await import('../../agent/websocket-monitor.js');
const wsEvents = [];
const ws = new WebSocketDecoder(e => wsEvents.push(e));
const wsStack = [{ c: 'com.example.SocketApi', s: 'com.example.SocketApi.read(SocketApi.java:8)' }];
const wsRequest = new TextEncoder().encode('GET /socket HTTP/1.1\r\nHost: wss.example.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n');
const wsResponse = new TextEncoder().encode('HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n');
ws.feed({ sslKey: '0x55', fd: 55, host: 'wss.example.test', direction: 'write',
  bytes: wsRequest, totalLength: wsRequest.length, stack: wsStack });
ws.feed({ sslKey: '0x55', fd: 55, host: 'wss.example.test', direction: 'read',
  bytes: wsResponse, totalLength: wsResponse.length, stack: wsStack });
ws.feed({ sslKey: '0x55', fd: 55, host: 'wss.example.test', direction: 'read',
  bytes: fromHex('810132'), totalLength: 3, stack: wsStack });
assert.equal(wsEvents.length, 3);
assert.match(wsEvents[0].text, /WebSocket upgrade GET \/socket/);
assert.match(wsEvents[1].text, /WebSocket upgrade response 101/);
assert.equal(wsEvents[2].direction, 'receive');
assert.match(wsEvents[2].text, /Engine.IO PING/);
assert.match(wsEvents[2].preview, /raw preview follows\.\n2/);
assert.match(wsEvents[2].preview, /Engine.IO packet=ping/);
assert.equal(wsEvents[2].stack[0].c, 'com.example.SocketApi');
const payload = [0x68 ^ 1, 0x69 ^ 2]; // masked "hi"
const clientFrame = new Uint8Array([0x81, 0x82, 1, 2, 3, 4, ...payload]);
ws.feed({ sslKey: '0x55', fd: 55, host: 'wss.example.test', direction: 'write',
  bytes: clientFrame.slice(0, 4), totalLength: 4, stack: wsStack });
ws.feed({ sslKey: '0x55', fd: 55, host: 'wss.example.test', direction: 'write',
  bytes: clientFrame.slice(4), totalLength: clientFrame.length - 4, stack: wsStack });
assert.equal(wsEvents.length, 4);
assert.equal(wsEvents[3].direction, 'send');
assert.match(wsEvents[3].text, /hi/);
// A split HTTP/1.1 Upgrade handshake can share a TLS chunk with the first WS frame.
const handshakeEvents = [];
const handshakeWs = new WebSocketDecoder(e => handshakeEvents.push(e));
const hs = new TextEncoder().encode('GET /socket HTTP/1.1\r\nHost: wss.example.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n');
const hsResponse = new TextEncoder().encode('HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n');
const firstChunk = hs.slice(0, 2);
const secondChunk = hs.slice(2);
handshakeWs.feed({ sslKey: '0x56', fd: 56, host: 'wss.example.test', direction: 'write', bytes: firstChunk, totalLength: firstChunk.length, stack: wsStack });
handshakeWs.feed({ sslKey: '0x56', fd: 56, host: 'wss.example.test', direction: 'write', bytes: secondChunk, totalLength: secondChunk.length, stack: wsStack });
handshakeWs.feed({ sslKey: '0x56', fd: 56, host: 'wss.example.test', direction: 'read', bytes: hsResponse, totalLength: hsResponse.length, stack: wsStack });
handshakeWs.feed({ sslKey: '0x56', fd: 56, host: 'wss.example.test', direction: 'write', bytes: clientFrame, totalLength: clientFrame.length, stack: wsStack });
assert.equal(handshakeEvents.length, 3);
assert.match(handshakeEvents[0].text, /WebSocket upgrade GET \/socket/);
assert.equal(handshakeEvents[0].direction, 'send');
assert.match(handshakeEvents[1].text, /WebSocket upgrade response 101/);
assert.equal(handshakeEvents[1].direction, 'receive');
assert.equal(handshakeEvents[2].direction, 'send');
// Midstream WebSocket recovery: an isolated Engine.IO heartbeat is not enough
// to infer the protocol, but a valid RFC 6455 text frame containing a valid
// Socket.IO EVENT is strong evidence even when the HTTP Upgrade was not captured.
const inferredEvents = [];
const inferredWs = new WebSocketDecoder(e => inferredEvents.push(e));
const inferredMeta = (direction, bytes, timeMs = Date.now()) => ({ sslKey: 'midstream-ws', fd: 58,
  host: 'wss.speh.ir', direction, bytes, totalLength: bytes.length, timeMs, stack: wsStack });
const serverTextFrame = value => {
  const payloadBytes = new TextEncoder().encode(value);
  assert.ok(payloadBytes.length <= 0xffff);
  if (payloadBytes.length <= 125) return new Uint8Array([0x81, payloadBytes.length, ...payloadBytes]);
  return new Uint8Array([0x81, 0x7e, payloadBytes.length >>> 8, payloadBytes.length & 255, ...payloadBytes]);
};
const maskedTextFrame = (value, mask = [0x24, 0xaf, 0x98, 0xe8]) => {
  const payloadBytes = new TextEncoder().encode(value);
  assert.ok(payloadBytes.length < 126);
  return new Uint8Array([0x81, 0x80 | payloadBytes.length, ...mask,
    ...payloadBytes.map((byte, index) => byte ^ mask[index & 3])]);
};
// These are taken from the supplied capture: server text "2" and the client's
// masked one-byte frame unmasking to "3". Neither is sufficient to infer WS.
inferredWs.feed(inferredMeta('read', fromHex('810132')));
inferredWs.feed(inferredMeta('write', fromHex('818124af98e817')));
assert.equal(inferredEvents.length, 0);
const longSocketEvent = '42/game,' + JSON.stringify(['update', { payload: 'x'.repeat(2500), state: { active: true } }]);
const longSocketFrame = serverTextFrame(longSocketEvent);
inferredWs.feed(inferredMeta('read', longSocketFrame.slice(0, 7)));
assert.equal(inferredEvents.length, 0); // preserve a partial candidate frame
inferredWs.feed(inferredMeta('read', longSocketFrame.slice(7)));
assert.ok(inferredEvents.some(e => /WebSocket framing inferred mid-session/.test(e.text)));
const inferredEvent = inferredEvents.find(e => e.protocol === 'Socket.IO' && /Socket.IO EVENT \/game/.test(e.text));
assert.ok(inferredEvent);
assert.match(inferredEvent.text, /update/);
assert.match(inferredEvent.preview, /event=update/);
assert.match(inferredEvent.preview, /handshake was not captured/);
assert.equal(inferredEvent.direction, 'receive');
assert.equal(inferredEvent.stack[0].c, 'com.example.SocketApi');

// Decode client Socket.IO EVENT + server ACK correlation by namespace and id.
inferredWs.feed(inferredMeta('write', maskedTextFrame('42/game,7["save",{"a":1}]'), 5000));
const ack = '43/game,7[{"ok":true}]';
inferredWs.feed(inferredMeta('read', new Uint8Array([0x81, ack.length, ...new TextEncoder().encode(ack)]), 5125));
const ackEvent = inferredEvents.find(e => e.protocol === 'Socket.IO' && /Socket.IO ACK \/game/.test(e.text));
assert.ok(ackEvent);
assert.match(ackEvent.preview, /ACK matched event=save/);
assert.match(ackEvent.preview, /ACK latency=125 ms/);

// Engine.IO heartbeat pairing is directional and reports measured capture RTT.
inferredWs.feed(inferredMeta('read', new Uint8Array([0x81, 6, ...new TextEncoder().encode('2probe')]), 8000));
inferredWs.feed(inferredMeta('write', maskedTextFrame('3probe'), 8150));
const pongEvent = inferredEvents.find(e => e.protocol === 'Engine.IO' && /Engine.IO PONG/.test(e.text));
assert.ok(pongEvent);
assert.match(pongEvent.preview, /heartbeat RTT=150 ms/);

// Socket.IO binary event headers are correlated with following WS binary frames.
const binaryHeader = '451-/game,["upload",{"_placeholder":true,"num":0}]';
inferredWs.feed(inferredMeta('write', maskedTextFrame(binaryHeader)));
const attachmentMask = [0x11, 0x22, 0x33, 0x44];
const attachmentBytes = [0x01, 0x02, 0x03, 0x04];
inferredWs.feed(inferredMeta('write', new Uint8Array([0x82, 0x84, ...attachmentMask,
  ...attachmentBytes.map((byte, index) => byte ^ attachmentMask[index & 3])])));
const attachmentEvent = inferredEvents.find(e => e.protocol === 'Socket.IO' && /BINARY ATTACHMENT 1\/1/.test(e.text));
assert.ok(attachmentEvent);
assert.match(attachmentEvent.preview, /event=upload/);
assert.match(attachmentEvent.preview, /bytes=4/);
inferredWs.reset();

// A frame-shaped payload with an invalid Socket.IO event body does not enable
// midstream WebSocket decoding.
const invalidInferenceEvents = [];
const invalidInferenceWs = new WebSocketDecoder(e => invalidInferenceEvents.push(e));
const invalidCandidate = serverTextFrame('42/game,[not-json]');
invalidInferenceWs.feed({ ...inferredMeta('read', invalidCandidate), sslKey: 'bad-midstream-ws' });
assert.equal(invalidInferenceEvents.length, 0);
invalidInferenceWs.reset();

// Fragmented text is only surfaced after its final continuation frame.
const fragmentedEvents = [];
const fragmentedWs = new WebSocketDecoder(e => fragmentedEvents.push(e));
fragmentedWs.feed({ sslKey: '0x57', fd: 57, host: 'wss.example.test', direction: 'write',
  bytes: wsRequest, totalLength: wsRequest.length, stack: wsStack });
fragmentedWs.feed({ sslKey: '0x57', fd: 57, host: 'wss.example.test', direction: 'read',
  bytes: wsResponse, totalLength: wsResponse.length, stack: wsStack });
fragmentedEvents.length = 0;
fragmentedWs.feed({ sslKey: '0x57', fd: 57, host: 'wss.example.test', direction: 'read',
  bytes: fromHex('010168'), totalLength: 3, stack: wsStack });
assert.equal(fragmentedEvents.length, 0);
fragmentedWs.feed({ sslKey: '0x57', fd: 57, host: 'wss.example.test', direction: 'read',
  bytes: fromHex('800169'), totalLength: 3, stack: wsStack });
assert.equal(fragmentedEvents.length, 1);
assert.match(fragmentedEvents[0].preview, /Text payload:\nhi/);
ws.reset();
fragmentedWs.reset();
handshakeWs.reset();
handshakeWs.reset();
assert.equal(ws.connections.size, 0);
assert.equal(handshakeWs.connections.size, 0);
assert.equal(fragmentedWs.connections.size, 0);
// The first masked WebSocket frame may be coalesced with the HTTP/1.1 request.
const coalescedEvents = [];
const coalescedWs = new WebSocketDecoder(e => coalescedEvents.push(e));
coalescedWs.feed({ sslKey: '0x5a', fd: 58, host: 'wss.example.test', direction: 'write',
  bytes: new Uint8Array([...wsRequest, ...clientFrame]), totalLength: wsRequest.length + clientFrame.length, stack: wsStack });
coalescedWs.feed({ sslKey: '0x5a', fd: 58, host: 'wss.example.test', direction: 'read',
  bytes: wsResponse, totalLength: wsResponse.length, stack: wsStack });
assert.ok(coalescedEvents.some(e => e.protocol === 'WebSocket' && e.direction === 'send' && /Text payload:\nhi/.test(e.preview)));
// A mismatched Sec-WebSocket-Accept is not a successful handshake.
const badAcceptEvents = [];
const badAcceptWs = new WebSocketDecoder(e => badAcceptEvents.push(e));
badAcceptWs.feed({ sslKey: '0x5b', fd: 59, host: 'wss.example.test', direction: 'write', bytes: wsRequest, totalLength: wsRequest.length });
const wrongResponse = new TextEncoder().encode('HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: invalid\r\n\r\n');
badAcceptWs.feed({ sslKey: '0x5b', fd: 59, host: 'wss.example.test', direction: 'read', bytes: wrongResponse, totalLength: wrongResponse.length });
badAcceptWs.feed({ sslKey: '0x5b', fd: 59, host: 'wss.example.test', direction: 'read', bytes: fromHex('810132'), totalLength: 3 });
assert.equal(badAcceptEvents.filter(e => e.protocol === 'WebSocket' && /WebSocket TEXT/.test(e.text)).length, 0);
coalescedWs.reset(); badAcceptWs.reset();
// Regression: HTTP/2 HEADERS bytes on api.speh.ir are not WebSocket.
const falsePositiveEvents = [];
const falsePositiveWs = new WebSocketDecoder(e => falsePositiveEvents.push(e));
const h2ReadPrefix = fromHex('000115010400000017886196d07abe9413ca5f');
falsePositiveWs.feed({ sslKey: '0x58', fd: 47, host: 'api.speh.ir', direction: 'read',
  bytes: h2ReadPrefix, totalLength: h2ReadPrefix.length, stack: wsStack });
assert.equal(falsePositiveEvents.length, 0);
// A syntactically plausible CLOSE frame is also ignored before negotiation.
falsePositiveWs.feed({ sslKey: '0x59', fd: 47, host: 'api.speh.ir', direction: 'read',
  bytes: fromHex('8800'), totalLength: 2, stack: wsStack });
assert.equal(falsePositiveEvents.length, 0);
falsePositiveWs.reset();
// Integration-level protocol routing: once HTTP/2 framing is identified,
// the raw TLS chunk is not sent to the connection-scoped HTTP/1.1 WS parser.
const routingEvents = [];
const routingWs = new WebSocketDecoder(e => routingEvents.push(e));
const routingH2 = new Http2Decoder(e => routingEvents.push(e));
const routeMeta = (direction, bytes) => ({ sslKey: 'route-ssl', fd: 47, host: 'api.speh.ir', direction, bytes, totalLength: bytes.length, stack: wsStack });
for (const [direction, bytes] of [
  ['read', makeFrame(1, 4, 23, fromHex('828784'))],
  ['read', makeFrame(0, 1, 23, fromHex('96d07abe'))]
]) {
  const item = routeMeta(direction, bytes); routingH2.feed(item);
  if (!routingH2.isHttp2(item)) routingWs.feed(item);
}
assert.equal(routingH2.isHttp2({ sslKey: 'route-ssl', fd: 47 }), true);
assert.equal(routingEvents.filter(e => e.protocol === 'WebSocket').length, 0);
routingH2.reset(); routingWs.reset();
// A masked RFC 6455 frame can superficially resemble an HTTP/2 frame header.
// Only protocol evidence (preface, SETTINGS, or decoded pseudo-headers) may
// suppress HTTP/1.1 WebSocket routing.
const mixedEvents = [];
const mixedWs = new WebSocketDecoder(e => mixedEvents.push(e));
const mixedH2 = new Http2Decoder(e => mixedEvents.push(e));
for (const [direction, bytes] of [['write', wsRequest], ['read', wsResponse], ['write', clientFrame]]) {
  const item = { sslKey: 'mixed-ssl', fd: 58, host: 'wss.example.test', direction, bytes, totalLength: bytes.length, stack: wsStack };
  mixedH2.feed(item);
  if (!mixedH2.isHttp2(item)) mixedWs.feed(item);
}
assert.equal(mixedH2.isHttp2({ sslKey: 'mixed-ssl', fd: 58 }), false);
assert.ok(mixedEvents.some(e => e.protocol === 'WebSocket' && e.direction === 'send' && /Text payload:\nhi/.test(e.preview)));
mixedH2.reset(); mixedWs.reset();

// RFC 8441: the server must advertise SETTINGS_ENABLE_CONNECT_PROTOCOL=1,
// the client must issue CONNECT :protocol=websocket, and the server must
// accept with a 2xx response. Only DATA on that stream is WebSocket.
const h2WsEvents = [];
const h2WsDecoder = new WebSocketDecoder(e => h2WsEvents.push(e));
const h2WsHttp = new Http2Decoder(e => h2WsEvents.push(e), {
  onWebSocketData: m => h2WsDecoder.feedTunnel(m),
  onWebSocketClose: m => h2WsDecoder.closeTunnel(m)
});
const strLit = value => [value.length, ...new TextEncoder().encode(value)];
const connectBlock = new Uint8Array([
  0x02, ...strLit('CONNECT'),             // :method = CONNECT
  0x00, ...strLit(':protocol'), ...strLit('websocket'),
  0x87,                                  // :scheme = https
  0x04, ...strLit('/socket'),            // :path = /socket
  0x01, ...strLit('wss.example.test'),   // :authority
  0x00, ...strLit('sec-websocket-version'), ...strLit('13')
]);
const acceptedBlock = fromHex('88');     // :status = 200
const h2Meta = (direction, bytes, fd = 71) => ({ sslKey: 'h2-ws-ssl', fd, host: 'wss.example.test',
  direction, bytes, totalLength: bytes.length, stack: wsStack });
h2WsHttp.feed(h2Meta('read', makeFrame(4, 0, 0, fromHex('000800000001'))));
assert.equal(h2WsHttp.isHttp2({ sslKey: 'h2-ws-ssl', fd: 71 }), true);
h2WsHttp.feed(h2Meta('write', makeFrame(1, 4, 1, connectBlock)));
assert.ok(h2WsEvents.some(e => /WebSocket CONNECT pending stream=1/.test(e.text)));
// Ordinary HTTP/2 DATA on another stream must not reach the WebSocket decoder.
h2WsHttp.feed(h2Meta('read', makeFrame(0, 0, 3, fromHex('81026e6f'))));
assert.equal(h2WsEvents.filter(e => e.protocol === 'WebSocket').length, 0);
h2WsHttp.feed(h2Meta('read', makeFrame(1, 4, 1, acceptedBlock)));
assert.ok(h2WsEvents.some(e => /WebSocket tunnel OPEN stream=1/.test(e.text)));
h2WsHttp.feed(h2Meta('read', makeFrame(0, 0, 1, fromHex('81026f6b'))));
// Multiplexed non-WebSocket DATA on another stream remains ordinary HTTP/2.
h2WsHttp.feed(h2Meta('read', makeFrame(0, 0, 3, fromHex('81026e6f'))));
const h2Incoming = h2WsEvents.find(e => e.protocol === 'WebSocket' && e.direction === 'receive');
assert.ok(h2Incoming);
assert.match(h2Incoming.text, /WebSocket TEXT/);
assert.match(h2Incoming.preview, /Text payload:\nok/);
const maskedOk = fromHex('8182010203046e69'); // masked "ok"
h2WsHttp.feed(h2Meta('write', makeFrame(0, 0, 1, maskedOk))); 
const h2Outgoing = h2WsEvents.find(e => e.protocol === 'WebSocket' && e.direction === 'send');
assert.ok(h2Outgoing);
assert.match(h2Outgoing.preview, /Text payload:\nok/);
assert.equal(h2WsEvents.filter(e => e.protocol === 'WebSocket').length, 2);
assert.equal(h2WsHttp.isHttp2({ sslKey: 'h2-ws-ssl', fd: 71 }), true);
h2WsHttp.reset(); h2WsDecoder.reset();

// Extended CONNECT without the required peer setting must not activate WS.
const noSettingEvents = [];
const noSettingWs = new WebSocketDecoder(e => noSettingEvents.push(e));
const noSettingHttp = new Http2Decoder(e => noSettingEvents.push(e), { onWebSocketData: m => noSettingWs.feedTunnel(m) });
noSettingHttp.feed(h2Meta('write', makeFrame(1, 4, 1, connectBlock)));
noSettingHttp.feed(h2Meta('read', makeFrame(1, 4, 1, acceptedBlock)));
noSettingHttp.feed(h2Meta('read', makeFrame(0, 0, 1, fromHex('81026f6b'))));
assert.equal(noSettingEvents.filter(e => e.protocol === 'WebSocket').length, 0);
noSettingHttp.reset(); noSettingWs.reset();
// A negotiated extension changes frame interpretation; do not expose compressed bytes as text.
const extEvents = [];
const extWs = new WebSocketDecoder(e => extEvents.push(e));
const extHttp = new Http2Decoder(e => extEvents.push(e), { onWebSocketData: m => extWs.feedTunnel(m) });
const extResponse = new Uint8Array([0x88, 0x00, ...strLit('sec-websocket-extensions'), ...strLit('permessage-deflate')]);
extHttp.feed(h2Meta('read', makeFrame(4, 0, 0, fromHex('000800000001'))));
extHttp.feed(h2Meta('write', makeFrame(1, 4, 1, connectBlock)));
extHttp.feed(h2Meta('read', makeFrame(1, 4, 1, extResponse)));
extHttp.feed(h2Meta('read', makeFrame(0, 0, 1, fromHex('c1026869'))));
assert.equal(extEvents.filter(e => e.protocol === 'WebSocket' && /WebSocket TEXT/.test(e.text)).length, 0);
assert.ok(extEvents.some(e => /WebSocket extensions unsupported/.test(e.text)));
extHttp.reset(); extWs.reset();
process.stdout.write('WebSocket decoder: HTTP/1.1 Upgrade, RFC 8441 stream gating, frame, masking, fragmentation, and extension-gating fixtures passed\n');
