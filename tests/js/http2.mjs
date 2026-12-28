import assert from 'node:assert/strict';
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
assert.match(wsEvents[2].text, /WebSocket TEXT/);
assert.match(wsEvents[2].preview, /Text payload:\n2/);
assert.match(wsEvents[2].preview, /Possible Engine.IO v4 ping/);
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
