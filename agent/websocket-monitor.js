// Incremental WebSocket frame decoder for plaintext observed at TLS boundaries.
// WebSocket framing plus bounded Engine.IO / Socket.IO default-parser decoding.
import { SocketIoMonitor } from './socketio-monitor.js';
const MAX_CONNECTIONS = 16;
const MAX_BUFFER_BYTES = 128 * 1024;
const MAX_FRAME_BYTES = 64 * 1024;
const MAX_MESSAGE_BYTES = 64 * 1024;
const MAX_EVENTS_PER_SECOND = 96;
const TTL_MS = 120000;

function concat(a, b) {
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0); out.set(b, a.length); return out;
}
function isHandshakePrefix(bytes) {
  const candidates = ['GET ', 'HTTP/1.'];
  for (const candidate of candidates) {
    const n = Math.min(bytes.length, candidate.length);
    let match = n > 0;
    for (let i = 0; i < n; i++) if (bytes[i] !== candidate.charCodeAt(i)) { match = false; break; }
    if (match) return true;
  }
  return false;
}
function findHeaderEnd(bytes) {
  for (let i = 0; i + 3 < bytes.length; i++) {
    if (bytes[i] === 13 && bytes[i + 1] === 10 && bytes[i + 2] === 13 && bytes[i + 3] === 10) return i;
  }
  return -1;
}
function ascii(bytes) {
  let out = ''; for (let i = 0; i < bytes.length; i++) out += String.fromCharCode(bytes[i]); return out;
}
function decodeBase64_16(value) {
  if (!/^[A-Za-z0-9+/]{22}==$/.test(value)) return null;
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  const out = []; let acc = 0, bits = 0;
  for (let i = 0; i < 22; i++) {
    const n = alphabet.indexOf(value[i]); if (n < 0) return null;
    acc = (acc << 6) | n; bits += 6;
    if (bits >= 8) { bits -= 8; out.push((acc >>> bits) & 255); }
  }
  if (out.length !== 16 || (acc & 15) !== 0) return null;
  return new Uint8Array(out);
}
function sha1(input) {
  const paddedLength = Math.ceil((input.length + 9) / 64) * 64;
  const bytes = new Uint8Array(paddedLength); bytes.set(input); bytes[input.length] = 0x80;
  let bitLength = BigInt(input.length) * 8n;
  for (let i = 0; i < 8; i++) { bytes[paddedLength - 1 - i] = Number(bitLength & 255n); bitLength >>= 8n; }
  let h0 = 0x67452301, h1 = 0xefcdab89, h2 = 0x98badcfe, h3 = 0x10325476, h4 = 0xc3d2e1f0;
  const w = new Uint32Array(80);
  const rol = (v, n) => ((v << n) | (v >>> (32 - n))) >>> 0;
  for (let off = 0; off < bytes.length; off += 64) {
    for (let i = 0; i < 16; i++) { const p = off + i * 4; w[i] = ((bytes[p] << 24) | (bytes[p + 1] << 16) | (bytes[p + 2] << 8) | bytes[p + 3]) >>> 0; }
    for (let i = 16; i < 80; i++) w[i] = rol(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    let a = h0, b = h1, c = h2, d = h3, e = h4;
    for (let i = 0; i < 80; i++) {
      let f, k;
      if (i < 20) { f = (b & c) | (~b & d); k = 0x5a827999; }
      else if (i < 40) { f = b ^ c ^ d; k = 0x6ed9eba1; }
      else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8f1bbcdc; }
      else { f = b ^ c ^ d; k = 0xca62c1d6; }
      const temp = (rol(a, 5) + (f >>> 0) + e + k + w[i]) >>> 0;
      e = d; d = c; c = rol(b, 30); b = a; a = temp;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0; h4 = (h4 + e) >>> 0;
  }
  const out = new Uint8Array(20), words = [h0, h1, h2, h3, h4];
  for (let i = 0; i < words.length; i++) { out[i * 4] = words[i] >>> 24; out[i * 4 + 1] = words[i] >>> 16; out[i * 4 + 2] = words[i] >>> 8; out[i * 4 + 3] = words[i]; }
  return out;
}
function base64(bytes) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  let out = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const a = bytes[i], hasB = i + 1 < bytes.length, hasC = i + 2 < bytes.length;
    const b = hasB ? bytes[i + 1] : 0, c = hasC ? bytes[i + 2] : 0;
    out += alphabet[a >>> 2] + alphabet[((a & 3) << 4) | (b >>> 4)] +
      (hasB ? alphabet[((b & 15) << 2) | (c >>> 6)] : '=') + (hasC ? alphabet[c & 63] : '=');
  }
  return out;
}
function expectedAccept(key) {
  const input = new TextEncoder().encode(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11');
  return base64(sha1(input));
}
function utf8(bytes) {
  let encoded = '';
  for (let i = 0; i < bytes.length; i++) encoded += '%' + bytes[i].toString(16).padStart(2, '0');
  try { return decodeURIComponent(encoded); }
  catch (e) { return Array.from(bytes, b => String.fromCharCode(b)).join(''); }
}
function strictUtf8(bytes) {
  let encoded = '';
  for (let i = 0; i < bytes.length; i++) encoded += '%' + bytes[i].toString(16).padStart(2, '0');
  try { return decodeURIComponent(encoded); } catch (e) { return null; }
}
function probeTextFrame(bytes, direction) {
  if (bytes.length < 2) return { status: 'pending' };
  const b0 = bytes[0], b1 = bytes[1];
  const fin = (b0 & 0x80) !== 0, rsv = (b0 >>> 4) & 7, opcode = b0 & 0x0f;
  const masked = (b1 & 0x80) !== 0;
  if (!fin || rsv !== 0 || opcode !== 1 ||
      (direction === 'write' && !masked) || (direction === 'read' && masked)) return { status: 'reject' };
  let length = b1 & 0x7f, offset = 2;
  if (length === 126) {
    if (bytes.length < 4) return { status: 'pending' };
    length = (bytes[2] << 8) | bytes[3]; offset = 4;
    if (length < 126) return { status: 'reject' };
  } else if (length === 127) {
    if (bytes.length < 10) return { status: 'pending' };
    if (bytes[2] & 0x80) return { status: 'reject' };
    let n = 0n; for (let i = 0; i < 8; i++) n = (n << 8n) | BigInt(bytes[2 + i]);
    if (n < 65536n || n > BigInt(MAX_FRAME_BYTES)) return { status: 'reject' };
    length = Number(n); offset = 10;
  }
  if (length > MAX_FRAME_BYTES) return { status: 'reject' };
  let mask = null;
  if (masked) {
    if (bytes.length < offset + 4) return { status: 'pending' };
    mask = bytes.slice(offset, offset + 4); offset += 4;
  }
  if (bytes.length < offset + length) return { status: 'pending' };
  const payload = bytes.slice(offset, offset + length);
  if (mask) for (let i = 0; i < payload.length; i++) payload[i] ^= mask[i & 3];
  const text = strictUtf8(payload);
  if (text === null) return { status: 'reject' };
  return { status: 'complete', consumed: offset + length, text };
}
function hex(bytes, max = 256) {
  const n = Math.min(bytes.length, max), out = [];
  for (let i = 0; i < n; i++) out.push(bytes[i].toString(16).padStart(2, '0'));
  return out.join(' ') + (bytes.length > n ? ' …' : '');
}
function emptyDirection() {
  return { buffer: new Uint8Array(0), stack: [], timeMs: 0, fragmentTimeMs: 0, fragmentedOpcode: -1, fragments: new Uint8Array(0), fragmentStack: [] };
}
function engineHint(text) {
  if (text === '2') return 'Unclassified one-byte text packet; an Engine.IO ping cannot be confirmed without session context.';
  if (text === '3') return 'Unclassified one-byte text packet; an Engine.IO pong cannot be confirmed without session context.';
  if (text.startsWith('0{')) return 'Possible Engine.IO OPEN packet; inspect the handshake to confirm.';
  if (text.startsWith('40')) return 'Possible Socket.IO namespace connect packet; protocol not yet confirmed.';
  if (text.startsWith('42')) return 'Possible Socket.IO event packet; protocol not yet confirmed.';
  return '';
}

export class WebSocketDecoder {
  constructor(onEvent, options = {}) {
    if (typeof onEvent !== 'function') throw new Error('WebSocket decoder requires an event callback');
    this.onEvent = onEvent;
    this.connections = new Map();
    this.maxConnections = options.maxConnections || MAX_CONNECTIONS;
    this.eventCount = 0;
    this.eventSecond = 0;
  }
  emit(event) {
    const sec = Math.floor(Date.now() / 1000);
    if (sec !== this.eventSecond) { this.eventSecond = sec; this.eventCount = 0; }
    if (this.eventCount >= MAX_EVENTS_PER_SECOND) return;
    this.eventCount++;
    try { this.onEvent(event); } catch (e) { /* monitoring must not affect the target */ }
  }
  connection(meta) {
    const now = Date.now();
    for (const [k, c] of this.connections) if (now - c.lastUsed > TTL_MS) this.connections.delete(k);
    const tunnelKey = meta.tunnel === 'h2' ? '|h2stream:' + String(meta.stream) : '';
    const key = String(meta.sslKey || '') + '|' + String(meta.fd === undefined ? -1 : meta.fd) + tunnelKey;
    let c = this.connections.get(key);
    if (!c) {
      if (this.connections.size >= this.maxConnections) {
        let oldest = null, oldestTime = Infinity;
        for (const [k, v] of this.connections) if (v.lastUsed < oldestTime) { oldest = k; oldestTime = v.lastUsed; }
        if (oldest !== null) this.connections.delete(oldest);
      }
      c = { key, fd: meta.fd, host: meta.host || '', lastUsed: now, socketIo: new SocketIoMonitor(),
        inferred: false, handshakeObserved: meta.tunnel === 'h2',
        // HTTP/1.1 requires a validated two-sided Upgrade; RFC 8441 streams are
        // already gated by the HTTP/2 decoder; midstream recovery is signature-based.
        requestUpgrade: false, responseUpgrade: false, upgraded: meta.tunnel === 'h2',
        tunnel: meta.tunnel || '', stream: meta.stream,
        dirs: { write: emptyDirection(), read: emptyDirection() } };
      this.connections.set(key, c);
    }
    c.lastUsed = now;
    if (meta.host) c.host = meta.host;
    if (meta.fd !== undefined) c.fd = meta.fd;
    return c;
  }
  feed(meta) {
    if (!meta || (meta.direction !== 'read' && meta.direction !== 'write') || !(meta.bytes instanceof Uint8Array)) return;
    const c = this.connection(meta), d = c.dirs[meta.direction];
    d.stack = Array.isArray(meta.stack) ? meta.stack.slice(0, 16) : [];
    d.timeMs = Number.isFinite(meta.timeMs) ? meta.timeMs : Date.now();
    if (meta.totalLength > meta.bytes.length) {
      c.dirs[meta.direction] = emptyDirection();
      return;
    }
    if (!meta.bytes.length) return;
    d.buffer = concat(d.buffer, meta.bytes);
    if (d.buffer.length > MAX_BUFFER_BYTES) { c.dirs[meta.direction] = emptyDirection(); return; }
    this.parse(c, meta.direction);
  }
  // RFC 8441 DATA is already scoped to a negotiated HTTP/2 stream by Http2Decoder.
  // It must not share the HTTP/1.1 connection-wide Upgrade state.
  feedTunnel(meta) {
    if (!meta || meta.tunnel !== 'h2' || !Number.isInteger(meta.stream) || meta.stream <= 0) return;
    this.feed(meta);
  }
  closeTunnel(meta) {
    if (!meta || !Number.isInteger(meta.stream)) return;
    const suffix = '|h2stream:' + String(meta.stream);
    const prefix = String(meta.sslKey || '') + '|' + String(meta.fd === undefined ? -1 : meta.fd);
    this.connections.delete(prefix + suffix);
  }
  parse(c, direction) {
    const d = c.dirs[direction];
    while (true) {
      if (!c.upgraded) {
        if (!isHandshakePrefix(d.buffer)) {
          // Midstream capture recovery is deliberately signature-gated. A frame
          // must satisfy RFC 6455 direction/mask/length/UTF-8 checks and contain
          // a parseable Socket.IO EVENT or a valid Engine.IO OPEN handshake.
          if (this.tryInfer(c, direction)) continue;
          return;
        }
        const end = findHeaderEnd(d.buffer);
        if (end < 0) {
          if (d.buffer.length <= 16 * 1024) return;
          d.buffer = new Uint8Array(0);
          return;
        }
        const header = ascii(d.buffer.slice(0, end));
        const lines = header.split('\r\n');
        const first = lines.shift() || '';
        const fields = Object.create(null);
        for (const line of lines) {
          const colon = line.indexOf(':');
          if (colon <= 0) continue;
          const name = line.slice(0, colon).trim().toLowerCase();
          const value = line.slice(colon + 1).trim();
          fields[name] = fields[name] ? fields[name] + ', ' + value : value;
        }
        const hasUpgrade = /(?:^|,)\s*websocket\s*(?:,|$)/i.test(fields.upgrade || '');
        const hasConnectionUpgrade = /(?:^|,)\s*upgrade\s*(?:,|$)/i.test(fields.connection || '');
        let valid = false;
        if (direction === 'write') {
          const keyBytes = decodeBase64_16(fields['sec-websocket-key'] || '');
          valid = /^GET\s+\S+\s+HTTP\/1\.1$/i.test(first) &&
            hasUpgrade && hasConnectionUpgrade &&
            fields['sec-websocket-version'] === '13' && keyBytes !== null;
          if (valid) { c.requestUpgrade = true; c.expectedAccept = expectedAccept(fields['sec-websocket-key']); }
        } else {
          valid = c.requestUpgrade &&
            /^HTTP\/1\.1\s+101(?:\s|$)/i.test(first) &&
            hasUpgrade && hasConnectionUpgrade &&
            fields['sec-websocket-accept'] === c.expectedAccept;
          if (valid) {
            c.responseUpgrade = true;
            // RSV bits are only meaningful when an extension is negotiated.
            // Extensions are not decoded yet, so never parse compressed frames as plain WS.
            c.unsupportedExtensions = !!fields['sec-websocket-extensions'];
          }
        }
        if (valid) this.publishHandshake(c, direction, header, d.stack);
        d.buffer = d.buffer.slice(end + 4);
        if (c.requestUpgrade && c.responseUpgrade) {
          c.upgraded = !c.unsupportedExtensions;
          c.handshakeObserved = c.upgraded;
          if (c.unsupportedExtensions) {
            this.emit({ text: '[WebSocket] negotiated extensions are not decoded',
              preview: 'The server selected Sec-WebSocket-Extensions. Frame payloads are not decoded because extension semantics (for example permessage-deflate) are not implemented.',
              protocol: 'WebSocket', fd: c.fd });
            d.buffer = new Uint8Array(0);
            c.dirs.write.buffer = new Uint8Array(0); c.dirs.read.buffer = new Uint8Array(0);
            return;
          }
          // The opposite direction may already have buffered frame bytes while
          // waiting for the handshake response; parse them only now.
          if (c.dirs.write.buffer.length >= 2) this.parse(c, 'write');
          if (c.dirs.read.buffer.length >= 2) this.parse(c, 'read');
        } else {
          // Keep bytes following a valid request/response until the opposite
          // handshake arrives; the first frame may share the same TLS read.
          if (!c.upgraded) {
            if (valid) return;
            d.buffer = new Uint8Array(0); return;
          }
        }
        if (!c.upgraded) return;
        if (d.buffer.length < 2) return;
        continue;
      }
      if (d.buffer.length < 2) return;
      const b0 = d.buffer[0], b1 = d.buffer[1];
      const fin = (b0 & 0x80) !== 0, rsv = (b0 >>> 4) & 7, opcode = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;
      let len = b1 & 0x7f, pos = 2;
      if (rsv !== 0 || ![0, 1, 2, 8, 9, 10].includes(opcode)) {
        d.buffer = new Uint8Array(0); d.fragmentedOpcode = -1; d.fragments = new Uint8Array(0); return;
      }
      if ((direction === 'write' && !masked) || (direction === 'read' && masked)) {
        d.buffer = new Uint8Array(0); d.fragmentedOpcode = -1; d.fragments = new Uint8Array(0); return;
      }
      if (len === 126) {
        if (d.buffer.length < pos + 2) return;
        len = (d.buffer[pos] << 8) | d.buffer[pos + 1]; pos += 2;
        if (len < 126) { d.buffer = new Uint8Array(0); return; }
      } else if (len === 127) {
        if (d.buffer.length < pos + 8) return;
        if (d.buffer[pos] & 0x80) { d.buffer = new Uint8Array(0); return; }
        let big = 0n;
        for (let i = 0; i < 8; i++) big = (big << 8n) | BigInt(d.buffer[pos + i]);
        if (big < 65536n || big > BigInt(MAX_FRAME_BYTES)) { d.buffer = new Uint8Array(0); return; }
        len = Number(big); pos += 8;
      }
      const control = opcode >= 8;
      if (len > MAX_FRAME_BYTES || (control && (!fin || len > 125))) { d.buffer = new Uint8Array(0); return; }
      let mask = null;
      if (masked) {
        if (d.buffer.length < pos + 4) return;
        mask = d.buffer.slice(pos, pos + 4); pos += 4;
      }
      if (d.buffer.length < pos + len) return;
      let payload = d.buffer.slice(pos, pos + len);
      d.buffer = d.buffer.slice(pos + len);
      if (mask) for (let i = 0; i < payload.length; i++) payload[i] ^= mask[i & 3];
      this.frame(c, d, direction, { fin, opcode, masked, payload, timeMs: d.timeMs });
    }
  }
  tryInfer(c, direction) {
    const d = c.dirs[direction];
    let offset = 0;
    while (offset < d.buffer.length) {
      const probe = probeTextFrame(d.buffer.subarray(offset), direction);
      if (probe.status === 'pending') {
        if (offset > 0) d.buffer = d.buffer.slice(offset);
        if (d.buffer.length > MAX_FRAME_BYTES + 14) d.buffer = new Uint8Array(0);
        return false;
      }
      if (probe.status !== 'complete') {
        d.buffer = new Uint8Array(0);
        return false;
      }
      if (SocketIoMonitor.isStrongSignature(probe.text)) {
        d.buffer = d.buffer.slice(offset);
        c.inferred = true;
        c.handshakeObserved = false;
        c.upgraded = true;
        this.emit({ network: true, direction: direction === 'write' ? 'send' : 'receive',
          protocol: 'WebSocket', fd: c.fd,
          text: '[DETECTED] WebSocket framing inferred mid-session' + (c.host ? '  [' + c.host + ']' : ''),
          preview: 'HTTP Upgrade handshake was not observed in this capture. Inference evidence: valid RFC 6455 server/client masking and a structurally valid Engine.IO / Socket.IO signature. This is inferred protocol recognition, not handshake verification.' });
        return true;
      }
      offset += probe.consumed;
    }
    // Complete but non-identifying frames (for example an isolated text "2")
    // are discarded, not surfaced as WebSocket traffic and not used as evidence.
    d.buffer = new Uint8Array(0);
    return false;
  }
  publishHandshake(c, direction, header, stack) {
    const request = direction === 'write';
    const first = header.split('\r\n', 1)[0] || 'WebSocket upgrade';
    const match = request ? /^\S+\s+(\S+)/.exec(first) : /\s(\d{3})\s/.exec(first);
    const title = request
      ? '[SEND] WebSocket upgrade ' + (first.split(' ')[0] || 'GET') + ' ' + (match ? match[1] : '/')
      : '[RECEIVE] WebSocket upgrade response ' + (match ? match[1] : 'unknown');
    this.emit({ network: true, direction: request ? 'send' : 'receive', protocol: 'WebSocket',
      text: title + (c.host ? '  [' + c.host + ']' : ''),
      preview: 'fd=' + c.fd + (c.host ? ' host=' + c.host : '') + '\n' + header,
      stack: (stack || []).slice(0, 16), fd: c.fd });
  }
  frame(c, d, direction, frame) {
    const { fin, opcode, masked, payload, timeMs } = frame;
    if (opcode === 8 || opcode === 9 || opcode === 10) {
      if (opcode === 8 && payload.length === 1) return;
      const label = opcode === 8 ? 'CLOSE' : (opcode === 9 ? 'PING' : 'PONG');
      this.publish(c, direction, label, payload, d.stack, { fin, masked, opcode, timeMs });
      return;
    }
    if (opcode === 0) {
      if (d.fragmentedOpcode < 0) return;
      if (d.fragments.length + payload.length > MAX_MESSAGE_BYTES) {
        d.fragmentedOpcode = -1; d.fragments = new Uint8Array(0); d.fragmentStack = []; return;
      }
      d.fragments = concat(d.fragments, payload);
      if (fin) {
        this.publish(c, direction, d.fragmentedOpcode === 1 ? 'TEXT' : 'BINARY', d.fragments,
          d.fragmentStack.length ? d.fragmentStack : d.stack, { fin: true, masked, opcode: d.fragmentedOpcode, fragmented: true, timeMs: d.fragmentTimeMs });
        d.fragmentedOpcode = -1; d.fragments = new Uint8Array(0); d.fragmentStack = [];
      }
      return;
    }
    if (d.fragmentedOpcode >= 0) {
      d.fragmentedOpcode = -1; d.fragments = new Uint8Array(0); d.fragmentStack = [];
      return; // a new data message cannot interrupt an unfinished fragmented message
    }
    if (!fin) {
      d.fragmentedOpcode = opcode; d.fragments = payload.slice(); d.fragmentStack = d.stack.slice(0, 16); d.fragmentTimeMs = d.timeMs; return;
    }
    this.publish(c, direction, opcode === 1 ? 'TEXT' : 'BINARY', payload, d.stack, { fin, masked, opcode, timeMs });
  }
  publish(c, direction, kind, payload, stack, meta) {
    const isText = kind === 'TEXT';
    const text = isText ? utf8(payload) : '';
    const application = isText ? c.socketIo.process(text, direction, meta.timeMs) :
      (kind === 'BINARY' ? c.socketIo.binaryAttachment(payload, direction, meta.timeMs) : null);
    const arrow = direction === 'write' ? '[SEND]' : '[RECEIVE]';
    let title = arrow + '  WebSocket ' + kind + (isText ? '  ' + (text.length > 100 ? text.slice(0, 100) + '…' : JSON.stringify(text)) : '  ' + payload.length + ' bytes');
    const details = [
      'fd=' + c.fd + (c.host ? ' host=' + c.host : ''),
      'opcode=' + meta.opcode + ' fin=' + meta.fin + ' masked=' + meta.masked,
      'payload=' + payload.length + ' bytes',
      'captured_at_ms=' + (Number.isFinite(meta.timeMs) ? meta.timeMs : 'unknown'),
      c.handshakeObserved ? 'WebSocket verification=handshake observed' : 'WebSocket verification=inferred from frame and application-protocol signature; HTTP handshake was not captured',
      isText ? (application ? 'Text payload parsed at application layer; raw preview follows.\n' + text.slice(0, 2048) : 'Text payload:\n' + text.slice(0, 12000)) : 'Payload hex:\n' + hex(payload, 512)
    ];
    let protocol = 'WebSocket';
    if (application) {
      protocol = application.protocol;
      title = arrow + '  ' + application.title + (c.host ? '  [' + c.host + ']' : '');
      details.push.apply(details, application.details);
    } else {
      const engine = isText ? engineHint(text) : '';
      if (engine) details.push(engine);
    }
    this.emit({ network: true, direction: direction === 'write' ? 'send' : 'receive', protocol,
      text: title, preview: details.join('\n'), stack: (stack || []).slice(0, 16), fd: c.fd });
  }
  reset() { this.connections.clear(); this.eventCount = 0; }
}
