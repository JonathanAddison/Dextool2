// Incremental WebSocket frame decoder for plaintext observed at TLS boundaries.
// This is a framing decoder, not a Socket.IO/Engine.IO implementation.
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
function startsAscii(bytes, text) {
  if (bytes.length < text.length) return false;
  for (let i = 0; i < text.length; i++) if (bytes[i] !== text.charCodeAt(i)) return false;
  return true;
}
function isHandshakePrefix(bytes) {
  const candidates = ['GET ', 'HTTP/1.', 'CONNECT '];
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
function utf8(bytes) {
  let encoded = '';
  for (let i = 0; i < bytes.length; i++) encoded += '%' + bytes[i].toString(16).padStart(2, '0');
  try { return decodeURIComponent(encoded); }
  catch (e) { return Array.from(bytes, b => String.fromCharCode(b)).join(''); }
}
function hex(bytes, max = 256) {
  const n = Math.min(bytes.length, max), out = [];
  for (let i = 0; i < n; i++) out.push(bytes[i].toString(16).padStart(2, '0'));
  return out.join(' ') + (bytes.length > n ? ' …' : '');
}
function emptyDirection() {
  return { buffer: new Uint8Array(0), stack: [], fragmentedOpcode: -1, fragments: new Uint8Array(0), fragmentStack: [], upgraded: false };
}
function engineHint(text) {
  if (text === '2') return 'Possible Engine.IO v4 ping (confirm with handshake and client pong "3").';
  if (text === '3') return 'Possible Engine.IO v4 pong (confirm with handshake).';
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
    const key = String(meta.sslKey || '') + '|' + String(meta.fd === undefined ? -1 : meta.fd);
    let c = this.connections.get(key);
    if (!c) {
      if (this.connections.size >= this.maxConnections) {
        let oldest = null, oldestTime = Infinity;
        for (const [k, v] of this.connections) if (v.lastUsed < oldestTime) { oldest = k; oldestTime = v.lastUsed; }
        if (oldest !== null) this.connections.delete(oldest);
      }
      c = { key, fd: meta.fd, host: meta.host || '', lastUsed: now,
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
    if (meta.totalLength > meta.bytes.length) {
      c.dirs[meta.direction] = emptyDirection();
      return;
    }
    if (!meta.bytes.length) return;
    d.buffer = concat(d.buffer, meta.bytes);
    if (d.buffer.length > MAX_BUFFER_BYTES) { c.dirs[meta.direction] = emptyDirection(); return; }
    this.parse(c, meta.direction);
  }
  parse(c, direction) {
    const d = c.dirs[direction];
    while (d.buffer.length >= 2) {
      if (!d.upgraded && isHandshakePrefix(d.buffer)) {
        const end = findHeaderEnd(d.buffer);
        if (end < 0) {
          if (d.buffer.length <= 16 * 1024) return;
          d.buffer = new Uint8Array(0); return;
        }
        const header = ascii(d.buffer.slice(0, end));
        if (!/\bupgrade\s*:\s*websocket\b/i.test(header)) { d.buffer = new Uint8Array(0); return; }
        d.upgraded = true;
        this.publishHandshake(c, direction, header, d.stack);
        d.buffer = d.buffer.slice(end + 4);
        if (d.buffer.length < 2) return;
        continue;
      }
      const b0 = d.buffer[0], b1 = d.buffer[1];
      const fin = (b0 & 0x80) !== 0, rsv = (b0 >>> 4) & 7, opcode = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;
      let len = b1 & 0x7f, pos = 2;
      if (rsv !== 0 || ![0, 1, 2, 8, 9, 10].includes(opcode)) {
        // Do not guess across a stream that is not carrying ordinary RFC 6455 frames.
        d.buffer = new Uint8Array(0); d.fragmentedOpcode = -1; d.fragments = new Uint8Array(0); return;
      }
      if ((direction === 'write' && !masked) || (direction === 'read' && masked)) {
        d.buffer = new Uint8Array(0); d.fragmentedOpcode = -1; d.fragments = new Uint8Array(0); return;
      }
      if (len === 126) {
        if (d.buffer.length < pos + 2) return;
        len = (d.buffer[pos] << 8) | d.buffer[pos + 1]; pos += 2;
      } else if (len === 127) {
        if (d.buffer.length < pos + 8) return;
        if (d.buffer[pos] & 0x80) { d.buffer = new Uint8Array(0); return; }
        let big = 0n;
        for (let i = 0; i < 8; i++) big = (big << 8n) | BigInt(d.buffer[pos + i]);
        if (big > BigInt(MAX_FRAME_BYTES)) { d.buffer = new Uint8Array(0); return; }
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
      this.frame(c, d, direction, { fin, opcode, masked, payload });
    }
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
    const { fin, opcode, masked, payload } = frame;
    if (opcode === 8 || opcode === 9 || opcode === 10) {
      const label = opcode === 8 ? 'CLOSE' : (opcode === 9 ? 'PING' : 'PONG');
      this.publish(c, direction, label, payload, d.stack, { fin, masked, opcode });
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
          d.fragmentStack.length ? d.fragmentStack : d.stack, { fin: true, masked, opcode: d.fragmentedOpcode, fragmented: true });
        d.fragmentedOpcode = -1; d.fragments = new Uint8Array(0); d.fragmentStack = [];
      }
      return;
    }
    if (!fin) {
      d.fragmentedOpcode = opcode; d.fragments = payload.slice(); d.fragmentStack = d.stack.slice(0, 16); return;
    }
    this.publish(c, direction, opcode === 1 ? 'TEXT' : 'BINARY', payload, d.stack, { fin, masked, opcode });
  }
  publish(c, direction, kind, payload, stack, meta) {
    const isText = kind === 'TEXT';
    const text = isText ? utf8(payload) : '';
    const engine = isText ? engineHint(text) : '';
    const arrow = direction === 'write' ? '[SEND]' : '[RECEIVE]';
    const title = arrow + '  WebSocket ' + kind + (isText ? '  ' + (text.length > 100 ? text.slice(0, 100) + '…' : JSON.stringify(text)) : '  ' + payload.length + ' bytes');
    const details = [
      'fd=' + c.fd + (c.host ? ' host=' + c.host : ''),
      'opcode=' + meta.opcode + ' fin=' + meta.fin + ' masked=' + meta.masked,
      'payload=' + payload.length + ' bytes',
      isText ? 'Text payload:\n' + text.slice(0, 12000) : 'Payload hex:\n' + hex(payload, 512)
    ];
    if (engine) details.push(engine);
    this.emit({ network: true, direction: direction === 'write' ? 'send' : 'receive', protocol: 'WebSocket',
      text: title, preview: details.join('\n'), stack: (stack || []).slice(0, 16), fd: c.fd });
  }
  reset() { this.connections.clear(); this.eventCount = 0; }
}
