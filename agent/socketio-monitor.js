// Bounded Engine.IO v4 / Socket.IO default-parser decoder.
// Input is one decoded WebSocket text message at a time. This module never
// changes target traffic and deliberately does not guess custom Socket.IO parsers.
const MAX_PENDING_ACKS = 128;
const ACK_TTL_MS = 120000;
const MAX_PREVIEW_CHARS = 12000;

function opposite(direction) { return direction === 'write' ? 'read' : 'write'; }
function clip(value, limit = MAX_PREVIEW_CHARS) {
  const text = String(value);
  return text.length > limit ? text.slice(0, limit) + '\n… [truncated]' : text;
}
function safeJson(value) {
  try { return JSON.stringify(value, null, 2); }
  catch (e) { return String(value); }
}

export function parseSocketIoPacket(packet) {
  if (typeof packet !== 'string' || packet.length < 1) return null;
  let at = 0;
  const type = Number(packet[at++]);
  if (!Number.isInteger(type) || type < 0 || type > 6) return null;

  let attachments = 0;
  if (type === 5 || type === 6) {
    const start = at;
    while (at < packet.length && packet.charCodeAt(at) >= 48 && packet.charCodeAt(at) <= 57) at++;
    if (at === start || packet[at] !== '-') return null;
    attachments = Number(packet.slice(start, at));
    if (!Number.isSafeInteger(attachments) || attachments < 0 || attachments > 64) return null;
    at++;
  }

  let namespace = '/';
  if (packet[at] === '/') {
    const comma = packet.indexOf(',', at);
    if (comma < 0) return null;
    namespace = packet.slice(at, comma);
    if (!namespace || namespace.length > 256 || /[\s,]/.test(namespace)) return null;
    at = comma + 1;
  }

  const ackStart = at;
  while (at < packet.length && packet.charCodeAt(at) >= 48 && packet.charCodeAt(at) <= 57) at++;
  const ackId = at > ackStart ? packet.slice(ackStart, at) : null;
  if (ackId !== null && ackId.length > 20) return null;

  const jsonText = packet.slice(at);
  let data;
  if (jsonText.length) {
    try { data = JSON.parse(jsonText); }
    catch (e) {
      // Binary packet attachments are intentionally not parsed as JSON until
      // all attachment reconstruction is implemented.
      if (type !== 5 && type !== 6) return null;
    }
  } else if ([2, 3, 4, 5, 6].includes(type)) {
    return null;
  }

  if ((type === 2 || type === 5) && (!Array.isArray(data) || typeof data[0] !== 'string')) return null;
  if ((type === 3 || type === 6) && !Array.isArray(data)) return null;
  if (type === 0 && data !== undefined && (data === null || typeof data !== 'object' || Array.isArray(data))) return null;
  if (type === 4 && (data === null || typeof data !== 'object' || Array.isArray(data))) return null;

  return { type, namespace, ackId, attachments, data, jsonText };
}

export function parseEngineIoPacket(text) {
  if (typeof text !== 'string' || text.length < 1) return null;
  const type = text[0];
  if (!'0123456'.includes(type)) return null;
  const payload = text.slice(1);
  if (type === '4') {
    const socket = parseSocketIoPacket(payload);
    return socket ? { type: 'message', payload, socket } : null;
  }
  if (type === '0') {
    let open;
    try { open = JSON.parse(payload); } catch (e) { return null; }
    if (!open || typeof open !== 'object' || Array.isArray(open)) return null;
    return { type: 'open', payload, open };
  }
  if (type === '2') return { type: 'ping', payload };
  if (type === '3') return { type: 'pong', payload };
  if (type === '1') return { type: 'close', payload };
  if (type === '5') return { type: 'upgrade', payload };
  if (type === '6') return { type: 'noop', payload };
  return null;
}

export class SocketIoMonitor {
  constructor() {
    this.pendingAcks = new Map();
    this.pings = new Map();
    this.pendingBinary = new Map();
  }
  static isStrongSignature(text) {
    const packet = parseEngineIoPacket(text);
    if (!packet) return false;
    if (packet.type === 'message' && packet.socket.type === 2) return true;
    if (packet.type === 'open') {
      const o = packet.open;
      return typeof o.sid === 'string' && o.sid.length > 0 &&
        Number.isFinite(o.pingInterval) && o.pingInterval > 0 &&
        Number.isFinite(o.pingTimeout) && o.pingTimeout > 0;
    }
    return false;
  }
  prune(now) {
    for (const [key, value] of this.pendingAcks) if (now - value.at > ACK_TTL_MS) this.pendingAcks.delete(key);
    for (const [key, value] of this.pings) if (now - value.at > ACK_TTL_MS) this.pings.delete(key);
    for (const [key, value] of this.pendingBinary) if (now - value.at > ACK_TTL_MS) this.pendingBinary.delete(key);
  }
  process(text, direction, timeMs) {
    const packet = parseEngineIoPacket(text);
    if (!packet) return null;
    const now = Number.isFinite(timeMs) ? timeMs : Date.now();
    this.prune(now);
    const arrow = direction === 'write' ? 'client → server' : 'server → client';
    const details = ['Engine.IO packet=' + packet.type + ' (version not established by this capture)', 'direction=' + arrow];
    let title = 'Engine.IO ' + packet.type.toUpperCase();
    let recognized = true;

    if (packet.type === 'open') {
      const o = packet.open;
      title = 'Engine.IO OPEN';
      details.push('sid=' + String(o.sid || 'unknown'));
      if (Array.isArray(o.upgrades)) details.push('upgrades=' + o.upgrades.join(', '));
      if (Number.isFinite(o.pingInterval)) details.push('pingInterval=' + o.pingInterval + ' ms');
      if (Number.isFinite(o.pingTimeout)) details.push('pingTimeout=' + o.pingTimeout + ' ms');
      if (o.maxPayload !== undefined) details.push('maxPayload=' + String(o.maxPayload));
      details.push('handshake JSON:\n' + clip(safeJson(o), 4096));
    } else if (packet.type === 'ping') {
      title = 'Engine.IO PING';
      const key = direction + '|' + packet.payload;
      this.pings.set(key, { at: now, direction, payload: packet.payload });
      while (this.pings.size > 16) this.pings.delete(this.pings.keys().next().value);
      details.push('payload=' + JSON.stringify(packet.payload));
      details.push('waiting for PONG in the opposite direction');
    } else if (packet.type === 'pong') {
      title = 'Engine.IO PONG';
      const key = opposite(direction) + '|' + packet.payload;
      const ping = this.pings.get(key);
      if (ping) {
        details.push('heartbeat RTT=' + Math.max(0, now - ping.at) + ' ms');
        this.pings.delete(key);
      } else details.push('matching PING was not observed in this capture window');
      details.push('payload=' + JSON.stringify(packet.payload));
    } else if (packet.type === 'message') {
      const s = packet.socket;
      const names = ['CONNECT', 'DISCONNECT', 'EVENT', 'ACK', 'CONNECT_ERROR', 'BINARY_EVENT', 'BINARY_ACK'];
      title = 'Socket.IO ' + names[s.type] + ' ' + s.namespace;
      details.push('Socket.IO packet=' + names[s.type] + ' (' + s.type + ')');
      details.push('namespace=' + s.namespace);
      if (s.ackId !== null) details.push('ackId=' + s.ackId);
      if (s.attachments) details.push('binary attachments expected=' + s.attachments + ' (not reassembled yet)');

      if (s.type === 2 || s.type === 5) {
        const eventName = s.data[0];
        title += ' · ' + eventName;
        details.push('event=' + eventName);
        details.push('arguments=' + clip(safeJson(s.data.slice(1))));
        if (s.attachments > 0) this.pendingBinary.set(direction, { at: now, namespace: s.namespace, event: eventName,
          ackId: s.ackId, expected: s.attachments, index: 0, kind: 'BINARY_EVENT' });
        if (s.ackId !== null) {
          const key = direction + '|' + s.namespace + '|' + s.ackId;
          this.pendingAcks.set(key, { at: now, event: eventName, namespace: s.namespace, direction });
          while (this.pendingAcks.size > MAX_PENDING_ACKS) this.pendingAcks.delete(this.pendingAcks.keys().next().value);
          details.push('ACK correlation=pending');
        }
      } else if (s.type === 3 || s.type === 6) {
        if (s.type === 6 && s.attachments > 0) this.pendingBinary.set(direction, { at: now, namespace: s.namespace,
          event: 'ACK', ackId: s.ackId, expected: s.attachments, index: 0, kind: 'BINARY_ACK' });
        const key = opposite(direction) + '|' + s.namespace + '|' + (s.ackId === null ? '' : s.ackId);
        const pending = this.pendingAcks.get(key);
        if (pending) {
          details.push('ACK matched event=' + pending.event + ' namespace=' + pending.namespace);
          details.push('ACK latency=' + Math.max(0, now - pending.at) + ' ms');
          this.pendingAcks.delete(key);
        } else details.push('ACK correlation=unmatched (request may predate capture)');
        details.push('result=' + clip(safeJson(s.data)));
      } else if (s.type === 0) {
        details.push('connect auth=' + clip(safeJson(s.data === undefined ? null : s.data)));
      } else if (s.type === 4) {
        details.push('connect error=' + clip(safeJson(s.data)));
      } else if (s.type === 1) {
        details.push('namespace disconnected');
      }
    } else {
      title = 'Engine.IO ' + packet.type.toUpperCase();
      details.push('payload=' + JSON.stringify(packet.payload));
      recognized = packet.type !== 'noop';
    }

    if (!recognized) return null;
    return { title, details, protocol: packet.type === 'message' ? 'Socket.IO' : 'Engine.IO',
      engineType: packet.type, socketType: packet.socket ? packet.socket.type : null };
  }
  binaryAttachment(bytes, direction, timeMs) {
    const pending = this.pendingBinary.get(direction);
    if (!pending || !(bytes instanceof Uint8Array)) return null;
    pending.index++;
    pending.at = Number.isFinite(timeMs) ? timeMs : Date.now();
    pending.remaining = Math.max(0, pending.expected - pending.index);
    const details = [
      'Socket.IO ' + pending.kind + ' attachment=' + pending.index + '/' + pending.expected,
      'namespace=' + pending.namespace,
      'event=' + pending.event,
      'bytes=' + bytes.length
    ];
    if (pending.ackId !== null && pending.ackId !== undefined) details.push('ackId=' + pending.ackId);
    if (pending.remaining === 0) {
      details.push('binary attachment sequence complete');
      this.pendingBinary.delete(direction);
    } else details.push('remaining attachments=' + pending.remaining);
    return { title: 'Socket.IO BINARY ATTACHMENT ' + pending.index + '/' + pending.expected + ' ' + pending.namespace,
      details, protocol: 'Socket.IO' };
  }
  reset() { this.pendingAcks.clear(); this.pings.clear(); this.pendingBinary.clear(); }
}
