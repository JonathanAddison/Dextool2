// Incremental HTTP/2 + HPACK decoder for plaintext bytes observed at TLS API boundaries.
// RFC 9113 framing and RFC 7541 HPACK (Appendix A static table / Appendix B Huffman codes).
// Bounded by connection, frame, header and body caps.
const PREFACE = [80,82,73,32,42,32,72,84,84,80,47,50,46,48,13,10,13,10,83,77,13,10,13,10];
const MAX_CONNECTIONS = 16;
const CONNECTION_TTL_MS = 120000;
const MAX_BUFFER_BYTES = 256 * 1024 + 64 * 1024 + 9;
const MAX_FRAME_BYTES = 256 * 1024;
const MAX_HEADER_BLOCK = 64 * 1024;
const MAX_HEADER_LIST = 64 * 1024;
const MAX_HEADERS = 128;
const MAX_DYNAMIC_TABLE = 64 * 1024;
const MAX_STREAMS = 32;
const MAX_BODY_BYTES = 64 * 1024;
const MAX_DECOMPRESSED_BODY_BYTES = 256 * 1024;
const MAX_PROTOCOL_EVENTS_PER_SECOND = 96;
const STATIC_TABLE = [
  [':authority', ''],
  [':method', 'GET'],
  [':method', 'POST'],
  [':path', '/'],
  [':path', '/index.html'],
  [':scheme', 'http'],
  [':scheme', 'https'],
  [':status', '200'],
  [':status', '204'],
  [':status', '206'],
  [':status', '304'],
  [':status', '400'],
  [':status', '404'],
  [':status', '500'],
  ['accept-charset', ''],
  ['accept-encoding', 'gzip, deflate'],
  ['accept-language', ''],
  ['accept-ranges', ''],
  ['accept', ''],
  ['access-control-allow-origin', ''],
  ['age', ''],
  ['allow', ''],
  ['authorization', ''],
  ['cache-control', ''],
  ['content-disposition', ''],
  ['content-encoding', ''],
  ['content-language', ''],
  ['content-length', ''],
  ['content-location', ''],
  ['content-range', ''],
  ['content-type', ''],
  ['cookie', ''],
  ['date', ''],
  ['etag', ''],
  ['expect', ''],
  ['expires', ''],
  ['from', ''],
  ['host', ''],
  ['if-match', ''],
  ['if-modified-since', ''],
  ['if-none-match', ''],
  ['if-range', ''],
  ['if-unmodified-since', ''],
  ['last-modified', ''],
  ['link', ''],
  ['location', ''],
  ['max-forwards', ''],
  ['proxy-authenticate', ''],
  ['proxy-authorization', ''],
  ['range', ''],
  ['referer', ''],
  ['refresh', ''],
  ['retry-after', ''],
  ['server', ''],
  ['set-cookie', ''],
  ['strict-transport-security', ''],
  ['transfer-encoding', ''],
  ['user-agent', ''],
  ['vary', ''],
  ['via', ''],
  ['www-authenticate', '']
];
const HUFFMAN_CODES = [
  8184, 8388568, 268435426, 268435427, 268435428, 268435429, 268435430, 268435431,
  268435432, 16777194, 1073741820, 268435433, 268435434, 1073741821, 268435435, 268435436,
  268435437, 268435438, 268435439, 268435440, 268435441, 268435442, 1073741822, 268435443,
  268435444, 268435445, 268435446, 268435447, 268435448, 268435449, 268435450, 268435451,
  20, 1016, 1017, 4090, 8185, 21, 248, 2042,
  1018, 1019, 249, 2043, 250, 22, 23, 24,
  0, 1, 2, 25, 26, 27, 28, 29,
  30, 31, 92, 251, 32764, 32, 4091, 1020,
  8186, 33, 93, 94, 95, 96, 97, 98,
  99, 100, 101, 102, 103, 104, 105, 106,
  107, 108, 109, 110, 111, 112, 113, 114,
  252, 115, 253, 8187, 524272, 8188, 16380, 34,
  32765, 3, 35, 4, 36, 5, 37, 38,
  39, 6, 116, 117, 40, 41, 42, 7,
  43, 118, 44, 8, 9, 45, 119, 120,
  121, 122, 123, 32766, 2044, 16381, 8189, 268435452,
  1048550, 4194258, 1048551, 1048552, 4194259, 4194260, 4194261, 8388569,
  4194262, 8388570, 8388571, 8388572, 8388573, 8388574, 16777195, 8388575,
  16777196, 16777197, 4194263, 8388576, 16777198, 8388577, 8388578, 8388579,
  8388580, 2097116, 4194264, 8388581, 4194265, 8388582, 8388583, 16777199,
  4194266, 2097117, 1048553, 4194267, 4194268, 8388584, 8388585, 2097118,
  8388586, 4194269, 4194270, 16777200, 2097119, 4194271, 8388587, 8388588,
  2097120, 2097121, 4194272, 2097122, 8388589, 4194273, 8388590, 8388591,
  1048554, 4194274, 4194275, 4194276, 8388592, 4194277, 4194278, 8388593,
  67108832, 67108833, 1048555, 524273, 4194279, 8388594, 4194280, 33554412,
  67108834, 67108835, 67108836, 134217694, 134217695, 67108837, 16777201, 33554413,
  524274, 2097123, 67108838, 134217696, 134217697, 67108839, 134217698, 16777202,
  2097124, 2097125, 67108840, 67108841, 268435453, 134217699, 134217700, 134217701,
  1048556, 16777203, 1048557, 2097126, 4194281, 2097127, 2097128, 8388595,
  4194282, 4194283, 33554414, 33554415, 16777204, 16777205, 67108842, 8388596,
  67108843, 134217702, 67108844, 67108845, 134217703, 134217704, 134217705, 134217706,
  134217707, 268435454, 134217708, 134217709, 134217710, 134217711, 134217712, 67108846,
  1073741823
];
const HUFFMAN_LENGTHS = [
  13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28,
  28, 28, 28, 28, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 28,
  6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6,
  5, 5, 5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10,
  13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
  7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6,
  15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6, 6, 5,
  6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28,
  20, 22, 20, 20, 22, 22, 22, 23, 22, 23, 23, 23, 23, 23, 24, 23,
  24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24,
  22, 21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23,
  21, 21, 22, 21, 23, 22, 23, 23, 20, 22, 22, 22, 23, 22, 22, 23,
  26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25,
  19, 21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27,
  20, 24, 20, 21, 22, 21, 21, 23, 22, 22, 25, 25, 24, 24, 26, 23,
  26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
  30
];

function utf8ByteLength(value) {
  let n = 0;
  for (let i = 0; i < value.length; i++) {
    const c = value.charCodeAt(i);
    if (c < 0x80) n++;
    else if (c < 0x800) n += 2;
    else if (c >= 0xd800 && c <= 0xdbff && i + 1 < value.length && value.charCodeAt(i + 1) >= 0xdc00 && value.charCodeAt(i + 1) <= 0xdfff) { n += 4; i++; }
    else n += 3;
  }
  return n;
}

function utf8(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length;) {
    const a = bytes[i++];
    if (a < 0x80) { out += String.fromCharCode(a); continue; }
    let cp = 0xfffd, need = 0;
    if (a >= 0xc2 && a <= 0xdf) { cp = a & 31; need = 1; }
    else if (a >= 0xe0 && a <= 0xef) { cp = a & 15; need = 2; }
    else if (a >= 0xf0 && a <= 0xf4) { cp = a & 7; need = 3; }
    else { out += '\ufffd'; continue; }
    if (i + need > bytes.length) { out += '\ufffd'; break; }
    let valid = true;
    for (let j = 0; j < need; j++) {
      const b = bytes[i + j];
      if ((b & 0xc0) !== 0x80) { valid = false; break; }
      cp = (cp << 6) | (b & 63);
    }
    if (!valid || (need === 1 && cp < 0x80) || (need === 2 && (cp < 0x800 || (cp >= 0xd800 && cp <= 0xdfff))) ||
        (need === 3 && (cp < 0x10000 || cp > 0x10ffff))) {
      out += '\ufffd'; continue;
    }
    i += need;
    if (cp <= 0xffff) out += String.fromCharCode(cp);
    else { cp -= 0x10000; out += String.fromCharCode(0xd800 + (cp >> 10), 0xdc00 + (cp & 1023)); }
  }
  return out;
}

const HUFFMAN_ROOT = (() => {
  const root = { z: -1, o: -1, s: -1 };
  const nodes = [root];
  for (let sym = 0; sym < HUFFMAN_CODES.length; sym++) {
    let node = 0;
    const code = HUFFMAN_CODES[sym], bits = HUFFMAN_LENGTHS[sym];
    for (let bit = bits - 1; bit >= 0; bit--) {
      const one = ((code >>> bit) & 1) !== 0;
      const key = one ? 'o' : 'z';
      if (nodes[node][key] < 0) {
        nodes[node][key] = nodes.length;
        nodes.push({ z: -1, o: -1, s: -1 });
      }
      node = nodes[node][key];
    }
    if (nodes[node].s !== -1) throw new Error('duplicate HPACK Huffman code');
    nodes[node].s = sym;
  }
  return nodes;
})();

function decodeHuffman(input) {
  const out = [];
  let node = 0, tailBits = 0, tailValue = 0;
  for (let i = 0; i < input.length; i++) {
    const byte = input[i];
    for (let bit = 7; bit >= 0; bit--) {
      const one = (byte >>> bit) & 1;
      tailBits++;
      tailValue = ((tailValue << 1) | one) & 0xff;
      node = HUFFMAN_ROOT[node][one ? 'o' : 'z'];
      if (node < 0) throw new Error('invalid HPACK Huffman code');
      const sym = HUFFMAN_ROOT[node].s;
      if (sym >= 0) {
        if (sym === 256) throw new Error('HPACK EOS symbol in string');
        out.push(sym);
        if (out.length > MAX_HEADER_LIST) throw new Error('HPACK string too large');
        node = 0; tailBits = 0; tailValue = 0;
      }
    }
  }
  // RFC 7541: padding is at most seven bits and consists only of EOS-prefix 1s.
  if (node !== 0 && (tailBits > 7 || tailValue !== ((1 << tailBits) - 1))) {
    throw new Error('invalid HPACK Huffman padding');
  }
  return out;
}

function readInteger(bytes, pos, prefixBits) {
  if (pos >= bytes.length) throw new Error('truncated HPACK integer');
  const mask = (1 << prefixBits) - 1;
  let value = bytes[pos] & mask;
  pos++;
  if (value < mask) return { value, pos };
  let shift = 0;
  for (let n = 0; n < 5; n++) {
    if (pos >= bytes.length) throw new Error('truncated HPACK integer continuation');
    const b = bytes[pos++];
    value += (b & 127) * Math.pow(2, shift);
    if (value > 0x7fffffff) throw new Error('HPACK integer overflow');
    if ((b & 128) === 0) return { value, pos };
    shift += 7;
  }
  throw new Error('HPACK integer too long');
}

function readString(bytes, pos) {
  if (pos >= bytes.length) throw new Error('truncated HPACK string');
  const huffman = (bytes[pos] & 128) !== 0;
  const n = readInteger(bytes, pos, 7);
  if (n.value > MAX_HEADER_LIST || n.pos + n.value > bytes.length) throw new Error('invalid HPACK string length');
  const raw = bytes.slice(n.pos, n.pos + n.value);
  return { value: utf8(huffman ? decodeHuffman(raw) : raw), pos: n.pos + n.value };
}

class HpackDecoder {
  constructor() {
    this.dynamic = [];
    this.dynamicSize = 0;
    this.allowedSize = 4096;
    this.currentMax = 4096;
    this.desynced = false;
    this.unknownTail = false;
    this.limitUncertain = false;
    this.needsSizeUpdate = false;
    this.lastIncomplete = false;
  }
  snapshot() {
    return {
      dynamic: this.dynamic.slice(), dynamicSize: this.dynamicSize,
      allowedSize: this.allowedSize, currentMax: this.currentMax,
      desynced: this.desynced, unknownTail: this.unknownTail,
      limitUncertain: this.limitUncertain, needsSizeUpdate: this.needsSizeUpdate
    };
  }
  restore(state) {
    this.dynamic = state.dynamic;
    this.dynamicSize = state.dynamicSize;
    this.allowedSize = state.allowedSize;
    this.currentMax = state.currentMax;
    this.desynced = state.desynced;
    this.unknownTail = state.unknownTail;
    this.limitUncertain = state.limitUncertain;
    this.needsSizeUpdate = state.needsSizeUpdate;
  }
  setAllowedSize(n) {
    this.allowedSize = Math.min(MAX_DYNAMIC_TABLE, Math.max(0, n));
    // SETTINGS_HEADER_TABLE_SIZE changes the peer's encoder limit only after
    // its SETTINGS acknowledgement. The HPACK table itself changes when the
    // encoder sends a size update at the beginning of a subsequent block.
    if (!this.limitUncertain && this.currentMax > this.allowedSize) this.needsSizeUpdate = true;
  }
  markDesynced(preserveKnownPrefix = false) {
    if (!preserveKnownPrefix) {
      this.dynamic = [];
      this.dynamicSize = 0;
    }
    if (!this.unknownTail) this.dynamic.push(null);
    this.unknownTail = true;
    this.desynced = true;
  }
  markUnknownSettings() {
    // The capture missed the SETTINGS/ACK history, so even the negotiated
    // encoder table limit is unknown. Do not resolve dynamic indexes until
    // an explicit table-size update (or a full table reset) is observed.
    this.dynamic = [null];
    this.dynamicSize = 0;
    this.allowedSize = MAX_DYNAMIC_TABLE;
    this.currentMax = MAX_DYNAMIC_TABLE;
    this.unknownTail = true;
    this.desynced = true;
    this.limitUncertain = true;
    this.needsSizeUpdate = false;
  }
  clearTable() {
    this.dynamic = [];
    this.dynamicSize = 0;
    this.unknownTail = false;
    this.desynced = false;
  }
  evict() {
    while (this.dynamicSize > this.currentMax && this.dynamic.length) {
      const old = this.dynamic.pop();
      if (old) this.dynamicSize -= old.size;
    }
    if (this.dynamicSize < 0) this.dynamicSize = 0;
  }
  setCurrentSize(n) {
    this.currentMax = n;
    this.limitUncertain = false;
    if (n === 0) {
      this.clearTable();
      return;
    }
    if (this.unknownTail) {
      // The unknown entries are older than the known prefix and are evicted
      // first. If the known prefix alone fills the new table, the unknown tail
      // is provably gone and normal synchronized eviction can resume.
      if (this.dynamicSize >= n) {
        const marker = this.dynamic.indexOf(null);
        this.dynamic = marker < 0 ? this.dynamic : this.dynamic.slice(0, marker);
        this.unknownTail = false;
        this.desynced = false;
        this.evict();
      }
      return;
    }
    this.evict();
  }
  add(name, value) {
    const size = utf8ByteLength(name) + utf8ByteLength(value) + 32;
    if (size > this.currentMax) {
      // RFC 7541 §4.4: an entry larger than the maximum empties the table.
      this.clearTable();
      return;
    }
    if (this.limitUncertain) {
      // The actual table maximum could be lower than our local safety cap.
      // Preserve the fact that an unknown entry was inserted, not its value.
      this.addUnknown();
      return;
    }
    this.dynamic.unshift({ name, value, size });
    this.dynamicSize += size;
    if (this.unknownTail && this.dynamicSize >= this.currentMax) {
      const marker = this.dynamic.indexOf(null);
      this.dynamic = marker < 0 ? this.dynamic : this.dynamic.slice(0, marker);
      this.unknownTail = false;
      this.desynced = false;
    }
    if (!this.unknownTail) this.evict();
  }
  addUnknown() {
    if (this.currentMax === 0) {
      this.clearTable();
      return;
    }
    // An incremental literal whose indexed name was itself unavailable still
    // inserts one dynamic-table entry. Keep an unknown slot at index 62 so
    // subsequent known entries retain correct relative indexes.
    this.dynamic = [null];
    this.dynamicSize = 0;
    this.unknownTail = true;
    this.desynced = true;
  }
  get(index) {
    if (index <= 0) throw new Error('HPACK index zero');
    if (index <= STATIC_TABLE.length) {
      const e = STATIC_TABLE[index - 1];
      return { name: e[0], value: e[1] };
    }
    const e = this.dynamic[index - STATIC_TABLE.length - 1];
    if (!e) throw new Error('HPACK index out of range: ' + index);
    return { name: e.name, value: e.value };
  }
  decode(block) {
    this.lastIncomplete = false;
    const before = this.snapshot();
    if (this.desynced) {
      try { return this.decodeBestEffort(block); }
      catch (e) { this.restore(before); throw e; }
    }
    try {
      return this.decodeStrict(block);
    } catch (e) {
      // decodeStrict may have applied earlier incremental literals in the same
      // block. Restore before reparsing so the best-effort pass inserts them
      // exactly once.
      this.restore(before);
      const match = /HPACK index out of range: (\d+)/.exec(String(e && e.message || e));
      if (!match || Number(match[1]) <= STATIC_TABLE.length) throw e;
      this.markDesynced(true);
      this.lastIncomplete = true;
      return this.decodeBestEffort(block);
    }
  }
  decodeStrict(block) {
    const headers = [];
    let pos = 0, listSize = 0, sawHeader = false, sawSizeUpdate = false;
    while (pos < block.length) {
      const first = block[pos];
      let name = '', value = '';
      if (first & 128) {
        if (this.needsSizeUpdate && !sawSizeUpdate) throw new Error('HPACK table size update required after SETTINGS acknowledgement');
        const n = readInteger(block, pos, 7); pos = n.pos;
        const e = this.get(n.value); name = e.name; value = e.value;
      } else if ((first & 224) === 32) {
        if (sawHeader) throw new Error('HPACK table size update after header field');
        const n = readInteger(block, pos, 5); pos = n.pos;
        if (n.value > this.allowedSize || n.value > MAX_DYNAMIC_TABLE) throw new Error('HPACK table size exceeds limit');
        this.setCurrentSize(n.value);
        this.needsSizeUpdate = false;
        sawSizeUpdate = true;
        continue;
      } else {
        if (this.needsSizeUpdate && !sawSizeUpdate) throw new Error('HPACK table size update required after SETTINGS acknowledgement');
        const incremental = (first & 192) === 64;
        const prefix = incremental ? 6 : 4;
        const n = readInteger(block, pos, prefix); pos = n.pos;
        if (n.value === 0) {
          const s = readString(block, pos); name = s.value; pos = s.pos;
        } else name = this.get(n.value).name;
        const v = readString(block, pos); value = v.value; pos = v.pos;
        if (incremental) this.add(name, value);
      }
      sawHeader = true;
      listSize += utf8ByteLength(name) + utf8ByteLength(value) + 32;
      if (listSize > MAX_HEADER_LIST || headers.length >= MAX_HEADERS) throw new Error('HPACK header list limit exceeded');
      headers.push([name, value]);
    }
    if (this.needsSizeUpdate && !sawSizeUpdate) throw new Error('HPACK table size update missing after SETTINGS acknowledgement');
    return headers;
  }
  decodeBestEffort(block) {
    const headers = [];
    let pos = 0, listSize = 0, sawHeader = false, sawSizeUpdate = false;
    this.lastIncomplete = false;
    while (pos < block.length) {
      const first = block[pos];
      let name = '', value = '', nameKnown = true;
      if (first & 128) {
        const n = readInteger(block, pos, 7); pos = n.pos;
        try {
          const e = this.get(n.value);
          name = e.name; value = e.value;
        } catch (e) {
          this.lastIncomplete = true;
          sawHeader = true;
          continue;
        }
      } else if ((first & 224) === 32) {
        if (sawHeader) throw new Error('HPACK table size update after header field');
        const n = readInteger(block, pos, 5); pos = n.pos;
        if (n.value > this.allowedSize || n.value > MAX_DYNAMIC_TABLE) throw new Error('HPACK table size exceeds limit');
        this.setCurrentSize(n.value);
        this.needsSizeUpdate = false;
        sawSizeUpdate = true;
        continue;
      } else {
        const incremental = (first & 192) === 64;
        const n = readInteger(block, pos, incremental ? 6 : 4); pos = n.pos;
        if (n.value === 0) {
          const s = readString(block, pos); name = s.value; pos = s.pos;
        } else {
          try { name = this.get(n.value).name; }
          catch (e) { nameKnown = false; this.lastIncomplete = true; }
        }
        const v = readString(block, pos); value = v.value; pos = v.pos;
        if (incremental) {
          if (nameKnown) this.add(name, value);
          else this.addUnknown();
        }
      }
      sawHeader = true;
      if (!nameKnown) continue;
      listSize += utf8ByteLength(name) + utf8ByteLength(value) + 32;
      if (listSize > MAX_HEADER_LIST || headers.length >= MAX_HEADERS) throw new Error('HPACK header list limit exceeded');
      headers.push([name, value]);
    }
    if (this.needsSizeUpdate && !sawSizeUpdate) throw new Error('HPACK table size update missing after SETTINGS acknowledgement');
    return headers;
  }
}
function concat(a, b) {
  if (!a.length) return b.slice();
  if (!b.length) return a;
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0); out.set(b, a.length); return out;
}
function readU24(b, p) { return (b[p] << 16) | (b[p + 1] << 8) | b[p + 2]; }
function readU32(b, p) { return (((b[p] << 24) | (b[p + 1] << 16) | (b[p + 2] << 8) | b[p + 3]) >>> 0); }
function hex(n) { return '0x' + (n >>> 0).toString(16); }
function opposite(d) { return d === 'write' ? 'read' : 'write'; }
function safeJson(value) { try { return JSON.stringify(value); } catch (e) { return String(value); } }

function makeDirection() {
  return {
    buffer: new Uint8Array(0), prefaceChecked: false, synced: false, skipRemaining: 0, stack: [], timeMs: 0,
    hpack: new HpackDecoder(), continuation: null, maxFrameSize: 16384
  };
}

function directionAfterCaptureGap(previous) {
  const next = makeDirection();
  // MAX_FRAME_SIZE is negotiated by the peer and may still be known even when
  // bytes in this direction were lost. Preserve that parser bound, but never
  // preserve framing or HPACK state across a missing byte range.
  if (previous && Number.isInteger(previous.maxFrameSize)) next.maxFrameSize = previous.maxFrameSize;
  if (previous) next.prefaceChecked = previous.prefaceChecked;
  next.hpack.markDesynced();
  return next;
}

function makeConnection(meta, now) {
  return {
    key: '', fd: meta.fd, host: meta.host, protocol: 'unknown', created: now, lastUsed: now,
    dirs: { write: makeDirection(), read: makeDirection() },
    streams: new Map(), settings: { write: {}, read: {} },
    pendingSettings: { write: [], read: [] }, settingsSequenceKnown: false
  };
}

function plainBodyPreview(bytes, headers) {
  const type = (headers['content-type'] || '').toLowerCase();
  if (type.includes('json') || type.startsWith('text/') || type.includes('xml') || type.includes('javascript')) {
    const text = utf8(bytes);
    try { return 'JSON/text (' + bytes.length + ' bytes):\n' + JSON.stringify(JSON.parse(text), null, 2).slice(0, 12000); }
    catch (e) { return 'Text (' + bytes.length + ' bytes):\n' + text.slice(0, 12000); }
  }
  const n = Math.min(bytes.length, 96);
  const hexBytes = [];
  for (let i = 0; i < n; i++) hexBytes.push(bytes[i].toString(16).padStart(2, '0'));
  return 'Binary (' + bytes.length + ' bytes); preview=' + hexBytes.join(' ') + (bytes.length > n ? ' …' : '');
}

function bodyPreview(bytes, headers, decoded = null, bodyTruncated = false) {
  if (!bytes.length) return 'Body: 0 bytes.';
  const codings = String(headers['content-encoding'] || 'identity').toLowerCase()
    .split(',').map(value => value.trim()).filter(value => value && value !== 'identity');
  if (!codings.length) return 'Body: ' + bytes.length + ' bytes; ' + plainBodyPreview(bytes, headers);
  const encoding = codings.join(', ');
  if (bodyTruncated) return 'Body: ' + bytes.length + ' captured bytes; content-encoding=' + encoding +
    '; decompression skipped because the captured body is truncated.';
  if (!decoded || decoded.status === 'unavailable') {
    return 'Body: ' + bytes.length + ' captured bytes; content-encoding=' + encoding +
      '; decompression is not performed by the TLS agent.';
  }
  if (decoded.status !== 'decoded') {
    return 'Body: ' + bytes.length + ' captured bytes; content-encoding=' + encoding +
      '; decompression ' + decoded.status + ': ' + (decoded.message || 'unknown error') +
      '; original compressed bytes retained.';
  }
  return 'Body: ' + bytes.length + ' raw compressed bytes; content-encoding=' + encoding +
    '; decoded=' + decoded.bytes.length + ' bytes.\n' + plainBodyPreview(decoded.bytes, headers);
}

function appendBody(part, bytes) {
  const room = Math.max(0, MAX_BODY_BYTES - part.body.length);
  const n = Math.min(room, bytes.length);
  if (n) part.body = concat(part.body, bytes.slice(0, n));
  if (n < bytes.length) part.bodyTruncated = true;
}

export class Http2Decoder {
  constructor(onEvent, options = {}) {
    if (typeof onEvent !== 'function') throw new Error('HTTP/2 decoder requires an event callback');
    this.onEvent = onEvent;
    this.connections = new Map();
    this.maxConnections = options.maxConnections || MAX_CONNECTIONS;
    this.onWebSocketData = typeof options.onWebSocketData === 'function' ? options.onWebSocketData : null;
    this.onWebSocketClose = typeof options.onWebSocketClose === 'function' ? options.onWebSocketClose : null;
    this.decompressBody = typeof options.decompressBody === 'function' ? options.decompressBody : null;
    this.eventCount = 0;
    this.eventSecond = 0;
  }
  emit(conn, text, preview, extra = {}) {
    const sec = Math.floor(Date.now() / 1000);
    if (sec !== this.eventSecond) { this.eventSecond = sec; this.eventCount = 0; }
    if (this.eventCount >= MAX_PROTOCOL_EVENTS_PER_SECOND && !extra.network) return;
    if (!extra.network) this.eventCount++;
    try { this.onEvent({ text, preview: preview || '', stack: [], ...extra }); } catch (e) { /* monitor must not affect target */ }
  }
  connection(meta) {
    const now = Date.now();
    for (const [key, c] of this.connections) {
      if (now - c.lastUsed > CONNECTION_TTL_MS) { this.closeTunnels(c); this.connections.delete(key); }
    }
    const key = String(meta.sslKey || '') + '|' + String(meta.fd === undefined ? -1 : meta.fd);
    let c = this.connections.get(key);
    if (!c) {
      if (this.connections.size >= this.maxConnections) {
        let oldestKey = null, oldest = Infinity;
        for (const [k, v] of this.connections) if (v.lastUsed < oldest) { oldest = v.lastUsed; oldestKey = k; }
        if (oldestKey !== null) { this.closeTunnels(this.connections.get(oldestKey)); this.connections.delete(oldestKey); }
      }
      c = makeConnection(meta, now); c.key = key; this.connections.set(key, c);
    }
    c.lastUsed = now;
    if (meta.host) c.host = meta.host;
    if (meta.fd !== undefined) c.fd = meta.fd;
    return c;
  }
  feed(meta) {
    if (!meta || (meta.direction !== 'read' && meta.direction !== 'write') || !(meta.bytes instanceof Uint8Array)) return;
    const c = this.connection(meta);
    const d = c.dirs[meta.direction];
    if (Array.isArray(meta.stack) && meta.stack.length) d.stack = meta.stack.slice(0, 16);
    d.timeMs = Number.isFinite(meta.timeMs) ? meta.timeMs : Date.now();
    if (meta.totalLength > meta.bytes.length) {
      this.emit(c, 'HTTP/2 capture gap fd=' + c.fd + ' direction=' + meta.direction,
        'TLS payload was truncated (' + meta.bytes.length + '/' + meta.totalLength + '). HTTP/2 framing and HPACK state for this connection were reset to avoid decoding across missing bytes.');
      this.closeTunnels(c);
      c.dirs[meta.direction] = directionAfterCaptureGap(d);
      const peerDirection = c.dirs[opposite(meta.direction)];
      peerDirection.hpack.markUnknownSettings();
      peerDirection.maxFrameSize = MAX_FRAME_BYTES;
      c.pendingSettings = { write: [], read: [] };
      c.settingsSequenceKnown = false;
      c.streams.clear();
      return;
    }
    if (!meta.bytes.length) return;
    d.buffer = concat(d.buffer, meta.bytes);
    if (d.buffer.length > MAX_BUFFER_BYTES) {
      this.emit(c, 'HTTP/2 buffer limit exceeded fd=' + c.fd + ' direction=' + meta.direction,
        'Pending frame bytes exceeded the configured incremental-buffer cap; parser state was reset.');
      this.closeTunnels(c);
      c.dirs[meta.direction] = directionAfterCaptureGap(d);
      const peerDirection = c.dirs[opposite(meta.direction)];
      peerDirection.hpack.markUnknownSettings();
      peerDirection.maxFrameSize = MAX_FRAME_BYTES;
      c.pendingSettings = { write: [], read: [] };
      c.settingsSequenceKnown = false;
      c.streams.clear(); return;
    }
    this.parse(c, meta.direction);
  }
  parse(c, direction) {
    const d = c.dirs[direction];
    while (true) {
      if (d.skipRemaining > 0) {
        const n = Math.min(d.skipRemaining, d.buffer.length);
        d.buffer = d.buffer.slice(n); d.skipRemaining -= n;
        if (d.skipRemaining > 0) return;
      }
      if (!d.prefaceChecked && direction === 'write') {
        const n = Math.min(d.buffer.length, PREFACE.length);
        let prefix = true;
        for (let i = 0; i < n; i++) if (d.buffer[i] !== PREFACE[i]) { prefix = false; break; }
        if (prefix && d.buffer.length < PREFACE.length) return;
        if (prefix && d.buffer.length >= PREFACE.length) {
          d.buffer = d.buffer.slice(PREFACE.length);
          this.emit(c, 'HTTP/2 connection preface fd=' + c.fd, 'Client connection preface observed.');
          d.synced = true;
          c.settingsSequenceKnown = true;
          c.protocol = 'HTTP/2'; c.protocolEvidence = 'client-preface';
        }
        d.prefaceChecked = true;
      }
      if (d.buffer.length < 9) return;
      const len = readU24(d.buffer, 0), type = d.buffer[3], flags = d.buffer[4];
      const stream = readU32(d.buffer, 5) & 0x7fffffff;
      if (d.continuation && (type !== 9 || stream !== d.continuation.stream)) {
        this.emit(c, 'HTTP/2 invalid CONTINUATION sequence fd=' + c.fd,
          'A header block was interrupted by a non-matching frame; HPACK state for this direction was reset.');
        d.continuation = null;
        d.hpack = new HpackDecoder();
        d.hpack.markDesynced();
      }
      const validType = type <= 9 || d.synced;
      const validStream = (type === 0 || type === 1 || type === 2 || type === 3 || type === 5 || type === 9) ? stream !== 0 : true;
      if (!validType || !validStream || len > 0xffffff) {
        if (!d.synced) { d.buffer = new Uint8Array(0); return; }
        this.emit(c, 'HTTP/2 invalid frame header fd=' + c.fd, 'Invalid type/stream combination; parser direction reset and HPACK marked incomplete.');
        c.dirs[direction] = directionAfterCaptureGap(d);
        const peerDirection = c.dirs[opposite(direction)];
        peerDirection.hpack.markUnknownSettings();
        peerDirection.maxFrameSize = MAX_FRAME_BYTES;
        c.pendingSettings = { write: [], read: [] };
        c.settingsSequenceKnown = false;
        c.streams.clear(); return;
      }
      if (!d.synced) {
        if ((type === 4 || type === 6 || type === 7) && stream !== 0) { d.buffer = new Uint8Array(0); return; }
        d.synced = true;
      }
      if (len > d.maxFrameSize || len > MAX_FRAME_BYTES) {
        d.buffer = d.buffer.slice(9); d.skipRemaining = len;
        if (type === 0 && stream !== 0) {
          const part = this.stream(c, stream)[direction];
          part.bodyTruncated = true;
          if (flags & 1) this.finish(c, direction, this.stream(c, stream));
        } else if (type === 1 || type === 5 || type === 9) {
          // The skipped bytes may contain HPACK insertions or a continuation fragment.
          d.continuation = null;
          d.hpack.markDesynced();
        } else if (type === 4) {
          // A skipped SETTINGS payload may have changed the opposite encoder's
          // HPACK table limit and/or frame-size limit. Treat that negotiation as
          // unknown rather than retaining stale values.
          const peerDirection = c.dirs[opposite(direction)];
          peerDirection.hpack.markUnknownSettings();
          peerDirection.maxFrameSize = MAX_FRAME_BYTES;
          c.settingsSequenceKnown = false;
          c.pendingSettings = { write: [], read: [] };
        }
        this.emit(c, 'HTTP/2 oversized frame ignored fd=' + c.fd + ' type=' + type + ' length=' + len,
          'Frame exceeds negotiated/configured parsing limit (' + d.maxFrameSize + '/' + MAX_FRAME_BYTES + ' bytes). Payload is skipped incrementally; affected stream/HPACK state is marked incomplete.');
        continue;
      }
      if (d.buffer.length < 9 + len) return;
      const payload = d.buffer.slice(9, 9 + len);
      d.buffer = d.buffer.slice(9 + len);
      try { this.frame(c, direction, d, type, flags, stream, payload); }
      catch (e) {
        this.emit(c, 'HTTP/2 decode error fd=' + c.fd + ' direction=' + direction,
          'Frame type=' + type + ' stream=' + stream + ': ' + String(e && e.message || e));
        d.continuation = null;
        // HPACK compression errors make subsequent header blocks on this direction unsafe.
        if (type === 1 || type === 5 || type === 9) { d.hpack = new HpackDecoder(); d.hpack.markDesynced(); }
        if (type === 4) {
          const peerDirection = c.dirs[opposite(direction)];
          peerDirection.hpack.markUnknownSettings();
          peerDirection.maxFrameSize = MAX_FRAME_BYTES;
          c.settingsSequenceKnown = false;
          c.pendingSettings = { write: [], read: [] };
        }
      }
    }
  }
  isHttp2(meta) {
    if (!meta) return false;
    const key = String(meta.sslKey || '') + '|' + String(meta.fd === undefined ? -1 : meta.fd);
    const c = this.connections.get(key);
    return !!c && c.protocol === 'HTTP/2' && !!c.protocolEvidence;
  }
  closeTunnels(c) {
    if (!c || !this.onWebSocketClose) return;
    for (const stream of c.streams.values()) {
      if (stream.h2WebSocketOpen) {
        try { this.onWebSocketClose({ sslKey: c.key.split('|')[0], fd: c.fd, stream: stream.id }); } catch (e) { /* ignore */ }
      }
    }
  }
  stream(c, id) {
    let s = c.streams.get(id);
    if (!s) {
      if (c.streams.size >= MAX_STREAMS) {
        const first = c.streams.keys().next();
        if (!first.done) {
          const evicted = c.streams.get(first.value);
          if (evicted && evicted.h2WebSocketOpen && this.onWebSocketClose) {
            try { this.onWebSocketClose({ sslKey: c.key.split('|')[0], fd: c.fd, stream: evicted.id }); } catch (e) { /* ignore */ }
          }
          c.streams.delete(first.value);
        }
      }
      s = { id, h2WebSocketCandidate: false, h2WebSocketOpen: false, write: { headers: Object.create(null), body: new Uint8Array(0), bodyTruncated: false, hpackPartial: false, hpackDesynced: false, bodyPreviewText: '', ended: false, stack: [] },
        read: { headers: Object.create(null), body: new Uint8Array(0), bodyTruncated: false, hpackPartial: false, hpackDesynced: false, bodyPreviewText: '', ended: false, stack: [] }, created: Date.now() };
      c.streams.set(id, s);
    }
    return s;
  }
  frame(c, direction, d, type, flags, stream, p) {
    if (type === 0) return this.data(c, direction, d, stream, flags, p);
    if (type === 1) return this.headers(c, direction, d, stream, flags, p, false);
    if (type === 2) {
      if (p.length !== 5) throw new Error('PRIORITY length must be 5');
      const dependency = readU32(p, 0) & 0x7fffffff;
      if (dependency === stream) throw new Error('PRIORITY self-dependency');
      this.emit(c, 'HTTP/2 PRIORITY stream=' + stream, 'dependency=' + dependency + ' weight=' + (p[4] + 1)); return;
    }
    if (type === 3) {
      if (p.length !== 4) throw new Error('RST_STREAM length must be 4');
      const code = readU32(p, 0);
      const resetStream = c.streams.get(stream);
      if (resetStream && resetStream.h2WebSocketOpen && this.onWebSocketClose) {
        try { this.onWebSocketClose({ sslKey: c.key.split('|')[0], fd: c.fd, stream }); } catch (e) { /* ignore */ }
      }
      c.streams.delete(stream);
      this.emit(c, 'HTTP/2 RST_STREAM stream=' + stream + ' error=' + hex(code), 'Stream reset by peer.'); return;
    }
    if (type === 4) {
      if (stream !== 0 || (flags & 1 ? p.length !== 0 : p.length % 6 !== 0)) throw new Error('invalid SETTINGS frame');
      c.protocol = 'HTTP/2'; c.protocolEvidence = 'SETTINGS';
      if (flags & 1) {
        const origin = opposite(direction);
        const queue = c.pendingSettings[origin];
        if (!c.settingsSequenceKnown || !queue.length) {
          c.dirs[direction].hpack.markUnknownSettings();
          c.dirs[direction].maxFrameSize = MAX_FRAME_BYTES;
          c.pendingSettings = { write: [], read: [] };
          c.settingsSequenceKnown = false;
          this.emit(c, 'HTTP/2 SETTINGS ACK ' + direction + ' (settings history unknown)',
            'The capture did not observe a complete client-preface/SETTINGS sequence. The peer encoder limits cannot be paired safely; HPACK dynamic fields remain unknown until a valid table reset or enough observed table activity restores state.');
          return;
        }
        const acknowledged = queue.shift();
        if (acknowledged.headerTableSize !== undefined) c.dirs[direction].hpack.setAllowedSize(acknowledged.headerTableSize);
        if (acknowledged.maxFrameSize !== undefined) c.dirs[direction].maxFrameSize = Math.min(acknowledged.maxFrameSize, MAX_FRAME_BYTES);
        this.emit(c, 'HTTP/2 SETTINGS ACK ' + direction,
          'Acknowledged peer SETTINGS from ' + origin + (acknowledged.headerTableSize !== undefined
            ? '; HEADER_TABLE_SIZE=' + acknowledged.headerTableSize : '') +
            (acknowledged.maxFrameSize !== undefined ? '; MAX_FRAME_SIZE=' + acknowledged.maxFrameSize : ''));
        return;
      }
      const applied = [];
      const pending = {};
      for (let i = 0; i < p.length; i += 6) {
        const id = (p[i] << 8) | p[i + 1], value = readU32(p, i + 2);
        if (id === 8 && value !== 0 && value !== 1) throw new Error('SETTINGS_ENABLE_CONNECT_PROTOCOL must be 0 or 1');
        if (id === 8 && value === 0 && c.settings[direction][8] === 1) throw new Error('SETTINGS_ENABLE_CONNECT_PROTOCOL cannot be disabled after being enabled');
        applied.push(id + '=' + value);
        c.settings[direction][id] = value;
        if (id === 1) pending.headerTableSize = value;
        if (id === 5) {
          if (value < 16384 || value > 16777215) throw new Error('SETTINGS_MAX_FRAME_SIZE out of range');
          pending.maxFrameSize = value;
        }
      }
      c.pendingSettings[direction].push(pending);
      this.emit(c, 'HTTP/2 SETTINGS ' + direction, applied.join(', ') || 'empty settings'); return;
    }
    if (type === 5) return this.pushPromise(c, direction, d, stream, flags, p);
    if (type === 6) {
      if (stream !== 0 || p.length !== 8) throw new Error('invalid PING frame');
      this.emit(c, 'HTTP/2 PING' + ((flags & 1) ? ' ACK' : ''), 'opaque=' + Array.from(p).map(x => x.toString(16).padStart(2, '0')).join('')); return;
    }
    if (type === 7) {
      if (stream !== 0 || p.length < 8) throw new Error('invalid GOAWAY frame');
      const last = readU32(p, 0) & 0x7fffffff, code = readU32(p, 4);
      this.emit(c, 'HTTP/2 GOAWAY last_stream=' + last + ' error=' + hex(code), 'Connection shutdown signalled by peer.');
      this.closeTunnels(c);
      c.streams.clear(); return;
    }
    if (type === 8) {
      if (p.length !== 4) throw new Error('invalid WINDOW_UPDATE frame');
      const inc = readU32(p, 0) & 0x7fffffff;
      if (inc === 0) throw new Error('WINDOW_UPDATE increment must not be zero');
      this.emit(c, 'HTTP/2 WINDOW_UPDATE ' + (stream ? 'stream=' + stream : 'connection') + ' increment=' + inc, ''); return;
    }
    if (type === 9) {
      const pending = d.continuation;
      if (!pending || pending.stream !== stream) throw new Error('unexpected CONTINUATION');
      this.appendHeaderFragment(c, direction, d, pending, p, flags); return;
    }
    this.emit(c, 'HTTP/2 frame type=' + type + ' stream=' + stream, 'Unknown extension frame; payload length=' + p.length);
  }
  stripPadding(p, flags, offset) {
    let start = offset || 0, end = p.length;
    if (flags & 8) {
      if (start >= p.length) throw new Error('missing pad length');
      const pad = p[start++];
      if (pad > end - start) throw new Error('invalid padding length');
      end -= pad;
    }
    return p.slice(start, end);
  }
  headers(c, direction, d, stream, flags, p, push) {
    let start = 0, end = p.length;
    if (flags & 8) {
      if (!p.length) throw new Error('missing HEADERS pad length');
      const pad = p[start++];
      if (pad > p.length - start) throw new Error('invalid HEADERS padding');
      end = p.length - pad;
    } else end = p.length;
    if (flags & 32) { if (end - start < 5) throw new Error('truncated HEADERS priority'); start += 5; }
    const fragment = p.slice(start, end);
    const pending = { stream, push, endStream: !push && (flags & 1) !== 0, promised: 0, block: new Uint8Array(0), stack: d.stack.slice(0, 16) };
    this.appendHeaderFragment(c, direction, d, pending, fragment, flags);
  }
  pushPromise(c, direction, d, stream, flags, p) {
    let start = 0, end = p.length;
    if (flags & 8) {
      if (!p.length) throw new Error('missing PUSH_PROMISE pad length');
      const pad = p[start++];
      if (pad > p.length - start - 4) throw new Error('invalid PUSH_PROMISE padding');
      end = p.length - pad;
    } else end = p.length;
    if (end - start < 4) throw new Error('truncated promised stream id');
    const promised = readU32(p, start) & 0x7fffffff; start += 4;
    const pending = { stream, push: true, promised, endStream: false, block: new Uint8Array(0), stack: d.stack.slice(0, 16) };
    this.appendHeaderFragment(c, direction, d, pending, p.slice(start, end), flags);
  }
  appendHeaderFragment(c, direction, d, pending, fragment, flags) {
    pending.block = concat(pending.block, fragment);
    if (pending.block.length > MAX_HEADER_BLOCK) throw new Error('HPACK header block exceeds cap');
    if (!(flags & 4)) { d.continuation = pending; return; }
    d.continuation = null;
    // The client connection preface is the only evidence that this monitor
    // observed the connection from its beginning. If the first header block is
    // seen without that preface, prior dynamic-table entries may exist even
    // when this block happens to use only static/literal representations.
    if (!c.settingsSequenceKnown && !d.hpack.desynced) d.hpack.markDesynced();
    const headers = d.hpack.decode(pending.block);
    if (headers.some(pair => pair[0].charAt(0) === ':')) {
      c.protocol = 'HTTP/2'; c.protocolEvidence = 'HTTP/2 pseudo-header';
    }
    const map = Object.create(null);
    for (const [k, v] of headers) {
      if (map[k] === undefined) map[k] = v;
      else if (k === 'set-cookie') map[k] = Array.isArray(map[k]) ? map[k].concat([v]) : [map[k], v];
      else if (k === 'cookie') map[k] += '; ' + v;
      else map[k] += ', ' + v;
    }
    const id = pending.push ? pending.promised : pending.stream;
    const s = this.stream(c, id);
    const part = s[direction];
    if (pending.stack && pending.stack.length) part.stack = pending.stack.slice(0, 16);
    const isTrailers = Object.keys(part.headers).length > 0 && !Object.keys(map).some(k => k.charAt(0) === ':');
    if (isTrailers) Object.assign(part.headers, map); else part.headers = map;
    part.hpackPartial = part.hpackPartial || d.hpack.lastIncomplete;
    part.hpackDesynced = part.hpackDesynced || d.hpack.desynced || d.hpack.limitUncertain;

    // RFC 8441: only Extended CONNECT streams may carry WebSocket frames.
    // SETTINGS_ENABLE_CONNECT_PROTOCOL (0x8) must have been advertised by the
    // server, and the peer must accept the CONNECT with a 2xx response.
    if (direction === 'write' && !isTrailers && map[':method'] === 'CONNECT' &&
        String(map[':protocol'] || '').toLowerCase() === 'websocket') {
      s.h2WebSocketCandidate = c.settings.read[8] === 1 &&
        (map[':scheme'] === 'https' || map[':scheme'] === 'http') &&
        !!map[':path'] && !!map[':authority'] && map['sec-websocket-version'] === '13';
      if (s.h2WebSocketCandidate) {
        this.emit(c, 'HTTP/2 WebSocket CONNECT pending stream=' + id,
          'RFC 8441 Extended CONNECT observed; server SETTINGS_ENABLE_CONNECT_PROTOCOL=1. Waiting for a successful 2xx response.');
      }
    } else if (direction === 'read' && !isTrailers && s.h2WebSocketCandidate) {
      const status = Number(map[':status'] || 0);
      if (status >= 200 && status < 300) {
        if (map['sec-websocket-extensions']) {
          s.h2WebSocketUnsupportedExtensions = true;
          this.emit(c, 'HTTP/2 WebSocket extensions unsupported stream=' + id,
            'The server selected Sec-WebSocket-Extensions (' + map['sec-websocket-extensions'] + '). DATA on this stream is not decoded because negotiated extension semantics are not implemented.');
        } else {
          s.h2WebSocketOpen = true;
          this.emit(c, 'HTTP/2 WebSocket tunnel OPEN stream=' + id,
            'RFC 8441 Extended CONNECT accepted with :status=' + status + '. Subsequent DATA frames on this stream are decoded as WebSocket; other streams remain HTTP/2.');
        }
      }
    }
    const kind = direction === 'write' ? 'REQUEST' : 'RESPONSE';
    const label = pending.push ? 'PUSH_PROMISE' : (isTrailers ? 'TRAILERS' : 'HEADERS');
    const detail = direction === 'write'
      ? ((part.headers[':method'] || '') + ' ' + (part.headers[':path'] || '')).trim()
      : (part.headers[':status'] ? 'status=' + part.headers[':status'] : '');
    const hpackPartial = d.hpack.lastIncomplete || d.hpack.desynced || d.hpack.limitUncertain;
    const fields = Object.keys(map).sort().map(k => k + ': ' + map[k]).join('\n');
    const hpackNote = d.hpack.lastIncomplete
      ? '\nHPACK is partial: unknown indexed fields were omitted, not guessed.'
      : (hpackPartial ? '\nHPACK compression context is not synchronized; this block contains only fields that could be decoded independently.' : '');
    this.emit(c, 'HTTP/2 ' + kind + ' ' + label + ' stream=' + id + ' ' + detail + (hpackPartial ? ' hpack=partial' : ''),
      'fd=' + c.fd + ' host=' + (c.host || part.headers[':authority'] || part.headers.host || '') + '\n' + fields + hpackNote);
    if (pending.endStream) this.finish(c, direction, s);
  }
  data(c, direction, d, stream, flags, p) {
    if (!stream) throw new Error('DATA frame on stream zero');
    const payload = this.stripPadding(p, flags, 0);
    const s = this.stream(c, stream), part = s[direction];
    if (d.stack.length) part.stack = d.stack.slice(0, 16);
    if (s.h2WebSocketOpen) {
      if (payload.length && this.onWebSocketData) {
        try { this.onWebSocketData({ sslKey: c.key.split('|')[0], fd: c.fd, host: c.host ||
          s.write.headers[':authority'] || '', direction, bytes: payload, totalLength: payload.length,
          stack: part.stack, timeMs: d.timeMs, tunnel: 'h2', stream }); } catch (e) { /* instrumentation must not affect target */ }
      }
    } else {
      appendBody(part, payload);
    }
    if (flags & 1) {
      this.finish(c, direction, s);
      if (s.h2WebSocketOpen && s.write.ended && s.read.ended && this.onWebSocketClose) {
        try { this.onWebSocketClose({ sslKey: c.key.split('|')[0], fd: c.fd, stream }); } catch (e) { /* ignore */ }
      }
    }
  }
  decodePartBody(part) {
    const codings = String(part.headers['content-encoding'] || 'identity').toLowerCase()
      .split(',').map(value => value.trim()).filter(value => value && value !== 'identity');
    if (!codings.length) return null;
    if (part.bodyTruncated) return { status: 'truncated', message: 'captured body is incomplete' };
    let decoded = part.body;
    for (let i = codings.length - 1; i >= 0; i--) {
      const coding = codings[i];
      if (coding !== 'gzip' && coding !== 'x-gzip') {
        return { status: 'unsupported', message: 'unsupported content-coding ' + coding };
      }
      if (!this.decompressBody) return { status: 'unavailable', message: 'no decompressor configured' };
      try {
        decoded = this.decompressBody(decoded, 'gzip', MAX_DECOMPRESSED_BODY_BYTES);
        if (!(decoded instanceof Uint8Array)) throw new Error('decompressor did not return Uint8Array');
        if (decoded.length > MAX_DECOMPRESSED_BODY_BYTES) throw new Error('decoded body exceeds ' + MAX_DECOMPRESSED_BODY_BYTES + ' byte limit');
      } catch (e) {
        return { status: 'failed', message: String(e && e.message || e).slice(0, 240) };
      }
    }
    return { status: 'decoded', bytes: decoded };
  }
  finish(c, direction, s) {
    const part = s[direction];
    if (part.ended) return;
    part.ended = true;
    // Keep only the bounded rendered preview on the stream. Retaining every
    // decompressed Uint8Array until the opposite direction completes would
    // multiply the per-body 256 KiB cap by all live streams/connections.
    const decodedBody = this.decodePartBody(part);
    part.bodyPreviewText = bodyPreview(part.body, part.headers, decodedBody, part.bodyTruncated);
    const kind = direction === 'write' ? 'REQUEST' : 'RESPONSE';
    const status = part.headers[':status'] ? ' status=' + part.headers[':status'] : '';
    const method = part.headers[':method'] ? ' method=' + part.headers[':method'] : '';
    const path = part.headers[':path'] ? ' path=' + part.headers[':path'] : '';
    const host = part.headers[':authority'] || part.headers.host || c.host || '';
    const enc = part.headers['content-encoding'] || 'identity';
    const expectedLength = Number(part.headers['content-length']);
    const lengthNote = Number.isSafeInteger(expectedLength) && expectedLength >= 0 && !part.bodyTruncated && expectedLength !== part.body.length
      ? '\nContent-Length mismatch: header=' + expectedLength + ' captured=' + part.body.length : '';
    const hpackNote = part.hpackPartial
      ? '\nHPACK headers are partial: unknown indexed fields were omitted, not guessed.'
      : (part.hpackDesynced ? '\nHPACK compression context is not synchronized; this header block may omit fields that depend on earlier dynamic-table state.' : '');
    const preview = 'fd=' + c.fd + ' host=' + host + '\n' + safeJson(part.headers) + '\n' +
      part.bodyPreviewText + hpackNote +
      (part.bodyTruncated ? '\nBody capture truncated at ' + MAX_BODY_BYTES + ' bytes.' : '') + lengthNote;
    const requestMethod = s.write.headers[':method'] || part.headers[':method'] || '?';
    const requestPath = s.write.headers[':path'] || part.headers[':path'] || '?';
    const networkDirection = direction === 'write' ? 'send' : 'receive';
    const networkTitle = direction === 'write'
      ? '[SEND] HTTP/2  ' + requestMethod + ' ' + requestPath + '  [' + (host || 'host unknown') + ']'
      : '[RECEIVE] HTTP/2  ' + (part.headers[':status'] || '?') + '  ' + requestMethod + ' ' + requestPath + '  [' + (host || 'host unknown') + ']';
    const detailTitle = direction === 'write' ? 'HTTP/2 REQUEST' : 'HTTP/2 RESPONSE';
    this.emit(c, networkTitle, detailTitle + '\nstream=' + s.id + '\n' + preview, {
      network: true, direction: networkDirection, protocol: 'HTTP/2', stack: part.stack.slice(0, 16), stream: s.id
    });
    this.emit(c, 'HTTP/2 ' + kind + ' END_STREAM stream=' + s.id + status + method + path +
      ' host=' + host + ' body=' + part.body.length + ' encoding=' + enc, preview);
    if (s.write.ended && s.read.ended) {
      const req = s.write, res = s.read;
      const method = req.headers[':method'] || '?';
      const path = req.headers[':path'] || '?';
      const status = res.headers[':status'] || '?';
      const exchangePreview = 'fd=' + c.fd + ' host=' + (req.headers[':authority'] || res.headers[':authority'] || c.host || '') +
        '\nREQUEST ' + safeJson(req.headers) + '\n' + req.bodyPreviewText +
        (req.hpackPartial ? '\nRequest HPACK headers are partial.' : (req.hpackDesynced ? '\nRequest HPACK context is not synchronized.' : '')) +
        '\nRESPONSE ' + safeJson(res.headers) + '\n' + res.bodyPreviewText +
        (res.hpackPartial ? '\nResponse HPACK headers are partial.' : (res.hpackDesynced ? '\nResponse HPACK context is not synchronized.' : ''));
      this.emit(c, 'HTTP/2 EXCHANGE stream=' + s.id + ' ' + method + ' ' + path + ' -> ' + status,
        exchangePreview);
      c.streams.delete(s.id);
    }
  }
  invalidateAll(reason = 'protocol capture gap') {
    for (const c of this.connections.values()) {
      this.closeTunnels(c);
      c.streams.clear();
      c.pendingSettings = { write: [], read: [] };
      c.settingsSequenceKnown = false;
      c.settings = { write: {}, read: {} };
      for (const direction of ['write', 'read']) {
        c.dirs[direction] = directionAfterCaptureGap(c.dirs[direction]);
        c.dirs[direction].maxFrameSize = MAX_FRAME_BYTES;
        c.dirs[direction].hpack.markUnknownSettings();
      }
      this.emit(c, 'HTTP/2 state invalidated fd=' + c.fd, reason + '; framing, SETTINGS history, stream correlation and HPACK synchronization were invalidated.');
    }
  }
  reset() { this.connections.clear(); this.eventCount = 0; }
}

export const __http2Internals = { HpackDecoder, decodeHuffman, readInteger, STATIC_TABLE, HUFFMAN_CODES, HUFFMAN_LENGTHS };
