# Dextool2 TLS Monitor

## Observation model

The monitor records bytes at supported TLS library API boundaries. It does not decrypt packets
from a pcap or claim that arbitrary encrypted socket data is plaintext.

| API | Capture point | Length semantics |
|---|---|---|
| `SSL_write` | Snapshot the caller buffer before the native call | On success, the positive return value is the number of bytes accepted; partial writes are clipped to that count. |
| `SSL_read` | Snapshot the destination buffer after the native call | On success, the positive return value is the number of bytes written into the destination. |
| `SSL_write_ex` | Snapshot before the call | Return value `1` means success; the actual count is read from `size_t *written`. |
| `SSL_read_ex` | Snapshot after the call | Return value `1` means success; the actual count is read from `size_t *read`. |
| wolfSSL `wolfSSL_write` / `wolfSSL_read` | Snapshot before write / after read | Positive return value is the transferred byte count; optional `wolfSSL_get_fd` and `wolfSSL_get_error` metadata are collected when exported. |
| GnuTLS `gnutls_record_send` / `gnutls_record_recv` | Snapshot before send / after receive | Positive return value is the transferred byte count; zero from stream receive is reported as orderly EOF; negative results include optional `gnutls_strerror` text. |
| mbedTLS `mbedtls_ssl_write` / `mbedtls_ssl_read` | Snapshot before write / after read | Positive return value is the transferred byte count; zero reads are labelled `UNCLEAN_EOF` (transport closed without TLS close_notify); negative library results are recorded as returned, with common nonblocking/close codes labelled when recognized. |
| Conscrypt `NativeCrypto` direct-buffer, heap-buffer / byte-array methods | Snapshot around the Java wrapper; coalesces with a nested native TLS call when the session pointer matches | Uses declared parameter types and returned byte count. API signatures differ across Android/Conscrypt releases. |

A successful write is captured before encryption; a successful read is captured after TLS decryption.
Those bytes are plaintext with respect to the TLS record layer, but may still be a binary, compressed,
or framed application protocol (for example Protocol Buffers, HTTP/2 frames, or application-specific
serialization). A printable preview is not proof that the content is HTTP.

## Metadata and detail view

Each event includes direction, API symbol, transport family, event time in milliseconds, current
thread ID, file descriptor when the library exposes it, session/context pointer (useful only for
correlating events inside the same process run), module name, transferred length, captured length,
and optional SNI, TLS version, and cipher. Raw-event details show a bounded 16-byte-offset hex dump with an ASCII column. The application-traffic
list emits one outbound item when an HTTP/2 request completes and one inbound item when its response
completes; WebSocket messages are likewise separated by direction. Conscrypt Java hooks capture up
to 16 Java caller frames at the Java TLS boundary. Native TLS hooks capture up to seven native frames
per accepted I/O event; these identify native symbols/modules, not Java methods. `URL.openConnection`
remains a separate Java-level event and is not itself an HTTP request/response body hook.

Failed native reads/writes are also recorded. For OpenSSL-compatible APIs the monitor calls
`SSL_get_error(ssl, return_value)` on the same thread immediately after the failed operation where
that export is available. wolfSSL error values, GnuTLS error text and raw mbedTLS negative return
codes are recorded through their respective available APIs; recognized mbedTLS status codes such as `WANT_READ`, `WANT_WRITE` and `PEER_CLOSE_NOTIFY` are labelled for easier diagnosis. GnuTLS stream receive result `0` is reported as orderly EOF; mbedTLS read result `0` is distinguished as `UNCLEAN_EOF`, while `PEER_CLOSE_NOTIFY` is retained as its library code. These values describe the local TLS
library result; they do not, on their own, establish whether a remote server rejected a request.

## Coverage and discovery

* Existing process modules are scanned at start.
* `Process.attachModuleObserver` discovers subsequently loaded modules. Hook installation is deferred
  from the loader callback to avoid doing symbol enumeration while the dynamic loader is active.
* When module observers are unavailable, a bounded one-second module scan is used.
* The monitor probes OpenSSL/BoringSSL `SSL_read`, `SSL_write`, `SSL_read_ex`, `SSL_write_ex`; wolfSSL
  `wolfSSL_read` / `wolfSSL_write`; GnuTLS `gnutls_record_recv` / `gnutls_record_send`; and mbedTLS
  `mbedtls_ssl_read` / `mbedtls_ssl_write`, plus optional metadata exports. It does not patch return
  values or alter payloads.
* Android / standalone Conscrypt `NativeCrypto` methods are also inspected, including direct-buffer,
  heap-buffer and byte-array variants, even when other TLS modules are hooked. Shared per-thread,
  per-session nesting coalesces the Java wrapper and its native TLS call into one event; when the
  native boundary is available, its module / fd / SNI / version / cipher metadata enriches the Java
  event instead of producing a duplicate.
* Module unload detaches its listeners. The polling fallback also reconciles unloaded modules. Stop
  detaches all listeners, observers, timers, and any Conscrypt method overrides installed by the monitor.

Coverage is implementation-dependent. It is not guaranteed for custom TLS stacks, statically linked
or stripped libraries without discoverable symbols, Cronet / WebView builds that hide their TLS
entry points, QUIC/HTTP3 paths that bypass the hooked APIs, proprietary crypto, VPN/tunnel traffic,
kernel TLS, or traffic encrypted above TLS.
A socket `fd` alone does not identify a remote address. SNI may be empty (for example, IP-based
connections or stacks that do not expose `SSL_get_servername`).

## Resource bounds

The current source defaults are intentionally bounded:

* At most 65,536 payload bytes are copied per event for protocol reassembly. The UI hex/ASCII preview
  is capped at 4,096 bytes; event metadata reports the full captured count separately from the displayed
  preview. Larger TLS transfers are marked capture-truncated and invalidate HTTP/2 state rather than
  being parsed as complete frames. The monitor never allocates the caller's full requested length.
* At most 96 TLS events are forwarded per second. A dropped-event summary is emitted when the
  next second begins.
* At most seven native stack frames are attached per accepted TLS I/O event; Java Conscrypt stacks are
  capped at 16 frames. Both paths remain under the 96-event/second TLS capture limit.
* The native UI log uses the existing configurable log cap. Clear it during high-volume captures.

These are source constants in `agent/tls-monitor.js`, not runtime UI settings. Raising them increases
instrumentation overhead, memory pressure and log volume. The monitor sends payload bytes to the
Dextool2 UI in the target process; treat the log as potentially sensitive application data.

## Build and verification

Run from the repository root:

```sh
npm ci
npm run lint
npm test
npm run bundle
python3 tests/tools/test_inject.py
bash tests/native/run.sh
```

The JavaScript scenario tests mock Frida's runtime and Java bridge; they validate argument layouts,
hex/ASCII formatting and truncation, per-second event throttling, `_ex` byte counts, nested wrapper
de-duplication, TLS error/EOF reporting, late module discovery and listener cleanup. Protocol fixtures
validate RFC Huffman decoding, HPACK dynamic indexing, fragmented TLS/frame input, CONTINUATION
assembly, request/response parsing, mid-connection HPACK recovery, SETTINGS-ACK handling, bounded
GZIP previews, WebSocket handshake and RFC 8441 gating, strict mid-session Socket.IO recognition,
Engine.IO heartbeat RTT, Socket.IO ACK timing, binary-attachment association and malformed-candidate
rejection. These tests do not replace testing against
the target device's ART, actual TLS library build, ABI, or workload.

For a real capture, start Monitor before generating the target app's traffic. Tap an event to inspect
its payload. Interpret `captured < len` as a deliberately truncated capture or an unreadable portion,
not as a complete body. Compare read and write events by `fd`, `ssl` and `tid` only within the same
process run; descriptors and pointer values may be reused.


## Safe native metadata strings

SNI, TLS version and cipher names are native NUL-terminated ASCII strings. Do
not call Frida `NativePointer.readCString(limit)` as though `limit` were a
maximum scan length: its optional argument is an exact byte count. Reading a
fixed 128 bytes can include adjacent native memory after the first NUL and
pollute the event with unrelated strings. The monitor now reads one byte at a
time, stops at the first NUL, requires termination within a small bound, rejects
non-printable/non-ASCII metadata, and validates each field according to its
expected grammar. If any check fails, the metadata field is omitted rather than
reported with guessed or concatenated content.

## HTTP/2 and HPACK decoding

`agent/http2-monitor.js` consumes the bounded plaintext snapshots asynchronously from the TLS
monitor. It does not change TLS buffers or return values and does not send raw payloads through a
second transport. Decoded request and response completions become separate application-traffic rows: green for application-to-server writes and red for server-to-application reads. Selecting a row opens a detail view with the captured Java/native call sequence first, followed by that direction’s headers, body preview, stream and connection information. Lower-level TLS/HTTP/2 diagnostic events remain available in the optional raw-event view.

The decoder supports incremental TLS chunks (a TLS read/write is not assumed to equal an HTTP/2
frame), the 9-byte frame header, DATA, HEADERS, PRIORITY, RST_STREAM, SETTINGS, PUSH_PROMISE,
PING, GOAWAY, WINDOW_UPDATE and CONTINUATION. HEADERS/PUSH_PROMISE continuation blocks are
reassembled before HPACK decoding. HPACK includes the RFC static table, per-direction dynamic
tables, indexed/literal representations, table-size updates and the complete RFC Huffman code
alphabet. Dynamic tables are separate for each direction; peer SETTINGS are applied to the
opposite-direction decoder only when the corresponding SETTINGS ACK is observed. A reduced
`SETTINGS_HEADER_TABLE_SIZE` is enforced on the encoder direction after that ACK, and the next
header block must begin with a legal table-size update.

Request and response streams are correlated by stream ID. When capture starts after a peer has
populated its HPACK dynamic table, static and independently decodable literal fields are salvaged;
unknown dynamic references are omitted, never guessed, and the block is marked `hpack=partial`.
The decoder also tracks newly observed dynamic entries after attachment. It can resume resolving
known newest entries while the older table tail remains unknown, and it clears the unknown tail only
when a zero-size update or observed insertions prove that the old entries have been evicted. A
missing SETTINGS/ACK history or capture gap marks the affected compression context unknown rather
than assuming an empty table. The state and eviction model is cross-checked against the HPACK decoder and dynamic-table implementation in [nghttp2 (`lib/nghttp2_hd.c`)](https://github.com/nghttp2/nghttp2/blob/master/lib/nghttp2_hd.c); no native nghttp2 code or dependency is bundled into the Frida agent. See [RFC 7541, Sections 4.2 and 4.3](https://datatracker.ietf.org/doc/html/rfc7541#section-4.2) for the table-size and eviction rules. The decoder never substitutes guessed header names or values.

DATA payloads are reassembled per stream and direction up to the 64 KiB raw-body cap. Text and
JSON bodies are previewed directly. On Android, completed `content-encoding: gzip` bodies are
expanded through `java.util.zip.GZIPInputStream` in the deferred protocol-processing queue (never
inside a native TLS interceptor). The decompressed output is capped at 256 KiB; the captured
compressed body remains the source record, and the UI preview reports both compressed and expanded
sizes. Truncated bodies are not decompressed. The adapter uses the Android [GZIPInputStream API](https://developer.android.com/reference/java/util/zip/GZIPInputStream). Unsupported encodings such as Brotli (`br`), invalid
GZIP streams, missing Java runtime access, and expansion-limit failures remain explicit states; the
raw compressed bytes are retained. Binary bodies get a bounded hex preview. HEADERS, trailers,
stream resets, connection shutdown, SETTINGS and framing/HPACK errors are surfaced as raw Monitor
events.

Safety bounds are deliberate: 16 live connections, 32 streams per connection, 256 KiB maximum
frame (plus one 64 KiB TLS chunk, approximately 320 KiB total incremental buffer), 64 KiB HPACK
header block/list, 64 KiB body capture per stream direction, 256 KiB decompressed output per body,
and 96 protocol events per second. A truncated TLS snapshot, dropped TLS event, queue overflow or
framing-buffer overflow invalidates framing, stream correlation and compression/SETTINGS state
that could have been affected. Invalidation is deferred off native interceptor callbacks. State
expires after 120 seconds of inactivity.

The decoder can synchronize from the HTTP/2 connection preface or from a plausible frame boundary
when capture starts mid-connection. Mid-connection HPACK decoding remains partial wherever the
prior dynamic-table history is unavailable; observed newest entries can be recovered, but headers
that existed only before capture cannot be reconstructed. GZIP decompression does not recover
ciphertext or bytes omitted by the TLS capture limits. The monitor does not decode HTTP/3/QUIC,
Brotli payload contents, application-level encryption, or arbitrary proprietary framing. It also
cannot recover bytes that were not captured because the TLS monitor was started late or a capture
limit was reached.

## Capture interpretation: WebSocket and other protocols

`agent/websocket-monitor.js` normally activates RFC 6455 only after a correlated HTTP/1.1
opening handshake. The client request must be HTTP/1.1 `GET` with `Connection: Upgrade`,
`Upgrade: websocket`, version 13 and a canonical 16-byte `Sec-WebSocket-Key`. The server must return
HTTP/1.1 `101` and the exact SHA-1/Base64 `Sec-WebSocket-Accept` derived from that key and the RFC
6455 GUID. Bytes after the request headers are retained until the server handshake is validated, so
the first frame is not lost when coalesced with the request in one TLS write. Client masking, server
unmasking, text/binary frames, fragmentation and control frames are decoded with bounded frame and
message sizes. A selected `Sec-WebSocket-Extensions` extension is reported but not decoded; in
particular, permessage-deflate payloads are not presented as plaintext messages.

When capture begins after the HTTP Upgrade, the decoder can recover mid-session only after a
complete, unfragmented text frame passes the direction-specific RFC 6455 mask rule (client writes
masked, server reads unmasked), canonical length checks and strict UTF-8 validation, and its payload
contains a structurally valid Socket.IO EVENT or a valid Engine.IO OPEN packet. This is an explicit
inference path, not proof that the original HTTP handshake succeeded. An isolated text `2` or `3`,
a plausible binary frame, arbitrary printable text, a fragment, or a frame with invalid JSON does not
activate inference. The UI marks the result as inferred and states that the handshake was not
observed. The first qualifying frame is retained and decoded; earlier messages discarded before
the signature cannot be reconstructed.

HTTP/2 WebSockets are routed according to RFC 8441 rather than by guessing from raw TLS bytes.
The server must first advertise `SETTINGS_ENABLE_CONNECT_PROTOCOL` (setting 0x8) with value 1. The
client request must contain `:method = CONNECT`, `:protocol = websocket`, `:scheme`, `:path`,
`:authority`, and `sec-websocket-version: 13`. The stream is activated only after a successful 2xx
response. Thereafter, only DATA payloads belonging to that accepted stream enter a separate
WebSocket framing state machine; other HTTP/2 streams on the same TLS connection remain HTTP/2.
Stream resets, connection shutdown, capture gaps, state eviction and both-direction stream closure
discard the associated tunnel state. This follows RFC 8441's per-stream tunnel model; it does not
treat the whole HTTP/2 connection as a WebSocket connection.

The implementation follows the per-stream negotiation model in [RFC 8441](https://datatracker.ietf.org/doc/html/rfc8441)
and the behavior exposed by the [nghttp2 reference implementation](https://github.com/nghttp2/nghttp2);
no nghttp2 code or native dependency is bundled into the Frida agent.

`agent/socketio-monitor.js` decodes Engine.IO packet types and the default Socket.IO packet format
inside WebSocket text messages. It extracts namespace, packet type, event name, JSON arguments,
acknowledgment IDs, connect/connect-error/disconnect packets and Engine.IO OPEN metadata. It pairs
observed PING/PONG packets and computes heartbeat RTT from TLS-capture timestamps (not server-side
processing time). Socket.IO EVENT acknowledgments are correlated by direction, namespace and ID; an
ACK whose request predates capture is marked unmatched. Binary EVENT/ACK headers are associated with
the following binary WebSocket attachment frames and their sizes/sequence are reported, but attachment
bytes are not yet reconstructed into the original JSON object. The parser implements the default
Socket.IO packet encoding only; custom parsers such as MessagePack are not decoded.

If the WebSocket handshake was not captured, the Engine.IO version is deliberately reported as
unconfirmed. A payload that resembles `42/...` is parsed only after the complete WebSocket frame has
passed strict framing and masking checks and the Socket.IO packet plus JSON event array are valid.
A single `2` or `3` byte sequence is never sufficient to infer WebSocket. The decoder does not
implement permessage-deflate decompression or other negotiated WebSocket extensions. HTTP/2 DATA
bodies may still be content-encoded (for example, GZIP) or serialized in a binary application format.
Raw TLS capture and protocol decoding remain separate layers; successful TLS capture does not imply
every application protocol is decoded. Ordinary HTTP/1.1 request/response bodies are not currently
promoted into application-traffic rows; `URL.openConnection` remains metadata only.

The Monitor UI includes protocol filters for HTTP/2, WebSocket, Engine.IO and Socket.IO, a
case-insensitive search across event titles/details, captured-direction/protocol counters and an
auto-scroll toggle. The optional raw-event view remains separate from decoded application events.

## Unicode text rendering in the native monitor

Network strings remain UTF-8 in the agent/JSON/native state path. The monitor UI uses a Dear ImGui font atlas, so a valid UTF-8 string can still render as missing-glyph dots when the atlas has no corresponding glyph. The Android renderer now builds Dear ImGui with `IMGUI_USE_WCHAR32` and merges installed script fonts (including Noto Naskh Arabic/Persian and common additional scripts) plus mathematical-symbol and monochrome-emoji fallbacks when those files exist under `/system/fonts`.

This is glyph coverage, not complete complex-text layout. Dear ImGui 1.90.9 does not implement Unicode bidirectional layout or Arabic shaping; Arabic/Persian text may therefore have correct glyphs but still appear disconnected or in the wrong visual order. Also, Android's `NotoColorEmoji.ttf` uses CBDT/CBLC bitmap color glyphs; this build still uses the default stb_truetype rasterizer, so it deliberately does not load that color font. Monochrome emoji are shown only when an outline emoji font is installed and contains the code points. Full color emoji requires adding a FreeType bitmap-capable font loader and validating it on the target Android version.

## Unicode text rendering in Monitor

Network rows, raw Monitor log rows, and the Details text/preview are rendered through
`native/android_text.cpp` on the EGL render thread. Ordinary network UTF-8 is decoded
strictly to UTF-16 and passed to `NewString` (not `NewStringUTF`, which expects
Modified UTF-8). Android `TextPaint` + `StaticLayout` + `Canvas` perform glyph fallback,
Arabic/Persian joining and paragraph BiDi; the bitmap is uploaded as an OpenGL ES texture.
The source string remains unchanged for filtering and Copy text. Supplementary characters
are preserved as UTF-16 surrogate pairs.

The renderer uses bounded input and texture caches. Long detail strings are split only at
UTF-8 boundaries, preferring line breaks, and their temporary textures are released after
ImGui submits the frame. If Android text layout fails, the UI shows an ASCII diagnostic
placeholder instead of silently drawing malformed Persian text; Copy text still uses the
original UTF-8. This path must be validated on-device for the target Android build because
host-side tests cannot execute Android framework text layout or the device's font fallback.
