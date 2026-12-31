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
completes; WebSocket messages are likewise separated by direction. Conscrypt Java hooks collect up
to 48 Java frames at the TLS boundary using Frida's `Java.backtrace()` when available. Its frame
metadata includes the class and method, DEX origin, source filename and line number. The monitor
removes the `Thread.getStackTrace` / `VMStack` helper frames and the physical Conscrypt boundary frame
because the event already contains one normalized TLS-boundary row. Remaining frames are classified
as transport, framework, known dependency, application DEX, low-confidence application candidate,
or unknown. The native TLS hooks capture up to seven native frames per accepted I/O event; those
identify native symbols/modules, not Java methods. `URL.openConnection` remains a separate Java-level
event and is not itself an HTTP request/response body hook.

### Application method attribution

The Details view ranks a **candidate** application method separately from TLS, Conscrypt, Android
framework and known networking-library wrappers. For outbound writes it prefers an app-Dex method
whose name suggests sending/dispatching, otherwise the closest app-Dex frame to the TLS boundary.
For inbound reads it prefers an app-Dex callback/consumer such as `onResponse`, `onMessage`, `onEvent`,
`onNext` or `onSuccess`; otherwise it shows the closest app-Dex candidate. The application call
sequence remains clickable to open each class, and the Full observed stack keeps all wrapper frames
available. Copy text now includes method, source location, DEX origin, role and attribution reason.

DEX origin is evidence of where a class was loaded from, not proof that the class was written by the
app publisher: third-party libraries may be bundled or obfuscated into the same APK. Known common
libraries are classified separately by package prefix, but shaded or renamed dependencies may still
appear as app-Dex candidates. If the Frida Java backtrace API is unavailable, the monitor falls back
to `StackTraceElement`; those frames have no DEX origin and are explicitly marked low-confidence
candidates. Native-only TLS captures do not provide Java method names.

A TLS stack is a synchronous stack snapshot. If the application created a request on one thread and
a networking library sent it later on an executor thread, the earlier request-construction method is
not present in the TLS call stack. To recover a useful logical send origin without guessing from time
or payload, the monitor additionally observes `ThreadPoolExecutor.execute(Runnable)`: it records only
app-Dex frames from the submitting stack, stores them in a bounded Java `IdentityHashMap`, hooks the
specific Runnable class's `run()` method, and moves that record into a thread-scoped context while that
exact Runnable is executing. A TLS event on that worker is therefore correlated by Java object identity,
not by a time window. The capture rate is capped independently (32 executor stacks/second), pending
records are bounded to 256 and expire after 30 seconds if never run, and all hooks/records are removed
when Monitor stops. The active task context is retained for the duration of `run()`, including long-lived
network reader tasks. On outbound TLS writes the executor submission app-Dex frame is shown as the
logical send origin; on inbound reads it is shown only as a related request origin, never mislabeled as
the callback that consumed the response. The synchronous read stack remains the source for a real
`onResponse` / `onMessage` callback when that callback is actually on the stack.

This correlation covers `ThreadPoolExecutor` tasks whose concrete Runnable `run()` method can be
hooked. It does not prove a logical origin for `Handler`, `ForkJoinPool`, custom executors, native task
queues, or work handed across another asynchronous boundary; those remain synchronous candidates unless
a dedicated adapter is added. Obfuscated method names can still be identified by DEX origin/signature,
but their semantic purpose cannot be inferred from the name alone.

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
* At most seven native stack frames or 48 Java frames are attached per accepted TLS I/O event. The
  native UI displays the application call sequence first and keeps transport/framework frames under
  a collapsible full-stack section. Both paths remain under the 96-event/second TLS capture limit.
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
de-duplication, Java.backtrace DEX-origin/method attribution, suppression of VMStack/TLS duplicates,
read callback vs. write sender candidate selection, low-confidence fallback classification, async-origin
caveats, TLS error/EOF reporting, late module discovery and listener cleanup. The separate
HTTP/2 fixtures validate RFC Huffman decoding, HPACK dynamic indexing, fragmented TLS/frame input,
CONTINUATION assembly, stream/request/response parsing, the supplied stream-77 capture and reset on
truncated input. These tests do not replace testing against the target device's ART, actual TLS
library build, ABI, or workload.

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
opposite-direction decoder. Request and response streams are correlated by stream ID. If the
monitor starts after a peer has populated its HPACK dynamic table, static and literal fields are
salvaged while unknown dynamic references are omitted; the event is marked `hpack=partial`. A zero
header-table-size update can re-establish a known empty table. The decoder never substitutes guessed
header names or values.

DATA payloads are reassembled per stream and direction up to the configured body cap. Text and
JSON bodies are previewed; `content-encoding: gzip` and `br` are identified but are not decompressed
in the Frida agent. Binary bodies get a bounded hex preview. HEADERS, trailers, stream resets,
connection shutdown, SETTINGS and framing/HPACK errors are surfaced as raw Monitor events.

Safety bounds are deliberate: 16 live connections, 32 streams per connection, 256 KiB maximum
frame (plus one 64 KiB TLS chunk, approximately 320 KiB total incremental buffer), 64 KiB HPACK header block/list,
64 KiB body capture per stream direction, and 96
protocol events per second. A truncated TLS snapshot, dropped TLS event, queue overflow or framing
buffer overflow invalidates the affected decoder state; it is reset rather than continuing with a
corrupted HPACK table and emitting misleading headers. State expires after 120 seconds of inactivity.

The decoder can synchronize from the HTTP/2 connection preface or from a plausible frame boundary
when capture starts mid-connection. Mid-connection HPACK decoding may be partial if earlier dynamic
table updates were missed; static and literal fields remain available when independently decodable. It
does not decode HTTP/3/QUIC, Brotli/GZIP payload contents, application-level encryption, or arbitrary
proprietary framing. It also cannot recover bytes that were not captured because the TLS monitor was
started late or a capture limit was reached.

## Capture interpretation: WebSocket and other protocols

`agent/websocket-monitor.js` incrementally decodes ordinary RFC 6455 frames in both directions. It
handles client masking/unmasking, text and binary payloads, fragmentation, and control frames (close,
ping and pong). It does not currently implement permessage-deflate decompression or full Engine.IO /
Socket.IO packet parsing. A text message equal to `2`, `3`, `0{...}`, `40...` or `42...` is annotated
only as a protocol candidate; the WebSocket handshake and follow-up packets are required to confirm
Engine.IO or Socket.IO. HTTP/2 and WebSocket are separate decoders; HTTP/2 DATA bodies may still be
content-encoded (for example, GZIP) or serialized in a binary application format. Raw TLS capture and
protocol decoding remain separate layers; successful TLS capture does not imply every application
protocol is decoded.
