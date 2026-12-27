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
and optional SNI, TLS version, and cipher. The details view shows a bounded 16-byte-offset hex dump with an ASCII
column. Native stack traces are sampled at most once per 2.5 seconds per thread to limit overhead;
Java caller frames are not inferred from a native interceptor. `URL.openConnection` remains a
separate Java-level event and is not an HTTP request/response body hook.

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

* At most 4,096 payload bytes are copied per event. Events display `captured=N/len` and mark
  truncated payloads; the monitor never allocates the caller's full requested length.
* At most 96 TLS events are forwarded per second. A dropped-event summary is emitted when the
  next second begins.
* At most seven native stack frames are attached, sampled per thread every 2.5 seconds.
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
hex/ASCII formatting and truncation, per-second event throttling, `_ex` byte counts, nested wrapper de-duplication, TLS error/EOF reporting, late module discovery, and listener cleanup. They do not replace testing against the target device's ART,
actual OpenSSL/BoringSSL/wolfSSL/GnuTLS/mbedTLS/Conscrypt build, ABI, or TLS workload.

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

## Capture interpretation: HTTP/2 and WebSocket

TLS API hooks expose application bytes at the TLS boundary, but those bytes may
still contain higher-level framing. WebSocket client frames are masked and need
unmasking before the Socket.IO/Engine.IO packet can be interpreted. HTTP/2
payloads begin with 9-byte frame headers; HEADERS field blocks require HPACK
state to decode correctly. DATA payloads may be content-encoded (for example,
GZIP). Raw TLS capture and protocol decoding are therefore separate layers.
The current TLS monitor records the exact bounded bytes and metadata; it does
not claim that every WebSocket, HPACK, or compressed body has been decoded.
