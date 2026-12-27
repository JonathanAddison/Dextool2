# TLS capture analysis — 2026-12-27

This note records observations from the supplied Dextool2 capture. It avoids
copying the captured account identifiers and message contents.

## Observed paths

- `fd=55`, `wss.speh.ir`: the 37-byte write is a complete masked WebSocket text
  frame. Its unmasked payload is an Engine.IO message containing a Socket.IO
  event in namespace `/game` with event name `join_room`. The 149-byte read is
  an unmasked WebSocket text frame containing a Socket.IO `update` event.
- `fd=50`, `api.speh.ir`: the 34-byte write is an HTTP/2 HEADERS frame on stream
  17. The 3125-byte read contains a 277-byte HEADERS frame followed by a
  2830-byte DATA frame, both on stream 17. The DATA body starts with the GZIP
  signature (`1f 8b 08`) and decompresses to valid JSON (26912 bytes, containing
  46 entries in its `messages` array).
- `SSL_read` returning `-1` with `SSL_get_error() == WANT_READ` transferred no
  application bytes and is a normal nonblocking retry condition, not evidence
  of TLS failure.

## Interpretation limits

The HTTP/2 HEADERS block is HPACK-encoded; an ASCII substring inside it cannot
be attributed to a particular header without decoding the field block with
connection-level HPACK dynamic-table state. The WebSocket client payload is
masked even though it is already plaintext relative to TLS. The GZIP body is
compressed at the HTTP content layer, not encrypted by TLS at this observation
point.

## Metadata defect found

The supplied event text contains unrelated trailing strings after SNI, TLS
version and cipher names. The source used `readCString(128)`, but Frida's
`readCString(size)` treats `size` as the exact number of bytes to read rather
than a NUL-terminated maximum. The monitor now scans to the first NUL with a
hard bound and validates SNI/version/cipher fields before formatting them.

## Next protocol-decoding work

For reliable application-level decoding, add bounded incremental parsers keyed
by connection and direction: WebSocket frame reassembly/unmasking followed by
Engine.IO/Socket.IO packet parsing; HTTP/2 frame/CONTINUATION state followed by
HPACK decoding; and bounded content decoding (GZIP) after DATA reassembly. Keep
these as opt-in derived views so the raw capture remains authoritative. Never
interpret a partial frame or a missing HPACK context as a decoded message.
