# libtool (Dextool2)

An in-app reverse-engineering toolbox for Android: a native library packaged inside target APKs as `libdextool.so` (the CMake build artifact is `libtool.so`) that embeds the Frida GumJS runtime, a native ImGui overlay and a Java bridge. Inject it into an app (no root,
no frida-server, no gadget) and a floating toggle opens a menu on top of the running app.

| Tab | What it does |
|---|---|
| **Classes** | Search loaded classes / methods / fields. Per class window: fields (read, set, lock, watch), methods (call, patch arguments / return value, track, hook with JS), instances (find on the heap, create) and an object picker for object-typed arguments. |
| **Patches / Hooks / Trackers** | Everything registered from the class windows, editable in place. |
| **Dumper** | Scans process memory for DEX images and dumps them (also to Downloads). |
| **Recorder** | Hooks the methods of loaded classes under a package prefix and logs calls; tap a line to open the class. |
| **Monitor** | Live traffic explorer: outbound requests/messages in green, inbound responses/messages in red. Tap an item for the observed Java/native call sequence, decoded protocol layers and payload. Supports bounded TLS plaintext capture, HTTP/2/HPACK, WebSocket, Engine.IO and Socket.IO events, heartbeat/ACK timing, mid-session WebSocket recognition by strict protocol signature, protocol filters, search, auto-scroll control and raw TLS events. |
| **Script** | Run Frida JS (`Java`, `Interceptor`, `Memory` ...) in the app. |
| **Settings** | Font scale, opacity, theme, log cap, Downloads publishing, native crash reports, log export. |

The C++ side is only a controller: all Java logic lives in the agent (`agent/`) and talks to the
UI through JSON messages (`ui::route` <-> `bridge::post`).

## Layout

```
agent/        Frida agent (ES modules, bundled with esbuild into one script embedded in the native library)
  index.js      entry: bootstrap, console redirect, command loop
  core.js       command dispatcher, class search / info / call / create / fields
  hooks.js      one state machine for patch / hook / track / record on method overloads
  reflect.js    class-loader aware class lookup, member tables, field access
  features.js   dex dumper, recorder, TLS/URL monitor, crash capture, Downloads publishing
  tls-monitor.js native TLS API hooks, module discovery, bounded payload capture and Conscrypt fallback
  http2-monitor.js incremental HTTP/2 framing, HPACK/Huffman, per-direction connection and stream state
  websocket-monitor.js incremental RFC 6455 frame parsing, strict mid-session recognition, unmasking and message reassembly
  socketio-monitor.js Engine.IO / Socket.IO default packet parsing, ACK/heartbeat correlation and binary attachment tracking
  overlay.js    SurfaceView host, touch + soft keyboard bridge
  util.js       message sanitising, handle table, main-thread dispatch, value coercion
native/       CMake builds libtool.so: main (JNI_OnLoad + GumJS thread), renderer (EGL + ImGui thread),
              ui (all tabs), diag (logging, crash reports, Downloads export), exports.map
testapp/      tiny sample app to try the tool on (loads libdextool.so)
tools/inject.py   patch a standalone APK: adds System.loadLibrary("dextool") to the launcher activity
tests/        agent scenarios (mocked Frida/Java), native end-to-end UI test, inject.py tests
.github/workflows/tool.yml   test gate + Android build + signed test APK
```

## Build (GitHub Actions)

Push the repository and run **Build libtool.so + test APK** (it also runs on every push to `main`).
Artifact `libtool` contains `libtool-arm64-v8a.so`, `libtool-armeabi-v7a.so`, a signed `tooltest.apk`
and `inject.py`. The `build` job only starts after the `test` job (lint, agent tests, native
end-to-end test under ASan/UBSan) has passed.

Pinned inputs: Frida devkit 16.7.19 (newest 16.x if that download fails), ImGui v1.90.9,
nlohmann/json 3.11.3, NDK r26d, `frida-java-bridge` 6.3.9 and esbuild 0.28.2 (see `package-lock.json`).

## Use

```bash
# try it: install tooltest.apk, open it, tap the neon toggle

# patch another app (needs apktool, zipalign, apksigner, keytool on PATH)
mkdir -p libs/arm64-v8a libs/armeabi-v7a
cp libtool-arm64-v8a.so   libs/arm64-v8a/libtool.so
cp libtool-armeabi-v7a.so libs/armeabi-v7a/libtool.so
python3 tools/inject.py app.apk --libs ./libs --device-abi armeabi-v7a --device-api 27 --out patched.apk
adb install patched.apk
```

`--device-abi armeabi-v7a --device-api 27` targets a 32-bit ARM / Android 8.1 device; use the actual ABI and API level of another device. The injector
rejects split APKs and `sharedUserId` apps, clears `testOnly=true`, explicitly enables native-library
extraction for apktool-repacked `.so` files, validates ABI/API constraints, zip alignment and APK
signatures, and stores the injected code as `libdextool.so` to avoid overwriting an app's own
`libtool.so` (it also refuses to overwrite an existing `libdextool.so`).

**Signing warning:** rebuilding changes the APK signature. The patched APK cannot be installed as
an update over the publisher-signed original unless you have and use that app's original private
signing key. Otherwise it must be installed as a fresh app after backing up app data and removing
the original; this does not preserve the original app's data. Reuse the same `--ks` file for
subsequent updates to your patched build.

Diagnostics: `files/tool/diag.log` and `files/tool/pending/` (native crash reports) inside the app's
data dir, mirrored to `Android/data/<pkg>/files/tool/` and - if enabled in Settings - exported to the
public Downloads folder (`libtool_diag.log`, `libtool_crash_*.txt`, `libtool_classes_*.dex`).

## Tests

```bash
npm ci
npm run lint            # eslint (no-undef etc.) over agent/ and tests/js/
npm test                # agent scenarios + boot checks + HTTP/2/HPACK, WebSocket and Socket.IO fixtures
python3 tests/tools/test_inject.py
# native end-to-end UI test: needs deps/imgui (v1.90.9), deps/json/nlohmann/json.hpp, a JDK for jni.h
bash tests/native/run.sh            # ASan + UBSan   (SAN=thread for ThreadSanitizer)
```

The native test compiles `renderer.cpp` and `ui.cpp` for the host with fake EGL / GLES and drives
the real render thread through `tool_touch()` / `tool_text()` exactly like Android does, finding
widgets through ImGui's test-engine hooks and checking the JSON that reaches the agent.

## Known limits (not solved, by design or lack of a device to verify)

* Everything that needs a real device is untested here: the NDK build, ART / hidden-API behaviour,
  the soft keyboard, TLS hooking on a given Android version, activity / surface lifecycles.
* TLS monitoring covers discoverable OpenSSL/BoringSSL, wolfSSL, GnuTLS and mbedTLS API boundaries,
  plus known Conscrypt `NativeCrypto` direct/heap/byte-array entry points. It cannot promise visibility
  into custom TLS implementations, hidden/stripped ABIs, QUIC/HTTP3, kernel traffic, or stacks that
  bypass these entry points. `URL.openConnection` is connection metadata, not HTTP payload capture.
  HTTP/2/HPACK, WebSocket framing and the default Engine.IO / Socket.IO packet format are decoded where recognized. Mid-session WebSocket recovery is intentionally conservative: without the HTTP Upgrade, a strict RFC 6455 text-frame check plus a valid Socket.IO EVENT or Engine.IO OPEN signature is required; isolated heartbeat bytes are not enough. The Engine.IO version is not inferred when its handshake was not captured. Custom Socket.IO parsers, full binary attachment reconstruction, WebSocket extensions such as permessage-deflate, Brotli, HTTP/1.1 request/response bodies, QUIC/HTTP3 and application-level encryption remain unsupported. GZIP bodies are decompressed on Android with a 256 KiB output cap. Java Conscrypt stacks show Java caller frames; native TLS stacks show native symbols only. See [docs/TLS-MONITOR.md](docs/TLS-MONITOR.md) for capture semantics, limits and interpretation.
* ImGui has no touch-drag scrolling: long lists scroll with their (enlarged) scrollbar.
* Only Latin glyphs are loaded; other scripts in class names / strings show as `?`.
* Field patch / watch work on static primitive and `String` fields only.
* The Recorder is capped (300 classes / 3000 methods) and refuses scopes shorter than 3 characters.

Network Monitor renders UTF-8 text (including Persian/Arabic and emoji) through Android `StaticLayout` on the EGL thread; the original UTF-8 bytes remain the source for filtering and Copy text.
