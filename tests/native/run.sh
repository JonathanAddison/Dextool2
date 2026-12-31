#!/usr/bin/env bash
# Builds and runs the host-side end-to-end UI test (renderer.cpp + ui.cpp, fake EGL/GL, real ImGui).
#   DEPS     directory holding imgui/ and json/   (default: <repo>/deps)
#   JNI_FLAGS  include flags for jni.h             (default: derived from JAVA_HOME / javac)
#   SAN      sanitizers                            (default: address,undefined; use "thread" for a race check)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
DEPS="${DEPS:-$ROOT/deps}"
IMGUI="$DEPS/imgui"
OUT="${OUT:-$ROOT/build/native-test}"
SAN="${SAN:-address,undefined}"
if [ -z "${JNI_FLAGS:-}" ]; then
  JH="${JAVA_HOME:-$(dirname "$(dirname "$(readlink -f "$(command -v javac || command -v java)")")")}"
  JNI_FLAGS="-I$JH/include -I$JH/include/linux"
fi
mkdir -p "$OUT"
g++ -std=c++17 -g -O1 -pthread -fsanitize="$SAN" -fno-omit-frame-pointer -fno-sanitize-recover=undefined \
  -DIMGUI_ENABLE_TEST_ENGINE -DIMGUI_IMPL_OPENGL_ES3 -DIMGUI_USE_WCHAR32 -Wall -Wextra \
  -I"$ROOT/native" -I"$ROOT/tests/native/stubs" $JNI_FLAGS \
  -I"$IMGUI" -I"$IMGUI/backends" -I"$IMGUI/misc/cpp" -I"$DEPS/json" \
  "$ROOT/tests/native/e2e_ui.cpp" "$ROOT/native/ui.cpp" "$ROOT/native/android_text.cpp" \
  "$IMGUI/imgui.cpp" "$IMGUI/imgui_draw.cpp" "$IMGUI/imgui_tables.cpp" "$IMGUI/imgui_widgets.cpp" \
  "$IMGUI/misc/cpp/imgui_stdlib.cpp" -o "$OUT/e2e_ui"
ASAN_OPTIONS="${ASAN_OPTIONS:-detect_leaks=0}" UBSAN_OPTIONS="print_stacktrace=1" timeout 600 "$OUT/e2e_ui"
g++ -std=c++17 -g -O1 -fsanitize="$SAN" -fno-omit-frame-pointer -fno-sanitize-recover=undefined \
  -I"$ROOT/native" "$ROOT/tests/native/utf8_text_test.cpp" -o "$OUT/utf8_text_test"
ASAN_OPTIONS="${ASAN_OPTIONS:-detect_leaks=0}" UBSAN_OPTIONS="print_stacktrace=1" "$OUT/utf8_text_test"
