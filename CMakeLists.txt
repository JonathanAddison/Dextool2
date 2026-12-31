cmake_minimum_required(VERSION 3.22)
project(tool C CXX)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

add_library(tool SHARED
  native/main.cpp native/renderer.cpp native/ui.cpp native/android_text.cpp native/diag.cpp
  ${IMGUI_DIR}/imgui.cpp ${IMGUI_DIR}/imgui_draw.cpp
  ${IMGUI_DIR}/imgui_tables.cpp ${IMGUI_DIR}/imgui_widgets.cpp
  ${IMGUI_DIR}/backends/imgui_impl_opengl3.cpp
  ${IMGUI_DIR}/misc/cpp/imgui_stdlib.cpp)

target_include_directories(tool PRIVATE
  native ${GUM_DIR} ${IMGUI_DIR} ${IMGUI_DIR}/backends
  ${IMGUI_DIR}/misc/cpp ${JSON_DIR} ${GEN_DIR})

target_compile_definitions(tool PRIVATE IMGUI_IMPL_OPENGL_ES3 IMGUI_USE_WCHAR32)
# -Wall -Wextra is diagnostic only (no -Werror): a warning in a vendored dependency
# (ImGui, the Frida devkit header) must never fail CI, only our own four files should
# ever need to be kept warning-clean.
target_compile_options(tool PRIVATE
  -ffunction-sections -fdata-sections -fvisibility=hidden -O2 -Wall -Wextra)

# max-page-size=16384: Android 15+ devices may use 16 KB pages and refuse libraries whose segments
# are only 4 KB aligned (NDK r26 still defaults to 4 KB). Harmless on 4 KB devices.
target_link_options(tool PRIVATE
  -Wl,--gc-sections -Wl,--exclude-libs,ALL -s -Wl,-z,max-page-size=16384
  -Wl,--version-script=${CMAKE_SOURCE_DIR}/native/exports.map)

target_link_libraries(tool PRIVATE
  ${GUM_DIR}/libfrida-gumjs.a EGL GLESv3 android log dl m atomic)
