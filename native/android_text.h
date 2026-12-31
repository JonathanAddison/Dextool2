#pragma once

#include <imgui.h>
#include <cstdint>
#include <string>

namespace android_text {

// Android's StaticLayout performs Unicode bidi resolution, Arabic/Persian shaping,
// font fallback and emoji fallback. The result is rasterized to a cached GL texture
// because Dear ImGui's built-in text renderer does not implement complex text layout.
// All functions below must be called on the EGL/render thread while its context is current.
bool initialize();
void shutdown();
// Release frame-scoped textures after ImGui has consumed the current draw data.
void afterRender();
bool ready();

// Returns true when Android text was rendered and an ImGui item was submitted.
// On false, callers should fall back to ordinary ImGui text (e.g. host-side tests).
bool selectable(const char* id, const std::string& utf8, float fontPixels,
                ImU32 color, bool* clicked);
bool wrapped(const std::string& utf8, float fontPixels, ImU32 color,
             float maxHeightPixels = 4096.0f);

}  // namespace android_text
