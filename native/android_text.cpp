#include "android_text.h"

#include "diag.h"
#include "utf8_text.h"

#include <EGL/egl.h>
#include <GLES3/gl3.h>
#include <jni.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <limits>
#include <cmath>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace android_text {
namespace {

constexpr size_t kMaxCacheEntries = 180;
constexpr size_t kMaxCacheBytes = 16u * 1024u * 1024u;
constexpr size_t kMaxInputBytes = 64u * 1024u;
constexpr int kMaxBitmapWidth = 2048;
constexpr int kMaxBitmapHeight = 2048;
constexpr int kPaintAntiAlias = 0x01;
constexpr int kPaintSubpixelText = 0x80;

struct AndroidApi {
  JavaVM* vm = nullptr;
  JNIEnv* env = nullptr;
  bool attachedHere = false;
  bool initialized = false;

  jclass bitmap = nullptr;
  jclass bitmapConfig = nullptr;
  jclass canvas = nullptr;
  jclass textPaint = nullptr;
  jclass typeface = nullptr;
  jclass staticLayoutBuilder = nullptr;
  jclass staticLayout = nullptr;
  jclass layout = nullptr;
  jclass textDirectionHeuristics = nullptr;
  jclass textUtils = nullptr;
  jclass truncateAt = nullptr;

  jmethodID bitmapCreate = nullptr;
  jmethodID bitmapGetPixels = nullptr;
  jmethodID canvasCtor = nullptr;
  jmethodID textPaintCtor = nullptr;
  jmethodID paintSetTextSize = nullptr;
  jmethodID paintSetColor = nullptr;
  jmethodID paintSetTypeface = nullptr;
  jmethodID typefaceCreate = nullptr;
  jmethodID builderObtain = nullptr;
  jmethodID builderSetAlignment = nullptr;
  jmethodID builderSetTextDirection = nullptr;
  jmethodID builderSetIncludePad = nullptr;
  jmethodID builderSetMaxLines = nullptr;
  jmethodID builderSetEllipsize = nullptr;
  jmethodID builderSetEllipsizedWidth = nullptr;
  jmethodID builderBuild = nullptr;
  jmethodID layoutGetHeight = nullptr;
  jmethodID layoutDraw = nullptr;

  jobject bitmapArgb8888 = nullptr;
  jobject alignNormal = nullptr;
  jobject firstStrongLtr = nullptr;
  jobject truncateEnd = nullptr;
};

struct TextureEntry {
  GLuint texture = 0;
  int width = 0;
  int height = 0;
  size_t bytes = 0;
  uint64_t lastUse = 0;
};

struct ScopedLocalFrame {
  JNIEnv* env = nullptr;
  bool active = false;
  explicit ScopedLocalFrame(JNIEnv* value) : env(value), active(value && value->PushLocalFrame(64) == JNI_OK) {}
  ~ScopedLocalFrame() { if (active) env->PopLocalFrame(nullptr); }
};

AndroidApi g_api;
std::unordered_map<std::string, TextureEntry> g_cache;
std::vector<GLuint> g_frameTextures;
std::unordered_set<GLuint> g_framePins;
size_t g_cacheBytes = 0;
uint64_t g_clock = 0;
bool g_ready = false;

bool clearJavaException(const char* operation) {
  if (!g_api.env || !g_api.env->ExceptionCheck()) return false;
  g_api.env->ExceptionClear();
  diag::log("android text: Java exception during %s", operation);
  return true;
}

jclass globalClass(const char* name) {
  jclass local = g_api.env->FindClass(name);
  const bool failed = clearJavaException(name);
  if (!local || failed) return nullptr;
  jclass global = static_cast<jclass>(g_api.env->NewGlobalRef(local));
  const bool globalFailed = clearJavaException("NewGlobalRef(class)");
  g_api.env->DeleteLocalRef(local);
  if (!global || globalFailed) return nullptr;
  return global;
}

jobject globalObject(jclass owner, const char* name, const char* sig) {
  jfieldID field = g_api.env->GetStaticFieldID(owner, name, sig);
  const bool fieldFailed = clearJavaException(name);
  if (!field || fieldFailed) return nullptr;
  jobject local = g_api.env->GetStaticObjectField(owner, field);
  const bool valueFailed = clearJavaException(name);
  if (!local || valueFailed) return nullptr;
  jobject global = g_api.env->NewGlobalRef(local);
  const bool globalFailed = clearJavaException("NewGlobalRef(object)");
  g_api.env->DeleteLocalRef(local);
  if (!global || globalFailed) return nullptr;
  return global;
}

bool loadApi() {
  g_api.bitmap = globalClass("android/graphics/Bitmap");
  g_api.bitmapConfig = globalClass("android/graphics/Bitmap$Config");
  g_api.canvas = globalClass("android/graphics/Canvas");
  g_api.textPaint = globalClass("android/text/TextPaint");
  g_api.typeface = globalClass("android/graphics/Typeface");
  g_api.staticLayoutBuilder = globalClass("android/text/StaticLayout$Builder");
  g_api.staticLayout = globalClass("android/text/StaticLayout");
  g_api.layout = globalClass("android/text/Layout");
  g_api.textDirectionHeuristics = globalClass("android/text/TextDirectionHeuristics");
  g_api.textUtils = globalClass("android/text/TextUtils");
  g_api.truncateAt = globalClass("android/text/TextUtils$TruncateAt");
  if (!g_api.bitmap || !g_api.bitmapConfig || !g_api.canvas || !g_api.textPaint ||
      !g_api.typeface || !g_api.staticLayoutBuilder || !g_api.staticLayout ||
      !g_api.layout || !g_api.textDirectionHeuristics || !g_api.textUtils || !g_api.truncateAt)
    return false;

  g_api.bitmapCreate = g_api.env->GetStaticMethodID(g_api.bitmap, "createBitmap",
      "(IILandroid/graphics/Bitmap$Config;)Landroid/graphics/Bitmap;");
  g_api.bitmapGetPixels = g_api.env->GetMethodID(g_api.bitmap, "getPixels", "([IIIIIII)V");
  g_api.canvasCtor = g_api.env->GetMethodID(g_api.canvas, "<init>", "(Landroid/graphics/Bitmap;)V");
  g_api.textPaintCtor = g_api.env->GetMethodID(g_api.textPaint, "<init>", "(I)V");
  g_api.paintSetTextSize = g_api.env->GetMethodID(g_api.textPaint, "setTextSize", "(F)V");
  g_api.paintSetColor = g_api.env->GetMethodID(g_api.textPaint, "setColor", "(I)V");
  g_api.paintSetTypeface = g_api.env->GetMethodID(g_api.textPaint, "setTypeface", "(Landroid/graphics/Typeface;)Landroid/graphics/Typeface;");
  g_api.typefaceCreate = g_api.env->GetStaticMethodID(g_api.typeface, "create",
      "(Ljava/lang/String;I)Landroid/graphics/Typeface;");
  g_api.builderObtain = g_api.env->GetStaticMethodID(g_api.staticLayoutBuilder, "obtain",
      "(Ljava/lang/CharSequence;IILandroid/text/TextPaint;I)Landroid/text/StaticLayout$Builder;");
  g_api.builderSetAlignment = g_api.env->GetMethodID(g_api.staticLayoutBuilder, "setAlignment",
      "(Landroid/text/Layout$Alignment;)Landroid/text/StaticLayout$Builder;");
  g_api.builderSetTextDirection = g_api.env->GetMethodID(g_api.staticLayoutBuilder, "setTextDirection",
      "(Landroid/text/TextDirectionHeuristic;)Landroid/text/StaticLayout$Builder;");
  g_api.builderSetIncludePad = g_api.env->GetMethodID(g_api.staticLayoutBuilder, "setIncludePad",
      "(Z)Landroid/text/StaticLayout$Builder;");
  g_api.builderSetMaxLines = g_api.env->GetMethodID(g_api.staticLayoutBuilder, "setMaxLines",
      "(I)Landroid/text/StaticLayout$Builder;");
  g_api.builderSetEllipsize = g_api.env->GetMethodID(g_api.staticLayoutBuilder, "setEllipsize",
      "(Landroid/text/TextUtils$TruncateAt;)Landroid/text/StaticLayout$Builder;");
  g_api.builderSetEllipsizedWidth = g_api.env->GetMethodID(g_api.staticLayoutBuilder, "setEllipsizedWidth",
      "(I)Landroid/text/StaticLayout$Builder;");
  g_api.builderBuild = g_api.env->GetMethodID(g_api.staticLayoutBuilder, "build", "()Landroid/text/StaticLayout;");
  g_api.layoutGetHeight = g_api.env->GetMethodID(g_api.layout, "getHeight", "()I");
  g_api.layoutDraw = g_api.env->GetMethodID(g_api.layout, "draw", "(Landroid/graphics/Canvas;)V");
  if (clearJavaException("lookup text methods")) return false;
  if (!g_api.bitmapCreate || !g_api.bitmapGetPixels || !g_api.canvasCtor || !g_api.textPaintCtor ||
      !g_api.paintSetTextSize || !g_api.paintSetColor || !g_api.paintSetTypeface || !g_api.typefaceCreate ||
      !g_api.builderObtain || !g_api.builderSetAlignment || !g_api.builderSetTextDirection ||
      !g_api.builderSetIncludePad || !g_api.builderSetMaxLines || !g_api.builderSetEllipsize ||
      !g_api.builderSetEllipsizedWidth || !g_api.builderBuild || !g_api.layoutGetHeight || !g_api.layoutDraw)
    return false;

  g_api.bitmapArgb8888 = globalObject(g_api.bitmapConfig, "ARGB_8888", "Landroid/graphics/Bitmap$Config;");
  g_api.alignNormal = globalObject(g_api.layout, "ALIGN_NORMAL", "Landroid/text/Layout$Alignment;");
  g_api.firstStrongLtr = globalObject(g_api.textDirectionHeuristics, "FIRSTSTRONG_LTR", "Landroid/text/TextDirectionHeuristic;");
  g_api.truncateEnd = globalObject(g_api.truncateAt, "END", "Landroid/text/TextUtils$TruncateAt;");
  if (clearJavaException("lookup text constants")) return false;
  return g_api.bitmapArgb8888 && g_api.alignNormal && g_api.firstStrongLtr && g_api.truncateEnd;
}

void releaseApi() {
  if (g_api.env) {
    jclass* classes[] = {&g_api.bitmap, &g_api.bitmapConfig, &g_api.canvas, &g_api.textPaint,
      &g_api.typeface, &g_api.staticLayoutBuilder, &g_api.staticLayout, &g_api.layout,
      &g_api.textDirectionHeuristics, &g_api.textUtils, &g_api.truncateAt};
    for (jclass* ref : classes) {
      if (*ref) g_api.env->DeleteGlobalRef(*ref);
      *ref = nullptr;
    }
    jobject* objects[] = {&g_api.bitmapArgb8888, &g_api.alignNormal, &g_api.firstStrongLtr, &g_api.truncateEnd};
    for (jobject* ref : objects) {
      if (*ref) g_api.env->DeleteGlobalRef(*ref);
      *ref = nullptr;
    }
  }
  if (g_api.attachedHere && g_api.vm) g_api.vm->DetachCurrentThread();
  g_api = AndroidApi{};
}

std::string makeKey(const std::string& text, int width, int fontQ, ImU32 color, int maxLines, bool ellipsis) {
  std::string key;
  key.reserve(text.size() + 32);
  key.append(text);
  const uint32_t attrs[] = {static_cast<uint32_t>(width), static_cast<uint32_t>(fontQ), color,
                            static_cast<uint32_t>(maxLines), ellipsis ? 1u : 0u};
  key.append(reinterpret_cast<const char*>(attrs), sizeof(attrs));
  return key;
}

bool evictOne() {
  auto victim = g_cache.end();
  for (auto it = g_cache.begin(); it != g_cache.end(); ++it) {
    if (g_framePins.find(it->second.texture) != g_framePins.end()) continue;
    if (victim == g_cache.end() || it->second.lastUse < victim->second.lastUse) victim = it;
  }
  if (victim == g_cache.end()) return false;
  if (victim->second.texture) glDeleteTextures(1, &victim->second.texture);
  g_cacheBytes -= std::min(g_cacheBytes, victim->second.bytes);
  g_cache.erase(victim);
  return true;
}

jint toAndroidArgb(ImU32 color) {
  const ImVec4 c = ImGui::ColorConvertU32ToFloat4(color);
  const auto channel = [](float value) -> uint32_t {
    return static_cast<uint32_t>(std::clamp(static_cast<int>(std::lround(value * 255.0f)), 0, 255));
  };
  const uint32_t a = channel(c.w), r = channel(c.x), g = channel(c.y), b = channel(c.z);
  return static_cast<jint>((a << 24) | (r << 16) | (g << 8) | b);
}

bool buildTexture(const std::string& text, int width, float fontPx, ImU32 color,
                  int maxLines, bool ellipsis, TextureEntry& out) {
  if (!g_api.env || !g_api.initialized || width <= 0 || text.empty()) return false;
  ScopedLocalFrame localFrame(g_api.env);
  if (!localFrame.active) { clearJavaException("PushLocalFrame"); return false; }
  if (text.size() > kMaxInputBytes || width > kMaxBitmapWidth) return false;

  std::vector<uint16_t> utf16;
  if (!utf8_text::toUtf16(text, utf16, kMaxInputBytes)) return false;
  static_assert(sizeof(jchar) == sizeof(uint16_t), "JNI jchar must be UTF-16 code units");
  const jchar* utf16Data = utf16.empty() ? nullptr : reinterpret_cast<const jchar*>(utf16.data());
  jstring jtext = g_api.env->NewString(utf16Data, static_cast<jsize>(utf16.size()));
  const bool stringFailed = clearJavaException("NewString");
  if (!jtext || stringFailed) return false;

  jobject paint = g_api.env->NewObject(g_api.textPaint, g_api.textPaintCtor, kPaintAntiAlias | kPaintSubpixelText);
  const bool paintFailed = clearJavaException("TextPaint");
  if (!paint || paintFailed) { g_api.env->DeleteLocalRef(jtext); return false; }
  const float safeFontPx = std::clamp(fontPx, 8.0f, 96.0f);
  g_api.env->CallVoidMethod(paint, g_api.paintSetTextSize, safeFontPx);
  g_api.env->CallVoidMethod(paint, g_api.paintSetColor, toAndroidArgb(color));
  jstring family = g_api.env->NewStringUTF("sans-serif");
  jobject typeface = family ? g_api.env->CallStaticObjectMethod(g_api.typeface, g_api.typefaceCreate, family, 0) : nullptr;
  jobject appliedTypeface = typeface ? g_api.env->CallObjectMethod(paint, g_api.paintSetTypeface, typeface) : nullptr;
  if (appliedTypeface) g_api.env->DeleteLocalRef(appliedTypeface);
  if (clearJavaException("configure TextPaint")) {
    if (typeface) g_api.env->DeleteLocalRef(typeface);
    if (family) g_api.env->DeleteLocalRef(family);
    g_api.env->DeleteLocalRef(paint); g_api.env->DeleteLocalRef(jtext); return false;
  }

  jobject builder = g_api.env->CallStaticObjectMethod(g_api.staticLayoutBuilder, g_api.builderObtain,
      jtext, 0, static_cast<jint>(utf16.size()), paint, width);
  bool builderFailed = false;
  if (builder) {
    jobject chained = g_api.env->CallObjectMethod(builder, g_api.builderSetAlignment, g_api.alignNormal);
    if (chained) g_api.env->DeleteLocalRef(chained);
    chained = g_api.env->CallObjectMethod(builder, g_api.builderSetTextDirection, g_api.firstStrongLtr);
    if (chained) g_api.env->DeleteLocalRef(chained);
    chained = g_api.env->CallObjectMethod(builder, g_api.builderSetIncludePad, JNI_FALSE);
    if (chained) g_api.env->DeleteLocalRef(chained);
    if (maxLines > 0) {
      chained = g_api.env->CallObjectMethod(builder, g_api.builderSetMaxLines, maxLines);
      if (chained) g_api.env->DeleteLocalRef(chained);
      if (ellipsis) {
        chained = g_api.env->CallObjectMethod(builder, g_api.builderSetEllipsize, g_api.truncateEnd);
        if (chained) g_api.env->DeleteLocalRef(chained);
        chained = g_api.env->CallObjectMethod(builder, g_api.builderSetEllipsizedWidth, width);
        if (chained) g_api.env->DeleteLocalRef(chained);
      }
    }
    builderFailed = clearJavaException("configure StaticLayout.Builder");
  }
  jobject layout = (builder && !builderFailed) ? g_api.env->CallObjectMethod(builder, g_api.builderBuild) : nullptr;
  if (clearJavaException("build StaticLayout") || !layout) {
    if (layout) g_api.env->DeleteLocalRef(layout);
    if (builder) g_api.env->DeleteLocalRef(builder);
    if (typeface) g_api.env->DeleteLocalRef(typeface);
    if (family) g_api.env->DeleteLocalRef(family);
    g_api.env->DeleteLocalRef(paint); g_api.env->DeleteLocalRef(jtext); return false;
  }

  jint height = g_api.env->CallIntMethod(layout, g_api.layoutGetHeight);
  if (clearJavaException("StaticLayout.getHeight") || height <= 0 || height > kMaxBitmapHeight) {
    g_api.env->DeleteLocalRef(layout); g_api.env->DeleteLocalRef(builder);
    if (typeface) g_api.env->DeleteLocalRef(typeface);
    if (family) g_api.env->DeleteLocalRef(family);
    g_api.env->DeleteLocalRef(paint); g_api.env->DeleteLocalRef(jtext); return false;
  }

  jobject bitmap = g_api.env->CallStaticObjectMethod(g_api.bitmap, g_api.bitmapCreate, width, height, g_api.bitmapArgb8888);
  jobject canvasObj = bitmap ? g_api.env->NewObject(g_api.canvas, g_api.canvasCtor, bitmap) : nullptr;
  if (canvasObj) g_api.env->CallVoidMethod(layout, g_api.layoutDraw, canvasObj);
  if (clearJavaException("draw StaticLayout") || !bitmap || !canvasObj) {
    if (canvasObj) g_api.env->DeleteLocalRef(canvasObj);
    if (bitmap) g_api.env->DeleteLocalRef(bitmap);
    g_api.env->DeleteLocalRef(layout); g_api.env->DeleteLocalRef(builder);
    if (typeface) g_api.env->DeleteLocalRef(typeface);
    if (family) g_api.env->DeleteLocalRef(family);
    g_api.env->DeleteLocalRef(paint); g_api.env->DeleteLocalRef(jtext); return false;
  }

  const jsize pixelCount = static_cast<jsize>(width) * height;
  jintArray pixels = g_api.env->NewIntArray(pixelCount);
  if (pixels) g_api.env->CallVoidMethod(bitmap, g_api.bitmapGetPixels, pixels, 0, width, 0, 0, width, height);
  if (clearJavaException("Bitmap.getPixels") || !pixels) {
    if (pixels) g_api.env->DeleteLocalRef(pixels);
    g_api.env->DeleteLocalRef(canvasObj); g_api.env->DeleteLocalRef(bitmap);
    g_api.env->DeleteLocalRef(layout); g_api.env->DeleteLocalRef(builder);
    if (typeface) g_api.env->DeleteLocalRef(typeface);
    if (family) g_api.env->DeleteLocalRef(family);
    g_api.env->DeleteLocalRef(paint); g_api.env->DeleteLocalRef(jtext); return false;
  }
  std::vector<jint> argb(static_cast<size_t>(pixelCount));
  g_api.env->GetIntArrayRegion(pixels, 0, pixelCount, argb.data());
  if (clearJavaException("read bitmap pixels")) {
    g_api.env->DeleteLocalRef(pixels); g_api.env->DeleteLocalRef(canvasObj); g_api.env->DeleteLocalRef(bitmap);
    g_api.env->DeleteLocalRef(layout); g_api.env->DeleteLocalRef(builder);
    if (typeface) g_api.env->DeleteLocalRef(typeface);
    if (family) g_api.env->DeleteLocalRef(family);
    g_api.env->DeleteLocalRef(paint); g_api.env->DeleteLocalRef(jtext); return false;
  }

  std::vector<uint8_t> rgba(static_cast<size_t>(pixelCount) * 4u);
  for (size_t i = 0; i < static_cast<size_t>(pixelCount); ++i) {
    const uint32_t p = static_cast<uint32_t>(argb[i]);
    // Android Bitmap.getPixels() returns non-premultiplied packed ARGB values.
    // Copy channels directly; un-premultiplying here would create bright halos.
    rgba[i * 4 + 0] = static_cast<uint8_t>((p >> 16) & 0xFF);
    rgba[i * 4 + 1] = static_cast<uint8_t>((p >> 8) & 0xFF);
    rgba[i * 4 + 2] = static_cast<uint8_t>(p & 0xFF);
    rgba[i * 4 + 3] = static_cast<uint8_t>((p >> 24) & 0xFF);
  }

  GLuint texture = 0;
  glGenTextures(1, &texture);
  if (!texture) {
    g_api.env->DeleteLocalRef(pixels); g_api.env->DeleteLocalRef(canvasObj); g_api.env->DeleteLocalRef(bitmap);
    g_api.env->DeleteLocalRef(layout); g_api.env->DeleteLocalRef(builder);
    if (typeface) g_api.env->DeleteLocalRef(typeface);
    if (family) g_api.env->DeleteLocalRef(family);
    g_api.env->DeleteLocalRef(paint); g_api.env->DeleteLocalRef(jtext); return false;
  }
  glBindTexture(GL_TEXTURE_2D, texture);
  glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_LINEAR);
  glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_LINEAR);
  glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, GL_CLAMP_TO_EDGE);
  glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, GL_CLAMP_TO_EDGE);
  glPixelStorei(GL_UNPACK_ALIGNMENT, 4);
  glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA, width, height, 0, GL_RGBA, GL_UNSIGNED_BYTE, rgba.data());
  const GLenum glError = glGetError();
  glBindTexture(GL_TEXTURE_2D, 0);
  if (glError != GL_NO_ERROR) {
    diag::log("android text: glTexImage2D failed 0x%x", glError);
    glDeleteTextures(1, &texture);
    texture = 0;
  }

  g_api.env->DeleteLocalRef(pixels); g_api.env->DeleteLocalRef(canvasObj); g_api.env->DeleteLocalRef(bitmap);
  g_api.env->DeleteLocalRef(layout); g_api.env->DeleteLocalRef(builder);
  if (typeface) g_api.env->DeleteLocalRef(typeface);
  if (family) g_api.env->DeleteLocalRef(family);
  g_api.env->DeleteLocalRef(paint); g_api.env->DeleteLocalRef(jtext);
  if (!texture) return false;

  out.texture = texture;
  out.width = width;
  out.height = height;
  out.bytes = rgba.size();
  return true;
}

bool getTexture(const std::string& text, float widthF, float fontPixels, ImU32 color,
                int maxLines, bool ellipsis, TextureEntry*& out) {
  if (!g_ready || text.empty() || text.size() > kMaxInputBytes) return false;
  const int width = std::clamp(static_cast<int>(widthF), 1, kMaxBitmapWidth);
  const int fontQ = std::clamp(static_cast<int>(fontPixels * 4.0f + 0.5f), 32, 384);
  const float quantizedFont = static_cast<float>(fontQ) * 0.25f;
  const std::string key = makeKey(text, width, fontQ, color, maxLines, ellipsis);
  auto found = g_cache.find(key);
  if (found != g_cache.end()) {
    found->second.lastUse = ++g_clock;
    g_framePins.insert(found->second.texture);
    out = &found->second;
    return true;
  }

  TextureEntry entry;
  if (!buildTexture(text, width, quantizedFont, color, maxLines, ellipsis, entry)) return false;
  if (entry.bytes <= kMaxCacheBytes) {
    while (!g_cache.empty() && (g_cache.size() >= kMaxCacheEntries || g_cacheBytes + entry.bytes > kMaxCacheBytes)) {
      if (!evictOne()) break; // Every remaining cache entry is referenced by this frame's draw list.
    }
    if (g_cache.size() < kMaxCacheEntries && g_cacheBytes + entry.bytes <= kMaxCacheBytes) {
      entry.lastUse = ++g_clock;
      try {
        auto inserted = g_cache.emplace(key, entry);
        if (inserted.second) {
          g_cacheBytes += entry.bytes;
          g_framePins.insert(entry.texture);
          out = &inserted.first->second;
          return true;
        }
        glDeleteTextures(1, &entry.texture);
        inserted.first->second.lastUse = ++g_clock;
        g_framePins.insert(inserted.first->second.texture);
        out = &inserted.first->second;
        return true;
      } catch (...) {
        glDeleteTextures(1, &entry.texture);
        return false;
      }
    }
  }

  // Large or frame-pinned entries are transient and released after this frame renders.
  try {
    g_frameTextures.push_back(entry.texture);
  } catch (...) {
    glDeleteTextures(1, &entry.texture);
    return false;
  }
  static thread_local TextureEntry transient;
  transient = entry;
  out = &transient;
  return true;
}

void drawImage(const TextureEntry& entry, const ImVec2& pos, const ImVec2& size) {
  ImDrawList* dl = ImGui::GetWindowDrawList();
  const ImTextureID id = (ImTextureID)(intptr_t)entry.texture;
  // ImGui assigns UV (0,0) to the top-left screen vertex; the first uploaded
  // Android bitmap row is also the top row, so the default UV orientation is correct.
  dl->AddImage(id, pos, ImVec2(pos.x + size.x, pos.y + size.y));
}

}  // namespace

bool initialize() {
  if (g_ready) return true;
  JavaVM* vm = diag::vm();
  if (!vm) { diag::log("android text: JavaVM unavailable; native Unicode renderer disabled"); return false; }
  JNIEnv* env = nullptr;
  const jint status = vm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6);
  if (status == JNI_EDETACHED) {
    const jint attachStatus = vm->AttachCurrentThread(DIAG_ENV_PP(&env), nullptr);
    if (attachStatus != JNI_OK) {
      diag::log("android text: AttachCurrentThread failed (%d)", attachStatus);
      return false;
    }
    g_api.attachedHere = true;
    if (!env) {
      diag::log("android text: AttachCurrentThread returned a null JNIEnv");
      vm->DetachCurrentThread();
      g_api.attachedHere = false;
      return false;
    }
  } else if (status != JNI_OK || !env) {
    diag::log("android text: GetEnv failed (%d)", status); return false;
  }
  g_api.vm = vm;
  g_api.env = env;
  if (!loadApi()) {
    diag::log("android text: Android StaticLayout API unavailable; native Unicode renderer disabled");
    releaseApi();
    return false;
  }
  g_api.initialized = true;
  g_ready = true;
  diag::log("android text: StaticLayout shaping/bi-di/font fallback active");
  return true;
}

void shutdown() {
  if (g_api.env) {
    for (auto& item : g_cache) if (item.second.texture) glDeleteTextures(1, &item.second.texture);
  }
  for (GLuint texture : g_frameTextures) if (texture) glDeleteTextures(1, &texture);
  g_frameTextures.clear();
  g_framePins.clear();
  g_cache.clear();
  g_cacheBytes = 0;
  g_clock = 0;
  g_ready = false;
  releaseApi();
}

void afterRender() {
  if (!g_frameTextures.empty()) {
    glDeleteTextures(static_cast<GLsizei>(g_frameTextures.size()), g_frameTextures.data());
    g_frameTextures.clear();
  }
  g_framePins.clear();
}

bool ready() { return g_ready; }

bool selectable(const char* id, const std::string& utf8, float fontPixels,
                ImU32 color, bool* clicked) {
  if (clicked) *clicked = false;
  if (!g_ready || !clicked) return false;
  const float width = std::max(1.0f, ImGui::GetContentRegionAvail().x);
  TextureEntry* entry = nullptr;
  if (!getTexture(utf8, width, fontPixels, color, 1, true, entry)) return false;
  const float rowHeight = std::max(ImGui::GetFrameHeight(), static_cast<float>(entry->height)) +
                          ImGui::GetStyle().FramePadding.y * 0.45f;
  const ImVec2 start = ImGui::GetCursorScreenPos();
  const bool pressed = ImGui::InvisibleButton(id, ImVec2(width, rowHeight));
  if (ImGui::IsItemHovered()) {
    const ImU32 bg = ImGui::GetColorU32(ImGui::IsItemActive() ? ImGuiCol_HeaderActive : ImGuiCol_HeaderHovered);
    ImGui::GetWindowDrawList()->AddRectFilled(start, ImVec2(start.x + width, start.y + rowHeight), bg,
                                              ImGui::GetStyle().FrameRounding);
  }
  const float y = start.y + std::max(0.0f, (rowHeight - static_cast<float>(entry->height)) * 0.5f);
  drawImage(*entry, ImVec2(start.x, y), ImVec2(static_cast<float>(entry->width), static_cast<float>(entry->height)));
  *clicked = pressed;
  return true;
}

bool wrapped(const std::string& utf8, float fontPixels, ImU32 color, float maxHeightPixels) {
  if (!g_ready || utf8.empty() || utf8.size() > kMaxInputBytes) return false;
  const float width = std::max(1.0f, ImGui::GetContentRegionAvail().x);
  if (utf8.size() <= 1800) {
    TextureEntry* entry = nullptr;
    if (!getTexture(utf8, width, fontPixels, color, 0, false, entry) || entry->height > maxHeightPixels)
      return false;
    const ImVec2 size(static_cast<float>(entry->width), static_cast<float>(entry->height));
    const ImVec2 start = ImGui::GetCursorScreenPos();
    ImGui::Dummy(size);
    drawImage(*entry, start, size);
    return true;
  }

  // Large details are chunked at UTF-8 boundaries (prefer paragraph boundaries). Their
  // textures are frame-scoped so the cache cannot evict an earlier segment before ImGui
  // submits the draw list. The renderer calls afterRender() after GL consumes that list.
  constexpr size_t kChunkBytes = 1800;
  constexpr size_t kMaxFrameTextureBytes = 24u * 1024u * 1024u;
  std::vector<TextureEntry> chunks;
  try {
    // A newline/word cut is accepted after one third of the target chunk size.
    chunks.reserve(utf8.size() / (kChunkBytes / 3) + 1);
  } catch (...) {
    return false;
  }
  size_t offset = 0;
  size_t totalBytes = 0;
  while (offset < utf8.size()) {
    size_t end = std::min(utf8.size(), offset + kChunkBytes);
    if (end < utf8.size()) {
      const size_t newline = utf8.rfind('\n', end);
      const size_t whitespace = utf8.find_last_of(" \t\r,;{}[]", end);
      const size_t paragraphCut = newline != std::string::npos && newline > offset + kChunkBytes / 3
        ? newline + 1 : std::string::npos;
      const size_t wordCut = whitespace != std::string::npos && whitespace > offset + kChunkBytes / 3
        ? whitespace + 1 : std::string::npos;
      if (paragraphCut != std::string::npos) end = paragraphCut;
      else if (wordCut != std::string::npos) end = wordCut;
      else {
        while (end > offset && (static_cast<uint8_t>(utf8[end]) & 0xC0u) == 0x80u) --end;
      }
    }
    if (end <= offset) return false;
    TextureEntry entry;
    if (!buildTexture(utf8.substr(offset, end - offset),
                      std::clamp(static_cast<int>(width), 1, kMaxBitmapWidth),
                      std::clamp(fontPixels, 8.0f, 96.0f), color, 0, false, entry)) {
      for (const auto& built : chunks) if (built.texture) glDeleteTextures(1, &built.texture);
      return false;
    }
    totalBytes += entry.bytes;
    if (entry.height > maxHeightPixels || totalBytes > kMaxFrameTextureBytes) {
      glDeleteTextures(1, &entry.texture);
      for (const auto& built : chunks) if (built.texture) glDeleteTextures(1, &built.texture);
      return false;
    }
    try {
      chunks.push_back(entry);
    } catch (...) {
      glDeleteTextures(1, &entry.texture);
      for (const auto& built : chunks) if (built.texture) glDeleteTextures(1, &built.texture);
      return false;
    }
    offset = end;
  }

  try {
    g_frameTextures.reserve(g_frameTextures.size() + chunks.size());
  } catch (...) {
    for (const auto& built : chunks) if (built.texture) glDeleteTextures(1, &built.texture);
    return false;
  }
  for (const auto& entry : chunks) {
    const ImVec2 size(static_cast<float>(entry.width), static_cast<float>(entry.height));
    const ImVec2 start = ImGui::GetCursorScreenPos();
    ImGui::Dummy(size);
    drawImage(entry, start, size);
    g_frameTextures.push_back(entry.texture);
  }
  return true;
}

}  // namespace android_text
