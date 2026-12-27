#include "state.h"
#include "diag.h"
#include <imgui.h>
#include <imgui_internal.h>
#include <imgui_impl_opengl3.h>
#include <android/native_window.h>
#include <android/native_window_jni.h>
#include <EGL/egl.h>
#include <GLES3/gl3.h>
#include <algorithm>
#include <cfloat>
#include <chrono>
#include <thread>
#include <unistd.h>

std::atomic<bool> g_menuOpen{false};
std::atomic<float> g_density{2.0f};
std::atomic<unsigned long long> g_frames{0};
std::atomic<bool> g_renderRunning{false};

namespace {

using Clock = std::chrono::steady_clock;

struct TouchEv { int a; float x, y; };
struct Region { float x0, y0, x1, y1; };
constexpr int kMaxRegions = 24;

std::atomic<int> g_w{0}, g_h{0}, g_gen{0};
std::atomic<bool> g_run{false}, g_wantText{false};
std::atomic<long long> g_lastTouchMs{0};
std::mutex g_ctlMtx;                 // serialises start / stop of the render thread
std::thread g_thr;
std::mutex g_evMtx;                  // guards the input queues and the hit regions
std::vector<TouchEv> g_ev;
std::string g_text;
std::vector<int> g_special;
Region g_regions[kMaxRegions];
int g_regionN = 0;
ImGuiContext* g_igui = nullptr;

long long nowMs() { return std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now().time_since_epoch()).count(); }

// ------------------------------------------------------------------------ EGL
struct Egl {
  EGLDisplay dpy = EGL_NO_DISPLAY;
  EGLSurface surf = EGL_NO_SURFACE;
  EGLContext ctx = EGL_NO_CONTEXT;
};

bool eglSetup(Egl& e, ANativeWindow* win) {
  e.dpy = eglGetDisplay(EGL_DEFAULT_DISPLAY);
  if (e.dpy == EGL_NO_DISPLAY) { diag::log("egl: no display"); return false; }
  if (!eglInitialize(e.dpy, nullptr, nullptr)) { diag::log("egl: initialize failed 0x%x", eglGetError()); return false; }
  eglBindAPI(EGL_OPENGL_ES_API);
  const EGLint cfgAttr[] = {EGL_SURFACE_TYPE, EGL_WINDOW_BIT, EGL_RENDERABLE_TYPE, EGL_OPENGL_ES3_BIT,
                            EGL_RED_SIZE, 8, EGL_GREEN_SIZE, 8, EGL_BLUE_SIZE, 8, EGL_ALPHA_SIZE, 8, EGL_NONE};
  EGLConfig cfg = nullptr;
  EGLint n = 0;
  if (!eglChooseConfig(e.dpy, cfgAttr, &cfg, 1, &n) || n < 1) { diag::log("egl: no matching config"); return false; }
  e.surf = eglCreateWindowSurface(e.dpy, cfg, win, nullptr);
  if (e.surf == EGL_NO_SURFACE) { diag::log("egl: window surface failed 0x%x", eglGetError()); return false; }
  const EGLint ctxAttr[] = {EGL_CONTEXT_CLIENT_VERSION, 3, EGL_NONE};
  e.ctx = eglCreateContext(e.dpy, cfg, EGL_NO_CONTEXT, ctxAttr);
  if (e.ctx == EGL_NO_CONTEXT) { diag::log("egl: context failed 0x%x", eglGetError()); return false; }
  if (!eglMakeCurrent(e.dpy, e.surf, e.surf, e.ctx)) { diag::log("egl: makeCurrent failed 0x%x", eglGetError()); return false; }
  eglSwapInterval(e.dpy, 1);
  return true;
}

void eglTeardown(Egl& e) {
  if (e.dpy == EGL_NO_DISPLAY) return;
  eglMakeCurrent(e.dpy, EGL_NO_SURFACE, EGL_NO_SURFACE, EGL_NO_CONTEXT);
  if (e.surf != EGL_NO_SURFACE) eglDestroySurface(e.dpy, e.surf);
  if (e.ctx != EGL_NO_CONTEXT) eglDestroyContext(e.dpy, e.ctx);
  eglTerminate(e.dpy);
  e = Egl();
}

// ---------------------------------------------------------------------- ImGui
void loadFont(ImGuiIO& io, float d) {
  if (!io.Fonts->Fonts.empty()) return;                 // atlas survives surface restarts
  ImFontConfig fc;
  fc.OversampleH = 2;
  static const char* kFonts[] = {"/system/fonts/Roboto-Regular.ttf", "/system/fonts/Roboto[wdth,wght].ttf",
                                 "/system/fonts/NotoSans-Regular.ttf", "/system/fonts/DroidSans.ttf"};
  for (const char* p : kFonts) {
    if (access(p, R_OK) != 0) continue;
    if (io.Fonts->AddFontFromFileTTF(p, 16.0f * d, &fc)) { diag::log("font %s", p); return; }
  }
  fc.SizePixels = 13.0f * d;                            // the built-in font, scaled to the screen
  io.Fonts->AddFontDefault(&fc);
  diag::log("font: built-in fallback (no system font found)");
}

void createContext(float d) {
  g_igui = ImGui::CreateContext();
  ImGuiIO& io = ImGui::GetIO();
  io.IniFilename = nullptr;                             // the working directory of an app is not writable
  io.LogFilename = nullptr;
  io.ConfigWindowsMoveFromTitleBarOnly = true;          // a finger must be able to rest on a window
  io.MouseDragThreshold = 4.0f * d;
  loadFont(io, d);
  ImGui::GetStyle() = ImGuiStyle();
  ImGui::StyleColorsDark();
  ImGui::GetStyle().ScaleAllSizes(d * 0.9f);
  ImGui::GetStyle().ScrollbarSize = 16.0f * d;          // thumb-sized scrollbars
}

// Every visible top-level ImGui window (menu, toggle, details, popups) takes touches;
// everything else goes through to the app.
void publishRegions() {
  ImGuiContext& g = *ImGui::GetCurrentContext();
  Region tmp[kMaxRegions];
  int n = 0;
  for (ImGuiWindow* w : g.Windows) {
    if (n >= kMaxRegions) break;
    if (!w->Active || w->Hidden || w->IsFallbackWindow) continue;
    // NoInputs is a composite that also contains the NoNav bits: only NoMouseInputs means "touch passes through"
    if (w->Flags & (ImGuiWindowFlags_ChildWindow | ImGuiWindowFlags_NoMouseInputs | ImGuiWindowFlags_Tooltip)) continue;
    const ImRect r = w->Rect();
    tmp[n++] = Region{r.Min.x, r.Min.y, r.Max.x, r.Max.y};
  }
  std::lock_guard<std::mutex> lk(g_evMtx);
  g_regionN = n;
  for (int i = 0; i < n; i++) g_regions[i] = tmp[i];
}

bool hitRegion(float x, float y) {
  std::lock_guard<std::mutex> lk(g_evMtx);
  for (int i = 0; i < g_regionN; i++) {
    const Region& r = g_regions[i];
    if (x >= r.x0 && x <= r.x1 && y >= r.y0 && y <= r.y1) return true;
  }
  return false;
}

void pumpInput(ImGuiIO& io) {
  std::vector<TouchEv> evs;
  std::string text;
  std::vector<int> special;
  {
    std::lock_guard<std::mutex> lk(g_evMtx);
    evs.swap(g_ev);
    text.swap(g_text);
    special.swap(g_special);
  }
  // Touch screens have no hover before the press. Telling ImGui so makes it apply the position one frame
  // before the button, otherwise tab items (and other overlap-aware widgets) need a second tap.
  if (!evs.empty()) io.AddMouseSourceEvent(ImGuiMouseSource_TouchScreen);
  for (const TouchEv& e : evs) {
    io.AddMousePosEvent(e.x, e.y);
    if (e.a == 0) {
      io.AddMouseButtonEvent(0, true);
    } else if (e.a == 1 || e.a == 3) {
      io.AddMouseButtonEvent(0, false);
      io.AddMousePosEvent(-FLT_MAX, -FLT_MAX);          // finger lifted: nothing stays hovered
    }
  }
  if (!text.empty()) io.AddInputCharactersUTF8(text.c_str());
  for (int k : special) {
    const ImGuiKey key = (k == 1) ? ImGuiKey_Backspace : ImGuiKey_Enter;
    io.AddKeyEvent(key, true);
    io.AddKeyEvent(key, false);
  }
}

void renderMain(ANativeWindow* win) {
  diag::armAltStackForThisThread();
  diag::log("renderMain start");
  Egl egl;
  if (!eglSetup(egl, win)) {
    eglTeardown(egl);
    ANativeWindow_release(win);
    g_run.store(false);
    return;
  }
  diag::log("egl makeCurrent ok");
  const float d = g_density.load();
  if (!g_igui) createContext(d);
  ImGui::SetCurrentContext(g_igui);
  ImGuiIO& io = ImGui::GetIO();
  if (!ImGui_ImplOpenGL3_Init("#version 300 es")) {
    diag::log("imgui gl init FAILED");
    eglTeardown(egl);
    ANativeWindow_release(win);
    g_run.store(false);
    return;
  }
  diag::log("imgui gl init ok");
  g_renderRunning.store(true);

  auto last = Clock::now();
  bool firstFrame = true;
  int swapErrors = 0;
  while (g_run.load()) {
    const auto frameStart = Clock::now();
    g_frames.fetch_add(1);
    pumpInput(io);
    io.DeltaTime = std::chrono::duration<float>(frameStart - last).count();
    last = frameStart;
    if (io.DeltaTime <= 0.0f || io.DeltaTime > 0.5f) io.DeltaTime = 0.016f;
    io.DisplaySize = ImVec2((float)g_w.load(), (float)g_h.load());

    ImGui_ImplOpenGL3_NewFrame();
    ImGui::NewFrame();
    try {
      ui::draw();
    } catch (const std::exception& ex) {
      diag::log("ui::draw exception: %s", ex.what());
      ImGui::ErrorCheckEndFrameRecover(nullptr);        // rebalance Begin/End so the frame can finish
    } catch (...) {
      diag::log("ui::draw exception");
      ImGui::ErrorCheckEndFrameRecover(nullptr);
    }
    g_wantText.store(io.WantTextInput);
    ImGui::Render();
    publishRegions();
    if (firstFrame) { firstFrame = false; diag::log("SMOKE PASS first ImGui frame"); }

    glViewport(0, 0, g_w.load(), g_h.load());
    glClearColor(0, 0, 0, 0);
    glClear(GL_COLOR_BUFFER_BIT);
    ImGui_ImplOpenGL3_RenderDrawData(ImGui::GetDrawData());
    if (!eglSwapBuffers(egl.dpy, egl.surf)) {
      const EGLint err = eglGetError();
      if ((swapErrors++ % 120) == 0) diag::log("eglSwapBuffers failed err=0x%x", err);
      if (err == EGL_BAD_SURFACE || err == EGL_BAD_NATIVE_WINDOW || err == EGL_CONTEXT_LOST) break;   // surface is gone
    }

    // Pacing: vsync normally does this; cap runaway loops and idle at ~30 fps when nobody interacts.
    const bool idle = !g_menuOpen.load() && (nowMs() - g_lastTouchMs.load()) > 1500;
    const auto minFrame = std::chrono::milliseconds(idle ? 33 : 4);
    const auto spent = Clock::now() - frameStart;
    if (spent < minFrame) std::this_thread::sleep_for(minFrame - spent);
  }
  g_renderRunning.store(false);
  ImGui_ImplOpenGL3_Shutdown();
  eglTeardown(egl);
  ANativeWindow_release(win);
  diag::log("renderMain end");
}

void stopLocked() {
  g_run.store(false);
  if (g_thr.joinable()) g_thr.join();
}

void startRender(ANativeWindow* win, int w, int h, float density, int gen) {
  std::lock_guard<std::mutex> lk(g_ctlMtx);
  // Activity/Surface callbacks can arrive late. Never let an older generation
  // replace a newer surface; release the native-window reference we just acquired.
  if (gen < g_gen.load()) {
    diag::log("ignored create of old surface gen=%d (current %d)", gen, g_gen.load());
    ANativeWindow_release(win);
    return;
  }
  stopLocked();                                         // a new surface replaces the old one
  g_w.store(w);
  g_h.store(h);
  g_density.store(density);
  g_gen.store(gen);
  g_run.store(true);
  g_thr = std::thread(renderMain, win);
}

}  // namespace

#define TOOL_API extern "C" __attribute__((visibility("default")))

TOOL_API void tool_surface_from_java(void* surface, int w, int h, float density, int gen) {
  diag::log("tool_surface_from_java %dx%d d=%.2f gen=%d", w, h, density, gen);
  JavaVM* vm = diag::vm();
  if (!vm) { diag::log("FAIL no JavaVM"); return; }
  JNIEnv* env = nullptr;
  if (vm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6) != JNI_OK || !env) { diag::log("FAIL GetEnv"); return; }
  ANativeWindow* win = ANativeWindow_fromSurface(env, static_cast<jobject>(surface));
  if (!win) { diag::log("FAIL ANativeWindow_fromSurface returned null"); return; }
  startRender(win, w, h, density, gen);
}

TOOL_API void tool_surface_resize(int w, int h, int gen) {
  if (gen != g_gen.load()) return;
  g_w.store(w);
  g_h.store(h);
}

// Only the surface that is currently shown may stop rendering: a late destroy callback of an
// earlier Activity's surface must not kill the new one.
TOOL_API void tool_surface_destroy(int gen) {
  std::lock_guard<std::mutex> lk(g_ctlMtx);
  if (gen != g_gen.load()) { diag::log("ignored destroy of old surface gen=%d (current %d)", gen, g_gen.load()); return; }
  stopLocked();
}

// Android calls this from the main thread for every touch on the overlay. A gesture that starts on a
// menu / toggle window belongs to the overlay until it ends, even if the finger leaves the window.
// Returns 1 when the event was consumed (the app below does not see it).
TOOL_API int tool_touch(int action, float x, float y) {
  static bool captured = false;                         // main thread only
  if (!g_run.load()) { captured = false; return 0; }
  if (action == 0) captured = hitRegion(x, y);
  if (!captured) return 0;
  if (action >= 0 && action <= 3) {
    std::lock_guard<std::mutex> lk(g_evMtx);
    g_ev.push_back({action, x, y});
    g_lastTouchMs.store(nowMs());
  }
  if (action == 1 || action == 3) captured = false;
  return 1;
}

TOOL_API void tool_text(const char* s) {
  if (!s) return;
  std::lock_guard<std::mutex> lk(g_evMtx);
  g_text += s;
  g_lastTouchMs.store(nowMs());
}

TOOL_API void tool_special(int k) {
  std::lock_guard<std::mutex> lk(g_evMtx);
  g_special.push_back(k);
  g_lastTouchMs.store(nowMs());
}

// ImGui knows after the frame that handled a tap whether a text field is active.
TOOL_API int tool_want_text() { return g_wantText.load() ? 1 : 0; }
