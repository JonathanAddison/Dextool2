// End-to-end test of native/renderer.cpp + native/ui.cpp on the host.
//
//  * renderer.cpp is included directly, so its real render thread, touch capture, input regions,
//    text/IME queue and surface generations run unchanged.
//  * EGL / GLES / ANativeWindow and the ImGui GL backend are replaced by fakes.
//  * ImGui's test-engine hooks give the position of every widget, so the test can "tap" buttons by label
//    through tool_touch() exactly like Android would, and inspect the JSON that goes to the agent.
//
// Build/run: tests/native/run.sh
#include "../../native/renderer.cpp"

#include <condition_variable>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <functional>
#include <sys/stat.h>

// ------------------------------------------------------------------ fake platform
struct ANativeWindow { int id; };
static std::atomic<int> g_released{0};
static std::atomic<unsigned> g_swaps{0};

extern "C" {
EGLDisplay eglGetDisplay(void*) { return (EGLDisplay)1; }
EGLBoolean eglInitialize(EGLDisplay, EGLint*, EGLint*) { return 1; }
EGLBoolean eglChooseConfig(EGLDisplay, const EGLint*, EGLConfig* c, EGLint, EGLint* n) { *c = (EGLConfig)1; *n = 1; return 1; }
EGLSurface eglCreateWindowSurface(EGLDisplay, EGLConfig, EGLNativeWindowType, const EGLint*) { return (EGLSurface)1; }
EGLBoolean eglBindAPI(EGLenum) { return 1; }
EGLContext eglCreateContext(EGLDisplay, EGLConfig, EGLContext, const EGLint*) { return (EGLContext)1; }
EGLBoolean eglMakeCurrent(EGLDisplay, EGLSurface, EGLSurface, EGLContext) { return 1; }
EGLBoolean eglSwapInterval(EGLDisplay, EGLint) { return 1; }
EGLBoolean eglSwapBuffers(EGLDisplay, EGLSurface) { g_swaps++; return 1; }
EGLint eglGetError(void) { return EGL_SUCCESS; }
EGLBoolean eglDestroySurface(EGLDisplay, EGLSurface) { return 1; }
EGLBoolean eglDestroyContext(EGLDisplay, EGLContext) { return 1; }
EGLBoolean eglTerminate(EGLDisplay) { return 1; }
void ANativeWindow_release(ANativeWindow*) { g_released++; }
void glViewport(int, int, int, int) {}
void glClearColor(float, float, float, float) {}
void glClear(unsigned) {}
}

bool ImGui_ImplOpenGL3_Init(const char*) { return true; }
void ImGui_ImplOpenGL3_Shutdown() {}
void ImGui_ImplOpenGL3_NewFrame() {
  unsigned char* px; int w, h;
  ImGui::GetIO().Fonts->GetTexDataAsRGBA32(&px, &w, &h);       // ImGui asserts that the atlas is built
  ImGui::GetIO().Fonts->SetTexID((ImTextureID)1);
}
void ImGui_ImplOpenGL3_RenderDrawData(ImDrawData*) {}

// ------------------------------------------------------------------ fake diag / bridge
static std::mutex g_sentMtx;
static std::vector<json> g_sent;
static int g_exportCalls = 0;
static bool g_pubOn = true, g_crashOn = true;
static std::string g_testDir = "/tmp/dextool-e2e";
static void sh(const std::string& cmd) { int r = system(cmd.c_str()); (void)r; }

namespace diag {
void init(JavaVM*) {}
JavaVM* vm() { return nullptr; }
void armAltStackForThisThread() {}
void log(const char* fmt, ...) {
  if (!getenv("E2E_LOG")) return;
  va_list ap; va_start(ap, fmt); vfprintf(stderr, fmt, ap); va_end(ap); fputc('\n', stderr);
}
void setDir(const std::string& d) { if (!d.empty()) sh("mkdir -p '" + d + "'"); }
std::string dir() { return g_testDir; }
bool publishAll(bool) { return true; }
void setPublishEnabled(bool on) { g_pubOn = on; }
void setCrashHandlerEnabled(bool on) { g_crashOn = on; }
}  // namespace diag
extern "C" void tool_export_logs() { g_exportCalls++; }
namespace bridge {
void post(const json& j) { std::lock_guard<std::mutex> lk(g_sentMtx); g_sent.push_back(j); }
}  // namespace bridge

// ------------------------------------------------------------------ widget registry (ImGui test-engine hooks)
struct Item { ImGuiID id; ImRect bb; std::string label; };
static std::mutex g_itemMtx;
static std::vector<Item> g_curItems, g_lastItems;
static int g_curFrame = -1;
static std::map<ImGuiID, std::string> g_pendingLabels;   // tab items report their label before ItemAdd()

static void rollFrame(ImGuiContext* ctx) {
  if (ctx->FrameCount != g_curFrame) {
    g_lastItems.swap(g_curItems);
    g_curItems.clear();
    g_pendingLabels.clear();
    g_curFrame = ctx->FrameCount;
  }
}
void ImGuiTestEngineHook_ItemAdd(ImGuiContext* ctx, ImGuiID id, const ImRect& bb, const ImGuiLastItemData*) {
  std::lock_guard<std::mutex> lk(g_itemMtx);
  rollFrame(ctx);
  auto it = g_pendingLabels.find(id);
  g_curItems.push_back({id, bb, it == g_pendingLabels.end() ? std::string() : it->second});
  if (it != g_pendingLabels.end()) g_pendingLabels.erase(it);
}
void ImGuiTestEngineHook_ItemInfo(ImGuiContext* ctx, ImGuiID id, const char* label, ImGuiItemStatusFlags) {
  std::lock_guard<std::mutex> lk(g_itemMtx);
  rollFrame(ctx);
  if (!label) return;
  for (auto it = g_curItems.rbegin(); it != g_curItems.rend(); ++it)
    if (it->id == id) { if (it->label.empty()) it->label = label; return; }
  g_pendingLabels[id] = label;
}
void ImGuiTestEngineHook_Log(ImGuiContext*, const char*, ...) {}
const char* ImGuiTestEngine_FindItemDebugLabel(ImGuiContext*, ImGuiID) { return nullptr; }

// ------------------------------------------------------------------ tiny test framework
static int g_checks = 0, g_failed = 0;
static const char* g_scenario = "";
#define CHECK(cond) do { g_checks++; if (!(cond)) { g_failed++; fprintf(stderr, "  FAIL [%s] %s:%d  %s\n", g_scenario, __FILE__, __LINE__, #cond); } } while (0)
#define CHECK_MSG(cond, msg) do { g_checks++; if (!(cond)) { g_failed++; fprintf(stderr, "  FAIL [%s] %s:%d  %s  (%s)\n", g_scenario, __FILE__, __LINE__, #cond, std::string(msg).c_str()); } } while (0)

static void sleepMs(int ms) { std::this_thread::sleep_for(std::chrono::milliseconds(ms)); }
static void waitFrames(int n) {
  const unsigned long long f0 = g_frames.load();
  for (int i = 0; i < 4000 && g_frames.load() < f0 + (unsigned long long)n; i++) sleepMs(1);
}
static void settle() { waitFrames(5); }
static bool waitFor(const std::function<bool()>& pred, int ms = 3000) {
  for (int i = 0; i < ms; i++) { if (pred()) return true; sleepMs(1); }
  return pred();
}
template <class F> static auto locked(F f) -> decltype(f()) { std::lock_guard<std::mutex> lk(G.mtx); return f(); }

static std::string visibleLabel(const std::string& l) {
  size_t p = l.find("##");
  return p == std::string::npos ? l : l.substr(0, p);
}
static bool findItem(const std::string& label, int nth, ImRect* out) {
  std::lock_guard<std::mutex> lk(g_itemMtx);
  int seen = 0;
  for (const Item& it : g_lastItems) {
    if (it.label.empty()) continue;
    if (it.label == label || visibleLabel(it.label) == label) {
      if (seen++ == nth) { *out = it.bb; return true; }
    }
  }
  return false;
}
static int countItems(const std::string& label) {
  std::lock_guard<std::mutex> lk(g_itemMtx);
  int n = 0;
  for (const Item& it : g_lastItems) if (!it.label.empty() && (it.label == label || visibleLabel(it.label) == label)) n++;
  return n;
}
static bool hasItem(const std::string& label) { ImRect r; return findItem(label, 0, &r); }

static void tapAt(float x, float y) {
  const int down = tool_touch(0, x, y);
  CHECK_MSG(down == 1, "tap at " + std::to_string((int)x) + "," + std::to_string((int)y) + " was not captured by the overlay");
  waitFrames(2);
  tool_touch(1, x, y);
  waitFrames(3);
}
static bool tap(const std::string& label, int nth = 0) {
  ImRect r;
  if (!findItem(label, nth, &r)) { g_failed++; g_checks++; fprintf(stderr, "  FAIL [%s] no widget labelled '%s' (#%d)\n", g_scenario, label.c_str(), nth); return false; }
  tapAt((r.Min.x + r.Max.x) * 0.5f, (r.Min.y + r.Max.y) * 0.5f);
  return true;
}
static void type(const char* s) { tool_text(s); waitFrames(3); }

static void clearSent() { std::lock_guard<std::mutex> lk(g_sentMtx); g_sent.clear(); }
static json lastSent(const std::string& t) {
  std::lock_guard<std::mutex> lk(g_sentMtx);
  for (auto it = g_sent.rbegin(); it != g_sent.rend(); ++it) if (jx::str(*it, "t") == t) return *it;
  return json();
}
static int sentCount(const std::string& t) {
  std::lock_guard<std::mutex> lk(g_sentMtx);
  int n = 0;
  for (auto& j : g_sent) if (jx::str(j, "t") == t) n++;
  return n;
}
static bool waitSent(const std::string& t, int atLeast = 1) { return waitFor([&] { return sentCount(t) >= atLeast; }); }

static void agentSays(const json& j) { ui::route(j); waitFrames(3); }

// ------------------------------------------------------------------ scenarios
static const char* kInfoFoo = R"({
 "t":"info","ctx":{"w":%d,"k":"info"},"cls":"com.ex.Foo","mods":"public","sup":"java.lang.Object",
 "methods":[
  {"n":"greet","mods":"public","ret":"java.lang.String","p":["java.lang.String","int"],"st":false,"abs":false,"ov":1},
  {"n":"add","mods":"public static","ret":"int","p":["int","int"],"st":true,"abs":false,"ov":0},
  {"n":"adopt","mods":"public","ret":"void","p":["com.ex.Foo"],"st":false,"abs":false,"ov":0}],
 "fields":[
  {"n":"SECRET","mods":"static","t":"java.lang.String","st":true,"v":"hunter2"},
  {"n":"counter","mods":"","t":"int","st":false,"v":""}],
 "ctors":[{"p":[],"ov":1},{"p":["java.lang.String"],"ov":0}]})";

static json infoFoo(int w) { char b[2048]; snprintf(b, sizeof b, kInfoFoo, w); return json::parse(b); }

static void scenarioMenu() {
  g_scenario = "menu";
  settle();
  CHECK(hasItem("##tgl"));
  CHECK(!locked([] { return G.menuOpen; }));
  CHECK(tool_touch(0, 3000, 3000) == 0);                   // far from any window: passes through to the app
  tool_touch(1, 3000, 3000);
  tap("##tgl");
  CHECK(waitFor([] { return locked([] { return G.menuOpen; }); }));
  settle();
  for (const char* tab : {"Settings", "Patches", "Hooks", "Trackers", "Dumper", "Recorder", "Monitor", "Script", "Classes"}) {
    CHECK_MSG(tap(tab), tab);
    settle();
  }
  // a toast is a window, but it must never swallow touches
  int before; { std::lock_guard<std::mutex> lk(g_evMtx); before = g_regionN; }
  locked([] { ui::toast("hello toast"); return 0; });
  settle();
  int after; { std::lock_guard<std::mutex> lk(g_evMtx); after = g_regionN; }
  CHECK(before == after);
}

static void scenarioSettings() {
  g_scenario = "settings";
  sh("rm -rf " + g_testDir + " && mkdir -p " + g_testDir);
  { std::ofstream f(g_testDir + "/settings.json"); f << R"({"fontScale":9.0,"opacity":0.01,"theme":7,"logCap":3,"publishDownloads":false,"crashHandler":false})"; }
  clearSent();
  agentSays(json{{"t", "paths"}, {"dir", g_testDir}, {"pkg", "com.ex.app"}, {"sdk", 34}});
  locked([] {
    CHECK(G.cfg.fontScale == 2.5f);                        // clamped, not trusted
    CHECK(G.cfg.opacity == 0.3f);
    CHECK(G.cfg.theme == 2);
    CHECK(G.cfg.logCap == 10);
    CHECK(!G.cfg.publishDownloads && !G.cfg.crashHandler);
    CHECK(std::string(G.recScope) == "com.ex.app");
    return 0;
  });
  CHECK(!g_pubOn && !g_crashOn);                           // applied to the native side
  json s = lastSent("settings");
  CHECK(s.is_object() && jx::flag(s, "publish", true) == false);
  { std::ofstream f(g_testDir + "/settings.json"); f << "{ this is not json"; }
  agentSays(json{{"t", "paths"}, {"dir", g_testDir}, {"pkg", "com.ex.app"}, {"sdk", 34}});   // corrupt file: ignored
  // UI: toggle publish on, save, export
  locked([] { G.cfg.fontScale = 1.0f; G.cfg.opacity = 0.95f; G.cfg.theme = 0; G.cfg.logCap = 2000; return 0; });
  settle();
  tap("Settings"); settle();
  clearSent();
  tap("Publish dumps/crashes to Downloads");
  CHECK(waitSent("settings"));
  CHECK(g_pubOn);
  tap("Save settings"); settle();
  std::ifstream f(g_testDir + "/settings.json");
  json saved = json::parse(f, nullptr, false);
  CHECK(saved.is_object() && jx::num(saved, "logCap") == 2000 && jx::flag(saved, "publishDownloads") == true);
  tap("Export logs to Downloads"); settle();
  CHECK(g_exportCalls == 1);
}

static void scenarioClassBrowser() {
  g_scenario = "classes";
  tap("Classes"); settle();
  int listWin = locked([] { return G.wins.empty() ? -1 : G.wins[0].id; });
  CHECK(listWin > 0);
  clearSent();
  tap("##f"); type("foo");
  CHECK(locked([] { return std::string(G.wins[0].filter) == "foo"; }));
  tap("Search");
  CHECK(waitSent("enum"));
  json en = lastSent("enum");
  CHECK(jx::str(en, "filter") == "foo" && jx::num(en, "mode") == 0 && jx::num(en["ctx"], "w") == listWin);
  agentSays(json{{"t", "classes"}, {"ctx", {{"w", listWin}, {"k", "list"}}}, {"items", {"com.ex.Foo", "com.ex.Bar"}}, {"truncated", false}});
  CHECK(hasItem("com.ex.Foo"));
  clearSent();
  tap("com.ex.Foo");
  CHECK(waitSent("info"));
  json in = lastSent("info");
  CHECK(jx::str(in, "cls") == "com.ex.Foo" && jx::num(in, "h") == 0);
  const int w2 = (int)jx::num(in["ctx"], "w");
  CHECK(w2 != listWin);
  tap("com.ex.Foo");                                       // (still the list's result row) must NOT open a second window
  settle();
  CHECK(locked([&] { int n = 0; for (auto& w : G.wins) if (!w.isList && w.cls == "com.ex.Foo") n++; return n == 1; }));
  agentSays(infoFoo(w2));
  CHECK(hasItem("greet(String, int)"));
  CHECK(hasItem("add(int, int)"));

  // ---- call
  tap("greet(String, int)"); settle();
  tap("Call"); settle();
  CHECK(countItems("##v") == 2);
  tap("##v", 0); type("bob");
  tap("##v", 1); type("7");
  clearSent();
  tap("Call now");
  CHECK(waitSent("call"));
  json call = lastSent("call");
  CHECK(jx::str(call, "name") == "greet" && jx::num(call, "ov") == 1 && jx::str(call, "key") == "com.ex.Foo::greet#1");
  CHECK(call["args"].size() == 2);
  CHECK(jx::str(call["args"][0], "k") == "str" && jx::str(call["args"][0], "v") == "bob");
  CHECK(jx::str(call["args"][1], "k") == "prim" && jx::str(call["args"][1], "v") == "7");
  agentSays(json{{"t", "callResult"}, {"ctx", {{"w", w2}, {"k", "call"}, {"m", "com.ex.Foo::greet#1"}}},
                 {"key", "com.ex.Foo::greet#1"}, {"ok", true}, {"text", "hi bob7"}, {"cls", "com.ex.Foo"}});
  CHECK(locked([&] { for (auto& w : G.wins) if (w.id == w2) return w.mu["com.ex.Foo::greet#1"].callResult == "= hi bob7"; return false; }));
  tap("Call"); settle();                                   // hide the call panel again

  // ---- patch registered from the class window
  tap("Patch"); settle();
  CHECK(countItems("##on") == 2);
  tap("##on", 0); settle();
  tap("##v", 0); type("xyz");
  clearSent();
  tap("Register patch");
  CHECK(waitSent("patch"));
  json p = lastSent("patch");
  CHECK(jx::str(p, "id") == "com.ex.Foo::greet#1" && jx::num(p, "nargs") == 2 && jx::num(p, "ov") == 1);
  CHECK(jx::str(p["args"][0], "k") == "str" && jx::str(p["args"][0], "v") == "xyz");
  CHECK(jx::str(p["args"][1], "k") == "skip");
  CHECK(jx::str(p["ret"], "k") == "skip");
  tap("Patch"); settle();

  // ---- track
  tap("Track"); settle();
  clearSent();
  tap("track calls");
  CHECK(waitSent("track"));
  json tr = lastSent("track");
  CHECK(jx::flag(tr, "on") && jx::str(tr, "id") == "com.ex.Foo::greet#1" && jx::num(tr, "nargs") == 2);
  tap("Track"); settle();

  // ---- hook
  tap("Hook"); settle();
  tap("##hc"); type(" // edited");
  clearSent();
  tap("Apply hook");
  CHECK(waitSent("hook"));
  json hk = lastSent("hook");
  CHECK(jx::str(hk, "member") == "greet" && jx::num(hk, "nargs") == 2 && jx::str(hk, "mode") == "java");
  CHECK(jx::str(hk, "code").find("// edited") != std::string::npos);
  CHECK(jx::str(hk, "code").find("return orig();") != std::string::npos);
  tap("Hook"); settle();

  // ---- object argument picker (adopt(Foo))
  tap("greet(String, int)"); settle();
  tap("adopt(Foo)"); settle();
  tap("Call"); settle();
  tap("null##pick"); settle();
  clearSent();
  tap("Find instances");
  CHECK(waitSent("inst"));
  json fi = lastSent("inst");
  CHECK(jx::str(fi, "cls") == "com.ex.Foo" && jx::str(fi["ctx"], "k") == "argfind" && jx::str(fi["ctx"], "e") == "call");
  agentSays(json{{"t", "inst"}, {"ctx", fi["ctx"]}, {"items", {{{"h", 77}, {"s", "com.ex.Foo@77"}}}}});
  CHECK(hasItem("com.ex.Foo@77"));
  tap("com.ex.Foo@77"); settle();
  CHECK(hasItem("object #77##pick") || hasItem("object #77"));
  clearSent();
  tap("Call now");
  CHECK(waitSent("call"));
  json c2 = lastSent("call");
  CHECK(jx::str(c2["args"][0], "k") == "obj" && jx::num(c2["args"][0], "h") == 77);
  tap("Call"); settle();

  // ---- static field + instances panel
  tap("Instances"); settle();
  clearSent();
  tap("Find");
  CHECK(waitSent("inst"));
  agentSays(json{{"t", "inst"}, {"ctx", {{"w", w2}, {"k", "find"}}}, {"items", {{{"h", 5}, {"s", "com.ex.Foo@5"}}}}});
  clearSent();
  tap("com.ex.Foo@5");
  CHECK(waitSent("info"));
  json ii = lastSent("info");
  CHECK(jx::num(ii, "h") == 5);
  const int w3 = (int)jx::num(ii["ctx"], "w");
  agentSays(infoFoo(w3));
  CHECK(hasItem("INSTANCE #5") || locked([&] { for (auto& w : G.wins) if (w.id == w3) return w.handle == 5; return false; }));
  // closing the instance window releases its handle
  clearSent();
  locked([&] { for (auto& w : G.wins) if (w.id == w3) w.open = false; return 0; });
  settle();
  CHECK(sentCount("release") == 1 && lastSent("release")["hs"][0] == 5);
}

static void scenarioPatchHookPersistence() {
  g_scenario = "persistence";
  // patches registered above live in G.patches: edit them from the Patches tab
  tap("Patches"); settle();
  CHECK(locked([] { return G.patches.size() == 1u; }));
  tap("com.ex.Foo"); settle();
  tap("greet [method]"); settle();
  tap("##v", 0); type("Q");                                // field text is "xyz" -> "xyzQ"
  clearSent();
  tap("Apply");
  CHECK(waitSent("patch"));
  CHECK(jx::str(lastSent("patch")["args"][0], "v") == "xyzQ");           // the edit was kept until Apply
  clearSent();
  tap("##en");                                              // disable
  CHECK(waitSent("patch"));
  CHECK(jx::flag(lastSent("patch"), "enabled", true) == false);

  tap("Hooks"); settle();
  tap("Foo.greet"); settle();
  tap("##code"); type("\n// more");
  clearSent();
  tap("Apply");
  CHECK(waitSent("hook"));
  CHECK(jx::str(lastSent("hook"), "code").find("// more") != std::string::npos);
  CHECK(jx::str(lastSent("hook"), "code").find("// edited") != std::string::npos);
  clearSent();
  tap("delete");
  CHECK(waitSent("hookDel"));
  CHECK(locked([] { return G.hooks.empty(); }));

  tap("Trackers"); settle();
  agentSays(json{{"t", "log"}, {"ch", "track"}, {"id", "com.ex.Foo::greet#1"}, {"text", ">> com.ex.Foo.greet(bob, 7)"},
                 {"cls", "com.ex.Foo"}, {"stack", {{{"c", "com.ex.Main"}, {"s", "com.ex.Main.go(Main.java:9)"}}}}});
  CHECK(locked([] { return G.tracks["com.ex.Foo::greet#1"].log.size() == 1u; }));
  tap("Foo.greet"); settle();
  CHECK(hasItem(">> com.ex.Foo.greet(bob, 7)"));
  tap(">> com.ex.Foo.greet(bob, 7)"); settle();             // opens the details window
  CHECK(hasItem("Copy text"));
  clearSent();
  tap("Copy text");
  CHECK(waitSent("clip"));
  CHECK(jx::str(lastSent("clip"), "text").find("greet(bob, 7)") != std::string::npos);
  CHECK(hasItem("com.ex.Main.go(Main.java:9)"));
  clearSent();
  tap("com.ex.Main.go(Main.java:9)");                       // stack frame -> opens the caller class
  CHECK(waitSent("info"));
  CHECK(jx::str(lastSent("info"), "cls") == "com.ex.Main");
  tap("Close"); settle();
}

static void scenarioLogsAndTabs() {
  g_scenario = "logs";
  tap("Recorder"); settle();
  clearSent();
  tap("Start");
  CHECK(waitSent("record"));
  CHECK(jx::str(lastSent("record"), "scope") == "com.ex.app");
  agentSays(json{{"t", "status"}, {"k", "recorder"}, {"on", true}});
  CHECK(hasItem("Stop"));
  for (int i = 0; i < 3000; i++) {                          // a large log must stay cheap (clipper)
    std::lock_guard<std::mutex> lk(G.mtx);
    G.recordLog.push_back({"com.ex.Foo.m" + std::to_string(i) + "() = 1", "com.ex.Foo", std::string(),
                           std::string(), std::string(), false, {}});
  }
  settle();
  clearSent();
  agentSays(json{{"t", "log"}, {"ch", "record"}, {"text", "com.ex.Last.tail() = 2"}, {"cls", "com.ex.Last"}, {"stack", json::array()}});
  settle();
  CHECK(hasItem("com.ex.Last.tail() = 2"));                 // newest line is scrolled into view
  tap("com.ex.Last.tail() = 2");
  CHECK(waitSent("info"));
  CHECK(jx::str(lastSent("info"), "cls") == "com.ex.Last");
  tap("Recorder"); settle();
  clearSent();
  tap("Stop"); CHECK(waitSent("record"));
  CHECK(jx::flag(lastSent("record"), "on", true) == false);
  agentSays(json{{"t", "status"}, {"k", "recorder"}, {"on", false}});

  tap("Monitor"); settle();
  agentSays(json{{"t", "log"}, {"ch", "network"}, {"direction", "send"}, {"protocol", "HTTP/2"},
                 {"text", "[SEND] HTTP/2 GET /index [api.example.test]"}, {"preview", "GET /index HTTP/2"},
                 {"stack", json::array({
                   json{{"c", "com.example.api.MessageSender"}, {"m", "buildRequest"},
                     {"s", "com.example.api.MessageSender.buildRequest(MessageSender.kt:28)"}, {"role", "application"},
                     {"confidence", "medium"}, {"primary", false}, {"f", "MessageSender.kt"}, {"l", 28},
                     {"o", "/data/app/com.example/base.apk"}, {"source", "frida-java-backtrace"}},
                   json{{"c", "com.example.api.MessageSender"}, {"m", "sendMessage"},
                     {"s", "com.example.api.MessageSender.sendMessage(MessageSender.kt:41)"}, {"role", "application-origin"},
                     {"confidence", "high"}, {"primary", true}, {"f", "MessageSender.kt"}, {"l", 41},
                     {"o", "/data/app/com.example/base.apk"}, {"signature", "Lcom/example/api/MessageSender;,sendMessage,()V"},
                     {"source", "executor-runnable-correlation"}, {"reason", "Correlated to the exact Runnable by Java object identity."}}})}});
  agentSays(json{{"t", "log"}, {"ch", "network"}, {"direction", "receive"}, {"protocol", "HTTP/2"},
                 {"text", "[RECEIVE] HTTP/2 200 GET /index [api.example.test]"}, {"preview", ":status: 200"},
                 {"stack", json::array({json{{"c", "com.example.api.MessageHandler"}, {"m", "onResponse"},
                   {"s", "com.example.api.MessageHandler.onResponse(MessageHandler.kt:52)"}, {"role", "application"},
                   {"confidence", "high"}, {"primary", true}, {"f", "MessageHandler.kt"}, {"l", 52},
                   {"o", "/data/app/com.example/base.apk"}, {"signature", "Lcom/example/api/MessageHandler;,onResponse,()V"}, {"source", "frida-java-backtrace"}, {"reason", "Application callback name matches a receive method."}}})}});
  CHECK(hasItem("[SEND] HTTP/2 GET /index [api.example.test]"));
  CHECK(hasItem("[RECEIVE] HTTP/2 200 GET /index [api.example.test]"));
  tap("[SEND] HTTP/2 GET /index [api.example.test]"); settle();
  // TextDisabled headings are draw-only and have no ImGui item ID. Verify the
  // details window through its real controls and the selectable captured stack frame.
  CHECK(hasItem("Copy text"));
  CHECK(hasItem("com.example.api.MessageSender.sendMessage"));
  clearSent();
  tap("Copy text");
  CHECK(waitSent("clip"));
  CHECK(jx::str(lastSent("clip"), "text").find("GET /index") != std::string::npos);
  CHECK(jx::str(lastSent("clip"), "text").find("com.example.api.MessageSender.sendMessage") != std::string::npos);
  CHECK(jx::str(lastSent("clip"), "text").find("executor-runnable-correlation") != std::string::npos);
  tap("Close"); settle();

  tap("Show raw TLS / protocol events"); settle();
  // A raw TLS event must carry its own observed stack. The application origin is
  // included here because the TLS hook's exact Runnable correlation produced it;
  // the UI must serialize its DEX origin instead of relying on the previously opened
  // decoded HTTP/2 detail (which would be stale context and could misattribute traffic).
  agentSays(json{{"t", "log"}, {"ch", "monitor"}, {"text", "TLS write fd=3 len=19"}, {"preview", "GET /index HTTP/1.1"},
                 {"stack", json::array({
                   json{{"c", "com.android.org.conscrypt.NativeCrypto"}, {"m", "SSL_write"},
                     {"s", "com.android.org.conscrypt.NativeCrypto.SSL_write"}, {"role", "boundary"},
                     {"confidence", "high"}},
                   json{{"c", "okhttp3.Call"}, {"m", "execute"}, {"s", "okhttp3.Call.execute(Call.java:1)"},
                     {"role", "dependency"}, {"confidence", "high"}},
                   json{{"c", "com.example.api.MessageSender"}, {"m", "sendMessage"},
                     {"s", "com.example.api.MessageSender.sendMessage(MessageSender.kt:41)"},
                     {"role", "application-origin"}, {"confidence", "high"}, {"primary", true},
                     {"f", "MessageSender.kt"}, {"l", 41}, {"o", "/data/app/com.example/base.apk"},
                     {"signature", "Lcom/example/api/MessageSender;,sendMessage,()V"},
                     {"source", "executor-runnable-correlation"},
                     {"reason", "Correlated to the exact Runnable by Java object identity."}}})}});
  tap("TLS write fd=3 len=19"); settle();
  clearSent(); tap("Copy text"); CHECK(waitSent("clip"));
  CHECK(jx::str(lastSent("clip"), "text").find("GET /index") != std::string::npos);
  CHECK(jx::str(lastSent("clip"), "text").find("com.example.api.MessageSender.sendMessage") != std::string::npos);
  CHECK(jx::str(lastSent("clip"), "text").find("base.apk") != std::string::npos);
  CHECK(jx::str(lastSent("clip"), "text").find("executor-runnable-correlation") != std::string::npos);
  tap("Close"); settle();

  // A raw event without an application frame must not inherit the origin from the
  // preceding detail. This guards against stale-detail/global-stack contamination.
  agentSays(json{{"t", "log"}, {"ch", "monitor"}, {"text", "TLS read fd=4 len=7"},
                 {"preview", "TLS payload unavailable"},
                 {"stack", json::array({json{{"c", "okhttp3.Call"}, {"m", "execute"},
                   {"s", "okhttp3.Call.execute(Call.java:1)"}, {"role", "dependency"}, {"confidence", "high"}}})}});
  tap("TLS read fd=4 len=7"); settle();
  clearSent(); tap("Copy text"); CHECK(waitSent("clip"));
  const std::string rawWithoutApp = jx::str(lastSent("clip"), "text");
  CHECK(rawWithoutApp.find("okhttp3.Call.execute") != std::string::npos);
  CHECK(rawWithoutApp.find("com.example.api.MessageSender.sendMessage") == std::string::npos);
  CHECK(rawWithoutApp.find("base.apk") == std::string::npos);
  tap("Close"); settle();

  tap("Script"); settle();
  tap("##src"); type("1+1");
  clearSent();
  tap("Run");
  CHECK(waitSent("eval"));
  CHECK(jx::str(lastSent("eval"), "code") == "1+1");
  agentSays(json{{"t", "log"}, {"ch", "script"}, {"text", "=> 2"}});
  CHECK(locked([] { return G.scriptLog.size() == 1u; }));

  tap("Dumper"); settle();
  clearSent();
  tap("Scan memory & dump all loaded DEX");
  CHECK(waitSent("dump"));
  agentSays(json{{"t", "status"}, {"k", "dump"}, {"on", true}});
  CHECK(hasItem("Scanning memory..."));
  agentSays(json{{"t", "status"}, {"k", "dump"}, {"on", false}});
}

static void scenarioTouchRegions() {
  g_scenario = "touch";
  // menu window geometry is pre-seeded: [4,60]-[1074,1260]; Details at [4,1400]-[1074,1900]
  agentSays(json{{"t", "log"}, {"ch", "script"}, {"text", "region probe"}});
  tap("Script"); settle();
  tap("region probe"); settle();                            // opens Details (outside the menu rectangle)
  CHECK(hasItem("Copy text"));
  ImRect r;
  CHECK(findItem("Copy text", 0, &r));
  CHECK(r.Min.y > 1300);                                    // really below the menu window
  CHECK(tool_touch(0, (r.Min.x + r.Max.x) * 0.5f, (r.Min.y + r.Max.y) * 0.5f) == 1);
  // gesture capture: once down on an overlay window, moving / lifting outside still belongs to it
  CHECK(tool_touch(2, 3000, 3000) == 1);
  CHECK(tool_touch(1, 3000, 3000) == 1);
  CHECK(tool_touch(2, 3000, 3000) == 0);                    // next gesture does not inherit the capture
  CHECK(tool_touch(0, 3000, 3000) == 0);
  CHECK(tool_touch(2, 20, 100) == 0);                       // a gesture that started outside never enters the overlay
  CHECK(tool_touch(1, 20, 100) == 0);
  tap("Close"); settle();
  int n; { std::lock_guard<std::mutex> lk(g_evMtx); n = g_regionN; }
  CHECK(n >= 2);                                            // toggle + menu
  // IME plumbing: text and special keys reach the focused field
  locked([] { G.scriptBuf[0] = 0; return 0; });             // (ImGui owns the buffer once the field is active)
  settle();
  tap("##src");
  type("h\xc3\xa9llo");
  CHECK(locked([] { return std::string(G.scriptBuf) == "h\xc3\xa9llo"; }));
  CHECK(waitFor([] { return tool_want_text() == 1; }));
  tool_special(1); waitFrames(4);
  CHECK(locked([] { return std::string(G.scriptBuf) == "h\xc3\xa9ll"; }));
  tool_special(2); waitFrames(4);
  CHECK(locked([] { return std::string(G.scriptBuf) == "h\xc3\xa9ll\n"; }));
  tap("Run"); settle();
  CHECK(waitFor([] { return tool_want_text() == 0; }));     // keyboard hides once the field is left
}

static void scenarioDragToggle() {
  g_scenario = "toggle";
  ImRect r;
  CHECK(findItem("##tgl", 0, &r));
  const float cx = (r.Min.x + r.Max.x) * 0.5f, cy = (r.Min.y + r.Max.y) * 0.5f;
  const bool open0 = locked([] { return G.menuOpen; });
  tool_touch(0, cx, cy); waitFrames(2);
  for (int i = 1; i <= 8; i++) { tool_touch(2, cx + 25 * i, cy + 40 * i); waitFrames(1); }
  tool_touch(1, cx + 200, cy + 320); waitFrames(4);
  CHECK(locked([] { return G.menuOpen; }) == open0);        // a drag must not toggle the menu
  ImRect r2;
  CHECK(findItem("##tgl", 0, &r2));
  CHECK(r2.Min.x > r.Min.x + 100 && r2.Min.y > r.Min.y + 200);
  // beyond the screen edge: clamped back
  const float cx2 = (r2.Min.x + r2.Max.x) * 0.5f, cy2 = (r2.Min.y + r2.Max.y) * 0.5f;
  tool_touch(0, cx2, cy2); waitFrames(2);
  for (int i = 1; i <= 6; i++) { tool_touch(2, cx2 + 400 * i, cy2 + 800 * i); waitFrames(1); }
  tool_touch(1, cx2 + 2400, cy2 + 4800); waitFrames(4);
  ImRect r3;
  CHECK(findItem("##tgl", 0, &r3));
  CHECK(r3.Max.x <= 1080.5f && r3.Max.y <= 2400.5f);
}

static void scenarioLifecycle() {
  g_scenario = "lifecycle";
  const int rel0 = g_released.load();
  auto frames = [] { return g_frames.load(); };
  ANativeWindow* w2 = new ANativeWindow{2};
  startRender(w2, 1080, 2400, 1.0f, 2);                     // a new surface replaces the old one (activity switch)
  CHECK(g_released.load() == rel0 + 1);                     // the old window was released, none leaked
  settle();
  CHECK(g_run.load() && g_renderRunning.load());
  tool_surface_destroy(1);                                  // late destroy of the old surface: ignored
  auto f0 = frames(); waitFrames(5);
  CHECK(frames() >= f0 + 5);
  tool_surface_resize(500, 500, 1);                         // stale resize: ignored
  CHECK(g_w.load() == 1080);
  tool_surface_resize(1000, 2000, 2);
  CHECK(g_w.load() == 1000 && g_h.load() == 2000);
  tool_surface_resize(1080, 2400, 2);
  tool_surface_destroy(2);
  CHECK(!g_run.load());
  CHECK(waitFor([] { return !g_renderRunning.load(); }));
  CHECK(g_released.load() == rel0 + 2);
  CHECK(tool_touch(0, 10, 10) == 0);                        // no surface: nothing is captured
  ANativeWindow* w3 = new ANativeWindow{3};
  startRender(w3, 1080, 2400, 1.0f, 3);                     // and it comes back after the app is resumed
  settle();
  CHECK(g_renderRunning.load());
  tool_surface_destroy(3);
  CHECK(waitFor([] { return !g_renderRunning.load(); }));
  CHECK(g_released.load() == rel0 + 3);
  const int relBeforeStaleCreate = g_released.load();
  startRender(new ANativeWindow{4}, 1080, 2400, 1.0f, 2); // late create from an older generation
  CHECK(g_released.load() == relBeforeStaleCreate + 1);
  CHECK(g_gen.load() == 3 && !g_run.load());             // it must not replace the current generation
}

int main() {
  sh("rm -rf " + g_testDir + " && mkdir -p " + g_testDir);
  createContext(1.0f);                                       // as renderMain would; lets us enable the item hooks first
  g_igui->TestEngineHookItems = true;
  ImGui::SetCurrentContext(g_igui);
  ImGui::LoadIniSettingsFromMemory(
      "[Window][libtool]\nPos=4,130\nSize=1070,1130\n[Window][Details]\nPos=4,1400\nSize=1070,500\n");
  ImGui::SetCurrentContext(nullptr);
  startRender(new ANativeWindow{1}, 1080, 2400, 1.0f, 1);

  scenarioMenu();
  scenarioSettings();
  scenarioClassBrowser();
  scenarioPatchHookPersistence();
  scenarioLogsAndTabs();
  scenarioTouchRegions();
  scenarioDragToggle();
  scenarioLifecycle();

  printf("%d checks, %d failed\n", g_checks, g_failed);
  fflush(stdout);
  _exit(g_failed ? 1 : 0);                                   // the leftover render thread must not run static destructors
}
