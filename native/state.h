#pragma once
// Shared UI state. The native side is only a controller: all Java logic lives in the agent
// and talks to this state through JSON messages (see ui::route and bridge::post).
#include <atomic>
#include <deque>
#include <map>
#include <mutex>
#include <string>
#include <utility>
#include <vector>
#include <nlohmann/json.hpp>
using json = nlohmann::json;

// ---- non-throwing JSON accessors: data from the agent or from saved settings is never trusted
namespace jx {
inline std::string str(const json& j, const char* k, const std::string& d = std::string()) {
  if (!j.is_object()) return d;
  auto it = j.find(k);
  return (it != j.end() && it->is_string()) ? it->get<std::string>() : d;
}
inline long long num(const json& j, const char* k, long long d = 0) {
  if (!j.is_object()) return d;
  auto it = j.find(k);
  return (it != j.end() && it->is_number()) ? it->get<long long>() : d;
}
inline double dbl(const json& j, const char* k, double d = 0) {
  if (!j.is_object()) return d;
  auto it = j.find(k);
  return (it != j.end() && it->is_number()) ? it->get<double>() : d;
}
inline bool flag(const json& j, const char* k, bool d = false) {
  if (!j.is_object()) return d;
  auto it = j.find(k);
  return (it != j.end() && it->is_boolean()) ? it->get<bool>() : d;
}
inline const json& arr(const json& j, const char* k) {
  static const json empty = json::array();
  if (!j.is_object()) return empty;
  auto it = j.find(k);
  return (it != j.end() && it->is_array()) ? *it : empty;
}
inline std::vector<std::string> strs(const json& j, const char* k) {
  std::vector<std::string> out;
  for (const auto& e : arr(j, k)) if (e.is_string()) out.push_back(e.get<std::string>());
  return out;
}
}  // namespace jx

// ---- class browser data
struct MethodInfo {
  std::string n, ln, mods, ret, sig, key;                // ln: lower-case name for filtering
  std::vector<std::string> p;
  bool st = false, abs = false;
  int ov = -1;
};
struct FieldInfo { std::string n, ln, mods, t, v, key; bool st = false; };
struct CtorInfo { std::vector<std::string> p; int ov = -1; std::string label; };
struct InstanceInfo { long long h = 0; std::string label; };
struct StackFrame {
  std::string c, s, m, file, origin, signature, role, confidence, source, reason;
  int line = -1;
  bool primary = false;
};
struct LogEntry { std::string text, cls, preview, direction, protocol; bool networkItem = false; std::vector<StackFrame> stack; };

// ---- argument editor. Wire value per argument: {k:"skip"|"null"|"prim"|"str"|"obj", v?, h?}
struct ArgEditor {
  std::vector<std::string> types;
  std::vector<json> vals;
  int popupFor = -1;                 // argument whose object picker is open
  std::vector<InstanceInfo> results;
  bool busy = false;

  static bool isStringType(const std::string& t) { return t == "java.lang.String" || t == "java.lang.CharSequence"; }
  static bool isText(const std::string& t) {
    return t == "int" || t == "long" || t == "short" || t == "byte" || t == "float" || t == "double" ||
           t == "boolean" || t == "char" || isStringType(t);
  }
  // value of an argument that is "switched on": text for primitives/strings, null for objects
  static json base(const std::string& t) {
    if (!isText(t)) return json{{"k", "null"}};
    return json{{"k", isStringType(t) ? "str" : "prim"}, {"v", ""}};
  }
  void init(const std::vector<std::string>& t, bool patchMode) {
    types = t;
    vals.clear();
    for (const auto& ty : t) vals.push_back(patchMode ? json{{"k", "skip"}} : base(ty));
    popupFor = -1;
    results.clear();
    busy = false;
  }
};

struct MemberUI {
  bool call = false, patch = false, track = false, hook = false;
  ArgEditor callArgs, patchArgs;
  bool argsInit = false;
  json patchRet = json{{"k", "skip"}, {"v", ""}};
  std::string hookMode = "java", hookCode;
  std::string callResult, fieldCur, fieldEdit;
  bool hookInit = false, fieldDirty = false, fieldLock = false, calling = false;
  std::deque<LogEntry> callLog;
};

struct ClassWindow {
  int id = 0;
  bool isList = true, open = true, loaded = false, searching = false, focus = false, truncated = false;
  std::string title = "Classes", cls, error, sup, mods;
  long long handle = 0;
  int progress = -1;
  char filter[256] = {0};
  int mode = 0, sub = 0;
  std::vector<std::string> results;
  char mfilter[256] = {0};
  std::vector<MethodInfo> methods;
  std::vector<FieldInfo> fields;
  std::vector<CtorInfo> ctors;
  bool instPanel = false, creating = false, findBusy = false;
  int ctorSel = 0;
  ArgEditor ctorArgs;
  std::vector<InstanceInfo> instances;
  std::map<std::string, MemberUI> mu;
};

// ---- patches / hooks / trackers (edited in place by the UI, sent to the agent on Apply)
struct PatchRec {
  std::string id, cls, member, type, retType, value;
  bool isField = false, enabled = true, lock = false;
  int ov = -1;
  std::vector<std::string> params;
  ArgEditor ed;                                        // method arguments
  json ret = json{{"k", "skip"}, {"v", ""}};           // method return value
};
struct HookRec {
  std::string id, cls, name, mode = "java", code, retType;
  bool enabled = true;
  int ov = -1;
  std::vector<std::string> params;
};
struct TrackRec {
  std::string id, cls, member;
  bool isField = false, enabled = true;
  int ov = -1, nargs = 0;
  std::deque<LogEntry> log;
};

struct Settings {
  float fontScale = 1.0f, opacity = 0.95f;
  int theme = 0, logCap = 2000;
  bool publishDownloads = true, crashHandler = true;
  std::string dir, pkg;
  int sdk = 0;
};

struct AppState {
  std::mutex mtx;                                      // guards everything below
  std::vector<ClassWindow> wins;
  int nextWin = 1;
  std::map<std::string, PatchRec> patches;
  std::map<std::string, HookRec> hooks;
  std::map<std::string, TrackRec> tracks;
  std::deque<LogEntry> recordLog, monitorLog, monitorItems, scriptLog;
  std::vector<std::pair<std::string, long long>> dumped;
  std::deque<std::pair<std::string, float>> toasts;
  Settings cfg;
  bool menuOpen = false, recorderOn = false, monitorOn = false, dumping = false, agentReady = false;
  char scriptBuf[65536] = {0};
  char recScope[256] = {0};
};
inline AppState G;

// ---- cross-module globals (defined in renderer.cpp)
extern std::atomic<bool> g_menuOpen;
extern std::atomic<float> g_density;
extern std::atomic<unsigned long long> g_frames;

namespace ui {
void draw();                                           // render thread; takes G.mtx
void openClass(const std::string& cls, long long h = 0);
void toast(const std::string& s);
void route(const json& j);                             // agent thread; takes G.mtx
}  // namespace ui
namespace bridge { void post(const json& j); }
