#include "state.h"
#include "diag.h"
#include <imgui.h>
#include <imgui_internal.h>
#include <imgui_stdlib.h>
#include <algorithm>
#include <cctype>
#include <cfloat>
#include <cmath>
#include <cstdio>
#include <fstream>

namespace {

// ============================================================================ helpers
float H(float lines) { return ImGui::GetTextLineHeightWithSpacing() * lines; }

std::string lower(std::string s) {
  for (auto& c : s) c = (char)std::tolower((unsigned char)c);
  return s;
}

// "[Ljava.lang.String;" -> "String[]", "com.foo.Bar$Baz" -> "Bar$Baz"
std::string prettyType(const std::string& t) {
  size_t dims = 0;
  while (dims < t.size() && t[dims] == '[') dims++;
  std::string base = t.substr(dims);
  if (dims) {
    if (base.size() > 2 && base[0] == 'L' && base.back() == ';') base = base.substr(1, base.size() - 2);
    else if (base.size() == 1) {
      switch (base[0]) {
        case 'B': base = "byte"; break;
        case 'C': base = "char"; break;
        case 'D': base = "double"; break;
        case 'F': base = "float"; break;
        case 'I': base = "int"; break;
        case 'J': base = "long"; break;
        case 'S': base = "short"; break;
        case 'Z': base = "boolean"; break;
        default: break;
      }
    }
  }
  const size_t dot = base.find_last_of('.');
  if (dot != std::string::npos) base = base.substr(dot + 1);
  for (size_t i = 0; i < dims; i++) base += "[]";
  return base;
}

ImU32 typeCol(const std::string& t) {
  if (t == "void") return IM_COL32(150, 150, 150, 255);
  if (t == "boolean") return IM_COL32(255, 120, 180, 255);
  if (t == "int" || t == "long" || t == "short" || t == "byte") return IM_COL32(110, 180, 255, 255);
  if (t == "float" || t == "double") return IM_COL32(90, 220, 220, 255);
  if (t == "char") return IM_COL32(120, 220, 160, 255);
  if (ArgEditor::isStringType(t)) return IM_COL32(240, 220, 110, 255);
  if (!t.empty() && (t.back() == ']' || t[0] == '[')) return IM_COL32(200, 150, 255, 255);
  return IM_COL32(255, 170, 90, 255);
}
void typeText(const std::string& t) {
  ImGui::PushStyleColor(ImGuiCol_Text, typeCol(t));
  ImGui::TextUnformatted(prettyType(t).c_str());
  ImGui::PopStyleColor();
}

std::string memberSig(const MethodInfo& m) {
  std::string s = m.n + "(";
  for (size_t i = 0; i < m.p.size(); i++) { if (i) s += ", "; s += prettyType(m.p[i]); }
  return s + ")";
}

std::string hookTemplate(const MethodInfo& m) {
  std::string s = "// " + prettyType(m.ret) + " " + memberSig(m) + "\n// a[i] = arguments, orig() = call the original\n";
  for (size_t i = 0; i < m.p.size(); i++) s += "// a[" + std::to_string(i) + "] : " + m.p[i] + "\n";
  return s + "return orig();\n";
}

void capLog(std::deque<LogEntry>& d) {
  const size_t cap = (size_t)std::clamp(G.cfg.logCap, 10, 20000);
  while (d.size() > cap) d.pop_front();
}

void post(const json& j) { bridge::post(j); }
void copyText(const std::string& s) { post(json{{"t", "clip"}, {"text", s}}); ui::toast("copying..."); }

ClassWindow* winById(int id) {
  for (auto& w : G.wins) if (w.id == id) return &w;
  return nullptr;
}

ArgEditor* editorByCtx(const json& c) {
  const std::string e = jx::str(c, "e"), m = jx::str(c, "m");
  if (e == "pp") {
    auto it = G.patches.find(jx::str(c, "p"));
    return it == G.patches.end() ? nullptr : &it->second.ed;
  }
  ClassWindow* w = winById((int)jx::num(c, "w", -1));
  if (!w) return nullptr;
  if (e == "ctor") return &w->ctorArgs;
  auto it = w->mu.find(m);
  if (it == w->mu.end()) return nullptr;
  if (e == "call") return &it->second.callArgs;
  if (e == "patch") return &it->second.patchArgs;
  return nullptr;
}

// ---- messages to the agent
json patchJson(const PatchRec& p) {
  json j{{"t", "patch"}, {"id", p.id}, {"cls", p.cls}, {"member", p.member}, {"isField", p.isField},
         {"enabled", p.enabled}, {"ov", p.ov}, {"nargs", (int)p.params.size()}, {"type", p.type}, {"retType", p.retType}};
  if (p.isField) { j["value"] = p.value; j["lock"] = p.lock; }
  else { j["args"] = p.ed.vals; j["ret"] = p.ret; }
  return j;
}
json hookJson(const HookRec& h) {
  return json{{"t", "hook"}, {"id", h.id}, {"cls", h.cls}, {"member", h.name}, {"ov", h.ov},
              {"nargs", (int)h.params.size()}, {"mode", h.mode}, {"code", h.code}, {"enabled", h.enabled}};
}
json trackJson(const TrackRec& t, bool on) {
  return json{{"t", "track"}, {"id", t.id}, {"cls", t.cls}, {"member", t.member}, {"ov", t.ov},
              {"nargs", t.nargs}, {"isField", t.isField}, {"on", on}};
}

// ============================================================ window / theme state
std::vector<std::pair<std::string, long long>> g_openQueue;
bool g_selectClasses = false;
int g_themeApplied = -1;
LogEntry g_detail;
bool g_detailShow = false, g_detailFocus = false;
bool g_monitorRaw = false;

void applyTheme() {
  if (g_themeApplied == G.cfg.theme) return;
  g_themeApplied = G.cfg.theme;
  if (G.cfg.theme == 1) ImGui::StyleColorsLight();
  else if (G.cfg.theme == 2) ImGui::StyleColorsClassic();
  else ImGui::StyleColorsDark();
}

void requestInfo(const ClassWindow& w) {
  post(json{{"t", "info"}, {"cls", w.cls}, {"h", w.handle}, {"ctx", {{"w", w.id}, {"k", "info"}}}});
}

std::string windowTitle(const std::string& cls, long long h) {
  const size_t dot = cls.find_last_of('.');
  std::string t = dot == std::string::npos ? cls : cls.substr(dot + 1);
  if (h) t += " #" + std::to_string(h);
  return t;
}

void flushOpen() {
  if (g_openQueue.empty()) return;
  for (const auto& q : g_openQueue) {
    ClassWindow* existing = nullptr;
    for (auto& w : G.wins) if (!w.isList && w.cls == q.first && w.handle == q.second) { existing = &w; break; }
    if (existing) { existing->open = true; existing->focus = true; continue; }
    ClassWindow w;
    w.id = G.nextWin++;
    w.isList = false;
    w.cls = q.first;
    w.handle = q.second;
    w.title = windowTitle(q.first, q.second);
    w.focus = true;
    G.wins.push_back(w);
    requestInfo(G.wins.back());
  }
  g_openQueue.clear();
  g_selectClasses = true;
  G.menuOpen = true;
}

void showDetail(const LogEntry& e) {
  g_detail = e;
  g_detailShow = true;
  g_detailFocus = true;
}

std::string detailCopyText(const LogEntry& e) {
  std::string out = e.text;
  if (!e.preview.empty()) out += "\n\n" + e.preview;
  if (!e.stack.empty()) {
    out += "\n\nOBSERVED CALL SEQUENCE (TLS boundary toward callers)\n";
    for (const auto& frame : e.stack) {
      out += frame.primary ? "[PRIMARY " + frame.role + "] " : "[" + frame.role + "] ";
      out += frame.c;
      if (!frame.m.empty()) out += "." + frame.m;
      if (!frame.file.empty()) {
        out += " (" + frame.file;
        if (frame.line > 0) out += ":" + std::to_string(frame.line);
        out += ")";
      }
      if (!frame.origin.empty()) out += "\n  origin=" + frame.origin;
      if (!frame.signature.empty()) out += "\n  signature=" + frame.signature;
      if (!frame.source.empty()) out += " source=" + frame.source;
      if (!frame.confidence.empty()) out += " confidence=" + frame.confidence;
      if (!frame.reason.empty()) out += "\n  " + frame.reason;
      out += "\n";
    }
  }
  return out;
}

// ============================================================================ widgets
const char* stackRoleLabel(const std::string& role) {
  if (role == "application") return "APP DEX";
  if (role == "application-candidate") return "APP CANDIDATE";
  if (role == "application-origin") return "APP ASYNC ORIGIN";
  if (role == "dependency") return "LIBRARY";
  if (role == "transport") return "TLS / TRANSPORT";
  if (role == "framework") return "ANDROID / JAVA";
  if (role == "boundary") return "CAPTURE BOUNDARY";
  if (role == "native") return "NATIVE";
  return "UNCLASSIFIED";
}

void drawStack(const std::vector<StackFrame>& st, bool applicationOnly = false) {
  size_t visible = 0;
  for (size_t i = 0; i < st.size(); i++) {
    const StackFrame& f = st[i];
    if (applicationOnly && f.role != "application" && f.role != "application-candidate" &&
        f.role != "application-origin") continue;
    ImGui::PushID((int)i);
    ImGui::TextDisabled("%02zu", ++visible);
    ImGui::SameLine();
    const std::string method = !f.m.empty() ? f.c + "." + f.m : f.s;
    const bool javaClass = !f.c.empty() && f.c.find('.') != std::string::npos &&
                           f.c.find('/') == std::string::npos && f.c.size() < 240 &&
                           f.c.compare(f.c.size() > 3 ? f.c.size() - 3 : 0, 3, ".so") != 0;
    if (f.primary) {
      ImGui::PushStyleColor(ImGuiCol_Text, IM_COL32(255, 210, 100, 255));
      ImGui::TextUnformatted("[PRIMARY] ");
      ImGui::PopStyleColor();
      ImGui::SameLine();
    } else {
      ImGui::TextDisabled("[%s]", stackRoleLabel(f.role));
      ImGui::SameLine();
    }
    if (javaClass) {
      ImGui::PushStyleColor(ImGuiCol_Text, typeCol("obj"));
      if (ImGui::Selectable(method.c_str())) ui::openClass(f.c);
      ImGui::PopStyleColor();
    } else {
      ImGui::TextWrapped("%s", method.c_str());
    }
    if (!f.file.empty() || !f.origin.empty()) {
      std::string location = f.file;
      if (f.line > 0) location += ":" + std::to_string(f.line);
      if (!location.empty()) ImGui::TextDisabled("    %s", location.c_str());
      if (!f.origin.empty()) ImGui::TextDisabled("    DEX: %s", f.origin.c_str());
    }
    if (f.primary && !f.reason.empty()) ImGui::TextWrapped("    %s", f.reason.c_str());
    ImGui::PopID();
  }
  if (visible == 0 && applicationOnly) ImGui::TextDisabled("No app-Dex frame was identified in this capture stack.");
}

enum class LogKind { Record, Script, Track, Monitor };

void onLogClick(const LogEntry& e, LogKind k) {
  if (k == LogKind::Record && !e.cls.empty()) { ui::openClass(e.cls); return; }
  showDetail(e);
}

// One line per entry, clipped (cheap even with thousands of entries), sticks to the bottom.
void drawLog(const char* id, const std::deque<LogEntry>& log, LogKind kind, float height) {
  ImGui::BeginChild(id, ImVec2(-FLT_MIN, height), true, ImGuiWindowFlags_HorizontalScrollbar);
  const bool atBottom = ImGui::GetScrollY() >= ImGui::GetScrollMaxY() - 4.0f;
  ImGuiListClipper clip;
  clip.Begin((int)log.size());
  while (clip.Step()) {
    for (int i = clip.DisplayStart; i < clip.DisplayEnd; i++) {
      ImGui::PushID(i);
      if (ImGui::Selectable(log[i].text.c_str())) onLogClick(log[i], kind);
      ImGui::PopID();
    }
  }
  if (atBottom) ImGui::SetScrollHereY(1.0f);
  ImGui::EndChild();
}

struct EditorCtx { int w; const char* e; std::string m, p; };

json editorCtx(const EditorCtx& cx, const char* kind, int idx) {
  return json{{"w", cx.w}, {"k", kind}, {"m", cx.m}, {"e", cx.e}, {"p", cx.p}, {"i", idx}};
}

// One row per argument. patchMode adds a checkbox per argument ("rewrite this one").
void argEditor(ArgEditor& ed, const EditorCtx& cx, bool patchMode) {
  for (size_t i = 0; i < ed.types.size() && i < ed.vals.size(); i++) {
    ImGui::PushID((int)i);
    const std::string& ty = ed.types[i];
    json& val = ed.vals[i];
    std::string kind = jx::str(val, "k", "skip");
    if (patchMode) {
      bool on = kind != "skip";
      if (ImGui::Checkbox("##on", &on)) val = on ? ArgEditor::base(ty) : json{{"k", "skip"}};
      ImGui::SameLine();
      kind = jx::str(val, "k", "skip");
    }
    typeText(ty);
    ImGui::SameLine();
    if (kind == "skip") {
      ImGui::TextDisabled("(unchanged)");
    } else if (ArgEditor::isText(ty)) {
      std::string v = jx::str(val, "v");
      ImGui::SetNextItemWidth(-FLT_MIN);
      if (ImGui::InputText("##v", &v)) { val["k"] = ArgEditor::isStringType(ty) ? "str" : "prim"; val["v"] = v; }
    } else {
      const std::string lab = kind == "obj" ? "object #" + std::to_string(jx::num(val, "h")) : std::string("null");
      if (ImGui::Button((lab + "##pick").c_str())) ed.popupFor = (int)i;
      ImGui::SameLine();
      if (ImGui::SmallButton("null")) val = json{{"k", "null"}};
    }
    if (ed.popupFor == (int)i) {
      ImGui::Indent();
      ImGui::BeginChild("##find", ImVec2(-FLT_MIN, H(9)), true);
      ImGui::Text("find object: %s", prettyType(ty).c_str());
      if (ImGui::Button("Find instances")) {
        ed.busy = true;
        post(json{{"t", "inst"}, {"cls", ty}, {"ctx", editorCtx(cx, "argfind", (int)i)}});
      }
      ImGui::SameLine();
      if (ImGui::Button("Create (default args)")) {
        ed.busy = true;
        post(json{{"t", "create"}, {"cls", ty}, {"defaults", true}, {"sel", -1}, {"args", json::array()},
                  {"ctx", editorCtx(cx, "argcreate", (int)i)}});
      }
      ImGui::SameLine();
      if (ImGui::Button("Close")) ed.popupFor = -1;
      if (ed.busy) ImGui::TextDisabled("working...");
      for (size_t r = 0; r < ed.results.size(); r++) {
        ImGui::PushID((int)r);
        if (ImGui::Selectable(ed.results[r].label.c_str())) {
          val = json{{"k", "obj"}, {"h", ed.results[r].h}};
          ed.popupFor = -1;
        }
        ImGui::PopID();
      }
      ImGui::EndChild();
      ImGui::Unindent();
    }
    ImGui::PopID();
  }
}

// ============================================================================= routing
void setStatus(const std::string& k, bool on) {
  if (k == "recorder") G.recorderOn = on;
  else if (k == "monitor") G.monitorOn = on;
  else if (k == "dump") G.dumping = on;
}

void loadSettings() {
  if (G.cfg.dir.empty()) return;
  std::ifstream f(G.cfg.dir + "/settings.json");
  if (!f) return;
  json s = json::parse(f, nullptr, false);
  if (s.is_discarded() || !s.is_object()) return;
  G.cfg.fontScale = (float)std::clamp(jx::dbl(s, "fontScale", 1.0), 0.6, 2.5);
  G.cfg.opacity = (float)std::clamp(jx::dbl(s, "opacity", 0.95), 0.3, 1.0);
  G.cfg.theme = (int)std::clamp<long long>(jx::num(s, "theme", 0), 0, 2);
  G.cfg.logCap = (int)std::clamp<long long>(jx::num(s, "logCap", 2000), 10, 20000);
  G.cfg.publishDownloads = jx::flag(s, "publishDownloads", true);
  G.cfg.crashHandler = jx::flag(s, "crashHandler", true);
}

bool saveSettings() {
  if (G.cfg.dir.empty()) return false;
  const json s{{"fontScale", G.cfg.fontScale}, {"opacity", G.cfg.opacity}, {"theme", G.cfg.theme},
               {"logCap", G.cfg.logCap}, {"publishDownloads", G.cfg.publishDownloads}, {"crashHandler", G.cfg.crashHandler}};
  const std::string path = G.cfg.dir + "/settings.json", tmp = path + ".tmp";
  {
    std::ofstream f(tmp);
    if (!f) return false;
    f << s.dump(2);
    if (!f.good()) return false;
  }
  return std::rename(tmp.c_str(), path.c_str()) == 0;
}

void applySettings() {
  diag::setPublishEnabled(G.cfg.publishDownloads);
  diag::setCrashHandlerEnabled(G.cfg.crashHandler);
  post(json{{"t", "settings"}, {"publish", G.cfg.publishDownloads}});
}

void routeInfo(ClassWindow& w, const json& j) {
  w.loaded = true;
  w.methods.clear();
  w.fields.clear();
  w.ctors.clear();
  const std::string err = jx::str(j, "error");
  w.error = err;
  if (!err.empty()) return;
  w.mods = jx::str(j, "mods");
  w.sup = jx::str(j, "sup");
  for (const auto& m : jx::arr(j, "methods")) {
    MethodInfo mi;
    mi.n = jx::str(m, "n");
    mi.ln = lower(mi.n);
    mi.mods = jx::str(m, "mods");
    mi.ret = jx::str(m, "ret", "void");
    mi.st = jx::flag(m, "st");
    mi.abs = jx::flag(m, "abs");
    mi.ov = (int)jx::num(m, "ov", -1);
    mi.p = jx::strs(m, "p");
    mi.sig = memberSig(mi);
    mi.key = w.cls + "::" + mi.n + "#" + std::to_string(mi.ov);
    w.methods.push_back(std::move(mi));
  }
  for (const auto& f : jx::arr(j, "fields")) {
    FieldInfo fi;
    fi.n = jx::str(f, "n");
    fi.ln = lower(fi.n);
    fi.mods = jx::str(f, "mods");
    fi.t = jx::str(f, "t");
    fi.st = jx::flag(f, "st");
    fi.v = jx::str(f, "v");
    fi.key = w.cls + "::" + fi.n;
    MemberUI& mu = w.mu[fi.key];
    mu.fieldCur = fi.v;
    if (!mu.fieldDirty) mu.fieldEdit = fi.v;
    w.fields.push_back(std::move(fi));
  }
  for (const auto& c : jx::arr(j, "ctors")) {
    CtorInfo ci;
    ci.p = jx::strs(c, "p");
    ci.ov = (int)jx::num(c, "ov", -1);
    std::string l = "(";
    for (size_t i = 0; i < ci.p.size(); i++) { if (i) l += ", "; l += prettyType(ci.p[i]); }
    ci.label = l + ")";
    w.ctors.push_back(std::move(ci));
  }
  if (w.ctorSel < 0 || w.ctorSel >= (int)w.ctors.size()) w.ctorSel = 0;
  if (!w.ctors.empty()) w.ctorArgs.init(w.ctors[w.ctorSel].p, false);
}

std::vector<InstanceInfo> parseInstances(const json& j) {
  std::vector<InstanceInfo> items;
  for (const auto& i : jx::arr(j, "items")) items.push_back({jx::num(i, "h"), jx::str(i, "s")});
  return items;
}

}  // namespace

// ================================================================================= API
namespace ui {

void toast(const std::string& s) {
  G.toasts.push_back({s, 4.0f});
  while (G.toasts.size() > 6) G.toasts.pop_front();
}

void openClass(const std::string& cls, long long h) {
  if (!cls.empty()) g_openQueue.push_back({cls, h});
}

void route(const json& j) {
  std::lock_guard<std::mutex> lk(G.mtx);
  const std::string t = jx::str(j, "t");
  static const json kNoCtx = json::object();
  const json& c = (j.is_object() && j.contains("ctx") && j["ctx"].is_object()) ? j["ctx"] : kNoCtx;

  if (t == "paths") {
    G.cfg.dir = jx::str(j, "dir");
    G.cfg.pkg = jx::str(j, "pkg");
    G.cfg.sdk = (int)jx::num(j, "sdk");
    diag::setDir(G.cfg.dir);
    snprintf(G.recScope, sizeof G.recScope, "%s", G.cfg.pkg.c_str());
    loadSettings();
    applySettings();
    return;
  }
  if (t == "ready") { G.agentReady = true; toast("agent ready"); return; }
  if (t == "toast") { toast(jx::str(j, "msg")); return; }
  if (t == "status") { setStatus(jx::str(j, "k"), jx::flag(j, "on")); return; }
  if (t == "log") {
    const std::string ch = jx::str(j, "ch", "script");
    LogEntry e;
    e.text = jx::str(j, "text");
    e.cls = jx::str(j, "cls");
    e.preview = jx::str(j, "preview");
    e.direction = jx::str(j, "direction");
    e.protocol = jx::str(j, "protocol");
    e.networkItem = ch == "network";
    for (const auto& f : jx::arr(j, "stack")) {
      StackFrame frame;
      frame.c = jx::str(f, "c");
      frame.s = jx::str(f, "s");
      frame.m = jx::str(f, "m");
      frame.file = jx::str(f, "f");
      frame.origin = jx::str(f, "o");
      frame.signature = jx::str(f, "signature");
      frame.role = jx::str(f, "role", "unknown");
      frame.confidence = jx::str(f, "confidence", "low");
      frame.source = jx::str(f, "source");
      frame.reason = jx::str(f, "reason");
      frame.line = (int)jx::num(f, "l", -1);
      frame.primary = jx::flag(f, "primary");
      e.stack.push_back(std::move(frame));
    }
    if (ch == "track") {
      auto it = G.tracks.find(jx::str(j, "id"));
      if (it != G.tracks.end()) { it->second.log.push_back(e); capLog(it->second.log); }
    } else if (ch == "record") { G.recordLog.push_back(e); capLog(G.recordLog); }
    else if (ch == "monitor") { G.monitorLog.push_back(e); capLog(G.monitorLog); }
    else if (ch == "network") { G.monitorItems.push_back(e); capLog(G.monitorItems); }
    else { G.scriptLog.push_back(e); capLog(G.scriptLog); }
    return;
  }

  // answers that belong to an argument editor (class window, patch list or constructor)
  if ((t == "inst" && jx::str(c, "k") == "argfind") || (t == "created" && jx::str(c, "k") == "argcreate")) {
    if (ArgEditor* e = editorByCtx(c)) {
      const int i = (int)jx::num(c, "i", -1);
      if (t == "inst") e->results = parseInstances(j);
      else if (jx::flag(j, "ok") && i >= 0 && i < (int)e->vals.size()) {
        e->vals[i] = json{{"k", "obj"}, {"h", jx::num(j, "h")}};
        e->popupFor = -1;
      }
      e->busy = false;
    }
    return;
  }

  ClassWindow* wp = winById((int)jx::num(c, "w", -1));
  if (!wp) return;
  ClassWindow& w = *wp;
  if (t == "callResult") {
    MemberUI& mu = w.mu[jx::str(c, "m")];
    mu.calling = false;
    mu.callResult = (jx::flag(j, "ok") ? "= " : "ERROR: ") + jx::str(j, "text");
    mu.callLog.push_back({mu.callResult, jx::str(j, "cls"), std::string(), std::string(),
                          std::string(), false, {}});
    while (mu.callLog.size() > 20) mu.callLog.pop_front();
  } else if (t == "classes") {
    w.results = jx::strs(j, "items");
    w.truncated = jx::flag(j, "truncated");
    w.searching = false;
    w.progress = -1;
  } else if (t == "progress") {
    w.progress = (int)jx::num(j, "pct", -1);
  } else if (t == "info") {
    routeInfo(w, j);
  } else if (t == "inst") {
    w.instances = parseInstances(j);
    w.findBusy = false;
  } else if (t == "created") {
    if (jx::flag(j, "ok")) openClass(w.cls, jx::num(j, "h"));
  } else if (t == "fieldVal") {
    MemberUI& mu = w.mu[jx::str(c, "m")];
    mu.fieldCur = jx::str(j, "val");
    if (jx::flag(j, "ok")) { mu.fieldEdit = mu.fieldCur; mu.fieldDirty = false; }
  }
}

}  // namespace ui

// ================================================================================= tabs
namespace {

void tabSettings() {
  ImGui::SliderFloat("Font scale", &G.cfg.fontScale, 0.6f, 2.5f);
  ImGui::SliderFloat("Window opacity", &G.cfg.opacity, 0.3f, 1.0f);
  ImGui::Combo("Theme", &G.cfg.theme, "Dark\0Light\0Classic\0");
  ImGui::InputInt("Log cap", &G.cfg.logCap);
  G.cfg.logCap = std::clamp(G.cfg.logCap, 10, 20000);
  bool changed = ImGui::Checkbox("Publish dumps/crashes to Downloads", &G.cfg.publishDownloads);
  changed = ImGui::Checkbox("Write native crash reports", &G.cfg.crashHandler) || changed;
  if (changed) applySettings();
  ImGui::TextWrapped("Files dir: %s", G.cfg.dir.c_str());
  ImGui::TextWrapped("Package: %s   SDK: %d", G.cfg.pkg.c_str(), G.cfg.sdk);
  if (ImGui::Button("Save settings")) ui::toast(saveSettings() ? "settings saved" : "could not save settings");
  ImGui::SameLine();
  if (ImGui::Button("Export logs to Downloads")) { tool_export_logs(); ui::toast("exporting logs..."); }
  ImGui::TextWrapped("Diagnostics dir: %s", diag::dir().c_str());
  ImGui::Separator();
  ImGui::TextDisabled("libtool - frida-gum embedded in the app, no root, no server, no gadget.");
  ImGui::TextDisabled("The app only sees this overlay through its own process: nothing leaves the device.");
}

void patchEditor(PatchRec& p) {
  if (p.isField) {
    ImGui::TextUnformatted("value");
    ImGui::SetNextItemWidth(-FLT_MIN);
    ImGui::InputText("##value", &p.value);
    ImGui::Checkbox("lock (re-apply every second)", &p.lock);
    if (ImGui::Button("Apply##field")) post(patchJson(p));
    return;
  }
  argEditor(p.ed, EditorCtx{0, "pp", std::string(), p.id}, true);
  if (p.retType != "void") {
    bool ron = jx::str(p.ret, "k", "skip") != "skip";
    if (ImGui::Checkbox(ArgEditor::isText(p.retType) ? "patch return value" : "return null", &ron))
      p.ret = ron ? ArgEditor::base(p.retType) : json{{"k", "skip"}};
    if (ron && ArgEditor::isText(p.retType)) {
      std::string v = jx::str(p.ret, "v");
      ImGui::SetNextItemWidth(-FLT_MIN);
      if (ImGui::InputText("##ret", &v)) { p.ret["k"] = ArgEditor::isStringType(p.retType) ? "str" : "prim"; p.ret["v"] = v; }
    }
  }
  if (ImGui::Button("Apply##method")) post(patchJson(p));
}

void tabPatches() {
  std::vector<std::string> del;
  std::map<std::string, std::vector<std::string>> byCls;
  for (const auto& kv : G.patches) byCls[kv.second.cls].push_back(kv.first);
  for (auto& group : byCls) {
    if (!ImGui::TreeNode(group.first.c_str())) continue;
    for (const std::string& id : group.second) {
      PatchRec& p = G.patches[id];
      ImGui::PushID(id.c_str());
      bool en = p.enabled;
      if (ImGui::Checkbox("##en", &en)) { p.enabled = en; post(patchJson(p)); }
      ImGui::SameLine();
      const bool open = ImGui::TreeNode((p.member + (p.isField ? " [field]" : " [method]")).c_str());
      ImGui::SameLine();
      if (ImGui::SmallButton("delete")) {
        post(json{{"t", "patchDel"}, {"id", id}});
        del.push_back(id);
        if (open) ImGui::TreePop();
        ImGui::PopID();
        continue;
      }
      if (open) { patchEditor(p); ImGui::TreePop(); }
      ImGui::PopID();
    }
    ImGui::TreePop();
  }
  for (const auto& d : del) G.patches.erase(d);
  if (G.patches.empty()) ImGui::TextDisabled("No patches. Register them from the Classes tab.");
}

void tabHooks() {
  std::vector<std::string> del;
  for (auto& kv : G.hooks) {
    HookRec& h = kv.second;
    ImGui::PushID(kv.first.c_str());
    bool en = h.enabled;
    if (ImGui::Checkbox("##en", &en)) { h.enabled = en; post(hookJson(h)); }
    ImGui::SameLine();
    const bool open = ImGui::TreeNode((windowTitle(h.cls, 0) + "." + h.name).c_str());
    ImGui::SameLine();
    if (ImGui::SmallButton("delete")) {
      post(json{{"t", "hookDel"}, {"id", kv.first}});
      del.push_back(kv.first);
      if (open) ImGui::TreePop();
      ImGui::PopID();
      continue;
    }
    if (open) {
      int mode = h.mode == "noop" ? 1 : 0;
      if (ImGui::Combo("mode", &mode, "Java (JS)\0Noop\0")) h.mode = mode == 1 ? "noop" : "java";
      if (h.mode == "java") ImGui::InputTextMultiline("##code", &h.code, ImVec2(-FLT_MIN, H(12)));
      else ImGui::TextDisabled("Returns the default value of the return type; the body is skipped.");
      if (ImGui::Button("Apply##hook")) post(hookJson(h));
      ImGui::TreePop();
    }
    ImGui::PopID();
  }
  for (const auto& d : del) G.hooks.erase(d);
  if (G.hooks.empty()) ImGui::TextDisabled("No hooks. Register them from the Classes tab.");
}

void tabTrackers() {
  std::vector<std::string> del;
  for (auto& kv : G.tracks) {
    TrackRec& t = kv.second;
    ImGui::PushID(kv.first.c_str());
    bool en = t.enabled;
    if (ImGui::Checkbox("##en", &en)) { t.enabled = en; post(trackJson(t, en)); }
    ImGui::SameLine();
    const bool open = ImGui::TreeNode((windowTitle(t.cls, 0) + "." + t.member).c_str());
    ImGui::SameLine();
    if (ImGui::SmallButton("clear")) t.log.clear();
    ImGui::SameLine();
    if (ImGui::SmallButton("delete")) {
      post(json{{"t", "trackDel"}, {"id", kv.first}});
      del.push_back(kv.first);
      if (open) ImGui::TreePop();
      ImGui::PopID();
      continue;
    }
    if (open) {
      if (t.isField) ImGui::TextDisabled("field track = value change watch (polled every second)");
      drawLog("##tl", t.log, LogKind::Track, H(12));
      ImGui::TreePop();
    }
    ImGui::PopID();
  }
  for (const auto& d : del) G.tracks.erase(d);
  if (G.tracks.empty()) ImGui::TextDisabled("No trackers. Register them from the Classes tab.");
}

void tabDumper() {
  if (G.dumping) ImGui::BeginDisabled();
  if (ImGui::Button(G.dumping ? "Scanning memory..." : "Scan memory & dump all loaded DEX")) post(json{{"t", "dump"}});
  if (G.dumping) ImGui::EndDisabled();
  ImGui::TextWrapped("Dumps are written to %s/dex%s", G.cfg.dir.empty() ? diag::dir().c_str() : G.cfg.dir.c_str(),
                     G.cfg.publishDownloads ? " and copied to Downloads" : "");
  for (const auto& d : G.dumped) ImGui::TextWrapped("%s  (%lld bytes)", d.first.c_str(), d.second);
}

void tabRecorder() {
  ImGui::TextUnformatted("scope prefix (your package, at least 3 characters)");
  ImGui::SetNextItemWidth(-FLT_MIN);
  ImGui::InputText("##scope", G.recScope, sizeof G.recScope);
  if (!G.recorderOn) {
    if (ImGui::Button("Start")) post(json{{"t", "record"}, {"on", true}, {"scope", G.recScope}});
  } else if (ImGui::Button("Stop")) {
    post(json{{"t", "record"}, {"on", false}});
  }
  ImGui::SameLine();
  if (ImGui::Button("Clear")) G.recordLog.clear();
  ImGui::SameLine();
  ImGui::TextDisabled("%s", G.recorderOn ? "recording" : "stopped");
  ImGui::TextDisabled("Hooks the methods of loaded classes under the scope (capped). Tap a line to open the class.");
  drawLog("##log", G.recordLog, LogKind::Record, H(14));
}

void drawMonitorItems(const std::deque<LogEntry>& items, float height) {
  ImGui::BeginChild("##network-items", ImVec2(-FLT_MIN, height), true, ImGuiWindowFlags_HorizontalScrollbar);
  const bool atBottom = ImGui::GetScrollY() >= ImGui::GetScrollMaxY() - 4.0f;
  ImGuiListClipper clip;
  clip.Begin((int)items.size());
  while (clip.Step()) {
    for (int i = clip.DisplayStart; i < clip.DisplayEnd; i++) {
      const LogEntry& e = items[(size_t)i];
      ImGui::PushID(i);
      const ImVec4 color = e.direction == "send"
        ? ImVec4(0.20f, 0.88f, 0.42f, 1.0f)
        : ImVec4(1.0f, 0.30f, 0.30f, 1.0f);
      ImGui::PushStyleColor(ImGuiCol_Text, color);
      if (ImGui::Selectable(e.text.c_str())) showDetail(e);
      ImGui::PopStyleColor();
      ImGui::PopID();
    }
  }
  if (atBottom) ImGui::SetScrollHereY(1.0f);
  ImGui::EndChild();
}

void tabMonitor() {
  if (!G.monitorOn) {
    if (ImGui::Button("Start")) post(json{{"t", "monitor"}, {"on", true}});
  } else if (ImGui::Button("Stop")) {
    post(json{{"t", "monitor"}, {"on", false}});
  }
  ImGui::SameLine();
  if (ImGui::Button("Clear")) { G.monitorItems.clear(); G.monitorLog.clear(); }
  ImGui::SameLine();
  ImGui::TextDisabled("%s", G.monitorOn ? "monitoring" : "stopped");
  int sent = 0, received = 0;
  for (const auto& e : G.monitorItems) { if (e.direction == "send") sent++; else if (e.direction == "receive") received++; }
  ImGui::TextDisabled("Application traffic   sent: %d   received: %d", sent, received);
  ImGui::TextDisabled("Green = app TO server; red = server TO app. Tap an item for the observed call sequence and decoded headers/body. HTTP/2, HPACK and WebSocket frames are decoded where recognized.");
  drawMonitorItems(G.monitorItems, H(g_monitorRaw ? 9 : 13));
  if (ImGui::SmallButton(g_monitorRaw ? "Hide raw TLS / protocol events" : "Show raw TLS / protocol events")) g_monitorRaw = !g_monitorRaw;
  if (g_monitorRaw) drawLog("##ml", G.monitorLog, LogKind::Monitor, H(7));
}

void tabScript() {
  ImGui::InputTextMultiline("##src", G.scriptBuf, sizeof G.scriptBuf, ImVec2(-FLT_MIN, std::max(H(6), ImGui::GetContentRegionAvail().y * 0.45f)));
  if (ImGui::Button("Run")) post(json{{"t", "eval"}, {"code", G.scriptBuf}});
  ImGui::SameLine();
  if (ImGui::Button("Clear log")) G.scriptLog.clear();
  ImGui::TextDisabled("Frida JS (Java, Interceptor, Memory...). console.log and results appear below.");
  drawLog("##log", G.scriptLog, LogKind::Script, H(10));
}

// ---------------------------------------------------------------------- class browser
void memberPanels(ClassWindow& w, const MethodInfo& m) {
  MemberUI& mu = w.mu[m.key];
  if (!mu.argsInit) {
    mu.callArgs.init(m.p, false);
    mu.patchArgs.init(m.p, true);
    mu.argsInit = true;
  }
  auto toggle = [&](const char* label, bool& b) {
    const bool was = b;
    if (was) ImGui::PushStyleColor(ImGuiCol_Button, ImGui::GetStyleColorVec4(ImGuiCol_ButtonActive));
    if (ImGui::SmallButton(label)) b = !b;
    if (was) ImGui::PopStyleColor();
    ImGui::SameLine();
  };
  toggle("Call", mu.call);
  toggle("Patch", mu.patch);
  toggle("Track", mu.track);
  toggle("Hook", mu.hook);
  ImGui::NewLine();

  if (mu.call) {
    ImGui::SeparatorText("call");
    argEditor(mu.callArgs, EditorCtx{w.id, "call", m.key, std::string()}, false);
    if (ImGui::Button("Call now")) {
      mu.calling = true;
      post(json{{"t", "call"}, {"cls", w.cls}, {"name", m.n}, {"ov", m.ov}, {"key", m.key}, {"h", w.handle},
                {"args", mu.callArgs.vals}, {"ctx", {{"w", w.id}, {"k", "call"}, {"m", m.key}}}});
    }
    if (mu.calling) ImGui::TextDisabled("calling...");
    else if (!mu.callResult.empty()) ImGui::TextWrapped("%s", mu.callResult.c_str());
    if (!mu.callResult.empty() && ImGui::SmallButton("copy result")) copyText(mu.callResult);
    for (const auto& e : mu.callLog) ImGui::TextDisabled("%s", e.text.c_str());
  }
  if (mu.patch) {
    ImGui::SeparatorText("patch");
    argEditor(mu.patchArgs, EditorCtx{w.id, "patch", m.key, std::string()}, true);
    if (m.ret != "void") {
      bool ron = jx::str(mu.patchRet, "k", "skip") != "skip";
      if (ImGui::Checkbox(ArgEditor::isText(m.ret) ? "patch return value" : "return null", &ron))
        mu.patchRet = ron ? ArgEditor::base(m.ret) : json{{"k", "skip"}};
      if (ron && ArgEditor::isText(m.ret)) {
        std::string v = jx::str(mu.patchRet, "v");
        ImGui::SetNextItemWidth(-FLT_MIN);
        if (ImGui::InputText("##ret", &v)) { mu.patchRet["k"] = ArgEditor::isStringType(m.ret) ? "str" : "prim"; mu.patchRet["v"] = v; }
      }
    }
    if (ImGui::Button("Register patch")) {
      PatchRec p;
      p.id = m.key; p.cls = w.cls; p.member = m.n; p.ov = m.ov; p.params = m.p; p.retType = m.ret;
      p.ed = mu.patchArgs;
      p.ret = mu.patchRet;
      post(patchJson(p));
      G.patches[m.key] = std::move(p);
      ui::toast("patch registered");
    }
  }
  if (mu.track) {
    ImGui::SeparatorText("track");
    auto it = G.tracks.find(m.key);
    bool on = it != G.tracks.end() && it->second.enabled;
    if (ImGui::Checkbox("track calls", &on)) {
      if (it == G.tracks.end()) {
        TrackRec t;
        t.id = m.key; t.cls = w.cls; t.member = m.n; t.ov = m.ov; t.nargs = (int)m.p.size();
        it = G.tracks.emplace(m.key, std::move(t)).first;
      }
      it->second.enabled = on;
      post(trackJson(it->second, on));
    }
    ImGui::TextDisabled("Logs appear in the Trackers tab.");
  }
  if (mu.hook) {
    ImGui::SeparatorText("hook");
    if (!mu.hookInit) { mu.hookCode = hookTemplate(m); mu.hookInit = true; }
    int mode = mu.hookMode == "noop" ? 1 : 0;
    if (ImGui::Combo("mode", &mode, "Java (JS)\0Noop\0")) mu.hookMode = mode == 1 ? "noop" : "java";
    if (mu.hookMode == "java") ImGui::InputTextMultiline("##hc", &mu.hookCode, ImVec2(-FLT_MIN, H(9)));
    if (ImGui::Button("Apply hook")) {
      HookRec h;
      h.id = m.key; h.cls = w.cls; h.name = m.n; h.ov = m.ov; h.mode = mu.hookMode; h.code = mu.hookCode;
      h.retType = m.ret; h.params = m.p;
      post(hookJson(h));
      G.hooks[m.key] = std::move(h);
      ui::toast("hook applied");
    }
  }
}

void fieldPanel(ClassWindow& w, const FieldInfo& f) {
  MemberUI& mu = w.mu[f.key];
  const bool access = w.handle != 0 || f.st;
  ImGui::Text("current: %s", access ? mu.fieldCur.c_str() : "(needs instance)");
  if (access && ImGui::Button("Read")) {
    post(json{{"t", "fieldGet"}, {"cls", w.cls}, {"name", f.n}, {"h", w.handle}, {"type", f.t},
              {"ctx", {{"w", w.id}, {"k", "field"}, {"m", f.key}}}});
  }
  ImGui::TextUnformatted("value");
  ImGui::SetNextItemWidth(-FLT_MIN);
  if (ImGui::InputText("##v", &mu.fieldEdit)) mu.fieldDirty = true;
  if (ImGui::Button("Set")) {
    post(json{{"t", "fieldSet"}, {"cls", w.cls}, {"name", f.n}, {"h", w.handle}, {"type", f.t}, {"val", mu.fieldEdit}});
    mu.fieldDirty = false;
  }
  if (f.st && ArgEditor::isText(f.t)) {                // field patch / track work on static fields
    ImGui::SameLine();
    if (ImGui::Button("Patch")) {
      PatchRec p;
      p.id = f.key; p.cls = w.cls; p.member = f.n; p.isField = true; p.type = f.t; p.value = mu.fieldEdit; p.lock = mu.fieldLock;
      post(patchJson(p));
      G.patches[f.key] = std::move(p);
      ui::toast("field patch registered");
    }
    ImGui::SameLine();
    ImGui::Checkbox("lock", &mu.fieldLock);
    auto it = G.tracks.find(f.key);
    bool tr = it != G.tracks.end() && it->second.enabled;
    if (ImGui::Checkbox("track changes", &tr)) {
      if (it == G.tracks.end()) {
        TrackRec t;
        t.id = f.key; t.cls = w.cls; t.member = f.n; t.isField = true;
        it = G.tracks.emplace(f.key, std::move(t)).first;
      }
      it->second.enabled = tr;
      post(trackJson(it->second, tr));
    }
  } else if (!f.st) {
    ImGui::TextDisabled("patch / track: static fields only");
  }
}

void instanceWindow(ClassWindow& w) {
  ImGui::TextColored(ImGui::ColorConvertU32ToFloat4(IM_COL32(120, 220, 255, 255)), "INSTANCE #%lld", w.handle);
  ImGui::SameLine();
  if (ImGui::SmallButton("Refresh")) requestInfo(w);
  ImGui::TextDisabled("%s", w.cls.c_str());
  ImGui::Separator();
  ImGui::BeginChild("##ifields", ImVec2(-FLT_MIN, ImGui::GetContentRegionAvail().y * 0.55f), true);
  for (const auto& f : w.fields) {
    if (f.st) continue;
    MemberUI& mu = w.mu[f.key];
    ImGui::PushID(f.key.c_str());
    typeText(f.t);
    ImGui::SameLine();
    ImGui::TextUnformatted(f.n.c_str());
    ImGui::SetNextItemWidth(-ImGui::CalcTextSize("Save").x - ImGui::GetStyle().FramePadding.x * 4.0f - ImGui::GetStyle().ItemSpacing.x);
    if (ImGui::InputText("##v", &mu.fieldEdit)) mu.fieldDirty = true;
    ImGui::SameLine();
    if (ImGui::SmallButton("Save")) {
      post(json{{"t", "fieldSet"}, {"cls", w.cls}, {"name", f.n}, {"h", w.handle}, {"type", f.t}, {"val", mu.fieldEdit}});
      post(json{{"t", "fieldGet"}, {"cls", w.cls}, {"name", f.n}, {"h", w.handle}, {"type", f.t},
                {"ctx", {{"w", w.id}, {"k", "field"}, {"m", f.key}}}});
      mu.fieldDirty = false;
    }
    ImGui::PopID();
  }
  ImGui::EndChild();
  if (ImGui::CollapsingHeader("Methods")) {
    for (const auto& m : w.methods) {
      ImGui::PushID(m.key.c_str());
      typeText(m.ret);
      ImGui::SameLine();
      if (ImGui::TreeNode(m.sig.c_str())) { memberPanels(w, m); ImGui::TreePop(); }
      ImGui::PopID();
    }
  }
}

void instancesPanel(ClassWindow& w) {
  ImGui::BeginChild("##inst", ImVec2(-FLT_MIN, H(13)), true);
  if (ImGui::Button("Find")) {
    w.findBusy = true;
    post(json{{"t", "inst"}, {"cls", w.cls}, {"ctx", {{"w", w.id}, {"k", "find"}}}});
  }
  ImGui::SameLine();
  if (ImGui::Button("Create...")) w.creating = !w.creating;
  if (w.findBusy) { ImGui::SameLine(); ImGui::TextDisabled("searching the heap..."); }
  if (w.creating) {
    if (w.ctors.empty()) {
      ImGui::TextDisabled("no constructors (interface / abstract?)");
    } else {
      std::vector<const char*> labels;
      for (const auto& c : w.ctors) labels.push_back(c.label.c_str());
      if (ImGui::Combo("constructor", &w.ctorSel, labels.data(), (int)labels.size()))
        w.ctorArgs.init(w.ctors[w.ctorSel].p, false);
      argEditor(w.ctorArgs, EditorCtx{w.id, "ctor", std::string(), std::string()}, false);
      const CtorInfo& ci = w.ctors[w.ctorSel];
      if (ci.ov < 0) ImGui::TextDisabled("this constructor cannot be addressed - use default args");
      else if (ImGui::Button("Create instance")) {
        post(json{{"t", "create"}, {"cls", w.cls}, {"sel", ci.ov}, {"defaults", false}, {"args", w.ctorArgs.vals},
                  {"ctx", {{"w", w.id}, {"k", "create"}}}});
      }
      ImGui::SameLine();
      if (ImGui::Button("Create (default args)")) {
        post(json{{"t", "create"}, {"cls", w.cls}, {"sel", -1}, {"defaults", true}, {"args", json::array()},
                  {"ctx", {{"w", w.id}, {"k", "create"}}}});
      }
    }
  }
  for (size_t i = 0; i < w.instances.size(); i++) {
    ImGui::PushID((int)i);
    if (ImGui::Selectable(w.instances[i].label.c_str())) ui::openClass(w.cls, w.instances[i].h);
    ImGui::PopID();
  }
  ImGui::EndChild();
}

void classWindow(ClassWindow& w) {
  if (!w.loaded) { ImGui::TextDisabled("loading %s ...", w.cls.c_str()); return; }
  if (!w.error.empty()) {
    ImGui::TextColored(ImGui::ColorConvertU32ToFloat4(IM_COL32(255, 120, 120, 255)), "%s", w.error.c_str());
    if (ImGui::Button("Retry")) { w.loaded = false; requestInfo(w); }
    ImGui::SameLine();
    if (ImGui::Button("Close")) w.open = false;
    return;
  }
  if (w.handle != 0) { instanceWindow(w); return; }
  ImGui::TextDisabled("%s", w.cls.c_str());
  if (!w.sup.empty()) ImGui::TextDisabled("%s extends %s", w.mods.c_str(), w.sup.c_str());
  ImGui::SetNextItemWidth(-FLT_MIN);
  ImGui::InputTextWithHint("##mf", "filter members", w.mfilter, sizeof w.mfilter);
  if (ImGui::Button("Instances")) w.instPanel = !w.instPanel;
  ImGui::SameLine();
  if (ImGui::Button("Refresh")) requestInfo(w);
  ImGui::SameLine();
  if (ImGui::SmallButton("close window")) w.open = false;
  if (w.instPanel) instancesPanel(w);

  const std::string fl = lower(w.mfilter);
  if (ImGui::CollapsingHeader("Fields", ImGuiTreeNodeFlags_DefaultOpen)) {
    for (const auto& f : w.fields) {
      if (!fl.empty() && f.ln.find(fl) == std::string::npos) continue;
      ImGui::PushID(f.key.c_str());
      typeText(f.t);
      ImGui::SameLine();
      if (ImGui::TreeNode((f.mods + " " + f.n).c_str())) { fieldPanel(w, f); ImGui::TreePop(); }
      ImGui::PopID();
    }
  }
  if (ImGui::CollapsingHeader("Methods", ImGuiTreeNodeFlags_DefaultOpen)) {
    for (const auto& m : w.methods) {
      if (!fl.empty() && m.ln.find(fl) == std::string::npos) continue;
      ImGui::PushID(m.key.c_str());
      typeText(m.ret);
      ImGui::SameLine();
      if (ImGui::TreeNode(m.sig.c_str())) {
        ImGui::TextDisabled("%s%s", m.mods.c_str(), m.ov < 0 ? "  (not addressable: no patch/hook)" : "");
        memberPanels(w, m);
        ImGui::TreePop();
      }
      ImGui::PopID();
    }
  }
}

void listWindow(ClassWindow& w) {
  ImGui::SetNextItemWidth(-FLT_MIN);
  ImGui::InputTextWithHint("##f", "filter (case-insensitive)", w.filter, sizeof w.filter);
  ImGui::Combo("search in", &w.mode, "Class names\0Methods\0Fields\0");
  if (w.mode == 1) ImGui::Combo("match", &w.sub, "Name\0Return type\0Parameter type\0");
  if (w.mode == 2) ImGui::Combo("match", &w.sub, "Name\0Type\0");
  if (w.mode != 1 && w.mode != 2) w.sub = 0;
  if (!w.searching) {
    if (ImGui::Button("Search")) {
      w.searching = true;
      w.progress = -1;
      post(json{{"t", "enum"}, {"filter", w.filter}, {"mode", w.mode}, {"sub", w.sub}, {"ctx", {{"w", w.id}, {"k", "list"}}}});
    }
  } else if (ImGui::Button("Stop")) {
    post(json{{"t", "enumCancel"}});
  }
  ImGui::SameLine();
  if (ImGui::SmallButton("close window")) w.open = false;
  if (w.searching) {
    if (w.progress >= 0) ImGui::TextDisabled("searching... %d%%", w.progress);
    else ImGui::TextDisabled("searching...");
  }
  ImGui::Text("%zu results%s", w.results.size(), w.truncated ? " (truncated - narrow the filter)" : "");
  ImGui::BeginChild("##res", ImVec2(-FLT_MIN, -FLT_MIN), true, ImGuiWindowFlags_HorizontalScrollbar);
  ImGuiListClipper clip;
  clip.Begin((int)w.results.size());
  while (clip.Step()) {
    for (int i = clip.DisplayStart; i < clip.DisplayEnd; i++) {
      ImGui::PushID(i);
      if (ImGui::Selectable(w.results[i].c_str())) ui::openClass(w.results[i]);
      ImGui::PopID();
    }
  }
  ImGui::EndChild();
}

void tabClasses() {
  if (G.wins.empty()) { ClassWindow w; w.id = G.nextWin++; G.wins.push_back(w); }
  if (ImGui::BeginTabBar("##cw", ImGuiTabBarFlags_AutoSelectNewTabs | ImGuiTabBarFlags_FittingPolicyScroll | ImGuiTabBarFlags_TabListPopupButton)) {
    if (ImGui::TabItemButton("+", ImGuiTabItemFlags_Trailing | ImGuiTabItemFlags_NoTooltip)) {
      ClassWindow w;
      w.id = G.nextWin++;
      w.focus = true;
      G.wins.push_back(w);
    }
    for (auto& w : G.wins) {
      if (!w.open) continue;
      const std::string lab = w.title + "###w" + std::to_string(w.id);
      const ImGuiTabItemFlags fl = w.focus ? ImGuiTabItemFlags_SetSelected : ImGuiTabItemFlags_None;
      w.focus = false;
      if (ImGui::BeginTabItem(lab.c_str(), &w.open, fl)) {
        if (w.isList) listWindow(w); else classWindow(w);
        ImGui::EndTabItem();
      }
    }
    ImGui::EndTabBar();
  }
  std::vector<long long> release;
  for (const auto& w : G.wins) if (!w.open && w.handle) release.push_back(w.handle);
  if (!release.empty()) post(json{{"t", "release"}, {"hs", release}});
  G.wins.erase(std::remove_if(G.wins.begin(), G.wins.end(), [](const ClassWindow& w) { return !w.open; }), G.wins.end());
}

// ------------------------------------------------------------------------------ frame
void drawToggle(ImGuiIO& io) {
  const float d = g_density.load();
  const float S = 36.0f * d;
  static ImVec2 tpos(-1, -1);
  if (tpos.x < 0) tpos = ImVec2(8.0f * d, 80.0f * d);
  tpos.x = std::clamp(tpos.x, 0.0f, std::max(0.0f, io.DisplaySize.x - S));
  tpos.y = std::clamp(tpos.y, 0.0f, std::max(0.0f, io.DisplaySize.y - S));
  ImGui::SetNextWindowPos(tpos, ImGuiCond_Always);
  ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(0, 0));
  ImGui::Begin("##toggle", nullptr,
               ImGuiWindowFlags_NoDecoration | ImGuiWindowFlags_NoBackground | ImGuiWindowFlags_AlwaysAutoResize |
                   ImGuiWindowFlags_NoNav | ImGuiWindowFlags_NoSavedSettings | ImGuiWindowFlags_NoFocusOnAppearing);
  ImGui::BringWindowToDisplayFront(ImGui::GetCurrentWindow());   // never buried under the menu it opens
  ImGui::InvisibleButton("##tgl", ImVec2(S, S));
  static bool pressed = false, dragMode = false;
  static ImVec2 pressPos, startPos;
  if (ImGui::IsItemActivated()) { pressed = true; dragMode = false; pressPos = io.MousePos; startPos = tpos; }
  if (pressed && ImGui::IsMouseDown(0)) {
    const ImVec2 dv(io.MousePos.x - pressPos.x, io.MousePos.y - pressPos.y);
    if (std::fabs(dv.x) + std::fabs(dv.y) > 4.0f * d) dragMode = true;
    if (dragMode) tpos = ImVec2(startPos.x + dv.x, startPos.y + dv.y);
  }
  if (pressed && ImGui::IsMouseReleased(0)) {
    pressed = false;
    if (!dragMode) G.menuOpen = !G.menuOpen;
    dragMode = false;
  }
  ImDrawList* dl = ImGui::GetWindowDrawList();
  const ImVec2 p = ImGui::GetItemRectMin();
  const ImVec2 c(p.x + S * 0.5f, p.y + S * 0.5f);
  const float pulse = 0.5f + 0.5f * std::sin((float)ImGui::GetTime() * 2.5f);
  const float r = S * 0.417f;
  const ImVec2 a(c.x, c.y - r), b(c.x - r * 0.87f, c.y + r * 0.5f), cc(c.x + r * 0.87f, c.y + r * 0.5f);
  dl->AddTriangle(a, b, cc, IM_COL32(0, 255, 150, (int)(70 + 120 * pulse)), (3.0f + 2.0f * pulse) * d * 0.5f);
  dl->AddTriangle(a, b, cc, IM_COL32(0, 168, 107, 255), 1.5f * d * 0.5f);
  const float br = S * 0.194f + 2.0f * pulse * d * 0.5f;
  dl->AddCircleFilled(c, br + 4.0f * d * 0.5f, IM_COL32(200, 80, 255, (int)(90 + 150 * pulse)), 32);
  dl->AddCircleFilled(c, br, IM_COL32(160, 32, 240, 255), 32);
  dl->AddCircle(c, br, IM_COL32(255, 255, 255, 200), 32, 1.5f * d * 0.5f);
  const ImVec2 ts = ImGui::CalcTextSize("T");
  dl->AddText(ImVec2(c.x - ts.x * 0.5f, c.y - ts.y * 0.5f), IM_COL32(255, 255, 255, 255), "T");
  ImGui::End();
  ImGui::PopStyleVar();
}

void drawMenu(ImGuiIO& io) {
  const float d = g_density.load();
  const float top = std::min(122.0f * d, io.DisplaySize.y * 0.2f);              // below the toggle button
  ImGui::SetNextWindowSize(ImVec2(std::min(io.DisplaySize.x - 16.0f, 300.0f * d), std::min(io.DisplaySize.y - top - 8.0f, 420.0f * d)),
                           ImGuiCond_FirstUseEver);
  ImGui::SetNextWindowPos(ImVec2(8, top), ImGuiCond_FirstUseEver);
  ImGui::SetNextWindowBgAlpha(G.cfg.opacity);
  if (ImGui::Begin("libtool", &G.menuOpen)) {
    if (ImGui::BeginTabBar("##main", ImGuiTabBarFlags_FittingPolicyScroll)) {
      if (ImGui::BeginTabItem("Settings")) { tabSettings(); ImGui::EndTabItem(); }
      if (ImGui::BeginTabItem("Patches")) { tabPatches(); ImGui::EndTabItem(); }
      if (ImGui::BeginTabItem("Hooks")) { tabHooks(); ImGui::EndTabItem(); }
      if (ImGui::BeginTabItem("Trackers")) { tabTrackers(); ImGui::EndTabItem(); }
      if (ImGui::BeginTabItem("Dumper")) { tabDumper(); ImGui::EndTabItem(); }
      if (ImGui::BeginTabItem("Recorder")) { tabRecorder(); ImGui::EndTabItem(); }
      if (ImGui::BeginTabItem("Monitor")) { tabMonitor(); ImGui::EndTabItem(); }
      if (ImGui::BeginTabItem("Script")) { tabScript(); ImGui::EndTabItem(); }
      if (ImGui::BeginTabItem("Classes", nullptr, g_selectClasses ? ImGuiTabItemFlags_SetSelected : ImGuiTabItemFlags_None)) {
        tabClasses();
        ImGui::EndTabItem();
      }
      ImGui::EndTabBar();
    }
  }
  ImGui::End();
  g_selectClasses = false;
}

void drawDetail(ImGuiIO& io) {
  if (!g_detailShow) return;
  const float d = g_density.load();
  ImGui::SetNextWindowSize(ImVec2(std::min(io.DisplaySize.x - 16.0f, 360.0f * d), std::min(io.DisplaySize.y - 60.0f, 430.0f * d)),
                           ImGuiCond_FirstUseEver);
  ImGui::SetNextWindowPos(ImVec2(8, 60.0f * d), ImGuiCond_FirstUseEver);
  if (g_detailFocus) { ImGui::SetNextWindowFocus(); g_detailFocus = false; }
  if (ImGui::Begin("Details", &g_detailShow)) {
    const float footer = ImGui::GetFrameHeightWithSpacing() + 8.0f * d;
    ImGui::BeginChild("##detail-content", ImVec2(-FLT_MIN, std::max(40.0f, ImGui::GetContentRegionAvail().y - footer)), true,
                      ImGuiWindowFlags_HorizontalScrollbar);
    if (g_detail.networkItem) {
      ImGui::TextDisabled("APPLICATION METHOD / CALL SEQUENCE");
      ImGui::TextWrapped("%s", g_detail.direction == "send" ? "Application TO server" : "Server TO application");
      const StackFrame* primary = nullptr;
      size_t appFrames = 0;
      for (const auto& frame : g_detail.stack) {
        if (frame.role == "application" || frame.role == "application-candidate" ||
            frame.role == "application-origin") appFrames++;
        if (frame.primary) primary = &frame;
      }
      if (primary) {
        ImGui::TextDisabled(primary->role == "application-origin" ? "LIKELY LOGICAL SEND ORIGIN" : "LIKELY PRIMARY APPLICATION METHOD");
        const std::string primaryName = primary->c + (primary->m.empty() ? "" : "." + primary->m);
        ImGui::PushStyleColor(ImGuiCol_Text, IM_COL32(255, 210, 100, 255));
        if (ImGui::Selectable(primaryName.c_str())) ui::openClass(primary->c);
        ImGui::PopStyleColor();
        ImGui::TextDisabled("Candidate confidence: %s · classification: %s", primary->confidence.c_str(),
                            stackRoleLabel(primary->role));
        if (!primary->file.empty()) ImGui::TextDisabled("Source: %s%s", primary->file.c_str(),
          primary->line > 0 ? (":" + std::to_string(primary->line)).c_str() : "");
        if (!primary->origin.empty()) ImGui::TextDisabled("DEX origin: %s", primary->origin.c_str());
        if (!primary->signature.empty()) ImGui::TextWrapped("Method signature: %s", primary->signature.c_str());
        if (!primary->source.empty()) ImGui::TextDisabled("Stack metadata source: %s", primary->source.c_str());
        if (!primary->reason.empty()) ImGui::TextWrapped("%s", primary->reason.c_str());
        ImGui::TextDisabled("DEX origin identifies the defining APK/DEX, not whether that class is first-party or a library bundled in the APK.");
        if (primary->role == "application-origin") {
          ImGui::TextWrapped("This logical send origin was captured at executor submission and correlated by exact Runnable identity with the task that later performed TLS I/O.");
        }
      } else {
        const StackFrame* relatedOrigin = nullptr;
        for (const auto& frame : g_detail.stack) if (frame.role == "application-origin") { relatedOrigin = &frame; break; }
        if (relatedOrigin && g_detail.direction == "receive") {
          ImGui::TextDisabled("RELATED ASYNC REQUEST ORIGIN (NOT THE RECEIVE CALLBACK)");
          const std::string originName = relatedOrigin->c + (relatedOrigin->m.empty() ? "" : "." + relatedOrigin->m);
          if (ImGui::Selectable(originName.c_str())) ui::openClass(relatedOrigin->c);
          ImGui::TextWrapped("This app-Dex method submitted the executor task associated with the network exchange. It is not claimed to be the method that consumed the received payload.");
        } else {
          ImGui::TextWrapped("No reliable application-Dex method candidate was found at this TLS boundary. The stack may be asynchronous, native-only, obfuscated, or the Java origin may be unavailable.");
        }
      }
      if (appFrames > 0) {
        ImGui::Separator();
        ImGui::TextDisabled("APPLICATION CALL SEQUENCE / DEX CANDIDATES (%zu frame(s))", appFrames);
        drawStack(g_detail.stack, true);
      }
      if (!g_detail.stack.empty() && ImGui::CollapsingHeader("Full observed stack (TLS, framework and dependencies)")) {
        ImGui::TextDisabled("Frames are ordered from the TLS boundary toward callers. APP ASYNC ORIGIN frames were captured at executor submission and correlated to this exact Runnable; ordinary app-Dex frames are from the synchronous TLS stack. Other async mechanisms may still hide an earlier caller.");
        drawStack(g_detail.stack, false);
      } else if (g_detail.stack.empty()) {
        ImGui::TextWrapped("No caller stack was available at this capture boundary. The traffic direction and protocol data are still shown below.");
      }
      ImGui::Separator();
      ImGui::TextDisabled("DECODED NETWORK DETAILS");
      ImGui::TextWrapped("%s", g_detail.text.c_str());
      if (!g_detail.preview.empty()) { ImGui::Separator(); ImGui::TextUnformatted(g_detail.preview.c_str()); }
    } else {
      ImGui::TextWrapped("%s", g_detail.text.c_str());
      if (!g_detail.preview.empty()) { ImGui::Separator(); ImGui::TextUnformatted(g_detail.preview.c_str()); }
      if (!g_detail.stack.empty()) {
        ImGui::Separator();
        ImGui::TextDisabled("caller stack (Java frames are clickable; native frames are informational)");
        drawStack(g_detail.stack);
      }
    }
    ImGui::EndChild();
    if (ImGui::Button("Copy text")) copyText(detailCopyText(g_detail));
    ImGui::SameLine();
    if (ImGui::Button("Close")) g_detailShow = false;
  }
  ImGui::End();
}

void drawToasts(ImGuiIO& io) {
  const float d = g_density.load();
  float y = io.DisplaySize.y - 12.0f * d;
  int slot = 0;
  for (auto it = G.toasts.begin(); it != G.toasts.end();) {
    it->second -= io.DeltaTime;
    if (it->second <= 0) { it = G.toasts.erase(it); continue; }
    ImGui::SetNextWindowPos(ImVec2(8.0f * d, y), ImGuiCond_Always, ImVec2(0, 1));
    ImGui::Begin(("##toast" + std::to_string(slot++)).c_str(), nullptr,
                 ImGuiWindowFlags_NoDecoration | ImGuiWindowFlags_AlwaysAutoResize | ImGuiWindowFlags_NoInputs |
                     ImGuiWindowFlags_NoNav | ImGuiWindowFlags_NoSavedSettings | ImGuiWindowFlags_NoFocusOnAppearing);
    ImGui::TextUnformatted(it->first.c_str());
    y -= ImGui::GetWindowHeight() + 4.0f * d;
    ImGui::End();
    ++it;
  }
}

}  // namespace

namespace ui {
void draw() {
  std::lock_guard<std::mutex> lk(G.mtx);
  applyTheme();
  flushOpen();
  ImGuiIO& io = ImGui::GetIO();
  io.FontGlobalScale = std::clamp(G.cfg.fontScale, 0.6f, 2.5f);
  g_menuOpen.store(G.menuOpen);
  drawToggle(io);
  if (G.menuOpen) drawMenu(io);
  drawDetail(io);
  drawToasts(io);
}
}  // namespace ui
