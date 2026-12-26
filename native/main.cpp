#include "state.h"
#include "diag.h"
#include <frida-gumjs.h>
#include <jni.h>
#include <agent_js.h>
#include <cctype>
#include <cstdio>
#include <thread>

namespace {

std::atomic<GumScript*> g_script{nullptr};
std::atomic<GMainContext*> g_ctx{nullptr};

// A dex dump name comes from the agent: keep it a plain file name.
std::string sanitizeName(const std::string& n) {
  std::string out;
  for (char c : n) out += (isalnum(static_cast<unsigned char>(c)) || c == '.' || c == '_' || c == '-') ? c : '_';
  if (out.empty() || out[0] == '.') out = "dump_" + out;
  return out.size() > 120 ? out.substr(0, 120) : out;
}

bool writeFile(const std::string& path, gconstpointer p, gsize n) {
  FILE* f = fopen(path.c_str(), "wb");
  if (!f) return false;
  bool ok = fwrite(p, 1, n, f) == n;
  ok = (fclose(f) == 0) && ok;
  return ok;
}

// The agent streams each dex image as a message with a binary attachment.
void saveDex(const json& j, GBytes* data) {
  gsize n = 0;
  gconstpointer p = g_bytes_get_data(data, &n);
  const std::string base = sanitizeName(jx::str(j, "name", "classes.dex"));
  std::string outDir;
  bool publish;
  {
    std::lock_guard<std::mutex> lk(G.mtx);
    outDir = G.cfg.dir;
    publish = G.cfg.publishDownloads;
  }
  if (outDir.empty()) outDir = diag::dir();
  outDir += "/dex";
  diag::setDir(outDir);
  std::string path = outDir + "/" + base;
  if (!writeFile(path, p, n)) {                        // external dir not writable: use the internal one
    outDir = diag::dir() + "/dex";
    diag::setDir(outDir);
    path = outDir + "/" + base;
    if (!writeFile(path, p, n)) {
      diag::log("dex write failed: %s", path.c_str());
      std::lock_guard<std::mutex> lk(G.mtx);
      ui::toast("could not save " + base);
      return;
    }
  }
  diag::log("dex dumped %s (%zu bytes)", path.c_str(), (size_t)n);
  {
    std::lock_guard<std::mutex> lk(G.mtx);
    G.dumped.push_back({path, (long long)n});
    ui::toast("dumped " + base);
  }
  if (publish) bridge::post(json{{"t", "publish"}, {"path", path}, {"name", "libtool_" + base}, {"mime", "application/octet-stream"}});
}

void handleMessage(const gchar* msg, GBytes* data) {
  if (!msg) return;
  json j = json::parse(msg, nullptr, false);
  if (j.is_discarded()) { diag::log("bad json from agent: %.200s", msg); return; }
  if (j.is_object() && j.contains("type") && j["type"].is_string()) {
    const std::string ty = j["type"].get<std::string>();
    if (ty == "send" && j.contains("payload")) {
      json payload = j["payload"];
      j = std::move(payload);
    } else if (ty == "error") {
      diag::log("AGENT ERROR: %.600s", j.dump(-1, ' ', false, json::error_handler_t::replace).c_str());
      return;
    } else if (ty == "log") {
      diag::log("agent log: %.300s", j.dump(-1, ' ', false, json::error_handler_t::replace).c_str());
      return;
    }
  }
  if (!j.is_object()) { diag::log("agent non-object message"); return; }
  const std::string t = jx::str(j, "t");
  if (t.empty()) { diag::log("agent message without t"); return; }
  if (t == "diag") { diag::log("agent: %.280s", jx::str(j, "msg").c_str()); return; }
  if (t == "dex") {
    if (data) saveDex(j, data);
    return;
  }
  ui::route(j);
}

// Runs on the gum thread. A C++ exception must never unwind into GLib/GumJS.
void onMessage(const gchar* msg, GBytes* data, gpointer) {
  try {
    handleMessage(msg, data);
  } catch (const std::exception& e) {
    diag::log("message handler error: %s", e.what());
  } catch (...) {
    diag::log("message handler error");
  }
}

gboolean doPost(gpointer p) {
  GumScript* s = g_script.load();
  if (s) gum_script_post(s, static_cast<const gchar*>(p), nullptr);
  g_free(p);
  return G_SOURCE_REMOVE;
}

void gumThread() {
  diag::armAltStackForThisThread();
  diag::log("gum thread start");
  gum_init_embedded();
  GMainContext* ctx = g_main_context_new();
  g_main_context_push_thread_default(ctx);
  GMainLoop* loop = g_main_loop_new(ctx, FALSE);
  g_ctx.store(ctx);
  GumScriptBackend* be = gum_script_backend_obtain_qjs();
  GError* err = nullptr;
  std::string src(reinterpret_cast<const char*>(agent_js), agent_js_len);
  diag::log("agent source %zu bytes", src.size());
  GumScript* script = gum_script_backend_create_sync(be, "tool", src.c_str(), nullptr, nullptr, &err);
  if (err != nullptr || script == nullptr) {
    diag::log("script create ERROR: %s", err ? err->message : "unknown");
    if (err) g_error_free(err);
    return;
  }
  gum_script_set_message_handler(script, onMessage, nullptr, nullptr);
  g_script.store(script);
  gum_script_load_sync(script, nullptr);
  diag::log("script loaded");
  g_main_loop_run(loop);
}

}  // namespace

namespace bridge {
// Any thread: hands a command to the agent on the gum thread.
void post(const json& j) {
  GMainContext* c = g_ctx.load();
  if (!c || !g_script.load()) return;
  json m = j;
  m["type"] = "cmd";
  // invalid UTF-8 (e.g. pasted into a text field) is replaced instead of throwing
  g_main_context_invoke(c, doPost, g_strdup(m.dump(-1, ' ', false, json::error_handler_t::replace).c_str()));
}
}  // namespace bridge

extern "C" JNIEXPORT jint JNI_OnLoad(JavaVM* vm, void*) {
  diag::init(vm);
  diag::log("JNI_OnLoad");
  std::thread(gumThread).detach();
  return JNI_VERSION_1_6;
}
