#include "diag.h"
#include <android/log.h>
#include <atomic>
#include <csignal>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <dirent.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <mutex>
#include <sys/stat.h>
#include <sys/system_properties.h>
#include <thread>
#include <ucontext.h>
#include <unistd.h>
#include <unwind.h>
#include <vector>

extern std::atomic<unsigned long long> g_frames;   // renderer.cpp
extern std::atomic<bool> g_renderRunning;          // renderer.cpp

#define TAG "libtool"
namespace {

constexpr int kRingLines = 64;
constexpr int kRingWidth = 384;
constexpr long kMaxLogBytes = 1024 * 1024;           // diag.log is rotated above this
constexpr long kMaxPublishBytes = 16L * 1024 * 1024;

JavaVM* g_vm = nullptr;
char g_dir[512] = {0}, g_pkg[256] = {0};
int g_fd = -1;
char g_ring[kRingLines][kRingWidth];
int g_ringN = 0;
std::mutex g_mtx;
std::atomic<bool> g_publishEnabled{true};
std::atomic<bool> g_crashEnabled{true};
std::atomic<bool> g_started{false};
struct sigaction g_old[64];
std::mutex g_publishMtx;   // publishAll() touches MediaStore/the pending dir; never run two at once

// sigaltstack() is per-thread, not process-wide: SA_ONSTACK only helps a thread that has armed
// one for itself. A thread_local buffer means each thread that calls this gets its own, for as
// long as that thread lives - no cleanup needed, nothing to leak.
void armAltStackImpl() {
  constexpr size_t kAltStackSize = 32 * 1024;   // comfortably above MINSIGSTKSZ/SIGSTKSZ
  thread_local char altStack[kAltStackSize];
  stack_t ss{};
  ss.ss_sp = altStack;
  ss.ss_size = kAltStackSize;
  ss.ss_flags = 0;
  sigaltstack(&ss, nullptr);
}

void mkdirs(const char* p) {
  char t[512];
  strncpy(t, p, sizeof t - 1);
  t[sizeof t - 1] = 0;
  for (char* q = t + 1; *q; q++) {
    if (*q == '/') { *q = 0; mkdir(t, 0771); *q = '/'; }
  }
  mkdir(t, 0771);
}

std::string baseName(const std::string& p) {
  size_t i = p.find_last_of('/');
  return i == std::string::npos ? p : p.substr(i + 1);
}

bool endsWith(const std::string& s, const char* suffix) {
  size_t n = strlen(suffix);
  return s.size() >= n && s.compare(s.size() - n, n, suffix) == 0;
}

// Pending crash reports (not yet published) in the internal directory.
std::vector<std::string> pendingFiles(bool includePublished) {
  std::vector<std::string> files;
  char pend[600];
  snprintf(pend, sizeof pend, "%s/pending", g_dir);
  if (DIR* d = opendir(pend)) {
    while (dirent* e = readdir(d)) {
      std::string nm = e->d_name;
      if (nm.empty() || nm[0] == '.') continue;
      if (!includePublished && endsWith(nm, ".published")) continue;
      files.push_back(std::string(pend) + "/" + nm);
    }
    closedir(d);
  }
  return files;
}

void detect() {
  if (FILE* f = fopen("/proc/self/cmdline", "r")) {
    size_t n = fread(g_pkg, 1, sizeof g_pkg - 1, f);
    fclose(f);
    g_pkg[n] = 0;
    for (char* q = g_pkg; *q; q++) if (*q == ':' || *q == '\n' || *q == ' ') *q = 0;   // "pkg:service" -> "pkg"
  }
  if (!g_pkg[0]) strcpy(g_pkg, "unknown");
  // /data/data is user 0 only; secondary users / work profiles live in /data/user/<id>
  snprintf(g_dir, sizeof g_dir, "/data/user/%d/%s/files/tool", (int)(getuid() / 100000), g_pkg);
  mkdirs(g_dir);
  if (access(g_dir, W_OK) != 0) {
    snprintf(g_dir, sizeof g_dir, "/data/data/%s/files/tool", g_pkg);
    mkdirs(g_dir);
  }
  char pend[600];
  snprintf(pend, sizeof pend, "%s/pending", g_dir);
  mkdirs(pend);
  char lp[600], lp1[640];
  snprintf(lp, sizeof lp, "%s/diag.log", g_dir);
  snprintf(lp1, sizeof lp1, "%s/diag.log.1", g_dir);
  struct stat st;
  if (stat(lp, &st) == 0 && st.st_size > kMaxLogBytes) rename(lp, lp1);
  g_fd = open(lp, O_CREAT | O_APPEND | O_WRONLY, 0660);
}

// --------------------------------------------------------------- crash handler
struct BtState { void** cur; void** end; };

_Unwind_Reason_Code btCb(_Unwind_Context* c, void* p) {
  BtState* s = static_cast<BtState*>(p);
  void* pc = reinterpret_cast<void*>(_Unwind_GetIP(c));
  if (s->cur < s->end) *s->cur++ = pc;
  return _URC_NO_REASON;
}

void writeAll(int fd, const char* b, ssize_t n) {
  while (n > 0) {
    ssize_t w = write(fd, b, n);
    if (w <= 0) return;
    b += w;
    n -= w;
  }
}

void catFile(int fd, const char* path) {
  int in = open(path, O_RDONLY);
  if (in < 0) return;
  char buf[2048];
  ssize_t r;
  while ((r = read(in, buf, sizeof buf)) > 0) writeAll(fd, buf, r);
  close(in);
}

void crashHandler(int sig, siginfo_t* si, void* ucptr) {
  static std::atomic<int> inCrash{0};
  if (g_crashEnabled.load() && inCrash.fetch_add(1) == 0) {
    char path[700];
    snprintf(path, sizeof path, "%s/pending/crash_%ld_%d.txt", g_dir, (long)time(nullptr), sig);
    int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, 0660);
    if (fd >= 0) {
      char b[512];
      int n = snprintf(b, sizeof b, "signal %d addr %p pid %d tid %d pkg %s\n", sig, si->si_addr, getpid(), gettid(), g_pkg);
      writeAll(fd, b, n);
      char fp[PROP_VALUE_MAX] = {0};
      __system_property_get("ro.build.fingerprint", fp);
      n = snprintf(b, sizeof b, "build %s\nsi_code %d\n", fp, si->si_code);
      writeAll(fd, b, n);
      ucontext_t* uc = static_cast<ucontext_t*>(ucptr);
      if (uc) {
#if defined(__aarch64__)
        for (int i = 0; i < 31; i++) {
          n = snprintf(b, sizeof b, "x%d=%016llx\n", i, (unsigned long long)uc->uc_mcontext.regs[i]);
          writeAll(fd, b, n);
        }
        n = snprintf(b, sizeof b, "sp=%016llx pc=%016llx pstate=%016llx\n", (unsigned long long)uc->uc_mcontext.sp,
                     (unsigned long long)uc->uc_mcontext.pc, (unsigned long long)uc->uc_mcontext.pstate);
        writeAll(fd, b, n);
#elif defined(__arm__)
        n = snprintf(b, sizeof b, "pc=%08lx lr=%08lx sp=%08lx cpsr=%08lx\n", (unsigned long)uc->uc_mcontext.arm_pc,
                     (unsigned long)uc->uc_mcontext.arm_lr, (unsigned long)uc->uc_mcontext.arm_sp,
                     (unsigned long)uc->uc_mcontext.arm_cpsr);
        writeAll(fd, b, n);
#endif
      }
      catFile(fd, "/proc/self/status");
      int count = g_ringN < kRingLines ? g_ringN : kRingLines, start = g_ringN - count;
      for (int i = 0; i < count; i++) {
        const char* l = g_ring[(start + i) % kRingLines];
        writeAll(fd, l, (ssize_t)strlen(l));
      }
      void* bt[64];
      BtState s{bt, bt + 64};
      _Unwind_Backtrace(btCb, &s);
      for (void** p = bt; p < s.cur; p++) {
        Dl_info di;
        if (dladdr(*p, &di))
          n = snprintf(b, sizeof b, "%s (%s+0x%lx)\n", di.dli_fname ? di.dli_fname : "?", di.dli_sname ? di.dli_sname : "?",
                       (unsigned long)((char*)*p - (char*)di.dli_saddr));
        else
          n = snprintf(b, sizeof b, "%p\n", *p);
        writeAll(fd, b, n);
      }
      catFile(fd, "/proc/self/maps");
      fsync(fd);
      close(fd);
    }
    __android_log_print(ANDROID_LOG_ERROR, TAG, "crash %d -> %s", sig, path);
  }
  // hand the signal to whoever was installed before us (ART / debuggerd) and re-raise it
  sigaction(sig, &g_old[sig], nullptr);
  raise(sig);
}

void installCrash() {
  struct sigaction sa;
  memset(&sa, 0, sizeof sa);
  sa.sa_sigaction = crashHandler;
  sa.sa_flags = SA_SIGINFO | SA_RESETHAND | SA_ONSTACK;
  sigemptyset(&sa.sa_mask);
  const int sigs[] = {SIGSEGV, SIGABRT, SIGBUS, SIGFPE, SIGILL, SIGSYS};
  for (int s : sigs) sigaction(s, &sa, &g_old[s]);
}

// ------------------------------------------------------------------------ JNI
// Local reference that is released automatically.
struct Ref {
  JNIEnv* e;
  jobject o;
  Ref(JNIEnv* env, jobject obj) : e(env), o(obj) {}
  ~Ref() { if (o) e->DeleteLocalRef(o); }
  Ref(const Ref&) = delete;
  Ref& operator=(const Ref&) = delete;
  operator bool() const { return o != nullptr; }
};

bool clearEx(JNIEnv* env) {
  if (!env->ExceptionCheck()) return false;
  env->ExceptionClear();
  return true;
}

jobject currentContext(JNIEnv* env) {
  Ref at(env, env->FindClass("android/app/ActivityThread"));
  if (!at) { clearEx(env); return nullptr; }
  jmethodID m = env->GetStaticMethodID(static_cast<jclass>(at.o), "currentApplication", "()Landroid/app/Application;");
  if (!m) { clearEx(env); return nullptr; }
  Ref app(env, env->CallStaticObjectMethod(static_cast<jclass>(at.o), m));
  if (clearEx(env) || !app) return nullptr;
  Ref cc(env, env->FindClass("android/content/Context"));
  if (!cc) { clearEx(env); return nullptr; }
  jmethodID gc = env->GetMethodID(static_cast<jclass>(cc.o), "getApplicationContext", "()Landroid/content/Context;");
  if (!gc) { clearEx(env); return nullptr; }
  jobject ctx = env->CallObjectMethod(app.o, gc);
  if (clearEx(env)) return nullptr;
  return ctx;
}

struct Downloads {
  JNIEnv* e = nullptr;
  jobject resolver = nullptr, dUri = nullptr;
  jclass cvCls = nullptr, strCls = nullptr;
  jmethodID cvInit = nullptr, put = nullptr, insert = nullptr, del = nullptr, openOS = nullptr, write = nullptr, close = nullptr;
};

jstring jstr(JNIEnv* env, const char* s) { return env->NewStringUTF(s); }

// Publish one file into Downloads, replacing an earlier export with the same name.
bool publishOne(const Downloads& d, const std::string& path, const std::string& name, const char* mime) {
  JNIEnv* env = d.e;
  FILE* f = fopen(path.c_str(), "rb");
  if (!f) return false;
  fseek(f, 0, SEEK_END);
  long sz = ftell(f);
  fseek(f, 0, SEEK_SET);
  if (sz <= 0 || sz > kMaxPublishBytes) { fclose(f); return false; }
  std::vector<char> buf(sz);
  size_t got = fread(buf.data(), 1, sz, f);
  fclose(f);
  if ((long)got != sz) return false;

  Ref jn(env, jstr(env, name.c_str())), jm(env, jstr(env, mime));
  Ref k1(env, jstr(env, "_display_name")), k2(env, jstr(env, "mime_type"));
  if (!jn || !jm || !k1 || !k2) { clearEx(env); return false; }

  {  // remove the previous export of the same name so Downloads does not fill with "(1)", "(2)" ...
    Ref where(env, jstr(env, "_display_name=?"));
    Ref arr(env, env->NewObjectArray(1, d.strCls, jn.o));
    if (where && arr) env->CallIntMethod(d.resolver, d.del, d.dUri, where.o, arr.o);
    clearEx(env);
  }

  Ref cv(env, env->NewObject(d.cvCls, d.cvInit));
  if (!cv) { clearEx(env); return false; }
  env->CallVoidMethod(cv.o, d.put, k1.o, jn.o);
  env->CallVoidMethod(cv.o, d.put, k2.o, jm.o);
  Ref outUri(env, env->CallObjectMethod(d.resolver, d.insert, d.dUri, cv.o));
  if (clearEx(env) || !outUri) return false;
  Ref os(env, env->CallObjectMethod(d.resolver, d.openOS, outUri.o));
  if (clearEx(env) || !os) return false;
  Ref bytes(env, env->NewByteArray(sz));
  if (!bytes) { clearEx(env); env->CallVoidMethod(os.o, d.close); clearEx(env); return false; }
  env->SetByteArrayRegion(static_cast<jbyteArray>(bytes.o), 0, sz, reinterpret_cast<const jbyte*>(buf.data()));
  env->CallVoidMethod(os.o, d.write, bytes.o, 0, (jint)sz);
  bool failed = clearEx(env);                    // never call JNI with an exception pending
  env->CallVoidMethod(os.o, d.close);
  failed = clearEx(env) || failed;
  return !failed;
}

bool copyFile(const std::string& from, const std::string& to) {
  FILE* in = fopen(from.c_str(), "rb");
  if (!in) return false;
  FILE* out = fopen(to.c_str(), "wb");
  if (!out) { fclose(in); return false; }
  char b[8192];
  size_t r;
  while ((r = fread(b, 1, sizeof b, in)) > 0) fwrite(b, 1, r, out);
  fclose(in);
  fclose(out);
  return true;
}

// Always-accessible copy next to the agent's files (Android/data/<pkg>/files/tool).
void mirrorToExternal(bool includeDiag) {
  std::string dir = std::string("/sdcard/Android/data/") + g_pkg + "/files/tool";
  mkdirs(dir.c_str());
  std::vector<std::string> files = pendingFiles(false);
  if (includeDiag) files.push_back(std::string(g_dir) + "/diag.log");
  for (const auto& p : files) {
    std::string out = dir + "/libtool_" + baseName(p);
    if (copyFile(p, out)) diag::log("mirrored %s", out.c_str());
  }
}

// All JNI work lives here so that every local reference is released before the thread detaches.
bool publishWithEnv(JNIEnv* env, bool includeDiag) {
  jobject ctx = nullptr;
  for (int i = 0; i < 40 && !ctx; i++) {
    ctx = currentContext(env);
    if (!ctx) usleep(250000);
  }
  if (!ctx) {
    diag::log("publish: no application context");
    return false;
  }
  Ref ctxRef(env, ctx);
  mirrorToExternal(includeDiag);

  if (g_publishEnabled.load()) {
    Ref bv(env, env->FindClass("android/os/Build$VERSION"));
    jfieldID sdkId = bv ? env->GetStaticFieldID(static_cast<jclass>(bv.o), "SDK_INT", "I") : nullptr;
    int sdk = sdkId ? env->GetStaticIntField(static_cast<jclass>(bv.o), sdkId) : 0;
    clearEx(env);
    std::vector<std::string> files = pendingFiles(false);
    if (includeDiag) files.push_back(std::string(g_dir) + "/diag.log");

    if (sdk >= 29) {
      Downloads d;
      d.e = env;
      Ref cc(env, env->FindClass("android/content/Context"));
      Ref ms(env, env->FindClass("android/provider/MediaStore$Downloads"));
      Ref cv(env, env->FindClass("android/content/ContentValues"));
      Ref cr(env, env->FindClass("android/content/ContentResolver"));
      Ref osc(env, env->FindClass("java/io/OutputStream"));
      Ref sc(env, env->FindClass("java/lang/String"));
      if (clearEx(env) || !cc || !ms || !cv || !cr || !osc || !sc) {
        diag::log("publish: framework classes missing");
      } else {
        jclass ccc = static_cast<jclass>(cc.o), msc = static_cast<jclass>(ms.o), cvc = static_cast<jclass>(cv.o);
        jclass crc = static_cast<jclass>(cr.o), osk = static_cast<jclass>(osc.o);
        Ref resolver(env, env->CallObjectMethod(ctx, env->GetMethodID(ccc, "getContentResolver", "()Landroid/content/ContentResolver;")));
        jfieldID uf = env->GetStaticFieldID(msc, "EXTERNAL_CONTENT_URI", "Landroid/net/Uri;");
        Ref dUri(env, uf ? env->GetStaticObjectField(msc, uf) : nullptr);
        d.cvCls = cvc;
        d.strCls = static_cast<jclass>(sc.o);
        d.cvInit = env->GetMethodID(cvc, "<init>", "()V");
        d.put = env->GetMethodID(cvc, "put", "(Ljava/lang/String;Ljava/lang/String;)V");
        d.insert = env->GetMethodID(crc, "insert", "(Landroid/net/Uri;Landroid/content/ContentValues;)Landroid/net/Uri;");
        d.del = env->GetMethodID(crc, "delete", "(Landroid/net/Uri;Ljava/lang/String;[Ljava/lang/String;)I");
        d.openOS = env->GetMethodID(crc, "openOutputStream", "(Landroid/net/Uri;)Ljava/io/OutputStream;");
        d.write = env->GetMethodID(osk, "write", "([BII)V");
        d.close = env->GetMethodID(osk, "close", "()V");
        if (clearEx(env) || !resolver || !dUri || !d.cvInit || !d.put || !d.insert || !d.del || !d.openOS || !d.write || !d.close) {
          diag::log("publish: MediaStore API unavailable");
        } else {
          d.resolver = resolver.o;
          d.dUri = dUri.o;
          for (const auto& p : files) {
            std::string base = baseName(p);
            bool ok = publishOne(d, p, "libtool_" + base, "text/plain");
            diag::log("publish %s: %s", base.c_str(), ok ? "ok" : "failed");
            if (ok && base != "diag.log") rename(p.c_str(), (p + ".published").c_str());
          }
        }
      }
    } else {
      for (const auto& p : files) {
        std::string base = baseName(p);
        bool ok = copyFile(p, "/sdcard/Download/libtool_" + base);
        diag::log("publish %s: %s", base.c_str(), ok ? "ok" : "failed");
        if (ok && base != "diag.log") rename(p.c_str(), (p + ".published").c_str());
      }
    }
  }
  return true;
}

bool doPublish(bool includeDiag) {
  JavaVM* vm = g_vm;
  if (!vm) return false;
  std::lock_guard<std::mutex> lk(g_publishMtx);   // the auto-retry thread and "Export logs" can overlap
  JNIEnv* env = nullptr;
  if (vm->AttachCurrentThread(DIAG_ENV_PP(&env), nullptr) != 0 || !env) return false;
  bool ok = publishWithEnv(env, includeDiag);
  vm->DetachCurrentThread();
  return ok;
}

}  // namespace

namespace diag {

std::string dir() { return g_dir; }
JavaVM* vm() { return g_vm; }
void armAltStackForThisThread() { armAltStackImpl(); }
void setDir(const std::string& d) { if (!d.empty()) mkdirs(d.c_str()); }
void setPublishEnabled(bool on) { g_publishEnabled.store(on); }
void setCrashHandlerEnabled(bool on) { g_crashEnabled.store(on); }

void log(const char* fmt, ...) {
  char buf[320];
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(buf, sizeof buf, fmt, ap);
  va_end(ap);
  char line[kRingWidth];
  snprintf(line, sizeof line, "[%ld] %s\n", (long)time(nullptr), buf);
  {
    std::lock_guard<std::mutex> lk(g_mtx);
    strncpy(g_ring[g_ringN % kRingLines], line, kRingWidth - 1);
    g_ring[g_ringN % kRingLines][kRingWidth - 1] = 0;
    g_ringN++;
    if (g_fd >= 0) writeAll(g_fd, line, (ssize_t)strlen(line));
  }
  __android_log_print(ANDROID_LOG_INFO, TAG, "%s", buf);
}

bool publishAll(bool includeDiag) { return doPublish(includeDiag); }

void init(JavaVM* vm) {
  if (g_started.exchange(true)) return;
  g_vm = vm;
  armAltStackImpl();          // covers whichever thread loaded the library (normally the app's main thread)
  detect();
  installCrash();
  log("diag init dir=%s pkg=%s uid=%d", g_dir, g_pkg, (int)getuid());
  // startup export: crash reports of the previous run + diag.log (helps when the overlay never shows)
  std::thread([] {
    armAltStackImpl();
    usleep(1500000);
    for (int i = 0; i < 4; i++) {
      if (publishAll(true)) return;
      usleep(5000000);
    }
  }).detach();
  // watchdog: a render loop that stops advancing is the most common "frozen overlay" symptom
  std::thread([] {
    armAltStackImpl();
    unsigned long long last = 0;
    int stuck = 0;
    for (;;) {
      usleep(2000000);
      unsigned long long f = g_frames.load();
      if (g_renderRunning.load() && f == last) {
        if (++stuck == 3) log("WATCHDOG render stall frames=%llu", f);
      } else {
        stuck = 0;
      }
      last = f;
    }
  }).detach();
}

}  // namespace diag

extern "C" void tool_export_logs() {
  std::thread([] { diag::armAltStackForThisThread(); diag::publishAll(true); }).detach();
}
