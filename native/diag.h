#pragma once
#include <string>
#include <jni.h>

// Android's JavaVM::AttachCurrentThread takes JNIEnv**, OpenJDK's (host test builds) void**.
#ifdef __ANDROID__
#define DIAG_ENV_PP(p) (p)
#else
#define DIAG_ENV_PP(p) (reinterpret_cast<void**>(p))
#endif

namespace diag {
void init(JavaVM* vm);
JavaVM* vm();
// Registers a small per-thread alternate signal stack, so the crash handler (installed with
// SA_ONSTACK) can still run and write a report when the crash IS a stack overflow on this
// thread. Safe to call more than once per thread. Call this at the top of every thread libtool
// creates itself (diag::init() already does it for the thread that calls it).
void armAltStackForThisThread();
void log(const char* fmt, ...) __attribute__((format(printf, 1, 2)));
void setDir(const std::string& d);              // make sure the (external) output directory exists
std::string dir();                              // internal files/tool directory: always writable
// Copy pending crash reports (and optionally diag.log) to the external dir and, if enabled,
// publish them to Downloads. Returns false if the application context was not available.
bool publishAll(bool includeDiag);
void setPublishEnabled(bool on);
void setCrashHandlerEnabled(bool on);
}  // namespace diag

extern "C" void tool_export_logs();
