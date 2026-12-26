#pragma once
struct ANativeWindow;
extern "C" void ANativeWindow_release(ANativeWindow*);
extern "C" void ANativeWindow_acquire(ANativeWindow*);
