#pragma once
#include <jni.h>
#include <android/native_window.h>
extern "C" ANativeWindow* ANativeWindow_fromSurface(JNIEnv* env, jobject surface);
