#pragma once
typedef void* EGLDisplay; typedef void* EGLSurface; typedef void* EGLContext; typedef void* EGLConfig;
typedef int EGLint; typedef unsigned int EGLBoolean; typedef void* EGLNativeWindowType; typedef unsigned int EGLenum;
#define EGL_DEFAULT_DISPLAY ((void*)0)
#define EGL_NO_CONTEXT ((EGLContext)0)
#define EGL_NO_SURFACE ((EGLSurface)0)
#define EGL_NO_DISPLAY ((EGLDisplay)0)
#define EGL_NONE 0x3038
#define EGL_SURFACE_TYPE 0x3033
#define EGL_WINDOW_BIT 0x0004
#define EGL_RENDERABLE_TYPE 0x3040
#define EGL_OPENGL_ES3_BIT 0x0040
#define EGL_RED_SIZE 0x3024
#define EGL_GREEN_SIZE 0x3023
#define EGL_BLUE_SIZE 0x3022
#define EGL_ALPHA_SIZE 0x3021
#define EGL_CONTEXT_CLIENT_VERSION 0x3098
#define EGL_OPENGL_ES_API 0x30A0
#define EGL_SUCCESS 0x3000
#define EGL_BAD_SURFACE 0x300D
#define EGL_BAD_NATIVE_WINDOW 0x300B
#define EGL_CONTEXT_LOST 0x300E
#define EGL_TRUE 1
#define EGL_FALSE 0
extern "C" {
EGLDisplay eglGetDisplay(void*); EGLBoolean eglInitialize(EGLDisplay,EGLint*,EGLint*);
EGLBoolean eglChooseConfig(EGLDisplay,const EGLint*,EGLConfig*,EGLint,EGLint*);
EGLSurface eglCreateWindowSurface(EGLDisplay,EGLConfig,EGLNativeWindowType,const EGLint*);
EGLBoolean eglBindAPI(EGLenum); EGLContext eglCreateContext(EGLDisplay,EGLConfig,EGLContext,const EGLint*);
EGLBoolean eglMakeCurrent(EGLDisplay,EGLSurface,EGLSurface,EGLContext); EGLBoolean eglSwapInterval(EGLDisplay,EGLint);
EGLBoolean eglSwapBuffers(EGLDisplay,EGLSurface); EGLint eglGetError(void);
EGLBoolean eglDestroySurface(EGLDisplay,EGLSurface); EGLBoolean eglDestroyContext(EGLDisplay,EGLContext); EGLBoolean eglTerminate(EGLDisplay);
}
