"""Unit tests for tools/inject.py's pure-logic helpers (no apktool/zipalign/apksigner needed).
Run: python3 tests/tools/test_inject.py
"""
import importlib.util
import os
import sys
import tempfile
import textwrap

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
spec = importlib.util.spec_from_file_location("inject", os.path.join(ROOT, "tools", "inject.py"))
inject = importlib.util.module_from_spec(spec)
spec.loader.exec_module(inject)

failed = 0
checks = 0


def check(name, cond):
    global failed, checks
    checks += 1
    status = "PASS" if cond else "FAIL"
    if not cond:
        failed += 1
    print(status + "  " + name)


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    open(path, "w", encoding="utf-8").write(textwrap.dedent(text))


MANIFEST_NORMAL = """\
    <?xml version="1.0" encoding="utf-8"?>
    <manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.app">
      <application android:label="App">
        <activity android:name=".OtherActivity" android:exported="false"/>
        <activity android:name=".MainActivity" android:exported="true">
          <intent-filter>
            <action android:name="android.intent.action.MAIN"/>
            <category android:name="android.intent.category.LAUNCHER"/>
          </intent-filter>
        </activity>
      </application>
    </manifest>
"""

MANIFEST_FQN = """\
    <?xml version="1.0" encoding="utf-8"?>
    <manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.app">
      <application>
        <activity android:name="com.example.app.sub.LauncherActivity">
          <intent-filter>
            <category android:name="android.intent.category.LAUNCHER"/>
            <action android:name="android.intent.action.MAIN"/>
          </intent-filter>
        </activity>
      </application>
    </manifest>
"""

MANIFEST_NO_LAUNCHER = """\
    <?xml version="1.0" encoding="utf-8"?>
    <manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.app">
      <application>
        <activity android:name=".ViewerActivity">
          <intent-filter>
            <action android:name="android.intent.action.VIEW"/>
          </intent-filter>
        </activity>
        <activity android:name=".SettingsActivity"/>
      </application>
    </manifest>
"""

MANIFEST_NO_ACTIVITY = """\
    <?xml version="1.0" encoding="utf-8"?>
    <manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.app">
      <application/>
    </manifest>
"""

with tempfile.TemporaryDirectory() as td:
    # ---- find_launcher_activity: relative name, attribute order shouldn't matter, and the
    # non-launcher activity (OtherActivity, no intent-filter at all) must not be picked.
    p = os.path.join(td, "m1.xml")
    write(p, MANIFEST_NORMAL)
    pkg, act = inject.find_launcher_activity(p)
    check("relative launcher name resolved", (pkg, act) == ("com.example.app", "com.example.app.MainActivity"))

    # ---- fully-qualified name + category-before-action order in the intent-filter
    p = os.path.join(td, "m2.xml")
    write(p, MANIFEST_FQN)
    pkg, act = inject.find_launcher_activity(p)
    check("fully-qualified name kept as-is", act == "com.example.app.sub.LauncherActivity")

    # ---- no MAIN/LAUNCHER activity anywhere: falls back to the first activity, with a warning
    p = os.path.join(td, "m3.xml")
    write(p, MANIFEST_NO_LAUNCHER)
    import io
    import contextlib
    buf = io.StringIO()
    with contextlib.redirect_stderr(buf):
        pkg, act = inject.find_launcher_activity(p)
    check("fallback picks the first activity", act == "com.example.app.ViewerActivity")
    check("fallback prints a warning", "warning" in buf.getvalue())

    # ---- no activity at all: a clean fatal error, not a traceback
    p = os.path.join(td, "m4.xml")
    write(p, MANIFEST_NO_ACTIVITY)
    try:
        inject.find_launcher_activity(p)
        check("no-activity manifest raises", False)
    except SystemExit:
        check("no-activity manifest raises", True)

    # ---- launcher declared on an <activity-alias>: the real class is the targetActivity
    p = os.path.join(td, "m5.xml")
    write(p, """\
        <?xml version="1.0" encoding="utf-8"?>
        <manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.app">
          <application>
            <activity android:name=".RealActivity"/>
            <activity-alias android:name=".Launcher" android:targetActivity=".RealActivity">
              <intent-filter>
                <action android:name="android.intent.action.MAIN"/>
                <category android:name="android.intent.category.LAUNCHER"/>
              </intent-filter>
            </activity-alias>
          </application>
        </manifest>
    """)
    check("alias launcher resolves to targetActivity", inject.find_launcher_activity(p)[1] == "com.example.app.RealActivity")

    # ---- manifest install constraints: split APKs and sharedUserId packages cannot be
    # safely rebuilt/re-signed as an independent APK.
    p = os.path.join(td, "split.xml")
    write(p, """\
        <manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.app" split="config.arm64_v8a">
          <uses-sdk android:minSdkVersion="26"/><application/>
        </manifest>
    """)
    try:
        inject.validate_install_constraints(p)
        check("split APK is rejected", False)
    except SystemExit:
        check("split APK is rejected", True)

    p = os.path.join(td, "split_required.xml")
    write(p, """\
        <manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.app">
          <uses-sdk android:minSdkVersion="26"/><application android:isSplitRequired="true"/>
        </manifest>
    """)
    try:
        inject.validate_install_constraints(p)
        check("base APK requiring splits is rejected", False)
    except SystemExit:
        check("base APK requiring splits is rejected", True)

    p = os.path.join(td, "shared.xml")
    write(p, """\
        <manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.app" android:sharedUserId="com.example.shared">
          <uses-sdk android:minSdkVersion="27"/><application/>
        </manifest>
    """)
    try:
        inject.validate_install_constraints(p)
        check("sharedUserId package is rejected", False)
    except SystemExit:
        check("sharedUserId package is rejected", True)

    p = os.path.join(td, "minsdk.xml")
    write(p, """\
        <manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.app">
          <uses-sdk android:minSdkVersion="26"/><application/>
        </manifest>
    """)
    check("minSdkVersion is read for signature compatibility", inject.validate_install_constraints(p) == 26)
    check("minSdkVersion passes matching API 27 device", inject.validate_install_constraints(p, 27) == 26)
    try:
        inject.validate_install_constraints(p, 25)
        check("minimum SDK above device API is rejected", False)
    except SystemExit:
        check("minimum SDK above device API is rejected", True)

    # ---- qualify()
    check("qualify: leading dot", inject.qualify(".Foo", "com.x") == "com.x.Foo")
    check("qualify: already qualified", inject.qualify("com.other.Foo", "com.x") == "com.other.Foo")

    # ---- inject_load_library: existing onCreate with locals >= 1
    smali = os.path.join(td, "normal.smali")
    write(smali, """\
        .method public onCreate(Landroid/os/Bundle;)V
            .locals 2
            invoke-super {p0, p1}, Landroid/app/Activity;->onCreate(Landroid/os/Bundle;)V
            return-void
        .end method
    """)
    inject.inject_load_library(smali)
    body = open(smali).read()
    check("loadLibrary inserted right after .locals", body.index(".locals 2") < body.index("loadLibrary") < body.index("invoke-super"))
    check("locals count unchanged when already >= 1", ".locals 2" in body and ".locals 1" not in body)

    # ---- inject_load_library: existing onCreate with .locals 0 (must be bumped to 1)
    smali0 = os.path.join(td, "zero.smali")
    write(smali0, """\
        .method protected onCreate(Landroid/os/Bundle;)V
            .locals 0
            return-void
        .end method
    """)
    inject.inject_load_library(smali0)
    body0 = open(smali0).read()
    check("locals 0 bumped to 1", ".locals 1" in body0 and ".locals 0" not in body0)
    check("loadLibrary present after bump", "loadLibrary" in body0)
    check("uses collision-resistant library name", 'const-string v0, "dextool"' in body0)

    # ---- inject_load_library: class has no onCreate at all (method must be synthesized)
    smaliNo = os.path.join(td, "none.smali")
    write(smaliNo, """\
        .class public Lcom/example/app/MainActivity;
        .super Landroid/app/Activity;
    """)
    inject.inject_load_library(smaliNo)
    bodyNo = open(smaliNo).read()
    check("synthesized onCreate calls super", "invoke-super" in bodyNo and "onCreate(Landroid/os/Bundle;)V" in bodyNo)
    check("synthesized onCreate loads the library", "loadLibrary" in bodyNo)

    # ---- smali_path_for: multidex (smali_classes2) must be found via the smali* glob
    os.makedirs(os.path.join(td, "mdex", "smali_classes2", "com", "example", "app"), exist_ok=True)
    target = os.path.join(td, "mdex", "smali_classes2", "com", "example", "app", "MainActivity.smali")
    open(target, "w").write(".class public Lcom/example/app/MainActivity;\n")
    found = inject.smali_path_for(os.path.join(td, "mdex"), "com.example.app.MainActivity")
    check("multidex smali_classes2 found", found == target)

    # ---- smali_path_for: missing class is a clean fatal error
    try:
        inject.smali_path_for(os.path.join(td, "mdex"), "com.example.app.NoSuchActivity")
        check("missing smali raises", False)
    except SystemExit:
        check("missing smali raises", True)

    # ---- .registers form (no .locals): only the onCreate method may change, not the next one
    smaliR = os.path.join(td, "registers.smali")
    write(smaliR, """\
        .method protected onCreate(Landroid/os/Bundle;)V
            .registers 2
            return-void
        .end method

        .method private helper()V
            .locals 7
            return-void
        .end method
    """)
    inject.inject_load_library(smaliR)
    bodyR = open(smaliR).read()
    check(".registers 2 (no free register) grows to 3", ".registers 3" in bodyR and ".registers 2" not in bodyR)
    check("the neighbouring method is untouched", ".locals 7" in bodyR and bodyR.count("loadLibrary") == 1)
    check("injection happens inside onCreate", bodyR.index("loadLibrary") < bodyR.index(".method private helper"))

    smaliR5 = os.path.join(td, "registers5.smali")
    write(smaliR5, """\
        .method protected onCreate(Landroid/os/Bundle;)V
            .registers 5
            return-void
        .end method
    """)
    inject.inject_load_library(smaliR5)
    check(".registers 5 already has locals: unchanged", ".registers 5" in open(smaliR5).read())

    # ---- debug directives: the injected code goes after .param / .annotation, before .prologue
    smaliP = os.path.join(td, "params.smali")
    write(smaliP, """\
        .method protected onCreate(Landroid/os/Bundle;)V
            .locals 1
            .annotation runtime Landroidx/annotation/CallSuper;
            .end annotation
            .param p1, "savedInstanceState"    # Landroid/os/Bundle;

            .prologue
            .line 12
            invoke-super {p0, p1}, Landroid/app/Activity;->onCreate(Landroid/os/Bundle;)V
            return-void
        .end method
    """)
    inject.inject_load_library(smaliP)
    bodyP = open(smaliP).read()
    check("injected after .param/.annotation", bodyP.index(".param p1") < bodyP.index("loadLibrary"))
    check("injected before .prologue", bodyP.index("loadLibrary") < bodyP.index(".prologue"))
    check("annotation block intact", ".end annotation" in bodyP and bodyP.index(".annotation") < bodyP.index(".end annotation") < bodyP.index("loadLibrary"))

    # ---- synthesized onCreate must call the REAL superclass
    smaliA = os.path.join(td, "appcompat.smali")
    write(smaliA, """\
        .class public Lcom/example/app/MainActivity;
        .super Landroidx/appcompat/app/AppCompatActivity;
    """)
    inject.inject_load_library(smaliA)
    check("synthesized onCreate calls AppCompatActivity", "Landroidx/appcompat/app/AppCompatActivity;->onCreate" in open(smaliA).read())

    # ---- extractNativeLibs
    mf = os.path.join(td, "ex.xml")
    write(mf, """\
        <manifest xmlns:android="http://schemas.android.com/apk/res/android" package="a.b">
          <application android:extractNativeLibs="false"/>
        </manifest>
    """)
    check("extractNativeLibs false is flipped", inject.force_extract_native_libs(mf) and 'extractNativeLibs="true"' in open(mf).read())
    check("second run changes nothing", inject.force_extract_native_libs(mf) is False)
    write(mf, """\
        <manifest xmlns:android="http://schemas.android.com/apk/res/android" package="a.b"><application/></manifest>
    """)
    check("missing extractNativeLibs is set explicitly true", inject.force_extract_native_libs(mf) and 'extractNativeLibs="true"' in open(mf).read())
    check("explicit true is idempotent", inject.force_extract_native_libs(mf) is False)

    # ---- testOnly: make debug/test builds installable through the normal package installer
    mf_test = os.path.join(td, "test_only.xml")
    write(mf_test, """\
        <manifest xmlns:android="http://schemas.android.com/apk/res/android" package="a.b">
          <application android:testOnly="true"/>
        </manifest>
    """)
    check("testOnly true is cleared", inject.clear_test_only(mf_test) and 'testOnly="false"' in open(mf_test).read())
    check("testOnly false is idempotent", inject.clear_test_only(mf_test) is False)

    # ---- copy_libs: ABI selection and flat artifact names
    libs = os.path.join(td, "libs")
    os.makedirs(libs)
    open(os.path.join(libs, "libtool-arm64-v8a.so"), "w").write("a64")
    os.makedirs(os.path.join(libs, "armeabi-v7a"))
    open(os.path.join(libs, "armeabi-v7a", "libtool.so"), "w").write("a32")

    # ---- copy_libs: never overwrite a target app's pre-existing library with our name
    dec_collision = os.path.join(td, "dec_collision")
    os.makedirs(os.path.join(dec_collision, "lib", "armeabi-v7a"), exist_ok=True)
    open(os.path.join(dec_collision, "lib", "armeabi-v7a", "libdextool.so"), "w").write("app-owned")
    try:
        inject.copy_libs(libs, dec_collision, "armeabi-v7a")
        check("existing libdextool.so collision is rejected", False)
    except SystemExit:
        check("existing libdextool.so collision is rejected", True)

    dec_none = os.path.join(td, "dec_none")                       # app without native libs: add everything
    os.makedirs(dec_none)
    check("no app libs: both ABIs added", sorted(inject.copy_libs(libs, dec_none)) == ["arm64-v8a", "armeabi-v7a"])
    check("flat artifact is packaged under unique libdextool.so", open(os.path.join(dec_none, "lib", "arm64-v8a", "libdextool.so")).read() == "a64")
    dec_armv7 = os.path.join(td, "dec_armv7")
    os.makedirs(dec_armv7)
    check("32-bit device ABI validation keeps ARMv7 in universal output", sorted(inject.copy_libs(libs, dec_armv7, "armeabi-v7a")) == ["arm64-v8a", "armeabi-v7a"])

    dec_a64 = os.path.join(td, "dec_a64")                         # app ships arm64 only: do not add armeabi-v7a
    os.makedirs(os.path.join(dec_a64, "lib", "arm64-v8a"))
    buf = io.StringIO()
    with contextlib.redirect_stderr(buf):
        added = inject.copy_libs(libs, dec_a64)
    check("only the ABI the app ships is added", added == ["arm64-v8a"])
    check("skipped ABI is reported", "armeabi-v7a" in buf.getvalue())
    check("no stray ABI folder created", not os.path.exists(os.path.join(dec_a64, "lib", "armeabi-v7a")))
    try:
        inject.copy_libs(libs, dec_a64, "armeabi-v7a")
        check("64-bit-only target rejected for ARMv7 device", False)
    except SystemExit:
        check("64-bit-only target rejected for ARMv7 device", True)

    dec_x86 = os.path.join(td, "dec_x86")                         # app ships x86_64 only: nothing compatible
    os.makedirs(os.path.join(dec_x86, "lib", "x86_64"))
    try:
        inject.copy_libs(libs, dec_x86)
        check("incompatible ABIs raise", False)
    except SystemExit:
        check("incompatible ABIs raise", True)
    try:
        inject.copy_libs(os.path.join(td, "empty_libs"), dec_none)
        check("missing libs raise", False)
    except SystemExit:
        check("missing libs raise", True)

print("\n%d/%d checks passed" % (checks - failed, checks))
sys.exit(1 if failed else 0)
