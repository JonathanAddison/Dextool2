#!/usr/bin/env python3
"""Inject Dextool into a standalone APK.

Decompiles the APK with apktool, finds its launcher activity, adds
System.loadLibrary("dextool") to the top of that activity's onCreate (by editing
the smali directly - no recompilation of the rest of the app is needed),
copies the build's libtool.so into lib/<abi>/libdextool.so, rebuilds, aligns,
signs and verifies the APK.

Requires on PATH: apktool, zipalign, apksigner, keytool (all ship with the
Android SDK command-line tools / build-tools; apktool is separate, see
https://apktool.org).

Usage:
    python3 inject.py app.apk --libs ./libs --out patched.apk

`--libs` must contain arm64-v8a/libtool.so and/or armeabi-v7a/libtool.so (or the CI artifact
names libtool-arm64-v8a.so / libtool-armeabi-v7a.so). The APK receives them as libdextool.so.
If the app already ships native libraries only matching ABIs are added. Use --device-abi
armeabi-v7a for a 32-bit ARM device, or arm64-v8a for a 64-bit ARM device.

The output is re-signed with the supplied keystore. It cannot update an already-installed copy
signed by the original publisher unless you possess and use that original signing key.
"""
import argparse
import glob
import os
import re
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET

ANDROID_NS = "http://schemas.android.com/apk/res/android"
ANDROID_NAME = "{%s}name" % ANDROID_NS
ANDROID_TARGET = "{%s}targetActivity" % ANDROID_NS
ANDROID_SHARED_USER_ID = "{%s}sharedUserId" % ANDROID_NS
ANDROID_MIN_SDK = "{%s}minSdkVersion" % ANDROID_NS
ANDROID_MAX_SDK = "{%s}maxSdkVersion" % ANDROID_NS
ANDROID_IS_SPLIT_REQUIRED = "{%s}isSplitRequired" % ANDROID_NS
APK_LIB_NAME = "libdextool.so"   # avoid colliding with an app's own, generic libtool.so

REQUIRED_TOOLS = ("apktool", "zipalign", "apksigner", "keytool")


def fail(msg):
    sys.exit("error: " + msg)


def run(cmd):
    try:
        subprocess.run(cmd, check=True)
    except FileNotFoundError:
        fail("'%s' not found on PATH (needed: %s)" % (cmd[0], ", ".join(REQUIRED_TOOLS)))
    except subprocess.CalledProcessError as e:
        fail("%s exited with status %d" % (cmd[0], e.returncode))


def check_tools():
    missing = [t for t in REQUIRED_TOOLS if shutil.which(t) is None]
    if missing:
        fail("missing required tool(s) on PATH: " + ", ".join(missing))


def qualify(name, pkg):
    """Resolve a manifest component name ('.Foo', 'pkg.Foo') to a fully-qualified class name."""
    if name.startswith("."):
        return pkg + name
    return name


def find_launcher_activity(manifest_path):
    """Parse AndroidManifest.xml (as apktool decodes it) and return (package, activity) for
    the activity whose intent-filter advertises android.intent.action.MAIN plus
    android.intent.category.LAUNCHER. Falls back to the first <activity> in the manifest
    (with a warning) if no such activity is found - some manifests declare the launcher
    intent-filter on an alias or in a way this script does not special-case."""
    tree = ET.parse(manifest_path)
    root = tree.getroot()
    pkg = root.get("package")
    if not pkg:
        fail("AndroidManifest.xml has no package attribute")

    app = root.find("application")
    if app is None:
        fail("AndroidManifest.xml has no <application> element")

    activities = app.findall("activity") + app.findall("activity-alias")
    launcher = None
    for act in activities:
        # an <activity-alias> is only a second name: the real class is its targetActivity
        name = act.get(ANDROID_TARGET) or act.get(ANDROID_NAME)
        if not name:
            continue
        for filt in act.findall("intent-filter"):
            actions = {a.get(ANDROID_NAME) for a in filt.findall("action")}
            cats = {c.get(ANDROID_NAME) for c in filt.findall("category")}
            if "android.intent.action.MAIN" in actions and "android.intent.category.LAUNCHER" in cats:
                launcher = name
                break
        if launcher:
            break

    if launcher is None:
        names = [act.get(ANDROID_TARGET) or act.get(ANDROID_NAME) for act in activities
                 if act.get(ANDROID_TARGET) or act.get(ANDROID_NAME)]
        if not names:
            fail("no <activity> found in AndroidManifest.xml")
        print("warning: no activity with a MAIN/LAUNCHER intent-filter found; "
              "patching the first declared activity instead: " + names[0], file=sys.stderr)
        launcher = names[0]

    return pkg, qualify(launcher, pkg)


def validate_install_constraints(manifest_path, device_api=None):
    """Return minSdkVersion and reject APK shapes that cannot be safely repacked alone."""
    root = ET.parse(manifest_path).getroot()
    split_name = root.get("split")
    if split_name:
        fail("input is a split APK (split=%s); provide a standalone/universal APK or the complete split set" % split_name)
    app = root.find("application")
    split_required = app.get(ANDROID_IS_SPLIT_REQUIRED, "false").lower() if app is not None else "false"
    if split_required == "true":
        fail("base APK declares android:isSplitRequired=true; provide a universal APK or the complete split set")
    shared_user = root.get(ANDROID_SHARED_USER_ID)
    if shared_user:
        fail("manifest declares android:sharedUserId=%s; re-signing with a different certificate is incompatible" % shared_user)
    uses = root.find("uses-sdk")
    raw_min = uses.get(ANDROID_MIN_SDK, "1") if uses is not None else "1"
    try:
        min_sdk = int(raw_min)
    except (TypeError, ValueError):
        fail("unsupported non-numeric minSdkVersion %r; resolve the SDK codename before repacking" % raw_min)
    if min_sdk < 1:
        fail("invalid minSdkVersion: %s" % min_sdk)
    if device_api is not None and min_sdk > device_api:
        fail("APK requires Android API %d but target device is API %d" % (min_sdk, device_api))
    raw_max = uses.get(ANDROID_MAX_SDK) if uses is not None else None
    if device_api is not None and raw_max is not None:
        try:
            max_sdk = int(raw_max)
        except (TypeError, ValueError):
            fail("unsupported non-numeric maxSdkVersion %r" % raw_max)
        if device_api > max_sdk:
            fail("APK maxSdkVersion is %d but target device is API %d" % (max_sdk, device_api))
    return min_sdk


def smali_path_for(decoded_dir, class_name):
    rel = class_name.replace(".", os.sep) + ".smali"
    # Multidex output splits classes across smali/, smali_classes2/, smali_classes3/, ...
    candidates = glob.glob(os.path.join(decoded_dir, "smali*", rel))
    if not candidates:
        fail("could not find smali for %s under %s/smali*/ "
             "(is this really the launcher activity's class?)" % (class_name, decoded_dir))
    return candidates[0]


LOAD_LIB = ('    const-string v0, "dextool"\n'
            '    invoke-static {v0}, Ljava/lang/System;->loadLibrary(Ljava/lang/String;)V\n')

ONCREATE_RE = re.compile(r'^\.method[^\n]*\sonCreate\(Landroid/os/Bundle;\)V[^\n]*\n(.*?)^\.end method', re.S | re.M)
REGISTERS_RE = re.compile(r'^[ \t]*\.(locals|registers)[ \t]+(\d+)[ \t]*$', re.M)


def _inject_into_body(body):
    """body = everything between '.method ... onCreate' and '.end method'. Returns the new body."""
    m = REGISTERS_RE.search(body)
    if m is None:
        fail("onCreate has no .locals/.registers directive (abstract or native?)")
    kind, n = m.group(1), int(m.group(2))
    # We need one free register (v0) at method entry. onCreate(Bundle) has two parameter
    # registers (this, savedInstanceState); with ".registers" they are counted in n.
    if kind == "locals":
        new_n = max(n, 1)
    else:
        new_n = n + 1 if n - 2 < 1 else n
    directive = "    .%s %d" % (kind, new_n)

    lines = body[m.end():].split("\n")
    # Instructions must not land before the method's directives (.param / .annotation blocks):
    # insert in front of the first real line (.prologue, .line, label or instruction).
    depth, at = 0, 0
    for i, line in enumerate(lines):
        t = line.strip()
        if t.startswith(".annotation"):
            depth += 1
        elif t.startswith(".end annotation"):
            depth -= 1
        elif depth > 0 or t == "" or t.startswith("#") or t.startswith(".param") or t.startswith(".end param"):
            pass
        else:
            at = i
            break
    else:
        at = max(len(lines) - 1, 0)          # keep the newline before ".end method" intact
    lines.insert(at, LOAD_LIB.rstrip("\n"))
    return body[:m.start()] + directive + "\n".join(lines)


def inject_load_library(smali_file):
    src = open(smali_file, encoding="utf-8").read()
    m = ONCREATE_RE.search(src)
    if m:
        src = src[:m.start(1)] + _inject_into_body(m.group(1)) + src[m.end(1):]
    else:
        # No onCreate override in this class: add one. It must call the REAL superclass (for an
        # AppCompatActivity launcher, skipping AppCompatActivity.onCreate would break the app).
        sm = re.search(r'^\.super\s+(L[^;\s]+;)', src, re.M)
        parent = sm.group(1) if sm else "Landroid/app/Activity;"
        src += ("\n.method protected onCreate(Landroid/os/Bundle;)V\n"
                "    .locals 1\n" + LOAD_LIB +
                "    invoke-super {p0, p1}, %s->onCreate(Landroid/os/Bundle;)V\n"
                "    return-void\n.end method\n" % parent)
    open(smali_file, "w", encoding="utf-8").write(src)


ABIS = ("arm64-v8a", "armeabi-v7a")


def find_lib(libs_dir, abi):
    """<libs>/<abi>/libtool.so, or the flat name the CI artifact uses: <libs>/libtool-<abi>.so"""
    for cand in (os.path.join(libs_dir, abi, "libtool.so"), os.path.join(libs_dir, "libtool-%s.so" % abi)):
        if os.path.isfile(cand):
            return cand
    return None


def copy_libs(libs_dir, decoded_dir, required_abi=None):
    available = [(abi, find_lib(libs_dir, abi)) for abi in ABIS if find_lib(libs_dir, abi)]
    if not available:
        fail("no libtool.so for %s found in %s (expected <abi>/libtool.so or libtool-<abi>.so)"
             % (" / ".join(ABIS), libs_dir))
    if required_abi and required_abi not in dict(available):
        fail("no libtool binary for requested device ABI %s" % required_abi)
    lib_root = os.path.join(decoded_dir, "lib")
    shipped = {x for x in os.listdir(lib_root) if os.path.isdir(os.path.join(lib_root, x))} if os.path.isdir(lib_root) else set()
    if required_abi and shipped and required_abi not in shipped:
        fail("APK contains native libraries only for %s; it cannot run on requested ABI %s"
             % (", ".join(sorted(shipped)), required_abi))
    if shipped:
        # Adding an ABI folder the app does not have makes Android pick it on matching devices and
        # then the app's own native libraries are missing there.
        usable = [(a, p) for a, p in available if a in shipped]
        for a, _ in available:
            if a not in shipped:
                print("warning: not adding %s (the app ships native libraries only for: %s)"
                      % (a, ", ".join(sorted(shipped))), file=sys.stderr)
        if not usable:
            fail("the app ships native libraries only for %s; no matching libtool.so was provided"
                 % ", ".join(sorted(shipped)))
        available = usable
    for abi, so in available:
        dst_dir = os.path.join(lib_root, abi)
        os.makedirs(dst_dir, exist_ok=True)
        destination = os.path.join(dst_dir, APK_LIB_NAME)
        if os.path.exists(destination):
            fail("target APK already contains %s for %s; refusing to overwrite an app-owned or previously injected library"
                 % (APK_LIB_NAME, abi))
        shutil.copy(so, destination)
    return [abi for abi, _ in available]


def force_extract_native_libs(manifest_path):
    """Force PackageManager extraction so apktool may safely compress injected .so files.

    AGP versions differ in the default for an omitted extractNativeLibs attribute. Writing
    true explicitly avoids relying on the original build system's implicit default.
    """
    text = open(manifest_path, encoding="utf-8").read()
    attr = re.compile(r'android:extractNativeLibs\s*=\s*"(true|false)"', re.I)
    match = attr.search(text)
    if match:
        if match.group(1).lower() == "true":
            return False
        new = text[:match.start(1)] + "true" + text[match.end(1):]
        message = 'manifest: extractNativeLibs "false" -> "true"'
    else:
        new, n = re.subn(r'(<application\b)', r'\1 android:extractNativeLibs="true"', text, count=1)
        if n != 1:
            fail("could not find <application> to set android:extractNativeLibs=true")
        message = 'manifest: added extractNativeLibs="true"'
    open(manifest_path, "w", encoding="utf-8").write(new)
    print(message)
    return True


def clear_test_only(manifest_path):
    """Allow a repackaged debug/test APK to install through the normal package installer."""
    text = open(manifest_path, encoding="utf-8").read()
    attr = re.compile(r'android:testOnly\s*=\s*"(true|false)"', re.I)
    match = attr.search(text)
    if not match or match.group(1).lower() == "false":
        return False
    new = text[:match.start(1)] + "false" + text[match.end(1):]
    open(manifest_path, "w", encoding="utf-8").write(new)
    print('manifest: testOnly "true" -> "false"')
    return True


def ensure_keystore(ks_path, ks_pass):
    if os.path.exists(ks_path):
        return
    os.makedirs(os.path.dirname(ks_path) or ".", exist_ok=True)
    run(["keytool", "-genkeypair", "-keystore", ks_path, "-alias", "k", "-keyalg", "RSA",
         "-keysize", "2048", "-validity", "10000", "-storepass", ks_pass,
         "-keypass", ks_pass, "-dname", "CN=tool"])


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("apk", help="APK to patch")
    ap.add_argument("--libs", required=True, help="directory containing <abi>/libtool.so")
    ap.add_argument("--out", default="patched.apk", help="output APK path (default: patched.apk)")
    ap.add_argument("--ks", default=os.path.expanduser("~/.android/debug.keystore"),
                     help="keystore to sign with (generated if missing)")
    ap.add_argument("--ks-pass", default="android", help="keystore/key password")
    ap.add_argument("--device-abi", choices=ABIS, help="validate compatibility for a specific device ABI")
    ap.add_argument("--device-api", type=int, help="Android API level of the target device (e.g. 27 for Android 8.1)")
    ap.add_argument("--keep-work", action="store_true", help="keep the temporary working directory (for debugging)")
    args = ap.parse_args()

    if not os.path.isfile(args.apk):
        fail("no such file: " + args.apk)
    if not os.path.isdir(args.libs):
        fail("no such directory: " + args.libs)
    if os.path.abspath(args.apk) == os.path.abspath(args.out):
        fail("--out must not overwrite the input APK")
    if args.device_api is not None and args.device_api < 1:
        fail("--device-api must be a positive Android API level")
    check_tools()

    work = tempfile.mkdtemp(prefix="toolinject_")
    try:
        decoded = os.path.join(work, "dec")
        run(["apktool", "d", "-f", "-o", decoded, args.apk])

        manifest_path = os.path.join(decoded, "AndroidManifest.xml")
        pkg, activity = find_launcher_activity(manifest_path)
        min_sdk = validate_install_constraints(manifest_path, args.device_api)
        print("package:  " + pkg)
        print("activity: " + activity)
        print("minSdk:   " + str(min_sdk))

        inject_load_library(smali_path_for(decoded, activity))
        force_extract_native_libs(manifest_path)
        clear_test_only(manifest_path)
        abis = copy_libs(args.libs, decoded, args.device_abi)
        print("bundled %s for: " % APK_LIB_NAME + ", ".join(abis))

        built = os.path.join(work, "built.apk")
        run(["apktool", "b", "-f", "-o", built, decoded])

        aligned = os.path.join(work, "aligned.apk")
        run(["zipalign", "-p", "-f", "4", built, aligned])

        ensure_keystore(args.ks, args.ks_pass)
        out_dir = os.path.dirname(os.path.abspath(args.out))
        os.makedirs(out_dir, exist_ok=True)
        run(["apksigner", "sign", "--min-sdk-version", str(min_sdk),
             "--v1-signing-enabled", "true", "--v2-signing-enabled", "true",
             "--v3-signing-enabled", "false", "--ks", args.ks,
             "--ks-pass", "pass:" + args.ks_pass, "--key-pass", "pass:" + args.ks_pass,
             "--out", args.out, aligned])
        # Verify the exact output that will be installed; never hand back an unverified APK.
        run(["zipalign", "-c", "-v", "4", args.out])
        run(["apksigner", "verify", "--verbose", "--print-certs", args.out])
        print("OK -> " + args.out)
        print("NOTE: output is signed with %s. It cannot update the publisher-signed original unless this is the original signing key." % args.ks)
        if args.device_abi:
            print("DEVICE ABI: " + args.device_abi)
        if args.device_api:
            print("DEVICE API: " + str(args.device_api))
    finally:
        if args.keep_work:
            print("working directory kept at: " + work)
        else:
            shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()
