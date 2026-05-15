#!/usr/bin/env bash
#
# Regenerate the React Native bindings for the mopro Rust workspace and
# wire them back into the Expo app. Run this every time you change Rust
# source under libs/mopro/{plonky3-adapter, binius-adapter, mopro-bindings}.
#
# Stages:
#   1. mopro build --platforms react-native (release)
#      → cross-compiles the iOS architectures, builds the xcframework,
#        regenerates the JSI shim, writes everything to libs/mopro/
#        mopro-bindings/MoproReactNativeBindings/. Wipes any prior
#        package.json edits.
#   2. ubrn build android (release)
#      → cross-compiles the Android arm64 architecture and copies the
#        resulting libmopro_bindings.so into android/src/main/jniLibs/.
#        mopro-cli 0.3.5 silently drops Android targets when invoked with
#        --platforms react-native (the call exits 0, only iOS gets built),
#        so we shell out to ubrn directly for the Android leg. Requires
#        cargo-ndk + ANDROID_NDK_HOME — see preflight below.
#   3. Patch android/cpp-adapter.cpp to use the fbjni HybridClass accessor
#      instead of the broken mHybridData reflection (the generated code
#      crashes on RN ≥ 0.74 with `NoSuchFieldError: mHybridData`).
#   4. Patch cpp/mopro-ffi.cpp to forward installRustCrate/cleanupRustCrate
#      to NativeMoproBindings::registerModule/unregisterModule. ubrn 0.29.3-1
#      emits this file as a no-op stub that returns true without installing
#      globalThis.NativeMoproBindings; on Android that produces the runtime
#      error `Cannot read property 'ubrn_ffi_mopro_bindings_*' of undefined`.
#      iOS pre-patch reportedly works without this call (mechanism unclear);
#      forwarding here is the explicit fix and a no-op overwrite at worst.
#   5. Patch android/CMakeLists.txt to also compile cpp/generated/mopro_bindings.cpp.
#      Without it, Android linking fails with `undefined symbol:
#      NativeMoproBindings::registerModule(...)` after step 4. Pods on iOS
#      already globs cpp/**/*.cpp, so iOS doesn't need the same change.
#   6. Patch src/index.tsx to re-export the generated bindings. The ubrn
#      0.29.3-1 stub leaves `export default {}` and never re-exports the
#      per-function surface, so named imports from 'mopro-ffi' resolve to
#      undefined ("0, _moproFfi.plonky3ProveFibonacci is not a function").
#   7. Re-apply our package.json patches (drop the bob-build prepare hook,
#      drop the missing-`example` workspace, redirect main/module/types to
#      src/index.tsx so Metro and TS read the source directly, drop the
#      exports field which would otherwise win over main).
#   8. Install only the bindings' runtime deps (uniffi-bindgen-react-native).
#      Skipping --omit=dev would pull a broken nested copy of react/react-
#      native that confuses Metro.
#   9. pod install in the Expo app, so CocoaPods picks up the regenerated
#      podspec.
#
# After this completes, rebuild the native binaries:
#   cd apps/mobile/shor-stop && npx expo run:ios
#   cd apps/mobile/shor-stop && npx expo run:android

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BINDINGS_CRATE="$REPO_ROOT/libs/mopro/mopro-bindings"
BINDINGS_PKG="$BINDINGS_CRATE/MoproReactNativeBindings"
APP_DIR="$REPO_ROOT/apps/mobile/shor-stop"

for cmd in mopro npm pod cargo-ndk; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "error: $cmd not found on PATH; see MoproSetup.md step 0–2." >&2
    exit 1
  fi
done

if [ -z "${ANDROID_NDK_HOME:-}" ] && [ -z "${NDK_HOME:-}" ]; then
  echo "error: neither ANDROID_NDK_HOME nor NDK_HOME is set." >&2
  echo "       export ANDROID_NDK_HOME to one of:" >&2
  ls -1 "${ANDROID_HOME:-$HOME/Library/Android/sdk}/ndk" 2>/dev/null \
    | sed "s|^|         ${ANDROID_HOME:-$HOME/Library/Android/sdk}/ndk/|" >&2
  echo "       and persist it in ~/.zshrc. See MoproSetup.md step 2." >&2
  exit 1
fi

echo "==> [1/9] mopro build --platforms react-native --mode release (iOS leg)"
cd "$BINDINGS_CRATE"
mopro build \
  --platforms react-native \
  --architectures aarch64-apple-ios aarch64-apple-ios-sim \
  --mode release \
  --no-auto-update

echo "==> [2/9] ubrn build android --release (Android leg)"
cd "$BINDINGS_PKG"
npx ubrn build android \
  --config ubrn.config.yaml \
  --release \
  --targets aarch64-linux-android \
  --and-generate

# Fail loudly if the Android .so didn't land where Gradle's CMake step
# expects it. Without this, a silent ubrn failure resurfaces minutes later
# as the same opaque "missing libmopro_bindings.so" Gradle error.
ANDROID_SO="$BINDINGS_PKG/android/src/main/jniLibs/arm64-v8a/libmopro_bindings.so"
if [ ! -f "$ANDROID_SO" ]; then
  echo "error: expected $ANDROID_SO after ubrn build, but it is missing." >&2
  echo "       Check the ubrn output above for the actual cargo-ndk error." >&2
  exit 1
fi

# ubrn 0.29.3-1 generates a cpp-adapter.cpp that reflectively reads the
# `mHybridData` field off CallInvokerHolderImpl to grab the JS CallInvoker.
# RN ≥ 0.74 removed that field, so the app aborts at startup with
# `JNI DETECTED ERROR ... NoSuchFieldError: mHybridData`. Replace the
# reflection block with the fbjni HybridClass accessor (CallInvokerHolder
# is already a HybridClass, so `cthis()` returns the C++ side directly).
# Matches ubrn upstream PR #298 (unreleased as of 0.29.3-1) and realm-js
# PR #7029. Drop this patch once we move to a ubrn release that includes
# the fix; doing nothing on Android only would silently re-introduce the
# crash after every regen.
echo "==> [3/9] Patching cpp-adapter.cpp for RN ≥ 0.74 CallInvokerHolder ABI"
ADAPTER="$BINDINGS_PKG/android/cpp-adapter.cpp"
if ! grep -q "facebook::jni::alias_ref" "$ADAPTER"; then
  python3 - "$ADAPTER" <<'PY'
import sys, re, pathlib
path = pathlib.Path(sys.argv[1])
src = path.read_text()

# Add fbjni include after the CallInvokerHolder include (idempotent).
include_marker = '#include <ReactCommon/CallInvokerHolder.h>'
fbjni_include  = '#include <fbjni/fbjni.h>'
if fbjni_include not in src:
    src = src.replace(include_marker, include_marker + '\n' + fbjni_include, 1)

# Replace the reflection body (everything between the function open brace
# and the `auto runtime = reinterpret_cast<jsi::Runtime *>(rtPtr);` line)
# with the fbjni accessor. Keying on the function signature so the patch
# survives whitespace drift in future ubrn templates.
pattern = re.compile(
    r'(Java_com_moproffi_MoproFfiModule_nativeInstallRustCrate\([^)]*\)\s*\{)'
    r'.*?'
    r'(\n\s*auto runtime = reinterpret_cast<jsi::Runtime \*>\(rtPtr\);\s*\n\s*return moproffi::installRustCrate\([^)]*\);\s*\n\})',
    re.DOTALL
)
replacement = r'''\1
    // ubrn 0.29.3-1's mHybridData reflection breaks on RN >= 0.74; use the
    // fbjni HybridClass accessor instead. Patched by
    // scripts/rebuild-mopro-bindings.sh after every regen.
    if (callInvokerHolderJavaObj == nullptr) return false;
    auto alias  = facebook::jni::alias_ref<jobject>(callInvokerHolderJavaObj);
    auto holder = facebook::jni::static_ref_cast<
                    facebook::react::CallInvokerHolder::javaobject>(alias);
    if (!holder) return false;
    auto jsCallInvoker = holder->cthis()->getCallInvoker();
    if (!jsCallInvoker) return false;\2'''
new_src, n = pattern.subn(replacement, src, count=1)
if n != 1:
    sys.stderr.write(
        "error: cpp-adapter.cpp does not match the expected ubrn 0.29.x\n"
        "       template — the reflection-block patch did not apply.\n"
        "       Inspect the file and update the regex in this script.\n")
    sys.exit(1)
path.write_text(new_src)
PY
else
  echo "    cpp-adapter.cpp already patched (alias_ref present); skipping."
fi

# ubrn 0.29.3-1 emits cpp/mopro-ffi.cpp as a no-op stub: installRustCrate
# returns true without calling NativeMoproBindings::registerModule, so on
# Android globalThis.NativeMoproBindings is never installed and every JS
# call into the FFI fails with `Cannot read property
# 'ubrn_ffi_mopro_bindings_*' of undefined`. iOS pre-patch reportedly works
# without this call (mechanism not fully understood — Pods compiles
# mopro_bindings.cpp into the framework but no source explicitly invokes
# registerModule). Forwarding from the stub here is the explicit, portable
# fix; it's a redundant overwrite at worst on iOS and the actual install on
# Android. Pairs with the CMakeLists patch below that adds
# cpp/generated/mopro_bindings.cpp to the Android sources, so the symbol
# is in scope for the Android linker.
echo "==> [4/9] Patching cpp/mopro-ffi.cpp to invoke NativeMoproBindings::registerModule"
MOPRO_FFI_CPP="$BINDINGS_PKG/cpp/mopro-ffi.cpp"
if ! grep -q "NativeMoproBindings::registerModule" "$MOPRO_FFI_CPP"; then
  python3 - "$MOPRO_FFI_CPP" <<'PY'
import sys, pathlib
path = pathlib.Path(sys.argv[1])
src = path.read_text()
target = (
    '#include "mopro-ffi.h"\n\n'
    'namespace moproffi {\n'
    '\tusing namespace facebook;\n\n'
    '\tuint8_t installRustCrate(jsi::Runtime &runtime, std::shared_ptr<react::CallInvoker> callInvoker) {\n'
    '\t\treturn true;\n'
    '\t}\n\n'
    '\tuint8_t cleanupRustCrate(jsi::Runtime &runtime) {\n'
    '\t\treturn false;\n'
    '\t}\n'
    '}'
)
replacement = (
    '#include "mopro-ffi.h"\n'
    '#include "generated/mopro_bindings.hpp"\n\n'
    'namespace moproffi {\n'
    '\tusing namespace facebook;\n\n'
    '\t// ubrn 0.29.3-1 emits this file as a no-op stub. Forward to the\n'
    '\t// generated NativeMoproBindings::registerModule so the host object\n'
    '\t// actually lands on globalThis. Patched by\n'
    '\t// scripts/rebuild-mopro-bindings.sh after every regen.\n'
    '\tuint8_t installRustCrate(jsi::Runtime &runtime, std::shared_ptr<react::CallInvoker> callInvoker) {\n'
    '\t\tNativeMoproBindings::registerModule(runtime, callInvoker);\n'
    '\t\treturn true;\n'
    '\t}\n\n'
    '\tuint8_t cleanupRustCrate(jsi::Runtime &runtime) {\n'
    '\t\tNativeMoproBindings::unregisterModule(runtime);\n'
    '\t\treturn true;\n'
    '\t}\n'
    '}'
)
if target not in src:
    sys.stderr.write(
        "error: cpp/mopro-ffi.cpp does not match the expected ubrn 0.29.x\n"
        "       stub — the registerModule patch did not apply. Inspect the\n"
        "       file and update the marker block in this script.\n")
    sys.exit(1)
path.write_text(src.replace(target, replacement, 1))
PY
else
  echo "    cpp/mopro-ffi.cpp already patched (registerModule call present); skipping."
fi

# ubrn 0.29.3-1's android/CMakeLists.txt only lists ../cpp/mopro-ffi.cpp and
# cpp-adapter.cpp as sources — it never compiles cpp/generated/mopro_bindings.cpp,
# so NativeMoproBindings::registerModule (called from our patched mopro-ffi.cpp
# above) is undefined at link time:
#   ld.lld: error: undefined symbol: NativeMoproBindings::registerModule(...)
# iOS doesn't hit this because the Pods build globs cpp/**/*.cpp and pulls
# in mopro_bindings.cpp automatically. Add the file to the Android sources
# list to bring Android to parity.
echo "==> [5/9] Patching android/CMakeLists.txt to compile cpp/generated/mopro_bindings.cpp"
ANDROID_CMAKE="$BINDINGS_PKG/android/CMakeLists.txt"
if ! grep -q "../cpp/generated/mopro_bindings.cpp" "$ANDROID_CMAKE"; then
  python3 - "$ANDROID_CMAKE" <<'PY'
import sys, pathlib
path = pathlib.Path(sys.argv[1])
src = path.read_text()
target = (
    "add_library(mopro-ffi            SHARED\n"
    "    ../cpp/mopro-ffi.cpp\n"
    "    cpp-adapter.cpp\n"
    ")"
)
replacement = (
    "add_library(mopro-ffi            SHARED\n"
    "    ../cpp/mopro-ffi.cpp\n"
    "    ../cpp/generated/mopro_bindings.cpp\n"
    "    cpp-adapter.cpp\n"
    ")"
)
if target not in src:
    sys.stderr.write(
        "error: android/CMakeLists.txt does not match the expected ubrn 0.29.x\n"
        "       template — the source-list patch did not apply. Inspect the\n"
        "       file and update the marker block in this script.\n")
    sys.exit(1)
path.write_text(src.replace(target, replacement, 1))
PY
else
  echo "    android/CMakeLists.txt already patched (mopro_bindings.cpp listed); skipping."
fi

# ubrn 0.29.3-1's index.tsx stub never re-exports the generated bindings
# from ./generated/mopro_bindings — its default export is `{}`. Result:
# `import { plonky3ProveFibonacci } from 'mopro-ffi'` resolves to undefined
# at runtime ("0, _moproFfi.plonky3ProveFibonacci is not a function").
# Re-export the whole generated surface from index.tsx so named + default
# imports both work. Idempotent: a marker comment short-circuits a second
# run. Drop this once we move to a ubrn release whose template actually
# fills in the export object.
echo "==> [6/9] Patching src/index.tsx to re-export generated bindings"
INDEX_TSX="$BINDINGS_PKG/src/index.tsx"
if ! grep -q "export \* from './generated/mopro_bindings';" "$INDEX_TSX"; then
  python3 - "$INDEX_TSX" <<'PY'
import sys, pathlib
path = pathlib.Path(sys.argv[1])
src = path.read_text()
target = "// Export the crates as individually namespaced objects.\nexport default {\n};"
replacement = (
    "// ubrn 0.29.3-1 leaves this default-export object empty and never re-exports\n"
    "// the per-function bindings — so `import { plonky3ProveFibonacci } from\n"
    "// 'mopro-ffi'` resolves to undefined. Re-export the whole generated surface\n"
    "// so named imports work. Re-applied by scripts/rebuild-mopro-bindings.sh.\n"
    "export * from './generated/mopro_bindings';\n"
    "import * as moproBindings from './generated/mopro_bindings';\n\n"
    "// Export the crates as individually namespaced objects.\n"
    "export default {\n"
    "  ...moproBindings,\n"
    "};"
)
if target not in src:
    sys.stderr.write(
        "error: index.tsx does not match the expected ubrn 0.29.x stub —\n"
        "       the empty-default-export patch did not apply. Inspect the file\n"
        "       and update the marker string in this script.\n")
    sys.exit(1)
path.write_text(src.replace(target, replacement, 1))
PY
else
  echo "    index.tsx already patched (re-export present); skipping."
fi

echo "==> [7/9] Patching generated package.json"
cd "$BINDINGS_PKG"
npm pkg delete scripts.prepare
npm pkg delete workspaces
npm pkg delete exports
npm pkg set main=./src/index.tsx
npm pkg set module=./src/index.tsx
npm pkg set types=./src/index.tsx

echo "==> [8/9] Installing bindings runtime deps (--omit=dev)"
rm -rf node_modules package-lock.json
npm install --omit=dev

echo "==> [9/9] pod install in app"
if [ -d "$APP_DIR/ios" ]; then
  cd "$APP_DIR/ios"
  pod install
else
  echo "    Skipping pod install: $APP_DIR/ios does not exist."
  echo "    Run 'npx expo prebuild' or 'npx expo run:ios' to generate the iOS"
  echo "    project; pods will be installed automatically on that first run."
fi

echo
echo "Bindings regenerated. Next steps:"
echo "  cd $APP_DIR && npx expo run:ios"
echo "  cd $APP_DIR && npx expo run:android"
