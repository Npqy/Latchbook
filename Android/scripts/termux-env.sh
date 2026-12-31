#!/data/data/com.termux/files/usr/bin/bash

# Source this file from Termux before invoking cargo-apk:
#   source scripts/termux-env.sh
#
# cargo-apk 0.10 expects an Android SDK/NDK directory layout. Termux packages
# the same tools natively instead of shipping Google's x86_64 SDK/NDK archive,
# so this script creates a small compatibility layout using symlinks only.

if [ -z "${PREFIX:-}" ] || [ ! -d "$PREFIX/bin" ]; then
    echo "termux-env.sh must be sourced inside Termux" >&2
    return 1 2>/dev/null || exit 1
fi

_latchbook_android_root="${LATCHBOOK_ANDROID_TOOL_ROOT:-$HOME/.cache/latchbook-android}"
_latchbook_sdk="$_latchbook_android_root/sdk"
_latchbook_ndk="$_latchbook_android_root/ndk"
_latchbook_build_tools="$_latchbook_sdk/build-tools/36.0.0"
_latchbook_platform="$_latchbook_sdk/platforms/android-36"

for _tool in aapt zipalign apksigner clang clang++ llvm-ar llvm-readelf; do
    if ! command -v "$_tool" >/dev/null 2>&1; then
        echo "Missing Termux tool: $_tool" >&2
        return 1 2>/dev/null || exit 1
    fi
done

_latchbook_android_jar=""
for _candidate in \
    "$PREFIX/share/aapt/android.jar" \
    "$PREFIX/share/java/android.jar"
do
    if [ -f "$_candidate" ]; then
        _latchbook_android_jar="$_candidate"
        break
    fi
done

# Current Termux aapt packages no longer install a platform jar. The device's
# framework-res.apk contains the resources.arsc and AndroidManifest.xml that
# aapt uses for -I, so build the same minimal platform jar locally.
_framework_res="${LATCHBOOK_ANDROID_FRAMEWORK_RES:-/system/framework/framework-res.apk}"
if [ -z "$_latchbook_android_jar" ] \
    && [ -f "$_framework_res" ] \
    && command -v unzip >/dev/null 2>&1 \
    && command -v zip >/dev/null 2>&1
then
    _jar_dir="$_latchbook_android_root/platform-jar"
    mkdir -p "$_jar_dir"
    unzip -oq "$_framework_res" \
        AndroidManifest.xml resources.arsc -d "$_jar_dir"
    (
        cd "$_jar_dir" || exit 1
        zip -q -FS "$_latchbook_android_root/android.jar" \
            AndroidManifest.xml resources.arsc
    )
    _latchbook_android_jar="$_latchbook_android_root/android.jar"
fi

if [ -z "$_latchbook_android_jar" ]; then
    echo "Missing Android platform jar." >&2
    echo "Install Termux ecj or provide an android.jar manually." >&2
    return 1 2>/dev/null || exit 1
fi

mkdir -p \
    "$_latchbook_build_tools" \
    "$_latchbook_platform" \
    "$_latchbook_sdk/platform-tools" \
    "$_latchbook_ndk/build/core"

ln -sfn "$(command -v aapt)" "$_latchbook_build_tools/aapt"
ln -sfn "$(command -v zipalign)" "$_latchbook_build_tools/zipalign"
ln -sfn "$(command -v apksigner)" "$_latchbook_build_tools/apksigner"
ln -sfn "$_latchbook_android_jar" "$_latchbook_platform/android.jar"

if command -v adb >/dev/null 2>&1; then
    ln -sfn "$(command -v adb)" "$_latchbook_sdk/platform-tools/adb"
fi

cat > "$_latchbook_ndk/source.properties" <<'EOF'
Pkg.Desc = Termux native Android toolchain
Pkg.Revision = 30.0.0
EOF

printf '%s\n%s' \
    'NDK_MIN_PLATFORM_LEVEL := 23' \
    'NDK_MAX_PLATFORM_LEVEL := 36' \
    > "$_latchbook_ndk/build/core/platforms.mk"

# cargo-apk 0.10 derives the host directory from $HOST. Termux may report
# aarch64-linux-android, so provide both possible layout names.
for _host in linux android; do
    _toolchain="$_latchbook_ndk/toolchains/llvm/prebuilt/$_host"
    mkdir -p "$_toolchain/bin" "$_toolchain/sysroot/usr/lib/aarch64-linux-android"
    ln -sfn "$(command -v clang)" "$_toolchain/bin/clang"
    ln -sfn "$(command -v clang++)" "$_toolchain/bin/clang++"
    ln -sfn "$(command -v llvm-ar)" "$_toolchain/bin/llvm-ar"
    ln -sfn "$(command -v llvm-readelf)" "$_toolchain/bin/llvm-readelf"
    for _optional_tool in \
        llvm-objcopy \
        llvm-nm \
        llvm-strip \
        llvm-ranlib \
        llvm-readobj \
        ld.lld \
        lld
    do
        if command -v "$_optional_tool" >/dev/null 2>&1; then
            ln -sfn "$(command -v "$_optional_tool")" \
                "$_toolchain/bin/$_optional_tool"
        fi
    done
    ln -sfn "$PREFIX/lib" "$_toolchain/sysroot/usr/lib/aarch64-linux-android/23"
done

export ANDROID_HOME="$_latchbook_sdk"
export ANDROID_USER_HOME="$HOME/.android"
export ANDROID_NDK_ROOT="$_latchbook_ndk"
export PATH="$HOME/.cargo/bin:$PATH"

unset _latchbook_android_root _latchbook_sdk _latchbook_ndk
unset _latchbook_build_tools _latchbook_platform _latchbook_android_jar
unset _candidate _framework_res _jar_dir _tool _optional_tool
unset _host _toolchain

echo "Termux Android toolchain ready"
echo "  ANDROID_HOME=$ANDROID_HOME"
echo "  ANDROID_NDK_ROOT=$ANDROID_NDK_ROOT"
