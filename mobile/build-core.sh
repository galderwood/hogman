#!/usr/bin/env bash
# Build the shared Hogman Mobile Go core (core/join/mobile/cabi) for Android
# (libhogman.so + libhogman.h with 16 KB ELF alignment) and/or iOS
# (HogmanCore.xcframework).
#
# Usage:
#   mobile/build-core.sh android        # arm64-v8a + x86_64 .so under mobile/build/android
#   mobile/build-core.sh ios            # HogmanCore.xcframework under mobile/build/ios
#   mobile/build-core.sh all            # both
#
# Set HOGMAN_MOBILE_DEBUG=1 to include -tags hogman_mobile_debug (enables
# control_ca_pem for staging/test harnesses; omitted in release builds).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CORE_DIR="$ROOT/core"
JOIN_DIR="$CORE_DIR/join"
OUT_ROOT="${OUT_DIR:-$ROOT/mobile/build}"
TARGET="${1:-all}"

MOBILE_TAGS_FILE="$JOIN_DIR/mobile/build-tags.txt"
if [ ! -f "$MOBILE_TAGS_FILE" ]; then
  echo "error: missing $MOBILE_TAGS_FILE (run 'cd core && go run ./join/cmd/gen-build-tags')" >&2
  exit 1
fi
MOBILE_TAGS="$(tr -d '[:space:]' < "$MOBILE_TAGS_FILE")"
if [ -z "$MOBILE_TAGS" ]; then
  echo "error: $MOBILE_TAGS_FILE is empty" >&2
  exit 1
fi
if [ "${HOGMAN_MOBILE_DEBUG:-0}" = "1" ]; then
  MOBILE_TAGS="${MOBILE_TAGS},hogman_mobile_debug"
fi

find_ndk() {
  if [ -n "${ANDROID_NDK_HOME:-}" ] && [ -d "$ANDROID_NDK_HOME" ]; then
    echo "$ANDROID_NDK_HOME"
    return
  fi
  local sdk="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/Library/Android/sdk}}"
  local gradle_file="$ROOT/mobile/android/app/build.gradle.kts"
  local pinned=""
  if [ -f "$gradle_file" ]; then
    pinned="$(sed -n 's/.*ndkVersion[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$gradle_file" | head -n 1)"
  fi
  if [ -n "$pinned" ] && [ -d "$sdk/ndk/$pinned" ]; then
    echo "$sdk/ndk/$pinned"
    return
  fi
  if [ -d "$sdk/ndk" ]; then
    ls -1d "$sdk/ndk"/* 2>/dev/null | sort -V | tail -n 1
    return
  fi
  echo "error: ANDROID_NDK_HOME not set and no NDK found under $sdk/ndk" >&2
  exit 1
}

find_ndk_toolchain_bin() {
  local ndk="$1"
  local prebuilt_root="$ndk/toolchains/llvm/prebuilt"
  local os_tag arch_tag candidate
  os_tag="$(uname -s | tr '[:upper:]' '[:lower:]')"
  arch_tag="$(uname -m)"
  for candidate in \
    "$prebuilt_root/${os_tag}-${arch_tag}/bin" \
    "$prebuilt_root/${os_tag}-x86_64/bin" \
    "$prebuilt_root"/*/bin; do
    if [ -d "$candidate" ]; then
      echo "$candidate"
      return
    fi
  done
  echo "error: no LLVM toolchain bin directory found under $prebuilt_root" >&2
  exit 1
}

build_android() {
  local ndk tc out_dir api
  ndk="$(find_ndk)"
  tc="$(find_ndk_toolchain_bin "$ndk")"
  api="${ANDROID_API:-28}"
  out_dir="$OUT_ROOT/android"
  rm -rf "$out_dir"
  mkdir -p "$out_dir/jniLibs/arm64-v8a" "$out_dir/jniLibs/x86_64" "$out_dir/include"

  echo "==> Building Android arm64-v8a (API $api, 16 KB page-aligned)"
  (
    cd "$CORE_DIR"
    CGO_ENABLED=1 GOOS=android GOARCH=arm64 \
      CC="$tc/aarch64-linux-android${api}-clang" \
      CGO_LDFLAGS="-Wl,-soname,libhogman.so -Wl,-z,max-page-size=16384" \
      go build -trimpath -ldflags="-s -w" -tags "$MOBILE_TAGS" -buildmode=c-shared \
      -o "$out_dir/jniLibs/arm64-v8a/libhogman.so" ./join/mobile/cabi
  )
  mv "$out_dir/jniLibs/arm64-v8a/libhogman.h" "$out_dir/include/libhogman.h"

  echo "==> Building Android x86_64 (API $api, 16 KB page-aligned)"
  (
    cd "$CORE_DIR"
    CGO_ENABLED=1 GOOS=android GOARCH=amd64 \
      CC="$tc/x86_64-linux-android${api}-clang" \
      CGO_LDFLAGS="-Wl,-soname,libhogman.so -Wl,-z,max-page-size=16384" \
      go build -trimpath -ldflags="-s -w" -tags "$MOBILE_TAGS" -buildmode=c-shared \
      -o "$out_dir/jniLibs/x86_64/libhogman.so" ./join/mobile/cabi
  )
  rm -f "$out_dir/jniLibs/x86_64/libhogman.h"

  if [ "${HOGMAN_MOBILE_DEBUG:-0}" = "1" ]; then
    echo "debug" >"$out_dir/build-mode.txt"
  else
    echo "release" >"$out_dir/build-mode.txt"
  fi

  ls -lh "$out_dir/jniLibs/arm64-v8a/libhogman.so" "$out_dir/jniLibs/x86_64/libhogman.so"
}

build_ios() {
  local out_dir ios_sdk sim_sdk ios_cc sim_cc min_ios
  out_dir="$OUT_ROOT/ios"
  min_ios="${IOS_MIN_VERSION:-16.0}"
  ios_sdk="$(xcrun --sdk iphoneos --show-sdk-path)"
  sim_sdk="$(xcrun --sdk iphonesimulator --show-sdk-path)"
  ios_cc="$(xcrun --sdk iphoneos --find clang)"
  sim_cc="$(xcrun --sdk iphonesimulator --find clang)"

  rm -rf "$out_dir"
  mkdir -p "$out_dir/device/headers" "$out_dir/sim/headers"

  echo "==> Building iOS arm64 (iphoneos, min iOS $min_ios)"
  (
    cd "$CORE_DIR"
    CGO_ENABLED=1 GOOS=ios GOARCH=arm64 \
      CC="$ios_cc" \
      CGO_CFLAGS="-isysroot $ios_sdk -miphoneos-version-min=$min_ios -arch arm64" \
      CGO_LDFLAGS="-isysroot $ios_sdk -miphoneos-version-min=$min_ios -arch arm64" \
      go build -trimpath -ldflags="-s -w" -tags "$MOBILE_TAGS" -buildmode=c-archive \
      -o "$out_dir/device/libhogman.a" ./join/mobile/cabi
  )
  mv "$out_dir/device/libhogman.h" "$out_dir/device/headers/libhogman.h"

  echo "==> Building iOS Simulator arm64 (iphonesimulator, min iOS $min_ios)"
  (
    cd "$CORE_DIR"
    CGO_ENABLED=1 GOOS=ios GOARCH=arm64 \
      CC="$sim_cc" \
      CGO_CFLAGS="-isysroot $sim_sdk -mios-simulator-version-min=$min_ios -arch arm64" \
      CGO_LDFLAGS="-isysroot $sim_sdk -mios-simulator-version-min=$min_ios -arch arm64" \
      go build -trimpath -ldflags="-s -w" -tags "$MOBILE_TAGS" -buildmode=c-archive \
      -o "$out_dir/sim/libhogman.a" ./join/mobile/cabi
  )
  mv "$out_dir/sim/libhogman.h" "$out_dir/sim/headers/libhogman.h"

  for d in "$out_dir/device/headers" "$out_dir/sim/headers"; do
    cat >"$d/module.modulemap" <<'EOF'
module HogmanCore {
    header "libhogman.h"
    export *
}
EOF
  done

  echo "==> Packaging HogmanCore.xcframework"
  xcodebuild -create-xcframework \
    -library "$out_dir/device/libhogman.a" -headers "$out_dir/device/headers" \
    -library "$out_dir/sim/libhogman.a" -headers "$out_dir/sim/headers" \
    -output "$out_dir/HogmanCore.xcframework"

  if [ "${HOGMAN_MOBILE_DEBUG:-0}" = "1" ]; then
    echo "debug" >"$out_dir/build-mode.txt"
  else
    echo "release" >"$out_dir/build-mode.txt"
  fi

  ls -lh "$out_dir/device/libhogman.a" "$out_dir/sim/libhogman.a"
}

case "$TARGET" in
  android) build_android ;;
  ios)     build_ios ;;
  all)     build_android; build_ios ;;
  *)       echo "usage: $0 [android|ios|all]" >&2; exit 2 ;;
esac
