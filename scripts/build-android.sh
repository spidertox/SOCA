#!/usr/bin/env bash
set -euo pipefail

# Build soca-server for Android (aarch64-linux-android).
# - On Termux/Android itself: builds natively with `cargo build --release`.
# - On Linux/macOS host: cross-compiles using rustup target + ANDROID_NDK_HOME.

TARGET="aarch64-linux-android"
OUT_DIR="${OUT_DIR:-dist/android}"
mkdir -p "$OUT_DIR"

HOST_ARCH="$(uname -m)"
HOST_OS="$(uname -o 2>/dev/null || uname -s)"

if [[ "$HOST_OS" == "Android" && "$HOST_ARCH" == "aarch64" ]]; then
  echo "Building natively on Android ($HOST_ARCH)..."
  cargo build --release -p soca-server
  cp target/release/soca-server "$OUT_DIR/soca-server-aarch64-android"
  echo "Built: $OUT_DIR/soca-server-aarch64-android"
  exit 0
fi

if [[ -z "${ANDROID_NDK_HOME:-}" ]]; then
  echo "error: set ANDROID_NDK_HOME to cross-compile for $TARGET" >&2
  exit 1
fi

NDK_BIN=""
for candidate in \
  "$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin" \
  "$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/darwin-arm64/bin" \
  "$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/darwin-x86_64/bin"; do
  if [[ -d "$candidate" ]]; then
    NDK_BIN="$candidate"
    break
  fi
done

if [[ -z "$NDK_BIN" ]]; then
  echo "error: could not locate NDK LLVM bin directory under $ANDROID_NDK_HOME" >&2
  exit 1
fi

API_LEVEL="${ANDROID_API_LEVEL:-24}"
LINKER="$NDK_BIN/${TARGET}${API_LEVEL}-clang"
if [[ ! -x "$LINKER" ]]; then
  echo "error: linker not found: $LINKER" >&2
  exit 1
fi

export CC_aarch64_linux_android="$LINKER"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$LINKER"

echo "Cross-compiling soca-server for $TARGET (API $API_LEVEL)..."
cargo build --release -p soca-server --target "$TARGET"
cp "target/$TARGET/release/soca-server" "$OUT_DIR/soca-server-aarch64-android"
echo "Built: $OUT_DIR/soca-server-aarch64-android"
