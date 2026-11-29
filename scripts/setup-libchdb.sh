#!/usr/bin/env bash
# Download official libchdb.so for the current OS/arch into a local lib directory (zero sudo).
set -euo pipefail

DEST_DIR="${1:-${NIGHTWATCH_LIB_DIR:-${NIGHTWATCH_HOME:-$HOME/.nightwatch}/lib}}"
VERSION="${CHDB_CORE_VERSION:-latest}"

OS="$(uname -s)"
ARCH="$(uname -m)"

case "$OS" in
  Darwin)
    case "$ARCH" in
      arm64|aarch64) ASSET="macos-arm64-libchdb.tar.gz" ;;
      x86_64)        ASSET="macos-x86_64-libchdb.tar.gz" ;;
      *) echo "Unsupported macOS arch: $ARCH" >&2; exit 1 ;;
    esac
    ;;
  Linux)
    case "$ARCH" in
      aarch64|arm64) ASSET="linux-aarch64-libchdb.tar.gz" ;;
      x86_64)        ASSET="linux-x86_64-libchdb.tar.gz" ;;
      *) echo "Unsupported Linux arch: $ARCH" >&2; exit 1 ;;
    esac
    ;;
  *)
    echo "Unsupported OS: $OS" >&2
    exit 1
    ;;
esac

if [[ -f "$DEST_DIR/libchdb.so" && "${FORCE:-0}" != "1" ]]; then
  echo "ok  libchdb already installed at $DEST_DIR/libchdb.so"
  exit 0
fi

if [[ "$VERSION" == "latest" ]]; then
  URL="https://github.com/chdb-io/chdb-core/releases/latest/download/$ASSET"
else
  URL="https://github.com/chdb-io/chdb-core/releases/download/$VERSION/$ASSET"
fi

TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT

echo "Downloading $ASSET from $URL ..."
curl -fsSL -o "$TMPDIR/$ASSET" "$URL"
tar -xzf "$TMPDIR/$ASSET" -C "$TMPDIR"

LIB_SRC="$(find "$TMPDIR" -maxdepth 3 -name 'libchdb.so' -o -name 'libchdb.dylib' | head -n 1)"
if [[ -z "$LIB_SRC" ]]; then
  echo "Failed to locate libchdb shared library inside $ASSET" >&2
  exit 1
fi

mkdir -p "$DEST_DIR"
cp "$LIB_SRC" "$DEST_DIR/libchdb.so"
chmod 755 "$DEST_DIR/libchdb.so"

if [[ "$OS" == "Darwin" ]] && command -v codesign >/dev/null 2>&1; then
  codesign -f -s - "$DEST_DIR/libchdb.so" >/dev/null 2>&1 || true
fi

echo "ok  installed $DEST_DIR/libchdb.so ($(du -h "$DEST_DIR/libchdb.so" | awk '{print $1}'))"
