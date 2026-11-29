#!/usr/bin/env bash
# Download official libchdb.so for the current OS/arch into a local lib directory (zero sudo).
set -euo pipefail

DEST_DIR="${1:-${NIGHTWATCH_LIB_DIR:-${NIGHTWATCH_HOME:-$HOME/.nightwatch}/lib}}"
PINNED_VERSION="v26.11.1"
VERSION="${CHDB_CORE_VERSION:-$PINNED_VERSION}"

OS="$(uname -s)"
ARCH="$(uname -m)"

EXPECTED_SHA256=""
case "$OS" in
  Darwin)
    case "$ARCH" in
      arm64|aarch64)
        ASSET="macos-arm64-libchdb.tar.gz"
        EXPECTED_SHA256="c0a4df14c10369ce86b5e58f6b9cfade30b155cea6908cc7556c2a73ef18cd08"
        ;;
      x86_64)
        ASSET="macos-x86_64-libchdb.tar.gz"
        EXPECTED_SHA256="ace512c37c673075b59b551574d3c77edf159a8bf2d1b9d829ef0721a9ececd8"
        ;;
      *) echo "Unsupported macOS arch: $ARCH" >&2; exit 1 ;;
    esac
    ;;
  Linux)
    case "$ARCH" in
      aarch64|arm64)
        ASSET="linux-aarch64-libchdb.tar.gz"
        EXPECTED_SHA256="86a618b092036ceca5f41b2bfdb6b38253ab2d704a1dd577a3cbb351a0256698"
        ;;
      x86_64)
        ASSET="linux-x86_64-libchdb.tar.gz"
        EXPECTED_SHA256="210f34d85596f8580176bee4c58b688e05d9389d87eb51f4ff94ae08294c65a7"
        ;;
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

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT

echo "Downloading $ASSET ($VERSION) from $URL ..."
curl -fsSL -o "$TMPDIR/$ASSET" "$URL"

if [[ "$VERSION" == "$PINNED_VERSION" && -n "$EXPECTED_SHA256" ]]; then
  ACTUAL_SHA256="$(sha256_of "$TMPDIR/$ASSET")"
  if [[ "$ACTUAL_SHA256" != "$EXPECTED_SHA256" ]]; then
    echo "ERROR: SHA-256 mismatch for $ASSET (expected $EXPECTED_SHA256, got $ACTUAL_SHA256)" >&2
    exit 1
  fi
fi

tar -xzf "$TMPDIR/$ASSET" -C "$TMPDIR"

LIB_SRC="$(find "$TMPDIR" -maxdepth 3 \( -name 'libchdb.so' -o -name 'libchdb.dylib' \) | head -n 1)"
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
