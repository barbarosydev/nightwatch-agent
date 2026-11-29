#!/bin/sh
# Nightwatch installer (macOS Apple Silicon & Linux x86_64/arm64).
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/barbarosydev/nightwatch-agent/main/install.sh | sh
#   curl -fsSL https://raw.githubusercontent.com/barbarosydev/nightwatch-agent/main/install.sh | sh -s -- --model balanced
# Local-first dev install (zero upload needed):
#   NIGHTWATCH_SRC_DIR=. NIGHTWATCH_MODEL_DIR=../Nightwatch/models/artifacts sh install.sh --model default
set -eu

NIGHTWATCH_HOME="${NIGHTWATCH_HOME:-$HOME/.nightwatch}"
NIGHTWATCH_REPO="${NIGHTWATCH_REPO:-barbarosydev/nightwatch-agent}"
NIGHTWATCH_VERSION="${NIGHTWATCH_VERSION:-latest}"
NIGHTWATCH_MODEL_BASE_URL="${NIGHTWATCH_MODEL_BASE_URL:-https://huggingface.co/barbarosydev/nightwatch-r3-gguf/resolve/main}"
NIGHTWATCH_SRC_DIR="${NIGHTWATCH_SRC_DIR:-}"
NIGHTWATCH_MODEL_DIR="${NIGHTWATCH_MODEL_DIR:-}"
MODEL_TIER="${NIGHTWATCH_MODEL:-auto}"
SKIP_MODEL="${NIGHTWATCH_SKIP_MODEL:-0}"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --model)
      MODEL_TIER="$2"
      shift 2
      ;;
    --home)
      NIGHTWATCH_HOME="$2"
      shift 2
      ;;
    --models-dir)
      NIGHTWATCH_MODEL_DIR="$2"
      shift 2
      ;;
    --skip-model)
      SKIP_MODEL="1"
      shift 1
      ;;
    -h|--help)
      cat <<'EOF'
Nightwatch installer
Options:
  --model <auto|default|balanced|small|tiny>  Specialist model tier (default: auto by RAM)
  --home <dir>                                Install directory (default: ~/.nightwatch)
  --models-dir <dir>                          Local directory containing pre-built .gguf artifacts
  --skip-model                                Install binary + ClickHouse engine only
EOF
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

OS_RAW="$(uname -s)"
ARCH_RAW="$(uname -m)"

case "$OS_RAW" in
  Darwin) OS="darwin" ;;
  Linux)  OS="linux" ;;
  *) echo "Unsupported OS: $OS_RAW (Nightwatch supports macOS and Linux)" >&2; exit 1 ;;
esac

case "$ARCH_RAW" in
  arm64|aarch64) ARCH="arm64" ;;
  x86_64|amd64)  ARCH="amd64" ;;
  *) echo "Unsupported architecture: $ARCH_RAW" >&2; exit 1 ;;
esac

detect_ram_gb() {
  if [ "$OS" = "darwin" ] && command -v sysctl >/dev/null 2>&1; then
    bytes="$(sysctl -n hw.memsize 2>/dev/null || echo 0)"
    echo $(( bytes / 1024 / 1024 / 1024 ))
  elif [ -r /proc/meminfo ]; then
    kb="$(awk '/MemTotal:/ {print $2}' /proc/meminfo 2>/dev/null || echo 0)"
    echo $(( kb / 1024 / 1024 ))
  else
    echo 16
  fi
}

if [ "$MODEL_TIER" = "auto" ]; then
  RAM_GB="$(detect_ram_gb)"
  if [ "$RAM_GB" -ge 12 ]; then
    MODEL_TIER="default"
  elif [ "$RAM_GB" -ge 6 ]; then
    MODEL_TIER="balanced"
  elif [ "$RAM_GB" -ge 4 ]; then
    MODEL_TIER="small"
  else
    MODEL_TIER="tiny"
  fi
fi

case "$MODEL_TIER" in
  default)
    MODEL_TAG="nightwatch-gemma4-e2b"
    EXISTING_ALT_TAG="nightwatch-gemma4-e2b-r3-q5"
    GGUF_NAME="nightwatch-gemma4-e2b-r3-q5-q5_k_m.gguf"
    MODELFILE_NAME="nightwatch-gemma4-e2b.Modelfile"
    ;;
  balanced)
    MODEL_TAG="nightwatch-qwen35-2b"
    EXISTING_ALT_TAG="nightwatch-qwen35-2b-r3-q5"
    GGUF_NAME="nightwatch-qwen35-2b-r3-q5-q5_k_m.gguf"
    MODELFILE_NAME="nightwatch-qwen35-2b.Modelfile"
    ;;
  small)
    MODEL_TAG="nightwatch-qwen35-0.8b"
    EXISTING_ALT_TAG="nightwatch-qwen35-0.8b-r3-q8"
    GGUF_NAME="nightwatch-qwen35-0.8b-r3-q8-q8_0.gguf"
    MODELFILE_NAME="nightwatch-qwen35-0.8b.Modelfile"
    ;;
  tiny)
    MODEL_TAG="nightwatch-qwen3-0.6b"
    EXISTING_ALT_TAG="nightwatch-qwen3-0.6b-r3-q8"
    GGUF_NAME="nightwatch-qwen3-0.6b-r3-q8-q8_0.gguf"
    MODELFILE_NAME="nightwatch-qwen3-0.6b.Modelfile"
    ;;
  *)
    echo "Unknown model tier '$MODEL_TIER' (expected auto|default|balanced|small|tiny)" >&2
    exit 2
    ;;
esac

BIN_DIR="$NIGHTWATCH_HOME/bin"
LIB_DIR="$NIGHTWATCH_HOME/lib"
MODEL_CACHE="$NIGHTWATCH_HOME/models"
mkdir -p "$BIN_DIR" "$LIB_DIR" "$MODEL_CACHE"

TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT

echo "Installing Nightwatch ($OS/$ARCH, model tier: $MODEL_TIER -> $MODEL_TAG) into $NIGHTWATCH_HOME"

# 1. Install nightwatch binary + libchdb.so (local-first if NIGHTWATCH_SRC_DIR or local ./bin exists).
if [ -n "$NIGHTWATCH_SRC_DIR" ] && [ -x "$NIGHTWATCH_SRC_DIR/bin/nightwatch" ]; then
  cp "$NIGHTWATCH_SRC_DIR/bin/nightwatch" "$BIN_DIR/nightwatch"
  chmod 755 "$BIN_DIR/nightwatch"
  if [ -f "$NIGHTWATCH_SRC_DIR/.nightwatch/lib/libchdb.so" ]; then
    cp "$NIGHTWATCH_SRC_DIR/.nightwatch/lib/libchdb.so" "$LIB_DIR/libchdb.so"
    chmod 755 "$LIB_DIR/libchdb.so"
  fi
  echo "ok  installed binary from local build ($NIGHTWATCH_SRC_DIR)"
else
  if [ "$NIGHTWATCH_VERSION" = "latest" ]; then
    TAR_URL="https://github.com/$NIGHTWATCH_REPO/releases/latest/download/nightwatch-${OS}-${ARCH}.tar.gz"
  else
    TAR_URL="https://github.com/$NIGHTWATCH_REPO/releases/download/$NIGHTWATCH_VERSION/nightwatch-${OS}-${ARCH}.tar.gz"
  fi
  echo "Downloading $TAR_URL ..."
  curl -fsSL -o "$TMPDIR/nightwatch.tar.gz" "$TAR_URL"
  tar -xzf "$TMPDIR/nightwatch.tar.gz" -C "$TMPDIR"
  cp "$TMPDIR/nightwatch" "$BIN_DIR/nightwatch"
  chmod 755 "$BIN_DIR/nightwatch"
  if [ -f "$TMPDIR/libchdb.so" ]; then
    cp "$TMPDIR/libchdb.so" "$LIB_DIR/libchdb.so"
    chmod 755 "$LIB_DIR/libchdb.so"
  fi
fi

# 2. Ensure libchdb.so is present if not bundled in tarball.
if [ ! -f "$LIB_DIR/libchdb.so" ]; then
  if [ "$OS" = "darwin" ] && [ "$ARCH" = "arm64" ]; then
    CHDB_ASSET="macos-arm64-libchdb.tar.gz"
  elif [ "$OS" = "darwin" ]; then
    CHDB_ASSET="macos-x86_64-libchdb.tar.gz"
  elif [ "$ARCH" = "arm64" ]; then
    CHDB_ASSET="linux-aarch64-libchdb.tar.gz"
  else
    CHDB_ASSET="linux-x86_64-libchdb.tar.gz"
  fi
  echo "Downloading embedded ClickHouse library ($CHDB_ASSET) ..."
  curl -fsSL -o "$TMPDIR/$CHDB_ASSET" "https://github.com/chdb-io/chdb-core/releases/latest/download/$CHDB_ASSET"
  tar -xzf "$TMPDIR/$CHDB_ASSET" -C "$TMPDIR"
  LIB_FOUND="$(find "$TMPDIR" -maxdepth 3 -name 'libchdb.so' | head -n 1)"
  cp "$LIB_FOUND" "$LIB_DIR/libchdb.so"
  chmod 755 "$LIB_DIR/libchdb.so"
fi

if [ "$OS" = "darwin" ] && command -v codesign >/dev/null 2>&1; then
  codesign -f -s - "$LIB_DIR/libchdb.so" >/dev/null 2>&1 || true
fi

# 3. Expose `nightwatch` directly on PATH (symlink into a writable PATH dir, or update shell profile).
in_path() {
  case ":${PATH:-}:" in
    *":$1:"*) return 0 ;;
    *) return 1 ;;
  esac
}

LINKED_BIN=""
if [ "${NIGHTWATCH_NO_PATH_LINK:-0}" != "1" ]; then
  if in_path "$BIN_DIR"; then
    LINKED_BIN="$BIN_DIR/nightwatch"
    echo "ok  $BIN_DIR is already on PATH"
  else
    for cand in /opt/homebrew/bin /usr/local/bin "$HOME/.local/bin" "$HOME/bin"; do
      if in_path "$cand"; then
        if [ ! -d "$cand" ] && [ "$cand" = "$HOME/.local/bin" ]; then
          mkdir -p "$cand" 2>/dev/null || true
        fi
        if [ -d "$cand" ] && [ -w "$cand" ]; then
          ln -sf "$BIN_DIR/nightwatch" "$cand/nightwatch"
          LINKED_BIN="$cand/nightwatch"
          echo "ok  linked $LINKED_BIN -> $BIN_DIR/nightwatch"
          break
        fi
      fi
    done
  fi

  if [ -z "$LINKED_BIN" ]; then
    RC_FILE=""
    case "${SHELL:-}" in
      */zsh)  RC_FILE="$HOME/.zshrc" ;;
      */bash)
        if [ "$OS" = "darwin" ] && [ -f "$HOME/.bash_profile" ]; then
          RC_FILE="$HOME/.bash_profile"
        else
          RC_FILE="$HOME/.bashrc"
        fi
        ;;
      *)      RC_FILE="$HOME/.profile" ;;
    esac
    PATH_LINE="export PATH=\"$BIN_DIR:\$PATH\""
    if [ -n "$RC_FILE" ]; then
      if [ ! -f "$RC_FILE" ] || ! grep -Fq "$BIN_DIR" "$RC_FILE" 2>/dev/null; then
        printf '\n# Nightwatch CLI\n%s\n' "$PATH_LINE" >> "$RC_FILE"
        echo "ok  added $BIN_DIR to $RC_FILE"
      fi
      echo "note run 'export PATH=\"$BIN_DIR:\$PATH\"' or open a new terminal to use 'nightwatch'"
    else
      echo "note add to your shell profile: $PATH_LINE"
    fi
  fi
fi

# 4. Register specialist model in local Ollama (if installed and not skipped).
if [ "$SKIP_MODEL" != "1" ]; then
  if ! command -v ollama >/dev/null 2>&1; then
    echo "warn ollama not found on PATH; install Ollama from https://ollama.com then re-run."
  else
    OLLAMA_LIST="$(ollama list 2>/dev/null || true)"
    if printf '%s\n' "$OLLAMA_LIST" | grep -Eq "^(${MODEL_TAG}|${EXISTING_ALT_TAG})(:latest)?[[:space:]]"; then
      echo "ok  specialist model already registered in Ollama ($MODEL_TAG / $EXISTING_ALT_TAG)"
    else
      GGUF_PATH=""
      if [ -n "$NIGHTWATCH_MODEL_DIR" ]; then
        GGUF_PATH="$(find "$NIGHTWATCH_MODEL_DIR" -maxdepth 3 -name "$GGUF_NAME" 2>/dev/null | head -n 1 || true)"
      fi
      if [ -z "$GGUF_PATH" ] && [ -n "$NIGHTWATCH_SRC_DIR" ] && [ -d "$NIGHTWATCH_SRC_DIR/../Nightwatch/models/artifacts" ]; then
        GGUF_PATH="$(find "$NIGHTWATCH_SRC_DIR/../Nightwatch/models/artifacts" -maxdepth 3 -name "$GGUF_NAME" 2>/dev/null | head -n 1 || true)"
      fi
      if [ -z "$GGUF_PATH" ]; then
        GGUF_PATH="$MODEL_CACHE/$GGUF_NAME"
        if [ ! -f "$GGUF_PATH" ]; then
          echo "Downloading specialist weights ($GGUF_NAME) from $NIGHTWATCH_MODEL_BASE_URL ..."
          curl -fSL -o "$GGUF_PATH" "$NIGHTWATCH_MODEL_BASE_URL/$GGUF_NAME"
        fi
      fi

      MF_TPL=""
      if [ -n "$NIGHTWATCH_SRC_DIR" ] && [ -f "$NIGHTWATCH_SRC_DIR/models/modelfiles/$MODELFILE_NAME" ]; then
        MF_TPL="$NIGHTWATCH_SRC_DIR/models/modelfiles/$MODELFILE_NAME"
      else
        MF_TPL="$TMPDIR/$MODELFILE_NAME"
        curl -fsSL -o "$MF_TPL" "https://raw.githubusercontent.com/$NIGHTWATCH_REPO/main/models/modelfiles/$MODELFILE_NAME"
      fi

      sed "s|{{GGUF_PATH}}|$GGUF_PATH|g" "$MF_TPL" > "$TMPDIR/Modelfile"
      echo "Registering $MODEL_TAG in local Ollama ..."
      ollama create "$MODEL_TAG" -f "$TMPDIR/Modelfile"
      echo "ok  registered $MODEL_TAG in Ollama"
    fi
  fi
fi

# 5. Run preflight doctor.
NIGHTWATCH_HOME="$NIGHTWATCH_HOME" "$BIN_DIR/nightwatch" doctor || true
