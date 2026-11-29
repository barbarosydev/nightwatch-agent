#!/bin/sh
# Nightwatch installer (macOS Apple Silicon & Linux x86_64/arm64).
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/barbarosydev/nightwatch-agent/main/install.sh | sh
#   curl -fsSL https://raw.githubusercontent.com/barbarosydev/nightwatch-agent/main/install.sh | sh -s -- --model balanced
#   curl -fsSL https://raw.githubusercontent.com/barbarosydev/nightwatch-agent/main/install.sh | sh -s -- --model-only --model all
# Local-first dev install (zero upload needed):
#   NIGHTWATCH_SRC_DIR=. NIGHTWATCH_MODEL_DIR=../Nightwatch/models/artifacts sh install.sh --model default
set -eu

NIGHTWATCH_HOME="${NIGHTWATCH_HOME:-$HOME/.nightwatch}"
NIGHTWATCH_REPO="${NIGHTWATCH_REPO:-barbarosydev/nightwatch-agent}"
NIGHTWATCH_VERSION="${NIGHTWATCH_VERSION:-latest}"
DEFAULT_MODEL_BASE_URL="https://huggingface.co/barbarosydev/nightwatch-r3-gguf/resolve/main"
NIGHTWATCH_MODEL_BASE_URL="${NIGHTWATCH_MODEL_BASE_URL:-$DEFAULT_MODEL_BASE_URL}"
NIGHTWATCH_SRC_DIR="${NIGHTWATCH_SRC_DIR:-}"
NIGHTWATCH_MODEL_DIR="${NIGHTWATCH_MODEL_DIR:-}"
MODEL_TIER="${NIGHTWATCH_MODEL:-auto}"
SKIP_MODEL="${NIGHTWATCH_SKIP_MODEL:-0}"
MODEL_ONLY="0"
FORCE_MODEL="0"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --model)
      if [ "$#" -lt 2 ]; then
        echo "Missing value for --model" >&2
        exit 2
      fi
      MODEL_TIER="$2"
      shift 2
      ;;
    --home)
      if [ "$#" -lt 2 ]; then
        echo "Missing value for --home" >&2
        exit 2
      fi
      NIGHTWATCH_HOME="$2"
      shift 2
      ;;
    --models-dir)
      if [ "$#" -lt 2 ]; then
        echo "Missing value for --models-dir" >&2
        exit 2
      fi
      NIGHTWATCH_MODEL_DIR="$2"
      shift 2
      ;;
    --skip-model)
      SKIP_MODEL="1"
      shift 1
      ;;
    --model-only)
      MODEL_ONLY="1"
      shift 1
      ;;
    --force)
      FORCE_MODEL="1"
      shift 1
      ;;
    -h|--help)
      cat <<'EOF'
Nightwatch installer

Options:
  --model <auto|default|balanced|small|tiny|all>
                        Specialist model tier (default: auto by system RAM)
  --model-only          Download and register specialist model(s) in Ollama only
  --force               Re-register model in Ollama even if tag already exists
  --home <dir>          Install directory (default: ~/.nightwatch)
  --models-dir <dir>    Local directory containing pre-built .gguf artifacts
  --skip-model          Install binary + ClickHouse engine only

Weights repository:
  https://huggingface.co/barbarosydev/nightwatch-r3-gguf
EOF
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

if [ "$MODEL_ONLY" = "1" ] && [ "$SKIP_MODEL" = "1" ]; then
  echo "Cannot combine --model-only and --skip-model" >&2
  exit 2
fi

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

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 "$1" | awk '{print $NF}'
  else
    echo ""
  fi
}

verify_file_sha256() {
  file_path="$1"
  expected="$2"
  if [ -z "$expected" ]; then
    echo "err  missing expected SHA-256 digest for $(basename "$file_path")" >&2
    return 1
  fi
  actual="$(sha256_file "$file_path")"
  if [ -z "$actual" ]; then
    echo "err  no sha256 tool found (sha256sum/shasum/openssl); cannot verify checksum" >&2
    return 1
  fi
  if [ "$actual" != "$expected" ]; then
    echo "err  SHA-256 mismatch for $(basename "$file_path")" >&2
    echo "     expected: $expected" >&2
    echo "     actual:   $actual" >&2
    return 1
  fi
  return 0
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
  default|balanced|small|tiny)
    TIERS_TO_INSTALL="$MODEL_TIER"
    ;;
  all)
    TIERS_TO_INSTALL="tiny small balanced default"
    ;;
  *)
    echo "Unknown model tier '$MODEL_TIER' (expected auto|default|balanced|small|tiny|all)" >&2
    exit 2
    ;;
esac

BIN_DIR="$NIGHTWATCH_HOME/bin"
LIB_DIR="$NIGHTWATCH_HOME/lib"
MODEL_CACHE="$NIGHTWATCH_HOME/models"
mkdir -p "$BIN_DIR" "$LIB_DIR" "$MODEL_CACHE"

TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT

if [ "$MODEL_ONLY" != "1" ]; then
  echo "Installing Nightwatch ($OS/$ARCH, model tier: $MODEL_TIER) into $NIGHTWATCH_HOME"

  # 1. Install nightwatch binary + libchdb.so (local-first if NIGHTWATCH_SRC_DIR exists).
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
else
  echo "Installing Nightwatch specialist model tier(s): $TIERS_TO_INSTALL"
fi

install_model_tier() {
  tier="$1"
  case "$tier" in
    default)
      MODEL_TAG="nightwatch-gemma4-e2b"
      EXISTING_ALT_TAG="nightwatch-gemma4-e2b-r3-q5"
      GGUF_NAME="nightwatch-gemma4-e2b-r3-q5-q5_k_m.gguf"
      MODELFILE_NAME="nightwatch-gemma4-e2b.Modelfile"
      EXPECTED_SHA256="05670e7a731e31f6262b6fa2a553ff23107d9584c503454a3162e1c98ea85e66"
      EXPECTED_HF_MF_SHA256="6187f7a715c39e8016d9d3ae175870df5d9e0231689d3c4e586d78d5c77c588d"
      EXPECTED_REPO_MF_SHA256="cda16e162239c0619e918c6558eeb7e968a26a91cd5519e8ea6bbbbe98163237"
      ;;
    balanced)
      MODEL_TAG="nightwatch-qwen35-2b"
      EXISTING_ALT_TAG="nightwatch-qwen35-2b-r3-q5"
      GGUF_NAME="nightwatch-qwen35-2b-r3-q5-q5_k_m.gguf"
      MODELFILE_NAME="nightwatch-qwen35-2b.Modelfile"
      EXPECTED_SHA256="2b3125737d0390418acc5da8b037dd05e5f248e27fe867ad9fdf620ae68b0750"
      EXPECTED_HF_MF_SHA256="328044fc5f9db2d020fb2d2effbcae34abcf93ba0c80b1684e535da165338753"
      EXPECTED_REPO_MF_SHA256="38ab9cf06ef09a9d72c50af28fc9d1c7605056e587d5f117bf96a5e71ae0d48b"
      ;;
    small)
      MODEL_TAG="nightwatch-qwen35-0.8b"
      EXISTING_ALT_TAG="nightwatch-qwen35-0.8b-r3-q8"
      GGUF_NAME="nightwatch-qwen35-0.8b-r3-q8-q8_0.gguf"
      MODELFILE_NAME="nightwatch-qwen35-0.8b.Modelfile"
      EXPECTED_SHA256="189ebd0832b61bc5001524fa8c0e1595cd726fea4138b5e6ca2ee3b54f9ae9bb"
      EXPECTED_HF_MF_SHA256="7069bd67080d7b6b4b46fac888d9d1ba51cb3109e853c606719e6d573e3b25af"
      EXPECTED_REPO_MF_SHA256="38ab9cf06ef09a9d72c50af28fc9d1c7605056e587d5f117bf96a5e71ae0d48b"
      ;;
    tiny)
      MODEL_TAG="nightwatch-qwen3-0.6b"
      EXISTING_ALT_TAG="nightwatch-qwen3-0.6b-r3-q8"
      GGUF_NAME="nightwatch-qwen3-0.6b-r3-q8-q8_0.gguf"
      MODELFILE_NAME="nightwatch-qwen3-0.6b.Modelfile"
      EXPECTED_SHA256="b8d3fb3ef510cd67d8d79df482c9f29bce2f67bb51f32aef330460ae8504667d"
      EXPECTED_HF_MF_SHA256="c82b87f8bfa68c35d3f4b68812aa83a3cfa4d51a2de46a6ed7a506e626b76877"
      EXPECTED_REPO_MF_SHA256="83e384d343e96318655c41e3c52bb995a9cbd8e63ea13d7a4c6684e3d2024e35"
      ;;
    *)
      echo "Unknown model tier: $tier" >&2
      return 2
      ;;
  esac

  if [ "$FORCE_MODEL" != "1" ] && [ "$OLLAMA_RUNNING" = "1" ]; then
    if printf '%s\n' "$OLLAMA_LIST" | grep -Eq "^(${MODEL_TAG}|${EXISTING_ALT_TAG})(:latest)?[[:space:]]"; then
      echo "ok  specialist model already registered in Ollama ($MODEL_TAG / $EXISTING_ALT_TAG)"
      return 0
    fi
  fi

  GGUF_PATH=""
  if [ -n "$NIGHTWATCH_MODEL_DIR" ]; then
    GGUF_PATH="$(find "$NIGHTWATCH_MODEL_DIR" -maxdepth 3 -name "$GGUF_NAME" 2>/dev/null | head -n 1 || true)"
  fi
  if [ -z "$GGUF_PATH" ] && [ -n "$NIGHTWATCH_SRC_DIR" ] && [ -d "$NIGHTWATCH_SRC_DIR/../Nightwatch/models/artifacts" ]; then
    GGUF_PATH="$(find "$NIGHTWATCH_SRC_DIR/../Nightwatch/models/artifacts" -maxdepth 3 -name "$GGUF_NAME" 2>/dev/null | head -n 1 || true)"
  fi
  if [ -z "$GGUF_PATH" ]; then
    GGUF_PATH="$MODEL_CACHE/$GGUF_NAME"
    if [ -f "$GGUF_PATH" ]; then
      if ! verify_file_sha256 "$GGUF_PATH" "$EXPECTED_SHA256"; then
        echo "warn cached $GGUF_NAME failed SHA-256 check; re-downloading ..." >&2
        rm -f "$GGUF_PATH"
      else
        echo "ok  verified cached $GGUF_NAME (SHA-256)"
      fi
    fi
    if [ ! -f "$GGUF_PATH" ]; then
      GGUF_PART="$GGUF_PATH.part"
      echo "Downloading specialist weights ($GGUF_NAME) from $NIGHTWATCH_MODEL_BASE_URL ..."
      curl -fL --progress-bar -C - -o "$GGUF_PART" "$NIGHTWATCH_MODEL_BASE_URL/$GGUF_NAME"
      if ! verify_file_sha256 "$GGUF_PART" "$EXPECTED_SHA256"; then
        rm -f "$GGUF_PART"
        return 1
      fi
      mv "$GGUF_PART" "$GGUF_PATH"
      echo "ok  downloaded & verified $GGUF_NAME (SHA-256)"
    fi
  else
    verify_file_sha256 "$GGUF_PATH" "$EXPECTED_SHA256"
    echo "ok  using local weights $GGUF_PATH (SHA-256 verified)"
  fi

  MF_TPL=""
  if [ -n "$NIGHTWATCH_SRC_DIR" ] && [ -f "$NIGHTWATCH_SRC_DIR/models/modelfiles/$MODELFILE_NAME" ]; then
    MF_TPL="$NIGHTWATCH_SRC_DIR/models/modelfiles/$MODELFILE_NAME"
    verify_file_sha256 "$MF_TPL" "$EXPECTED_REPO_MF_SHA256"
  else
    MF_TPL="$TMPDIR/$MODELFILE_NAME"
    if curl -fsSL -o "$MF_TPL" "$NIGHTWATCH_MODEL_BASE_URL/modelfiles/$MODELFILE_NAME" 2>/dev/null; then
      if ! verify_file_sha256 "$MF_TPL" "$EXPECTED_HF_MF_SHA256"; then
        rm -f "$MF_TPL"
        return 1
      fi
    else
      curl -fsSL -o "$MF_TPL" "https://raw.githubusercontent.com/$NIGHTWATCH_REPO/main/models/modelfiles/$MODELFILE_NAME"
      if ! verify_file_sha256 "$MF_TPL" "$EXPECTED_REPO_MF_SHA256"; then
        rm -f "$MF_TPL"
        return 1
      fi
    fi
  fi

  RENDERED_MF="$MODEL_CACHE/${MODEL_TAG}.Modelfile"
  awk -v p="$GGUF_PATH" 'NR==1 && /^FROM / {print "FROM " p; next} {print}' "$MF_TPL" > "$RENDERED_MF"

  if [ "$OLLAMA_RUNNING" = "1" ]; then
    echo "Registering $MODEL_TAG in local Ollama ..."
    ollama create "$MODEL_TAG" -f "$RENDERED_MF"
    echo "ok  registered $MODEL_TAG in Ollama"
    OLLAMA_LIST="$(ollama list 2>/dev/null || true)"
  else
    echo "warn Ollama daemon is not running; weights verified and cached at $GGUF_PATH"
    echo "note Start Ollama ('ollama serve' or open the Ollama app), then run:"
    echo "     ollama create $MODEL_TAG -f $RENDERED_MF"
  fi
}

# 4. Register specialist model(s) in local Ollama (if installed and not skipped).
if [ "$SKIP_MODEL" != "1" ]; then
  if ! command -v ollama >/dev/null 2>&1; then
    echo "warn ollama not found on PATH; install Ollama from https://ollama.com then run:"
    echo "     curl -fsSL https://raw.githubusercontent.com/$NIGHTWATCH_REPO/main/install.sh | sh -s -- --model-only --model $MODEL_TIER"
    echo "     (or download GGUF + Modelfile directly from https://huggingface.co/barbarosydev/nightwatch-r3-gguf)"
  else
    OLLAMA_RUNNING="0"
    OLLAMA_LIST=""
    if OLLAMA_LIST="$(ollama list 2>/dev/null)"; then
      OLLAMA_RUNNING="1"
    fi
    for tier in $TIERS_TO_INSTALL; do
      install_model_tier "$tier"
    done
  fi
fi

# 5. Run preflight doctor (only against the managed install binary, never an arbitrary PATH entry).
if [ -x "$BIN_DIR/nightwatch" ]; then
  NIGHTWATCH_HOME="$NIGHTWATCH_HOME" "$BIN_DIR/nightwatch" doctor || true
fi
