#!/usr/bin/env bash
# Build up to 4 self-contained macOS Apple Silicon per-model Nightwatch bundles in dist/.
# Each bundle contains: bin/nightwatch + lib/libchdb.so + model/<name>.gguf + model/Modelfile + install.sh
# Usage:
#   bash scripts/package-macos.sh            # builds all 4 tiers
#   bash scripts/package-macos.sh tiny       # builds a single tier (tiny|small|balanced|default)
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="$ROOT_DIR/dist"
MODEL_ROOT="${NIGHTWATCH_MODEL_DIR:-$ROOT_DIR/../Nightwatch/models/artifacts}"
LIB_PATH="${CHDB_LIB_PATH:-$ROOT_DIR/.nightwatch/lib/libchdb.so}"

if [[ ! -f "$LIB_PATH" && -f "$HOME/.nightwatch/lib/libchdb.so" ]]; then
  LIB_PATH="$HOME/.nightwatch/lib/libchdb.so"
fi
if [[ ! -f "$LIB_PATH" ]]; then
  echo "ERROR: libchdb.so not found; run 'task setup:chdb' first." >&2
  exit 1
fi

echo "Building macOS arm64 nightwatch binary ..."
mkdir -p "$ROOT_DIR/bin" "$DIST_DIR"
(cd "$ROOT_DIR" && GOOS=darwin GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -o bin/nightwatch ./cmd/nightwatch)

TIERS=("tiny" "small" "balanced" "default")
if [[ "${1:-}" != "" ]]; then
  TIERS=("$1")
fi

package_tier() {
  local tier="$1"
  local tag="" gguf="" mf=""
  case "$tier" in
    tiny)
      tag="nightwatch-qwen3-0.6b"
      gguf="nightwatch-qwen3-0.6b-r3-q8-q8_0.gguf"
      mf="nightwatch-qwen3-0.6b.Modelfile"
      ;;
    small)
      tag="nightwatch-qwen35-0.8b"
      gguf="nightwatch-qwen35-0.8b-r3-q8-q8_0.gguf"
      mf="nightwatch-qwen35-0.8b.Modelfile"
      ;;
    balanced)
      tag="nightwatch-qwen35-2b"
      gguf="nightwatch-qwen35-2b-r3-q5-q5_k_m.gguf"
      mf="nightwatch-qwen35-2b.Modelfile"
      ;;
    default)
      tag="nightwatch-gemma4-e2b"
      gguf="nightwatch-gemma4-e2b-r3-q5-q5_k_m.gguf"
      mf="nightwatch-gemma4-e2b.Modelfile"
      ;;
    *)
      echo "Unknown tier: $tier" >&2
      exit 2
      ;;
  esac

  local gguf_src
  gguf_src="$(find "$MODEL_ROOT" -maxdepth 3 -name "$gguf" 2>/dev/null | head -n 1 || true)"
  if [[ -z "$gguf_src" ]]; then
    echo "ERROR: $gguf not found under $MODEL_ROOT" >&2
    exit 1
  fi

  local stage="$DIST_DIR/nightwatch-darwin-arm64-$tier"
  rm -rf "$stage"
  mkdir -p "$stage/bin" "$stage/lib" "$stage/model"

  cp "$ROOT_DIR/bin/nightwatch" "$stage/bin/nightwatch"
  cp "$LIB_PATH" "$stage/lib/libchdb.so"
  cp "$gguf_src" "$stage/model/$gguf"
  sed "s|{{GGUF_PATH}}|./$gguf|g" "$ROOT_DIR/models/modelfiles/$mf" > "$stage/model/Modelfile"

  cat > "$stage/install.sh" <<EOF
#!/bin/sh
# Self-contained offline Nightwatch installer ($tier -> $tag)
set -eu
DIR="\$(cd "\$(dirname "\$0")" && pwd)"
HOME_DIR="\${NIGHTWATCH_HOME:-\$HOME/.nightwatch}"
mkdir -p "\$HOME_DIR/bin" "\$HOME_DIR/lib" "\$HOME_DIR/models"
cp "\$DIR/bin/nightwatch" "\$HOME_DIR/bin/nightwatch"
cp "\$DIR/lib/libchdb.so" "\$HOME_DIR/lib/libchdb.so"
chmod 755 "\$HOME_DIR/bin/nightwatch" "\$HOME_DIR/lib/libchdb.so"
if command -v codesign >/dev/null 2>&1; then
  codesign -f -s - "\$HOME_DIR/lib/libchdb.so" >/dev/null 2>&1 || true
fi
LINKED=""
case ":\${PATH:-}:" in
  *":\$HOME_DIR/bin:"*)
    LINKED="\$HOME_DIR/bin/nightwatch"
    echo "ok  \$HOME_DIR/bin is already on PATH"
    ;;
esac
if [ -z "\$LINKED" ]; then
  for cand in /opt/homebrew/bin /usr/local/bin "\$HOME/.local/bin" "\$HOME/bin"; do
    case ":\${PATH:-}:" in
      *":\$cand:"*)
        if [ ! -d "\$cand" ] && [ "\$cand" = "\$HOME/.local/bin" ]; then
          mkdir -p "\$cand" 2>/dev/null || true
        fi
        if [ -d "\$cand" ] && [ -w "\$cand" ]; then
          ln -sf "\$HOME_DIR/bin/nightwatch" "\$cand/nightwatch"
          LINKED="\$cand/nightwatch"
          echo "ok  linked \$LINKED -> \$HOME_DIR/bin/nightwatch"
          break
        fi
        ;;
    esac
  done
fi
if [ -z "\$LINKED" ]; then
  echo "note add to your shell profile: export PATH=\"\$HOME_DIR/bin:\\\$PATH\""
fi
if command -v ollama >/dev/null 2>&1; then
  echo "Importing $tag into local Ollama ..."
  (cd "\$DIR/model" && ollama create "$tag" -f Modelfile)
else
  echo "warn ollama not found; install Ollama then run: (cd \$DIR/model && ollama create $tag -f Modelfile)"
fi
NIGHTWATCH_HOME="\$HOME_DIR" "\$HOME_DIR/bin/nightwatch" doctor || true
EOF
  chmod +x "$stage/install.sh"

  local out_tar="$DIST_DIR/nightwatch-darwin-arm64-$tier.tar.gz"
  tar -czf "$out_tar" -C "$DIST_DIR" "nightwatch-darwin-arm64-$tier"
  rm -rf "$stage"
  shasum -a 256 "$out_tar" > "$out_tar.sha256"
  echo "ok  packaged $out_tar ($(du -h "$out_tar" | awk '{print $1}'))"
}

for tier in "${TIERS[@]}"; do
  package_tier "$tier"
done
