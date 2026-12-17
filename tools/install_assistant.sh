#!/usr/bin/env bash
# CyberShield DFIR: installs the optional local assistant (v5.5) for YOUR user (not root):
#   llama.cpp's prebuilt llama-server (Ubuntu x64, CPU) from github.com/ggml-org/llama.cpp, checked against GitHub's SHA-256,
#   and the Qwen3.5-4B Q4_K_M model from Hugging Face, checked against its published SHA-256,
# into ~/.local/share/cybershield/assistant, then runs: cybershield --assistant-setup.
# Optional argument: CPU threads (default: CyberShield counts the physical performance cores). Re-running it
# reconfigures the service without downloading again (the files are kept and their SHA-256 checked again).
# Needs: gh (signed in), curl, tar or unzip, sha256sum. About 3.2 GB of downloads. MIT License | no warranty.
set -euo pipefail

MODEL_URL="https://huggingface.co/bartowski/Qwen_Qwen3.5-4B-GGUF/resolve/main/Qwen_Qwen3.5-4B-Q4_K_M.gguf"
MODEL_SHA="13c16f426047e2de38cd075bdade4a7bcbc8c774384876f677740cda65f8a983"
MODEL_SIZE=3013027808
DIR="${CYBERSHIELD_ASSISTANT_DIR:-$HOME/.local/share/cybershield/assistant}"
THREADS="${1:-}"

[ "$(id -u)" -ne 0 ] || { echo "Run it as your normal user, without sudo." >&2; exit 1; }
for t in gh curl sha256sum python3; do command -v "$t" >/dev/null || { echo "Missing: $t" >&2; exit 1; }; done
mkdir -p "$DIR" && chmod 700 "$DIR" && cd "$DIR"

echo "== llama.cpp (llama-server)"
# A pinned release, the one CyberShield was tested with, so an install can be repeated byte for byte (reproducible;
# OpenSSF Scorecard 'Pinned-Dependencies'). LLAMA_TAG=latest takes the newest release with an Ubuntu x64 CPU build.
LLAMA_TAG="${LLAMA_TAG:-b13269}"
if [ "$LLAMA_TAG" = "latest" ]; then RELEASES='repos/ggml-org/llama.cpp/releases?per_page=15'
else RELEASES="repos/ggml-org/llama.cpp/releases/tags/$LLAMA_TAG"; fi
# GitHub's own SHA-256 of the file is checked after the download.
read -r TAG ASSET DIGEST < <(gh api "$RELEASES" | python3 -c '
import json, re, sys
data = json.load(sys.stdin)
for rel in (data if isinstance(data, list) else [data]):
    for a in rel.get("assets", []):
        if re.fullmatch(r"llama-.*-bin-ubuntu-x64\.(tar\.gz|zip)", a["name"]) and (a.get("digest") or "").startswith("sha256:"):
            print(rel["tag_name"], a["name"], a["digest"][7:]); sys.exit(0)
sys.exit("no Ubuntu x64 build with a SHA-256 in that release")')
echo "   release $TAG, $ASSET"
if [ ! -d "llama-$TAG" ]; then
  rm -rf dl && mkdir dl
  gh release download "$TAG" -R ggml-org/llama.cpp -p "$ASSET" -D dl
  echo "$DIGEST  dl/$ASSET" | sha256sum -c -
  mkdir "llama-$TAG.tmp"
  case "$ASSET" in
    *.zip) unzip -q "dl/$ASSET" -d "llama-$TAG.tmp" ;;
    *) tar -xzf "dl/$ASSET" -C "llama-$TAG.tmp" --no-same-owner ;;
  esac
  mv "llama-$TAG.tmp" "llama-$TAG" && rm -rf dl
fi
SERVER="$(find "$DIR/llama-$TAG" -type f -name llama-server | head -1)"
[ -n "$SERVER" ] || { echo "llama-server not found in $ASSET" >&2; exit 1; }
chmod +x "$SERVER"
if ldd "$SERVER" | grep -q "not found"; then
  ldd "$SERVER" | grep "not found" >&2
  echo "A library is missing (usually: sudo apt install libgomp1). Install it and run this again." >&2; exit 1
fi
"$SERVER" --version 2>&1 | head -2

echo "== model Qwen3.5-4B Q4_K_M (about 2.8 GiB)"
M="$DIR/Qwen_Qwen3.5-4B-Q4_K_M.gguf"
if [ ! -f "$M" ] || [ "$(stat -c %s "$M")" -ne "$MODEL_SIZE" ]; then
  curl -fL --proto '=https' --retry 3 -C - -o "$M.part" "$MODEL_URL"
  mv "$M.part" "$M"
fi
echo "$MODEL_SHA  $M" | sha256sum -c -
chmod 600 "$M"

echo "== service"
if [ -n "$THREADS" ]; then
  cybershield --assistant-setup --server "$SERVER" --model "$M" --threads "$THREADS"
else
  cybershield --assistant-setup --server "$SERVER" --model "$M"
fi
for _ in $(seq 1 60); do cybershield --assistant-status >/dev/null 2>&1 && break; sleep 2; done
cybershield --assistant-status
