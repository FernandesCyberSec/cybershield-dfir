#!/bin/sh
# Regenerates SHA256SUMS.txt from the files git tracks (never caches such as __pycache__).
# Usage: sh tools/update_checksums.sh        (run from anywhere inside the repository)
set -eu
cd "$(git rev-parse --show-toplevel)"
git ls-files -- linux windows rules tests tools emulation integrations | LC_ALL=C sort | xargs sha256sum > SHA256SUMS.txt
echo "[OK] SHA256SUMS.txt: $(wc -l < SHA256SUMS.txt) files"
