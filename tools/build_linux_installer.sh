#!/usr/bin/env bash
# Builds the single-file Linux installer: dist/cybershield-dfir-linux-<version>.run
#
# The .run file is a bash script followed by a base64 tar.gz of exactly what install-linux.sh needs (engine, installer,
# uninstaller, compiled rules, ATT&CK layer, LICENSE). It checks its own payload (SHA-256) before running anything,
# then runs the normal installer, so every install-linux.sh option works unchanged.
# The archive is reproducible: same commit -> same file and the same SHA-256 (sorted entries, commit time, gzip -n).
#
# Usage: bash tools/build_linux_installer.sh [OUTPUT_DIR]      (default: dist/)
set -euo pipefail
umask 022   # file modes go into the archive: without this, a user with umask 002 (Mint, Ubuntu) builds a different .run

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${1:-$ROOT/dist}"
VERSION="$(sed -n 's/^__version__ = "\(.*\)"$/\1/p' "$ROOT/linux/cybershield_linux.py")"
[ -n "$VERSION" ] || { echo "[ERROR] cannot read __version__ from linux/cybershield_linux.py" >&2; exit 1; }
FILES=(LICENSE NOTICE DISCLAIMER.md linux/cybershield_linux.py linux/install-linux.sh linux/uninstall-linux.sh linux/audit/cybershield.rules linux/cybershield.svg
       rules/sigma_rules.json rules/learn/linux.json rules/learn/glossary.json rules/learn/playbooks.json rules/learn/academy.json rules/learn/cases.json rules/learn/controls.json rules/learn/explanations.json rules/learn/citations.json rules/learn/host.json rules/content.json rules/yara/cybershield_base.yar tools/content_pack.py rules/references.json integrations/attack/cybershield_layer.json
       integrations/attack/attack_groups.json integrations/attack/LICENSE-ATTACK.txt)
# Time of the last commit that changed a bundled file (author date, kept by git am): a docs-only commit does not
# change the installer, so a release's .run can be rebuilt from its tag byte for byte.
EPOCH="$(git -C "$ROOT" log -1 --format=%at -- "${FILES[@]}" 2>/dev/null || true)"
EPOCH="${EPOCH:-0}"

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
for f in "${FILES[@]}"; do
    [ -f "$ROOT/$f" ] || { echo "[ERROR] missing $f" >&2; exit 1; }
    install -D -m 0644 "$ROOT/$f" "$STAGE/$f"
done
chmod 0755 "$STAGE"/linux/*.sh "$STAGE/linux/cybershield_linux.py"
(cd "$STAGE" && LC_ALL=C sha256sum "${FILES[@]}" > PAYLOAD.sha256 && chmod 0644 PAYLOAD.sha256)

tar --sort=name --mtime="@$EPOCH" --owner=0 --group=0 --numeric-owner -C "$STAGE" -cf - PAYLOAD.sha256 "${FILES[@]}" \
    | gzip -9n > "$STAGE/payload.tar.gz"
PAYLOAD_SHA="$(sha256sum "$STAGE/payload.tar.gz" | cut -d' ' -f1)"

mkdir -p "$OUT_DIR"
OUT="$OUT_DIR/cybershield-dfir-linux-$VERSION.run"
{
    sed -e "s/@VERSION@/$VERSION/g" -e "s/@PAYLOAD_SHA256@/$PAYLOAD_SHA/" <<'HEADER'
#!/usr/bin/env bash
# CyberShield DFIR v@VERSION@ — single-file Linux installer (self-extracting)
# License: MIT | Educational & lab use only (no warranties) | Built with AI assistance (Claude, by Anthropic)
#
#   sudo bash cybershield-dfir-linux-@VERSION@.run [installer options]   install (same options as install-linux.sh, e.g.
#        --yes --lang PT --profile 7 --auto-open 7 --net-dir /media/veracrypt1/Logs_Linux --add-user alice --no-notify)
#   sudo bash cybershield-dfir-linux-@VERSION@.run --uninstall           remove (asks before deleting the vault)
#   bash cybershield-dfir-linux-@VERSION@.run --check                    verify the embedded files, install nothing
#   bash cybershield-dfir-linux-@VERSION@.run --extract DIR              unpack into DIR to read the code first
#   bash cybershield-dfir-linux-@VERSION@.run --installer-help           options of the installer
set -euo pipefail

VERSION="@VERSION@"
PAYLOAD_SHA256="@PAYLOAD_SHA256@"
SELF="$(readlink -f "$0")"

payload() { sed -n '/^__CYBERSHIELD_PAYLOAD__$/,$p' "$SELF" | tail -n +2 | base64 -d; }

verify_payload() {
    local got
    got="$(payload | sha256sum | cut -d' ' -f1)" || got=""
    if [ "$got" != "$PAYLOAD_SHA256" ]; then
        echo "[ERROR] The embedded files are damaged or were modified (SHA-256 $got, expected $PAYLOAD_SHA256)." >&2
        echo "        Download the installer again and compare it with the checksum published with the release." >&2
        exit 1
    fi
}

unpack() { # unpack DIR, then check every file against the list built into the archive
    payload | tar -xzf - --no-same-owner -C "$1"
    (cd "$1" && sha256sum --quiet -c PAYLOAD.sha256) || { echo "[ERROR] file check failed after unpacking." >&2; exit 1; }
}

MODE=install
case "${1:-}" in
    --check)          MODE=check ;;
    --extract)        MODE=extract; [ -n "${2:-}" ] || { echo "Usage: $0 --extract DIR" >&2; exit 2; } ;;
    --uninstall)      MODE=uninstall; shift ;;
    --installer-help) MODE=help ;;
    -h|--help)        sed -n '2,11p' "$SELF"; exit 0 ;;
esac

for cmd in base64 tar gzip sha256sum; do
    command -v "$cmd" >/dev/null || { echo "[ERROR] '$cmd' is required." >&2; exit 1; }
done
verify_payload

case "$MODE" in
    check)
        echo "[OK] CyberShield DFIR v$VERSION installer: embedded files intact (payload SHA-256 $PAYLOAD_SHA256)."
        payload | tar -tzf - | sed 's/^/     /'
        exit 0 ;;
    extract)
        mkdir -p "$2"; unpack "$2"
        echo "[OK] Unpacked into $2 (files listed in $2/PAYLOAD.sha256)."
        exit 0 ;;
esac

if [ "$MODE" = help ]; then
    payload | tar -xzOf - linux/install-linux.sh | sed -n '2,9p'
    exit 0
fi
if [ "$(id -u)" -ne 0 ]; then
    if [ "$MODE" = uninstall ]; then exec sudo bash "$SELF" --uninstall "$@"; fi
    exec sudo bash "$SELF" "$@"
fi
WORK="$(mktemp -d /tmp/cybershield-install.XXXXXX)"   # 0700, root only
trap 'rm -rf "$WORK"' EXIT
unpack "$WORK"
echo "[OK] CyberShield DFIR v$VERSION: embedded files verified."
rc=0
if [ "$MODE" = uninstall ]; then
    bash "$WORK/linux/uninstall-linux.sh" "$@" || rc=$?
else
    bash "$WORK/linux/install-linux.sh" "$@" || rc=$?
fi
exit "$rc"
HEADER
    echo "__CYBERSHIELD_PAYLOAD__"
    base64 -w 76 "$STAGE/payload.tar.gz"
} > "$OUT"
chmod 0755 "$OUT"
(cd "$OUT_DIR" && sha256sum "$(basename "$OUT")" > "$(basename "$OUT").sha256")
echo "[OK] $OUT ($(du -h "$OUT" | cut -f1)), SHA-256 $(cut -d' ' -f1 "$OUT.sha256")"
