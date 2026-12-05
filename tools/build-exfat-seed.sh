#!/bin/bash
# Build the pristine exFAT seed image: mkfs.exfat plus the shared seed tree
# (`oracle/fs/base.py` SEED_TREE) copied in through a loop mount.
#
# This is what the engine's `-seedimg` takes with `-fs exfat`. exFAT has no
# populate-from-directory option (`mkfs.exfat` vs ext2's `mke2fs -d`), so the
# tree goes in through a loop mount, which needs root and a free loop device.
#
# Usage: bash tools/build-exfat-seed.sh [OUT]
#   OUT  where to write the image (default: engine/target/seed_exfat.img)
#
# Environment:
#   ASTERFUZZ_EXFAT_SEED  path to an image that already holds the tree; it is
#                         reused as-is and nothing is mounted. A prebuilt seed
#                         is the escape hatch for hosts without loop devices.
#   PATH                  needs mkfs.exfat (exfatprogs) and losetup/mount.
#
# Needs: root or CAP_SYS_ADMIN for the loop mount; exfatprogs. No Nix.
set -eu
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${1:-$ROOT/engine/target/seed_exfat.img}"
mkdir -p "$(dirname "$OUT")" && OUT="$(cd "$(dirname "$OUT")" && pwd)/$(basename "$OUT")"

SIZE_MB=8
# The engine binary that reads the seed back; built by `cargo build --release`.
ENGINE="${ASTERFUZZ_ENGINE:-$ROOT/engine/target/release/asterafl}"

TREE_DIR="$(mktemp -d /tmp/af-exfat-tree.XXXXXX)"
STAGE_MNT="$(mktemp -d /tmp/af-exfat-mnt.XXXXXX)"
trap 'rm -rf "$TREE_DIR" "$STAGE_MNT"' EXIT
python3 - "$ROOT" "$TREE_DIR" <<'PYEOF'
import re
import sys
sys.path.insert(0, sys.argv[1])
from pathlib import Path
from oracle.fs.base import SEED_TREE

# Every name goes in UPPERCASE, and that is not a style choice: Asterinas'
# exFAT driver hashes the stream name from the case it sees, while the
# on-disk hash covers the uppercased name (FINDINGS_LEDGER §3, dentry.rs:402).
# A lowercase entry fails the hash, `visit_sub_inodes` truncates the listing
# at the first failure, and the guest sees an empty root. The shared tree's
# lowercase names (`d1`, `f1`) are exactly what trips it; the same tree
# uppercased lists and reads correctly. The engine uppercases the path pool
# and every seed program's path variables for the same reason.
#
# The committed canary corpus names mkseed2's paths (`d1/a_rw`, `d3/s2`, ...),
# so the exFAT seed lays down the same names -- minus what exFAT cannot
# express: FIFOs, sockets and symlinks (mode high bits 0010/0140/0120).
# exFAT has no modes or owners either, so the permission ladder collapses
# to "the path exists"; that is the format, not a gap in the build.
stage = Path(sys.argv[2])
entries = {}
for rel, content in SEED_TREE.items():
    entries[rel] = content
for line in Path(sys.argv[1], "tools", "mkseed2.sh").read_text().splitlines():
    m = re.match(r"^add\s+(/\S+)\s+([0-7]+)\s", line)
    if not m:
        continue
    path, mode = m.group(1), int(m.group(2), 8)
    kind = mode & 0o170000
    if kind in (0o010000, 0o140000, 0o120000):   # FIFO, socket, symlink
        continue
    entries[path.lstrip("/")] = None if kind == 0o040000 else b""
for rel, content in sorted(entries.items(), key=lambda kv: kv[0]):
    up = rel.upper()
    d = stage / up
    if content is None:
        d.mkdir(parents=True, exist_ok=True)
    else:
        d.parent.mkdir(parents=True, exist_ok=True)
        if not d.exists():
            d.write_bytes(content)
PYEOF

# A seed handed in or left over from a previous build is reused when it holds
# the tree: the build needs loop devices, and a seed that already parses to
# the shared tree is byte-identical in meaning to a fresh one.
check_seed() {
    # The engine's own reader (`asterafl -lsseed`) is the one parser in the
    # repository now that the Python exFAT driver is gone; the builder uses
    # it so a seed it accepts is a seed the fuzzer will read the same way.
    local tree
    tree="$("$ENGINE" -lsseed "$1" 2>/dev/null)" || return 1
    printf '%s\n' "$tree" | grep -q '^D1/X ' || return 1
    printf '%s\n' "$tree" | grep -q '^F1 ' || return 1
    printf '%s\n' "$tree" | grep -q '^TOP '
}

if [ -n "${ASTERFUZZ_EXFAT_SEED:-}" ] && [ -f "$ASTERFUZZ_EXFAT_SEED" ]; then
    cp "$ASTERFUZZ_EXFAT_SEED" "$OUT.new" && cp "$OUT.new" "$OUT"
    rm -f "$OUT.new"
    echo "$OUT (reused ASTERFUZZ_EXFAT_SEED)"
    exit 0
fi
if [ -f "$OUT" ] && check_seed "$OUT"; then
    echo "$OUT (already holds the tree)"
    exit 0
fi

command -v mkfs.exfat >/dev/null || {
    echo "mkfs.exfat not found; install exfatprogs" >&2
    exit 2
}

# Find a loop device the losetup of this container can actually claim. The
# usual /dev/loop0-7 are often held by the host's snaps; losetup -f answers
# from its own namespace and can name a device that then fails to attach, so
# probe candidates directly until one attaches.
IMG="$(mktemp /tmp/af-exfat.XXXXXX.img)"
dd if=/dev/zero of="$IMG" bs=1M count="$SIZE_MB" status=none
mkfs.exfat "$IMG" >/dev/null

DEV=""
for i in $(seq 0 31); do
    N="/dev/loop$i"
    [ -e "$N" ] || mknod "$N" b 7 "$i" 2>/dev/null || true
    if losetup "$N" "$IMG" 2>/dev/null; then
        DEV="$N"
        break
    fi
done
[ -n "$DEV" ] || {
    echo "no free loop device; build the seed on a host with loop support" \
         "or set ASTERFUZZ_EXFAT_SEED to a prebuilt image" >&2
    rm -f "$IMG"
    exit 1
}

cleanup() {
    umount "$STAGE_MNT" 2>/dev/null || true
    losetup -d "$DEV" 2>/dev/null || true
    rm -f "$IMG"
}
trap 'cleanup; rm -rf "$TREE_DIR" "$STAGE_MNT"' EXIT

mount -t exfat "$DEV" "$STAGE_MNT"
cp -a "$TREE_DIR/." "$STAGE_MNT/"
sync
umount "$STAGE_MNT"
losetup -d "$DEV"
cp "$IMG" "$OUT"
rm -f "$IMG"
trap - EXIT

# The finished seed, read back by the engine: one parser, one truth.
"$ENGINE" -lsseed "$OUT" >&2 || {
    echo "engine could not read the seed it just built" >&2
    exit 1
}
echo "$OUT"
