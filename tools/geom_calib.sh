#!/bin/bash
# Calibrate geometry candidate images: one empty-program boot each, then keep
# the ones whose fs coverage is not already in the union (FINDINGS_LEDGER §1c).
#
# Produces:
#   geom_kept.txt     kept candidates, in calibration order
#   geom_pool/fix*.img  pristine (fix0) + kept, ready for ASTERFUZZ_NO_FIXBUILD
#   geom_baseline.txt   colon-separated calibration blobs for ASTERFUZZ_COV_BASELINE
set -u
AF=/home/ubuntu/af14
CAND="deep wide manydirs names sizes bigfile links symlinks xattr bigholes"

mkdir -p "$AF/empty_seeds"
cp -f "$AF/basecase/seeds/empty.prog" "$AF/empty_seeds/" 2>/dev/null

echo "=== mint ==="
python3 "$AF/mkgeom.py" "$AF/geom"

run_cal() {  # $1 = label, $2 = image path
  local name=$1
  local img=$2
  local base="$AF/cal_$name"
  rm -rf "$base"; mkdir -p "$base/work" "$base/out" "$base/mc" "$base/fix"
  cp "$img" "$base/work/seed_ext2.img"
  cp "$AF/basecase/work/asterfuzz.iso" "$AF/basecase/work/disk.img" \
     "$AF/basecase/work/ops.img" "$base/work/"
  ( cd "$AF/engine"
    ASTERFUZZ_ACCEL=kvm ASTERFUZZ_WORKDIR="$base/work" ASTERFUZZ_MINICOV="$base/mc" \
    ASTERFUZZ_MON_SOCK="$base/mon.sock" ASTERFUZZ_LLVM_PROFDATA="$AF/llvm-profdata" \
    ASTERFUZZ_LD_LIBRARY_PATH="$AF" ASTERFUZZ_COV_FILTER=10aster_core2fs \
    ASTERFUZZ_FIXDIR="$base/fix" ASTERFUZZ_NO_FIXBUILD=1 \
    ./target/release/asterafl -seeds "$AF/empty_seeds" -table "$AF/syscalls.txt" \
      -oracle "$AF/engine/oracle_bridge.py" -out "$base/out" -n 0 -seed 0 > "$base/log" 2>&1 )
  if [ -f "$base/mc/1.raw" ]; then
    python3 "$AF/blobnames.py" "$base/mc/1.raw" | LC_ALL=C sort -u > "$base/names.txt"
  else
    : > "$base/names.txt"
  fi
  wc -l < "$base/names.txt" | tr -d ' '
}

: > "$AF/geom_union.txt"
: > "$AF/geom_kept.txt"
: > "$AF/geom_baseline.txt"
printf "%-10s %8s %8s %s\n" image fs_cover added kept

cal_one() {  # $1 = label, $2 = image path
  local name=$1 img=$2 n added
  n=$(run_cal "$name" "$img")
  added=$(LC_ALL=C comm -13 "$AF/geom_union.txt" "$AF/cal_$name/names.txt" | wc -l | tr -d ' ')
  if [ "$added" -gt 0 ]; then
    LC_ALL=C sort -u -m "$AF/geom_union.txt" "$AF/cal_$name/names.txt" -o "$AF/geom_union.txt"
    if [ "$name" != "pristine" ]; then
      echo "$name" >> "$AF/geom_kept.txt"
    fi
    printf "%-10s %8s %8s %s\n" "$name" "$n" "$added" "KEEP"
  else
    printf "%-10s %8s %8s %s\n" "$name" "$n" "$added" "-"
  fi
}

# pristine first: it defines the baseline every candidate must beat
cal_one pristine "$AF/basecase/work/seed_ext2.img"
for name in $CAND; do
  img="$AF/geom/$name.img"
  [ -f "$img" ] || { printf "%-10s %8s %8s %s\n" "$name" "-" "-" "missing"; continue; }
  cal_one "$name" "$img"
done

n_union=$(wc -l < "$AF/geom_union.txt" | tr -d ' ')
echo "=== union over pool: $n_union fs functions ==="

# pool for the program phase: fix0 pristine, then kept candidates
pool="$AF/geom_pool"; rm -rf "$pool"; mkdir -p "$pool"
cp "$AF/basecase/work/seed_ext2.img" "$pool/fix0.img"
i=1
while read -r name; do
  cp "$AF/geom/$name.img" "$pool/fix$i.img"
  i=$((i + 1))
done < "$AF/geom_kept.txt"

# baseline blobs: pristine + kept
printf "%s" "$AF/cal_pristine/mc/1.raw" > "$AF/geom_baseline.txt"
while read -r name; do
  printf ":%s" "$AF/cal_$name/mc/1.raw" >> "$AF/geom_baseline.txt"
done < "$AF/geom_kept.txt"
echo "=== pool: $(ls "$pool" | wc -l) images; kept: $(tr '\n' ' ' < "$AF/geom_kept.txt") ==="
echo CALIB DONE
