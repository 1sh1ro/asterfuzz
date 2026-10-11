#!/bin/bash
# A/B of the fixed coverage guidance (FINDINGS_LEDGER §1e).
#
# What changed in the engine, each piece taken from how AFL/Janus structure
# their feedback:
#   * features, not function booleans: entry counts and every region counter,
#     quantized into AFL's count_class_lookup8 buckets (the minicov analogue of
#     AFL's edge+hit-count map);
#   * AFL's queue discipline: round-robin over the pool (seeds stay in
#     rotation) instead of the tail-biased random draw;
#   * donor splice: re-issue a call another pool entry made, rebuilt against
#     this program's state (AFL's splice in the discrete program space);
#   * per-image baselines: every pool image's own empty-program boot is
#     pre-spent, so image-attributable coverage is not credited to programs.
#
# Arm A steers with that signal; arm B is the same run with novelty disabled
# (measure-only), so both arms produce coverage numbers under one measurement.
set -u
AF=/home/ubuntu/af14
POOL=$AF/fixpool
mkdir -p "$AF/empty_seeds"
cp -f "$AF/basecase/seeds/empty.prog" "$AF/empty_seeds/"

echo "=== build the fixture pool (deterministic, seed 1013) ==="
rm -rf "$POOL"; mkdir -p "$POOL"
( cd /home/ubuntu && python3 -m asterfuzz.fixtures "$AF/basecase/work/seed_ext2.img" "$POOL" 4 )

run_cal() {  # $1 label, $2 fixture index
  local label=$1
  local idx=$2
  local base="$AF/cf_$label"
  rm -rf "$base"; mkdir -p "$base/work" "$base/out" "$base/mc"
  cp "$AF/basecase/work/asterfuzz.iso" "$AF/basecase/work/disk.img" \
     "$AF/basecase/work/ops.img" "$AF/basecase/work/seed_ext2.img" "$base/work/"
  ( cd "$AF/engine"
    ASTERFUZZ_ACCEL=kvm ASTERFUZZ_WORKDIR="$base/work" ASTERFUZZ_MINICOV="$base/mc" \
    ASTERFUZZ_MON_SOCK="$base/mon.sock" ASTERFUZZ_LLVM_PROFDATA="$AF/llvm-profdata" \
    ASTERFUZZ_LD_LIBRARY_PATH="$AF" ASTERFUZZ_COV_FILTER=10aster_core2fs \
    ASTERFUZZ_FIXDIR="$POOL" ASTERFUZZ_NO_FIXBUILD=1 ASTERFUZZ_FIXTURE="$idx" \
    ./target/release/asterafl -seeds "$AF/empty_seeds" -table "$AF/syscalls.txt" \
      -oracle "$AF/engine/oracle_bridge.py" -out "$base/out" -n 0 -seed 0 > "$base/log" 2>&1 )
}

echo "=== calibrate the pool: one empty-program boot per image ==="
BASE_BLOBS=""
for i in 0 1 2 3 4; do
  run_cal fix$i $i
  printf "fix%d  " $i
  grep -oE "functions_covered=[0-9]+ .*features_covered=[0-9]+" "$AF/cf_fix$i/log" | head -1
  BASE_BLOBS="${BASE_BLOBS}${BASE_BLOBS:+:}$AF/cf_fix$i/mc/1.raw"
done

run_arm() {  # $1 name, $2 = "mo" to run measure-only (novelty disabled)
  local name=$1
  local base=$AF/cf_$name
  rm -rf "$base"; mkdir -p "$base/work" "$base/out" "$base/mc"
  cp "$AF/basecase/work/asterfuzz.iso" "$AF/basecase/work/disk.img" \
     "$AF/basecase/work/ops.img" "$AF/basecase/work/seed_ext2.img" "$base/work/"
  echo "=== arm $name start $(date +%H:%M:%S) extra=[${2:-}] ==="
  ( cd "$AF/engine"
    ASTERFUZZ_ACCEL=kvm ASTERFUZZ_WORKDIR="$base/work" ASTERFUZZ_MINICOV="$base/mc" \
    ASTERFUZZ_MON_SOCK="$base/mon.sock" ASTERFUZZ_LLVM_PROFDATA="$AF/llvm-profdata" \
    ASTERFUZZ_LD_LIBRARY_PATH="$AF" ASTERFUZZ_COV_FILTER=10aster_core2fs \
    ASTERFUZZ_COV_BASELINE="$BASE_BLOBS" \
    ASTERFUZZ_FIXDIR="$POOL" ASTERFUZZ_NO_FIXBUILD=1 \
    ${2:-} \
    ./target/release/asterafl -seeds "$AF/ab_seeds" -table "$AF/syscalls.txt" \
      -oracle "$AF/engine/oracle_bridge.py" -out "$base/out" -t 300 -seed 0 > "$base/log" 2>&1 )
  echo "=== arm $name done $(date +%H:%M:%S) ==="
}

run_arm guided ""
run_arm measure mo

echo "=== engine summaries ==="
for a in fix0 fix1 fix2 fix3 fix4 guided measure; do
  printf "%-8s " "$a"
  grep -oE "boots=[0-9]+ corpus=[0-9]+ distinct_findings=[0-9]+ .*coverage_dumps=[0-9]+/[0-9]+" \
    "$AF/cf_$a/log" | head -1
done

echo "=== offline feature cross-check (entry+region buckets, tools/blobfeatures.py) ==="
: > /tmp/pool_feats.txt
for i in 0 1 2 3 4; do python3 "$AF/blobfeatures.py" "$AF/cf_fix$i/mc/1.raw" all >> /tmp/pool_feats.txt; done
LC_ALL=C sort -u /tmp/pool_feats.txt -o /tmp/pool_feats.txt
pool_n=$(wc -l < /tmp/pool_feats.txt)
echo "pool baseline features: $pool_n"
for a in guided measure; do
  : > /tmp/arm_$a.feats
  for b in $AF/cf_$a/mc/*.raw; do python3 "$AF/blobfeatures.py" "$b" all >> /tmp/arm_$a.feats; done
  LC_ALL=C sort -u /tmp/arm_$a.feats -o /tmp/arm_$a.feats
  n=$(wc -l < /tmp/arm_$a.feats)
  add=$(LC_ALL=C comm -13 /tmp/pool_feats.txt /tmp/arm_$a.feats | wc -l)
  echo "$a: features_union=$n fuzzer_added_features=$add"
done
echo "=== findings ==="
for a in guided measure; do echo "--- $a"; grep -oE "FINDING [^ ]+" "$AF/cf_$a/log" | awk '{print $2}' | sort | uniq -c | sort -rn | head -12; done
echo CF DONE
