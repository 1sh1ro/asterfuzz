#!/bin/bash
# A/B of the finding-driven keep rule (engine README "Coverage filtering").
#
#   fk_on   guided arm, default keep rule: feature novelty OR a finding the
#           run has not seen yet
#   fk_off  the same run with ASTERFUZZ_KEEP_ON_FINDING=0: feature novelty
#           only (the §1e rule)
#
# Both arms auto-mint the same per-fixture baseline (the engine boots the
# empty program once per fixture; coverage is deterministic, so the minted
# unions are identical), which is why this script has no calibration pass —
# the covfix_ab.sh machinery it replaces.
#
# What to compare: distinct findings and time-to-nth-finding, NOT coverage
# unions. §1f measured coverage saturating (~+2% for 15x the boots) while
# findings kept scaling, which is the observation this knob exists to exploit.
# n=1 here is a smoke pair; the real adjudication is §1e's protocol — n >= 20
# paired instances per arm, one per -seed, launched the way
# newrun_campaign.sh launches its B arm.
set -u
AF=/home/ubuntu/af14
POOL=$AF/fixpool

run_arm() {  # $1 name, $2 keep value ("1" or "0")
  local name=$1 keep=$2
  local base=$AF/fk_$name
  rm -rf "$base"; mkdir -p "$base/work" "$base/out" "$base/mc"
  cp "$AF/basecase/work/asterfuzz.iso" "$AF/basecase/work/disk.img" \
     "$AF/basecase/work/ops.img" "$AF/basecase/work/seed_ext2.img" "$base/work/"
  echo "=== arm $name (KEEP_ON_FINDING=$keep) start $(date +%H:%M:%S) ==="
  ( cd "$AF/engine"
    ASTERFUZZ_ACCEL=kvm ASTERFUZZ_WORKDIR="$base/work" ASTERFUZZ_MINICOV="$base/mc" \
    ASTERFUZZ_MON_SOCK="$base/mon.sock" ASTERFUZZ_LLVM_PROFDATA="$AF/llvm-profdata" \
    ASTERFUZZ_LD_LIBRARY_PATH="$AF" ASTERFUZZ_COV_FILTER=10aster_core2fs \
    ASTERFUZZ_FIXDIR="$POOL" ASTERFUZZ_NO_FIXBUILD=1 ASTERFUZZ_ASTERINAS="$base/work" \
    ASTERFUZZ_KEEP_ON_FINDING=$keep \
    ./target/release/asterafl -seeds "$AF/ab_seeds" -table "$AF/syscalls.txt" \
      -oracle "$AF/engine/oracle_bridge.py" -out "$base/out" -t 3600 -seed 0 \
      > "$base/log" 2>&1 )
  echo "=== arm $name done $(date +%H:%M:%S) ==="
}

run_arm on  1
run_arm off 0

echo "=== summaries ==="
for a in on off; do
  echo "--- fk_$a"
  grep -oE "boots=[0-9]+ corpus=[0-9]+ distinct_findings=[0-9]+" "$AF/fk_$a/log" | head -1
  echo "kept-for-finding boots: $(grep -c "novel_findings=" "$AF/fk_$a/log")"
  echo "first FINDING at log line: $(grep -m1 -n "FINDING" "$AF/fk_$a/log" | cut -d: -f1)"
done
echo "=== per-signature diff (on vs off) ==="
for a in on off; do
  grep -oE "FINDING [^ :]+" "$AF/fk_$a/log" | sort -u > "/tmp/fk_$a.sigs"
done
LC_ALL=C comm -3 /tmp/fk_on.sigs /tmp/fk_off.sigs
echo FK DONE
