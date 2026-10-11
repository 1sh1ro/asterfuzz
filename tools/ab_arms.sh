#!/bin/bash
# Three-arm coverage comparison: does steering help, measured with the
# fs-filtered baseline-subtracted signal of FINDINGS_LEDGER.md §1b?
#
# Each arm is one 300 s run of the same binary against the same ISO, the same
# 10 seeds and the same deterministic image fixtures; they differ only in the
# coverage rule:
#
#   mo     measure-only   -- blobs collected and reported, novelty never keeps
#                            an input (the blind arm's selection behaviour)
#   fs     fs-only        -- filter 10aster_core2fs + subtract the boot baseline
#   whole  whole-kernel   -- the historical signal (no filter, no baseline)
#
# Run on tabby-14 from /home/ubuntu/af14. It expects:
#   basecase/minicov/2.raw   baseline blob (an empty program's boot, same ISO)
#   ab_seeds/                the 10 seed programs
#   basecase/work/           workdir template (asterfuzz.iso + images)
set -u
cd /home/ubuntu/af14/engine

run_arm() {
  name=$1
  base=/home/ubuntu/af14/ab_$name
  rm -rf "$base"; mkdir -p "$base/work" "$base/out" "$base/mc"
  cp /home/ubuntu/af14/basecase/work/asterfuzz.iso \
     /home/ubuntu/af14/basecase/work/disk.img \
     /home/ubuntu/af14/basecase/work/ops.img \
     /home/ubuntu/af14/basecase/work/seed_ext2.img "$base/work/"
  echo "=== arm $name start $(date +%H:%M:%S) filter=[${FS_FILTER:-}] baseline=[${FS_BASELINE:-}] mo=[${MO:-}] ==="
  export ASTERFUZZ_ACCEL=kvm \
         ASTERFUZZ_WORKDIR="$base/work" \
         ASTERFUZZ_MINICOV="$base/mc" \
         ASTERFUZZ_MON_SOCK="$base/mon.sock" \
         ASTERFUZZ_LLVM_PROFDATA=/home/ubuntu/af14/llvm-profdata \
         ASTERFUZZ_LD_LIBRARY_PATH=/home/ubuntu/af14
  # Unset first: an exported-but-empty variable is how an arm accidentally
  # inherits the previous arm's setting.
  unset ASTERFUZZ_COV_FILTER ASTERFUZZ_COV_BASELINE ASTERFUZZ_COV_MEASURE_ONLY
  [ -n "${FS_FILTER:-}" ]   && export ASTERFUZZ_COV_FILTER="$FS_FILTER"
  [ -n "${FS_BASELINE:-}" ] && export ASTERFUZZ_COV_BASELINE="$FS_BASELINE"
  [ -n "${MO:-}" ]          && export ASTERFUZZ_COV_MEASURE_ONLY=1
  ./target/release/asterafl \
      -seeds /home/ubuntu/af14/ab_seeds \
      -table /home/ubuntu/af14/syscalls.txt \
      -oracle /home/ubuntu/af14/engine/oracle_bridge.py \
      -out "$base/out" -t 300 -seed 0 > "$base/log" 2>&1
  echo "=== arm $name done $(date +%H:%M:%S) ==="
  # Offline cross-check of the arm's fs union with an independent parser.
  python3 /home/ubuntu/af14/fsreplay.py "$base/mc" --stride 8 > "$base/fsreplay.log" 2>&1
}

FS_FILTER=10aster_core2fs FS_BASELINE=/home/ubuntu/af14/basecase/minicov/2.raw MO=1 run_arm mo
FS_FILTER=10aster_core2fs FS_BASELINE=/home/ubuntu/af14/basecase/minicov/2.raw run_arm fs
run_arm whole
echo "ARMS DONE"
