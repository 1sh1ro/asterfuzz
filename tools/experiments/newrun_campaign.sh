#!/bin/bash
# Three-arm campaign on the new engine (features + AFL queue + splice +
# per-image baselines), collecting coverage for one hour per instance:
#
#   A     1 instance,  10 seeds, 5-image fixture pool   -- comparable with the
#                                                        old engine's 1-hour run
#   B1..15 15 instances, same config, different -seed   -- scale: ~8k boots
#   C1..4  4 instances,  10 seeds + 5 reader programs, content pool (pristine +
#                                                        xattr + 6 MB + 20 MB)
#
# Every instance gets its own workdir / blob dir / monitor socket / out dir and
# its own ASTERFUZZ_ASTERINAS (that path is QEMU's cwd and holds
# qemu_stderr.log, which would otherwise be shared and clobbered).
set -u
AF=/home/ubuntu/af14
cd "$AF/engine"

BL5=""
for i in 0 1 2 3 4; do BL5="${BL5}${BL5:+:}$AF/cf_fix$i/mc/1.raw"; done
BL4="$AF/cal_pristine/mc/1.raw:$AF/cal_xattr/mc/1.raw:$AF/cal_bigfile/mc/1.raw:$AF/cal_bigholes/mc/1.raw"

rm -rf "$AF/read_mix"; mkdir -p "$AF/read_mix"
cp "$AF"/ab_seeds/*.prog "$AF/read_mix/"
cp "$AF"/read_seeds/*.prog "$AF/read_mix/"

launch() {  # name fixdir baseline seedsdir rngseed budget
  local name=$1 fixdir=$2 baseline=$3 seeds=$4 rngseed=$5 budget=$6
  local base="$AF/nr_$name"
  rm -rf "$base"; mkdir -p "$base/work" "$base/out" "$base/mc"
  cp "$AF/basecase/work/asterfuzz.iso" "$AF/basecase/work/disk.img" \
     "$AF/basecase/work/ops.img" "$AF/basecase/work/seed_ext2.img" "$base/work/"
  nohup env ASTERFUZZ_ACCEL=kvm ASTERFUZZ_WORKDIR="$base/work" ASTERFUZZ_MINICOV="$base/mc" \
    ASTERFUZZ_MON_SOCK="$base/mon.sock" ASTERFUZZ_LLVM_PROFDATA="$AF/llvm-profdata" \
    ASTERFUZZ_LD_LIBRARY_PATH="$AF" ASTERFUZZ_COV_FILTER=10aster_core2fs \
    ASTERFUZZ_COV_BASELINE="$baseline" ASTERFUZZ_FIXDIR="$fixdir" \
    ASTERFUZZ_NO_FIXBUILD=1 ASTERFUZZ_ASTERINAS="$base/work" \
    ./target/release/asterafl -seeds "$seeds" -table "$AF/syscalls.txt" \
      -oracle "$AF/engine/oracle_bridge.py" -out "$base/out" -t "$budget" -seed "$rngseed" \
    > "$base/log" 2>&1 &
  echo "launched $name seeds=$(basename "$seeds") pool=$(basename "$fixdir") rng=$rngseed"
}

launch A   "$AF/fixpool" "$BL5" "$AF/ab_seeds"  0 3600
for s in $(seq 1 15); do launch "B$s" "$AF/fixpool" "$BL5" "$AF/ab_seeds" "$s" 3600; done
for i in 1 2 3 4; do launch "C$i" "$AF/cpool" "$BL4" "$AF/read_mix" "100$i" 3600; done
echo "ALL LAUNCHED $(date +%H:%M:%S)"
