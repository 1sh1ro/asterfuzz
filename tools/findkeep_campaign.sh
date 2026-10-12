#!/bin/bash
# The 10-pair adjudication of the finding-driven keep rule (FINDINGS_LEDGER 1h).
#
# Each pair runs the same seed twice, once with the default keep rule
# (feature novelty OR a finding new to the run) and once with
# ASTERFUZZ_KEEP_ON_FINDING=0 (novelty only), for one hour, same ISO, same
# pre-minted fixture pool, same seeds. Both arms auto-mint the same baselines
# (the empty-program per-fixture boot), which is why there is no calibration
# pass here -- unlike covfix_ab.sh, whose machinery this replaces.
#
#   ./findkeep_campaign.sh launch [budget_s] [n_pairs]   # default 3600 10
#   ./findkeep_campaign.sh status
#   ./findkeep_campaign.sh summarize
#
# What to compare is the paired per-axis table summarize prints; the verdict
# that came out of n=10 at 1 h is in the ledger and is NOT "on finds more" --
# read 1h before re-running this at the same budget.
set -u
AF=/home/ubuntu/af14
# POOL defaults to the field-mutation pool of every campaign so far; the S2
# depth pool (tools/mkdepth_pool.sh -> $AF/depthfx) overrides it.
POOL="${POOL:-$AF/fixpool}"
BUDGET="${2:-3600}"
N="${3:-10}"
# TAG names the run's directories (fk2_* for a second independent sample;
# the default keeps the original fk10 layout for 1h's artifacts), SEEDBASE
# offsets the per-pair seeds -- the engine is deterministic, so re-running
# the same seeds measures nothing but determinism; a fresh sample wants a
# fresh offset.
TAG="${TAG:-fk}"
SEEDBASE="${SEEDBASE:-0}"
# SEEDS points the runner at a different corpus (the S1 depth-seed rebuild uses
# this); the seeds dir must have been generated against the same image the
# instance boots (basecase/work/seed_ext2.img).
SEEDS="${SEEDS:-$AF/ab_seeds}"

launch() {  # name rngseed keep
  local name=$1 rng=$2 keep=$3
  local base=$AF/${TAG}_${name}
  rm -rf "$base"; mkdir -p "$base/work" "$base/out" "$base/mc"
  cp "$AF/basecase/work/asterfuzz.iso" "$AF/basecase/work/disk.img" \
     "$AF/basecase/work/ops.img" "$AF/basecase/work/seed_ext2.img" "$base/work/"
  nohup env ASTERFUZZ_ACCEL=kvm ASTERFUZZ_WORKDIR="$base/work" \
    ASTERFUZZ_MINICOV="$base/mc" ASTERFUZZ_MON_SOCK="$base/mon.sock" \
    ASTERFUZZ_LLVM_PROFDATA="$AF/llvm-profdata" \
    ASTERFUZZ_LD_LIBRARY_PATH="$AF" ASTERFUZZ_COV_FILTER=10aster_core2fs \
    ASTERFUZZ_FIXDIR="$POOL" ASTERFUZZ_NO_FIXBUILD=1 ASTERFUZZ_ASTERINAS="$base/work" \
    ASTERFUZZ_KEEP_ON_FINDING=$keep \
    "$AF/engine/target/release/asterafl" -seeds "$SEEDS" \
      -table "$AF/syscalls.txt" -oracle "$AF/engine/oracle_bridge.py" \
      -out "$base/out" -t "$BUDGET" -seed "$rng" \
      > "$base/log" 2>&1 &
  echo "launched $name rng=$rng keep=$keep budget=${BUDGET}s"
}

case "${1:-}" in
launch)
  for i in $(seq 1 "$N"); do
    launch "on$i"  "$((SEEDBASE + i))" 1
    launch "off$i" "$((SEEDBASE + i))" 0
  done
  echo "ALL LAUNCHED $(date +%H:%M:%S)"
  ;;
status)
  for d in "$AF"/${TAG}_on* "$AF"/${TAG}_off*; do
    [ -f "$d/log" ] || continue
    printf "%-10s " "$(basename "$d")"
    grep -oE "\[ *[0-9]+/t[0-9]+s\]" "$d/log" | tail -1 || echo "(no iters yet)"
  done
  ;;
summarize)
  python3 - "$AF" "$TAG" <<'EOF'
import re, sys, statistics as st
from pathlib import Path
af, tag = Path(sys.argv[1]), sys.argv[2]
pairs = []
for i in range(1, 11):
    row = {}
    for arm in ("on", "off"):
        log = (af / f"{tag}_{arm}{i}" / "log").read_text()
        m = re.search(r"done: boots=(\d+) corpus=(\d+) distinct_findings=(\d+) "
                      r"functions_covered=(\d+) fuzzer_added=(\d+) "
                      r"features_covered=(\d+) fuzzer_added_features=(\d+)", log)
        row[arm] = tuple(int(x) for x in m.groups())
    pairs.append(row)
axes = [(1, "corpus"), (2, "distinct findings"), (4, "fns_added"),
        (6, "features_added")]
print(f"{'axis':<18} {'on':>7} {'off':>7} {'mean d':>8} {'median':>7} "
      f"{'on wins':>8} {'sd':>7}")
for k, name in axes:
    on = [p["on"][k] for p in pairs]; off = [p["off"][k] for p in pairs]
    d = [a - b for a, b in zip(on, off)]
    print(f"{name:<18} {st.mean(on):7.1f} {st.mean(off):7.1f} "
          f"{st.mean(d):+8.1f} {st.median(d):+7.1f} "
          f"{sum(1 for x in d if x > 0)}/10 {st.stdev(d):7.1f}")
on_b = st.mean([p["on"][0] for p in pairs]); off_b = st.mean([p["off"][0] for p in pairs])
print(f"\nboots on={on_b:.0f} off={off_b:.0f} (s/exec "
      f"{3600/on_b:.1f} vs {3600/off_b:.1f}; host co-tenancy applies to both)")
EOF
  ;;
*)
  sed -n '2,12p' "$0"; exit 2 ;;
esac
