#!/bin/bash
# Collect coverage from the new-engine campaign (nr_A, nr_B1..15, nr_C1..4).
#
# For every instance: engine summary (its own numbers), boot count, then an
# offline union with the independent tools -- blobnames.py for functions,
# blobfeatures.py for features. Instances are processed in parallel; the
# campaign unions are merged across instances afterwards.
set -u
AF=/home/ubuntu/af14
OUT=$AF/nr_collect
mkdir -p "$OUT"

collect_one() {  # $1 = instance dir name
  local n=$1 d=$AF/nr_$1
  [ -d "$d" ] || return
  grep -oE "boots=[0-9]+ corpus=[0-9]+ distinct_findings=[0-9]+ .*coverage_dumps=[0-9]+/[0-9]+" \
    "$d/log" | head -1 > "$OUT/$n.summary"
  ls "$d"/mc/*.raw 2>/dev/null | wc -l > "$OUT/$n.boots"
  : > "$OUT/$n.fns"
  for b in "$d"/mc/*.raw; do python3 "$AF/blobnames.py" "$b"; done | LC_ALL=C sort -u > "$OUT/$n.fns"
  if [ "${2:-}" = "features" ]; then
    : > "$OUT/$n.feats"
    for b in "$d"/mc/*.raw; do python3 "$AF/blobfeatures.py" "$b" all; done | LC_ALL=C sort -u > "$OUT/$n.feats"
  fi
  echo "collected $n"
}

for n in A C1 C2 C3 C4; do collect_one "$n" features & done
for s in $(seq 1 15); do collect_one "B$s" & done
wait
echo "=== per-instance ==="
for n in A B1 B2 B3 B4 B5 B6 B7 B8 B9 B10 B11 B12 B13 B14 B15 C1 C2 C3 C4; do
  [ -f "$OUT/$n.summary" ] || continue
  printf "%-4s boots=%-5s fns_union=%-6s %s\n" "$n" \
    "$(cat "$OUT/$n.boots")" "$(wc -l < "$OUT/$n.fns")" "$(cat "$OUT/$n.summary")"
done
echo "=== arm unions ==="
cat "$OUT"/A.fns "$OUT"/B*.fns | LC_ALL=C sort -u > "$OUT/arm_B_plus_A.fns"
cat "$OUT"/C?.fns | LC_ALL=C sort -u > "$OUT/arm_C.fns"
for f in A arm_B_plus_A arm_C; do
  printf "%-16s fns_union=%s\n" "$f" "$(wc -l < "$OUT/$f.fns")"
done
if [ -f "$OUT/A.feats" ]; then
  printf "%-16s feats_union=%s\n" "A" "$(wc -l < "$OUT/A.feats")"
  cat "$OUT"/C?.feats 2>/dev/null | LC_ALL=C sort -u > "$OUT/arm_C.feats"
  printf "%-16s feats_union=%s\n" "arm_C" "$(wc -l < "$OUT/arm_C.feats")"
fi
echo COLLECT DONE
