#!/bin/bash
# Compact the campaign's raw coverage blobs without losing derivability.
#
# What is kept (all of it derivable offline, no re-run needed):
#   <dir>/merged.profdata      one indexed profile per instance (the union of
#                              its ~460 boots) -> per-instance line-level reports
#   nr_collect/campaign.profdata  the 20 instances merged -> the campaign's
#                              line-level report, one file
#   nr_collect/*.fns|*.feats   the per-instance function/feature name sets
#   nr_collect/campaign_sigs.txt  the 319-signature table
#   <dir>/log, <dir>/out       engine logs and the per-input consoles/programs
#   every 16th raw blob        a per-boot sample, for spot-checking a boot
#
# What goes: the other ~15/16 of the raw blobs (~100 GB). They are the most
# expensive thing to store and the cheapest to regenerate (~1 h wall for the
# whole campaign), and everything they were used for is preserved above.
set -u
AF=/home/ubuntu/af14
COV=$AF/llvm-cov-0707
PROF=$AF/llvm-profdata-0707
export LD_LIBRARY_PATH=$AF
cd "$AF"

echo "before: $(du -sh $AF | cut -f1)"

echo "=== merge each instance's blobs (parallel) ==="
for d in $AF/nr_A $AF/nr_B* $AF/nr_C*; do
  [ -d "$d/mc" ] || continue
  ( $PROF merge -o "$d/merged.profdata" "$d"/mc/*.raw > "$d/merge.log" 2>&1 ) &
done
wait
for d in $AF/nr_A $AF/nr_B* $AF/nr_C*; do
  printf "%-8s merged=%s bytes  log=%s\n" "$(basename "$d")" \
    "$(stat -c %s "$d/merged.profdata" 2>/dev/null || echo 0)" \
    "$(grep -c . "$d/merge.log" 2>/dev/null || echo 0)"
done | head -6

echo "=== campaign-level merge + line report ==="
$PROF merge -o "$AF/nr_collect/campaign.profdata" \
  $AF/nr_A/merged.profdata $AF/nr_B*/merged.profdata $AF/nr_C*/merged.profdata 2>&1 | head -3
$COV report -instr-profile="$AF/nr_collect/campaign.profdata" \
  "$AF/kernel/cov_kernel.elf" > "$AF/nr_collect/rep_campaign.txt" 2>/dev/null
python3 "$AF/linecov.py" "$AF/nr_collect/rep_campaign.txt" | head -8

echo "=== keep every 16th raw blob ==="
kept=0; dropped=0
for d in $AF/nr_A $AF/nr_B* $AF/nr_C*; do
  [ -d "$d/mc" ] || continue
  cd "$d/mc"
  keep=$(ls *.raw 2>/dev/null | awk -F. 'NR%16==1' | tr '\n' ' ')
  for f in *.raw; do
    case " $keep " in *" $f "*) kept=$((kept+1));; *) rm -f "$f"; dropped=$((dropped+1));; esac
  done
  cd "$AF"
done
echo "kept=$kept dropped=$dropped"
echo "after: $(du -sh $AF | cut -f1)"
df -h /home | tail -1
echo COMPACT DONE
