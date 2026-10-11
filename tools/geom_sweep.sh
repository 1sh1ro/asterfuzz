#!/bin/bash
# Verify the inode-count threshold hypothesis from the geometry calibration:
# the only image property that moved fs coverage was how many distinct inodes a
# boot walks (the fs inode-cache btree's node-capacity threshold), not file
# sizes, xattrs, hardlink counts or directory sizes.
#
# Sweep: fresh 8 MiB ext2 images with K empty files, K across the btree split
# point; plus the pristine image with 300 empty files added (additive test).
set -u
AF=/home/ubuntu/af14
mkdir -p "$AF/empty_seeds" "$AF/geom"
cp -f "$AF/basecase/seeds/empty.prog" "$AF/empty_seeds/"

echo "=== mint sweep images ==="
python3 - <<'PY'
import os, shutil, subprocess
AF = "/home/ubuntu/af14"
FEAT = "ext_attr,dir_index,filetype,sparse_super,large_file"
LBL, UID = "fuzzseed", "11111111-2222-3333-4444-555555555555"
os.makedirs("/tmp/af_geom", exist_ok=True)
zero = "/tmp/af_geom/zero"
open(zero, "wb").close()

def mkimg(img, size_mib):
    with open(img, "wb") as f:
        f.truncate(size_mib * 1024 * 1024)
    subprocess.run(["mke2fs", "-q", "-t", "ext2", "-b", "4096", "-F", "-O", FEAT,
                    "-L", LBL, "-U", UID, "-I", "128", "-m", "5", img], check=True)

def dbg(img, cmds, tag):
    s = f"/tmp/af_geom/{tag}.dbg"
    open(s, "w").write("\n".join(cmds) + "\n")
    r = subprocess.run(["debugfs", "-w", "-f", s, img], capture_output=True, text=True)
    if r.returncode != 0:
        print(tag, "debugfs FAILED", r.stderr[-200:])

for k in (1, 5, 10, 11, 12, 16, 40, 200):
    img = f"{AF}/geom/sweep_k{k}.img"
    mkimg(img, 8)
    dbg(img, ["mkdir /k"] + [f"write {zero} /k/f{i:04d}" for i in range(k)], f"k{k}")
    print(f"k{k:4d}: minted")

# additive: pristine tree plus 300 empty files
img = f"{AF}/geom/sweep_pristine300.img"
shutil.copyfile(f"{AF}/basecase/work/seed_ext2.img", img)
dbg(img, ["mkdir /pw"] + [f"write {zero} /pw/f{i:04d}" for i in range(300)], "pristine300")
print("pristine300: minted (pristine + 300 empty files)")
PY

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
}

printf "%-14s %8s %s\n" image fs_cover set_md5
for name in k1 k5 k10 k11 k12 k16 k40 k200 pristine300; do
  run_cal "sweep_$name" "$AF/geom/sweep_$name.img"
  printf "%-14s %8s %s\n" "$name" "$(wc -l < "$AF/cal_sweep_$name/names.txt" | tr -d ' ')" \
         "$(md5sum < "$AF/cal_sweep_$name/names.txt" | cut -c1-12)"
done
printf "%-14s %8s %s\n" "pristine(ref)" "$(wc -l < "$AF/cal_pristine/names.txt" | tr -d ' ')" \
       "$(md5sum < "$AF/cal_pristine/names.txt" | cut -c1-12)"
echo "=== pristine300 vs pristine ==="
echo "only-in-pristine300: $(LC_ALL=C comm -13 "$AF/cal_pristine/names.txt" "$AF/cal_sweep_pristine300/names.txt" | wc -l)"
echo "only-in-pristine:    $(LC_ALL=C comm -23 "$AF/cal_pristine/names.txt" "$AF/cal_sweep_pristine300/names.txt" | wc -l)"
echo SWEEP DONE
