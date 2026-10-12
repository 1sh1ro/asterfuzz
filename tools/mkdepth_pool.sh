#!/bin/bash
# S2 depth fixture pool (docs/DEPTH_PLAN.md §四): content-carrying images
# that SHARE the pristine tree, so the corpus's path arguments keep resolving
# -- the arm C lesson was that a fixture with a different tree turns most of
# the corpus into ENOENT. Minted from the image the campaigns boot:
#
#   fix0  pristine copy                                (index 0, baseline)
#   fix1  nearfull  -- free blocks <= 40               (S0's biggest single
#                       mine: ENOSPC allocation-failure and rollback paths)
#   fix2  bigdir    -- ~1400 fresh entries in /many    (directory growth,
#                       block splits, slot reuse under churn)
#   fix3  bigdeep   -- /d1/big1 replaced by a 4.3 MB real file: the data
#                       path crosses 4,243,456 B (single->double indirect);
#                       the fills also leave the fs near-full on purpose.
set -eu
AF=/home/ubuntu/af14
SRC="$AF/basecase/work/seed_ext2.img"
OUT="$AF/depthfx"
WORK=/tmp/af_depthfx
rm -rf "$OUT" "$WORK"; mkdir -p "$OUT" "$WORK"

cp "$SRC" "$OUT/fix0.img"

# fix1: nearfull
cp "$SRC" "$OUT/fix1.img"
python3 - "$OUT/fix1.img" <<'PY'
import subprocess, sys
img = sys.argv[1]
chunk = "/tmp/af_depthfx/fill"
def free():
    out = subprocess.run(["dumpe2fs", "-h", img], capture_output=True,
                         text=True).stdout
    for ln in out.splitlines():
        if "Free blocks" in ln:
            return int(ln.split(":")[1])
    return 0
n = 0
while free() > 40 and n < 60:
    want = min(200, max(16, free() - 30))
    with open(chunk, "wb") as f:
        f.write(b"x" * (want * 4096))
    subprocess.run(["debugfs", "-w", "-R", f"write {chunk} /full{n}", img],
                   capture_output=True)
    n += 1
print("fix1 nearfull: free blocks now", free())
PY

# fix2: bigdir
cp "$SRC" "$OUT/fix2.img"
python3 - "$OUT/fix2.img" <<'PY'
import subprocess, sys
img = sys.argv[1]
zero = "/tmp/af_depthfx/zero"
open(zero, "wb").close()
script = "/tmp/af_depthfx/bigdir.dbg"
with open(script, "w") as f:
    f.write("\n".join(f"write {zero} /many/w{i:04d}" for i in range(1400)) + "\n")
r = subprocess.run(["debugfs", "-w", "-f", script, img],
                   capture_output=True, text=True)
print("fix2 bigdir: allocated", r.stdout.count("Allocated inode"), "inodes")
PY

# fix3: bigdeep
cp "$SRC" "$OUT/fix3.img"
python3 - "$OUT/fix3.img" <<'PY'
import subprocess, sys
img = sys.argv[1]
big = "/tmp/af_depthfx/big43"
with open(big, "wb") as f:
    f.write(b"y" * (4300 * 1024))
script = "/tmp/af_depthfx/bigdeep.dbg"
with open(script, "w") as f:
    f.write(f"rm /d1/big1\nwrite {big} /d1/big1\n")
r = subprocess.run(["debugfs", "-w", "-f", script, img],
                   capture_output=True, text=True)
print("fix3 bigdeep rc", r.returncode)
PY

echo "=== geometry ==="
for i in 0 1 2 3; do
  printf "fix%d: " $i
  dumpe2fs -h "$OUT/fix$i.img" 2>/dev/null \
    | awk -F: '/Block count|Free blocks|Free inodes/ {gsub(/ /,"",$2); printf "%s=%s ", $1, $2}'
  echo
done

echo "=== integrity (e2fsck -fn; 0 = clean) ==="
for i in 0 1 2 3; do
  e2fsck -fn "$OUT/fix$i.img" > "$WORK/fsck$i.log" 2>&1 || true
  printf "fix%d: " $i
  grep -cE "error|corrupt|Fix" "$WORK/fsck$i.log" || true
done
echo DEPTHFX DONE
