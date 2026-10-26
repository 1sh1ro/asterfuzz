#!/bin/bash
# Does a program that READS image content unlock fs code the harness never
# reaches? The calibration (§1c) showed mount + ls -laR never touches file data
# or xattrs, so images carrying 3-20 MB files and xattr blocks covered exactly
# as much as empty ones. These programs do the reading the harness doesn't:
# lseek+read across the direct/indirect/double-indirect boundaries and
# getxattr/listxattr on a file that carries attributes.
set -u
AF=/home/ubuntu/af14
mkdir -p "$AF/read_seeds"

python3 - <<'PY'
import os
import sys
sys.path.insert(0, "/home/ubuntu")
from asterfuzz import program as P, syscalls as S, model as M

AF = os.environ.get("AF", "/home/ubuntu/af14")
NR = S.NR


def build(path, offsets, xattr=None):
    p = P.Program()
    pv = p.new_path_str(path)
    fd = p.new_long(0)
    buf = p.src8192
    p.syscalls.append(P.Syscall(NR["openat"], "openat",
        [P.Arg.lit(-100), P.Arg.var(pv), P.Arg.lit(0), P.Arg.lit(0)], ret_index=fd))
    if xattr:
        nm = p.new_str(xattr)
        p.syscalls.append(P.Syscall(NR["getxattr"], "getxattr",
            [P.Arg.var(pv), P.Arg.var(nm), P.Arg.var(buf), P.Arg.lit(256)]))
        p.syscalls.append(P.Syscall(NR["listxattr"], "listxattr",
            [P.Arg.var(pv), P.Arg.var(buf), P.Arg.lit(256)]))
    for off in offsets:
        p.syscalls.append(P.Syscall(NR["lseek"], "lseek",
            [P.Arg.var(fd), P.Arg.lit(off), P.Arg.lit(0)]))
        p.syscalls.append(P.Syscall(NR["read"], "read",
            [P.Arg.var(fd), P.Arg.var(buf), P.Arg.lit(8192)]))
    p.syscalls.append(P.Syscall(NR["close"], "close", [P.Arg.var(fd)]))
    return p


CASES = [
    # name, image it targets, path, offsets (bytes), xattr
    ("read_p_big1", "pristine", "d1/big1", [0, 1048576, 3145728], None),
    ("read_bf_one", "bigfile", "big/one", [0, 5242880], None),
    ("read_bh_twenty", "bigholes", "big/twenty", [0, 5242880, 19922944], None),
    ("read_xa_f0", "xattr", "xa/f0", [0], "user.k0"),
    ("read_missing", "k200", "d1/big1", [0, 3145728], None),  # control: ENOENT
]

for name, tag, path, offs, xa in CASES:
    prog = build(path, offs, xa)
    blob = P.serialize(prog)
    with open(f"{AF}/read_seeds/{name}.prog", "wb") as f:
        f.write(blob)
    # validate by replaying through the model against the target image
    img = f"{AF}/geom/sweep_k200.img" if tag == "k200" else (
        f"{AF}/basecase/work/seed_ext2.img" if tag == "pristine" else f"{AF}/geom/{tag}.img")
    try:
        seed = M.tree_from_image(open(img, "rb").read())
        M.SysReplay(prog, seed).replay()
        ok = "replay-ok"
    except Exception as e:                                     # noqa: BLE001
        ok = f"replay-FAILED: {type(e).__name__}: {e}"
    print(f"{name:16} {tag:9} ops={len(prog.syscalls)} {ok}")
PY

run_one() {  # $1 = label, $2 = program, $3 = image
  local label=$1
  local prog=$2
  local image=$3
  local base="$AF/rd_$label"
  rm -rf "$base"; mkdir -p "$base/work" "$base/out" "$base/mc" "$base/fix" "$base/seeds"
  cp "$image" "$base/work/seed_ext2.img"
  cp "$AF/basecase/work/asterfuzz.iso" "$AF/basecase/work/disk.img" \
     "$AF/basecase/work/ops.img" "$base/work/"
  cp "$prog" "$base/seeds/"
  ( cd "$AF/engine"
    ASTERFUZZ_ACCEL=kvm ASTERFUZZ_WORKDIR="$base/work" ASTERFUZZ_MINICOV="$base/mc" \
    ASTERFUZZ_MON_SOCK="$base/mon.sock" ASTERFUZZ_LLVM_PROFDATA="$AF/llvm-profdata" \
    ASTERFUZZ_LD_LIBRARY_PATH="$AF" ASTERFUZZ_COV_FILTER=10aster_core2fs \
    ASTERFUZZ_FIXDIR="$base/fix" ASTERFUZZ_NO_FIXBUILD=1 \
    ./target/release/asterafl -seeds "$base/seeds" -table "$AF/syscalls.txt" \
      -oracle "$AF/engine/oracle_bridge.py" -out "$base/out" -n 0 -seed 0 > "$base/log" 2>&1 )
  if [ -f "$base/mc/1.raw" ]; then
    python3 "$AF/blobnames.py" "$base/mc/1.raw" | LC_ALL=C sort -u > "$base/names.txt"
  else
    : > "$base/names.txt"
  fi
}

declare -A BASE_COV=([pristine]=4654 [bigfile]=4492 [bigholes]=4492 [xattr]=4492 [k200]=4636)
printf "%-16s %-9s %8s %8s %7s %s\n" program image cover empty_delta new_fns
run_case() {  # $1 name, $2 tag, $3 image
  local name=$1 tag=$2 image=$3
  run_one "$name" "$AF/read_seeds/$name.prog" "$image"
  local n; n=$(wc -l < "$AF/rd_$name/names.txt" | tr -d ' ')
  local ref="$AF/cal_pristine/names.txt"
  case "$tag" in
    bigfile)  ref="$AF/cal_bigfile/names.txt" ;;
    bigholes) ref="$AF/cal_bigholes/names.txt" ;;
    xattr)    ref="$AF/cal_xattr/names.txt" ;;
    k200)     ref="$AF/cal_sweep_k200/names.txt" ;;
  esac
  local new; new=$(LC_ALL=C comm -13 "$ref" "$AF/rd_$name/names.txt" | wc -l | tr -d ' ')
  printf "%-16s %-9s %8s %8s %7s %s\n" "$name" "$tag" "$n" \
         "$((n - ${BASE_COV[$tag]}))" "$new" \
         "$(LC_ALL=C comm -13 "$ref" "$AF/rd_$name/names.txt" | head -1 | cut -c1-60)"
}

run_case read_p_big1 pristine  "$AF/basecase/work/seed_ext2.img"
run_case read_bf_one bigfile   "$AF/geom/bigfile.img"
run_case read_bh_twenty bigholes "$AF/geom/bigholes.img"
run_case read_xa_f0 xattr      "$AF/geom/xattr.img"
run_case read_missing k200     "$AF/geom/sweep_k200.img"

echo "=== what read_xa_f0 unlocked (first 12) ==="
LC_ALL=C comm -13 "$AF/cal_xattr/names.txt" "$AF/rd_read_xa_f0/names.txt" | head -12 | sed 's/\(.\{150\}\).*/\1.../'
echo "=== what read_bh_twenty unlocked (first 12) ==="
LC_ALL=C comm -13 "$AF/cal_bigholes/names.txt" "$AF/rd_read_bh_twenty/names.txt" | head -12 | sed 's/\(.\{150\}\).*/\1.../'
echo READ DONE
