#!/bin/bash
# S0 of the depth plan (docs/DEPTH_PLAN.md §二): do the shapes the campaigns
# cannot assemble actually unlock ext2's deep lines?
#
# 12 single-boot probes x their paired images, plus one empty-program boot per
# image as the line-level baseline. Each probe is replayed through the model
# first; the metric is llvm-cov lines covered in the four target files
# (block_ptr_tree.rs, inode/dir/mod.rs, xattr.rs, ext2/fs.rs) relative to the
# same image's empty boot.
set -u
AF=/home/ubuntu/af14
OUTDIR="$AF/dp"

IMG_pristine="$AF/basecase/work/seed_ext2.img"
IMG_sizes="$AF/geom/sizes.img"
IMG_bigfile="$AF/geom/bigfile.img"
IMG_bigholes="$AF/geom/bigholes.img"
IMG_wide="$AF/geom/wide.img"
IMG_xattr="$AF/geom/xattr.img"
IMG_nearfull="$AF/dp_nearfull/nearfull.img"

img_of() { local v="IMG_$1"; echo "${!v}"; }

# DP_ONLY="label1 label2" reruns just those boots (the summary always covers
# every report already on disk).
ONLY="${DP_ONLY:-}"
want() {
  [ -z "$ONLY" ] && return 0
  case " $ONLY " in *" $1 "*) return 0 ;; esac
  return 1
}

echo "=== disk check ==="
df -h "$AF" | tail -1

# ---------------------------------------------------------------- nearfull
# 8 MiB fs filled to <=40 free blocks, so the enospc probe's 192 KB of writes
# must fail partway.
NF="$AF/dp_nearfull"
if [ ! -f "$NF/nearfull.img" ]; then
  mkdir -p "$NF"
  python3 - <<PY
import subprocess
img = "$NF/nearfull.img"
open(img, "wb").write(b"")
import os
with open(img, "wb") as f:
    f.truncate(8 * 1024 * 1024)
subprocess.run(["mke2fs", "-q", "-t", "ext2", "-b", "4096", "-F", "-I", "128",
                "-L", "nn", "-O", "ext_attr,dir_index,filetype,sparse_super,large_file",
                "-U", "11111111-2222-3333-4444-555555555555", img], check=True)
chunk = "/tmp/nn_chunk"
def free():
    out = subprocess.run(["dumpe2fs", "-h", img], capture_output=True, text=True).stdout
    for ln in out.splitlines():
        if "Free blocks" in ln:
            return int(ln.split(":")[1])
    return 0
n = 0
while free() > 40 and n < 60:
    want = min(256, max(16, free() - 30))
    with open(chunk, "wb") as f:
        f.write(b"x" * (want * 4096))
    subprocess.run(["debugfs", "-w", "-R", f"write {chunk} /full{n}", img],
                   capture_output=True)
    n += 1
print("nearfull: chunks written", n, "free blocks now", free())
PY
fi

# ---------------------------------------------------------------- probes
export AF
python3 - <<'PY'
import os
import sys
sys.path.insert(0, "/home/ubuntu")
from asterfuzz import program as P, syscalls as S, model as M

AF = os.environ["AF"]
NR = S.NR
CW = 0o100 | 0o2            # O_CREAT | O_RDWR


def sc(p, name, args, ret=None):
    p.syscalls.append(P.Syscall(NR[name], name, args,
                                ret_index=(ret if ret is not None else -1)))


def probe_sparse_jump():
    p = P.Program()
    pv = p.new_path_str("d1/new_sparse")
    fd = p.new_long(0)
    sc(p, "openat", [P.Arg.lit(-100), P.Arg.var(pv), P.Arg.lit(CW), P.Arg.lit(0o644)], fd)
    sc(p, "lseek", [P.Arg.var(fd), P.Arg.lit(2**31), P.Arg.lit(0)])
    sc(p, "write", [P.Arg.var(fd), P.Arg.var(p.src8192), P.Arg.lit(8192)])
    sc(p, "lseek", [P.Arg.var(fd), P.Arg.lit(2**33), P.Arg.lit(0)])
    sc(p, "write", [P.Arg.var(fd), P.Arg.var(p.src8192), P.Arg.lit(8192)])
    sc(p, "ftruncate", [P.Arg.var(fd), P.Arg.lit(0)])
    sc(p, "close", [P.Arg.var(fd)])
    return p


def probe_grow_48k():
    p = P.Program()
    pv = p.new_path_str("d1/new_grow")
    fd = p.new_long(0)
    sc(p, "openat", [P.Arg.lit(-100), P.Arg.var(pv), P.Arg.lit(CW), P.Arg.lit(0o644)], fd)
    for _ in range(7):
        sc(p, "write", [P.Arg.var(fd), P.Arg.var(p.src8192), P.Arg.lit(8192)])
    sc(p, "lseek", [P.Arg.var(fd), P.Arg.lit(0), P.Arg.lit(0)])
    sc(p, "read", [P.Arg.var(fd), P.Arg.var(p.dest8192), P.Arg.lit(8192)])
    sc(p, "lseek", [P.Arg.var(fd), P.Arg.lit(49152), P.Arg.lit(0)])
    sc(p, "read", [P.Arg.var(fd), P.Arg.var(p.dest8192), P.Arg.lit(8192)])
    sc(p, "ftruncate", [P.Arg.var(fd), P.Arg.lit(24576)])
    sc(p, "close", [P.Arg.var(fd)])
    return p


def probe_falloc_ind():
    p = P.Program()
    pv = p.new_path_str("d1/new_fa")
    fd = p.new_long(0)
    sc(p, "openat", [P.Arg.lit(-100), P.Arg.var(pv), P.Arg.lit(CW), P.Arg.lit(0o644)], fd)
    sc(p, "fallocate", [P.Arg.var(fd), P.Arg.lit(0), P.Arg.lit(0), P.Arg.lit(49153)])
    sc(p, "ftruncate", [P.Arg.var(fd), P.Arg.lit(4096)])
    sc(p, "close", [P.Arg.var(fd)])
    return p


def probe_trunc_s49153():
    p = P.Program()
    pv = p.new_path_str("sizes/s49153")
    fd = p.new_long(0)
    sc(p, "openat", [P.Arg.lit(-100), P.Arg.var(pv), P.Arg.lit(0o2), P.Arg.lit(0)], fd)
    sc(p, "lseek", [P.Arg.var(fd), P.Arg.lit(49152), P.Arg.lit(0)])
    sc(p, "read", [P.Arg.var(fd), P.Arg.var(p.dest8192), P.Arg.lit(8192)])
    sc(p, "ftruncate", [P.Arg.var(fd), P.Arg.lit(4096)])
    sc(p, "close", [P.Arg.var(fd)])
    return p


def probe_read_dbl():
    p = P.Program()
    pv = p.new_path_str("big/one")
    fd = p.new_long(0)
    sc(p, "openat", [P.Arg.lit(-100), P.Arg.var(pv), P.Arg.lit(0), P.Arg.lit(0)], fd)
    sc(p, "lseek", [P.Arg.var(fd), P.Arg.lit(5242880), P.Arg.lit(0)])
    sc(p, "read", [P.Arg.var(fd), P.Arg.var(p.dest8192), P.Arg.lit(8192)])
    sc(p, "lseek", [P.Arg.var(fd), P.Arg.lit(4194304), P.Arg.lit(0)])
    sc(p, "read", [P.Arg.var(fd), P.Arg.var(p.dest8192), P.Arg.lit(8192)])
    sc(p, "close", [P.Arg.var(fd)])
    return p


def probe_falloc_dbl():
    p = P.Program()
    pv = p.new_path_str("big/new_fa")
    fd = p.new_long(0)
    sc(p, "openat", [P.Arg.lit(-100), P.Arg.var(pv), P.Arg.lit(CW), P.Arg.lit(0o644)], fd)
    sc(p, "fallocate", [P.Arg.var(fd), P.Arg.lit(0), P.Arg.lit(0), P.Arg.lit(4243457)])
    sc(p, "ftruncate", [P.Arg.var(fd), P.Arg.lit(0)])
    sc(p, "close", [P.Arg.var(fd)])
    return p


def probe_trunc_dbl():
    p = P.Program()
    pv = p.new_path_str("big/twenty")
    fd = p.new_long(0)
    sc(p, "openat", [P.Arg.lit(-100), P.Arg.var(pv), P.Arg.lit(0o2), P.Arg.lit(0)], fd)
    sc(p, "ftruncate", [P.Arg.var(fd), P.Arg.lit(4096)])
    sc(p, "close", [P.Arg.var(fd)])
    return p


def probe_dir_churn():
    p = P.Program()
    for i in range(40):
        pv = p.new_path_str(f"wide/n{i:04d}")
        fd = p.new_long(0)
        sc(p, "openat", [P.Arg.lit(-100), P.Arg.var(pv), P.Arg.lit(CW), P.Arg.lit(0o644)], fd)
        sc(p, "close", [P.Arg.var(fd)])
    for i in range(20):
        pv = p.new_path_str(f"wide/n{i:04d}")
        sc(p, "unlinkat", [P.Arg.lit(-100), P.Arg.var(pv), P.Arg.lit(0)])
    for i in range(20, 28):
        old = p.new_path_str(f"wide/n{i:04d}")
        new = p.new_path_str(f"wide/r{i:04d}")
        sc(p, "renameat2", [P.Arg.lit(-100), P.Arg.var(old),
                            P.Arg.lit(-100), P.Arg.var(new), P.Arg.lit(0)])
    return p


def probe_xattr_sizes():
    p = P.Program()
    pv = p.new_path_str("xa/f0")
    for n in (8, 100, 500, 2000, 4000):
        nm = p.new_str(f"user.b{n}")
        val = p.new_str("V" * n)
        sc(p, "setxattr", [P.Arg.var(pv), P.Arg.var(nm), P.Arg.var(val),
                           P.Arg.lit(n), P.Arg.lit(0)])
    nm = p.new_str("user.b2000")
    sc(p, "getxattr", [P.Arg.var(pv), P.Arg.var(nm), P.Arg.var(p.src8192), P.Arg.lit(8192)])
    nm = p.new_str("user.b4000")
    sc(p, "removexattr", [P.Arg.var(pv), P.Arg.var(nm)])
    return p


def probe_getdents_wide():
    p = P.Program()
    pv = p.new_path_str("wide")
    fd = p.new_long(0)
    sc(p, "openat", [P.Arg.lit(-100), P.Arg.var(pv),
                     P.Arg.lit(0o200000), P.Arg.lit(0)], fd)   # O_DIRECTORY
    for _ in range(3):
        sc(p, "getdents64", [P.Arg.var(fd), P.Arg.var(p.dest8192)])
    sc(p, "close", [P.Arg.var(fd)])
    return p


def probe_enospc():
    p = P.Program()
    pv = p.new_path_str("f0")
    fd = p.new_long(0)
    sc(p, "openat", [P.Arg.lit(-100), P.Arg.var(pv), P.Arg.lit(CW), P.Arg.lit(0o644)], fd)
    for _ in range(24):
        sc(p, "write", [P.Arg.var(fd), P.Arg.var(p.src8192), P.Arg.lit(8192)])
    sc(p, "ftruncate", [P.Arg.var(fd), P.Arg.lit(0)])
    sc(p, "close", [P.Arg.var(fd)])
    return p


def probe_read_ctl():
    p = P.Program()
    pv = p.new_path_str("d1/does_not_exist")
    fd = p.new_long(0)
    sc(p, "openat", [P.Arg.lit(-100), P.Arg.var(pv), P.Arg.lit(0), P.Arg.lit(0)], fd)
    sc(p, "read", [P.Arg.var(fd), P.Arg.var(p.dest8192), P.Arg.lit(8192)])
    sc(p, "close", [P.Arg.var(fd)])
    return p


CASES = [
    ("sparse_jump", "pristine", probe_sparse_jump),
    ("grow_48k", "pristine", probe_grow_48k),
    ("falloc_ind", "pristine", probe_falloc_ind),
    ("trunc_s49153", "sizes", probe_trunc_s49153),
    ("read_dbl", "bigfile", probe_read_dbl),
    ("falloc_dbl", "bigfile", probe_falloc_dbl),
    ("trunc_dbl", "bigholes", probe_trunc_dbl),
    ("dir_churn", "wide", probe_dir_churn),
    ("xattr_sizes", "xattr", probe_xattr_sizes),
    ("getdents_wide", "wide", probe_getdents_wide),
    ("enospc", "nearfull", probe_enospc),
    ("read_ctl", "pristine", probe_read_ctl),
]

IMG = {
    "pristine": f"{AF}/basecase/work/seed_ext2.img",
    "sizes": f"{AF}/geom/sizes.img",
    "bigfile": f"{AF}/geom/bigfile.img",
    "bigholes": f"{AF}/geom/bigholes.img",
    "wide": f"{AF}/geom/wide.img",
    "xattr": f"{AF}/geom/xattr.img",
    "nearfull": f"{AF}/dp_nearfull/nearfull.img",
}

os.makedirs(f"{AF}/dp_seeds", exist_ok=True)
os.makedirs(f"{AF}/dp_empty", exist_ok=True)
with open(f"{AF}/dp_cases.txt", "w") as f:
    for name, tag, fn in CASES:
        prog = fn()
        with open(f"{AF}/dp_seeds/{name}.prog", "wb") as fh:
            fh.write(P.serialize(prog))
        try:
            seed = M.tree_from_image(open(IMG[tag], "rb").read())
            M.SysReplay(prog, seed).replay()
            ok = "replay-ok"
        except Exception as e:                                 # noqa: BLE001
            ok = f"replay-FAILED: {type(e).__name__}: {e}"
        print(f"{name:16} {tag:9} ops={len(prog.syscalls):3d} {ok}")
        f.write(f"{name} {tag}\n")
with open(f"{AF}/dp_empty/empty.prog", "wb") as f:
    f.write(P.serialize(P.Program()))
print("empty.prog written")
PY

# ---------------------------------------------------------------- runner
run_one() {  # $1 label, $2 program path, $3 image
  local label=$1 prog=$2 image=$3
  local base="$OUTDIR/$label"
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
    ASTERFUZZ_COV_AUTOBASELINE=0 \
    ./target/release/asterafl -seeds "$base/seeds" -table "$AF/syscalls.txt" \
      -oracle "$AF/engine/oracle_bridge.py" -out "$base/out" -n 0 -seed 0 \
      > "$base/log" 2>&1 )
  # The auto-baseline feature mints its own empty-program boot first, so the
  # seed's blob is the LAST dump, not mc/1.raw — and with
  # ASTERFUZZ_COV_AUTOBASELINE=0 set below there is only one dump anyway.
  local blob
  blob=$(ls -1 "$base"/mc/*.raw 2>/dev/null | tail -1)
  if [ -n "$blob" ]; then
    python3 "$AF/blobnames.py" "$blob" | LC_ALL=C sort -u > "$base/names.txt"
    ( cd "$AF" && LD_LIBRARY_PATH="$AF" "$AF/llvm-profdata-0707" merge -o "$base/idx.profdata" \
        "$blob" > "$base/merge.log" 2>&1 \
      && LD_LIBRARY_PATH="$AF" "$AF/llvm-cov-0707" report \
        -instr-profile="$base/idx.profdata" "$AF/kernel/cov_kernel.elf" > "$base/rep.txt" 2> "$base/cov.err" )
    echo "$label: blob+report ok"
  else
    echo "$label: NO BLOB — see $base/log"; : > "$base/names.txt"; : > "$base/rep.txt"
  fi
}

echo "=== baselines (empty program per image) ==="
for tag in pristine sizes bigfile bigholes wide xattr nearfull; do
  want "empty_$tag" && run_one "empty_$tag" "$AF/dp_empty/empty.prog" "$(img_of "$tag")"
done

echo "=== probes ==="
while read -r name tag; do
  want "p_$name" && run_one "p_$name" "$AF/dp_seeds/$name.prog" "$(img_of "$tag")"
done < "$AF/dp_cases.txt"

# ---------------------------------------------------------------- summary
echo
echo "=== summary: lines covered, probe vs same-image empty boot ==="
python3 - "$OUTDIR" <<'PY'
import os
import sys

OUT = sys.argv[1]
TARGETS = ("inode/block_manager/block_ptr_tree.rs", "inode/dir/mod.rs",
           "fs_impls/ext2/xattr.rs", "fs_impls/ext2/fs.rs")


def rows(path):
    out = {}
    if not os.path.exists(path):
        return out
    for ln in open(path, encoding="utf-8", errors="replace"):
        f = ln.split()
        if len(f) < 13 or not f[0].startswith("asterinas/"):
            continue
        try:
            out[f[0]] = (int(f[7]), int(f[8]))   # lines, missed
        except ValueError:
            continue
    return out


def covered(rs, suffix):
    l = m = 0
    for name, (ln, miss) in rs.items():
        if name.endswith(suffix):
            l += ln; m += miss
    return l - m, l


def load(label):
    return rows(f"{OUT}/{label}/rep.txt")


def names(label):
    p = f"{OUT}/{label}/names.txt"
    return set(open(p).read().split()) if os.path.exists(p) else set()


cases = [ln.split() for ln in open("/home/ubuntu/af14/dp_cases.txt")]
hdr = f"{'probe':14s} {'image':9s} " + " ".join(f"{t.split('/')[-1][:22]:>30s}" for t in TARGETS) + "   ext2Δ   new_fns"
print(hdr)
for name, tag in cases:
    b, p = load(f"empty_{tag}"), load(f"p_{name}")
    cells = []
    for t in TARGETS:
        bc, bl = covered(b, t)
        pc, pl = covered(p, t)
        cells.append(f"{bc:>6d}->{pc:<6d} ({pc - bc:+5d}) {('%d/%d' % (pl, bl)):>8s}")
    be, _ = covered(b, "fs/fs_impls/ext2/")
    pe, _ = covered(p, "fs/fs_impls/ext2/")
    newf = len(names(f"p_{name}") - names(f"empty_{tag}"))
    print(f"{name:14s} {tag:9s} " + " ".join(cells) + f"   {pe - be:+7d}   {newf:6d}")
PY
echo DP DONE
