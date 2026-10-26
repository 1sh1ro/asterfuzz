#!/bin/bash
# Crash-consistency acceptance (Hydra/SymC3 port). One of the three harnesses
# backing a layer's claim; the other two are priv_acceptance.py and
# privread_acceptance.py.
#
#   crashcheck.sh <program.prog> <cut-at-SX-index> <tag>
#
# Boots the guest with the program, SIGKILLs QEMU the instant the Nth [SX i]
# line appears (a real power cut: no sync, no umount, the virtio queue dies
# with whatever the kernel had issued), keeps the cut image, and runs
# oracle.crashcase.classify on it against the model's synced snapshot.
# Prints the per-path case table, then CONSISTENT or INCONSISTENT.
#
# TORN=1 additionally injects the deliberate inconsistency: i_size advanced
# past anything the trace wrote while the data tail stays stale. That is what
# a crash between the metadata and data commits leaves, and it is structurally
# legal ext2 -- e2fsck passes it, only the trace-aware classifier sees it. The
# injection is tied to the demonstration program's file (size 96, first bytes
# "W0-block0-16b"), because that is the file it tears.
#
# Paths default to the development host; override with ASTERFUZZ_WORKDIR /
# ASTERFUZZ_PKG / CUT_OUT on a different box.
#
# Outputs:
#   $W/console_cut_<tag>.log
#   $CUT_OUT/cut_<tag>.img
#   $CUT_OUT/cut_<tag>.json        (classifier report)
set -euo pipefail
PROG=${1:?program .prog}
CUT_AT=${2:?cut at SX index}
TAG=${3:?tag}
W=${ASTERFUZZ_WORKDIR:-/home/ubuntu/asterfuzz}
PKG=${ASTERFUZZ_PKG:-/home/ubuntu/af_canary}
CUT_OUT=${CUT_OUT:-/tmp/af_cut}
mkdir -p "$CUT_OUT"
CON=$W/console_cut_$TAG.log
IMG=$CUT_OUT/cut_$TAG.img
REPORT=$CUT_OUT/cut_$TAG.json

python3 $PKG/tools/mkbatch.py -o $W/ops.img "$PROG" >/dev/null
cp $W/seed_ext2.img $W/disk.img
rm -f $CON $W/mon.sock; : > $CON

cd /home/ubuntu/asterinas
qemu-system-x86_64 \
  -drive file=$W/asterfuzz.iso,format=raw,index=2,media=cdrom \
  -cpu Icelake-Server,+x2apic,+vmx -smp 1 -m 1G --no-reboot \
  -machine q35,kernel-irqchip=split -accel tcg \
  -serial file:$CON -display none \
  -monitor unix:$W/mon.sock,server,nowait \
  -device virtio-blk-pci,bus=pcie.0,addr=0x6,drive=x0,serial=vfz,disable-legacy=on,disable-modern=off,queue-size=64,num-queues=1,request-merging=off,backend_defaults=off,discard=off,write-zeroes=off,event_idx=off,indirect_desc=off \
  -drive if=none,format=raw,id=x0,file=$W/disk.img \
  -device virtio-blk-pci,bus=pcie.0,addr=0xd,drive=x3,serial=vw2,disable-legacy=on,disable-modern=off,queue-size=64,num-queues=1 \
  -drive if=none,format=raw,id=x3,file=$W/ops.img \
  -bios /root/ovmf/release/OVMF.fd &
QPID=$!
trap 'kill -9 $QPID 2>/dev/null || true' EXIT

for i in $(seq 1 900); do
  if grep -aq "\[SX $CUT_AT\]" $CON 2>/dev/null; then
    sleep 0.05
    kill -9 $QPID
    echo "CUT: killed QEMU right after [SX $CUT_AT]"
    break
  fi
  if grep -aq "\[SXEND\]" $CON 2>/dev/null; then
    echo "MISSED: program finished before the cut point"
    kill -9 $QPID
    break
  fi
  kill -0 $QPID 2>/dev/null || break
  sleep 0.1
done
sleep 0.5
kill -9 $QPID 2>/dev/null || true
wait $QPID 2>/dev/null || true
trap - EXIT

cp $W/disk.img "$IMG"
# `--torn` injects item 14's deliberate inconsistency into the cut image:
# i_size is advanced past anything the trace wrote while the data tail is
# stale. This is the shape a crash between metadata and data commit leaves,
# and it is structurally legal ext2 -- e2fsck passes it.
if [ "${TORN:-0}" = "1" ]; then
  python3 - "$IMG" <<'PY'
import struct, sys
sys.path.insert(0, __import__("os").environ.get("ASTERFUZZ_PKG", "/home/ubuntu/af_canary"))
from oracle import ext2fmt
path = sys.argv[1]
raw = bytearray(open(path, "rb").read())
L = ext2fmt.parse(bytes(raw))
ino = None
for cand in range(12, 64):
    rec = L.inode(cand)
    if not rec:
        continue
    off, mode, uid, size, nlink = rec
    if mode & 0xF000 == 0o100000 and size == 96:
        ptrs = L.block_ptrs(cand)
        if ptrs and bytes(raw[ptrs[0]*L.bs:ptrs[0]*L.bs+13]) == b"W0-block0-16b":
            ino = cand
            break
if ino is None:
    sys.exit("no cutfile to tear")
off = L.inode_off(ino)
struct.pack_into("<I", raw, off + 4, 4096)
ptr = L.block_ptrs(ino)[0]
raw[ptr*L.bs + 96:ptr*L.bs + 4096] = b"\x00" * (4096 - 96)
open(path, "wb").write(bytes(raw))
print("TORN: inode %d size -> 4096, data tail stale" % ino)
PY
fi
python3 - "$PROG" "$IMG" "$CON" "$REPORT" <<'PY'
import json, sys
sys.path.insert(0, __import__("os").environ.get("ASTERFUZZ_PKG", "/home/ubuntu/af_canary"))
from oracle import crashcase, model
from oracle.program import deserialize

prog_path, img_path, con_path, out_path = sys.argv[1:5]
seed = open(__import__("os").environ.get("ASTERFUZZ_WORKDIR", "/home/ubuntu/asterfuzz") + "/seed_ext2.img", "rb").read()
base = model.tree_from_image(seed)
prog = deserialize(open(prog_path, "rb").read(), for_execution=True)
rep = model.SysReplay(prog, base).replay()
img = open(img_path, "rb").read()
r = crashcase.classify(img, rep.crash, rep.final_tree)
r["image"] = img_path
r["program"] = prog_path
r["cut_console"] = con_path
json.dump(r, open(out_path, "w"), indent=2)
print("cases:", r["cases"])
for v in r["violations"]:
    print("  VIOLATION", v["kind"], v["path"], "--", v["detail"])
for n in r["notes"]:
    print("  note:", n)
print("CONSISTENT" if r["consistent"] else "INCONSISTENT")
PY
