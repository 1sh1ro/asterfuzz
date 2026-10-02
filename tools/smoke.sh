#!/bin/bash
# L0 boot smoke: one fixed program, one QEMU boot, four assertions.
# Verifies the boot path and the judgement chain are alive in ~25 s.
# Exit 0 = healthy; 1 = guest/harness failure (kernel-side); 2 = missing
# environment (infra -- CI colours this differently).
#
# Paths are environment-overridable; defaults match the fuzzing host.
set -u
ISO="${SMOKE_ISO:-/home/ubuntu/asterfuzz/asterfuzz.iso}"
OVMF="${SMOKE_OVMF:-/root/ovmf/release/OVMF.fd}"
SEED="${SMOKE_SEED:-/home/ubuntu/asterfuzz/seed_ext2_v2.img}"
PKG_ROOT="${SMOKE_PKG_ROOT:-/home/ubuntu}"
WORK="${SMOKE_WORK:-/tmp/asterfuzz-smoke}"

fail() { echo "SMOKE FAIL: $1"; exit "${2:-1}"; }

[ -f "$ISO" ] || fail "ISO not found: $ISO" 2
[ -f "$OVMF" ] || fail "OVMF not found: $OVMF" 2
[ -f "$SEED" ] || fail "seed image not found: $SEED" 2
command -v qemu-system-x86_64 >/dev/null || fail "qemu-system-x86_64 not in PATH" 2

mkdir -p "$WORK"
python3 "$(dirname "$0")/mksmoke.py" "$WORK/ops.img" \
    --pkg-root "$PKG_ROOT" || fail "mksmoke.py failed" 2
[ -f "$WORK/ops.img" ] || fail "ops.img was not produced" 2
cp "$SEED" "$WORK/disk.img"

cd "$(dirname "$0")/../.." || exit 2          # repo root: qemu cwd is irrelevant,
                                              # but keep it stable
rm -f "$WORK/console" "$WORK/qemu_stderr.log"
timeout 120 qemu-system-x86_64 \
    -drive file="$ISO",format=raw,index=2,media=cdrom \
    -cpu Icelake-Server,+x2apic,+vmx -smp 1 -m 1G --no-reboot \
    -machine q35,kernel-irqchip=split -accel tcg \
    -serial file:"$WORK/console" -display none \
    -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
    -device virtio-blk-pci,bus=pcie.0,addr=0x6,drive=x0,serial=vfz,disable-legacy=on,disable-modern=off,queue-size=64,num-queues=1,request-merging=off,backend_defaults=off,discard=off,write-zeroes=off,event_idx=off,indirect_desc=off \
    -drive if=none,format=raw,id=x0,file="$WORK/disk.img" \
    -device virtio-blk-pci,bus=pcie.0,addr=0xd,drive=x3,serial=vw2,disable-legacy=on,disable-modern=off,queue-size=64,num-queues=1 \
    -drive if=none,format=raw,id=x3,file="$WORK/ops.img" \
    -bios "$OVMF" \
    2>"$WORK/qemu_stderr.log"
rc=$?

# 33 = (EXIT_SUCCESS 0x10 << 1) | 1; anything else is a boot that ended wrong.
[ "$rc" -eq 33 ] || fail "qemu exit code $rc (want 33); stderr: $(head -1 "$WORK/qemu_stderr.log")" 1

console=$(sed 's/\x1b\[[0-9;]*m//g' "$WORK/console")
grep -q SXBOOT <<<"$console" || fail "no [SXBOOT] marker" 1
grep -q FDONE <<<"$console" || fail "no [FDONE] marker" 1
if grep -q "Uncaught panic" <<<"$console"; then
    fail "guest panicked: $(grep -m1 -A1 'Uncaught panic' <<<"$console" | tr '\n' ' ' | cut -c1-160)" 1
fi

echo "SMOKE OK: rc=33, boot and judgement chain alive"
exit 0
