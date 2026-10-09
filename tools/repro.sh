#!/bin/bash
# Reproduce a single testcase outside the fuzzer, with the engine's exact QEMU
# invocation. Isolated on purpose: its own workdir, its own ops.img, its own
# monitor socket, so it cannot disturb a run in progress.
#
# Usage: repro.sh <prog-file> <workdir> [timeout-seconds]
set -u
PROG="$1"
WD="$2"
TMO="${3:-220}"

mkdir -p "$WD"
cd "$WD" || exit 1

# ops.img must be padded exactly as the engine's write_workload does: to a 512
# multiple and at least 4096 bytes. Writing a 216-byte blob raw makes the block
# layer read past the end of a device shorter than two sectors, which panics
# parse_gpt -- a defect in the harness, not in the testcase.
python3 - "$PROG" <<'PYEOF'
import sys
d = open(sys.argv[1], 'rb').read()
d += b'\x00' * ((512 - len(d) % 512) % 512)
if len(d) < 4096:
    d += b'\x00' * (4096 - len(d))
open('ops.img', 'wb').write(d)
sys.stderr.write('ops.img: %d bytes\n' % len(d))
PYEOF

cp -f /home/ubuntu/af14/iso/seed.img disk.img
rm -f console.log /tmp/mon_repro.sock
pkill -9 -f "qemu-system.*$WD" 2>/dev/null
sleep 1

timeout "$TMO" qemu-system-x86_64 \
  -drive file="$WD/asterfuzz.iso",format=raw,index=2,media=cdrom \
  -cpu Icelake-Server,+x2apic,+vmx -smp 1 -m 1G --no-reboot \
  -machine q35,kernel-irqchip=split -accel kvm \
  -serial "file:$WD/console.log" -display none \
  -monitor "unix:/tmp/mon_repro.sock,server,nowait" \
  -device virtio-blk-pci,bus=pcie.0,addr=0x6,drive=x0,serial=vfz,disable-legacy=on,disable-modern=off,queue-size=64,num-queues=1,request-merging=off,backend_defaults=off,discard=off,write-zeroes=off,event_idx=off,indirect_desc=off \
  -drive if=none,format=raw,id=x0,file="$WD/disk.img" \
  -device virtio-blk-pci,bus=pcie.0,addr=0xd,drive=x3,serial=vw2,disable-legacy=on,disable-modern=off,queue-size=64,num-queues=1 \
  -drive if=none,format=raw,id=x3,file="$WD/ops.img" \
  -bios /root/ovmf/release/OVMF.fd > "$WD/qemu.out" 2>&1
echo "qemu exited rc=$?"
