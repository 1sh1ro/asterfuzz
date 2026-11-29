#!/bin/bash
# Guest recovery step of the crash-consistency check: mount a cut image in a
# fresh guest (empty workload, so the boot is mount plus read-back only) and
# see whether the kernel can mount it, serve the file, and shut down cleanly.
# crashcheck.sh covers the other half -- it classifies the image host-side;
# this one asks the kernel what it makes of it.
#
#   checkboot.sh <image>
set -x
W=${ASTERFUZZ_WORKDIR:-/home/ubuntu/asterfuzz}
IMG=${1:?image}
CON=${CUT_OUT:-/tmp/af_cut}/console_cutrec.log
mkdir -p "$(dirname "$CON")"
rm -f $CON $W/mon.sock; : > $CON
# empty program image: sysexec runs 0 calls, so the boot is mount+read-back only
dd if=/dev/zero of=$W/ops.img bs=512 count=128 2>/dev/null
cp "$IMG" $W/disk.img
cd /home/ubuntu/asterinas
timeout 180 qemu-system-x86_64 \
  -drive file=$W/asterfuzz.iso,format=raw,index=2,media=cdrom \
  -cpu Icelake-Server,+x2apic,+vmx -smp 1 -m 1G --no-reboot \
  -machine q35,kernel-irqchip=split -accel tcg \
  -serial file:$CON -display none \
  -monitor unix:$W/mon.sock,server,nowait \
  -device virtio-blk-pci,bus=pcie.0,addr=0x6,drive=x0,serial=vfz,disable-legacy=on,disable-modern=off,queue-size=64,num-queues=1,request-merging=off,backend_defaults=off,discard=off,write-zeroes=off,event_idx=off,indirect_desc=off \
  -drive if=none,format=raw,id=x0,file=$W/disk.img \
  -device virtio-blk-pci,bus=pcie.0,addr=0xd,drive=x3,serial=vw2,disable-legacy=on,disable-modern=off,queue-size=64,num-queues=1 \
  -drive if=none,format=raw,id=x3,file=$W/ops.img \
  -bios /root/ovmf/release/OVMF.fd
echo QEMU_RC=$?
strings $CON | grep -aE "X1|SXBEGIN|FDONE|error|Error|panic|cutfile" | head -8
