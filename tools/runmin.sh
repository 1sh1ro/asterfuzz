#!/bin/bash
# Boot every prepared case in its own directory and report whether the guest
# reached [SXEND]. A case that never does is a syscall the kernel did not
# return from, which is what makes it worth a bug report rather than a note.
#
# Isolation: each case owns its directory, its disk.img copy and its own
# monitor socket, so this can run alongside a fuzzing run without touching it.
# The timeout is short on purpose -- these programs are one to three syscalls,
# so a guest that has not finished in 60s is wedged, not slow.
ROOT="${1:-/home/ubuntu/af14/minrepro}"
TMO="${2:-60}"

for d in "$ROOT"/*/; do
    n=$(basename "$d")
    [ -f "$d/ops.img" ] || continue
    ln -sf /home/ubuntu/af14/kernel/cov5.iso "$d/asterfuzz.iso"
    cp -f /home/ubuntu/af14/iso/seed.img "$d/disk.img"
    rm -f "$d/console.log" /tmp/mon_min.sock

    timeout "$TMO" qemu-system-x86_64 \
      -drive file="$d/asterfuzz.iso",format=raw,index=2,media=cdrom \
      -cpu Icelake-Server,+x2apic,+vmx -smp 1 -m 1G --no-reboot \
      -machine q35,kernel-irqchip=split -accel kvm \
      -serial "file:$d/console.log" -display none \
      -monitor "unix:/tmp/mon_min.sock,server,nowait" \
      -device virtio-blk-pci,bus=pcie.0,addr=0x6,drive=x0,serial=vfz,disable-legacy=on,disable-modern=off,queue-size=64,num-queues=1,request-merging=off,backend_defaults=off,discard=off,write-zeroes=off,event_idx=off,indirect_desc=off \
      -drive if=none,format=raw,id=x0,file="$d/disk.img" \
      -device virtio-blk-pci,bus=pcie.0,addr=0xd,drive=x3,serial=vw2,disable-legacy=on,disable-modern=off,queue-size=64,num-queues=1 \
      -drive if=none,format=raw,id=x3,file="$d/ops.img" \
      -bios /root/ovmf/release/OVMF.fd > "$d/qemu.out" 2>&1

    tr -d '\r' < "$d/console.log" 2>/dev/null | sed 's/\x1b\[[0-9;]*[a-zA-Z]//g' > "$d/clean.log"
    sxend=$(grep -ac 'SXEND' "$d/clean.log")
    nops=$(grep -ac '\[SX [0-9]' "$d/clean.log")
    panic=$(grep -ac 'Uncaught panic' "$d/clean.log")
    last=$(grep -a '\[SX [0-9]' "$d/clean.log" | tail -1)
    if [ "$sxend" != "0" ]; then
        verdict="COMPLETED"
    elif [ "$panic" != "0" ]; then
        verdict="PANIC"
    else
        verdict="HUNG"
    fi
    printf '%-14s %-10s ops_logged=%s  last=[%s]\n' "$n" "$verdict" "$nops" "$last"
done
