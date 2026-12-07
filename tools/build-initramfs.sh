#!/bin/bash
# Build the guest initramfs for the Rust engine: busybox, the static
# `sysexec` executor, and an init script that leaves the mount to the program.
#
# This is what the engine's `-initrd` takes with `-kernel`. It replaces the
# ISO's built-in initramfs, which pre-mounts the image and so leaves the
# mount path untested. Here the program's first call is the mount.
#
# The init still takes the oracle's evidence on both sides of the program,
# by mounting the same disk the program mounts: a listing and an md5 of
# every file before ([LS0_*] [CT0_*]) and after ([LS_*] [CT_*]), and
# `[FDONE]` once the after-state is read from a fresh mount.
#
set -eu
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
FS="${2:-ext2}"
MODE="${3:-oneshot}"
case "$MODE" in
  oneshot|resident) ;;
  *) echo "usage: build-initramfs.sh [OUT] [ext2|exfat|ramfs] [oneshot|resident]" >&2; exit 2 ;;
esac
case "$FS" in
  ext2|exfat)
    if [ "$MODE" = resident ]; then
      OUT="${1:-$ROOT/engine/target/initramfs-$FS-resident.cpio.gz}"
    else
      OUT="${1:-$ROOT/engine/target/initramfs-$FS.cpio.gz}"
    fi
    ;;
  ramfs)
    if [ "$MODE" = resident ]; then
      OUT="${1:-$ROOT/engine/target/initramfs-ramfs-resident.cpio.gz}"
    else
      OUT="${1:-$ROOT/engine/target/initramfs-ramfs.cpio.gz}"
    fi
    ;;
  *) echo "usage: build-initramfs.sh [OUT] [ext2|exfat|ramfs] [oneshot|resident]" >&2; exit 2 ;;
esac
mkdir -p "$(dirname "$OUT")" && OUT="$(cd "$(dirname "$OUT")" && pwd)/$(basename "$OUT")"
WORK="$(mktemp -d /tmp/af-initramfs.XXXXXX)"
trap 'rm -rf "$WORK"' EXIT

BUSYBOX="$(command -v busybox || { echo "busybox not found" >&2; exit 2; })"
gcc -O2 -static -o "$WORK/sysexec" "$ROOT/oracle/sysexec.c"

mkdir -p "$WORK/root/bin"
cp "$BUSYBOX" "$WORK/root/bin/busybox"
cp "$WORK/sysexec" "$WORK/root/bin/sysexec"
for app in sh mount umount ls find md5sum seq sleep sync cd poweroff; do
    ln -s busybox "$WORK/root/bin/$app"
done

cat > "$WORK/root/init" <<EOF
#!/bin/busybox sh
# Guest init. The TEST PROGRAM mounts the image: its first call is
# mount("/dev/vda","/mnt","$FS",...). Nothing here mounts before it.
export PATH=/bin
/bin/busybox mkdir -p /proc /sys /dev /mnt
/bin/busybox mount -t proc none /proc
/bin/busybox mount -t sysfs none /sys
/bin/busybox mount -t devtmpfs devtmpfs /dev
echo "[X0] up"
for i in \$(/bin/busybox seq 1 50); do [ -e /dev/vdb ] && break; /bin/busybox sleep 0.1; done
[ -e /dev/vdb ] || echo "[X0] WARN: /dev/vdb still absent"
EOF

if [ "$MODE" = resident ]; then
cat >> "$WORK/root/init" <<EOF

# Resident supervisor mode: keep one VM alive across rounds and accept
# RUN commands over /dev/hvc0 (virtio-console).
for i in \$(/bin/busybox seq 1 50); do [ -e /dev/hvc0 ] && break; /bin/busybox sleep 0.1; done
[ -e /dev/hvc0 ] || echo "[X0] WARN: /dev/hvc0 still absent"
exec /bin/sysexec --resident $FS /dev/hvc0
EOF
elif [ "$FS" = ramfs ]; then
cat >> "$WORK/root/init" <<'EOF'

# ramfs is a memory filesystem: there is no seed image to read a before-state
# from, and a post-program remount would create a NEW empty ramfs, whose
# listing would only lie. The oracle knows this (strict_image off, no image)
# and judges ramfs rounds by the call sequence alone.
echo "[X0] awaiting program mount"
cd /mnt
/bin/sysexec 0
echo "[SXEXIT] $?"
cd /
/bin/busybox sync
echo "[FDONE]"
/bin/busybox poweroff -f
/bin/busybox sleep 300
EOF
else
cat >> "$WORK/root/init" <<EOF

# The before-state, read and released so the program finds /mnt free.
if /bin/busybox mount -t $FS /dev/vda /mnt 2>/dev/null; then
  echo "[LS0_START]"; /bin/busybox ls -laR /mnt; echo "[LS0_END]"
  echo "[CT0_START]"; /bin/busybox find /mnt -type f -exec /bin/busybox md5sum {} ';'; echo "[CT0_END]"
  /bin/busybox umount /mnt
else
  echo "[X0] WARN: pre-state read failed"
fi

echo "[X0] awaiting program mount"
cd /mnt
/bin/sysexec 0
echo "[SXEXIT] $?"
cd /

# The after-state, from a fresh mount of the disk the program mounted.
/bin/busybox sync
/bin/busybox umount /mnt 2>/dev/null
if /bin/busybox mount -t $FS /dev/vda /mnt 2>/dev/null; then
  echo "[LS_START]"; /bin/busybox ls -laR /mnt; echo "[LS_END]"
  echo "[CT_START]"; /bin/busybox find /mnt -type f -exec /bin/busybox md5sum {} ';'; echo "[CT_END]"
  /bin/busybox umount /mnt
  echo "[FDONE]"
fi
/bin/busybox poweroff -f
/bin/busybox sleep 300
EOF
fi
chmod +x "$WORK/root/init"

mkdir -p "$(dirname "$OUT")"
(cd "$WORK/root" && find . | cpio -H newc -o --owner 0:0 2>/dev/null | gzip -9) > "$OUT"
echo "$OUT"
