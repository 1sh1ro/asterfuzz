"""asterfuzz config."""
from pathlib import Path

ASTERINAS = Path("/home/ubuntu/asterinas")
BUILD = Path("/home/ubuntu/asterinas/test/initramfs/build")
# The pristine ext2 fixture every round starts from, and the one the symbolic
# model is allowed to be judged against. It used to point at
# /home/ubuntu/hydra-asterinas/seed_ext2.img, which does not exist on this
# box; a missing seed is not an error anyone would notice until a round came
# back with an empty mount, which looks exactly like a filesystem bug.
SEED_IMAGE = Path("/home/ubuntu/asterfuzz/seed_ext2.img")
WORKDIR = Path("/home/ubuntu/asterfuzz")
WORKLOAD_IMAGE = WORKDIR / "ops.img"
TARGET_IMAGE = WORKDIR / "disk.img"
ISO = Path("/home/ubuntu/asterfuzz/asterfuzz.iso")
ISO_ROOT = Path("/home/ubuntu/asterfuzz/iso_root")
KERNEL_ELF = Path("/home/ubuntu/asterinas/target/osdk/asterinas-osdk-bin.elf")
KERNEL_ELF_ISO = Path("/home/ubuntu/asterinas/target/osdk/iso_root/boot/asterinas-osdk-bin")
OVMF = Path("/root/ovmf/release/OVMF.fd")
CONSOLE_LOG = WORKDIR / "console.log"
COV_PLUGIN = Path("/home/ubuntu/qemu-plugin-cov/libcov_edge_nogate.so")
COV_RANGES = Path("/home/ubuntu/hydra-asterinas/fs_ranges.txt")
COV_SHM = Path("/dev/shm/asterfuzz_cov")
SYSEXEC = "ffffffff88bb770d"  # LSTAR in this build (re-derive if kernel changes)

# Hydra-asterinas inheritance: its libafl havoc sidecar (bytes -> bytes, image
# length preserved) and its 72-image boot-survivor anomaly corpus.
HYDRA_MUTATOR = Path("/home/ubuntu/hydra-asterinas/mutator-rs/target/release/hydra-mutator")
HYDRA_CORPUS = Path("/home/ubuntu/hydra-asterinas/corpus")
# Share of dirty-round perturbations done by the sidecar instead of the
# built-in ext2 pokes. libafl's havoc operator suite is broader than our pokes
# but structure-blind; the pokes are narrow but aimed. Both is better than
# either.
SIDECAR_P = 0.4

UID_ROOT = 0
UID_USER = 1000
ROLES = (UID_ROOT, UID_USER)

# Wall-clock ceiling for one QEMU boot. Exceeding it means the guest hung --
# the run is then reported as an L1 finding and its L3 result is discarded,
# because a killed boot never reaches umount/sync.
BOOT_TIMEOUT_S = 150
# Grace for process teardown after `timeout` fires.
BOOT_TIMEOUT_GRACE_S = 3

MAP_SIZE = 65536
MAX_TOTAL_ARGS = 2 * 1024 * 1024

QEMU_ARGS = (
    "-cpu Icelake-Server,+x2apic,+vmx -smp 1 -m 1G --no-reboot "
    "-machine q35,kernel-irqchip=split -accel tcg "
    "-display none -device isa-debug-exit,iobase=0xf4,iosize=0x04 "
    "-device virtio-blk-pci,bus=pcie.0,addr=0x6,drive=x0,serial=vfz,"
    "disable-legacy=on,disable-modern=off,queue-size=64,num-queues=1,"
    "request-merging=off,backend_defaults=off,discard=off,write-zeroes=off,"
    "event_idx=off,indirect_desc=off "
    "-drive if=none,format=raw,id=x0,file={disk} "
    "-bios /root/ovmf/release/OVMF.fd"
)
