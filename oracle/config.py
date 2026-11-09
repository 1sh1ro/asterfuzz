"""asterfuzz config.

Every path is overridable by environment variable, with the development
host's layout as the default. The README says "expect to adjust them on a
different box"; editing this file on every box is worse than setting four
variables, and a hardcoded path that silently points at the wrong image is
the failure mode this file exists to avoid (see the SEED_IMAGE note below).
"""
import os
from pathlib import Path


def _p(env: str, default) -> Path:
    return Path(os.environ.get(env, str(default)))


ASTERINAS = _p("ASTERFUZZ_ASTERINAS", "/home/ubuntu/asterinas")
BUILD = ASTERINAS / "test/initramfs/build"
# The pristine ext2 fixture every round starts from, and the one the symbolic
# model is allowed to be judged against. It used to point at
# /home/ubuntu/hydra-asterinas/seed_ext2.img, which does not exist on this
# box; a missing seed is not an error anyone would notice until a round came
# back with an empty mount, which looks exactly like a filesystem bug.
WORKDIR = _p("ASTERFUZZ_WORKDIR", "/home/ubuntu/asterfuzz")
SEED_IMAGE = _p("ASTERFUZZ_SEED_IMAGE", WORKDIR / "seed_ext2.img")
WORKLOAD_IMAGE = WORKDIR / "ops.img"
TARGET_IMAGE = WORKDIR / "disk.img"
ISO = _p("ASTERFUZZ_ISO", WORKDIR / "asterfuzz.iso")
KERNEL_ELF_ISO = _p("ASTERFUZZ_KERNEL_ELF",
                   ASTERINAS / "target/osdk/iso_root/boot/asterinas-osdk-bin")
OVMF = _p("ASTERFUZZ_OVMF", "/root/ovmf/release/OVMF.fd")
CONSOLE_LOG = WORKDIR / "console.log"
# QEMU binary. A box whose distro ships an ancient qemu (RHEL 7 has 1.5.3,
# which knows neither q35 nor kernel-irqchip and cannot boot this guest) needs
# to point at a self-built one; PATH alone is not enough because the name is
# not always present under that name.
QEMU = os.environ.get("ASTERFUZZ_QEMU", "qemu-system-x86_64")
# Guest CPU model. The pinned one is what the runs were measured on; a host
# whose QEMU predates that model name can fall back to "host".
CPU = os.environ.get("ASTERFUZZ_CPU", "Icelake-Server,+x2apic,+vmx")

# Coverage has two backends behind one interface. They read the same kernel
# differently, and both produce a set of stable feature strings, so the
# search loop above them is identical:
#
#   minicov  guest-internal LLVM source-based coverage. The coverage build
#            prints `#### Coverage: <vaddr> <len>` on its way out; the host
#            drags those bytes out with HMP `memsave` and llvm-profdata turns
#            them into function/region features. Works under any accelerator
#            because the counters live in guest RAM, which is why it is the
#            preferred backend whenever /dev/kvm exists (KVM boots ~35% faster
#            than TCG and the blob path is accelerator-agnostic).
#
#   plugin   QEMU TCG plugin (`-plugin libcov_edge_nogate.so`) writing an edge
#            bitmap into host shared memory. The callbacks fire only from the
#            TCG translator, so this backend REQUIRES -accel tcg and is the
#            fallback for hosts without hardware virtualization. Its features
#            are edge slots (`e:<slot>`), not function/region strings, so the
#            two backends are never mixed inside one run: `COV` picks one at
#            start-up and `Feedback.absorb` only ever sees that kind.
#
# ASTERFUZZ_COV=auto (the default) prefers minicov when the kernel is a
# coverage build and /dev/kvm is present, and falls back to the plugin when
# the plugin library exists, and finally to blind. Set it explicitly
# (`minicov`/`plugin`/`blind`) to pin one; the chosen backend is printed at
# start-up so a run's coverage numbers are never ambiguous about their origin.
MON_SOCK = Path(os.environ.get("ASTERFUZZ_MON_SOCK", str(WORKDIR / "mon.sock")))
_minicov = os.environ.get("ASTERFUZZ_MINICOV")
MINICOV = Path(_minicov) if _minicov else None
LLVM_PROFDATA = os.environ.get(
    "ASTERFUZZ_LLVM_PROFDATA",
    str(Path.home() / ".rustup/toolchains/"
        "nightly-2026-07-21-x86_64-unknown-linux-gnu/lib/rustlib/"
        "x86_64-unknown-linux-gnu/bin/llvm-profdata"))
LD_LIBRARY_PATH = os.environ.get(
    "ASTERFUZZ_LD_LIBRARY_PATH",
    str(Path.home() / ".rustup/toolchains/"
        "nightly-2026-07-21-x86_64-unknown-linux-gnu/lib"))

# TCG-plugin backend. The library and the range filter are this box's
# artifacts, so both are environment-overridable and neither has a default
# that pretends to exist elsewhere.
COV_PLUGIN = _p("ASTERFUZZ_COV_PLUGIN",
                "/home/ubuntu/qemu-plugin-cov/libcov_edge_nogate.so")
COV_RANGES = _p("ASTERFUZZ_COV_RANGES",
                "/home/ubuntu/hydra-asterinas/fs_ranges.txt")
COV_SHM = _p("ASTERFUZZ_COV_SHM", "/dev/shm/asterfuzz_cov")
# The plugin's bitmap is MAP_SIZE slots of u64 hit counts (see
# libcov_edge_nogate.so: one u64 per edge slot). Only used to bound the read;
# the slot set is derived from which u64s are nonzero.
MAP_SIZE = int(os.environ.get("ASTERFUZZ_MAP_SIZE", "65536"))

COV = os.environ.get("ASTERFUZZ_COV", "auto")
# KVM presence decides the default accelerator, not the coverage backend:
# the backend already knows whether it can run under KVM.
_kvm = Path("/dev/kvm").exists()
ACCEL = os.environ.get(
    "ASTERFUZZ_ACCEL", "kvm" if (_kvm and COV != "plugin") else "tcg")


# Hydra-asterinas inheritance: its libafl havoc sidecar (bytes -> bytes, image
# length preserved) and its 72-image boot-survivor anomaly corpus.
HYDRA_MUTATOR = _p("ASTERFUZZ_HYDRA_MUTATOR",
                   "/home/ubuntu/hydra-asterinas/mutator-rs/target/release/hydra-mutator")
HYDRA_CORPUS = _p("ASTERFUZZ_HYDRA_CORPUS", "/home/ubuntu/hydra-asterinas/corpus")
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
