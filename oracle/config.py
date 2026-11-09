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

# Coverage is the kernel's own LLVM instrumentation (minicov) and nothing else.
# The QEMU TCG-plugin backend was deleted: it reported a different vocabulary
# at a coarser, hash-colliding granularity, required TCG (so it was strictly
# worse on any host with /dev/kvm), and minicov runs under TCG too -- its only
# edge was needing no coverage-built kernel, which is a property of the kernel,
# not of the fuzzer.
#
# Two ways to get the counters out, chosen by ASTERFUZZ_COV:
#
#   auto/minicov  the build prints `#### Coverage: <vaddr> <len>` at system
#                 exit; the host drags those bytes out with HMP `memsave` and
#                 llvm-profdata turns them into function/region features.
#   shared        the guest drives `SYS_COV = 1000` (COV_RESET before a case,
#                 COV_CAPTURE after it) so one boot yields one delta per case.
#                 The kernel reuses its capture buffer, so the host memsaves
#                 the same address every round. This is what a long-running,
#                 snapshot-backed campaign wants.
#   blind         no coverage.
#
# The accelerator is independent: the counters live in guest RAM, so coverage
# means the same under KVM and TCG. KVM is the default only because it boots
# ~35% faster; ASTERFUZZ_ACCEL overrides.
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

COV = os.environ.get("ASTERFUZZ_COV", "auto")
ACCEL = os.environ.get("ASTERFUZZ_ACCEL",
                       "kvm" if Path("/dev/kvm").exists() else "tcg")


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
