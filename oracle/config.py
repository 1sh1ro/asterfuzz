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


def _first_existing(paths: list[str]) -> str:
    """The first path that is there, or the first one if none is.

    A default that names one account's home directory is a default that
    only works on that account's box. The firmware, the kernel checkout
    and the workdir all live in different places on different boxes, and
    a path that is not there fails late and confusingly -- a boot that
    ends with no console output at all.
    """
    for p in paths:
        if os.path.exists(p):
            return p
    return paths[0]


ASTERINAS = _p("ASTERFUZZ_ASTERINAS",
               _first_existing(["/home/ubuntu/asterinas",
                                str(Path.home() / "asterinas")]))
BUILD = ASTERINAS / "test/initramfs/build"
# The pristine ext2 fixture every round starts from, and the one the symbolic
# model is allowed to be judged against. It used to point at
# /home/ubuntu/hydra-asterinas/seed_ext2.img, which does not exist on this
# box; a missing seed is not an error anyone would notice until a round came
# back with an empty mount, which looks exactly like a filesystem bug.
WORKDIR = _p("ASTERFUZZ_WORKDIR",
             _first_existing(["/home/ubuntu/asterfuzz",
                              str(Path.home() / "asterfuzz")]))
_BASE_WORKDIR = WORKDIR
FS = os.environ.get("ASTERFUZZ_FS", "ext2")
SEED_IMAGE = _p("ASTERFUZZ_SEED_IMAGE", WORKDIR / "seed_ext2.img")
WORKLOAD_IMAGE = WORKDIR / "ops.img"
TARGET_IMAGE = WORKDIR / "disk.img"
ISO = _p("ASTERFUZZ_ISO", WORKDIR / "asterfuzz.iso")
KERNEL_ELF_ISO = _p("ASTERFUZZ_KERNEL_ELF",
                   ASTERINAS / "target/osdk/iso_root/boot/asterinas-osdk-bin")
# The firmware. The historical path is the one the runs were measured on,
# but the firmware also ships with the distro, and every box that has it
# has it in one of these places.
OVMF = _p("ASTERFUZZ_OVMF", _first_existing([
    "/root/ovmf/release/OVMF.fd",
    "/usr/share/OVMF/OVMF.fd",
    "/usr/share/ovmf/OVMF.fd",
    "/usr/share/edk2/ovmf/OVMF.fd",
]))
CONSOLE_LOG = WORKDIR / "console.log"
# QEMU binary. A box whose distro ships an ancient qemu (RHEL 7 has 1.5.3,
# which knows neither q35 nor kernel-irqchip and cannot boot this guest) needs
# to point at a self-built one; PATH alone is not enough because the name is
# not always present under that name.
QEMU = os.environ.get("ASTERFUZZ_QEMU", "qemu-system-x86_64")
# Guest CPU model. The pinned one is what the runs were measured on; a host
# whose QEMU predates that model name can fall back to "host".
CPU = os.environ.get("ASTERFUZZ_CPU", "Icelake-Server,+x2apic,+vmx")

# Coverage is the kernel's own minicov instrumentation -- the same mechanism
# the Rust engine uses, and the ONLY one: the QEMU TCG-plugin path was deleted
# (its callbacks never fired under KVM and the plugin is not on this host).
# One mechanism means the Python driver and the engine report the same feature
# count for the same program, which is the cross-check that the two really
# are one. Every setting mirrors the engine's (engine/src/executor.rs):
#   ACCEL      ASTERFUZZ_ACCEL      QEMU accelerator, kvm by default
#   MON_SOCK   ASTERFUZZ_MON_SOCK    HMP socket the blob is read through
#   MINICOV    ASTERFUZZ_MINICOV     blob dump dir; UNSET means blind
#   LLVM_PROFDATA / LD_LIBRARY_PATH  the profraw toolchain, nightly build
ACCEL = os.environ.get("ASTERFUZZ_ACCEL", "kvm")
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

def use_fs(name: str, base=None) -> Path:
    """Point the run's files at one filesystem's own directory.

    ext2 keeps the historic flat layout (`WORKDIR/seed_ext2.img`,
    `WORKDIR/disk.img`, `WORKDIR/asterfuzz.iso`): existing boxes and
    `ASTERFUZZ_SKIP_BUILD=1` prebuilt ISOs have to keep working untouched.
    Every other type gets `<base>/fs/<name>/`, so a run of one type cannot
    overwrite another's seed, target image, ISO, or console log. That is the
    "different folders" half of adding a type: the code is separated by
    package (`oracle/fs/<name>/`), the run artifacts by directory.

    Per-path environment overrides still win, because an operator pointing
    `ASTERFUZZ_SEED_IMAGE` at a hand-built fixture means it for any type.
    `base` exists for tests; the driver passes nothing.
    """
    global FS, WORKDIR, SEED_IMAGE, WORKLOAD_IMAGE, TARGET_IMAGE, ISO
    global CONSOLE_LOG
    FS = name
    root = Path(base) if base is not None else _BASE_WORKDIR
    if name == "ext2":
        WORKDIR = root
    else:
        WORKDIR = root / "fs" / name
    SEED_IMAGE = _p("ASTERFUZZ_SEED_IMAGE", WORKDIR / f"seed_{name}.img")
    WORKLOAD_IMAGE = WORKDIR / "ops.img"
    TARGET_IMAGE = WORKDIR / "disk.img"
    ISO = _p("ASTERFUZZ_ISO", WORKDIR / "asterfuzz.iso")
    CONSOLE_LOG = WORKDIR / "console.log"
    return WORKDIR
