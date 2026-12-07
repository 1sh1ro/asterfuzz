# AsterFuzz

AsterFuzz tests the [Asterinas](https://github.com/asterinas/asterinas) filesystem
with pairs of disk images and syscall programs. The Rust engine runs ext2 cases
under QEMU, and the Python oracle evaluates the resulting evidence. The Python
reference runner is an independent control arm over the same oracle.

[简体中文](README.zh-CN.md) · [Documentation index](docs/README.md)

## How it works

- **Image.** The ext2 engine builds or loads a pool of fixtures from a seed
  image. It also builds a path pool from the seed to generate filesystem
  arguments.
- **Program.** The engine edits an ordered list of syscalls. The guest executor
  reads the [AFS1 wire format](docs/PROGRAM_FORMAT.md) and records each call's
  return value and errno.
- **Coverage.** A coverage-instrumented guest reports LLVM minicov profiles.
  The host reads them through the QEMU monitor and uses the resulting features
  for corpus feedback. This collection path supports KVM and TCG.
- **Judgement.** The [Python oracle](docs/ORACLE.md) checks crash and hang
  evidence, modeled errno, filesystem state and allocation accounting. Every
  check has its own evidence requirements. L5 power-loss consistency is
  registered and currently exercised in offline checks. Findings are candidates
  for verification. [Findings ledger](docs/FINDINGS_LEDGER.md)

## Repository layout

| Directory | Role |
|---|---|
| [`engine/`](engine/README.md) | Rust engine: scheduling, mutation, VM execution, coverage feedback |
| [`oracle/`](oracle/README.md) | Judgement layer: the model and the layered checks |
| [`runner/`](runner/README.md) | Python reference driver (control arm), ext2 only |
| [`tools/`](tools/README.md) | Seed images, offline checks, canary replay, corpus distillation |
| [`canary/`](canary/) | Checked-in regression cases and the divergence baseline |
| [`ci/`](ci/README.md) | Data tables read by the engine and the tools |
| [`tests/`](tests/) | Python unit tests and cross-language consistency tests |
| [`docs/`](docs/README.md) | Design documents |

**[`kernel-fixtures/`](kernel-fixtures/README.md) does not belong to this
repository.** It is a staging area of test cases destined for
[asterinas](https://github.com/asterinas/asterinas); nothing in it takes part
in this repository's build or runs. See its own README for the wiring.

For the dependency direction between these directories, the several
implementations of the AFS1 format, and the known defects, see the
[architecture document](docs/ARCHITECTURE.md).

## Running it

| Entry point | Role | Current VM lifecycle |
|---|---|---|
| [Rust engine](engine/README.md) | Primary ext2 driver | Cold boot per case by default. `-snapshot` restores a saved guest between cases when the fixture has a snapshot. |
| [Python runner](runner/README.md) | Reference driver and control arm | Cold boot per case. |
| [Canary](docs/CI.md#l1-差分-canary) | Replay checked-in regression cases | Cold boot per case. |

See the [engine guide](engine/README.md#quick-start) for building the engine,
the kernel and the initramfs, and for configuration. The [tool index](tools/README.md) covers seed images
and offline diagnostics.

The Rust engine selects KVM or TCG with `-accel`. The Python runner uses `ASTERFUZZ_ACCEL`.
[Snapshot execution](docs/SNAPSHOT.md) governs VM reuse separately. A resident
guest executor and the transition to two execution modes are proposed in
[issue #99](https://github.com/1sh1ro/asterfuzz/issues/99).

### Fixed ext2 regression with LKL

This optional regression runs the same three programs (open/close, truncate,
and mkdir/remove) on Asterinas and the Linux Kernel Library (LKL). It compares
errno after each call. The Asterinas side uses the existing canary guest ISO,
OVMF firmware and ext2 seed. The Linux side needs a separately built `liblkl.so`.

Run the setup script from the AsterFuzz root on a Linux host with `curl`, `tar`,
Bash, `flock`, Python 3 and a kernel build toolchain (GCC, GNU Make, binutils,
flex, bison and bc). It fetches the pinned LKL revision into `../lkl-linux`, builds
the shared library and checks that Python can load it. The command saves its
absolute path for the regression below. [Upstream build guide](https://github.com/lkl/linux/blob/d0f76a77e8c2ca68bd7d96190b8da09040eab072/Documentation/lkl/lkl.txt#L28-L46)

```sh
LKL_LIB="$(bash tools/build_lkl.sh)"
```

Rerunning the script uses the existing checkout and an incremental build. To use
a different source directory, pass its path to the script. If you already have a
compatible `liblkl.so`, set `LKL_LIB` to its absolute path. Set
`SMOKE_ISO`, `SMOKE_OVMF` and `SMOKE_SEED` to your canary ISO, firmware and
ext2 seed file paths. Run from the AsterFuzz root with KVM, or use `--accel tcg`
for software emulation.

```sh
python3 -m tools.lkl_regression --lkl-lib "$LKL_LIB" \
  --iso "$SMOKE_ISO" --ovmf "$SMOKE_OVMF" --seed "$SMOKE_SEED" --accel kvm
```

The report prints both errno values per step. Exit `0` means every step matched,
`1` means a difference, and `2` means the evidence was incomplete.
