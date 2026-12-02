# AsterFuzz

AsterFuzz tests the [Asterinas](https://github.com/asterinas/asterinas) filesystem
with pairs of disk images and syscall programs. The Rust engine runs ext2 cases
under QEMU, and the Python oracle evaluates the resulting evidence. The Python
reference runner also supports exFAT.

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

## Running it

| Entry point | Role | Current VM lifecycle |
|---|---|---|
| [Rust engine](engine/README.md) | Primary ext2 driver | Cold boot per case by default. `-snapshot` restores a saved guest between cases when the fixture has a snapshot. |
| [Python runner](runner/README.md) | Reference driver and exFAT support | Cold boot per case. |
| [Canary](docs/CI.md#l1-差分-canary) | Replay checked-in regression cases | Cold boot per case. |

See the [engine guide](engine/README.md#running-it) for build, fixture and
configuration instructions. The [tool index](tools/README.md) covers seed images
and offline diagnostics.

`ASTERFUZZ_ACCEL` selects KVM or TCG in the Rust engine and Python runner.
[Snapshot execution](docs/SNAPSHOT.md) governs VM reuse separately. A resident
guest executor and the transition to two execution modes are proposed in
[issue #99](https://github.com/1sh1ro/asterfuzz/issues/99).
