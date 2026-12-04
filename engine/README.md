# asterafl

The Rust engine runs ext2 test cases and manages program mutation, coverage
feedback and the corpus. The [Python oracle](../docs/ORACLE.md) uses the
same rules for the engine and the reference runner.

[简体中文](README.zh-CN.md) · [Architecture](../docs/ARCHITECTURE.md)

## Quick start

```sh
# 1. Build the engine (inside engine/)
cargo build --release

# 2. Make a run directory with the two images
mkdir -p ~/af-run
cp /path/to/asterfuzz.iso ~/af-run/           # Asterinas kernel ISO
bash tools/mkseed2.sh ~/af-run/seed_ext2.img  # seed image, built by the script

# 3. Run
engine/target/release/asterafl -workdir ~/af-run
```

Without `-t` the run goes until you press Ctrl+C. The engine prints its
summary and exits; press Ctrl+C twice to end it at once. To bound the run,
pass `-t 1800` (seconds). Results land under `~/af-run/out/`.

### Requirements

| | |
|---|---|
| Packages | `qemu-system-x86`, `ovmf`, `e2fsprogs` (provides `mke2fs` and `debugfs`) |
| Python | 3.10 or newer. Standard library only, nothing to install |
| Acceleration | KVM by default, which needs read/write access to `/dev/kvm`. Without it, pass `-accel tcg`; measured here at about 11 seconds per boot against about 3 with KVM |
| Engine | `cargo build --release` inside `engine/` |

### The two images

The engine looks for `asterfuzz.iso` and `seed_ext2.img` in the run directory
by default. `-iso` and `-seedimg` point it elsewhere.

The **seed image** is built by a script in this repository and needs no root:

```sh
bash tools/mkseed2.sh ~/af-run/seed_ext2.img
```

The **kernel ISO** you have to bring yourself. It is an Asterinas image whose
initramfs contains `sysexec`, and this repository does not build kernels.
Without it the engine cannot run. `tools/mkiso.py` splices a `sysexec`
initramfs into an existing coverage ISO, but it still needs a coverage-instrumented
kernel ISO to start from. See the [tool index](../tools/README.md).

For the `OVMF.fd` firmware, install the `ovmf` package. The engine looks in the
run directory first, then three common system paths, then `/root/ovmf/release/OVMF.fd`.

### What the first run looks like

Startup builds the fixture pool, then runs every seed in the corpus once, and
only then starts mutating. A cold boot is about 3 seconds, so the 37 committed
seeds take around two minutes before any mutation happens. A `-t 30` run
therefore ends during the seed pass. That is expected. Give the run real time
to see mutation: `-t 600` or more.

The `[afl] done:` line is the summary. `boots` is how many virtual machines
were started and `distinct_findings` is the number of findings. Replayable
cases for any finding are under `out/queue/`.

### Common combinations

```sh
# Coverage feedback, 4 workers in parallel, 2 hours
asterafl -workdir ~/af-run -t 7200 -coverage -workers 4

# Reproducible with a fixed seed
asterafl -workdir ~/af-run -t 600 -seed 12345
```

Turning on `-coverage` is recommended. Without it the engine judges only by
crashes and errno and keeps no input that reached new code; the log says `BLIND`.
It needs an ISO built from a coverage-instrumented kernel. A plain ISO yields
no data.

## Options

15 run options, all optional. `asterafl --help` is the authoritative list.

| Option | Meaning |
|---|---|
| `-t SECONDS` | Wall-clock budget for the whole run, including setup. Without it the run is unbounded. |
| `-workdir DIR` | Run directory, default the current directory. Reports and queues go under `out/`. |
| `-iso PATH`, `-seedimg PATH` | Kernel ISO and seed image. Defaults are `asterfuzz.iso` and `seed_ext2.img` in the run directory. |
| `-seeds DIR` | Program corpus, default the repository's `canary/cases`. |
| `-repo DIR` | Checkout supplying both tables and the Python bridge under `engine/`. Defaults to the build checkout. |
| `-seed N` | Random seed, default 0. |
| `-workers N` | Workers in parallel, default 1. |
| `-snapshot` | Restore a virtual machine snapshot between executions instead of a cold boot. |
| `-accel kvm\|tcg` | Virtualisation, default `kvm`. |
| `-fixtures DIR` | Reuse a prebuilt fixture pool and skip building one at startup. |
| `-fixture INDEX` | Run every round against one fixture. 0 is the pristine seed. |
| `-coverage[=SUBSTRING]` | Coverage feedback, with raw profiles under `mc/`. The optional substring filters function names. |
| `-toolchain DIR` | rustup toolchain directory holding the LLVM tools. Defaults to the nightly toolchain. |
| `-lkl LIB` | Use this LKL shared library for the L2 errno comparison. Without it the built-in model is used. |
| `-checkcov FILE` | Inspect an existing coverage profile offline. No virtual machine is started. |

When migrating an older launch, replace each `ASTERFUZZ_*` environment variable
with its option: `-workdir` for output, `-repo` for the bridge and tables. The
engine finds `python3` through `PATH`. The standalone Python runner keeps its
own [configuration](../oracle/config.py) and is not affected.

## Oracle

Seed and mutation cases that reach judgement go through
[`oracle_bridge.py`](oracle_bridge.py) independently of new coverage. The
bridge returns versioned JSON. The engine treats an unknown schema as a
bridge failure. `distinct_findings` counts unique signatures, including
resource observations and unresolved semantic differences. [Oracle evidence](../docs/ORACLE.md)

### Known divergences

`distinct_findings` counts the findings this run found that nobody had
recorded before. The divergences already on record are counted separately,
as `known_divergences`, and are not announced as findings:

```
[afl] known divergences on record: 9 (from .../canary/known-divergences.json)
[afl] done: boots=45 corpus=0 distinct_findings=0 known_divergences=12
```

`canary/known-divergences.json` is the repository's record of where the
guest answers differently from Linux — `chown:0:1` is a chown the guest
accepts where Linux says EPERM, `setxattr:95:2` is an xattr call that
judges the name before the path. They are real, and they are *known*: a
fuzzer that reports them as fresh findings on every run has nothing to say
about what changed since last time. They go to `known_divergences.json` in
the output directory.

The signatures in that file are written the way the canary writes them,
`name:kernel_got:model_wants`, while the engine's own L2 dedup key is the
other way round, `name:model_wants:kernel_got`. The engine reverses the
baseline's entries before comparing them, so a change to either side's
ordering cannot silently turn every known divergence into a new finding.

With no baseline file present the run says so and reports everything as
new, rather than refusing to run: reporting a known divergence as new is
better than not running.

## Workers and the corpus

A single worker keeps runtime disks in the run directory. With multiple workers, worker N uses `wN/` for runtime files, `out/wN/` for results, and `mc/wN/` for raw profiles. Workers exchange corpus entries through `out/shared/`.
Each worker tracks its own coverage.
[Scheduler](src/main.rs) · [Shared data](src/shared.rs)

The `queue/` directory contains `<tag>.prog` and `<tag>.feats` for
retained inputs. Distillation uses these per-input feature sets.
With multiple workers, each queue is in `out/wN/queue/`.
In run logs, `boots` counts execution attempts, including snapshot
rounds. [Run logs](../docs/LONGRUN.md)

## Further reading

- [Program format and mutation](../docs/PROGRAM_FORMAT.md)
- [Snapshot isolation and historical timings](../docs/SNAPSHOT.md)
- [Experiments and finding adjudication](../docs/FINDINGS_LEDGER.md)
- [Original engine experiments and offline build notes](https://github.com/1sh1ro/asterfuzz/blob/ad05e945bc53a45ac4f15e33fa0d1b15996da863/engine/README.md)
