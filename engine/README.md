# asterafl

The Rust engine runs ext2 test cases and manages program mutation, coverage
feedback and the corpus. The [Python oracle](../docs/ORACLE.md) uses the
same rules for the engine and the reference runner.

[简体中文](README.zh-CN.md) · [Architecture](../docs/ARCHITECTURE.md)

## Running it

The engine expects QEMU, OVMF, an Asterinas ISO whose initramfs contains
`sysexec`, a seed image and a matching seed corpus. The
[tool index](../tools/README.md) covers ISO preparation, seed creation and
generated input tables. In `engine/`, `cargo build --release` produces
`target/release/asterafl`.

| Option | Purpose |
|---|---|
| `-seedimg <path>` | Select the seed image explicitly. If omitted, the engine uses its configured default. Check the path-pool line in the startup log. |
| `-seeds <dir>` | Load programs generated for the same image. |
| `-table <path>`, `-operators <path>` | Override the syscall and operator tables shipped in this directory. |
| `-oracle <path>` | Override the Python bridge path, which defaults to the checkout used to build the binary. |
| `-out <dir>` | Set the engine's output directory. The QEMU working paths are separate. |
| `-n <rounds>`, `-t <seconds>` | Set a mutation-loop iteration cap, a seconds budget, or both. The deadline is checked between mutation iterations, after setup, baseline and seed processing. |
| `-snapshot` | Restore a saved guest for each fixture with an available snapshot. The default is a cold boot per case. [VM lifecycle](../docs/SNAPSHOT.md) |

`ASTERFUZZ_WORKDIR` relocates the engine's ISO, image and console paths.
Set `ASTERFUZZ_MON_SOCK` separately when relocating the coverage monitor.
`ASTERFUZZ_ACCEL` selects KVM (the default) or TCG in either execution mode.
The Python runner has its own configuration. In particular, its
`ASTERFUZZ_ISO`, `ASTERFUZZ_QEMU` and `ASTERFUZZ_CPU` variables do not
override the Rust executor's values. [Rust configuration](src/executor.rs) ·
[Python configuration](../oracle/config.py)

`ASTERFUZZ_FIXDIR` selects the fixture directory. Use a separate writable
directory for each run that builds fixtures. Set `ASTERFUZZ_NO_FIXBUILD=1`
to read a prebuilt fixture pool. `ASTERFUZZ_FIXTURE` pins the selected index.
In the current cold path without a snapshot pool, the executor stages the
configured seed even when the loop selected another fixture. Verify the
on-disk fixture before attributing differences to an image.

## Coverage and oracle

With `ASTERFUZZ_MINICOV` set to a profile output directory, the engine reads
each guest's LLVM minicov profile via the monitor. Use a matching
`llvm-profdata`, configured with `ASTERFUZZ_LLVM_PROFDATA`. The engine
buckets function-entry and region counts into features. Without minicov,
the engine reports a blind run.

| Setting | Effect |
|---|---|
| `ASTERFUZZ_COV_FILTER` | Restrict coverage to matching function names. |
| `ASTERFUZZ_COV_BASELINE` | Preload coverage from profiles collected with the same ISO. |
| `ASTERFUZZ_COV_AUTOBASELINE=0` | Disable the default empty-program baselines when no explicit baseline is provided. |
| `ASTERFUZZ_COV_MEASURE_ONLY=1` | Collect coverage without using novelty to admit new inputs. |
| `ASTERFUZZ_KEEP_ON_FINDING=0` | In a guided run, use coverage alone for corpus admission. The default also keeps inputs with a new finding signature. |
| `ASTERFUZZ_LKL_LIB` | Path to `liblkl.so`. When set, each round runs LKL in parallel with QEMU and uses LKL's errno trace for L2 instead of the Python model's errno predictions. |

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

The scheduler creates one output directory per worker under `-out` and
uses `<out>/shared` for corpus exchange. QEMU working paths and fixture
configuration are inherited by workers. A separate `-out` directory alone
therefore leaves cold-boot disk and monitor paths shared. The shared corpus
stores programs.
Each worker accounts for its own coverage. An optional shared feature map
influences scheduling and publication according to the selected policy.
[Scheduler](src/main.rs) · [Shared data](src/shared.rs)

The `queue/` directory contains `<tag>.prog` and `<tag>.feats` for
retained inputs. Distillation uses these per-input feature sets.
With multiple workers, the queues are below `w0/`, `w1/`, and so on.
In run logs, `boots` counts execution attempts, including snapshot
rounds. [Run logs](../docs/LONGRUN.md)

## Further reading

- [Program format and mutation](../docs/PROGRAM_FORMAT.md)
- [Snapshot isolation and historical timings](../docs/SNAPSHOT.md)
- [Experiments and finding adjudication](../docs/FINDINGS_LEDGER.md)
- [Original engine experiments and offline build notes](https://github.com/1sh1ro/asterfuzz/blob/ad05e945bc53a45ac4f15e33fa0d1b15996da863/engine/README.md)
