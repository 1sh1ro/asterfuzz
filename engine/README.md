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

From the engine directory, display the available settings with:

```sh
./target/release/asterafl --help
```

| Setting | Meaning |
|---|---|
| `-workdir DIR` | Run directory (default: current directory). Reports and queues go under `out/`. |
| `-iso PATH`, `-seedimg PATH` | Guest ISO and seed disk. Defaults are `asterfuzz.iso` and `seed_ext2.img` in the run directory. |
| `-repo DIR`, `-seeds DIR` | Source checkout (defaults to the build checkout) and program corpus (defaults to its `canary/cases`). The checkout supplies both tables and the Python bridge under `engine/`. |
| `-n N`, `-t SECONDS`, `-seed N` | Limit mutation rounds, set a wall-clock budget, or choose the random seed. The default is 60 rounds. A positive `-t` removes that default cap, and when both limits are explicit, the first one reached ends the run. |
| `-workers N`, `-snapshot`, `-accel MODE` | Worker count, snapshot reuse, and acceleration (`kvm` or `tcg`). Defaults are one worker, cold boots, and KVM. |
| `-lkl LIB` | Use the specified LKL library for errno comparison. |
| `-coverage`, `-coverage=SUBSTRING` | Enable raw profiles under `mc/`. The optional substring filters function names. |
| `-toolchain DIR` | Matching rustup toolchain directory containing the LLVM tools and libraries. |
| `-fixtures DIR`, `-fixture INDEX` | Reuse a prebuilt fixture directory without running the builder, or pin the fixture index. |
| `-checkcov FILE` | Inspect a coverage profile as a separate diagnostic. |

For Rust launches, replace the old `ASTERFUZZ_*` settings with flags. Use `-workdir` to locate output and `-repo` to locate the bridge and tables. The engine resolves `python3` through `PATH`. The standalone Python runner keeps its own [configuration](../oracle/config.py).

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
