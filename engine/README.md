# asterafl — coverage-guided syscall-sequence fuzzing for Asterinas

Phase 2 of the fuzzer. The Python run (now `../oracle`) does the grounding
work — it owns the symbolic model, the oracle and the finding dedup. This crate
is the engine: it owns *exploration*, deciding what to execute next from the
coverage the guest reports.

> 中文版见 [README.zh-CN.md](README.zh-CN.md)

## The test case is a syscall, not a byte blob

A test case here is literally a list of syscalls with parenthesised arguments,
which serialize to the guest's `AFS1` wire format (`src/prog.rs`). A complete
seed is an image, mounted, plus that program executed against it.

This is why LibAFL's input is a `Prog` (`src/input.rs`) rather than
`BytesInput`. The mutator can add, delete, **split** and retarget individual
syscalls; a byte-level mutator over the wire format could only do that by
accident, and it would have no idea which four bytes are the `mode` argument.

## What decides the next input

The guest's own minicov instrumentation (the kernel is built with LLVM
source-based coverage). Each boot dumps a profile through the QEMU monitor,
`llvm-profdata show --all-functions --counts` turns it into counters, and the
engine keeps two sets: the **functions** entered (for the numbers in the docs)
and the **features** — every function's entry count and every block/region
counter, each quantized into AFL's `count_class_lookup8` bucket. A feature is
novel if no earlier boot produced that (counter, bucket); that is the keep
rule, and it is the minicov analogue of AFL's coverage map with hit-count
bucketing. Bucketing is sound here because the coverage is deterministic: two
boots of the same program on the same image differ in zero features.

The QEMU TCG-plugin path this engine started with is **gone**: its callbacks
never fired under KVM (the only accelerator these runs use), it needed a
plugin binary that is not installed on the build host, and a run that selected
it printed "running blind" while reporting a flat, plausible-looking coverage
curve. With `ASTERFUZZ_MINICOV` unset the run is now *explicitly* blind — no
profiles, nothing kept on novelty — which is the control arm, and it says so in
its first line.

The QEMU loop itself is written out rather than going through LibAFL's
`Executor` trait. That trait wants an observer tuple, an event manager and an
exit-kind plumbed through a target that here does exactly one thing — write a
blob to a disk, boot, read a profile. From LibAFL only the vocabulary
remains: `Input` on `SysInput` and `MutationResult` on the mutator's returns
(the `Mutator`/`Named` trait impls themselves were plumbing the loop never
called — the main loop invokes the inherent `mutate_once`/`splice_from`
directly — and were removed); the queue is a counter.

## Two toolchain problems worth writing down

**LibAFL 0.13.2's observer lookup is broken on current rustc.** `MatchName` is
implemented for `ObserversTuple` by comparing type names, and the comparison
(`libafl_bolts::tuples::type_eq`) is written as a trick: it relies on
`[T; 1]::clone()` being *specialized away* for `Copy` types, so that cloning
only type-checks when `T == U`. Current rustc specializes that on the unstable
`TrivialClone` marker, which is only auto-implemented by `#[derive(Clone, Copy)]`
— and LibAFL's `Copy` impl for observers is hand-written. The specialization
never fires, `type_eq` returns `false` for every pair including `T == U`,
`match_name` returns `None` for every tuple, and the first `is_interesting` call
panics on `observers.get(..).unwrap()`.

The fix is a vendored `libafl_bolts` 0.13.2 with exactly one function changed —
`type_eq` now compares `type_name::<T>() == type_name::<U>()`, which needs no
specialization and no `'static` bound, and elides lifetimes exactly as the
documented contract requires. It is wired in through `[patch.crates-io]`. The
patched function carries its own comment; nothing else in the crate is
touched. Upgrading LibAFL instead was not an option: only 0.16.1 is vendored
offline, and in that version `tuples` has moved to a crate whose source is not
present.

**QEMU's image lock used to be silent.** When another QEMU holds a write lock
on `disk.img`, the new one exits in 33ms with a message on stderr. The engine
used to send that stderr to `/dev/null`, so every "execution" looked like a
clean run with zero coverage: an unattended run would grind its entire
iteration budget through boots that never happened and report the result as a
coverage plateau. The executor now keeps stderr in `qemu_stderr.log` next to
the console and puts its first line in the launch-failure message. An empty
serial log from a non-killed boot is still a launch failure, and the loop still
aborts after three consecutive ones.

## Layout

| file | what it holds |
|---|---|
| `src/image.rs` | parses the seed image once at startup into a type-partitioned path pool (Rust `istat`) |
| `src/prog.rs` | `Prog`/`Sc`/`Arg`/`Var` and the `AFS1` serializer |
| `src/input.rs` | `SysInput` — the LibAFL `Input` impl |
| `src/syscalls.rs` | the syscall template table, loaded from `syscalls.txt` |
| `src/operators.rs` | the reviewed argument values, loaded from `operators.txt` |
| `src/mutator.rs` | `SysMutator` — the two mutation classes |
| `src/tuner.rs` | the mix between the two classes, settled from the run's yield |
| `src/executor.rs` | QEMU boot, workload staging, bitmap readback |
| `src/oracle.rs` | bridge to the Python oracle, plus finding dedup |
| `src/snapshot.rs` | the snapshot guest: QMP/HMP, `savevm`/`loadvm`, recovery |
| `src/pool.rs` | one snapshot guest per filesystem fixture |
| `src/shared.rs` | the corpus the workers share, with lease-based claims |
| `src/main.rs` | the loop |

## Mutation

Two classes, separately weighted, chosen at random per step. The weight
between them is not a constant: it starts at 0.5 and is settled from what
the run measures — see *The mix* below.

**Structural** — add a syscall, delete one, split one, duplicate one, move one.
Splitting is a distinct operator rather than two inserts because the interesting
filesystem states are *between* calls: an `openat` followed by an `fchmodat` on
the descriptor it returned reaches code neither call reaches alone. A mutator
that can only add or delete whole syscalls has to guess the whole pair, and the
odds of guessing both the pair and its arguments are vanishing. When the call
being split returns a descriptor, the second half is biased toward consuming
it.

**Argument** — change a literal, point an argument at a different variable, or
move where a return value lands.

Inserted calls come from the template table rather than being random, because a
call with random integers dies in argument validation and never reaches a
filesystem. `Const` positions keep their pinned value (`AT_FDCWD` is not a free
choice) and `Flags` positions draw from the table's legal bits, with the empty
set as the modal outcome — "no flag" is the answer that reaches the most code.

A flag table is not always a set of independent switches, and drawing a subset
as if it were produces words the kernel rejects before it does any work. The
table's sixth column says which shape each one is, because only the generator
knows: `E` for a table whose entries are alternatives (`a whence of
SEEK_SET|SEEK_END` is not two whences; `mknodat` wants exactly one file-type
bit), `L` for a table whose low three bits are alternatives and whose other
bits are independent (`O_ACCMODE`), `0` for the ordinary case.

The table is generated from `syscalls.py` by `tools/dumpsys.py`, not retyped in
Rust, so the generator and the mutator cannot disagree about which argument
positions are pinned. A copy is committed at `engine/syscalls.txt`, and
`tests/test_syscalls_table.py` fails if it stops matching the generator.

## The mix: the weight between the two classes is measured, not guessed

The two classes above reach different code. A structural edit changes the
*shape* of the program — which calls it makes, in what order — while an
argument edit changes a value inside a call. A filesystem's answers usually
turn on the shape; a parser's turn on the bytes. Which one is worth more
depends on the kernel, and the mix used to be a hardcoded 0.5 on the
reasoning that "an argument tweak and a sequence edit get comparable
numbers of attempts". That is a guess about a kernel, and it has to be
wrong for some of them.

The run can measure it. Every round reports how many features it gained,
and the mutator reports which class produced the round. The class that
keeps producing coverage earns more of the next rounds; the class that
keeps producing nothing loses. `src/tuner.rs` is that.

Three things keep it from being noise:

- **It reacts to a rate, not to a round.** Most rounds gain nothing at
  all, whichever class they came from, so a single round that gained
  nothing says very little. The tuner compares the two classes' *rates*
  over a window of 64 rounds.

- **A class with too little of the window behind it is not compared.** One
  lucky round out of one is not a rate, so a class needs a quarter of the
  rounds its current weight says it should be getting before its rate
  means anything. The floor follows the weight rather than being a fixed
  share of the window: a fixed quarter is self-defeating, because the
  structural class is the majority at the starting weight of 0.5 -- the
  splice operator counts as structural -- so the argument class never
  reaches a quarter of the window and the tuner never moves. And once the
  weight *had* moved, a fixed floor would want a quarter of the window
  from the class the weight was starving.

- **It moves a little.** The step is at most 0.05, and the weight stays
  inside the range a probability can take. A run that is halfway through
  finding a new corner of the kernel should not have its mix rewritten
  underneath it.

The window is counted in rounds rather than in gains because the gains are
too rare to be a clock: a run may go a thousand rounds without gaining
anything and still be about to.

## The path pool: following Hydra

Every path argument the mutator fills comes from a path that exists in the
image; only *new* names are random, and they are anchored to a real directory.
This is Hydra's `src/istat/istat` step: mount the image, walk it, export it as a
list of (path, type), and let the mutator draw from that.

`src/image.rs` is the Rust version. It parses the seed image once at startup and
hands back a pool partitioned by type — `dirs` / `non_dirs`, matching Hydra's
`avail_dirs` / `avail_non_dirs`. `want_for` picks the partition per syscall the
same way Hydra's mutator does: `getdents64` and `rmdir` draw a directory,
`unlink` draws a non-directory, the creating calls (`mkdirat`, `mknodat`,
`symlinkat`) always draw a fresh leaf, and `openat` draws a fresh leaf 30% of the
time and an existing object otherwise (Hydra's `rand_path()`).

The effect on fidelity is measured, not argued. Share of path arguments in the
corpus that name something real: **12% before the fix** — and that corpus had
been generated against the *wrong* image, so 66% of them were stale names — and
**76% after, with 0% stale**. The errno distribution says the same thing more
loudly: `ENOENT` falls from 42.0% of all ops to outside the top seven, and
success goes from 12.8% to 57.2%. See the path pool section of the top-level
README for the full table.

The remaining 23% of `EINVAL` is the next thing to clean up, and the path pool
does not touch it. Matching each EINVAL call back to its arguments found three
mutator defects, all now fixed: `Flags` and `Const` positions no longer
participate in the "point this argument at a different variable" operator (a
flag word holding the address of a path string makes the kernel read ASCII as a
bitmask — `renameat2` was getting flags = 0x35, the character `'5'`), `Buf`
positions only draw non-string variables, and `pick_flags` no longer keeps each
gate bit independently at probability 1/2, which made the empty set a 1-in-2^n
outcome and every other outcome a combination the table never promised was
valid. A gate is an OR of legal bits, not a claim that their subsets are.

### The descriptor table

The other half of Hydra's design is its FD table, partitioned by `fobj->type`
into `active_file_fds` / `active_dir_fds` and dispatched at `open`. `FdTable` in
`mutator.rs` is that: the program is replayed, each `openat` that lands a
descriptor into a variable is recorded in the file or the directory partition
according to the kind of the path it opened, and a `close` that lands on a real
descriptor ends its life.

This was not a refinement. The syscall table collapsed `FD_FILE`, `FD_DIR`,
`FD_ANY` and `DIRFD` all into "some other kind", so `read(fd, ...)`, `fsync(fd)`
and `getdents64(fd, ...)` were handed a random integer and died in argument
validation. Descriptor-relative operations are where most of the filesystem
code lives, and none of it was being reached.

`DIRFD` is a kind of its own rather than a constant because the two are not
interchangeable: a relative path resolved against a real directory descriptor
reaches dentry lookup on a *different* parent than `AT_FDCWD` does, and that is
the only way at a subtree no absolute path in the pool names.

## Running it

```sh
# The syscall table, derived from oracle/syscalls.py.
python3 ../tools/dumpsys.py table > syscalls.txt

# The reviewed argument values, derived from ci/operators.json.
python3 ../tools/dumpsys.py operators ../ci/operators.json > operators.txt

# Seeds: programs built against the same image the engine will mount.
python3 ../tools/dumpsys.py seeds ../canary/cases seeds

# Image fixtures: build once, then let the engine read them. The engine can
# also build them at startup; prebuilding keeps the image policy in Python.
(cd .. && python3 -m oracle.fixtures seed_ext2_v2.img engine/fixtures 4)

cargo build --release
ASTERFUZZ_FIXDIR=fixtures ASTERFUZZ_NO_FIXBUILD=1 \
./target/release/asterafl -n 400 -seed 777 \
    -table syscalls.txt \
    -operators operators.txt \
    -seedimg ../seed_ext2_v2.img \
    -seeds seeds \
    -out out
```

`-seedimg` has to be given on the command line. It used to be a compile-time
default, and the only symptom of pointing it at the wrong image was that the
fixtures were built from the wrong one and the programs were judged against it.
The startup log now prints which file it read and how large a pool came out:

```
[afl] seed image: /home/ubuntu/asterfuzz/seed_ext2_v2.img
[afl] image path pool: 111 objects (13 dir, 98 non-dir) from /home/ubuntu/asterfuzz/seed_ext2_v2.img
```

The corpus must be generated from *that same* image, or most of its paths are
dead on arrival:

```sh
python3 -m runner.mkseeds ../seed_ext2_v2.img seeds_v2
```

### Coverage filtering (when minicov is on)

These variables decide what coverage is measured and what the signal is.

| variable | effect |
|---|---|
| `ASTERFUZZ_COV_FILTER=10aster_core2fs` | keep only functions whose mangled name contains the string — `aster_core`'s `fs` module, not the whole kernel |
| `ASTERFUZZ_COV_BASELINE=<blob.raw>[:<blob>…]` | seed the seen set from same-ISO blobs (an empty program's boot per pool image), so the harness and the image pool are not counted as new coverage; an unreadable baseline exits |
| `ASTERFUZZ_COV_MEASURE_ONLY=1` | collect and report coverage, but never keep an input on novelty |
| `ASTERFUZZ_SCHEDULE=random` | restore the pre-AFL parent rule (uniform, half the time from the last four pool entries); default is AFL's queue walk |
| `ASTERFUZZ_FIXTURE=<n>` | pin every boot (seed pass included) to fixture `n` — the image dimension held constant, for measuring it or re-running a finding that depended on it |
| `ASTERFUZZ_FIXDIR=<dir>` | fixture directory; when the engine builds the pool it deletes and repopulates this directory, so **parallel runs must not share the default**. A prebuilt pool is read as-is |
| `ASTERFUZZ_NO_FIXBUILD=1` | read `ASTERFUZZ_FIXDIR` as-is instead of rebuilding it — how a prebuilt (or coverage-calibrated) pool is handed to a run |
| `ASTERFUZZ_COV_AUTOBASELINE=0` | disable auto-minted baselines. Default: with minicov on and no `ASTERFUZZ_COV_BASELINE`, the engine boots the empty program once per fixture before the seed pass and pre-spends that union as the baseline — the same blob the manual calibration names, so a guided run can no longer silently degrade to the un-baselined regime (first boot "+35,666 functions", keep rule chasing boot noise). A pinned `ASTERFUZZ_FIXTURE` baselines only itself, which keeps the `-n 0` calibration runs' `mc/1.raw` harvest working |
| `ASTERFUZZ_KEEP_ON_FINDING=0` | restore coverage-only admission (the pre-AFL keep rule). Default: an input is also kept when its boot produced a finding the run has not seen, so the shape that reached a divergence stays in the queue to be mutated further; rediscovery does not re-keep (the dedup key gates it). Applies to the guided arm only — blind and measure-only are controls and keep nothing by definition |

Coverage is counted in **features**: every function's entry count and every
block/region counter, each quantized into AFL's `count_class_lookup8` bucket
(`parse_profraw_features`). This is the minicov analogue of AFL's coverage map with
hit-count bucketing, and it is what the keep rule reads. Functions are reported
beside it because every earlier number in the docs is a function count.

All of these are off when unset, and an *empty* value counts as unset — except
the two newest, which default to on and are described after the sample line.
The final line reports both layers, the baselines, and each run's own
contribution:

```
[afl] done: boots=43 corpus=23 distinct_findings=8 functions_covered=5259 \
      fuzzer_added=603 features_covered=9359 fuzzer_added_features=1269 \
      filtered_total=19997 baseline=4656 baseline_features=8090 coverage_dumps=43/43
```

Two of the newest defaults are **on** rather than off, and both exist because a
forgotten env var used to change what every number means:

* the **auto-baseline** mints the per-fixture baseline itself (empty program,
  one boot per fixture, before the seed pass), so an un-baselined guided run
  is no longer possible by accident;
* the **finding-driven keep rule** admits an input whose boot produced a
  finding new to this run, in addition to feature novelty. Measured A/Bs of
  the coverage half never showed it moving an outcome, while every confirmed
  bug arrived by mutation plus the oracle — so the verdict the loop selects
  on now includes the oracle's. A crash or hang reproducer is kept the same
  way, which the coverage rule alone never did.

Neither is measured yet: the adjudication wants n >= 20 paired instances per
arm on the parallel lever, and that measurement is open.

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

## Building without network

The build host (`tabby-14`) is a sealed container: DNS resolves, but every
outbound TCP connection times out — `crates.io`, the rsproxy/ustc/tuna mirrors
and apt alike. What it does have: clang 14/18 with libclang, `libssl-dev`,
`libz3-dev`, `pkg-config`, and a Rust 1.85.0 toolchain at `/opt/rust` (not on
`PATH`). The only missing piece is the crate dependency tree, so vendor it on a
machine that does reach crates.io and carry it over:

```sh
# where crates.io is reachable, in a copy of this directory
cargo update -p uuid --precise 1.26.1          # see below
cargo vendor --versioned-dirs vendor-deps
tar czf vendor-deps.tar.gz vendor-deps Cargo.lock
scp vendor-deps.tar.gz Cargo.lock tabby-14:/home/ubuntu/af14/
```

```sh
# on tabby-14
cd /home/ubuntu/af14 && tar xzf vendor-deps.tar.gz
mkdir -p engine/.cargo && cat > engine/.cargo/config.toml <<'EOF'
[source.crates-io]
replace-with = "vendored-sources"

[source.vendored-sources]
directory = "/home/ubuntu/af14/vendor-deps"
EOF
cd engine && PATH=/opt/rust/bin:$PATH cargo build --release --offline -j 32
```

Three traps, each paid for once:

- **`uuid` must be pinned.** libafl's `std` feature pulls `uuid`, versions
  1.27+ declare `rust-version = 1.89`, and the host toolchain is 1.85.0, so
  cargo refuses to build it. `cargo update -p uuid --precise 1.26.1` picks the
  newest release that still declares 1.85.0.
- **The tarball has to land one level down.** Extracting with
  `--strip-components=1 --wildcards "vendor-deps/*"` scatters the 110 crate
  directories into the parent; the source replacement then reads an empty
  directory and cargo fails with "no matching package named `libafl` found".
  Extract the archive as it is (it already carries the directory), or move the
  strays back into `vendor-deps/`.
- **The vendored tree does not contain `libafl_bolts`.** `[patch.crates-io]`
  in `Cargo.toml` points that crate at `vendor/libafl_bolts` (the upstream
  source with `tuples::type_eq` replaced — see the comment there), so the path
  directory has to exist; it is in the repository, and `cargo vendor` resolves
  everything else.

After that, rebuilds are incremental: source-only changes recompile `asterafl`
alone, about 1–2 s on 64 cores.

## The throughput ceiling, stated plainly

Each execution is a full QEMU boot of Asterinas with no snapshot restore:
**22.4 s/exec measured on the v5 run on the `14` host**; the same boot is
40 s on HPCCUBE and 15 s on `122` (see `../docs/LONGRUN.md`). That is the same cost
the Python run pays per round, so this engine finds at the run's rate, not at
LibAFL's usual thousands of execs per second. The architecture is right —
coverage-driven selection, structured mutation, novelty-gated corpus — but
throughput is bounded by the target, not by the framework.

The decomposition of those seconds exists now (`tools/exec_decomp.py`): cold
boot to the guest's `[X0]` is ~4.6 s, the post-program teardown is 0.4-13.9 s
depending on host co-tenancy, the minicov monitor readback 0.55 s, profdata
0.28 s, the oracle bridge 0.05 s. So "resumable" alone buys less than the
roadmap hoped, and the load-sensitive teardown is not removed by a snapshot.
The measured plan — snapshot point, rollback proof obligations, and the
priority order they imply — is implemented; see below.

Closing that gap needs the target to be resumable. It is now, two ways:
`-snapshot` restores a QEMU `savevm` snapshot instead of rebooting, and the
guest's own batch mode runs many programs in one boot. See
[Snapshot mode](#snapshot-mode-restore-instead-of-reboot) and
[../docs/SNAPSHOT.md](../docs/SNAPSHOT.md).

## Snapshot mode: restore instead of reboot

`-snapshot` runs the campaign against a **saved machine state** instead of a
fresh boot per program. The engine boots Asterinas once, stops the guest,
`savevm`s it, and from then on every round is `loadvm` + a new workload +
`cont`.

```sh
./target/release/asterafl -seedimg /path/to/seed.img -seeds ../seeds \
    -table syscalls.txt -operators operators.txt \
    -oracle oracle_bridge.py -out ../out -n 400 -snapshot
```

### What it needs from the disks

| disk | format | mode | why |
|---|---|---|---|
| filesystem | qcow2 | writable | `savevm` refuses a writable disk that cannot hold a snapshot: `Device 'x3' is writable but does not support snapshots` |
| workload | raw | **read-only** | a read-only disk is excluded from the snapshot's rollback, so the host can replace the program between restores |

The workload image is the program the guest executes. Because it is
read-only to the guest, the host owns its bytes, and it is rewritten
**after** `loadvm` — restoring RAM before replacing the workload, or the
guest would read the previous round's `/tmp/prog.bin`.

### Where the snapshot is taken

At the guest's `[X0] up` marker: before the mount, before the pre-scan, and
before the workload is read. That point matters. A snapshot taken later
(after `MOUNT_OK`) would restore a guest whose mount already happened, and
the restored round would be missing the `MOUNT_OK` and `LS0` markers that the
oracle expects — so the round would look like a different program than it
was. A restored round's marker sequence is otherwise identical to a cold
boot's.

### What the restore actually rolls back

Both the disk and the RAM. Measured, not assumed:

* eight consecutive rounds each created the same `/mnt/SHARED` directory and
  every `mkdirat` returned `r=0` — not `EEXIST` — so the filesystem is
  genuinely clean each round;
* a RAM probe that created `/tmp/marker` returned `openat r=-2 e=2` in every
  round, so the memory is genuinely clean each round.

### The console is segmented, not accumulated

QEMU keeps its file offset on the serial console file, so truncating the
file in place would leave a sparse hole of NUL bytes in the middle of it.
The engine instead tracks the byte offset each round starts at and hands the
oracle only the bytes that arrived during that round. The oracle's parsers
take the *first* occurrence of their markers, so a round that saw the
accumulated console would be judged against round one's result for ever.

### Measured cost

On `122` (QEMU 6.2, TCG, no KVM):

| | time |
|---|---|
| cold boot | ~7.26 s |
| `savevm` | ~0.30–0.44 s |
| `loadvm` | ~0.18–0.27 s |
| 12 programs in one boot | 9.73 s total, ~0.81 s/program |
| 30 programs in one boot | 25.11 s total, ~0.84 s/program, 0 mismatches |

So a snapshot round costs about **one ninth** of a cold boot. The guest's
own batch mode reaches a similar rate (8 programs: 8.29 s batched against
61 s of separate boots, ~7.4×) but without the isolation — see
[../docs/SNAPSHOT.md](../docs/SNAPSHOT.md) for why the two are not
interchangeable.

On `172.28.102.14` (QEMU 8.2.2, KVM, 64 cores), a round's phases:

```
[afl] round: stop=0.001 loadvm=0.264 write=0.015 guest=0.565 export=0.009
```

| | time |
|---|---|
| cold boot to `[FDONE]` | ~4.74 s |
| a snapshot round | **0.83 s** |
| with minicov on | ~2.0 s (the extra ~1.2 s is reading a 14 MB blob back) |

`ASTERFUZZ_TRACE_ROUND=1` prints those phases per round.

### Throughput comes from parallelism, not from a fast round

A 0.8 s round is not fast on its own. syzkaller's throughput comes from many
parallel workers, not from a fast single round. Measured on the 64-core KVM
box, running independent engines side by side:

| workers | executions | wall | throughput |
|---|---|---|---|
| 8 | 504 | 81 s | 6.2 exec/s |
| 24 | 1512 | 156 s | 9.7 exec/s |
| 48 | 3024 | 261 s | **11.6 exec/s** |

At 48 workers the load average is 72 on 64 cores, so ~12 exec/s is about
where this machine saturates. Those numbers are blind (minicov off), so they
are throughput and not coverage growth.

The engine itself has no worker scheduler yet — the parallel numbers above
come from running several engine processes, not from the engine.

### Against syzkaller on the same box

That box already runs four syzkaller managers (`cfgA74` … `cfgD74`, 4 VMs
each), so they are the natural reference. From the manager logs:

```
candidates=0 corpus=54050 coverage=364977 exec total=20812492 (576/min)
```

All four together are **2147 exec/min ≈ 35.8 exec/s**; a clean 60-second
window measured **50 exec/s**.

The AsterFuzz numbers above were taken while syzkaller was running on the
same 64 cores, so they are *understated* — both were competing for CPU. The
coverage-enabled run is the honest comparison: 16 workers did 1002 boots in
282 s, **3.6 exec/s**, against syzkaller's ~50 exec/s in the same window.

The gap is not in the restore — that part is already won (0.83 s versus a
4.74 s cold boot). The gap is two pieces of engineering:

1. **Coverage readback is expensive.** 1.2 s of the 2.0 s round is reading a
   14 MB blob out of guest memory. syzkaller uses shared memory and
   incremental coverage, not a whole-image dump.
2. **The engine has no worker scheduler.** Several engine processes each run
   their own corpus; they do not share one, and they do not feed each other
   new inputs the way syzkaller's workers do.

Both of those are addressed now; see "The coverage channel", "Workers and
the shared corpus" and "Crash recovery" below.

### The cost that is not paid back

Each resident guest holds ~300 MB RSS. A pool of four to five snapshot
guests is about what a 3.7 GB host carries, and three concurrent 1 GB
guests were measured to push the host into memory pressure. The pool is
therefore per filesystem fixture, not per program: a snapshot pins one
filesystem, so a campaign that rotates fixtures keeps one resident guest per
fixture.

### The coverage channel

Three costs, handled separately.

**Reading the blob back.** `memsave` used to be followed by two fixed sleeps,
and the sleeps cost more than the transfer: the dump itself is ~0.02 s and the
sleeps were 0.55 s. The monitor commands now wait for the HMP prompt and then
poll the output file until it reaches the requested length.

```
[afl] cov: dump=0.019 bytes=14201032
```

**Parsing it.** `llvm-profdata show` gets `--value-cutoff=1`, which drops the
functions whose counters are all zero. The cutoff is on the counter *value*,
so it cannot hide a function that ran, and the feature set is unchanged --
measured, not assumed:

```
[afl] checkcov: no cutoff: 36252 fns, 49503 feats, 0.447s
[afl] checkcov: cutoff=1: 36252 fns, 49503 feats, 0.335s
[afl] checkcov: the feature set is unchanged: true
```

**Not waiting for it.** The parse touches nothing the guest needs, so it runs
on its own thread while the next round's guest works. The corpus bookkeeping
is therefore one round behind the guest, which is what the AFL queue walk
does anyway: an entry is mutated after it has been judged.

### Workers and the shared corpus

`-workers N` runs N worker processes. `-shared <dir>` names the directory they
exchange inputs through; without it each worker keeps its own corpus and the
run is N independent fuzzers.

The exchange unit is the `.prog` file, named after the input's key. A worker
takes an input by renaming it to a name only it uses, so two workers never
mutate the same program. The claim carries a lease, so a worker that dies
does not take its input with it -- a crash must not lose what the campaign
already found.

The coverage map *was* not shared: each worker kept its own `seen_features`,
so a feature another worker already had was still novel to this one, and
this worker kept the input that reached it. `ASTERFUZZ_SHARED_MAP=1` shares
it. See "The shared coverage map" below for what that changes and what it
was measured to be worth.

### The shared coverage map

The corpus has always been one shared directory. The *coverage map* was not,
and the difference was measured rather than assumed.

Replaying the keep rule over the recorded runs -- every kept input's feature
set is written to the corpus queue, so the rule can be re-run offline --
gave this, over four runs of four workers:

    the discovered features (the ones above the baseline)
      known to more than one worker:        82-87%
      known to exactly one worker:          13-18%

    the corpus with one shared map instead of four per-worker maps
      smaller by:                           43-47%
      features lost:                        0

So the four workers were finding the same features over and over, keeping a
program each time, and ending with a corpus 43-47% larger than the feature
set needed. The shared map removes exactly that redundancy.

Measured live on the KVM host, the shared map does what the replay
predicted. The corpus the workers hand to each other:

```
    the shared corpus, four workers
      without the shared map:   380 programs
      with the shared map:      289 programs      -24%
```

and the replay over the live run's own recorded feature sets gives the same
answer it gave offline:

```
    the map_off run:  462 inputs kept per-worker maps -> 239 with a shared map
    the map_on  run:  455 inputs kept per-worker maps -> 240 with a shared map
    features lost in both:  0
```

The run's own coverage does not change: `functions_covered` and
`features_covered` are counted from the per-worker map, which absorbs every
feature the worker saw whether or not it was new. What the shared map
changes is how much the workers duplicate each other's work.

The map is a set of *shards* in the shared directory: one file per worker,
each holding that worker's own features. A shard is only ever rewritten by
its owner, so two workers cannot clobber each other's features -- the
failure mode of a single shared file, where the last rename wins and the
other worker's features are lost until it flushes again. A worker re-reads
only the shards whose modification time moved, so the steady-state cost is
a directory listing and a few stat calls.

The baseline -- what the guest reaches on an empty program -- is seeded into
the map, because every worker has it from the first second. Without that
the first round of every worker would be credited with discovering the
whole baseline.

The two questions are different, and the map answers only one of them:

- **keep** is the *worker's own* novelty. The worker keeps what it found
  even when another worker got there first, because otherwise it has
  nothing to mutate and nothing to publish.
- **publish** is the *campaign-wide* novelty. An input that reached
  nothing the campaign had not reached yet is not handed over: the other
  workers would find the same features again. That is where the duplicate
  programs go.

An input that carried a new finding is published either way: a bug the
coverage map has already seen is still a bug.

The per-worker map still absorbs every feature the worker saw, so the run's
own totals (`functions_covered`, `features_covered`) do not change. What
changes is what the workers hand to each other.

    ASTERFUZZ_SHARED_MAP=0     # the old behaviour: a map per worker (default)
    ASTERFUZZ_SHARED_MAP=1     # one map for the campaign

How often a worker takes an input another worker found is
`ASTERFUZZ_SHARED_EVERY`: every N rounds, with 0 meaning never. It was
hardcoded to 5 and never measured, so it was measured.

Three settings in the same order of magnitude -- every 5, every 20, never
-- made no difference: the difference between them was inside the
worker-to-worker spread of a single setting, and the one pair that looked
like a result did not reproduce when the same setting was run twice.

Taking from the shared corpus *every round* is a different order of
magnitude, and it does make a difference. Measured over four workers and
200 rounds, two runs of each setting:

                        every20    every1     diff      same-setting bar
    corpus              154.2      167.4    +13.1           7.2
    findings             50.9       60.8     +9.9           5.0
    functions          37785.9   37813.2    +27.4          40.0
    fuzzer_added        1353.0     1459.0   +106.0          41.5
    fuzzer_added_features 7120.9   7362.0   +241.1         194.2

The sign is the same in both repeat pairs for every metric, and the
findings and the fuzzer-added features are outside the bar. So the
frequency matters after all -- the earlier three settings were all
"rarely", and "every round" is a different regime.

The `every20` arms above were run while 30 orphaned QEMU guests from an
older binary were still on the host. The `every1` arms were run after they
were killed, so the wall-clock times are not comparable -- but the
coverage numbers are, and they can be checked against a `every20` arm that
ran on the clean host:

```
                        every20    every20     every1
                         (dirty)   (clean)    (clean)
    findings               50.9       47.8       60.8
    fuzzer_added         1353.0     1328.5     1459.0
    fuzzer_added_features 7120.9    6851.9     7362.0
```

The host state does not bias the comparison: the dirty and the clean
`every20` arms are the same, and `every1` is above both -- findings +12.9
against a bar of 5.0, fuzzer-added features +510.1 against a bar of 194.2.

    ASTERFUZZ_SHARED_EVERY=5     # the old value
    ASTERFUZZ_SHARED_EVERY=20
    ASTERFUZZ_SHARED_EVERY=1     # take from the shared corpus every round
    ASTERFUZZ_SHARED_EVERY=0     # never take another worker's input

### The two together are worse than one of them

Taking from the shared corpus every round and sharing the map are not
independent, and together they are worse than the take frequency alone.
Four workers, 200 rounds, two runs of each setting:

```
                        every1     every1+map    diff     same-setting bar
    findings              60.8         58.5      +2.2          5.0
    functions          37813.2     37869.8     -56.5         40.0
    fuzzer_added        1459.0      1364.0     -95.0         41.5
    fuzzer_added_features 7362.0    6866.8    -495.2        267.5
```

The fuzzer-added features and the functions are *lower* with the map, and
outside the bar in both repeat pairs. The reason is the mechanism: with
the take frequency at one, the shared map suppresses the publish of
502 of 783 rounds, and the shared corpus shrinks from 433 programs to 316.

Those 117 programs are exactly the inputs the workers would have executed
and found nothing new in -- but "nothing new" is not "nothing worth
running". The map's rule (do not hand over an input that reached nothing
the campaign had not reached) is right for a campaign that executes each
input once, and wrong for one that keeps re-running other workers' inputs.

So the two changes pull against each other: the take frequency wants a
large shared corpus to draw from, and the shared map wants a small one.
Together they lose more than the map saves.

The map is still worth having on its own -- it removes 24% of the shared
corpus with no change in coverage -- but it should not be combined with
`ASTERFUZZ_SHARED_EVERY=1` without re-measuring.


A worker that dies is restarted by the scheduler, up to eight times; the
restarted worker picks the corpus back up from the shared directory.

### The mutation mix

The mutator has two classes of edit. A **structural** one changes the shape
of the program -- which calls it makes, in what order -- while an
**argument** one changes a value inside a call. The weight between them
used to be a hardcoded 0.5, on the reasoning that "an argument tweak and a
sequence edit get comparable numbers of attempts". That is a guess about a
kernel, and it has to be wrong for some of them.

The run can measure it. Every round reports how many features it gained,
and the mutator reports which class produced that round. The class that
keeps producing coverage earns more of the next rounds; the class that
keeps producing nothing loses. Three things keep that from being noise:
it reacts to a *rate* over a window of rounds rather than to single
rounds, a class with too little of the window behind it is not compared at
all, and the weight moves a little at a time (at most 0.05) and stays
inside the range a probability can take.

The window is counted in rounds rather than in gains because the gains are
too rare to be a clock: a run may go a thousand rounds without gaining
anything and still be about to.

**This does not make the fuzzer faster, and it is not claimed to.** Four
runs of 200 iterations each, the same seed and fixtures, two arms of the
old fixed mix and two of the adaptive one -- the second pair is what makes
the first pair readable:

```
fixed    0.50: functions 37867 / 37840   features 55615 / 55380
adaptive    : functions 37871 / 37857   features 55514 / 55480
```

The tuner works -- it moved twice in one arm, 0.50 -> 0.45 -> 0.50 -- but
the difference between the settings is inside the noise: 4 functions
against a within-setting spread of up to 27, 101 features against 235.
The guest's coverage is not bit-identical between two boots of the same
image, so the baseline itself moved by 39 features between two runs of
the *same* setting. The mix is not the bottleneck at this scale.

The switch keeps the old behaviour available, and the measurement
reproducible:

    ASTERFUZZ_MUTATION_MIX=fixed     # pin the mix at 0.5 (the old behaviour)
    ASTERFUZZ_MUTATION_MIX=adaptive  # let the run settle it (the default)


### Crash recovery

A kernel panic ends the guest, and an in-place `loadvm` cannot bring it back:
QEMU's own reset path leaves the machine in a state a restored snapshot does
not match. The engine's recovery is to relaunch QEMU with `-loadvm`, which
restores the snapshot into a fresh process and was measured at ~1.21 s to a
running program.

The engine now does this by itself. Every round asks whether the guest is
still alive, so a panic is noticed at once rather than waited out as a
150-second hang -- a hang and a death are different bug classes. When the
guest is gone, QEMU is relaunched with `-loadvm` and the campaign continues.

```
[afl] guest died: qemu exited with 0
[afl] recovering the guest: relaunching with -loadvm
[afl] it11: the guest died during the round
```

The final report carries `deaths=` and `recoveries=` so the two can be
compared: a death that was not recovered is a hole in the campaign.

`deaths` is the total across every phase of the run -- the baseline phase,
the seed pass and the mutation loop -- because the counter lives on the
executor and all three phases go through it. `seed_deaths` and
`baseline_deaths` break the total down by phase. Counting only the seed
pass and the mutation loop would report a death in the baseline phase as
`deaths=0 recoveries=1`, which is self-contradictory.

The guest can also die *between* rounds, after the last round finished.
No round observes that death, so it is counted at the recovery site: a
recovery point that finds the guest gone knows the guest died since the
last round. A flag recording whether the last round already reported a
death keeps the same death from being counted twice.

`seed_deaths` and `baseline_deaths` count the deaths a round observed.
`deaths` is the total, so the difference between it and the two phase
counters is the number of deaths that happened between rounds.


### The corpus queue

Every input the run keeps is written to `out/queue` as a pair: the program
in `<tag>.prog` and the feature set it reached in `<tag>.feats`, one
feature id per line.

`tools/cmin.py` distils a corpus by reading those `.feats` files and
keeping the smallest subset that still covers the union, and the nightly
pipeline points it at `$WORKDIR/out/queue`. Without the queue the
distill -> promote -> inherit chain finds nothing and keeps nothing while
still looking green, which is why the directory is created at startup and
not left to whoever reads it.

The feature ids in the file are the *pre-hash* strings
`tools/blobfeatures.py` prints (`eb:` / `rb:`). The engine hashes features
to u64 for its own novelty rule, but `DefaultHasher` is not stable across
Rust versions, so a hashed id written to disk would not survive a rebuild.

With more than one worker each worker has its own output directory, so the
queues are `out/w0/queue`, `out/w1/queue` and so on. `cmin.py` reads one
directory of `<tag>.feats` files, so a caller that wants the whole run's
corpus has to point it at one worker's queue or gather the queues first.

## Judgement stays in Python

Every input that reaches new coverage is written out and handed to
`engine/oracle_bridge.py`, which runs the same model and oracle the run uses
and returns `{"version": 1, "findings": [...]}`. The engine checks the
version: an unknown schema is an oracle failure, not an empty round. Two
implementations of the same specification would drift, and the drift would
show up as findings that are neither real bugs nor real false positives — the
hardest kind of noise to tell apart from signal.

The engine has to tell the bridge which boots did not finish. A hung guest
never reaches `umount`/`sync`, so its serial log stops mid-op-list and its
remount dump describes a filesystem that was never unmounted; feeding that to
the integrity layer makes every path in the image look missing, and one hang
turns into a flood of phantom `integrity` findings. `Oracle::check` therefore
takes the hang flag and the boot's wall-clock duration.

A *panicked* guest needs the same treatment and gets it in the oracle rather
than the engine: it never reached `umount` either, and the remount dump is
usually absent entirely, so every path reads as missing. Gating L3 on the hang
flag alone left that door open — a crashed round produced a real L1 crash
finding *and* eleven phantom integrity findings. `oracle.py` now treats a
crash and a hang alike for L3 and for the kernel-view preservation check.
