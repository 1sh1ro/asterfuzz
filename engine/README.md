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

## What LibAFL is doing

`MaxMapFeedback` over a `StdMapObserver` holding the coverage bitmap the QEMU
TCG plugin writes to `/dev/shm`, with `StdState` keeping the novelty history.
That is the "map coverage back into a LibAFL bitmap and let it decide the next
step" loop, and it is a real LibAFL feedback, not a reimplementation of one.

The QEMU loop itself is written out rather than going through LibAFL's
`Executor` trait. That trait wants an observer tuple, an event manager and an
exit-kind plumbed through a target that here does exactly one thing — write a
blob to a disk, boot, read a bitmap. Calling `feedback.is_interesting` directly
is the same decision LibAFL's own fuzzer makes, minus the generics.

### The coverage map is 512 KiB, not 64 KiB

`config.MAP_SIZE` in the Python run is 65536, and the plugin's shared
memory is `MAP_SIZE * 8` *bytes*. The run reads all 524288 of them. An
early version of this engine read 65536 and reported coverage frozen at 294
edges while the run sat at 2366 — a ratio of almost exactly 8, which is
the whole story. The observer is now sized to the real bitmap width, and the
progress line reports the union of every edge seen so far rather than whichever
map happened to be loaded last, so a boot that dies early no longer looks like
the run lost all its coverage.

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

**QEMU's image lock is silent.** When another QEMU holds a write lock on
`disk.img`, the new one exits in 33ms with a message on stderr — which the
engine sends to `/dev/null` — and every "execution" looks like a clean run with
zero coverage. That is not a harmless race: an unattended run will grind
its entire iteration budget through boots that never happened and report the
result as a coverage plateau. `executor::run` now treats an empty serial log
from a non-killed boot as a launch failure, and the loop aborts after three
consecutive ones.

## Layout

| file | what it holds |
|---|---|
| `src/image.rs` | parses the seed image once at startup into a type-partitioned path pool (Rust `istat`) |
| `src/prog.rs` | `Prog`/`Sc`/`Arg`/`Var` and the `AFS1` serializer |
| `src/input.rs` | `SysInput` — the LibAFL `Input` impl |
| `src/syscalls.rs` | the syscall template table, loaded from `syscalls.txt` |
| `src/mutator.rs` | `SysMutator` — the two mutation classes |
| `src/executor.rs` | QEMU boot, workload staging, bitmap readback |
| `src/oracle.rs` | bridge to the Python oracle, plus finding dedup |
| `src/main.rs` | the loop |

## Mutation

Two classes, separately weighted, chosen at random per step:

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

The table is generated from `syscalls.py` by `../_dumpsys.py`, not retyped in
Rust, so the generator and the mutator cannot disagree about which argument
positions are pinned.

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
# The syscall table the engine loads is already in the repo, extracted from
# the kernel's own dispatch table (kernel/core/src/syscall/arch/x86.rs):
cp ../ci/kernel_syscalls.json asterafl/syscalls.txt

# The corpus has to come from the same image the engine is pointed at.
python3 ../tools/mkcanary.py ../canary

cargo build --offline
./target/debug/asterafl -n 400 -seed 777 \
    -seedimg ../seed_ext2_v2.img \
    -seeds ../canary \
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
python3 -m oracle.mkseeds /home/ubuntu/asterfuzz/seed_ext2_v2.img /home/ubuntu/asterafl/seeds_v2
```

## The throughput ceiling, stated plainly

Each execution is a full QEMU boot of Asterinas with no snapshot restore:
**~25 seconds** (22.4 s/exec measured on the v5 run). That is the same cost
the Python run pays per round, so
this engine finds at the run's rate, not at LibAFL's usual thousands of
execs per second. The architecture is right — coverage-driven selection,
structured mutation, novelty-gated corpus — but throughput is bounded by the
target, not by the framework.

Closing that gap needs the target to be resumable: either a QEMU fork-server
(`libafl_qemu`'s snapshot support over QMP `snapshot-save`/`snapshot-load`), or
an Asterinas build whose filesystem state can be snapshotted and restored. Both
are real projects and neither is started here.

## Judgement stays in Python

Every input that reaches new coverage is written out and handed to
`oracle_bridge.py`, which runs the same model and oracle the run uses and
returns findings as JSON. Two implementations of the same specification would
drift, and the drift would show up as findings that are neither real bugs nor
real false positives — the hardest kind of noise to tell apart from signal.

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

## Findings so far

The last run to finish (v4, 393 iterations, old engine + old seed + old
corpus) kept 23 corpus entries, reached a union of 2735 edges and produced 4
distinct findings, no hangs. None of those four was a new kernel bug:
`unlinkat:14:22`, `setxattr:2:95` and `getxattr:61:14` are all EINVAL/EFAULT
noise on bad pointers.

The v5 run now running swapped in the path pool, the v2 seed and a matching
corpus. At iteration 228 it keeps 26 entries, has reached a union of **3485**
edges and 8 distinct findings, still no hangs — 750 more edges than v4 managed
in its full 393, and the noise has been replaced by signal: 5 of the 8 are L3
integrity findings (a size mismatch on `/d1/a_ro`, paths that exist but the
model did not predict, such as `/many/n1/a`), which is what a path argument that
genuinely resolves looks like. The rest are L2 errno divergences such as
`fallocate:9:22` (expects `EBADF`, gets `EINVAL`) and `removexattr:61:1`
(expects `ENODATA`, gets `EPERM`).

### Two confirmed kernel bugs

**One confirmed kernel bug, already known:** `openat:21:13` — a directory opened
for writing where Linux returns `EISDIR` and Asterinas returns `EACCES` — the
check-ordering bug in `inode_handle.rs:52` vs `:73`, with `truncate:21:13` as
its cascade through the descriptor it returned.

**One new confirmed kernel bug:** `lgetxattr:2:95`. Reduced to four syscalls
from the corpus entry that produced it. The `*xattr` syscalls parse and
namespace-check the attribute name *before* resolving the path, so a missing
path combined with a name in no namespace reports `EOPNOTSUPP` where Linux
reports `ENOENT` — the path is never reached. Same class as the `openat` one.
Report and patch: `../docs/github_issue_xattr_name_before_path.md` and
`../docs/asterafl_xattr_order.patch` (verified to apply with `git apply --check`).
Not applied here: rebuilding the kernel is out of scope for the fuzzer.

**Findings that are the oracle's fault, not the kernel's.** The run's
loudest signal is a model defect. The model does not know that

- an argument the mutator has put a *literal* in a pointer position is an
  invalid address, so it expects a path-based errno where Linux returns
  `EFAULT` — `utimensat` with `path = 4` and `setxattr` with `dirfd = -8` are
  both this;
- `statx` with a bad `dirfd` is `EBADF`, which the model gets right, so
  `statx:9:22` is the *guest* being right and the model wrong;
- and the `*xattr` name check, which the model does implement
  (`xattr_name_errno`) but applies after the path lookup, where Linux applies
  it after too — so that one is the kernel's fault, as above.

Until the model learns the first rule, the run's most frequent finding is
noise, and the finding count overstates the bug count by roughly 4:1.

### A note on reproducing

Hand-assembling an `AFS1` program produces a blob the guest cannot boot, so the
repros here are made by *truncating* a corpus entry the fuzzer already ran
(`_trunc2.py`). That matters for more than convenience: truncating the wrong
entry produced a program whose op 7 was `getxattr` on a directory, and the
EFAULT vanished — the same call in the same program gives `ENODATA`. The
divergence depended on the state the other 42 ops left behind, and a synthetically
built program would have "confirmed" a bug that was not there.
