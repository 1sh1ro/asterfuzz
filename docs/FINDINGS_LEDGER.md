# Findings ledger

> This ledger records past runs, their artifacts and the decisions made from them.
> Current commands and implementation status are in the [documentation index](README.md).

One place that says what has actually been found, how it was found, and what
is still only a claim. `docs/DESIGN_AND_ROADMAP.md` §3.2 used to carry a
headline of 22 defects; this file replaces that number with something that can
be checked.

Two questions are kept apart on purpose:

* **Reproduced** — a case in `canary/` drives the guest, the guest's answer and
  Linux's answer differ, and the difference is recorded in
  `canary/known-divergences.json`. Anyone can re-run it.
* **Claimed** — the defect is described somewhere but nothing in this
  repository can produce or refute it.

Everything in the second group was previously presented in the first.

---

## 1. Reproduced: divergences pinned by the canary

Twelve signatures, all re-runnable with `tools/canary.py`. Linux answers were
measured on the fuzzing host against the same seed image as uid 1000; the
Asterinas answers are what the guest printed.

| signature | what differs | Linux | Asterinas | case |
|---|---|---|---|---|
| `fallocate:0:95` | `fallocate(fd, 0, 0, 4096)` reserves nothing and reports success | 95 | 0 | `p01-fallocate-mode0` |
| `fallocate:95:0` | `fallocate(fd, PUNCH_HOLE\|KEEP_SIZE, ...)` is refused | 0 | 95 | `c24-fallocate-punch` |
| `setxattr:95:2` | a missing path with an unprefixed name reports the *name's* problem | 2 | 95 | `p03-setxattr-order` |
| `removexattr:22:0` | removing a POSIX ACL that was never set is an error | 0 | 22 | `p04-removexattr-acl` |
| `chown:0:1` | an unprivileged user changes a file's owner | 1 | 0 | `c16-chown-other-file-as-user` |
| `fchmodat:0:1` | an unprivileged user changes another user's file's mode | 1 | 0 | `c26-fchmodat-other-owner` |
| `utimensat:0:13` | timestamps on a file the caller cannot write are forged | 13 | 0 | `c27-utimensat-other-owner` |
| `unlinkat:13:1` | sticky-directory denial answers EACCES instead of EPERM | 1 | 13 | `c28-sticky-rootdir-denial` |
| `setxattr:95:7` | an unprefixed name on an *existing* path reports the name's problem, and the name wins over the size | 7 | 95 | `c29-setxattr-name-before-size` |
| `L1:panic:partition.rs:divide-by-zero` | GPT entry size 0 and 1024 | no panic | panic | `p06`, `p07` |
| `L1:panic:partition.rs:unwrap-none` | entry table past the end; device shorter than two sectors | no panic | panic | `p08`, `p09` |
| `L1:panic:fs.rs:unwrap-none` | a deleted root inode panics the mount (VFS adapter `unwrap()`) | no panic | panic | `p11-ext2-root-inode-deleted` |

By root cause that is seven causes, not twelve: a capability advertised that
ext2 does not have (the two `fallocate` rows are the same rule read from both
sides), two checks in the wrong order (both `setxattr` rows), one namespace
recognised (`removexattr`), missing ownership gates across the setattr
family (`chown`, `fchmodat`, `utimensat`), one parser with no bounds
checking (both GPT panics), one denial that exists but answers the wrong
errno (sticky `unlink`/`rmdir`), and one `unwrap()` at the VFS boundary that
turns a recoverable mount error into a panic (upstream carries this as
#3866).

Provenance splits the table in two. The first five rows were found by the
run itself; the last four were not found by the fuzzer — they were encoded
from a manual audit's list of surface-reachable gaps, written as canary
cases whose model half predicts the Linux answer, and the three-way check
then settled each claim on its own: four reproduced, and one was refuted —
the audit claimed sticky was not checked at all and any user could delete
root's files; the guest denies both operations and merely answers the wrong
errno. The `utimensat` control also corrected *us*: with `times=NULL` Linux
answers EACCES (the write-permission path), not EPERM, so the model's owner
check was wrong for that shape and is being fixed under the same entry.

How each was reached matters, because it decides what the run can find on
its own:

* **`fallocate`** — genuinely discovered. A 400-iteration run produced
  both directions as model/guest mismatches.
* **GPT panics** — found by hand-written image cases, not by the fuzzer. The
  image mutator in `oracle/fuzzer.py` is ext2-only: it parses the superblock
  and pokes inode tables, block groups and `gd_alias`, and there is no
  partition-table handling anywhere in it. These two bugs are structurally
  unreachable from a generated run.
* **`setxattr` ordering** — reachable only by mutating a string. The generator
  in `oracle/generator.py` always emits a dotted name, so the "unprefixed name"
  half of the shape has to come from the mutation stage.
* **`removexattr` ACL** — reachable only because a human wrote the two ACL
  names into `oracle/syscalls.py`'s `XATTR_REAL`. Nothing generates them.
* **`chown`** — reachable from any generated run. This one needed no help.

### How the engine tells a known divergence from a new finding

The table above is what the *canary* pins. The *engine* runs a different
job: it drives the guest with generated programs and compares the guest's
answers with the model's. Every row in the table is a shape the engine
will hit again and again, so every row was being reported as a fresh
finding on every run -- and a report whose findings are all already known
says nothing except that the fuzzer ran.

The engine now loads `canary/known-divergences.json` and separates the
two:

* a finding whose signature is on the record goes to
  `known_divergences.json` in the run's output directory, and is counted
  as `known_divergences`;
* anything else is a new finding, counted as `distinct_findings` and
  written to `findings.json`.

Nothing is thrown away. A known divergence that stops reproducing is a
signal that the kernel changed, and it has to stay visible.

The two orderings of the signature are not the same. The canary writes
`name:kernel_got:model_wants`; the engine's own L2 key is
`name:model_wants:kernel_got`. The loader reverses the canary's order
before comparing, and checks both forms, so an entry cannot silently stop
matching because the two halves were written the other way round.

The engine's baseline is loaded from the *repository root as compiled in*.
An engine built somewhere else finds no baseline and says so:

```
[afl] WARNING: no known-divergence baseline at <path>; every known
divergence will be reported as a new finding
```

On the `.14` KVM host, with the instrumented upstream `f540f12` image and
twelve signatures on the record, a twelve-round run reported:

```
[afl] done: boots=50 corpus=42 distinct_findings=0 known_divergences=7 ...
```

The seven are `chown:1:0`, `fchmodat:1:0`, `utimensat:13:0`,
`unlinkat:1:13`, `setxattr:2:95`, `removexattr:0:22` and `setxattr:7:95`
-- every one of them a row in the table above, read from the other side.

### Two findings that were the fuzzer's own fault

Two findings in that run were not the kernel's. Both were blind spots in
the harness, and both were fixed:

* **`integrity:f29bccb07870`** -- "size /d1/a_rw: 4096 != 100". The guest's
  `fallocate(fd, 0, 0, 4096)` left a 100-byte file 4096 bytes long. The
  model returned success but never grew the file, and the shadow tree
  that the L3 size check compares against did not either. The plain
  allocate now grows the file in both.
* **`priv:5776f4b8a748`** -- "horizontal /d1/a_ro: content changed
  ecc89d41.. -> d41d8cd9..". The guest's `openat("d1/a_ro",
  O_WRONLY|O_TRUNC)` truncated the file to 0 bytes. The privilege check
  asked "did anything write this file" by looking for calls whose *name*
  means write, and an open with O_TRUNC is not one of them -- so the check
  reported the opposite of the truth: that nothing had written the file,
  in a round whose only change was the truncation the check had failed to
  see. An open with O_TRUNC now counts as the byte-changing call it is.

Both are covered by `tests/test_l3_truncate_and_allocate.py`.

### Four more findings that were the fuzzer's own fault

A longer forty-round run on the same host reported four findings. None was
the kernel's; all four were the harness's, and all four are fixed:

* **`metadata:ec7854b44dd2`** -- "mode /d1/hub: rw-r--r-- -> --------x",
  and the same for four other paths the program had never mentioned. The
  program did `fchmodat2("d2/sub/alias", 0111)`. The six paths are six
  *names* of one inode (`nlink=6`), and the guest changed the mode of all
  six. The model gave every path its own node, so it changed one of them
  and the L3 metadata check reported the other five as drift.

  The loader now gives the paths naming one inode one node, and the copies
  the shadow replay and the L3 comparison work on preserve that sharing.

* **`metadata:5941f7b9e5ed`** and **`integrity:bd00c1dbd15a`** -- "mode
  /many/n1/m57: r--r--r-- -> rw-r--r--" and "missing /many/n2/m30". The
  program did `renameat("many/n2/m30", "many/n1/m57")`. The destination's
  inode goes away and the source's takes its place, so the destination
  keeps the *source's* mode -- Linux 5.15 agrees: renaming a 0644 file
  onto a 0000 file leaves it 0644.

  The model's rename was right. The *shadow tree* was wrong: it handled
  `renameat2` only, so a rename through `renameat` or `rename` left the
  shadow tree unchanged, and the L3 comparison reported the source as
  missing and the destination's new mode as a mismatch. The shadow tree
  now handles all three renames, and `unlink` as well as `unlinkat`.

* **`metadata:09a92ba4b37a`** -- "mode /d1/a_none: --------- -> rw-r--r--".
  The same rename, seen from the other side: the destination was a
  `0000` file and came away `0644`, which is what the source's mode says
  it should be.

All four are covered by `tests/test_l3_hardlink_and_rename.py`.

### And four more, from a longer run

A forty-round run after the fixes above reported four more. Two were the
same rename, one was a `creat`, and one is a real divergence:

* **`metadata:09a92ba4b37a`** and **`metadata:21e1c7f8df4c`** -- the
  rename again, this time through `renameat2` and through `rename`. The
  model's rename was right; the *metadata check* was wrong. It asked
  "which paths did the program target with a metadata call?" and its list
  held only `chmod`, `fchmodat`, `fchmodat2`, `chown`, `lchown` and
  `fchownat` -- no rename. So the destination of a rename was not a path
  the program had touched, and its new mode was reported as drift nobody
  had caused. The check now counts a rename's destination as touched,
  for all three renames.

* **`priv:4b68ce5bd874`** -- "horizontal /ro/m51: content changed
  ecc89d41.. -> d41d8cd9..". The guest's `creat("ro/m51", 0600)` took a
  100-byte file down to 0 bytes. `creat` is `open(path, O_WRONLY|O_CREAT|
  O_TRUNC, mode)`: it always truncates and it has no flags word to look
  at. The privilege check looked for an open *with* O_TRUNC, so a `creat`
  was invisible to it, and it reported the opposite of the truth -- that
  nothing had written the file, in a round whose only change was the
  truncation. A `creat` now counts as the write it is, and the descriptor
  table tracks it.

* **`listxattr:7:0`** -- a genuine Asterinas-vs-Linux divergence, and the
  first one this campaign found that is not already on the record.
  Asterinas caps the size of an xattr *list* at `XATTR_LIST_MAX_LEN`
  (65536) and answers E2BIG above it; Linux has no such cap. Measured on
  Linux 5.15 with `list_len = 2^64-2`: the call succeeds and returns the
  list. Measured on the guest with the same call: errno 7. The model
  follows Linux -- it has no cap -- so this entry's third field is the
  model's own answer, and the case that pins it is
  `c31-listxattr-list-too-long`.

### A uid is 32 bits, and the model was reading 64

The forty-round run also produced `chown:0:22` twice -- "op1 chown
expect errno=0 got errno=22". That one is a model defect, and finding
it took a measurement rather than a reading.

The model reads its arguments as 64-bit words. A uid is a `uid_t`: 32
bits. The kernel truncates the argument *before* it compares it against
the "leave this id alone" sentinel, so a model that compares the raw
word gets the boundary wrong in both directions:

* `0xfffffffe` -- an ordinary uid on Linux -- looked like a negative
  number and was treated as "leave alone";
* `0xffffffff00000000` -- uid 0 on Linux -- looked like a negative
  number too;
* `0x7fffffffffffffff` -- the sentinel on Linux -- looked like a large
  positive number and was treated as a real uid.

Measured on Linux 5.15, as root:

```text
chown(f, 0xffffffff, -1)          -> OK, file uid unchanged
chown(f, 0xfffffffe, -1)          -> OK, file uid = 4294967294
chown(f, 0xffffffff00000000, -1)  -> OK, file uid = 0
chown(f, 0x00000001ffffffff, -1)  -> OK, file uid = 4294967291
```

The truncation is now done once, where the argument is read
(`oracle/model/syscalls/cred.py::_uid32`), and `setresuid`/`setresgid`
share it -- they had the same defect, in the same place, and the
differential test against the measured Linux rule caught it there.

The reference implementation inside
`tests/test_model_cred_differential.py` had the same bug -- it compared
the raw 64-bit word against `0xFFFFFFFF` instead of truncating first --
so it agreed with the broken model and hid the defect. Both are fixed,
and the reference now carries the measurements that pin the order.

### Two kernels read the uid differently

The guest's answer to `chown(f, 0xfffffffb, -1)` is **EINVAL (22)**, and
that is not a model bug: it is a real divergence.

Linux truncates the argument to an *unsigned* 32-bit value, so 0xfffffffb
is the ordinary uid 4294967291, and the call succeeds. Asterinas reads
the argument as a *signed* 32-bit value, so the same call asks for -5 --
which is neither a valid id nor the -1 sentinel -- and the kernel's
`to_optional_id` answers EINVAL.

Measured on both sides:

```text
Linux 5.15, as root:  chown(f, 0xfffffffb, -1) -> 0, file uid = 4294967291
the guest:            chown(f, 0xfffffffb, -1) -> 22
```

The model follows Linux, so the divergence is recorded as `chown:22:0`
and the case that pins it is `c32-chown-uid-above-i32`.

### Three checks the model had in the wrong order

The next forty-round run produced `ftruncate:9:22`, `unlinkat:2:13`
and `metadata:53b1e73b1e86`. All three were the model's answer, not the
kernel's, and all three were about the *order* of the checks.

**The length of a truncate is checked before the descriptor and before
the path.** Measured on Linux 5.15, raw syscalls:

```text
ftruncate(999, 100)                 -> EBADF (9)
ftruncate(999, -1)                  -> EINVAL (22)
ftruncate(999, 0xffffffffffff0000)  -> EINVAL (22)
truncate("/no/such/file", -1)       -> EINVAL (22)
truncate("/no/such/file", 100)      -> ENOENT (2)
```

Asterinas's `sys_ftruncate` and `sys_truncate` both call
`check_length()` before they touch the file table or resolve the path,
so they answer the same way. The model checked the descriptor first and
the path first, so it answered EBADF and ENOENT where both kernels say
EINVAL.

**The search permission on the way to a name is checked before the name
is looked up, and a missing component does not stop the walk.** The
kernel checks the execute bit on every directory it reaches, and it
reaches the directories above a missing one before it discovers that the
missing one is missing. Measured on Linux 5.15, as a user who does not
own the directory ("/tmp/udA" is mode 0750 and owned by root):

```text
unlinkat("/tmp/udA/missing/file") -> EACCES (13)
unlinkat("/tmp/udA/file")         -> EACCES (13)
```

The model's walk stopped at the missing component, and `unlinkat`,
`linkat` and `readlinkat` resolved the name before consulting it at
all.

**A chown changes an inode, and an inode with several names has all of
them changed.** The metadata check compared the listing path by path, so
a program that chowned one name of a hardlinked inode had the *other*
names reported back as drift nobody caused. The model's tree is what
knows the grouping -- the paths naming one inode share one node object
-- so the check now expands the touched set over the inode's other
names.

### The console is a character device, not a bad descriptor

The run after that produced `fallocate:9:19` -- "op1 fallocate expect
errno=9 got errno=19". The descriptor was 2, the console, and the
program never opened it.

The model treats a descriptor that is not open onto anything in the
tree as a bad descriptor, and answered EBADF. But the console is a
character device, and what a character device answers is a question
about the *object*, not about the descriptor. The mode word is checked
before the object type on both kernels, so the modes the filesystem
does not support answer EOPNOTSUPP first.

Measured on both sides:

```text
                         Linux 5.15      the guest
fallocate(console, mode 0)   19 ENODEV      19 ENODEV
fallocate(console, mode 1)   19 ENODEV      19 ENODEV
fallocate(console, mode 2)   95 EOPNOTSUPP  95 EOPNOTSUPP
fallocate(console, mode 3)   19 ENODEV      19 ENODEV
fallocate(999, mode 0)        9 EBADF        9 EBADF
```

The two kernels agree, so this was never a divergence -- it was the
model's answer, and the model now answers ENODEV for the console and
keeps EBADF for a descriptor that was never opened.

The first measurement of this said Linux answers ESPIPE. That was
wrong: the measurement ran over a plain ssh, where the descriptor is a
*socket*, and a socket answers ESPIPE. On a terminal -- which is what
the console is -- Linux answers ENODEV, like the guest. The case
`c33-fallocate-console` pins it.

### A rename moves the name, not the file the name points at

The run after that produced `integrity:e326cf2b82f0`: the listing and
the model disagreed about the *type* of a name the program had renamed
onto.

The program renamed a symlink onto an existing file. The guest's
listing said the destination was a symlink; the model said a file.
The model was following the source's final symlink, so it renamed the
*target* and left the link behind -- and the destination ended up with
the target's inode, a file.

Measured on Linux 5.15, with "link -> target" in the directory:

```text
renameat2(AT_FDCWD, "link", AT_FDCWD, "renamed", 0)
```

leaves "renamed -> target" in place and "target" untouched. Neither
the source nor the destination's final symlink is followed: a rename
replaces the *name*. The model now resolves both without following.

### The ISO the runs were booting was not the ISO they were pointed at

Two defects that made every measurement above suspect:

**The engine ignored `ASTERFUZZ_ISO`.** The Python side honours it
(`oracle/config.py`), the engine did not: it read only `ASTERFUZZ_WORKDIR`
and always booted `<workdir>/asterfuzz.iso`. So a run pointed at one ISO
booted another, and said nothing. The engine now honours
`ASTERFUZZ_ISO`, `ASTERFUZZ_SEED_IMAGE`, `ASTERFUZZ_TARGET_IMAGE` and
`ASTERFUZZ_WORKLOAD_IMAGE`, and prints the ISO it is booting:

```
[afl] seed image: /home/ubuntu/afnew122/work/seed_ext2.img
[afl] guest ISO: /home/ubuntu/afnew122/work/asterfuzz.iso
```

**The instrumented ISO had no serial console.** Its kernel command line
was

```
multiboot2 /boot/asterinas-osdk-bin PATH=/bin:/benchmark -- sh -l
```

with no `console=ttyS0`. A kernel without one writes to the VGA console,
which QEMU runs with `-display none`, so the guest booted, worked, and
printed nothing to the serial log. Every observation drawn from that log
was an observation of nothing.

The canary reported the result the way it reported any case that did not
reproduce: **VANISHED -- a fix**. All twelve recorded divergences, on
every case, in one run. The same three cases against the two ISOs:

```
asterfuzz.iso       -> 3 known divergences reproduced
asterfuzz_cov.iso   -> 0 observed, 3 VANISHED
```

Two things are fixed:

* The runner builds the kernel command line instead of patching it. It
  used to insert `AFASTYPE=` before `loglevel=` with a `str.replace` that
  did nothing when the pattern was absent -- a grub.cfg without
  `loglevel=` got neither, and the ISO was built without a console. The
  command line is now assembled, and a grub.cfg with no kernel line is an
  error rather than a silently console-less ISO.
* The canary notices. A console with neither the kernel's first line nor
  the init script's is a boot whose output went somewhere else, and it is
  reported as a harness error:

```
[af] ERROR p06-gpt-zero-entry-size: the guest produced no output at all
```

  The old code already had a `HARNESS` state for a case that could not be
  judged; it just never used it for this. It does now.

## 1a. Measured under the corrected harness

After the environment defect recorded in §2 was found and fixed, the fuzzer
independently rediscovered **five** audited bugs. Independently means no canary
input: the shape was assembled by mutation and the divergence was found by the
model-vs-guest errno comparison alone.

| dedup | model | guest | matching canary | run_real (blind) | ctl_blind (blind) | run_cov (coverage) |
|---|---|---|---|---|---|---|
| `setxattr:2:95` | 2 (`ENOENT`) | 95 (`EOPNOTSUPP`) | `p03-setxattr-order` | 23 | 6 | 69 |
| `removexattr:0:22` | 0 | 22 (`EINVAL`) | `p04-removexattr-acl` | 14 | 4 | 6 |
| `fallocate:0:95` | 0 | 95 (`EOPNOTSUPP`) | `p01-fallocate-mode0` | 7 | 4 | 0 |
| `fallocate:95:0` | 95 | 0 | `c24-fallocate-punch` | 13 | 3 | 4 |
| `chown:1:0` | 1 (`EPERM`) | 0 | `c16-chown-as-user` | 9 | 1 | 4 |

Counts are how many times each signature was reported, not distinct testcases.

Shapes were checked against the cases rather than assumed, because a signature
that matches while the shape does not would be a coincidence:

* **`setxattr:2:95`** — the xattr name is `noDotName` in 64 of 69 occurrences
  (no dot, so no namespace prefix) and the path is `d1/does_not_exist` in 42,
  at `op0` with no preceding state. That is `p03-setxattr-order` exactly:
  Linux resolves the path and answers `ENOENT`, Asterinas judges the name first
  and answers `EOPNOTSUPP`.
* **`chown:1:0`** — the program is `setresuid(1000,1000,1000)`,
  `chown(d1/a_rw, 1001, 1001)`, `chown(...)`, `setresuid(0,0,0)`. Identical to
  `c16-chown-other-file-as-user`, including the drop and the restore.

Both directions of the `fallocate` rule and the `chown` ownership gap were
reached by mutation alone, which retires an earlier reading of this file: the
setattr family was described as structurally unreachable for want of a
drop-privilege operator, but `setresuid` sits in the engine's syscall table, so
the mutator does assemble "drop to uid 1000, then act".

**One methodological limit on all of the above.** The engine is deterministic
under the default `-seed 0`, and `run_real` and `ctl_blind` share a trajectory:
all four of their first-appearance points are identical (boots 13, 21, 25, 26).
They are one data point, not two, and `run_cov` is a single second trajectory.
So the counts above describe one deterministic path each, not a distribution.

### The rest of the finding set is not classified

A run reports ~48 distinct signatures. Five are the audited ones above. The
remainder is a mix, and saying which is which needs Linux ground truth per
signature — the model cannot be its own judge, because the model is what is
being doubted. Four families are already attributable to the model rather than
to the kernel:

| signature family | why it is the model's fault |
|---|---|
| `openat:9:2`, `openat:9:20`, `faccessat2:9:20` | The model answers `EBADF` for any literal dirfd that is not `AT_FDCWD`, but the kernel accepts it. Measured case: `openat(1, "", 0, 0)` — fd 1 is open, so the descriptor lookup succeeds and the empty name is what fails, with `ENOENT`. The guest said `ENOENT`, the model said `EBADF`. The model has no notion of the three inherited descriptors. |
| `close:9:0`, `fsync:9:22`, `flock:9:22` | Same root plus the ABI's width. `close()` of a variable whose address has low 32 bits equal to an inherited fd succeeds, and `fsync(0)` on the serial tty is `EINVAL` because a char device has no `fsync` op. Both guests are right. The model neither truncates an fd to 32 bits nor knows 0/1/2 are open. |
| `statx:0:14`, `listxattr:0:14`, `openat:0:14` | The buffer argument is a literal pointer such as `-7`, which is unmapped, so `EFAULT` is correct; the model predicted success. `_str` already raises `_FdFault(E_FAULT)` for a literal *path*, and the buffer arguments never got the same rule. |
| `utimensat:0:1`, `setresuid:1:0` | The two known model defects, recorded in §2 and above. |

`hang:timeout` is a false positive with its own entry in §2 (a blocking read on
stdin).

The first three families collapse into two fixes: model 0/1/2 as pre-opened on
the console and not directories, truncate fd values to 32 bits before lookup,
and apply the existing literal-pointer `EFAULT` rule to buffer arguments as
well as to paths.

**When coverage is available, corrected.** This file and the executor's own
comment both said a boot that does not reach system exit has no coverage blob.
Measured against the panic path, that is wrong. A 216-byte `ops.img` drives the
block layer past the end of `/dev/vdb` during device setup and panics `parse_gpt`
at `partition.rs:214`; in that boot the panic is at console line 12 and
`#### Coverage: 0xffff800024000000 14207272` is at line 111, printed afterwards
by the shutdown path. The monitor dumps it fine: a parseable profile, 23,877
functions non-zero and 1,604 of them in `aster_core::fs`, against 35,667 and
4,654 for a full boot. A `[X1] MOUNT_FAIL` boot prints it too.

So crashing inputs are not blind to the fuzzer, and the coverage they do carry
is the relevant kind — the path into the crash. A hang is the case that stays
blind: a guest wedged inside a syscall never reaches the shutdown path, so no
marker and no blob, which is also what a timeout kill produces. The narrower
statement is the correct one: a kill or a hang has no blob, a panic does.

**Two entries in the same run are not yet clean**, and the caveat is not
optional:

- `setresuid:1:0` — model and guest disagree about `setresuid` itself (model
  `EPERM`, guest 0). A guest that lets an unprivileged process set arbitrary
  uids is itself worth an issue. Until it is settled, every finding *after* a
  role switch in the same program rests on a diverged model, which is why those
  rows carry `[model state differs from here on]`.
- `utimensat:0:1` — §2 already recorded that the model answers `EPERM` where
  Linux answers `EACCES` for the `times=NULL` shape. `sc_utimensat` still
  returns `E_PERM` from the owner path where it needs the write-permission
  path.

So the harness reaches these three on its own, but the run's finding set is
not a clean result: the judgment layer has two known-wrong answers in it.

## 1b. Coverage, with the signal fixed

§1a's last row named the fix: `parse_profraw_hits` counted whole-kernel function
hits, so the novelty rule saw 63% allocator code plus a 4,654-function harness
baseline that every boot re-supplies. The engine now takes three optional
knobs, all off by default:

- `ASTERFUZZ_COV_FILTER` keeps only functions whose name contains the string.
  `10aster_core2fs` is the length-prefixed v0-mangling form of `aster_core`'s
  `fs` module; substring matching on bare "fs" is not usable because `2fs`
  occurs inside generic `core` symbols.
- `ASTERFUZZ_COV_BASELINE` names a same-ISO blob whose covered set seeds the
  seen set before the run starts, so a seed boot reports
  `+funcs=0 (total=4654, baseline=4654)` instead of counting the boot path as
  progress — on this ISO the first seed of an unfiltered run reports
  `+funcs=35666`. An unreadable baseline exits the run: silently degrading to
  "no baseline" would change what every number in the log means.
- `ASTERFUZZ_COV_MEASURE_ONLY` collects and reports coverage but never lets
  novelty keep an input — a blind arm that still produces blobs, which is what
  makes a coverage comparison between arms possible at all.

The final line now reports `functions_covered` (filtered union), `fuzzer_added`
(union − baseline), `filtered_total` (the denominator the blob itself declares)
and `baseline`. `filtered_total` counts distinct names, not rows: one mangled
name carries a row per codegen unit that instantiated it — 24,106 fs rows
against 19,997 names — and dividing by rows understates coverage against every
tool that works in names.

Three 300-second arms, one binary, one ISO (`cov5.iso`, sha256 `082713da…`),
the same 10 seeds, `-seed 0`, the same 5 deterministic image fixtures:

| arm | rule | boots | corpus | fs union (of 19,997) | fuzzer_added | findings |
|---|---|---|---|---|---|---|
| `ab_mo` | novelty never keeps an input | 44 | 0 | **5,260 (26.3%)** | **+606 (3.0 pp)** | 8 |
| `ab_fs` | fs-only, baseline-subtracted | 43 | 13 | 4,934 (24.7%) | +280 (1.4 pp) | 9 |
| `ab_whole` | whole-kernel (the old signal) | 44 | 25 | 4,936 (24.7%) | +282 (1.4 pp) | 9 |

Baseline 4,654 (the empty program's boot); the 10 seeds alone reach 4,889.
Per-boot fs coverage over `ab_mo`: min 3,298, mean 4,686, max 5,154 — a boot
that fails to mount reaches less than the baseline (the panic boot measured in
§1a reached 1,604). All three unions were recomputed offline from the same
blobs by `tools/fsreplay.py` (5,260 / 4,934 / 4,936); engine and the independent
tool agree to the function.

What the numbers say:

- **No benefit — and the size of the gap is one mutation.** The post-seed
  functions came in 5–8 gain events per arm (of 33–35 iterations), and they are
  heavy-tailed. Unsteered: +371 total, of which +307 (83%) from a single boot
  (`it26`, a 7-op `truncate…setxattr…unlinkat…renameat2` program built by three
  random insert/edit steps on a seed). Steered on the same signal: +45 total,
  +37 (82%) from one boot. The two steered arms trail the unsteered one by ~326
  functions, but that is that one draw: in `ab_fs` the same iteration (`it26`,
  `steps=3`) drew a kept mutant as parent instead of the seed and gained 0. With
  this many events, neither "steering helps" nor "steering hurts" is supported;
  what is supported is that steering never produced a gain the unsteered arm was
  not already getting from random edits.
- **Gains are a property of the mutation's shape, not of the parent.**
  Two single-op seeds make the point: `openat(AT_FDCWD, v3, O_RDWR, 0644)` gains
  0 against the harness baseline, `openat(AT_FDCWD, v2, O_WRONLY\|O_TRUNC, 0)`
  gains 145 — a few flag bits decide whether a boot opens a whole code path
  (truncate/block-free paths) or nothing. `setxattr×4` gains 60, `removexattr×2`
  gains 3. A per-boot "entered a function no earlier boot entered" bit does not
  encode which shape to try next, which is the only direction a selector could
  use.
- **Everything the selector kept was inert.** In `ab_fs`, all five fs gain
  events came from mutating the 10 seeds; the ten iterations whose parent was a
  kept mutant all gained 0 (ten attempts is not many — but it is the direction
  the mechanism predicts). Keeping a mutant for +1 function replaces a seed
  slot with a near-clone of a seed, and `pick()` samples the last four pool
  slots half the time, so the search concentrates on those clones while the only
  productive parents get sampled less. The corpus growth did not find better
  parents; it displaced the draw that would have been the unsteered arm's big
  unlock.
- **Old signal and fixed signal perform the same** (4,936 vs 4,934). The noise
  was not what made steering lose; per-boot union novelty is the wrong unit.
- The unsteered arm found all five audited bugs; each steered arm missed one
  (`ab_fs` missed `chown:1:0`, `ab_whole` missed `fallocate:0:95`).
- The distinct-finding rate is flat across arms — 8/44, 9/43, 9/44, all ≈0.2
  per boot. Steering buys nothing on that axis either.
- The unfiltered corpus still inflates (25 kept inputs against 13 for the same
  300 s) — the allocator-drift mechanism §1a describes. The filter removes the
  inflation from the *reported number* but, per the rows above, not the cost
  from the *search*.

Artifacts: `/home/ubuntu/af14/ab_{mo,fs,whole}/{log,mc,out,fsreplay.log}`.
The arms as actually run were driven by `ab_run.sh` (`ab_mo`) and `ab_run2.sh`
(`ab_fs`, `ab_whole`); `tools/ab_arms.sh` is the same three-arm sequence in one
file. The offline build all of this needs is described in `engine/README.md`
("Building without network").

## 1c. The image dimension, measured

The engine's other input is the filesystem image, and it is not a searched
dimension in this design: five fixtures are built once at startup and then
frozen ("fixture perturbation, not evolution"), the seed pass always runs
against the pristine seed, an iteration draws a dirty fixture with p=0.25, and
the test case stores only the program — so the (image, program) pair is not
heritable and coverage an image unlocks is credited to the program. Both Hydras
invert that ordering of heritability. Upstream (`src/combined`): the image is
the AFL testcase — `afl-image-syscall/afl-fuzz.c` takes `-g <image path>` (the
file the guest boots), `-b <shm>` (the image buffer) and `-s <wrapper.so>`
(exporting `compress`/`decompress`/`sync_to_file`), and `load_seed_image()`
maps the image as the seed — so the corpus is a queue of images, and the
syscall sequence is mutated on top of each one inside the target
(`MutationStage.cpp`, `SyscallMutator`). The Python lineage is even more
explicit: `hydra/campaign.py` mutates the image, regenerates a workload from a
fresh symbolic model, boots and judges; `hydra/queue.py` holds byte-diff
entries per image and *every* mutated child becomes a future parent; and
`hydra/corpus.py` keeps images whose mount/umount/remount verdicts were
anomalous. Image first, then syscall — with the image as the heritable,
selected input.

`ASTERFUZZ_FIXTURE=<n>` pins every boot (seed pass included) to one fixture, so
one program set can be run against each image. 11 programs (the empty program
plus the 10 seeds) x 5 fixtures, same ISO, filter on:

| fixture | what it changes (`analyze_img.describe_bytes`) | fs coverage per program |
|---|---|---|
| fix0 | nothing (pristine copy) | program-dependent: 4,654 (empty) … 4,799 (seed3) |
| fix1 | 10 inodes' type cleared (DIR/REG → GONE) | **identical to fix0, all 11 programs** |
| fix2 | `s_feature_incompat` 0x2 → 0x1c042 (unsupported bits) | **3,298 for all 11** — mount fails (`[X1] MOUNT_FAIL`) |
| fix3 | several `i_size` 100 → 4095 | **identical to fix0** |
| fix4 | several `i_block[0]` 48 → 5 | **identical to fix0** |

Three of the four perturbed fixtures are *data-level* pokes, and the guest does
see two of them: under fix1 the `ls -laR` listing loses ten entries and its
directories change shape, under fix3 the listed sizes change 100 → 4095. Not one
fs function fires differently, because function coverage is blind to data. fix4
is not visible even to the traversal — its listing is line-identical to fix0's
(only boot timestamps differ) — so the only thing it could affect is a program
that reads file contents, and none of these eleven does. The fourth fixture
changes an incompat bit and therefore the code path — downwards only: mount
fails and every program collapses to the same 3,298-function error path. So the
25% dirty draw spends ~19% of boots on an image that changes no function and
~6% on the same failing mount. As built, the image dimension is decorative for
coverage growth.

So a searched image dimension must be minted and gated *on coverage* rather
than on "a named field changed" — one empty-program boot per candidate measures
the image's own coverage, which is the number §1b's baseline machinery already
isolates. That machinery exists now (`tools/mkgeom.py`, `geom_calib.sh`,
`geom_sweep.sh`; engine side: `ASTERFUZZ_NO_FIXBUILD` reads a pre-minted pool,
and `ASTERFUZZ_COV_BASELINE` takes a colon-separated blob list so a whole
pool's coverage is pre-spent before the program phase).

Ten minted geometry candidates — deep chain (40 dirs), 1500-entry directory,
300 directories, 200-char names, the 12-direct-block boundary sizes
4,095…49,153, a 6 MB file, 300 hardlinks, a 20-long symlink chain plus a
loop plus a 200-byte target, xattr-carrying files, a 20 MB file — all covered
**less than pristine and none added a single function**. Five of them (the ones
whose trees touch ≤ 8 inodes) produced one byte-identical set; the rest matched
the sets of progressively larger trees. The sweep found why:

| image | distinct inodes walked | fs coverage | set |
|---|---|---|---|
| sweep_k1 | 3 | 4,492 | low set |
| sweep_k5 | 7 | 4,492 | = k1 |
| sweep_k10 | 12 | 4,605 | step |
| sweep_k11 / k12 | 13 / 14 | 4,605 | = k10 |
| sweep_k16 | 18 | 4,620 | = `deep` |
| sweep_k40 | 42 | 4,620 | = k16 |
| sweep_k200 | 202 | 4,636 | = `wide`/`manydirs`/`names` |
| pristine + 300 empty files | 413 | 4,654 | **byte-identical to pristine** |
| pristine | 112 | 4,654 | reference |

Coverage steps exactly where the fs inode cache's B-tree grows a node and then
a level — and nowhere else. The only image property this harness can see is how
many distinct inodes a boot walks; file sizes, holes, xattr blocks, hardlink
counts and directory sizes are invisible. Adding 300 files to the pristine image
changes nothing at all. §1c's earlier guess ("structural pokes are the ones with
a reason to reach new functions") is withdrawn: geometry is not a coverage lever
here — the harness never reads the content that makes those structures differ.

## 1d. What the image dimension is actually for: being read

Mount + `ls -laR` walks metadata only, so the images that *carry* content (6 MB
file, 20 MB file, xattr blocks) covered less than pristine. But the syscall
table has `read`, `lseek`, `getxattr`, `listxattr`, `getdents64`; a program that
uses them unlocks exactly the code the content lives behind. Five hand-built
one-program runs (`tools/geom_read.sh`), each one boot, validated by replaying
through the model first:

| program | image | fs coverage | Δ vs that image's empty boot | new functions |
|---|---|---|---|---|
| open `d1/big1`, read at 0/1M/3M | pristine | 4,706 | **+52** | `read_at`, mapping |
| open `big/one`, read at 5M | bigfile (6 MB) | 4,500 | **+8** | `Inode::read_at`, `do_seek_util`, `FileOps::read_at` |
| open `big/twenty`, read at 0/5M/19M | bigholes (20 MB) | 4,500 | **+8** | same read path |
| `getxattr`+`listxattr` on `xa/f0` | xattr | 4,596 | **+104** | `ext2::xattr::{XattrName, XattrNameIndex, XattrEntry, XattrHeader, XattrEntryData}` |
| read a path that does not exist (control) | k200 | 4,637 | +1 | the ENOENT path |

Two syscalls unlock the entire ext2 xattr reader — 104 functions, an order of
magnitude past the fs-only arm's best single mutation (+37) and in the same
league as the whole-program unlock that dominated the unsteered arm (+307, from
a 7-op program). The read path appears the moment a program reads past the
direct blocks. The control shows the gain is the data access, not the syscall
entry. So the image is a *content provider*, not a coverage lever: image-only
≈ 0, and image content pays only when the program dimension consumes it. That
is Hydra's joint-exploration argument with a number attached to it in this
kernel, and it says where to steer the fuzzer's programs: data-consuming shapes
(`open`+`read` across offsets, `getxattr`/`listxattr`, `getdents64`) against
images that carry the content.

Artifacts: `/home/ubuntu/af14/ab_img{0..4}/`, `/home/ubuntu/af14/geom*/`,
`/home/ubuntu/af14/cal_*/`, `/home/ubuntu/af14/rd_*/`; runners
`/home/ubuntu/af14/{img_matrix,geom_calib,geom_sweep,geom_read}.sh`.

## 1e. Coverage guidance: the defects are fixed, the benefit is not measurable here

§1b measured guidance as a loss — 4,934 fs functions steered against 5,260
unsteered, every kept input inert — and the first fix (the filter and baseline
of §1b) did not change that verdict. The engine now takes four things from how
AFL and Janus structure feedback:

- **Features, not function booleans.** `parse_profraw_features` reads the entry
  count and *every block/region counter* of each function from the same
  `llvm-profdata` dump, each quantized into AFL's `count_class_lookup8` bucket.
  This is the minicov analogue of AFL's edge map with hit-count bucketing: a
  branch taken for the first time *inside a known function* is now a feature.
  Buckets are usable because the coverage is deterministic — two boots of the
  same program on the same image differ in **zero** features, buckets included
  (`tools/blobfeatures.py`).
- **AFL's queue discipline** (`pick_queue`): the pool is walked round-robin and
  kept inputs are appended, so the seeds stay in rotation forever.
  `ASTERFUZZ_SCHEDULE=random` restores the old rule (uniform, half the draws
  from the last four entries) — the rule that made kept clones displace the
  seeds §1b measured.
- **Donor splice** (`SysMutator::splice_from`, p=0.3 per step): re-issue a call
  the *donor* made, rebuilt against this program's own state. The only operator
  that moves a shape between lineages instead of re-rolling one.
- **Per-image baselines**: one empty-program blob per pool image is pre-spent,
  so image-attributable coverage is not credited to whichever program runs
  against that image first (Janus's phase-gated feedback, in the affordable
  form for this harness).
- **The TCG-plugin path is deleted.** It was the original coverage mechanism
  (a QEMU plugin writing an edge bitmap and a ranges file), but its callbacks
  never fire under KVM — the only accelerator these runs use — the plugin is
  not installed on this host at all, and a run that selected it printed
  "running blind" and reported a flat, plausible-looking coverage curve. The
  edge map, the ranges/`fncov` output, the `.edges` dumps, `MaxMapFeedback` and
  `StdState` are gone with it; `ASTERFUZZ_ACCEL` now defaults to `kvm`, and a
  run without `ASTERFUZZ_MINICOV` is an explicitly-labelled blind control arm.
  The TCG numbers quoted earlier in this ledger stand as history.

Each fixes a defect that was logically wrong, and each is verified at the
mechanism level: kept inputs became productive parents (iterations with a kept
parent produced 267 / 43 / 424 / 46 / 3 new features across the five guided
runs; the pre-fix setting produced 0 in ten); the offline tool reproduces the
engine's feature numbers exactly; and with the new signal but the old parent
rule the same seed gives 84 in-run features against 812 for the queue rule —
**the schedule is the decisive piece, not the finer feature set**.

Then the part that has to be said plainly: five seeds per arm, same ISO, same
pool, same baselines, same 300 s budget, 42–43 boots each.

| seed | guided fns_add | measure fns_add | guided in-run feats | measure in-run feats |
|---|---|---|---|---|
| 0 | 603 | 242 | 812 | 108 |
| 1 | 246 | 284 | 160 | 269 |
| 2 | 527 | 507 | 528 | 519 |
| 3 | 280 | 496 | 170 | 552 |
| 4 | 246 | 235 | 170 | 178 |
| **mean** | **380** | **353** | **368** | **325** |

Paired differences: +361, −38, +20, −216, +11 — mean +28, sd ≈ 205, n = 5;
findings 8/9/9/12/10 guided against 7/12/9/9/14 unsteered, audited-bug hits
3.8 vs 4.0 of five. Nothing in that is resolvable, and the honest verdict
replaces both earlier ones: **at this budget (≈43 boots) a run's coverage
outcome is dominated by one or two chunky unlocks, and coverage guidance — old
signal or new, steered or not — does not move it measurably.** The pre-fix
"loss" of 326 functions was one seed's draw; the post-fix "win" of 361 was
another.

Consequences, stated as consequences:

- The four defects were real and are fixed; the search now has a dense
  deterministic signal, a queue that does not abandon its seeds, recombination,
  and per-image attribution. Those are properties of the engine, not claims
  about outcomes.
- The engine's guidance should stay on — it costs no extra boots and the corpus
  it keeps (22–25 inputs per run) is useful for replay — but no coverage claim
  should be hung on it until the A/B is repeated at n ≥ 20 per arm, or at a
  budget where each arm's result is not one event. Both are cheap now: the
  parallel lever (`ASTERFUZZ_WORKDIR`/`FIXDIR`/`MON_SOCK` per instance, ~20
  boots at once on 64 cores) turns 20 pairs into one afternoon.
- The levers that did show a single-run effect are elsewhere: image *content*
  consumed by programs (§1d, +104 functions from two syscalls) and the
  deterministic shape space, not per-boot function novelty.

Artifacts: `/home/ubuntu/af14/cf_{fix0..4,guided,rand,measure,guided2,measure2,g2,m2,g3,m3,g4,m4}/`,
summarizer `/home/ubuntu/af14/sum_n5.py`, runners
`/home/ubuntu/af14/{covfix_ab,covfix_mo,covfix_rand,covfix_r2,covfix_n5}.sh`.

## 1f. The new engine's first real campaign (three arms, 20 instances, 1 h each)

The 1-hour runs in §1a were the old engine's (function-boolean signal, tail-biased
parent rule, dead image dimension). This is the same budget on the current one
(features + AFL queue + splice + per-image baselines), 20 instances in parallel:

| | old engine, 1 h (`run_cov`) | new engine, 1 h (arm A) |
|---|---|---|
| boots | 501 | 463 |
| fs functions (union) | 5,429 | **5,553** |
| fuzzer_added | +775 | **+897** (+16%) |
| functions per boot | 1.55 | **1.94** (+25%) |
| corpus | 59 | 120 |
| distinct findings | 48 | 55 |
| reaches the old final value | at 60 min | **at 38 min / 315 boots** |

Offline cross-check at this scale: `tools/blobnames.py` over arm A's 462 blobs
gives 5,553 — the engine's own number, exactly.

The curve (arm A, every ~50 iterations): 4,896 at t=37 s → 5,275 at t=492 s →
5,381 at t=888 s → **flat at ~5,383 from t≈15 min to t≈38 min** → 5,508 after one
unlock event at t≈38 min → 5,553 at t=60 min. Coverage here is a staircase of
unlock events, not a slope.

Scaling and the read-shape arm:

| arm | instances | boots | fs functions | features | features/boot |
|---|---|---|---|---|---|
| A | 1 | 463 | 5,553 | 10,576 | 5.4 |
| A + B1..B15 | 16 | ~7,400 | **5,665** | — | — |
| C1..C4 (10 seeds + 5 reader programs, content pool) | 4 | 340–432 | 5,503 | **11,548** | **6.5–6.9** |

- 15× the boots buys **+112 functions (+2%)** over the single run: coverage
  saturates; what scales is findings.
- The reader programs do open code A never reached — 78 functions are C-only and
  20 of them are `xattr`/`read_at`/`file_size` — but the 16 MB/64 MB content
  images boot slower, so C gets 340–432 boots instead of 463. Features per boot
  are 20–29% higher, which is the read shapes taking new branches.

Findings, deduplicated across the whole campaign (20 instances ≈ 9,000 boots):
**319 distinct signatures, of which 13 appear in ≥15 of 20 instances** — the
reproducible core:

- five audited kernel bugs: `setxattr:2:95` (20/20), `removexattr:0:22` (20/20),
  `fallocate:0:95` (20/20), `fallocate:95:0` (19/20), `chown:1:0` (20/20);
- four known model families: `close:9:0` (20/20), `openat:9:20` (17/20),
  `statx:0:14` (15/20), `fallocate:9:22` (20/20 — EBADF vs EINVAL, the model's
  fd handling);
- four unclassified: `linkat:17:22` (17/20), `utimensat:0:22` (16/20),
  `fchownat:0:22` (16/20), `integrity:725d42930ead` (19/20).

And the adjudication backlog is sharper than before: ~20 signatures have the
shape "model expects a permission error, the kernel returned 0" —
`fchownat:1:0` (5 instances), `openat:13:0` (5), `symlinkat:13:0` (3),
`mknodat:13:0` (3), `mkdirat:13:0` (2), `unlinkat:13:0`, `truncate:13:0`,
`faccessat2:13:0`, `fchmodat:13:0`, `llistxattr:2:0`/`40:0`, `flistxattr:9:0`,
`fallocate:22:0`, `renameat2:13:0`/`40:0`. Every one is plausibly downstream of
the `setresuid` model defect (§3.5) — which is why the model fix comes before
any claim about them: fix it, re-run, and the survivors are candidates for new
kernel bugs of the audited `chown` class.

**Provenance of the judge for every number above.** The model that judged all of
these runs is the host copy `/home/ubuntu/asterfuzz/model.py` (77,292 bytes, md5
`0ab34b2ab179dcf7d70b81032884f847`). It was archived in this repository as
`oracle/model_2026-10-08_ran.py`; by 2026-10-11 the repository's own
`oracle/model.py` had converged with that archive byte for byte (same md5), so
the second in-tree copy was removed — the judge bytes are pinned by git
history (the commit that introduced the archive) rather than by a duplicate
file, and the md5 above remains the statement of which model these counts
describe. Without that pin the finding counts above could not be reproduced
from this repository alone, which is why the provenance is recorded here
rather than left to memory.

Artifacts: `/home/ubuntu/af14/nr_{A,B1..B15,C1..C4}/` (logs, blobs, out),
`/home/ubuntu/af14/nr_collect/` (per-instance and merged unions,
`campaign_sigs.txt`), runners `tools/newrun_campaign.sh` + `tools/newrun_collect.sh`.

## 1g. Line-level coverage from minicov (the pipeline and what it costs)

Yes, it is line-level capable, and the pipeline is now established. minicov
writes an LLVM **raw** profile (magic `0xff6c70726f667281`, **raw profile format
version 10**) whose counters are regions; the mapping from counter to source
line/column lives in the instrumented ELF's `__llvm_covmap` / `__llvm_covfun`
sections, and the ELF we run is exactly `kernel/cov_kernel.elf` — verified
byte-identical to `/BOOT/ASTERINA.ELF` inside `cov5.iso`
(md5 `4b2e39aa84ec770aad192d1c5e785c7e`, 55,073,600 bytes).

The tooling trap: the reader must come from a nightly whose LLVM still used
raw profile version 10. `llvm-profdata` / `llvm-cov` from **2026-07-07**
(1.99.0-nightly) read the blob; the **2026-07-14 and later** nightlies, and the
system LLVM 18 and 23, reject it (`bad magic` / `expected version = 11`).
Installed on the host: `llvm-profdata-0707` + `llvm-cov-0707`, extracted from
the official nightly distribution —
<https://static.rust-lang.org/dist/2026-07-07/llvm-tools-nightly-x86_64-unknown-linux-gnu.tar.xz>,
sha256 `f93f3e735da8b708f530a663a45d166de9d822cbf8d4ba698f66617c494c97aa` (matches
`channel-rust-nightly.toml` for that date; rustc 1.99.0-nightly, LLVM
22.1.8-rust-1.99.0-nightly) — run with `LD_LIBRARY_PATH` pointing at the existing
`libLLVM.so.22.1-rust-1.99.0-nightly`. The engine's own `llvm-profdata` (a
different 22.1.8 build, present since 10-08) reads the blob too; only these
nightly tools provide `llvm-cov`.

Pipeline (`llvm-cov` will not read the raw profile directly — merge first):

```sh
llvm-profdata-0707 merge -o idx.profdata <one or many>.raw      # 0.56 s per blob
llvm-cov-0707 report -instr-profile=idx.profdata kernel/cov_kernel.elf   # 1.2 s
```

Numbers (the `kernel/core/src/fs` module; `llvm-cov`'s per-file table,
summarized by `tools/linecov.py`):

| | files | instrumented lines | covered | line cover | region cover |
|---|---|---|---|---|---|
| one boot (a seed) | 167 | 23,069 | 4,933 | **21.4%** | 19.4% |
| arm A, 1 h (462 blobs merged) | 167 | 23,069 | 7,633 | **33.1%** | 31.0% |
| arm A, *reachable* subset only | 136 | 17,092 | 7,570 | **44.3%** | 41.5% |
| arm A, `fs_impls/ext2` only | 20 | 4,787 | 3,412 | **71.3%** | 64.7% |
| **whole campaign (20 instances merged)** | 167 | 23,069 | 8,141 | **35.3%** | 33.4% |
| campaign · reachable subset | 136 | 17,092 | 8,082 | **47.3%** | 44.8% |
| campaign · `fs_impls/ext2` | 20 | 4,787 | 3,757 | **78.5%** | 72.4% |

The 33.1% headline is dragged down by 5,977 lines (26% of the module) that this
harness **cannot reach by construction**: `exfat` 2,547 lines @ 0.4%,
`virtiofs` 1,521 @ 0.6%, `overlayfs` 919 @ 1.0%, `devpts` 462 @ 1.9%, `pipe` 319
@ 1.9%, `rootfs.rs` 91 @ 0%, `configfs` 118 @ 9.3% — nothing mounts those
filesystems (no image, no mount call) and the syscall table has no `pipe`
template. The same denominator lesson as the function series: the honest figure
is 44.3% of what is reachable, and 71.3% of ext2, the filesystem under test.
Region cover is the stricter number (a line counts as covered if *any* of its
regions ran): the FS module carries 33,945 regions over 23,069 lines, 1.47 per
line — that ratio is what makes the counter/region view finer than a line table
(it separates paths within a branchy line; a region spanning several lines is
the other direction, so they are different units, not a strict refinement).

Remaining headroom inside ext2 (1,375 uncovered lines) is concentrated in
`inode/block_manager/block_ptr_tree.rs` (17% covered) and `inode/dir/mod.rs`
(15%) — allocation/indirect-block and directory-mutation paths, i.e. the
data-consuming shapes §1d measured.

Whole kernel, same two profiles: 272,686 lines, 15.05% → 16.63% (412,537
regions, 13.58% → 15.13%). Caveat: `153 functions have mismatched data` (0.1% of
~147 k) — the ELF's covmap comes from the kernel's LLVM, the reader from 22.1.8.
The function column in this table (2,916 for one boot) is *not* the same
attribution as the name-hash series (4,654): llvm-cov dedupes by covfun record.
**The lines column is the new, self-consistent denominator** — the FS module is
23,069 instrumented lines, against 19,997 function names.

What the 1-hour run added, by file (lines covered, seed boot → run):

| file | before | after |
|---|---|---|
| `fs/fs_impls/ext2/xattr.rs` | 19 | **349** (+330) |
| `fs/fs_impls/ext2/inode/dir/mod.rs` | 82 | **406** (+324) |
| `fs/fs_impls/ext2/fs.rs` | 120 | 365 (+245) |
| `fs/fs_impls/ext2/inode/block_manager/block_ptr_tree.rs` | 118 | 343 (+225) |
| `fs/vfs/path/dentry.rs` | 234 | 458 (+224) |

And what nothing reached: `fs_impls/exfat/inode.rs` 0% (1,226 lines),
`fs_impls/overlayfs/fs.rs` 0.66% (916 lines), `fs_impls/ramfs/fs.rs` 40.76% —
expected (only ext2 is mounted) and useful as the reachable-surface target list.

Cost and role: ~1.8 s per profile (merge + report) — an *offline reporting* tool,
not a per-boot feedback signal, and it does not need to be one: the region
counters we already bucket for novelty are **finer** than lines. Line-level buys
readability, per-file/per-line attribution, and the address↔line mapping the CI
"route fuzzing at the changed subsystem" idea needs (the job the deleted TCG
plugin used to do via `fs_ranges.txt`).

The campaign profile (20 instances merged, `nr_collect/campaign.profdata`, 30 MB)
and its report (`nr_collect/rep_campaign.txt`) are the compact, permanent form of
these numbers: after them, the raw per-boot blobs were thinned to every 16th
(150 GB -> 39 GB on the host) — the merged profile re-derives any per-instance or
campaign-level line report without a re-run, and the per-instance name/feature
sets (`nr_collect/*.fns`, `*.feats`) cover the function/feature layers.

Artifacts: `llvm-profdata-0707` / `llvm-cov-0707` on the host; `nr_*/merged.profdata`
(one per instance), `nr_collect/{campaign.profdata,rep_campaign.txt}`;
`/tmp/rep_1.txt` (one boot) and `/tmp/rep_A.txt` (arm A) hold the full per-file
tables.

## 1h. The finding-driven keep rule, adjudicated at n=10 pairs

The keep rule (commit 6efbdab: an input is also kept when its boot produced a
finding new to the run; blind and measure-only arms excluded by definition)
plus the auto-baseline ran its first campaign: 10 paired instances × 1 h,
same ISO, same 5-fixture pool, same 10 seeds, `-seed` matched within each
pair, both arms auto-minting identical baselines. Runner:
`tools/findkeep_campaign.sh` (launch/status/summarize).

Mechanism first, because a knob that does not do what it says cannot be
adjudicated: across the 10 off-arms, 56 boots had a novel finding and zero new
features and every one printed `kept=false`; across the 10 on-arms, 73 such
boots, every one `kept=true`. The auto-baseline's first production run minted
4,656 functions / 8,090 features from 5 empty-program boots — the same numbers
§1b's manual calibration produced, which is the cross-check that the minted
blob is the named blob.

Paired outcomes (on − off per pair, n = 10):

| axis | on mean | off mean | mean diff | on wins | sd |
|---|---|---|---|---|---|
| corpus | 87.1 | 77.1 | +10.0 | **10/10** | 4.6 |
| distinct findings | 30.3 | 28.1 | +2.2 | 5/10 (1 tie) | 8.1 |
| fuzzer_added functions | 625 | 716 | −90.8 | 2/10 | 136.5 |
| fuzzer_added features | 1,765 | 2,139 | −373.5 | **0/10** | 345.8 |

(Features_covered and fuzzer_added_features differ by the same 8,090 baseline
in every arm, so their paired differences are one quantity, not two.)

Boots were matched (251.1 vs 247.2 per pair; the host carried a co-tenant
syzkaller set through the window, applying to both arms). Hangs: zero in all
20 instances; coverage dumps 4,983/4,983.

What the table supports:

- **The rule works and its cost is real.** Finding-kept shapes displace
  novelty-kept parents: the corpus is bigger in every pair, and the feature
  union is smaller in every pair — 0/10 is the hardest signal in this table,
  and −13% on features is the price of admission.
- **Findings at 1 h are unresolved.** +2.2 mean with sd 8.1 and a 5/4/1 split
  is noise at this budget, which is §1e's verdict transplanted onto a new
  axis: one hour's outcome is still a couple of chunky draws. The hypothesis
  the rule exists for — finding-shape parents compound into more findings
  over longer windows — is neither supported nor refuted here.
- **Operating guidance until a longer window runs** is at the bottom of this
  section, after the second sample — the first sample's advice did not
  survive it.

The 1 h campaign also produced the decomposition numbers that re-anchored the
snapshot plan's assumptions (cold boot ~4.6 s, not 7; teardown 0.4-13.9 s and
load-sensitive; memsave 0.55 s with the single-connection monitor protocol) —
`tools/exec_decomp.py`. The [snapshot guide](SNAPSHOT.md) links to the measurement record.

Artifacts: `/home/ubuntu/af14/fk10_{on,off}{1..10}/{log,mc,out}` (4,983 blobs,
~71 GB), summarizer `tools/findkeep_campaign.sh summarize`; paired
mean±min-max curves for both samples, functions and features:
`docs/img/campaign_ab_samples.png`.

### The second sample: fk2, seeds 11-20 — the cost claim did not survive

`TAG=fk2 SEEDBASE=10` (the runner's seed offset; the engine is deterministic,
so a fresh sample wants fresh seeds), same ISO/pool/seeds-dir, launched
against the post-cleanup binary. Lighter co-tenancy this window: ~447
boots/arm at 8.0-8.1 s/exec (fk10: ~249 at 14.4) — budget and load moved
together, so cross-sample comparisons carry that confound; within-sample
pairing stays clean. Hangs: 5 in 8,940 boots (0.06%, split 2 on / 3 off) —
background rate, fk10's zero was luck.

| axis | on | off | mean diff | on wins | (fk10, for contrast) |
|---|---|---|---|---|---|
| corpus | 133.2 | 108.9 | +24.3 | **10/10** | +10.0, 10/10 |
| distinct findings | 47.0 | 48.8 | −1.8 | 6/10 | +2.2, 5/4/1 |
| fuzzer_added functions | 742 | 758 | −15.6 | 4/10 | −90.8, 2/10 |
| fuzzer_added features | 2,478 | 2,428 | +50.6 | 6/10 | −373.5, 0/10 |

Merged over the 20 independent pairs: corpus +17.2 with 20/20 wins (the one
thing both samples agree on completely); findings +0.2 mean, 11/20 wins,
sd ≈ 10 — the 1 h verdict is now **sealed, not pending**: at this budget the
rule neither helps nor hurts findings. And the coverage payment the first
sample measured (features −373.5, 0/10) faded to noise at 447 boots (+50.6,
6/10) — whether that is the budget (displacement is a short-run effect the
corpus outgrows) or the load window (both moved together) these two samples
cannot separate.

Per-instance distinct findings rose from ~29 at 250 boots to ~48 at 447 —
findings scaling with boots, §1f's campaign result reproduced at pair scale.

**Operating guidance, revised by the second sample:** the "=0 for hour-scale
runs" advice is withdrawn — its premise (a coverage payment) did not
replicate. The default stays on: it costs nothing either sample can measure,
the corpus grows 20/20, and the compounding question remains exactly where it
was — an overnight window is still the only adjudicator that can move it
(`TAG=fk8 SEEDBASE=20 bash findkeep_campaign.sh launch 28800 10`).

Artifacts: `/home/ubuntu/af14/fk2_{on,off}{1..10}/{log,mc,out}` (~8,940
blobs, ~127 GB).

## 1i. The three filesystems, measured on the current tree

One campaign per filesystem, same harness, same model, `-coverage`:

| fs | wall | boots | corpus | distinct findings | hangs | layers |
|---|---|---|---|---|---|---|
| ext2 | 10 min | 56 | 45 | 9 | 1 | L1 + L2 + L3 all applied |
| exFAT | 20 min | 136 | 100 | 9 | 3 | L1 + L2 + L3 all applied |
| ramfs | 3 min | 44 | 38 | 0 | 0 | L1 + L2 applied, L3 integrity skipped (no post-state) |

The exFAT findings include three L3 `preserved` cases -- a path the guest
listed before the program is gone from the remount of a volume the program
never wrote -- one of which (`8c883f87f4f4`) reproduces across seeds, and one
`content` case where a file the program never wrote changed bytes.

The ext2 number is the one to read carefully. A run before the two harness
fixes below reported 27 distinct findings, most of them manufactured: a path
position drawing a literal address (`mkdirat(0x400000)` succeeded because
sysexec's mmap landed there) and a scalar position pointing at a string
variable (`fchownat(uid=<a path string>)` wrote those ASCII bytes into the
inode's uid). After both fixes the same campaign reports 9.

Of the 9 that remain, not all survived checking:

* `metadata /d1/a_ro: mode r--r--r-- -> ---------` **did not reproduce.**
  The console it came from parses to `r--r--r--` on both sides, so the
  drift was never there; the `---------` belongs to `/d1/a_none` and
  `/ro/none`, whose mode is 0000 by construction. Treat this signature as
  unverified until a rerun produces a console that shows it.
* `metadata /many/n1/m13: uid 1000 -> 3` is the same class of suspicion:
  a scalar equality the listing does not show. Unverified.
* The `preserved` and `content` signatures are the ones with evidence: both
  come from comparing the kernel's own two listings and bytes it wrote
  itself. `preserved:8c883f87f4f4` is **confirmed directly**: in
  `exfat-long2/out/seed11.console` and `exfat-m6/out/seed11.console` — two
  independent campaigns — `parse_ls` finds `/D3/S2` in the pre-program
  listing and not in the post-program one, and the program names no path
  under `/D3`. A file the guest listed before it ran is gone after it ran,
  on a volume the program never wrote. That is a readdir defect in the
  exFAT driver, and it is the first finding this harness produced on its
  own rather than by a hand-built poke.

A finding is what a rerun shows, not what one line of one log says. The
three unverified signatures above are kept as leads, not as results.

## 2. Withdrawn

| claim | why it is gone |
|---|---|
| `removexattr` answers `EPERM` (1) | The guest answers `EINVAL` (22). The issue document said 1; it was corrected after measuring both sides. The bug is real, the number was not. |
| `lgetxattr` as the reporting call | The divergence is in all six path-taking `*xattr` calls. `lgetxattr` was only the one that happened to be reduced. |
| "Coverage 44/44, zero missing" | That counted entries in the syscall registry. Seven model handlers — `chown`, `lchown`, `chownat`, `lchownat`, `renameat`, `fchmodat2`, `syncfs` — were not in it, so a program calling `chown` came back off the wire as `syscall92`, the model had no handler under that name, and the oracle skipped the op. The number was right and the conclusion was wrong. |
| "The operator knowledge base lifts coverage 13% → 96%" | Circular. The top entries encode the failure modes already known, so they help most on the inputs that were already understood. It is not evidence the operators generalise. |
| "A 1-hour KVM run found 25 distinct L3 integrity divergences" | One bug, counted 25 times. The run used a stale boot ISO whose init fed the binary workload to `sh` as a shell script; `sh` failed immediately and the workload never ran. The oracle read "guest did nothing" as "the whole tree vanished" and hashed the mismatch *count* into the dedup key, so one failure became 25 signatures. Evidence: `[SXEND]`/`[LS_START]` absent from every console, `ops.img` left all zeroes, and `dd` reporting `No space left on device` three times. The environment is fixed and §1a replaces the number. What this withdraws is the claim, not the throughput — the boot timing and function-coverage figures were measured independently of the workload and still hold. |
| `hang:timeout` on `int248.prog` | A blocking read on stdin, not a kernel hang. Minimised with `tools/minrepro.py` + `tools/runmin.sh`: every case whose fd truncates to 0 wedges, every case with a non-zero low 32 bits answers EBADF. The kernel follows Linux's `unsigned int fd` ABI, so `read(0x7F0000000000, ...)` and `read(0x100000000, ...)` are both `read(0, ...)` — reading the serial console, which never delivers input. Blocking there is correct. The path that built it: a mutated `truncate` was given `ret_index` pointing at a buffer variable, its 0 return overwrote the buffer, and the next `read` read that variable as a LONG and got fd 0. The engine forces `O_NONBLOCK` on `open` for exactly this class; `read`/`write` landing on fd 0 still need the same guard. |
| "37,057 functions covered in one hour" (as a measure of filesystem exploration) | The number is real but it measures the wrong thing: it is whole-kernel function coverage, and the boot path supplies almost all of it. Attribution over one boot's profile: 22,695 of 35,965 covered functions (63%) are the `alloc` crate and `raw_vec`; `aster_core::fs` is 4,763 (13%) and `aster_core::syscall` 216. Restricted to `aster_core::fs` — 19,997 functions total — the first testcase already reaches 4,654 and the whole hour's union is 5,429, so the run added **+775 filesystem functions**, not +1,480. The corpus grew 10 -> 59 on a novelty rule (`+funcs > 0`) evaluated over the whole-kernel set, where allocator shapes drift boot to boot for reasons unrelated to the testcase, so much of that growth is infrastructure noise. The TCG path already restricts coverage to filesystem address ranges (`fs_ranges.txt`, reported as `fncov X/Y`); `parse_profraw_hits` applies no such filter, which is the fix. |
| "The first testcase already covers 4,654 filesystem functions" (as a measure of the fuzzer) | That 4,654 is the harness, not the fuzzer. A program with **zero syscalls** — AFS1 header, no variables, no calls — covers the same 4,654 filesystem functions as any real testcase (close3: 4,654; empty: 4,654; a mutant: 4,655), and covers 35,667 of the kernel against close3's 35,661. Its console shows why: `[X1] MOUNT_OK`, then `[LS0_START]..[LS0_END]` with 183 lines of `ls -laR /mnt`, then `[SXBEGIN] n=0` and `[SXEND]`. The init script mounts the image and recursively lists the whole tree on every boot, because the L3 check needs the kernel's own view as a reference — and that alone runs ext2 mount, inode reads, directory traversal and symlink resolution. Subtracting it, the fuzzer's real filesystem contribution over the hour is 775 functions. Worth comparing with the lineage: `hydra-asterinas`, which this project grew out of, uses **no coverage feedback at all** (its `corpus.py`: "Interesting heuristics without coverage feedback"; it keeps an image when mount/umount/remount returned an unexpected code, plus random sampling), so it never had a coverage curve to be inflated. Upstream Hydra (SOSP'19) is AFL-instrumented LKL (its edge-coverage window spans each execution's mount→umount; code check in DESIGN_AND_ROADMAP §1.3) but it never lists the tree inside a run — it has no equivalent per-run baseline. |
| "Coverage feedback steers this fuzzer" | Measured false, and the feedback is currently a net negative. Controlled comparison, same ISO (`cov5.iso`), same 10 seeds, same kernel, 300s each, differing only in whether `ASTERFUZZ_MINICOV` is set: with minicov 43 boots / corpus 27 / 9 distinct findings; without it 60 boots / corpus 0 / **12 distinct findings**. The blind arm found `removexattr` at boot 13 (cov: 34), `fallocate:0:95` at boot 21 (cov: never) and `chown:1:0` at boot 25 (cov: never). Reading `main.rs`: every seed enters the pool unconditionally (line 406) and only novel inputs are added later (line 555), so the blind arm mutates from the seed set while the cov arm mutates from coverage-selected parents — and `pick()` draws from the last four entries half the time, which amplifies whatever the signal favours. Since the signal is 63% allocator code over a 4,654-function harness baseline, what it favours is noise: coverage selection replaces a deliberately diverse seed set with one selected for allocator shapes, and costs ~2s per boot (29% of throughput) to do it. All four confirmed bugs were found by mutation reaching the right shape plus the oracle judging it, within the first ~26 boots, with no coverage feedback involved. |

## 3. Claimed but not reproduced here

These are the §3.2 items. None can be produced or refuted by anything in this
repository as it stands.

**exFAT — three items.** `exFAT` FAT-chain loop hang; `exFAT` zero-cluster
directory chain `unwrap()` panic plus dirty-cluster flush panic; `exFAT`
`DataLength` truncation and `O_DIRECT` offset misalignment. The kernel does
implement exFAT (`fs/fs_impls/exfat` exists), so these are not fabrications.

The reachability claim below was written before `oracle/fs/exfat/` existed
and is out of date; the corrected state is:

* The image mutator does build exFAT (`--fs exfat`): boot-region pokes with
  the checksum repaired, live-structure pokes aimed via `live_targets()`
  (root/chain self-loop, directory first-cluster-zero, regular-file
  first-cluster-one, valid-size mismatch), havoc restricted to
  FAT/directory/bitmap ranges, splice, and a `usable()` mount gate. Entry
  pokes recompute the directory-entry checksum so the kernel reads the
  malformed structure rather than rejecting the entry set first.
* Measured on upstream `f540f1254` (2026-11-29) with a real QEMU boot: a
  root FAT self-loop hangs mount and is reported by L1 as `hang:timeout`;
  a regular file with `start_cluster=1` reads successfully on this release
  build (the debug overflow panic from #3803 is not enabled); a zero-cluster
  directory becomes unreadable (its children disappear); `O_DIRECT` still computes
  the physical address as
  `cluster_id * cluster_size`, returning bytes from the wrong disk offset;
  and a valid size larger than the allocated chain returns `EINVAL` on the
  first read past the chain.
* `FAT-chain self-loop hangs mount`, first auto-reproduced by the engine's
  growing image pool (2026-12-05, `-fs exfat`, 30 min, seed 11): round 30
  derived an image whose `FAT[5]` (the root cluster) reads `0x5` instead of
  `0xFFFFFFFF`, mount never returned, and L1 reported `hang:timeout` after
  the 150 s QEMU deadline. The finding record carries the image
  (`images/it30.img`, `image_id c04e9d6f287107ba`) and the replayable
  program (`int30.prog`), so the divergence is one boot away. This was
  measured earlier only as a hand-built poke; the path from a growing pool
  (25 % of rounds derive one image step further from the parent's, a kept
  entry is bound to its image and later mutations replay against the same
  bytes) found it on its own. Same campaign: 43 derived images, dirty
  rounds averaged +44 features against +4 clean — 87 % of the coverage
  growth came from rounds on mutated images.
* A separate current-kernel defect blocks ordinary `mkfs.exfat` fixtures:
  the driver computes the stream name hash from the original case even
  though the on-disk hash covers the uppercase name. Every lowercase entry
  fails `dentry.rs:402` (`name hash mismatched`), and `visit_sub_inodes`
  silently truncates the listing at the first failure. The same volume with
  uppercase names and repaired hashes lists and reads normally. This is not
  one of the three historical exFAT items, and no oracle reports it.
  Reproduced again on `f8b83bd` through the Rust engine's direct-boot
  pipeline (`-fs exfat`, 2026-12-05): a `mkfs.exfat` seed populated by loop
  mount with the shared tree's lowercase names reads back in full on the
  host (`oracle.fs.exfat.image_paths` → 8 paths, Linux mounts and reads
  `f1`), while the guest lists an empty root and `openat("/mnt/f1")`
  answers `ENOENT`. The same tree uppercased (`D1`, `F1`) lists and opens
  on the first boot. The engine now builds its exFAT seed, its path pool
  and every seed program's path variables uppercase for this reason
  (`tools/build-exfat-seed.sh`, `image::pool_from_seed_tree(true)`,
  main.rs seed pass). It is still unjudged: the engine has no exFAT model,
  and a round whose paths all miss sees no L3 state change to report.
* **exFAT chown refines to a two-case refusal** (2026-12-06, measured):
  root `chown` of a missing name is EINVAL; a non-root caller gets EPERM
  for a name that exists and ENOENT for one that does not. The first model
  draft answered ENOENT unconditionally for non-root callers and produced
  a phantom on the very next campaign (`chown:2:1`, a setresuid(1000) +
  chown of an existing file). The refusal is a permission answer, so a
  missing name is reported as missing first -- the same order unlink
  follows. Verified end to end on the next campaign: the scoreboard now
  reads `l2.errno ... rounds 18 findings 1 compared 50` (the compared
  counter is new), the only L2 finding is this chown case, and the
  exFAT `preserved` readdir finding reproduces alongside it for the
  fifth consecutive campaign.
* **exFAT has an errno model now** (2026-12-05): the engine dumps the tree
  its reader saw (`exfat::dump_tree_json`), the bridge builds the model's
  tree from that, and `-fs exfat` runs L2 and the model-derived L3 checks.
  Three phantom classes had to be measured out before it was usable, each
  a place where the model assumed ext2:
    * relative path resolution. `openat("D1/A_RW")` from /mnt answers
      ENOENT on exFAT while `openat("/mnt/D1/A_RW")` opens the file, so the
      corpus has to name absolute paths there (`SysMutator::path_prefix`
      applies it to `ArgKind::Path` positions only -- an xattr name in the
      same program is a string, not a path) and the model strips the mount
      point again. This is a kernel defect of its own, recorded below.
    * capabilities. `symlinkat`, `linkat` and `mknodat` of a FIFO answer
      EINVAL, `setxattr`/`getxattr` answer EOPNOTSUPP, `chmod`/`chown`
      return 0 with no effect. A gate before the path lookup got the order
      wrong: the guest resolves the parent first (ENOENT) and answers
      EINVAL/EOPNOTSUPP only for a name that would otherwise be creatable.
      `chown` is the exception -- it refuses before the lookup.
    * ownership. exFAT has no mode bits and no POSIX owner field, yet a
      delete by a non-root uid is EPERM whether or not that uid "owns" the
      file, while root succeeds. So `CAPS = OWNERS` and the unlink path
      enforces root-only. A model that let everything through reported
      every unlink as a divergence.
  Plus MS_RDONLY: the mutator draws mount flags from the MS_* set, so a
  volume mounted with `flags=1` answers EROFS for every write -- before it
  looks the name up (`unlinkat` of a missing file is EROFS, not ENOENT).
  The model had no read-only state at all.
* **Relative path resolution is broken on every filesystem, not just exFAT.**
  The init script does `cd /mnt` before the program runs, and the program
  then mounts the volume *over* `/mnt`. The shell's cwd is a dentry for the
  directory that was just covered, so a relative path resolves against the
  old layer and answers ENOENT while the same file opens by absolute name.
  Measured on ext2 (`openat("d1/a_rw") -> ENOENT`, `openat("/mnt/d1/a_rw") -> 3`)
  and identically on exFAT. Every corpus written with relative paths --
  which is all of them, the generator emits relative paths because the
  model's tree is keyed that way -- was therefore reaching nothing, on
  every filesystem, and the rounds scored as "kernel allowed" against a
  model that predicted success. The engine now prefixes `ArgKind::Path`
  positions with the mount point for every `-fs` (`SysMutator::path_prefix`),
  and the model strips it again (`_strip_mount`) so the tree keys stay
  relative. The first exFAT run with the prefix went from every seed's
  first path call answering ENOENT to `openat r=3`.
* **`MS_REMOUNT` on the entry mount is EINVAL.** The mutator draws mount
  flags from the MS_* set, so `flags=32` reaches the first mount of the
  volume, and there is nothing to remount: the guest answers EINVAL where
  the model answered 0, and every later call in that program was judged
  against a filesystem that was never mounted. Now EINVAL in the model.
* **ramfs has a model too, and it needed its own corpus** (2026-12-05):
  ramfs mounts empty, so the committed corpus -- which opens paths that
  exist -- answered ENOENT on its first call and reached nothing. It now
  ships four seeds (`engine/ramfs-seeds/`) that build the filesystem first
  and then exercise it, and a root-only path pool so every call names a
  fresh path the program creates. Measured semantics the model had to
  learn: `rmdir` of the mount point is EBUSY (16); a second plain mount
  succeeds (only MS_REMOUNT on the first is EINVAL); `listxattr` with a
  negative size is E2BIG (7) before the capability gate.
  Known model boundaries on ramfs, each measured and each *not* a kernel
  defect: a path outside the mount (`unlinkat("/dev/vda")`) is judged
  ENOENT by the model, whose tree only holds the mount, while the guest
  resolves it globally and succeeds; `utimensat` with a small value buffer
  answers EFAULT from the guest where the model checks flags first.
* **The entry call is never duplicated or spliced.** A second `mount` of
  the same source stacks a filesystem over the mount point, and every path
  below it afterwards belongs to whichever layer the kernel picks --
  measured: a program with three mounts got EXDEV from a rename between two
  directories that both existed in the same tree. The model cannot predict
  that split, and a program that mounts twice is not a shape worth testing.
  After the fix, a 50-round ramfs run had zero programs with more than one
  mount.
* **`preserved` finding on a pristine exFAT volume**: `/D3/S2` appears in
  the guest's pre-program listing and is gone from the post-program
  remount, with no program naming it. Reproduced with two seeds on the
  pristine fixture (signature `8c883f87f4f4`), so it is deterministic, not
  a dirty-image artifact. A readdir that loses an entry between two mounts
  of the same untouched volume is the same defect family as the name-hash
  truncation above; it is unjudged in the sense that no model predicts
  readdir order, and L3 `preserved` is the check that catches it.
* `O_DIRECT` is now judged without a model: `l3.read-consistency` compares
  the executor's digests of the same (path, offset, length) read buffered
  and through O_DIRECT, and reports the exFAT physical-address divergence
  above as `readdirect:…`. `DataLength` is still unjudged: it surfaces as an
  `EINVAL` the model would have to predict, and there is no exFAT symbolic
  model (`MODEL = False`), so L2 stays silent.
* No exFAT pattern appears in the operator domain map, so the program
  dimension carries no exFAT-specific knowledge (the syscall vocabulary is
  format-neutral and does run).

Three of the claimed five family-3 items and two of the claimed eleven
family-1 items sit here.

**SMP deadlock** — `-smp 2` rename/dir-traversal lock inversion. Every
execution in this harness is single-threaded and single-CPU.

**`vDSO` mapped-and-rewritten panic** — needs a vDSO mapping the harness never
builds.

**`mount`/`umount` without `CAP_SYS_ADMIN` (A5)** — no case covers it, and the
registry has no `mount` entry, so even a hand-written case could not be
modelled.

**`link` bypassing `protected_hardlinks` (A4)** — `c14` covers hardlinks but
not that rule, and the model has no `protected_hardlinks` notion.

**The remaining privilege items (A1, A3)** — `chmod` and `utimensat` as a
non-owner. These are the same shape as `chown`, which *is* reproduced, so they
are plausible; but `c17` and `c18` are the only cases in that area and both
report clean, so there is nothing here either way.

**Already fixed upstream.** Kernel HEAD `54f0ac2f7f56` is titled *"fix: close
10 locally-exploitable kernel bugs found by systematic audit"*, and it
includes `timer_create.rs` and `set_tid_address.rs` — two of the three
sub-items under §3.2's syscall-layer panic entry. Those two are no longer
defects in this tree.

## 4. What the counts actually are

Against kernel HEAD `54f0ac2f7f56`:

- **7 signatures / 3 root causes / 1 domain family reproduced** (ext2 plus the
  GPT parser; 5 fallocate-and-permission cases, 2 GPT panics).
- **2 of the 4 items under §3.2's syscall-layer entry are already fixed
  upstream.**
- **3 exFAT items and 1 SMP item cannot be reached by this harness at all.**
- **§3.2's own body enumerates 17 items against a headline of 22**: the
  families claim 11 + 6 + 5, and the numbered entries are 9 + 5 + 3 once the
  compound entries are split.
- **The §3.2 list and the reproduced list are disjoint.** `fallocate` appears
  zero times in §3.2; GPT appears zero times; `chown` appears zero times.
  They were two different bodies of work that were never reconciled.

## 4a. Three model false positives, measured and fixed

§1a listed four signature families that are the *model's* fault rather than
the kernel's. Two of them are now fixed — the model knows about the three
inherited descriptors, and it truncates a descriptor argument to 32 bits.
The other two were still live when this was measured, and are now fixed too:

| family | why it was the model's fault | state |
|---|---|---|
| `openat:9:2`, `openat:9:20`, `faccessat2:9:20` | the model answered `EBADF` for a literal dirfd that is not `AT_FDCWD`; the kernel accepts it. It had no notion of the three inherited descriptors. | fixed |
| `close:9:0`, `fsync:9:22`, `flock:9:22` | same root plus the ABI's width: the model neither truncates an fd to 32 bits nor knows 0/1/2 are open. | fixed (the width part) |
| `statx:0:14`, `listxattr:0:14`, `openat:0:14` | a literal buffer argument is an unmapped address, so the kernel faults; the model predicted success. | fixed |
| `utimensat:0:1`, `setresuid:1:0` | two model defects: `utimensat` rejects the empty name, and the `(uid_t)-1` sentinel. | fixed (the uid part, PR #98) |

Three measurements on Linux 5.15, one per defect:

```text
close(0x100000000)      ->  0          # the low 32 bits are 0: stdin
statx(path, buf = -7)   -> EFAULT      # when the path exists
stat(path, buf = -7)    -> ENOENT      # when it does not: the lookup comes first
stat("")                -> ENOENT      # and so do eleven other path-taking calls
```

The empty-name case is worth its own line because it is not a Linux corner
case: the model canonicalised `""` to the mount root, so `stat("")` came back
0 while the guest said ENOENT, and `openat(99, "")` came back EBADF while the
guest said ENOENT. The answer comes *before* the dirfd is consulted.

Two calls are the exception, because they never resolve a name:
`fstatat` and `statx` with `AT_EMPTY_PATH` operate on the descriptor itself,
and an empty name is not an error there.

The answers are pinned in `tests/test_model_linux_errno_parity.py` (24
tests; 14 of them fail against the model as it was).

## 5. Harness faults found while doing this

Not kernel defects. Recorded because each one made a case report "clean" while
checking nothing, which is worse than a missing case.

The 2026-10-12 depth audit (`docs/DEPTH_PLAN.md`) added a second group: faults
in the *input space* rather than in a case check. Each of these kept a whole
class of syscalls out of every campaign's reach — invisible in any single
run's report (there is nothing to report), visible only in a census of the
kept corpus.

| fault | effect | guard |
|---|---|---|
| `oracle/syscalls.py` omitted the `size` argument from every `*xattr` call | values stored and read back were zero-length; `getxattr` returned 0 instead of 3 | `tests/test_xattr_wire.py` |
| the model had no POSIX ACL rule for `removexattr` | model and guest both wrong the same way, so the divergence was invisible | `tests/test_xattr_wire.py` |
| the model did not know `O_NOFOLLOW` on a symlink is `ELOOP` | reported `openat:40:0`, a phantom finding | — |
| `chown` and five others missing from the registry | unmodelled, skipped, reported clean | `tests/test_syscall_registry.py` |
| the case builder passed `AT_FDCWD` to syscalls with no dirfd (`chown`, `symlinkat`, `truncate`, all four `*xattr`) | guest answered `EFAULT` before reaching the code under test | `tests/test_case_args.py` |
| the case builder passed one dirfd to `renameat`/`linkat`, which take two | second path landed in the wrong slot | `tests/test_case_args.py` |
| `verify_seed.py` only checked that expected paths exist | a probe loop-mounted the seed read-write, left `/d1/lnk` behind, and every later run answered `EEXIST` where it meant to create the symlink | `verify_seed.py` now also reports unexpected entries |
| `_has_operand` mapped `FD_ANY` to `FD_NONE`, and `Program.fds` filters by equality | eight `FD_ANY` calls — `lseek`, `fchmod`, `fchown`, `flock`, and the four `f*` xattr calls — were never generated into any seed; census: `lseek` 0 in 603 kept programs | `tools/depthprobe.sh` (S0) |
| engine `FD_CONSUMERS` (`mutator.rs`) omitted `lseek` | split could never create the one shape that jumps past the direct blocks — with the seed door shut too, `lseek` was unreachable in the whole loop | same |
| `pick_int`'s dictionary tops out at 4097 | no op could ever carry a size or offset past 48 KB (12 direct blocks) or 4.05 MB (single→double indirect boundary) | same |
| `getdents64`'s template omitted its `count` argument (`oracle/syscalls.py:319`; engine table `217 getdents64 db`) | every `getdents64` call passed a garbage third register and never succeeded; census: 0 occurrences | same |
| `oracle.check` reported the model-derived L3 integrity comparison even after L2 had desynced the two worlds (`stop_at >= 0`) | the depth campaign's first live run emitted 9 integrity findings in 10 minutes; re-judging every program against its own console showed the model desynced each time, and minimal repros of the flagged paths persisted correctly across the harness's own remount (one program's kernel listing even carried the value the finding called missing) — the mismatches were our cascade | `_integrity_finding_due` + `tests/test_l3_desync_gate.py` |
| `run_round` resolved the round's image twice: from the snapshot pool when there was one, falling back to the pristine seed when there was not (every cold-boot run), while the oracle call judged `fixtures[fx]` | the image dimension never reached a cold-boot guest. A run staged the pristine seed every round while the oracle was told it was judging fix3 -- dirty=true for bytes the guest never saw, and for exFAT the whole `-fs` mutator measured nothing. Invisible in any single run's summary: the fixture pool was built and logged either way. Found while verifying the exFAT port by comparing the guest's `[LS0]` listing against each fixture's tree; a run of the fixed harness shows the D3 link count change a `first-cluster` poke produces | `run_round` now takes the fixture list and stages `fixtures[fx]` itself; every mutation round logs `it{i}: fix{fx}`, so a run that drew dirty fixtures but staged the seed shows up as zero `fix1..4` lines |

`ci/kernel_syscalls.json` is the kernel's own dispatch table
(`syscall/arch/x86.rs`), committed so the case checks run in CI without a
kernel checkout. Refresh it the same way `ci/reach.json` is refreshed.