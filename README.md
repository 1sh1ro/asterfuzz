<div align="center">

# asterfuzz

Semantic fuzzing for the [Asterinas](https://github.com/asterinas/asterinas) kernel —
a syscall program and a filesystem image, mutated together, judged on five layers.

[![tests](https://img.shields.io/badge/tests-358%20passed-brightgreen)](#-tests)
[![oracle](https://img.shields.io/badge/oracle-5%20layers-blue)](#judgement--five-layers)
[![findings](https://img.shields.io/badge/kernel%20bugs-9%20confirmed%20%2B%202%20fixed%20upstream-orange)](#what-it-found)
[![license](https://img.shields.io/badge/license-MIT-black)](#license)

**[中文文档](README.zh-CN.md)**

</div>

---

A test case here is **a syscall program, not a byte blob**. A complete case is an
ext2 image mounted in the guest, plus an ordered list of raw syscalls issued
against it. The fuzzer mutates both dimensions and judges every round on a real
QEMU boot against a Linux-semantics reference — including privilege escalation
and crash consistency, which a crash-only fuzzer cannot see.

```text
                    ┌────────────────────────────────────────┐
                    │               one round                │
 corpus ─► mutate ─►│ image (fixture, frozen) + program      │
 (AFL queue) splice │    │                                   │
                    │    ▼                                   │
                    │ QEMU: mount → ls/md5 → syscalls →      │
                    │       sync → umount → remount → ls/md5 │
                    │    │                                   │
                    │    ▼            ┌──────────────────┐   │
                    │ console + images │  five-layer oracle│   │
                    │    │             │ L1 crash / hang  │   │
                    │    │             │ L2 errno vs model│   │
                    │    │             │ L3 tree+content  │   │
                    │    │             │ L4 leak counters │   │
                    │    │             │ L5 power-cut     │   │
                    │    │             └────┬─────────────┘   │
                    │    └─ findings ───────┼─ novelty (cov)  │
                    └───────────────────────┼─────────────────┘
       keep on new finding ────────────────┴── keep on new coverage
```

## Documentation

| Read | For |
|---|---|
| [docs/FINDINGS_LEDGER.md](docs/FINDINGS_LEDGER.md) | **Start here.** Every finding, what was withdrawn and why — the accounting the rest points at |
| [docs/DESIGN_AND_ROADMAP.md](docs/DESIGN_AND_ROADMAP.md) | Why the oracle has five layers, the mutation design, the roadmap ([English](docs/DESIGN_AND_ROADMAP.en.md)) |
| [docs/ORACLE_DESIGN.md](docs/ORACLE_DESIGN.md) | The judgement layers in detail |
| [engine/README.md](engine/README.md) | The Rust engine: invocation, throughput, reproducing a finding |
| [docs/CI_ROADMAP.md](docs/CI_ROADMAP.md) | The tiered CI (l0/l1 now, l2-nightly/l3-weekly) |

## Repository layout

```
engine/   Rust fuzzing engine (LibAFL 0.13). Mutations, corpus, coverage, QEMU.
oracle/   Python: the Linux-semantics model, the five-layer oracle, the
          two-dimension drivers, and the guest executor source (sysexec.c).
tools/    Seed construction, corpus distillation, diff routing, canary replay,
          crash-case classification tooling.
canary/   33 frozen regression cases + the known-divergence baseline.
ci/        Machine tables: syscall reachability, operator knowledge, domain map.
docs/      FINDINGS_LEDGER.md is the accounting everything else points at —
          what was found, what was withdrawn, and why. Read that first.
```

## What it found

Not a demo. Every row is a kernel behaviour measured against Linux on the same
image and the same uid, or a panic the guest printed:

| Finding | Kind | Where it is now |
|---|---|---|
| `chown` by an unprivileged user succeeds | privilege escalation | fixed upstream (PR #4003) |
| sticky-directory removal not enforced on `unlink`/`rmdir` | any local user can delete other users' files | fixed upstream (PR #4031) |
| `setxattr` judges the name before the path | wrong errno order | issue filed |
| `removexattr` on a never-set POSIX ACL | wrong errno | issue filed |
| `fallocate` both directions | unsupported call reported as success | issue filed |
| GPT entry size 0 / 1024, table past end | panic (divide-by-zero, unwrap) | issue filed |
| deleted root inode at mount | panic | issue filed (#3866) |
| `fchmodat` on another user's file as uid 1000 | privilege escalation | confirmed 2026-10-25, awaiting upstream |
| torn write that `e2fsck` calls legal | crash consistency | caught by L5, mechanism demonstrated |

Five of those were found **blind** — no canary input, the shape assembled by
mutation alone and judged by the model-vs-guest errno comparison.

## The two dimensions

**Dimension A — the image.** Byte-level operators in the syzkaller mold: bit
flips, byte arithmetic, block-region splice. A `guard` derived from the
superblock keeps every flip out of the boot sector and the group descriptors,
where it would only break the mount and spend a boot that observes nothing. The
decision to drop field-level pokes is measured, not stylistic: four perturbed
fixtures changed nothing the guest could see, and ten hand-built geometry
candidates added zero functions (FINDINGS_LEDGER §1c). What the image dimension
is actually *for* is being read — content pays when the program consumes it
(§1d: two syscalls unlock 104 xattr functions).

**Dimension B — the syscall program.** An ordered list of calls with named
arguments. Because it is a parsed list rather than bytes, it can be edited
structurally: insert, delete, split (a length-N write becomes two of N/2 — the
offset arithmetic where partial state shows up), duplicate, move, or splice a
call from a donor entry rebuilt against this program's own state. Argument
operators re-point path positions at *real* paths from the pool, and variable
positions only at kinds the position accepts — a flag word pointed at a string
is ASCII read as a bitmask, which is EINVAL, which is a dead end.

The image is chosen first and frozen for the round; the program mutates on top.
Every path the mutator emits comes from a path that actually exists in the
image (Hydra's `istat` step, reimplemented in `engine/src/image.rs`).

## Judgement — five layers

| Layer | Question | Evidence |
|---|---|---|
| L1 | Did it crash or hang? | panic signatures in the console; timeout plus a wall-clock backstop |
| L2 | Did each call return the errno Linux would? | per-op comparison against a symbolic model that replays the whole filesystem state |
| L3 | Did the filesystem survive? | re-mount and compare: tree, then file *contents*, then an ownership invariant |
| L4 | Did the filesystem's own books balance? | superblock free counters vs a bit-by-bit bitmap walk |
| L5 | Was the crash state legal? | power-cut injection classified against Hydra/SymC3's four-case matrix |

L2 is what makes this more than a crash hunt: a kernel that returns success
where Linux returns `EPERM` is caught even though nothing crashes and coverage
is identical.

**Why two of the five do not trust the model.** L2 predicts errnos, so it
inherits whatever the hand-copied rules get wrong — one wrong capability rule
produced fourteen false signatures per run. The write-side and read-side
privilege-escalation checks are therefore built on byte facts instead: content
compared fixture-vs-post (host-side md5 the guest itself printed), ownership
parsed from the image, and an euid timeline that is arithmetic on `setresuid`
calls and nothing else. A model errno defect cannot contaminate them.

```
priv-escalation  owner uid 1000, content changed c1bb4f81.. -> 3f17a71d..
                 (a write reached it at euid 1001, neither 0 nor 1000)
```

Findings are deduplicated on a stable key, so one bug is reported once no
matter which mutation reached it.

## The operator knowledge base

The generator's out-of-range havoc used to draw from five fixed literals and
two random numbers. That is not bad luck, it is arithmetic: out of the whole
64-bit space, the values worth trying are the ones sitting next to a boundary
somebody else wrote down — `FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE` will
essentially never come out of `randrange(0, 1 << 64)`.

`ci/operators.json` is a table of those values, each tied to the code that makes
it interesting. It is read once when a `Generator` is constructed, and after
that it costs one dict lookup per havoc. **With no knowledge base the generator
behaves exactly as it did before**, which is what makes the file safe to grow.

Measured over 4000 out-of-range draws for `fallocate`'s mode argument: without
it, the four modes worth testing account for 13% of draws (and that is `0`
falling out of the generic pool by luck). With it, 96% — while the generic pool
still keeps its share, because a knowledge base that could only emit its own
values would make the run narrower than the one it replaced.

```sh
# what a Rust function is made of, as a digest
python tools/operators.py extract /home/ubuntu/asterinas/kernel/core/src/syscall/fallocate.rs

# a skeleton entry, anchored and pre-filled, waiting for a value and a reason
python tools/operators.py draft <file> --symbol try_from \
    --syscall fallocate --arg 1

# does every anchor still mean what it said it meant?
python tools/operators.py validate

# a diff, turned into the operators worth running now
python tools/operators.py plan --changed kernel/core/src/syscall/fallocate.rs
```

Anchors are `{file, symbol, sha256}` — a symbol name and the hash of *that
function's body*, never a line number. Upstream moved `parse_gpt` down a few
lines without fixing any of its three bugs, which turned a line-keyed baseline
into four phantom fixes and four phantom regressions on the same kernel.
`validate` reports that as `edited` (the entry needs re-reading), `moved` (the
symbol changed file), `ambiguous` (the name was never specific enough) or
`gone`; the last three fail CI. The same check covers `ci/domain-map.json`,
whose patterns had rotted into 29 rules that could not match a real file.

`l0.yml` runs the tree-bound half on the fuzzing host, and the rest on a stock
runner.

## Building a seed image

`tools/mkseed2.sh` builds an 8 MB ext2 image tuned for mutation rather than for
realism — 8 block groups, 116 inodes at 83% block occupancy, a full permission
ladder (0000 through 0755 plus setuid and setgid), a sticky directory, a
root-only subtree, a 5-name hardlink set, real xattrs, a FIFO, a socket, and
seven symlinks covering resolving, dangling, self-looping and long targets.

That last property is the one that matters. A realistic-but-sparse image sends
almost every random bit flip into free space or file data. This one was measured:
the same 35-syscall program reaches **2152 edges against this seed versus 1755
against a conventional 12-inode image**, and the guest's errno distribution goes
from "almost all `ENODATA`" to a spread across `ENOENT`, `OK`, `EINVAL`,
`EEXIST`, `EOPNOTSUPP`, `EISDIR`.

Inspect any image with:

```sh
python tools/seedan.py seed_ext2_v2.img
```

**Check the image against its intent, not against its build log.** The four
`debugfs` passes each report success on their own and `e2fsck` reports the
filesystem clean, and the image can still come out with modes nothing asked for.
That happened: the deployed image carried `/d1` and `/d1/a_ro` at mode 0 instead
of 0755 and 0444, and `/d1/a_rw` at 0666 instead of 0644. Every permission
comparison made against it was quietly distorted, and nothing noticed, because a
wrong mode prints exactly like a right one. `tools/verify_seed.py` reads the
finished image back through `debugfs` and compares 51 paths — modes, types,
ownership, all seven symlink targets, and the hardlink set's link count —
against the table `mkseed2.sh` declares:

```sh
python3 tools/verify_seed.py /path/to/seed.img   # exits 1 on any mismatch
```

It is called at the end of every build by `mkseed2.sh`, so the failure lands on
the build that caused it rather than on some later run.

## Running it

```sh
cd engine && cargo build --release
./target/release/asterafl \
  -seeds /path/to/corpus -table /path/to/syscalls.txt \
  -oracle /path/to/oracle_bridge.py -out /path/to/out -n 400
```

The oracle package runs standalone and can drive both dimensions without the
Rust engine at all:

```sh
python -m oracle.main --help
```

See `engine/README.md` for the full invocation, the throughput ceiling, and how
to reproduce a finding.

## The toolchain that keeps the claims honest

**`tools/verify_seed.py`** — the seed image is checked against the table its
builder declares (51 paths: modes, types, ownership, symlink targets, hardlink
counts), never against its build log. All four `debugfs` passes report success
and `e2fsck` reports clean, and the image can still ship with modes nothing
asked for — that happened, and it quietly distorted every permission comparison
made against it, because a wrong mode prints exactly like a right one.

**`tools/cmin.py`** — distill the corpus by set cover. On real data: 12 seeds →
9 kept, `features_lost == 0` (7388 features, none dropped). `--apply` carries
every sidecar file, because a queue entry without its image is not reproducible.

**`tools/diff_router.py`** — a kernel diff becomes a mutation budget: per-file
line ranges → domains (`ci/domain-map.json`) → reachable syscalls
(`ci/reach.json`) → image-vs-program weights. A file no syscall reaches pushes
the weight to the image dimension.

**`tools/canary.py`** — replay the 33 frozen cases and judge new entries against
the committed baseline. The nightly and weekly workflows (`l2-nightly.yml`,
`l3-weekly.yml`) chain it with the engine, cmin, and `tools/draft_issues.py`,
which writes one Markdown draft per new signature — drafts only; opening an
issue stays a human decision.

**`tools/priv_acceptance.py`**, **`tools/privread_acceptance.py`**, and
**`tools/crashcheck.sh`** (with `tools/checkboot.sh` for the guest-recovery
half) — the acceptance harnesses behind the privilege and crash-consistency
layers. Each runs real boots and prints its own verdict.

## Where the code lives

| Path | What it is |
|---|---|
| `oracle/model.py` | the Linux-semantics model: symbolic tree, descriptor table, uid/capability state, 96 syscall handlers, and the sync-boundary persistence layer
| `oracle/oracle.py` | `check()` and its per-layer helpers |
| `oracle/crashcase.py` | SymC3's four-case classifier (pure function, no I/O) |
| `oracle/sysexec.c` | the guest executor: raw syscalls, the batch TOC, per-op md5 digests |
| `engine/src/` | the Rust engine: mutators, corpus, executor, oracle bridge |
| `tests/` | 358 tests: model semantics, operator distributions, checker gates, the crash matrix, both privilege invariants

## Note on configuration

`oracle/config.py` and `engine/src/main.rs` both default to absolute paths for
the machine this was developed on (`/home/ubuntu/...`). Every path can be
overridden by flag or by `ASTERFUZZ_WORKDIR`; expect to adjust them on a
different box.

## Contributing

The contribution path is the canary: a claim becomes a case, a case becomes
part of the frozen set, and `tools/canary.py` replays it on every run. Bring
the evidence (a console, a Linux differential, or a reproduction program), not
just the claim — that is the rule every existing entry had to meet.

## License

[MIT](LICENSE)
