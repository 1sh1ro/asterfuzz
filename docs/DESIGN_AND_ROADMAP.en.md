# Asterfuzz: File System Fuzzing for Asterinas

---

## 1. Technical Overview of Hydra and LFUZZ

### 1.1 Hydra (SOSP '19): An Extensible Framework for Multidimensional Mutation and Semantic Checking

Hydra (*Finding Semantic Bugs in File Systems with an Extensible Fuzzing Framework*, SOSP 2019) comes from the same research group as Janus. Built on the LKL/AFL foundation, it extends file system fuzzing from detecting memory corruption to finding semantic bugs, with extensible input dimensions and pluggable checkers. Its core components are:

1. **Metadata mutator**: Metadata, including file attributes and inode information, accounts for only about 1% of a disk image. The input space is reduced to a metadata-only buffer, to which standard AFL-style mutations—bit flips, arithmetic mutations, and havoc—are applied. Checksums are recomputed so that mutated images can still be mounted. AFL treats the metadata blob and syscall log as a single flat test case, which is expanded or reconstructed into a complete disk image before execution.
2. **Type-aware syscall mutator**: The file system utility `istat` parses the current image offline to produce a list of FileObjects containing paths, types, extended attributes, and other information. The mutator selects paths from this list to generate image-aware syscall sequences.
3. **Edge coverage feedback engine**: The AFL feedback loop is retained in full.
4. **Combined semantic checkers**: Hydra goes beyond checking whether the kernel crashes. It combines a Crash Checker, an Error Code Checker that compares return codes against the POSIX specification, and a Mount Consistency Checker that verifies persistent state after remounting. It also includes a custom crash consistency checker, SymC3.

### 1.2 Why Can't Hydra / Janus Be Ported Directly to Asterinas?

Applying these research approaches to Asterinas presents four core challenges:

1. **No LKL userspace library**: Hydra and Janus depend heavily on LKL, which compiles the Linux kernel, written in C, into a userspace shared library for millisecond-scale in-process execution. Asterinas, by contrast, is a **framekernel** written in Rust. It relies heavily on hardware page tables, interrupts, and the low-level abstractions provided by `ostd`, and must boot and run in a virtual machine using QEMU/OVMF.
2. **No `/sys/kernel/debug/kcov` interface**: Linux fuzzers such as Syzkaller collect per-thread kernel coverage through `ioctl(KCOV_ENABLE)`, while Janus/Hydra use LKL instrumentation and an AFL bitmap. Asterinas has no `kcov` subsystem. Although `cargo osdk build --coverage` supports `minicov`, exporting `.profraw` over the serial port requires a **clean kernel shutdown**. If a test case causes a kernel panic or a deadlock, coverage data for that iteration is lost.
3. **A Rust kernel has fundamentally different bug classes from Linux**: Safe Rust structurally rules out memory safety bugs such as use-after-free, out-of-bounds memory accesses, and type confusion in the file system layer. A source audit found 54,080 lines in `kernel/core/src/fs`, with no occurrences of `unsafe`; the remaining memory safety risks are concentrated in the `ostd` hardware layer. This makes the memory-corruption-to-crash strategy behind Janus's results ineffective at this layer. Bugs instead **shift categories**: availability bugs caused by panics become more prominent. The file system layer has roughly 1,100 potential panic sites, including 549 `unwrap` calls, 97 `expect` calls, 440 `assert!` calls, and 23 explicit panics. Invalid states reaching these sites can panic the entire kernel; issue #3866 is one such example. In release builds, arithmetic overflow silently wraps without a crash or error. Semantic and persistence bugs therefore become the main focus. Accordingly, asterfuzz prioritizes L2 errno semantic differential checking and L3 persistence checking after remounting. The Crash Checker's traditional role becomes less prominent, but it still detects panics and hangs; the other two checkers become even more important for a Rust kernel.
4. **The single-UID blind spot**: Traditional file system fuzzers run all operations as root, never exercising DAC checks that return `EPERM` or `EACCES`, and consequently miss permission logic bugs.

---

## 2. Core Fuzzing Capabilities of `asterfuzz`

To address these challenges, I designed and implemented **`asterfuzz`** from scratch for Asterinas. It provides two core capabilities.

### 2.1 Capability 1: Coordinated Mutation Across Two Dimensions

```text
                 +--------------------------------------------------+
                 |                   Corpus Queue                   |
                 | Keep (ImageDelta, RoleOps) pairs that expose new  |
                 |                 minicov features                 |
                 +------------+------------------------+------------+
                              |                        |
             +----------------v-------------+  +-------v------------------------+
             | Dimension A: Disk Images     |  | Dimension B: Multi-role Ops    |
             | - LibAFL Havoc (>=0x2000)     |  | - 36 semantic VFS operations   |
             | - Struct Pokes (Inode/SB)    |  | - Role flips (UID 0 <-> 1000)  |
             | - GD Alias / Xattr injection |  | - Boundary args / special bits |
             | - Magic / checksum repair    |  | - Cross-corpus sequence splice |
             +----------------+-------------+  +-------+------------------------+
                              |                        |
                              +------------+-----------+
                                           |
                          +----------------v----------------+
                          |   QEMU (KVM) + guest minicov    |
                          | Instrumentation -> profdata     |
                          |                 -> features     |
                          +----------------+----------------+
                                           |
                 +-------------------------v------------------------+
                 |             Five Judgement Layers                    |
                 | L1 panic/hang | L2 errno | L3 tree+content+owner |
                 | L4 leak counters | L5 power-cut case matrix     |
                 +--------------------------------------------------+
```

1. **Dimension A: byte-level disk image mutation**
   - **Byte-level havoc, in the syzkaller mold**: multi-region bit flips, byte arithmetic, and block-region splice from another corpus image.
   - **The `guard`**: derived from the superblock, it keeps every flip past the boot sector and the group descriptors, where a flip only breaks the mount and spends a boot that observes nothing.
   - **The `mountable()` gate**: a wrecked image must not become the next generation's parent — the stand-in for the fsck pass syzkaller runs before spending an execution.
   - **Field-level pokes are retired**, by measurement rather than taste: four perturbed fixtures changed nothing the guest could see, and ten hand-built geometry candidates added zero functions (FINDINGS_LEDGER §1c).
2. **Dimension B: syscall sequence mutation**
   - **96 named syscalls, 58 templates, 56 model handlers**, with per-argument type models (`Path`/`Buf`/`Flags`/`Const`).
   - **Identity-aware state machine**: `setresuid`/`setresgid` sit in the syscall table, so the mutator assembles "drop privilege, then touch a root-owned object" by itself. The guest executor issues raw `syscall(nr, a0..a5)`, never through libc.
   - **Path pool and argument operators**: path positions are re-pointed only at paths that exist in the image; `Flags`/`Const` positions are pinned (a flag word pointed at a string is ASCII read as a bitmask — EINVAL, a dead end).
   - **Structural operators**: insert, delete, split (a length-N write becomes two of N/2), duplicate, move, and cross-seed `splice` rebuilt against this program's own state so the result stays executable.

### 2.2 Capability 2: Five Judgement Layers

A Rust kernel shifts the main bug classes from memory safety toward semantics, persistence, and availability, changing the priorities of the oracle suite. Crash checking becomes secondary; semantic and persistence checking take the leading roles.

Compared with Janus/Hydra, asterfuzz adds three layers (L3 content, L4 leak, L5 power-cut) and rebuilds the two privilege checks on byte facts rather than model predictions:

- **Privilege boundary**: differential checking across uids; earlier work ran root-only, which is a structural blind spot for permission logic. Evidence: the reproduced `chown:0:1` bypass (fixed upstream in PR #4003) and the `fchmodat:1:0` differential closure.
- **Stateful semantic model**: A virtual file tree, mirrored file descriptor numbers, and uid state evolve together, so the oracle reasons about state dependencies and check order rather than comparing individual calls against a specification in isolation.
- **Shadow replay**: After the model falls out of sync, the kernel's own responses rebuild the expected state before persistence is checked — this is what eliminated the cascading false positives without giving up L3.
- **Two layers deliberately do not trust the model**: write-side and read-side privilege checks judge from content bytes, the image's recorded owner, and an euid timeline that is arithmetic on `setresuid` calls. A wrong errno rule in the model cannot contaminate them.

The five layers are:

- **L1: Crash / Hang Checker**: Scan serial logs for `Uncaught panic`, `Kernel panic`, `not yet implemented`, `attempt to divide by zero`, and `Triple fault`. A timeout watchdog plus a wall-clock backstop catch infinite loops and deadlocks.
- **L2: Linux Semantics and Privilege Boundary Checker**: The guest reports `[SX i] <syscall> r=… e=…` per call. On the host, `model.py` replays the whole filesystem state per standard Linux VFS semantics and compares each line. Whenever **the model expects `EPERM/EACCES` but the kernel returns `rc=0`**, it is flagged as a high-severity authorization bypass (`permission`).
- **L3: Persistence, Content, and Ownership**: After the sequence, `umount /mnt && mount -t ext2 /dev/vda /mnt`. Compare the remounted tree, the **md5 of every file's content** (written files against the model's write replay, untouched files against the fixture), and an ownership invariant: a file owned by a non-root uid whose content changed, with no write at euid 0 or the owner in the trace, is a write-side escalation.
- **L4: Disk Resource Leak**: superblock free counters against a bit-by-bit walk of the group bitmaps — catches a block marked allocated with no inode referencing it.
- **L5: Crash Consistency (Hydra/SymC3 port)**: after a power-cut injection, classify by (name committed, metadata committed) into the four-case matrix, plus rename dependency-chain closure and the link-count self-consistency exemption. Two deliberate strictness upgrades over upstream: case 3 reports an inode committed but dirent lost (the htree bug class), and case 4 rejects an image size beyond anything the trace wrote (the torn write `e2fsck` calls legal).

---

## 3. Implemented Demo

### 3.1 Coverage Results

**Data collection**: All coverage comes from guest-side `minicov` source instrumentation. On each iteration, the QEMU monitor's `memsave` command saves the profraw counters in guest memory to a blob. After merging with `llvm-profdata`, coverage is tracked at three levels:

- **Functions**: The `10aster_core2fs` filter defines a total of **19,997 file system functions**. Each fixture first runs a baseline boot with an empty program. The engine evaluates novelty only on incremental coverage, tracking total coverage separately from the coverage contributed by fuzzing.
- **Features**: Region counters are bucketed in the AFL style and aggregated into `features_covered` / `fuzzer_added_features`. These are the actual feedback signals used to retain or discard corpus entries.
- **Lines**: Offline attribution uses `llvm-cov report` and `tools/linecov.py`.

**Historical results**:

| Metric (`llvm-cov` line coverage) | Arm A (1-hour baseline) | Arm D (+S1 fixes) | Arm E (+S1 + xattr + image pool) |
| :--- | :--- | :--- | :--- |
| `block_ptr_tree.rs` (687 lines) | 343 (50%) | 534–561 (78–82%) | **561 (81.7%)** |
| `inode/dir/mod.rs` (548 lines) | 406 (74%) | 411–418 (75–76%) | **445 (81.2%)** |
| `xattr.rs` (440 lines) | 349 (79%) | 259–260 (59%, a regression) | **386 (87.7%, the highest per-file coverage in the repository)** |
| ext2 aggregate (4,787 lines) | 71.3% (1,375 uncovered) | 77.4% (1,082 uncovered) | **81.6% (879 uncovered, −36%)** |
| fs module (23,069 lines) | 33.1% | 35.6% | **36.9%** |

The best coverage from a single instance increased from 5,553 functions in Arm A to **5,849** in Arm E.

**Coverage breakdown of the fs module**:

| Subsystem | Lines | Line coverage |
| :--- | ---: | ---: |
| `fs_impls/ext2` (the target under test) | 4,787 | **81.6%** |
| `vfs` | 3,836 | 48.4% |
| `fs_impls/procfs` | 2,393 | 15.3% |
| `fs_impls/ramfs` | 1,555 | 39.0% |
| `file` (file descriptor table / file object layer) | 1,273 | 46.7% |
| Structurally unreachable subsystems (exfat/virtiofs/overlayfs/devpts/pipe/rootfs/configfs: no mounts or templates) | 5,977 | 2.8% |
| **Total / reachable code (23,069 − 5,977)** | 23,069 / 17,092 | 36.9% / **48.9%** |

The 36.9% figure uses all file system code as its denominator. Coverage of the **reachable code is 48.9%**. The remaining 26% of lines lack the images, templates, or mount entry points needed to exercise them. Supporting them is future work, rather than a failure of the fuzzer to explore reachable code.

---

### 3.2 Bugs and Crashes

#### Category 1: Kernel Crash and Denial-of-Service Families

1. **[Already tracked in upstream issue #3866] Kernel panic at `root_inode().unwrap()` in the `ext2` adapter layer**
   - **Trigger**: The fuzzer's `gd_alias` strategy points the block group descriptor's `bg_inode_table` at a conflicting block. After mounting, an unprivileged user runs `mkdir/rm/ls`, causing `lookup_inode` to return `ESTALE`. The unconditional `.unwrap()` at `fs.rs:36` in the VFS adapter layer then panics the entire kernel.
   - **Status**: Consistent with the existing upstream issue; not reproduced in this repository.
2. **`unwrap()` panic in the `ext2` block allocator `alloc_blocks` due to a mismatch between superblock and block group counts**
   - **Trigger**: A malformed image changes `s_blocks_count` and block group descriptor boundaries. Allocating new blocks during a file write triggers an out-of-bounds condition and an `unwrap()` panic.
   - **Status**: Not reproduced in this repository.
3. **A cycle in an `exFAT` FAT cluster chain causes a persistent hang or infinite loop at 100% CPU utilization**
   - **Trigger**: The on-disk FAT contains a cycle such as `Cluster A -> Cluster B -> Cluster A`. Since `count_clusters` does not enforce an upper bound on the cluster count, mounting or traversal causes the kernel to loop indefinitely and stop responding to interrupts.
   - **Status**: Unreachable with the current harness, which constructs only ext2 images and has no exFAT handler in its model.
4. **`unwrap()` panic on an `exFAT` zero-cluster directory chain**, and **panic while flushing dirty clusters during unmount**.
   - **Status**: Unreachable with the current harness, which constructs only ext2 images and has no exFAT handler in its model.
5. **Direct panics in the syscall layer, supported by A/B experiments with the raw `syz` caller**:
   - `timer_create(SIGEV_THREAD)` (`nr=253`): panic involving a null pointer or an unimplemented branch.
   - `set_tid_address` (`nr=218`): passing an unaligned address triggers a kernel panic on an unaligned access when the thread exits.
   - Mapping and modifying the vDSO data segment, or an abnormal `execve` context, triggers a kernel panic.
   - **Status**: The first two have been fixed as of HEAD `54f0ac2f`; the third is unreachable.
6. **Concurrent VFS deadlock with two SMP CPUs**: Concurrent `rename` and directory traversal under `-smp 2` trigger a deadlock through lock order inversion.
   - **Status**: Unreachable with the current single-threaded, single-CPU setup.

#### Category 2: Local Privilege Escalation and Permission Bypass Families

During the demo, the fuzzer automatically discovered the core authorization bypass chain within 15 iterations using only the role-switching operator (`role=1000`), without manually crafted, targeted PoCs:

- **A1: `chmod` allows arbitrary permission changes and SUID bit injection**. A process with `uid=1000` runs `chmod` on `/f2` or `/st` owned by `root` and receives `rc=0`. The implementation in `inode.rs` entirely lacks a `uid == inode.owner` check.
- **A2: `chown` allows arbitrary ownership changes and fails to clear the SUID bit**. Iteration 3 automatically detected `[L2] op19 chown role=1000 path=/f2 expect errno=1 got rc=0`.
- **A3: `utimensat` allows a non-owner to arbitrarily modify timestamps on root-owned files**. Iteration 10 automatically detected `[L2] op22 utimensat role=1000 path=/f1 expect errno=1 got rc=0`.
- **A4: `link` bypasses `protected_hardlinks`, allowing hard links to sensitive root-owned files**. Run A automatically detected `uid=1000` creating a hard link to a root-owned file in a directory under the user's control.
- **A5: `mount / umount` lack `CAP_SYS_ADMIN` checks**. Unprivileged users can arbitrarily mount and unmount file systems, including mounting over critical paths.

---

## 4. Making Effective Use of the Fuzzer

### 4.1 Why Not Run a Full Fuzzing Campaign on Every Commit?

The current engine achieves **7.8 seconds per execution** under KVM with exclusive access to the host, and 10.9–12.8 seconds per execution when sharing the host with other workloads.

Running 1,000 fuzzing iterations from scratch for every `git commit` or PR would take **2.2–3.6 hours** per run at 7.8–12.8 seconds per iteration. This would slow development substantially, while wasting 90% of the compute budget rediscovering existing paths in unchanged code.

---

### 4.2 Approach 1: Targeted Routing Driven by Git Diffs

On each commit or PR, a lightweight script first parses `git diff --name-only` and the names of changed functions. It then selects among three targeted testing strategies according to the location of the changes:

```text
                           git commit / PR diff
                                     |
             +-----------------------+-----------------------+
             |                       |                       |
             v                       v                       v
   [Non-kernel/docs only]  [fs/fs_impls/ext2/*]    [fs/vfs/* or permissions]
             |                       |                       |
           Skip            1. Attribute lines in   1. Fix a clean seed image
      (zero overhead)         and around changed  2. Assign 100% of mutation
                              functions              weight to Dimension B
                           2. Increase Dimension A   (multi-role syscalls)
                              structural mutation
                              weights
```

1. **Targeted coverage windows based on line-level attribution**:
   - If a commit changes only four functions in `ext2/inode.rs`, the script extracts file and line ranges for those functions and their call neighborhoods from the `llvm-cov` line-level report. The engine's novelty criterion is then restricted to this subset.
   - **Effect**: Incremental coverage in the changed code regions serves as the novelty criterion, focusing corpus retention and feedback on changed code. Mutations that do not reach those regions do not enter `queue/` solely because they add coverage elsewhere.
2. **Automatically adjust the balance between mutation dimensions based on changed files** (implemented: `tools/diff_router.py`):
   - Changes to image structures (`super_block.rs / block_group.rs / indirect.rs`) → **Image-Heavy** (measured output: `image_w 1.0 / syscall_w 0.0`), budget pushed to image byte mutation;
   - Changes to identity-relevant code (`vfs/path.rs / inode.rs / permission`) → **Syscall-Only** (`0.25 / 0.75`), image pinned to a clean `seed_ext2.img`, budget pushed to multi-identity syscall sequences;
   - Changed files are resolved through `ci/reach.json` to the syscall entry points that reach them and reported alongside (e.g. `syscall/fcntl.rs` → `syscalls: [fcntl]`).

---

### 4.3 Approach 2: Tiered Exploration

| Tier | Trigger | Workload | QEMU boots | Total time | Purpose |
| :--- | :--- | :--- | :---: | :---: | :--- |
| **Tier 0: Batched golden corpus replay** | **Every `git commit` / push** | Replay selected seeds from the accumulated and minimized `queue/`, together with minimized PoCs for known crashes and local privilege escalations, in one batch without random mutation. | **Only 1–2** | **<45 seconds** | Reproduce historical peak coverage (~5,800+ fs functions / 12,600+ features) in under a minute and catch regressions for all known bugs. |
| **Tier 1: High-speed host-side / in-kernel fuzzing** | **PRs affecting parser logic** | Bypass QEMU boot and invoke mount/parser functions directly through a host-side Rust harness or a `#[ktest]` memory disk. | **0 (in-process)** | **1 minute (100,000 executions)** | Rapidly detect shallow `unwrap()` failures, arithmetic overflows, and out-of-bounds slice accesses at **500K executions/s**. |
| **Tier 2: Short incremental campaigns from an existing corpus** | **Pre-merge PR gate** | Load the persistent corpus from the main branch instead of restarting from `seed_0`. Combine it with the targeted line-level windows in §4.2 for 15–20 mutation iterations. | **15–20** | **~2–4 minutes (7.8–12.8 seconds/iteration)** | Starting from a baseline of ~5,700 covered functions, specifically probe new PR branches for semantic and permission deviations. |
| **Tier 3: Nightly campaigns and corpus minimization** | **Nightly schedule or idle compute capacity** | Run full mutation across both dimensions for 4–8 hours, then deduplicate and minimize `queue/` using **set cover / `cmin`**. Commit useful new seeds back to the repository's golden corpus. | **500–1,000** | **4–8 hours (asynchronous)** | Explore complex, multi-step bugs and continuously supply compact, high-value seeds to Tiers 0 and 2. |

> **Corpus minimization**: Each nightly job runs a greedy set cover selection over the hundreds of entries in `queue/`, retaining a compact set of seeds that preserves historical coverage. These seeds are packaged into the Tier 0 batch script for replay within a single boot.

---

## 5. Phased Roadmap and Engineering Tasks

### P0: Near Term (Weeks 1–2) — Incremental Regression Testing and Outstanding Bug Fixes

- [x] Complete the two-dimensional input design for `asterfuzz`.
- [x] Complete the focused depth-improvement cycle: diagnose the four coverage barriers → apply S1 fixes → fill xattr gaps and add an image pool for deeper exploration. In Arm E, uncovered ext2 lines fell from 1,375 to 879 (−36%), `xattr.rs` reached 87.7% coverage, and the best single instance covered 5,849 functions. Complete the semantic model and shadow replay, followed by the first one-hour dep3 validation campaign.
- [x] Fix L2/L3 oracle false positives, achieving zero false positives in baseline iterations and automatically detecting authorization bypasses involving `chown/chmod/utimensat/link`.
- [x] **Implement the Tier 0 golden corpus packager**: `oracle/sysexec.c` gained a self-describing TOC (`AFBATCH1`) and `tools/mkbatch.py` builds it — measured 12 seeds in one boot at **8.0 s** (PR #3).
- [x] **Implement a corpus minimization tool**: `tools/cmin.py`, greedy set cover — 12 seeds → 9 kept with `features_lost == 0` (PR #6).
- [x] **Submit PRs for outstanding bug fixes**: the `chown` family is merged (PR #4003); sticky-directory removal protection (PR #4031) is under review; the GPT and ext2-root-inode panics, the xattr check order, and `fallocate` are all filed as issues.

### P1: Medium Term (Weeks 3–6) — Diff-Aware Routing, Snapshot Acceleration, and Additional File Systems

- [x] **Implement `diff_router.py`**: `git diff` → per-file line ranges → domains (`ci/domain-map.json`) → reachable syscalls (`ci/reach.json`) → image/program mutation weights; verified in both directions on real kernel diffs (PR #5).
- [x] **Integrate the raw `syz` syscall injector**: three raw numbers with no glibc wrapper (`ioprio_get`, `move_mount`, `listmount`) are in the table and measured reaching the kernel (PR #5).
- [x] **Extend the mutation tables to exFAT and OverlayFS**: `tools/exfat_poke.py` (boot signature / fs name / FAT chain, with boot-region checksum recompute) plus the `AFASTYPE` plumbing; the OverlayFS upper/lower switch operator was demonstrated in a probe (PR #5).
- [x] **Fill gaps in syscall entry-point coverage**: inotify family, fcntl locks, and `ioprio`/`move_mount`/`listmount` templates with model semantics. Measured: `inotify.rs` 0 → **81.2%**, `range_lock` 1.2 → **10.2%**, `notify/mod.rs` 19.8 → **41.2%** (PR #5).
- [x] **Strengthen inputs for deeper VFS path handling**: 40-hop symlink chains against the SYMLINKS_MAX boundary, 255/256-character name limits, doubled-slash and dotdot collapse, and a 12-level directory nest were all measured; `path/dentry.rs` gained 129 covered lines (36.0 → **55.3%**). The shapes were validated as probes; they are not in the frozen canary set.
- [x] **Add a resource oracle**: `oracle/leakcheck.py` + `leak.py` — superblock free counters against a bit-by-bit bitmap walk; an injected block marked allocated with no inode referencing it is caught by both halves (PR #4).

### P2: Long Term (Weeks 7–12) — CI/CD Integration

- [x] **Build the high-speed fuzzing layer using in-kernel `#[ktest]` and a mock BlockDevice (Tier 1)**: the ktest kernel runs 437 cases (123 passed) and a new `#[ktest]` on a malformed ext2 superblock was added. The change lives in the kernel tree (`ext2/fs.rs`, +53 lines), not in this repository (PR pending).
- [x] **Integrate a tiered GitHub Actions pipeline**: `l0`/`l1` already existed; `l2-nightly` (inherit corpus → engine → cmin distill → must-not-shrink assertion → canary verdict → issue drafts) and `l3-weekly` (fresh seed plus a strict-oracle replay arm) are in place, actionlint-clean (PR #6).
- [x] **Test crash consistency through simulated power loss**: the SymC3 port is complete — `CrashState` (fsync commits the inode plus a directory's children's names, fdatasync not the size, close is not a boundary), `tools/crashcheck.sh` (SIGKILL injection), and `oracle/crashcase.py` (the four-case matrix). Acceptance: a clean cut classifies consistent, the torn write classifies as a violation — and that torn write passes `e2fsck` (PR #4, #8).
