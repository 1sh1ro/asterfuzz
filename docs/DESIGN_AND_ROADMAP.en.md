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
                 |         Three Layers of Differential Checking    |
                 | L1: Panic/Hang | L2: Permissions | L3: Persistence |
                 +--------------------------------------------------+
```

1. **Dimension A: Structure-aware disk image mutation and havoc**
   - **Targeted semantic mutations through `struct_pokes`**: Mutate ext2/exFAT metadata, including `i_mode`, `i_size`, and `s_default_mount_opts`; introduce aliasing through the block group descriptor's `bg_inode_table`; and mutate the extended attribute field `h_refcount`.
   - **`havoc` mutations in a safe region**: Apply random bit flips, byte increments/decrements, and substitutions with special integer values at offsets `>= 0x2000`. This balances a high mount success rate (>60%) with malformed data blocks and directory entries.
2. **Dimension B: Role-tagged syscall sequences and raw `syz` syscall mutation**
   - **Role-aware state machine**: Each operation carries a role, `role ∈ {0 (root), 1000 (unprivileged)}`. The executor uses the statically linked `/bin/dropexec 1000:1000` to drop privileges at execution time for unprivileged operations.
   - **Path sampling with a high hit rate and Hydra-style argument mutation**: The sequence generator maintains a symbolic file tree. Operations such as `write/truncate/chmod/chown/unlink/utimensat/rmdir/rename/link` target **currently existing nodes with 80% probability**, while the remaining 20% probe negative cases. Supported mutations include deleting or modifying operations, swapping their order, cross-seed `splice` operations, and appending long-tail operations.
   - **Raw `syz` syscall extension**: Automatically extract 235 syscall numbers from `syscall/arch/x86.rs`, populate a 1 MB scratch memory pool with malformed structures, and invoke the kernel directly through `syscall(nr, a0..a5)`.

### 2.2 Capability 2: Three Layers of Differential Oracles

A Rust kernel shifts the main bug classes from memory safety toward semantics, persistence, and availability, changing the priorities of the oracle suite. Crash checking becomes secondary, while L1 retains Rust panic detection and a hang watchdog. Semantic and persistence checking take the leading roles.

Compared with Janus/Hydra, asterfuzz adds three oracle mechanisms:

- **Permission matrix**: Differential checking across UID 0 and UID 1000 addresses the permission logic blind spot of earlier root-only approaches. Evidence includes a reproduced `chown:0:1` authorization bypass and 2,966 permission findings.
- **Stateful semantic model**: A virtual file tree, mirrored file descriptor numbers, and role semantics evolve together, allowing the oracle to reason about state dependencies and the order of checks instead of comparing individual calls against a specification in isolation. This produced 53 retained L2 signatures.
- **Shadow replay**: After the model falls out of sync, the kernel's own responses are used to reconstruct the expected state before checking persistence. This eliminates cascading false positives while retaining L3 checks. Results include the elimination of all nine false-positive families and 165 persistence leads supported by shadow replay.

The three checking layers are:

- **L1: Crash / Hang Checker**: Scan serial logs for `Uncaught panic`, `Kernel panic`, `not yet implemented`, `attempt to divide by zero`, and `Triple fault`. A 150-second watchdog detects infinite loops and SMP deadlocks.
- **L2: Linux Semantics and Privilege Boundary Matrix Checker**: In the guest, each operation is immediately followed by `echo "[RC{i}]=$?"`. On the host, `model.py` evolves a virtual file tree according to standard Linux VFS semantics and compares each `[RC{i}]` with the expected result. Whenever **the model expects `EPERM/EACCES` but the kernel returns `rc=0`**, the result is immediately flagged as a high-severity authorization bypass (`matrix`).
- **L3: Persistence Integrity Checker After Remounting**: After the sequence finishes, execute `umount /mnt && mount -t ext2 /dev/vda /mnt && ls -laR /mnt`. Parse the actual on-disk directory tree after remounting and compare it with `model.final_tree` to detect unflushed cached state or data overwrites across files.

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
2. **Automatically adjust the balance between mutation dimensions based on changed files**:
   - Changes to `super_block.rs / block_group.rs / indirect.rs` → enable **Image-Heavy mode**: 80% image `struct_pokes`, with a fixed lightweight script that mounts the image and performs reads and writes.
   - Changes to `vfs/path.rs / inode.rs / permission` → enable **Syscall-Only mode**: keep the image fixed as a clean `seed_ext2.img` and spend the entire mutation budget on multi-role syscall sequences, avoiding image-copying overhead and failed mounts.
   - Changes to non-file subsystems under `syscall/` → switch automatically to **raw `syz` syscall mode**, mutating the argument pool only for the affected `syscall_nr` values.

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
- [ ] **Implement the Tier 0 golden corpus packager**: Combine selected seeds from the minimized `queue/` into a batch regression script that runs within a single QEMU boot, reducing full-corpus coverage regression testing to under one minute.
- [ ] **Implement a corpus minimization tool**: Record the function and feature sets covered by each seed in `queue/`, then automatically remove redundant seeds using greedy set cover.
- [ ] **Submit PRs for outstanding bug fixes**: Prioritize the identified missing VFS permission checks and `ext2/exFAT` panic fixes.

### P1: Medium Term (Weeks 3–6) — Diff-Aware Routing, Snapshot Acceleration, and Additional File Systems

- [ ] **Implement `diff_router.py`**: Automatically parse changed symbols from `git diff`, generate targeted coverage windows using line-level attribution (§4.2), and adjust the mutation weights for Dimensions A and B.
- [ ] **Integrate the raw `syz` syscall injector into the syscall program layer**: Add a `syz_raw` operation type so that raw syscalls can be injected alongside mutated VFS operations, providing unified coverage of kernel entry points below glibc's interception layer.
- [ ] **Extend the two-dimensional mutation tables to exFAT and OverlayFS**: Add structured exFAT BootSector/FAT-chain operators and operators for switching between OverlayFS upper and lower layers in `asterfuzz/fuzzer.py`.
- [ ] **Fill gaps in syscall entry-point coverage**: Add templates and model semantics using the same approach as the focused depth-improvement effort. The `fs/vfs/` layer has 3,836 lines with only 48.4% coverage. In particular, **`inotify.rs` has 331 lines at 0% coverage** because there are no `inotify_init/add_watch` templates; **`range_lock` has 311 lines at 3.8%**; and **`notify/mod.rs` has 138 lines**. Together, roughly 780 lines lie in code regions with insufficient test entry points and very low coverage, making them priorities for additional templates and model semantics.
- [ ] **Strengthen inputs for deeper VFS path handling**: There are still 239 uncovered lines in `path/mod.rs`, 177 in `path/resolver.rs`, 195 in `path/dentry.rs`, and 151 in `fs_apis/inode.rs`. These require more challenging input shapes: symlink chains reaching the 40-hop limit, excessively long path components, resolution across mount points, and dentry revalidation paths.
- [ ] **Add a resource oracle**: RAII eliminates mechanical memory leaks, but logical leaks on error paths—where blocks or inodes are allocated without being released—remain unaccounted for. After remounting, read the image superblock's free-block and free-inode counts and compare them with the model.

### P2: Long Term (Weeks 7–12) — CI/CD Integration

- [ ] **Build the high-speed fuzzing layer using in-kernel `#[ktest]` and a mock BlockDevice (Tier 1)**: Enable sub-millisecond file system parser fuzzing without booting QEMU.
- [ ] **Integrate a tiered GitHub Actions pipeline**: Implement commit-level Tier 0 corpus replay in under one minute, PR-level Tier 2 short campaigns from an existing corpus with diff-based targeting, and scheduled Tier 3 nightly campaigns with automatic corpus minimization and check-in.
- [ ] **Test crash consistency through simulated power loss**: The current harness follows `sync → umount → remount` and never simulates power failure. Since ext2 has no journal, power-loss consistency is a separate bug class; Hydra's SymC3 specifically targets this class. Supporting it requires write sequences and image snapshots that simulate power cuts. This is the largest engineering effort and is therefore scheduled for P2.
