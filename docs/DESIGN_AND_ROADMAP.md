# Asterinas 文件系统模糊测试（Hydra / LFUZZ / asterfuzz）技术报告与演进规划

> **文档定位**：系统梳理 Hydra 与 LFUZZ（LibAFL/LKL 系文件系统模糊测试）的方法论演进，总结 `asterfuzz` 在星绽 OS（Asterinas）上的双维覆盖率引导架构、实测覆盖率曲线与 22 项漏洞成果，并给出**避免“每次 Commit 全量重跑 Fuzzer”的分层增量利用策略**与后续研发 Todo。

---

## 一、 Hydra 与 LFUZZ（LibAFL / LKL 系 Fuzzer）技术整理

### 1.1 Hydra（SOSP'19）：文件系统三维解耦模糊测试范式
Hydra（*Finding Semantic Bugs in File Systems with an Extensible Fuzzing Framework*, SOSP 2019）奠定了现代文件系统模糊测试的标准范式。它指出：文件系统同时受**磁盘持久化元数据（On-Disk Image）**与**运行时系统调用序列（Syscall Sequence）**双重状态支配，单维度的变异无法触达深层代码。

Hydra 的核心由三个解耦组件构成：
1. **结构感知元数据变异器（Metadata Mutator）**：不做盲目的全盘位翻转（否则 99% 镜像因超级块校验失败在 `mount` 阶段即被拒绝），而是解析文件系统布局（Superblock、Group Descriptor、Inode Table、Dirent），定向注入边界畸形值，并通过 **Repair 层**重算魔数与校验和，确保变异镜像能“活过 `mount`”。
2. **符号树状态机序列器（Operation Sequencer）**：在内存中维护一棵轻量级虚拟文件树（跟踪当前存在的文件、目录、软硬链接及大小），据此生成高达 80%+ 命中存量路径的合法/边界 POSIX 操作序列（`open/write/truncate/rename/link/chmod/chown`）。
3. **联合语义检查器（Multi-Oracles）**：突破传统 Fuzzer“只看内核是否 Crash”的局限，联合运行 Crash Checker、Error Code Checker（对比返回码与 POSIX 规范）以及 Mount Consistency Checker（重挂载后校验持久化状态）。

### 1.2 LFUZZ / LibAFL + Janus：从黑盒走向“双维覆盖率引导”
尽管 Hydra 架构精妙，但在工程落地中存在明显短板，促成了以 **Janus (S&P'19)** 及基于 **LibAFL (USENIX Security'23)** 的新一代覆盖率引导文件系统模糊测试（下称 **LFUZZ / LibAFL 双维体系**）的演进：

| 对比维度 | Hydra (SOSP'19) | Janus (S&P'19) | LFUZZ / LibAFL 双维体系（含本项目 `asterfuzz`） |
| :--- | :--- | :--- | :--- |
| **反馈机制** | 纯黑盒结构变异（无覆盖率反馈） | 块覆盖率反馈（KCOV / LKL 插桩） | **minicov 特征级覆盖率引导（函数入口计数 + 区域计数器，AFL 分桶；2026-10 起弃用边位图口径）** |
| **变异引擎** | 手写 Go 变异脚本 | 自定义 C 变异器 + Syscall 描述 | **LibAFL 标准算子库（`HavocScheduledMutator` + `Splice`）+ 结构化字典** |
| **输入空间** | 侧重元数据变异 + 固定模板序列 | 镜像块级增量快照 + Syscall 协同变异 | **双维联合变异：Dimension A（镜像结构+Havoc）× Dimension B（多角色 Syscall + 裸调用 `syz`）** |
| **权限维度** | 单一 `root (uid=0)` 视角 | 单一 `root (uid=0)` 视角 | **多角色切换状态机（`uid=0` vs `uid=1000`），可自动发现 LPE 越权漏洞** |
| **执行底座** | Linux Kernel Library (LKL) | Linux Kernel Library (LKL) | **QEMU/OVMF 真实裸机内核（KVM）+ guest 端 minicov 源级插桩**（TCG 插件已移除，见 §2.2） |

### 1.3 为什么不能把 Hydra / Janus 直接搬到星绽 OS（Asterinas）？
在将上述学术工作迁移到星绽 OS 时，面临四个核心工程壁垒：
1. **无 LKL 用户态库**：Hydra 和 Janus 强依赖 LKL（将 Linux C 内核编译为用户态动态库以实现毫秒级进程内调用）。而 Asterinas 是用 Rust 编写的 **Framekernel（帧内核）**，强依赖硬件页表、中断与 `ostd` 底层抽象，只能在真实虚拟机（QEMU/OVMF）中引导运行。
2. **无 `/sys/kernel/debug/kcov` 接口**：Linux Fuzzer（如 Syzkaller/Janus）通过 `ioctl(KCOV_ENABLE)` 采集单线程内核覆盖率；Asterinas 没有 `kcov` 子系统。虽然 `cargo osdk build --coverage` 支持 `minicov`，但 `minicov` 必须在内核**正常关机**时才能通过串口导出 `.profraw`——一旦测试用例触发内核 Panic 或死锁挂起，当轮覆盖率数据即刻丢失。
3. **单 UID 盲区漏掉全部权限漏洞**：传统 FS Fuzzer 默认以 `root` 身份挂载并执行全部系统调用，永远不会触发 DAC 权限检查（`EPERM` / `EACCES`），无法发现新内核在 VFS 权限校验上的缺失。
4. **C 库包装层（glibc/musl）拦截畸形参数**：诸如 `timer_create(SIGEV_THREAD)`、`set_tid_address` 等系统调用若通过标准 C 库调用，畸形参数会在用户态被拦截或改写，无法直达内核分发入口。

**代码层面的核对**（2026-10-12，`sslab-gatech/janus` master 的 `lkl/tools/lkl/combined.cpp`；Hydra 沿用同一 libOS 底座，README 自述 "libOS-based executor"）给上面第 1、2 条补上了可直接引用的事实：执行从 `lkl_start_kernel(&lkl_host_ops, ...)` 开始——内核作为用户态库进程启动，不存在虚拟机；镜像经 `userfaultfd` 从 AFL 共享内存按页喂入，每个测试用例是 forkserver 的一次进程 fork；覆盖计数有显式窗口，`__afl_in_trace = 1` 在 boot 完成后才置位、`lkl_umount_dev` 之后归零，**内核启动全程不进入覆盖率**。这也解释了 asterfuzz 与它们的曲线不能比高度的原因：它们的窗口从 `mount` 起，我们的窗口从 OVMF 起；boot+harness 段只能靠空程序基线事后扣除（`fuzzer_added` 口径），或等快照执行器把计数器随 `loadvm` 一并回滚（`docs/SNAPSHOT_EXECUTOR.md` §六）。

---

## 二、 `asterfuzz` 模糊测试核心能力说明

针对上述痛点，我们为星绽 OS 从零设计并实现了 **`asterfuzz`（结合 `hydra-asterinas` 与 `syz` 裸调用器）**，具备以下三大核心能力：

### 2.1 能力一：双维协同变异能力（2D Input Mutation）
```text
                  ┌──────────────────────────────────────────────┐
                  │           语料库队列 (Corpus Queue)           │
                  │ 保存触发新 minicov 特征的 (ImageDelta, RoleOps) │
                  └───────┬──────────────────────────────┬───────┘
                          │                              │
            ┌─────────────▼─────────────┐  ┌─────────────▼─────────────┐
            │   维度 A：磁盘镜像变异器    │  │  维度 B：多角色序列变异器  │
            │  • LibAFL Havoc (>=0x2000) │  │  • 36 种 VFS 语义操作      │
            │  • Struct Pokes (Inode/SB) │  │  • Role 翻转 (uid 0↔1000)  │
            │  • GD Alias / Xattr 注入   │  │  • 参数边界/Mode 特殊位变异│
            │  • Repair 魔数与校验修复    │  │  • Splice 跨语料序列拼接   │
            └─────────────┬─────────────┘  └─────────────┬─────────────┘
                          └──────────────┬───────────────┘
                                         ▼
                          ┌──────────────────────────────┐
                          │  QEMU (KVM) + guest minicov  │
                          │  插桩 → profdata → features  │
                          └──────────────┬───────────────┘
                                         ▼
                  ┌──────────────────────────────────────────────┐
                  │               三层差分检查器                  │
                  │  L1: Panic/Hang  │ L2: 权限矩阵 │ L3: 持久化 │
                  └──────────────────────────────────────────────┘
```

1. **维度 A（Disk Image 结构感知 + Havoc 变异）**：
   - **`struct_pokes` 语义注入**：定向变异 ext2/exFAT 的 `i_mode`（翻转文件类型与 SUID/SGID/Sticky 位）、`i_size`（注入 `0`、`0x7fffffff`、`0xffffffff` 等 32/64 位整数溢出边界）、`s_default_mount_opts`、块组描述符 `bg_inode_table` 别名化（`gd_alias`）以及 xattr `h_refcount`。
   - **安全区 `havoc` 位翻转**：在偏移 `>= 0x2000`（跳过超级块与块组描述符表自毁区）执行随机位翻转、字节加减与特殊整数替换，兼顾高挂载存活率（>60%）与数据块/目录项畸形度。
2. **维度 B（Role-Tagged Syscall 序列 + `syz` 裸调用变异）**：
   - **角色感知状态机**：每条操作绑定 `role ∈ {0 (root), 1000 (unprivileged)}`。执行器通过静态编译的 `/bin/dropexec 1000:1000` 实时降权执行非特权操作。
   - **高命中路径采样 + Hydra 参数变异**：序列器维护符号树，使 `write/truncate/chmod/chown/unlink/utimensat/rmdir/rename/link` 以 **80% 概率靶向命中当前已存在的节点**，20% 概率探测负向路径（`ENOENT`；代码常量 0.8，早期文档写 85% 不准确）；支持操作删改、乱序交换、跨种子 `splice` 拼接、末尾追加长尾操作。
   - **`syz` 裸系统调用扩展**：从 `syscall/arch/x86.rs` 自动提取 235 个系统调用号（`ci/kernel_syscalls.json` 实测 235 条），支持向 1MB Scratch 内存池填入畸形结构体并通过 `syscall(nr, a0..a5)` 裸调直击内核。

### 2.2 能力二：零侵入、防崩溃丢失的 QEMU TCG 边覆盖率引导（**已移除**）

> 该机制已从引擎删除：插件回调在 KVM 下从不触发（而现在只跑 KVM），且构建机上根本没有插件，
> 选中它只会打出 "running blind" 并报一条平坦的覆盖曲线。覆盖率现在只来自 guest 的 minicov
> 插桩；下面描述保留为历史。
为了解决 Asterinas 无 `kcov` 且 `minicov` 在 Panic 时丢失覆盖率的问题，我们实现了 **QEMU TCG 插件 `libcov_edge_nogate.so`**：
- **符号精准过滤**：从 Asterinas 内核 ELF 符号表中提取 596 个文件系统核心函数地址区间（`fs_ranges.txt`），过滤掉时钟中断、调度器与用户态 BusyBox 噪声。
- **AFL 风格边哈希**：在基本块翻译与执行回调中计算 `edge_id = (prev_block_idx ^ cur_block_idx) % 65536`。
- **`MAP_SHARED` 零拷贝实时落盘**：插件通过 `mmap(MAP_SHARED)` 直接更新宿主机 `/dev/shm/asterfuzz_cov`（512KB 位图：65536 条边 × 8 字节）。哪怕 Guest 内核瞬间触发 `unwrap()` Panic 或 Triple Fault，宿主机 Python 调度器也能在下一毫秒完整读出崩溃前最后一跳的新增边（`new_edges`）。

### 2.3 能力三：三层差分 Oracle（一次执行同时捕获 Crash、越权与静默数据损坏）

> **机制已演进（2026-10）**：本节描述早期 Python 调度器的形态。现行引擎里
> guest 以 `[SX i] name r= e=` ABI 逐 syscall 回传，L2 的预期由
> `oracle/model.py` 的语义 replay 给出（含 shadow replay：模型失同步后用
> 内核自身应答重建状态再比 L3，见 `docs/DEPTH_PLAN.md`）；三层结构不变。

- **L1（Crash / Hang 检查器）**：扫描串口日志中的 `Uncaught panic`、`Kernel panic`、`not yet implemented`、`attempt to divide by zero`、`Triple fault`，配合 150s 超时看门狗捕获死循环与 SMP 死锁。
- **L2（Linux 语义与特权边界矩阵检查器）**：Guest 中每条操作后紧跟 `echo "[RC{i}]=$?"`。宿主机端 `model.py` 按标准 Linux VFS 语义（含 Sticky bit 删除限制、`fs.protected_hardlinks=1`、非属主 `chmod/chown/utimensat` 必返 `EPERM`、只读文件打开限制）同步推演虚拟文件树，逐条比对 `[RC{i}]`。一旦发现 **“模型预期 `EPERM/EACCES`，但内核返回 `rc=0`”**，立即标记为高危越权（`matrix`）。
- **L3（Remount 持久化完整性检查器）**：序列执行完毕后，执行 `umount /mnt && mount -t ext2 /dev/vda /mnt && ls -laR /mnt`，解析重挂载后的真实磁盘目录树（文件存在性、模式位、字节大小）并与 `model.final_tree` 差分，捕获缓存未刷盘或跨文件数据覆写。

---

## 三、 Demo 实测展示：覆盖率增长曲线、语料演化与漏洞实证

> **口径说明（2026-10）**：本节的"边"与轮次耗时来自 **TCG 插件时代的
> Python 调度器**实测（该插件已移除，见 §2.2；`cov_curve.csv` 属那一代
> 工具链）。现行引擎的覆盖口径是 minicov 函数/特征/行级，实测数据见
> `docs/FINDINGS_LEDGER.md` §1b–1h 与 `docs/DEPTH_PLAN.md`。数字保留为历史。

### 3.1 覆盖率增长曲线与 `queue/` 语料演化（实机实跑）
在清理环境后，我们使用 `asterfuzz` 进行了两组完整的覆盖率引导测试：
- **运行 A (`--seed 42`, 18 轮)**：`ext2` 累计覆盖边从 **1,880** 阶梯式攀升至 **2,678 edges（净增 +798 条新边，增幅 +42.4%）**，自动筛选出 **11 个**高价值入队语料。
- **运行 B (`--seed 7`, 15 轮，零误报基线)**：累计覆盖边从 **2,045** 攀升至 **2,604 edges（净增 +559 条新边，增幅 +27.3%）**，同样收敛出 **11 个**入队语料，且初始种子轮实现 **0 误报（`matrix_div=0, integrity=0`）**。

#### ASCII 边覆盖率增长曲线（运行 B, `--seed 7`）
```text
ext2 累计边覆盖数 (cov_total)
2650 +                                                             *---* (2604, Q=11)
2600 +                                                     *---*
2550 +                                             *---* (2555, Q=9)
2500 +                                         * (2547, Q=8, +107 edges)
2450 +                     *---*---*---*---* (2440, Q=7)
2400 +                 * (2420, Q=4, +136 edges)
2350 +
2300 +             * (2284, Q=3, +235 edges, 自动触发 chown 越权!)
2250 +
2200 +
2150 +
2100 +
2050 + *---* (2049, Q=2)
2000 + (2045, Q=1, 基线 0 误报)
     +---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---> 轮次 (Round)
       1   2   3   4   5   6   7   8   9  10  11  12  13  14  15
```

#### 逐轮覆盖率与自动漏洞检出数据表（`asterfuzz/cov_curve.csv`）
| 轮次 | 新增边 (`new_edges`) | 累计边 (`cov_total`) | 队列 (`queue`) | 单轮耗时 | L2 矩阵偏离 | L3 持久化偏离 | 入队语料与自动化发现摘要 |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **001** | **+2,045** | **2,045** | 1 | 26.4s | 0 | 0 | `id_0000` — 25 步多角色基线种子，**0 误报通过** |
| **002** | **+4** | **2,049** | 2 | 26.1s | 0 | 0 | `id_0001` — `truncate` 边界长度变异触发新块分支 |
| **003** | **+235** | **2,284** | 3 | 26.8s | **1** | 0 | `id_0002` — **自动发现 A2 (`uid=1000 chown /f2` 越权)**，解锁 +235 条新边 |
| **004** | **+136** | **2,420** | 4 | 27.0s | 0 | 0 | `id_0003` — 追加深层子目录与软链接创建，覆盖目录扩展路径 |
| **005** | **+13** | **2,433** | 5 | 28.9s | 3 | 2 | `id_0004` — **二阶级联漏洞**：`uid=1000` 越权 `chmod` 篡改 `/st` 目录权限导致后续操作拒绝并持久化落盘 |
| **008** | **+4** | **2,437** | 6 | 26.5s | 1 | 1 | `id_0005` — 跨语料 `splice` 拼接硬链接与截断序列 |
| **009** | **+3** | **2,440** | 7 | 28.0s | 4 | 2 | `id_0006` — 非空目录 `rmdir` 错误分支 + `chown` 越权复现 |
| **010** | **+107** | **2,547** | 8 | 27.2s | **2** | 0 | `id_0007` — **同轮检出 `chown` (A2) + `utimensat` (A3) 双越权**，解锁 +107 新边 |
| **011** | **+8** | **2,555** | 9 | 29.1s | 3 | 1 | `id_0008` — `dd conv=notrunc seek` 跨块偏移写入 |
| **012** | **+46** | **2,601** | 10 | 28.1s | 5 | 3 | `id_0009` — 磁盘 `struct_pokes` 变异 inode `i_mode`/`i_size` 触发元数据异常分支 |
| **014** | **+3** | **2,604** | 11 | 150.0s | 2 | 12 | `id_0010` — 镜像 `havoc` 块区变异触发挂载态阻塞与持久化偏离 |
| **015** | 0 | **2,604** | 11 | 28.8s | **4** | 2 | **自动发现 A1 (`uid=1000 chmod /f2` 越权)** |

---

### 3.2 缺陷清单（口径已修订，见 `docs/FINDINGS_LEDGER.md`）

> **本节的数字需要更正，请以 `docs/FINDINGS_LEDGER.md` 为准。**
>
> 原先这里写"累计 22 项真实漏洞"，核对下来有三个问题：
>
> 1. **正文只列得出 17 项。** 三个家族分别声称 11 + 6 + 5 = 22，但编号
>    条目拆开复合项之后是 9 + 5 + 3 = 17。
> 2. **这 22 项与仓库里已复现的缺陷是两个不相交的集合。** `fallocate` 在
>    本节出现 0 次，GPT 出现 0 次，`chown` 出现 0 次。它们是两批没有对过
>    账的工作。
> 3. **其中两项已经不是缺陷了。** 内核 HEAD `54f0ac2f7f56`（*"fix: close
>    10 locally-exploitable kernel bugs found by systematic audit"*）已经
>    修掉了 `timer_create.rs` 和 `set_tid_address.rs`，即本节第 5 条下的
>    两个子项。
>
> 另外，三个 exFAT 条目和一个 SMP 条目，本套 harness **根本无法触达**：
> 镜像变异器只构造 ext2，符号模型没有 exFAT handler，domain map 里没有任何
> exFAT 模式；每次执行都是单线程单核。它们不是编造——内核确实实现了
> exFAT——但在本仓库里既不能复现也不能否证。
>
> 下面保留原文，标注每一条的状态。

#### 家族一：内核崩溃与拒绝服务家族（L1 Crash / Hang Oracle 检出，原称 11 项）
1. **[已收录官方 Issue #3866] `ext2` 适配层 `root_inode().unwrap()` 内核 Panic**
   - **触发机制**：Fuzzer 的 `gd_alias` 策略将块组描述符 `bg_inode_table` 指向冲突块，挂载后普通用户执行 `mkdir/rm/ls` 触发 `lookup_inode` 返回 `ESTALE`，VFS 适配层 `fs.rs:36` 直接 `.unwrap()` 引发整机 Panic。
   - **状态**：与已收录的上游 issue 一致，未在本仓库复现。
2. **`ext2` 块分配器 `alloc_blocks` 超级块与块组数量失配 `unwrap()` Panic**
   - **触发机制**：畸形镜像篡改 `s_blocks_count` 与块组描述符边界，写入文件分配新块时触发越界 `unwrap()`。
   - **状态**：未在本仓库复现。
3. **`exFAT` FAT 簇链环路导致 100% CPU 永久死锁（Hang）**
   - **触发机制**：磁盘 FAT 表存在 `Cluster A -> Cluster B -> Cluster A` 环路时，`count_clusters` 无最大簇数上限校验，挂载或遍历时内核陷入死循环无法响应中断。
   - **状态**：本 harness 无法触达（见上）。
4. **`exFAT` 零簇目录链 `unwrap()` Panic** 与 **卸载脏簇刷回 Panic**。
   - **状态**：本 harness 无法触达（见上）。
5. **系统调用层直接 Panic（由 `syz` 裸调用器 A/B 实证）**：
   - `timer_create(SIGEV_THREAD)`（`nr=253`）空指针/未实现分支 Panic；
   - `set_tid_address`（`nr=218`）传入非对齐地址在线程退出时触发内核未对齐访问 Panic；
   - vDSO 数据段被映射改写或异常 `execve` 上下文触发内核 Panic。
   - **状态**：前两项已由 HEAD `54f0ac2f` 修复；第三项无法触达。
6. **SMP 双核并发 VFS 死锁**：`-smp 2` 下并发执行 `rename` 与目录遍历触发锁顺序反转死锁。
   - **状态**：无法触达（单线程单核）。

#### 家族二：本地提权与权限绕过家族（原称 6 项）
在 Demo 运行中，Fuzzer 无需人工编写针对性 PoC，仅靠角色切换算子（`role=1000`）即在 15 轮内自动碰撞出核心越权链：
- **A1 (`chmod` 任意文件权限篡改 + SUID 注入)**：`uid=1000` 对 `root` 所有的 `/f2` 或 `/st` 执行 `chmod` 返回 `rc=0`（源码 `inode.rs` 完全缺失 `uid == inode.owner` 校验）。
- **A2 (`chown` 任意修改文件属主 + 不清除 SUID 位)**：Round 3 自动检出 `[L2] op19 chown role=1000 path=/f2 expect errno=1 got rc=0`。
- **A3 (`utimensat` 非属主任意篡改 root 文件时间戳)**：Round 10 自动检出 `[L2] op22 utimensat role=1000 path=/f1 expect errno=1 got rc=0`。
- **A4 (`link` 绕过 `protected_hardlinks` 硬链接 root 敏感文件)**：运行 A 自动检出 `uid=1000` 将 `root` 文件硬链接至受控目录。
- **A5 (`mount / umount` 缺失 `CAP_SYS_ADMIN` 校验)**：普通用户可任意挂载/卸载文件系统覆盖关键路径。

> **状态**：A2 已在本仓库复现并可重跑——`chown` 的类别是对的，但具体形态要
> 修正：不是"改 root 拥有的文件"，而是**uid 1000 改自己拥有的文件**就已经
> 返回成功（Linux 答 `EPERM`）。见 `docs/github_issue_chown_without_privilege.md`
> 与 canary 签名 `chown:0:1`。A1/A3/A4/A5 未复现，其中 A5 连模型都没有对应
> 的系统调用条目。

#### 家族三：静默数据破坏家族（原称 5 项）
- **`ext2` xattr 共享块写后释放（忽略 `h_refcount`）**：多个 inode 共享同一外部 xattr 块（`h_refcount > 1`）时，修改或删除其中一个会直接原地覆写或释放该块，导致另一文件 xattr 静默损坏。
- **`exFAT` `DataLength` 越界截断与 `O_DIRECT` 偏移错位覆写**：导致重挂载后文件大小归零或跨扇区数据错乱。
- **状态**：均未在本仓库复现；exFAT 那条无法触达。

---

## 四、 核心思考：如何高效利用 Fuzzer（拒绝“每次 Commit 全量重跑”）

### 4.1 为什么绝对不能“每次 Commit 都完整跑一次 Fuzzer”？
在无嵌套虚拟化（无 KVM）的云端 CI 环境中，QEMU TCG 软件模拟引导一次 Asterinas 内核 + 挂载 + 执行序列 + 重挂载校验需要 **~26 秒**。
> **基数已更新（2026-10）**：现行引擎默认 KVM，实测独占窗口 **7.8 s/exec**、共租窗口 12–14 s/exec（负载敏感，须附 loadavg）。本节及 §4.3 的耗时估算按 TCG 时代 26 s 写成，分层动机不变，绝对值以 KVM 实测为准。
- 如果每次 `git commit` 或每个 PR 都从头跑 1,000 轮 Fuzz，单次耗时高达 **7.2 小时**，不仅拖垮开发迭代节奏，而且 **90% 的算力都浪费在重复探索未改动代码的旧路径上**。
- 因此，工程上必须将 Fuzzer 从“暴力全量工具”改造为 **“Git Diff 驱动 + 黄金语料复用 + 四级漏斗分层”** 的增量体系。

---

### 4.2 方案一：Git Diff 驱动的靶向路由（Diff-Aware Targeted Fuzzing）
每次 Commit/PR 触发时，先运行轻量级脚本解析 `git diff --name-only` 与改动的函数名，按改动位置做**三维精准裁剪**：

```text
                        git commit / PR Diff
                                 │
         ┌───────────────────────┼───────────────────────┐
         ▼                       ▼                       ▼
  [仅改非内核/文档]      [改 fs/fs_impls/ext2/*]     [改 fs/vfs/* 或权限]
         │                       │                       │
     直接跳过             1. 更新 fs_ranges.txt    1. 锁定干净种子镜像
    (0 秒开销)               仅保留改动函数邻域    2. 100% 权重投给维度 B
                          2. 提高维度 A (镜像)        (多角色 Syscall 变异)
                             结构算子权重
```

1. **动态收缩 TCG 覆盖率监控窗口（Targeted `fs_ranges.txt`）**：
   - 全量模式下，`fs_ranges.txt` 包含 596 个文件系统符号；若本次 Commit 只修改了 `ext2/inode.rs` 中的 4 个函数，脚本自动从编译产物 `nm -n` 中提取这 4 个函数及其 Call Graph 上下游 1 跳的函数地址写入 `fs_ranges_diff.txt`。
   - **效果**：Fuzzer 的 `new_edges` 信号**只对踏入本次改动代码区的输入敏感**。没有触达改动代码的变异不会污染 `queue/`，使变异算力 100% 聚焦在新增/修改的代码分支上。
2. **按改动文件自动切换变异维度配比**：
   - 修改 `super_block.rs / block_group.rs / indirect.rs` → 开启 **Image-Heavy 模式**（80% 镜像 `struct_pokes` + 固定轻量挂载读写脚本）；
   - 修改 `vfs/path.rs / inode.rs / permission` → 开启 **Syscall-Only 模式**（镜像固定为干净 `seed_ext2.img`，100% 变异多角色 Syscall 序列，省去镜像拷贝与挂载失败损耗）；
   - 修改 `syscall/` 非文件子系统 → 自动切换为 **`syz` 裸系统调用模式**，仅针对被改动的 `syscall_nr` 变异参数池。

---

### 4.3 方案二：四级漏斗式执行金字塔（Tiered Execution Funnel）
将模糊测试拆解为四个时间尺度完全不同的层级，让“确定性回归”守住每次 Commit，让“随机探索”留给夜间闲时：

| 层级 | 触发时机 | 执行内容 | QEMU 启动次数 | 总耗时 | 解决什么问题 |
| :--- | :--- | :--- | :---: | :---: | :--- |
| **Tier 0：黄金语料打包回放** | **每次 `git commit` / Push** | 不做随机变异！将历史积累并蒸馏后的 `queue/` 黄金种子（如 11 个脚本合并进**同一次** QEMU 引导中顺序执行）+ 已知 Crash/LPE 最小化 PoC 一次性跑完 | **仅 1~2 次** | **< 45 秒** | 用不到 1 分钟的时间瞬间复现历史最高覆盖率（2,600+ 边）并拦截全部已知漏洞回退 |
| **Tier 1：宿主机/内核内极速 Fuzz** | **PR 涉及解析器逻辑时** | 绕过 QEMU 引导，在宿主机 Rust 测试桩或 `#[ktest]` 内存盘（`Ext2MemoryDisk`）上直接调用挂载/解析函数 | **0 次 (进程内)** | **1 分钟 (跑 10 万次)** | 以 **500K/s** 速度瞬间筛出浅层 `unwrap()`、算术溢出与切片越界 |
| **Tier 2：热启动增量短跑** | **PR 合并前门禁（命中 `fs/`）** | **绝不从 `seed_0` 重跑！** 直接加载主干持久化的 `queue/` 语料库热启动，結合 `fs_ranges_diff.txt` 定向跑 15~20 轮变异 | **15~20 次** | **~6–8 分钟** | 在已有 2,600+ 边的基础上专门探测 PR 新增分支的语义/权限偏离 |
| **Tier 3：Nightly 长跑 + 语料蒸馏** | **每日凌晨定时 / 闲时算力** | 全量双维变异长跑 4~8 小时；跑完后使用**集合覆盖算法（Set Cover / `cmin`）**对 `queue/` 去重蒸馏，将新增有效种子提交回仓库黄金语料库 | **500~1000 次** | **4~8 小时（异步）** | 深度挖掘复杂多步漏洞，并持续为 Tier 0/Tier 2 输送高浓缩种子 |

> **关键增效机制——语料库蒸馏（Corpus Distillation）**：
> 经过几千轮 Nightly Fuzz 后，即使发现了 3,000 条边，往往只需要其中 **12~15 个精选种子** 就能覆盖这 3,000 条边的 98%。Nightly 任务每天自动运行一次最小覆盖集贪心筛选（Greedy Set Cover），把筛选出的 15 个脚本打包成 Tier 0 的单次启动批处理脚本——这就是为什么每次 Commit 只需要 **40 秒（1 次 QEMU 引导）** 就能享受到过去几百小时 Fuzz 积累的覆盖率红利。

---

### 4.4 方案三：QEMU VM 快照恢复（`savevm/loadvm` 整机 Fork-Server）

> **收益已按实测修订（2026-10-12，`docs/SNAPSHOT_EXECUTOR.md` §五）**：
> Phase 0 的时间分解推翻了本节的两处假设——"~18 秒 OVMF+GRUB+内核初始化"
> 实测只有 **~4.6 s**（KVM）；teardown（sync/umount/remount/ls，0.4–13.9 s、
> 强负载敏感）快照省不掉。**修正预估 ~6–8 s/exec（1.5–2×），不是 2~3 s
> （8~10×）**；§4.3 Tier 2 的 "~6–8 分钟" 按 26 s/轮估算，同样随之缩短。
> 下文保留原始设计假设，实施方案以 SNAPSHOT_EXECUTOR.md 为准。
即便在 Tier 2 需要跑 20 轮 QEMU，当前每轮 26 秒中也有 **~18 秒消耗在 OVMF 固件自检 + GRUB 引导 + 内核初始化** 上，真正执行 `/mnt` 文件系统操作只有 4~6 秒。
- **优化手段**：在 `/init` 刚完成基础环境初始化、尚未挂载 `/dev/vda` 和读取 `/dev/vdb` 脚本的那一拍，通过 QEMU Monitor 执行 `savevm pre_mount`。
- **效果**：后续每一轮变异只需在宿主机更新镜像与脚本，然后执行 `loadvm pre_mount`，跳过全部 BIOS 与内核启动流程，将单轮整机 Fuzz 耗时从 **26 秒直接压缩至 2~3 秒（吞吐量提升 8~10 倍）**。

---

## 五、 阶段性计划与工程 Todo List（Roadmap）

### P0：近期计划（1~2 周）—— 增量回归闭环与存量漏洞收口
- [x] 完成 `asterfuzz` 双维输入（Disk Image + 多角色 Syscall）与 QEMU TCG 边覆盖率闭环，验证 15~18 轮语料库自动演进（`queue=1 -> 11`，`edges=2,678`）。
- [x] 修复 L2/L3 Oracle 误报（`/tmp` 缺失、`[RC{i}]` 采集、软链接解析），实现基线轮 0 误报并自动检出 `chown/chmod/utimensat/link` 越权。
- [ ] **实现 Tier 0 黄金语料打包器 (`asterfuzz pack-replay`)**：将当前 `queue/` 下 11 个种子合并为单次 QEMU 启动的批处理回归脚本（每个种子在独立子目录或重格盘后执行），将 11 轮覆盖率回归压缩到 40 秒内完成。
- [ ] **实现语料库最小化工具 (`asterfuzz cmin`)**：记录每个 `queue/id_XXXX` 命中的具体边集合，按贪心集合覆盖自动剔除冗余种子。
- [ ] **提交存量漏洞修复 PR**：优先推动已整理的 VFS 权限检查缺失（`chmod/chown/utimensat` 属主校验）与 `ext2/exFAT` Panic 修复 PR。

### P1：中期计划（3~6 周）—— Diff 感知路由、快照加速与多文件系统扩展
- [ ] **实现 `diff_router.py`（Git Diff 靶向模式）**：自动解析 `git diff` 改动符号，生成增量 `fs_ranges_diff.txt` 并自动调整维度 A / 维度 B 变异权重。
- [ ] **接入 QEMU `savevm/loadvm` 快照执行器**：跳过 OVMF + GRUB + 内核冷启动，将单轮真机执行耗时从 ~26s 降至 ~3s。**实施方案已定稿：`docs/SNAPSHOT_EXECUTOR.md`**（快照点选在 `[LS0_END]` 后、`dd` 前——解 vdb 页缓存陷阱；vda 靠 qcow2 内部快照整体回滚；串口偏移陷阱用 `[EXEC_START]` 标记切片；等价性四门 + canary 对账 + baseline 重铸是切换默认的前提；预估 6-8 s/exec，~3 s 对应 blind 臂）。
- [ ] **将 `syz` 裸系统调用注入器合入 syscall 程序层（`oracle/generator.py` + `oracle/program.py`）**：新增 `syz_raw` 操作类型，使 Fuzzer 在变异 VFS 操作的同时能混合注入裸 syscall，统一覆盖 glibc 拦截层之下的内核入口。（原目标 `asterfuzz/ops.py` 是 verb/busybox 旧设计的遗留，已随该设计删除。）
- [ ] **扩展 exFAT 与 OverlayFS 双维变异表**：在 `asterfuzz/fuzzer.py` 中接入 exFAT BootSector/FAT 链结构化算子（自动重算 Boot Checksum）及 OverlayFS 上下层切换算子。
- [ ] **补齐 syscall 入口缺口五族（2026-10-13 VFS 对账的新增项）**：模板表 + 模型语义，套路同深度专项（`docs/DEPTH_PLAN.md` S1）。依据：`fs/vfs/` 层 3,836 行仅覆盖 48.4%，其中 **inotify.rs 331 行 0%**（无 inotify_init/add_watch 模板）、**range_lock 311 行 3.8%**（无 `fcntl(F_SETLK)` 模板）、**notify/mod.rs 138 行**（fsnotify 后端钩子，同族）——合计 ~780 行属”零入口、零覆盖”，每族都是从 0 起步的现成矿。
- [ ] **VFS 核心深路径形状强化**：`path/mod.rs` 剩 239 行、`path/resolver.rs` 177 行、`path/dentry.rs` 195 行、`fs_apis/inode.rs` 151 行未覆盖——需要更刁的形状：40 跳上限的 symlink 链、超长组件名（NAME_MAX 边界）、跨挂载点解析、dentry 重验证路径。此方向已被验证有效：arm E 的小时里 dentry.rs 的 missed 从 435 推到 195，是 VFS 层程序贡献最大的文件。

### P2：远期计划（7~12 周）—— 新驱动（EROFS）护航与 CI/CD 门禁落地
- [ ] **EROFS 只读文件系统 Fuzz-First 开发**：在编写 EROFS 驱动（Superblock、Flat/Compressed Inode、LZ4 解压）的同时同步编写 `ErofsMutator`，以”畸形镜像 0 Panic、全返回 `Errno`”作为每个模块的合并标准。
- [ ] **构建内核内 `#[ktest]` + Mock BlockDevice 极速 Fuzz 层（Tier 1）**：实现不启动 QEMU 的亚毫秒级文件系统解析器 Fuzz。
- [ ] **对接 GitHub Actions 分层流水线**：落地 Commit 级 Tier 0（<1 分钟黄金语料回放）、PR 级 Tier 2（Diff 靶向热启动短跑）与每日定时 Tier 3（Nightly 长跑 + 自动蒸馏入库）。
- [ ] **mount 族模板（沙箱形态）与伪 fs 暴露（2026-10-13 VFS 对账的新增项）**：`path/mount.rs` 剩 197 行、`path/mount_namespace.rs` 剩 107 行——现覆盖全部来自 boot 自挂载，无 mount/umount/remount 模板；被测程序 mount 会破坏判定链，必须沙箱化（仅允许对临时目录挂 ramfs 等）。同族还有 chroot 墙外的伪 fs：procfs/cgroupfs/nsfs/ramfs 合计 ~2,600 行覆盖 ≤43%（`fs_config_file.rs` 168 行 0%、`memfd.rs` 163 行 5.8% 同族，需 `memfd_create` 模板）——让 SYSEXEC 能寻址第二个挂载（如 /proc）或将其纳入可达面。
- [ ] **覆盖积压的逐签名归因**：深度专项（`docs/DEPTH_PLAN.md`）之后遗留 32 个保留 L2 签名与 21 个 shadow 支持的 integrity 签名待归因，明确候选含 `lseek SEEK_DATA/SEEK_HOLE` 应答 EINVAL（Linux 为 ENXIO）、`mknodat S_IFLNK` 应答 EPERM（Linux 为 EINVAL）、`ftruncate` 大长度的 EFBIG 上限未定性，以及 §3.5 的 `setresuid` 模型缺陷。
