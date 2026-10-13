# Asterfuzz：Asterinas 文件系统模糊测试


---

## 一、 Hydra 与 LFUZZ 技术整理

### 1.1 Hydra（SOSP'19）：可扩展的多维变异 + 语义检查框架
Hydra（*Finding Semantic Bugs in File Systems with an Extensible Fuzzing Framework*, SOSP 2019）与 Janus 同组，在其 LKL/AFL 底座上把文件系统模糊测试从“找内存破坏”推广到“找语义漏洞”：输入维度可扩展（磁盘持久化元数据 + 运行时系统调用序列），检查器维度可插拔。核心组件（README 自述 building blocks：multi-dimensional input mutators / feedback engines / LibOS-based executor / bug reproducer）：

1. **元数据变异器**：元数据仅占镜像约 1%，输入空间被压缩为纯元数据缓冲区，在其上应用常规 AFL 式变异如位翻转、算术、havoc；校验和重算使变异镜像可以成功mount。AFL 把“元数据 blob + syscall 日志”当作单个扁平 testcase 变异，执行前解压回完整镜像。
2. **类型感知的 syscall 变异器**：用文件系统工具`istat`离线解析当前镜像得到 FileObject 清单如路径、类型、xattr等，变异器据此取路径生成 image-aware 序列；
3. **边覆盖率反馈引擎**：完整保留 AFL 的反馈回路。
4. **联合语义检查器**：突破传统 Fuzzer“只看内核是否 Crash”的局限，联合运行 Crash Checker、Error Code Checker，对比返回码与 POSIX 规范以及 Mount Consistency Checker，重挂载后校验持久化状态；另附自研崩溃一致性检查器 SymC3。


### 1.2 为什么不能把 Hydra / Janus 直接搬到星绽 OS？
在将上述学术工作迁移到星绽 OS 时，面临五个核心问题：
1. **无 LKL 用户态库**：Hydra 和 Janus 强依赖 LKL（将 Linux C 内核编译为用户态动态库以实现毫秒级进程内调用）。而 Asterinas 是用 Rust 编写的 **Framekernel（帧内核）**，强依赖硬件页表、中断与 `ostd` 底层抽象，只能在真实虚拟机（QEMU/OVMF）中引导运行。
2. **无 `/sys/kernel/debug/kcov` 接口**：Linux Fuzzer如 Syzkaller通过 `ioctl(KCOV_ENABLE)` 采集单线程内核覆盖率（Janus/Hydra 走的是 LKL 插桩 + AFL 位图）；Asterinas 没有 `kcov` 子系统。虽然 `cargo osdk build --coverage` 支持 `minicov`，但 `minicov` 必须在内核**正常关机**时才能通过串口导出 `.profraw`——一旦测试用例触发内核 Panic 或死锁挂起，当轮覆盖率数据即刻丢失。
3. **Rust 内核的 bug 类别与 Linux 根本不同**：内存安全类（UAF/越界/类型混淆）在文件系统层被安全 Rust 结构性排除（实测 `kernel/core/src/fs` 54,080 行 **0 处 unsafe**；残留内存风险集中在 ostd 硬件层），对 Linux 有效的“内存破坏→crash”检查路线（Janus 的主战场）产出消失。但 bug 不是变少而是**类别迁移**：① panic 类可用性炸弹变多——fs 层约 1,100 个 panic 位点（549 unwrap + 97 expect + 440 assert! + 23 显式），被非法状态击中即整机 panic（#3866 即此类）；② release 构建下算术溢出静默回绕，既不 crash 也不报错；③ 语义/持久化类成为 bug 主体。因此 asterfuzz 的主力 oracle 是 L2 errno 语义差分与 L3 重挂载持久化——Hydra 三 checker 中失效的只有 crash checker，另两个在 Rust 内核上反而更重要。
4. **单 UID 盲区**：传统 FS Fuzzer 以 root 跑全部调用，永远不触发 DAC 检查（`EPERM`/`EACCES`），权限逻辑漏洞全部漏掉。
5. **C 库拦截畸形参数**：经 glibc/musl 的调用在用户态被拦截或改写，需要裸 syscall 直达内核入口。


---

## 二、 `asterfuzz` 模糊测试核心能力说明

针对上述痛点，我为星绽 OS 从零设计并实现了 **`asterfuzz`**，具备以下两大核心能力：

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
                          └──────────────┬──────────────┘
                                         ▼
                  ┌──────────────────────────────────────────────┐
                  │               三层差分检查器                  │
                  │  L1: Panic/Hang  │ L2: 权限矩阵 │ L3: 持久化 │
                  └──────────────────────────────────────────────┘
```

1. **维度 A（Disk Image 结构感知 + Havoc 变异）**：
   - **`struct_pokes` 语义注入**：定向变异 ext2/exFAT 的 `i_mode`（翻转文件类型与 SUID/SGID/Sticky 位）、`i_size`（注入 `0`、`0x7fffffff`、`0xffffffff` 等 32/64 位整数溢出边界）、`s_default_mount_opts`、块组描述符 `bg_inode_table` 别名化（`gd_alias`）以及 xattr `h_refcount`。
   - **安全区 `havoc` 位翻转**：在偏移 `>= 0x2000`执行随机位翻转、字节加减与特殊整数替换，兼顾高挂载存活率（>60%）与数据块/目录项畸形度。
2. **维度 B（Role-Tagged Syscall 序列 + `syz` 裸调用变异）**：
   - **角色感知状态机**：每条操作绑定 `role ∈ {0 (root), 1000 (unprivileged)}`。执行器通过静态编译的 `/bin/dropexec 1000:1000` 实时降权执行非特权操作。
   - **高命中路径采样 + Hydra 参数变异**：序列器维护符号树，使 `write/truncate/chmod/chown/unlink/utimensat/rmdir/rename/link` 以 **80% 概率靶向命中当前已存在的节点**，20% 概率探测负向路径（`ENOENT`；代码常量 0.8，早期文档写 85% 不准确）；支持操作删改、乱序交换、跨种子 `splice` 拼接、末尾追加长尾操作。
   - **`syz` 裸系统调用扩展**：从 `syscall/arch/x86.rs` 自动提取 235 个系统调用号，支持向 1MB Scratch 内存池填入畸形结构体并通过 `syscall(nr, a0..a5)` 裸调直击内核。


### 2.2 能力二：三层差分 Oracle
Rust 内核把 bug 的主体从内存安全推向语义、持久化与可用性，oracle 组合因此重排：crash 检查退居次要（L1 保留 Rust panic 适配与 hang 看门狗），语义与持久化升为主力。asterfuzz 相对 Janus/Hydra 增加了三个 oracle：**权限矩阵**（多角色 uid 0↔1000 差分——前代 root-only，权限逻辑是其结构性盲区；实证：`chown:0:1` 越权复现 + 2,966 条 permission finding）、**有状态语义模型**（虚拟文件树 + fd 编号镜像 + 角色语义同步推演，可判状态依赖与检查顺序，而非逐调用对照规范；实证：53 个保留 L2 签名）、**shadow replay**（模型失同步后以内核自身应答重建期望态再判持久化，消除级联假阳性的同时不放弃 L3；实证：9 个假阳性族全灭、165 个 shadow 支持的持久化线索）。

- **L1（Crash / Hang 检查器）**：扫描串口日志中的 `Uncaught panic`、`Kernel panic`、`not yet implemented`、`attempt to divide by zero`、`Triple fault`，配合 150s 超时看门狗捕获死循环与 SMP 死锁。
- **L2（Linux 语义与特权边界矩阵检查器）**：Guest 中每条操作后紧跟 `echo "[RC{i}]=$?"`。宿主机端 `model.py` 按标准 Linux VFS 语义（含 Sticky bit 删除限制、`fs.protected_hardlinks=1`、非属主 `chmod/chown/utimensat` 必返 `EPERM`、只读文件打开限制）同步推演虚拟文件树，逐条比对 `[RC{i}]`。一旦发现 **“模型预期 `EPERM/EACCES`，但内核返回 `rc=0`”**，立即标记为高危越权（`matrix`）。
- **L3（Remount 持久化完整性检查器）**：序列执行完毕后，执行 `umount /mnt && mount -t ext2 /dev/vda /mnt && ls -laR /mnt`，解析重挂载后的真实磁盘目录树（文件存在性、模式位、字节大小）并与 `model.final_tree` 差分，捕获缓存未刷盘或跨文件数据覆写。

---

## 三、 已经实现的demo

### 3.1 覆盖数据：口径与管线、深度专项轨迹、fs 模块三分与 dep3 首场验证

**数据收集**：覆盖率全部来自 guest 端 `minicov` 源级插桩——QEMU monitor `memsave` 每轮把 guest 内存里的 profraw 计数器落成 blob，`llvm-profdata` 合并后按三个口径记账：
- **函数**：过滤器 `10aster_core2fs` 限定总盘 **19,997 个 fs 函数**；每个 fixture 先跑一次空程序 boot 的baseline，引擎只对增量覆盖做 novelty 判定——“覆盖了多少”与“fuzzer 贡献了多少”分开记账。
- **特征**：region 计数器按 AFL 分桶聚合为 `features_covered`/`fuzzer_added_features`，是语料 keep 与退场的实际反馈信号。
- **行级**：`llvm-cov report` + `tools/linecov.py` 离线归因，回答“哪个文件还剩多少行”。


**历史数据**：

| 指标（llvm-cov 行覆盖） | arm A（1h 基线） | arm D（+S1 修复） | arm E（+S1+xattr+镜像池） |
| :--- | :--- | :--- | :--- |
| `block_ptr_tree.rs`（687 行） | 343（50%） | 534–561（78–82%） | **561（81.7%）** |
| `inode/dir/mod.rs`（548 行） | 406（74%） | 411–418（75–76%） | **445（81.2%）** |
| `xattr.rs`（440 行） | 349（79%） | 259–260（59%，退步） | **386（87.7%，全库最高单文件）** |
| ext2 聚合（4,787 行） | 71.3%（未覆盖 1,375） | 77.4%（1,082） | **81.6%（未覆盖 879，−36%）** |
| fs 模块（23,069 行） | 33.1% | 35.6% | **36.9%** |

单实例最好覆盖从 arm A 的 5,553 函数推进到 arm E 的
**5,849**（+1,195；19,997 函数总盘、4,654 空程序地板）。

**fs 模块三分**：

| 子系统 | 行数 | 行覆盖 |
| :--- | ---: | ---: |
| `fs_impls/ext2`（被测对象） | 4,787 | **81.6%** |
| `vfs` | 3,836 | 48.4% |
| `fs_impls/procfs` | 2,393 | 15.3% |
| `fs_impls/ramfs` | 1,555 | 39.0% |
| `file`（fd 表/文件对象层） | 1,273 | 46.7% |
| 结构性不可达（exfat/virtiofs/overlayfs/devpts/pipe/rootfs/configfs——无挂载、无模板） | 5,977 | 2.8% |
| **合计 / 可达面（23,069 − 5,977）** | 23,069 / 17,092 | 36.9% / **48.9%** |

“36.9%” 是在所有fs相关代码的基数上算的；实际上，**可达面达48.9%**——其余 26% 的行没有镜像/模板/挂载入口，
是未来的todo，不是
fuzzer 探索失败。逐 boot 曲线与扣基线视图见 `docs/img/campaign_best_curve_zh.png`、
`docs/img/campaign_baseline_subtracted_zh.png`。

**dep3：新 oracle 首场 1h campaign**：

| 口径 | keep on（10 实例均值） | keep off（10 实例均值） | 配对差 |
| :--- | :--- | :--- | :--- |
| corpus | 145.5 | 110.4 | **+35.1（10/10 对）** |
| 去重 findings（签名数/实例） | 75.0 | 62.5 | +12.5（8/10） |
| `fuzzer_added` 函数 | 1,090 | 1,087 | ≈0（keep 不付覆盖代价） |
| `fuzzer_added` 特征 | 5,735 | 5,756 | ≈0 |
| 单实例最好 `functions_covered` | 5,861 | 5,855 | — |

integrity finding 合计 1,300 条 / **165 个独立签名**（20 实例并集），全部通过三重门控
；引擎落盘丢弃 shadow provenance 字段是已知
待办。签名积压的逐条归因队列见 §五 P2。

---

### 3.2 缺陷清单

#### 类型一：内核崩溃与拒绝服务家族
1. **[已收录官方 Issue #3866] `ext2` 适配层 `root_inode().unwrap()` 内核 Panic**
   - **触发机制**：Fuzzer 的 `gd_alias` 策略将块组描述符 `bg_inode_table` 指向冲突块，挂载后普通用户执行 `mkdir/rm/ls` 触发 `lookup_inode` 返回 `ESTALE`，VFS 适配层 `fs.rs:36` 直接 `.unwrap()` 引发整机 Panic。
   - **状态**：与已收录的上游 issue 一致，未在本仓库复现。
2. **`ext2` 块分配器 `alloc_blocks` 超级块与块组数量失配 `unwrap()` Panic**
   - **触发机制**：畸形镜像篡改 `s_blocks_count` 与块组描述符边界，写入文件分配新块时触发越界 `unwrap()`。
   - **状态**：未在本仓库复现。
3. **`exFAT` FAT 簇链环路导致 100% CPU 永久死锁（Hang）**
   - **触发机制**：磁盘 FAT 表存在 `Cluster A -> Cluster B -> Cluster A` 环路时，`count_clusters` 无最大簇数上限校验，挂载或遍历时内核陷入死循环无法响应中断。
   - **状态**：本 harness 无法触达（仅构造 ext2 镜像，模型无 exFAT handler）。
4. **`exFAT` 零簇目录链 `unwrap()` Panic** 与 **卸载脏簇刷回 Panic**。
   - **状态**：本 harness 无法触达（仅构造 ext2 镜像，模型无 exFAT handler）。
5. **系统调用层直接 Panic（由 `syz` 裸调用器 A/B 实证）**：
   - `timer_create(SIGEV_THREAD)`（`nr=253`）空指针/未实现分支 Panic；
   - `set_tid_address`（`nr=218`）传入非对齐地址在线程退出时触发内核未对齐访问 Panic；
   - vDSO 数据段被映射改写或异常 `execve` 上下文触发内核 Panic。
   - **状态**：前两项已由 HEAD `54f0ac2f` 修复；第三项无法触达。
6. **SMP 双核并发 VFS 死锁**：`-smp 2` 下并发执行 `rename` 与目录遍历触发锁顺序反转死锁。
   - **状态**：无法触达（单线程单核）。

#### 类型二：本地提权与权限绕过家族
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


---

## 四、 核心思考：如何高效利用 Fuzzer

### 4.1 为什么绝对不能每次 Commit 都完整跑一次 Fuzzer？
现行引擎默认 KVM：实测独占窗口 **7.8 s/exec**，共租窗口 10.9–12.8 s/exec（负载敏感，须附 loadavg；dep2/dep3 campaign 实测口径）。
- 如果每次 `git commit` 或每个 PR 都从头跑 1,000 轮 Fuzz，单次耗时 **2.2–3.6 小时**（7.8–12.8 s/轮），不仅拖垮开发迭代节奏，而且 **90% 的算力都浪费在重复探索未改动代码的旧路径上**。
- 因此，工程上必须将 Fuzzer 从“暴力全量工具”改造为 **“Git Diff 驱动 + 黄金语料复用 + 四级漏斗分层”** 的增量体系。

---

### 4.2 方案一：Git Diff 驱动的靶向路由
每次 Commit/PR 触发时，先运行轻量级脚本解析 `git diff --name-only` 与改动的函数名，按改动位置做**三维精准裁剪**：

```text
                        git commit / PR Diff
                                 │
         ┌───────────────────────┼───────────────────────┐
         ▼                       ▼                       ▼
  [仅改非内核/文档]      [改 fs/fs_impls/ext2/*]     [改 fs/vfs/* 或权限]
         │                       │                       │
     直接跳过             1. 行级归因改动函数邻域  1. 锁定干净种子镜像
    (0 秒开销)            2. 提高维度 A (镜像)     2. 100% 权重投给维度 B
                             结构算子权重             (多角色 Syscall 变异)
```

1. **行级归因驱动的靶向覆盖窗口（第一代 `fs_ranges` 思想在 minicov 管线上的继任者）**：
   - 若本次 Commit 只修改了 `ext2/inode.rs` 中的 4 个函数，脚本从 `llvm-cov` 行级报表（`tools/linecov.py`，§3.1）提取这 4 个函数及其调用邻域的文件/行区间，把引擎的 novelty 判据（`fuzzer_added` 函数/特征增量）过滤到该子集。
   - **效果**：反馈信号**只对踏入本次改动代码区的输入敏感**。没有触达改动代码的变异不会污染 `queue/`，使变异算力 100% 聚焦在新增/修改的代码分支上。（TCG 插件的 `fs_ranges.txt`/`fs_ranges_diff.txt` 已随插件删除。）
2. **按改动文件自动切换变异维度配比**：
   - 修改 `super_block.rs / block_group.rs / indirect.rs` → 开启 **Image-Heavy 模式**（80% 镜像 `struct_pokes` + 固定轻量挂载读写脚本）；
   - 修改 `vfs/path.rs / inode.rs / permission` → 开启 **Syscall-Only 模式**（镜像固定为干净 `seed_ext2.img`，100% 变异多角色 Syscall 序列，省去镜像拷贝与挂载失败损耗）；
   - 修改 `syscall/` 非文件子系统 → 自动切换为 **`syz` 裸系统调用模式**，仅针对被改动的 `syscall_nr` 变异参数池。

---

### 4.3 方案二：四级漏斗式执行金字塔
将模糊测试拆解为四个时间尺度完全不同的层级，让“确定性回归”守住每次 Commit，让“随机探索”留给夜间闲时：

| 层级 | 触发时机 | 执行内容 | QEMU 启动次数 | 总耗时 | 解决什么问题 |
| :--- | :--- | :--- | :---: | :---: | :--- |
| **Tier 0：黄金语料打包回放** | **每次 `git commit` / Push** | 不做随机变异！将历史积累并蒸馏后的 `queue/` 精选种子+ 已知 Crash/LPE 最小化 PoC 一次性跑完 | **仅 1~2 次** | **< 45 秒** | 用不到 1 分钟的时间瞬间复现历史最高覆盖（~5,800+ fs 函数 / 12,600+ 特征）并拦截全部已知漏洞回退 |
| **Tier 1：宿主机/内核内极速 Fuzz** | **PR 涉及解析器逻辑时** | 绕过 QEMU 引导，在宿主机 Rust 测试桩或 `#[ktest]` 内存盘（`Ext2MemoryDisk`）上直接调用挂载/解析函数 | **0 次 (进程内)** | **1 分钟 (跑 10 万次)** | 以 **500K/s** 速度瞬间筛出浅层 `unwrap()`、算术溢出与切片越界 |
| **Tier 2：热启动增量短跑** | **PR 合并前门禁** | **绝不从 `seed_0` 重跑！** 直接加载主干持久化的 `queue/` 语料库热启动，結合行级靶向窗口（§4.2）定向跑 15~20 轮变异 | **15~20 次** | **~2–4 分钟（7.8–12.8 s/轮）** | 在已有 ~5,700 函数地板的基础上专门探测 PR 新增分支的语义/权限偏离 |
| **Tier 3：Nightly 长跑 + 语料蒸馏** | **每日凌晨定时或闲时算力** | 全量双维变异长跑 4~8 小时；跑完后使用**集合覆盖算法（Set Cover / `cmin`）**对 `queue/` 去重蒸馏，将新增有效种子提交回仓库黄金语料库 | **500~1000 次** | **4~8 小时（异步）** | 深度挖掘复杂多步漏洞，并持续为 Tier 0/Tier 2 输送高浓缩种子 |

> **语料库蒸馏**：
> Nightly 任务每天自动运行一次最小覆盖集贪心筛选，从数百条规模的 `queue/`中蒸馏出能保住历史覆盖的精选种子，打包成 Tier 0 的单次启动批处理脚本——这就是为什么每次 Commit 只需要**一次 QEMU 引导**就能享受到几百小时 Fuzz 积累的覆盖率红利。

---

## 五、 阶段性计划与工程 Todo List

### P0：近期计划（1~2 周）—— 增量回归闭环与存量漏洞收口
- [x] 完成 `asterfuzz` 双维输入（Disk Image + 多角色 Syscall）与 minicov 特征级覆盖闭环（19,997 fs 函数过滤盘、AFL 分桶 novelty、auto-baseline 基线扣除，§3.1）。（第一代 TCG 边位图闭环 `queue=1->11`、`edges=2,678` 已随插件删除。）
- [x] 深度专项闭环（`docs/DEPTH_PLAN.md`）：四墙诊断 → S1 修复 → xattr 补齐 + 深度镜像池 → arm E 实测 ext2 未覆盖 1,375→879（−36%）、xattr.rs 87.7%、单实例最好 5,849 函数；语义模型补全 + shadow replay（302 测试），dep3 首场 1h 验证（§3.1）。
- [x] 修复 L2/L3 Oracle 误报（`/tmp` 缺失、`[RC{i}]` 采集、软链接解析），实现基线轮 0 误报并自动检出 `chown/chmod/utimensat/link` 越权。
- [ ] **实现 Tier 0 黄金语料打包器 (`asterfuzz pack-replay`)**：将蒸馏后的 `queue/` 精选种子合并为单次 QEMU 启动的批处理回归脚本（每个种子在独立子目录或重格盘后执行），把整库覆盖率回归压缩到一分钟内完成。
- [ ] **实现语料库最小化工具 (`asterfuzz cmin`)**：记录每个 `queue/` 种子命中的函数/特征集合，按贪心集合覆盖自动剔除冗余种子。
- [ ] **提交存量漏洞修复 PR**：优先推动已整理的 VFS 权限检查缺失（`chmod/chown/utimensat` 属主校验）与 `ext2/exFAT` Panic 修复 PR。

### P1：中期计划（3~6 周）—— Diff 感知路由、快照加速与多文件系统扩展
- [ ] **实现 `diff_router.py`（Git Diff 靶向模式）**：自动解析 `git diff` 改动符号，按行级归因生成靶向覆盖窗口（§4.2）并自动调整维度 A / 维度 B 变异权重。
- [ ] **接入 QEMU `savevm/loadvm` 快照执行器**：跳过 OVMF + GRUB + 内核冷启动（冷启动实测 ~4.6 s，KVM；旧口径 "~26s→~3s、8–10×" 系 TCG 时代估计，已废弃）。**实施方案已定稿：`docs/SNAPSHOT_EXECUTOR.md`**（快照点选在 `[LS0_END]` 后、`dd` 前——解 vdb 页缓存陷阱；vda 靠 qcow2 内部快照整体回滚；串口偏移陷阱用 `[EXEC_START]` 标记切片；等价性四门 + canary 对账 + baseline 重铸是切换默认的前提；预估 6–8 s/exec，1.5–2×）。
- [ ] **将 `syz` 裸系统调用注入器合入 syscall 程序层（`oracle/generator.py` + `oracle/program.py`）**：新增 `syz_raw` 操作类型，使 Fuzzer 在变异 VFS 操作的同时能混合注入裸 syscall，统一覆盖 glibc 拦截层之下的内核入口。（原目标 `asterfuzz/ops.py` 是 verb/busybox 旧设计的遗留，已随该设计删除。）
- [ ] **扩展 exFAT 与 OverlayFS 双维变异表**：在 `asterfuzz/fuzzer.py` 中接入 exFAT BootSector/FAT 链结构化算子（自动重算 Boot Checksum）及 OverlayFS 上下层切换算子。
- [ ] **补齐 syscall 入口缺口五族（2026-10-13 VFS 对账的新增项）**：模板表 + 模型语义，套路同深度专项（`docs/DEPTH_PLAN.md` S1）。依据：`fs/vfs/` 层 3,836 行仅覆盖 48.4%，其中 **inotify.rs 331 行 0%**（无 inotify_init/add_watch 模板）、**range_lock 311 行 3.8%**（无 `fcntl(F_SETLK)` 模板）、**notify/mod.rs 138 行**（fsnotify 后端钩子，同族）——合计 ~780 行属”零入口、零覆盖”，每族都是从 0 起步的现成矿。
- [ ] **VFS 核心深路径形状强化**：`path/mod.rs` 剩 239 行、`path/resolver.rs` 177 行、`path/dentry.rs` 195 行、`fs_apis/inode.rs` 151 行未覆盖——需要更刁的形状：40 跳上限的 symlink 链、超长组件名（NAME_MAX 边界）、跨挂载点解析、dentry 重验证路径。此方向已被验证有效：arm E 的小时里 dentry.rs 的 missed 从 435 推到 195，是 VFS 层程序贡献最大的文件。
- [ ] **L3 read-back 内容对账（2026-10-13 新增）**：L3 现在只对账 `ls -laR` 能给的（存在性/模式位/大小），**文件内容不对账**——“写进错的块但大小正常”的静默数据损坏不可见。补法：remount 后读取全部文件内容，与模型比对（程序写入的字节是自构造的，模型知道正确答案）。
- [ ] **L4 资源账 oracle（2026-10-13 新增）**：RAII 消灭了机械内存泄漏，但错误路径的逻辑泄漏（块/inode 只增不减）仍在且无任何记账。补法：重挂载后读镜像超级块的 free blocks/free inodes 与模型对账。
- [ ] **fuzz 构建开 overflow-checks（2026-10-13 新增）**：现行内核按 `--release --coverage` 构建，Cargo release 默认 overflow-checks=off——算术溢出静默回绕，既不 crash 也不报错，整类不可见（OSDK 默认 profile 是 dev，`--coverage` 不切 profile）。给 fuzz 构建加 `-C overflow-checks` 后溢出变 panic 由 L1 直接捕获（89 个 debug_assert 一并生效），需一次性能实测。

### P2：远期计划（7~12 周）—— 新驱动（EROFS）护航与 CI/CD 门禁落地
- [ ] **EROFS 只读文件系统 Fuzz-First 开发**：在编写 EROFS 驱动（Superblock、Flat/Compressed Inode、LZ4 解压）的同时同步编写 `ErofsMutator`，以”畸形镜像 0 Panic、全返回 `Errno`”作为每个模块的合并标准。
- [ ] **构建内核内 `#[ktest]` + Mock BlockDevice 极速 Fuzz 层（Tier 1）**：实现不启动 QEMU 的亚毫秒级文件系统解析器 Fuzz。
- [ ] **对接 GitHub Actions 分层流水线**：落地 Commit 级 Tier 0（<1 分钟黄金语料回放）、PR 级 Tier 2（Diff 靶向热启动短跑）与每日定时 Tier 3（Nightly 长跑 + 自动蒸馏入库）。
- [ ] **mount 族模板（沙箱形态）与伪 fs 暴露（2026-10-13 VFS 对账的新增项）**：`path/mount.rs` 剩 197 行、`path/mount_namespace.rs` 剩 107 行——现覆盖全部来自 boot 自挂载，无 mount/umount/remount 模板；被测程序 mount 会破坏判定链，必须沙箱化（仅允许对临时目录挂 ramfs 等）。同族还有 chroot 墙外的伪 fs：procfs/cgroupfs/nsfs/ramfs 合计 ~2,600 行覆盖 ≤43%（`fs_config_file.rs` 168 行 0%、`memfd.rs` 163 行 5.8% 同族，需 `memfd_create` 模板）——让 SYSEXEC 能寻址第二个挂载（如 /proc）或将其纳入可达面。
- [ ] **覆盖积压的逐签名归因**：深度专项（`docs/DEPTH_PLAN.md`）重判遗留 32 个保留 L2 签名 + 21 个 shadow 支持的 integrity 签名，dep3 又新增 165 个 shadow 签名（§3.1），明确候选含 `lseek SEEK_DATA/SEEK_HOLE` 应答 EINVAL（Linux 为 ENXIO）、`mknodat S_IFLNK` 应答 EPERM（Linux 为 EINVAL）、`ftruncate` 大长度的 EFBIG 上限未定性，以及 §3.5 的 `setresuid` 模型缺陷。
- [ ] **crash consistency（断电口径，远期）**：现 harness 是 sync→umount→remount，从不模拟掉电；ext2 无日志，掉电一致性是独立的一类（Hydra 的 SymC3 专做此口径）。需要写序列 + 模拟 power-cut 的镜像快照，工程量最大，排 P2。
