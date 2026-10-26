# Asterfuzz：Asterinas 文件系统模糊测试


---

## 一、 Hydra 与 LFUZZ 技术整理

### 1.1 Hydra（SOSP'19）：可扩展的多维变异 + 语义检查框架
Hydra（*Finding Semantic Bugs in File Systems with an Extensible Fuzzing Framework*, SOSP 2019）与 Janus 同组，在其 LKL/AFL 底座上把文件系统模糊测试从“找内存破坏”推广到“找语义漏洞”：输入维度可扩展，检查器维度可插拔。核心组件：

1. **元数据变异器**：元数据包括文件属性，inode等信息，仅占镜像约 1%，输入空间被压缩为纯元数据缓冲区，在其上应用常规 AFL 式变异如位翻转、算术、havoc；校验和重算使变异镜像可以成功mount。AFL 把“元数据 blob + syscall 日志”当作单个扁平 testcase 变异，执行前展开或重建为完整磁盘镜像。
2. **类型感知的 syscall 变异器**：用文件系统工具`istat`离线解析当前镜像得到 FileObject 清单如路径、类型、xattr等，变异器据此取路径生成 image-aware 序列；
3. **边覆盖率反馈引擎**：完整保留 AFL 的反馈回路。
4. **联合语义检查器**：突破传统 Fuzzer“只看内核是否 Crash”的局限，联合运行 Crash Checker、Error Code Checker，对比返回码与 POSIX 规范以及 Mount Consistency Checker，重挂载后校验持久化状态；另附自研崩溃一致性检查器 SymC3。


### 1.2 为什么不能把 Hydra / Janus 直接搬到星绽 OS？
在将上述学术工作迁移到星绽 OS 时，面临四个核心挑战：
1. **无 LKL 用户态库**：Hydra 和 Janus 强依赖 LKL，将 Linux C 内核编译为用户态动态库以实现毫秒级进程内调用。而 Asterinas 是用 Rust 编写的 **Framekernel（帧内核）**，强依赖硬件页表、中断与 `ostd` 底层抽象，只能在真实虚拟机（QEMU/OVMF）中引导运行。
2. **无 `/sys/kernel/debug/kcov` 接口**：Linux Fuzzer如 Syzkaller通过 `ioctl(KCOV_ENABLE)` 采集单线程内核覆盖率（Janus/Hydra 走的是 LKL 插桩 + AFL 位图）；Asterinas 没有 `kcov` 子系统。虽然 `cargo osdk build --coverage` 支持 `minicov`，但 `minicov` 必须在内核**正常关机**时才能通过串口导出 `.profraw`——一旦测试用例触发内核 Panic 或死锁挂起，当轮覆盖率数据即刻丢失。
3. **Rust 内核的 bug 类别与 Linux 根本不同**：UAF、越界、类型混淆这类内存安全 bug 在文件系统层被安全 Rust 结构性排除。实测 `kernel/core/src/fs` 共 54,080 行，0 处 unsafe，残留的内存风险集中在 ostd 硬件层。Janus 赖以产出的“内存破坏→crash”路线因此失效，但 bug 不是变少而是**类别迁移**：panic 类可用性的bug变多，fs 层约 1,100 个 panic 位点，含 549 个 unwrap、97 个 expect、440 个 assert! 和 23 个显式 panic，被非法状态击中即整机 panic，#3866 即此类；release 构建下算术溢出静默回绕，既不 crash 也不报错；语义与持久化类成为 bug 主体。因此 asterfuzz 的主力 oracle 是 L2 errno 语义差分与 L3 重挂载持久化——Crash Checker 的传统作用有所弱化，但仍负责检测 panic 和 hang；另两个 checker 在 Rust 内核上反而更重要。
4. **单 UID 盲区**：传统 FS Fuzzer 以 root 跑全部调用，永远不触发 `EPERM`/`EACCES` 的 DAC 检查，权限逻辑漏洞全部漏掉。



---

## 二、 `asterfuzz` 模糊测试核心能力说明

针对上述痛点，我为星绽 OS 从零设计并实现了 **`asterfuzz`**，具备以下两大核心能力：

### 2.1 能力一：双维协同变异能力
```text
                  ┌──────────────────────────────────────────────┐
                  │           语料库队列 (Corpus Queue)           │
                  │ 保存触发新 minicov 特征的 (ImageDelta, RoleOps) │
                  └───────┬──────────────────────────────┬───────┘
                          │                              │
            ┌─────────────▼─────────────┐  ┌─────────────▼─────────────┐
            │   维度 A：磁盘镜像变异器    │  │  维度 B：多角色序列变异器  │
            │  • 字节级 havoc (>=guard)  │  │  • 96 个命名的系统调用      │
            │  • 块区间跨语料拼接         │  │  • 身份翻转 (setresuid)    │
            │  • guard：只动元数据区      │  │  • 参数类型匹配 + 真实路径  │
            │  • mountable 门：废镜像不进下一代││  • Splice 跨语料序列拼接   │
            └─────────────┬─────────────┘  └─────────────┬─────────────┘
                          └──────────────┬───────────────┘
                                         ▼
                          ┌──────────────────────────────┐
                          │  QEMU (KVM) + guest minicov  │
                          │  插桩 → profdata → features  │
                          └──────────────┬──────────────┘
                                         ▼
                  ┌──────────────────────────────────────────────┐
                  │               五层判定                        │
                  │ L1 panic/hang │ L2 errno │ L3 树+内容+越权   │
                  │ L4 泄漏计数   │ L5 掉电四 case 矩阵           │
                  └──────────────────────────────────────────────┘
```

1. **维度 A（Disk Image 字节级变异）**：
   - **字节级 havoc（syzkaller 式）**：多区域比特翻转、字节加减、块区间跨语料拼接。
   - **`guard` 保护**：从超级块推导出元数据区起点，翻转落点全部在 boot 扇区与组描述符之后 —— 在那里翻一下只会挂载失败，白烧一次什么都观察不到的 boot。
   - **`mountable()` 门**：废镜像不得成为下一代的父代，顶替 syzkaller 的 fsck 前置。
   - **字段级 poke 已退役**：实测结论而非风格选择 —— 四个扰动 fixture 没有一个改变 guest 可见的行为，十个手工几何候选零函数增量（账本 §1c）。
2. **维度 B（系统调用序列变异）**：
   - **96 个命名的系统调用 / 58 个模板 / 56 个模型处理器**，参数按类型建模（`Path`/`Buf`/`Flags`/`Const`）。
   - **身份感知状态机**：`setresuid`/`setresgid` 就在系统调用表里，变异器自动拼出“降权后碰 root 资源”的形状；执行器以 `syscall(nr, a0..a5)` 裸调直击内核，不经 libc。
   - **路径池 + 参数算子**：路径位置只指向镜像里真实存在的路径；`Flags`/`Const` 位置不参与重定向（把 flag 字指向字符串等于把 ASCII 当位掩码读，那是 EINVAL 死路）。
   - **结构算子**：插入、删除、拆分（长度 N 的写变成两个 N/2）、复制、移动、跨语料 `splice`（按本程序状态重建，保证可执行）。


### 2.2 能力二：五层判定 Oracle
Rust 内核把 bug 的主体从内存安全推向语义、持久化与可用性，oracle 组合因此重排：crash 检查退居次要，语义与持久化升为主力。asterfuzz 相对 Janus/Hydra 增加了三个判定层（L3 内容、L4 泄漏、L5 掉电），并把两层越权判定从“模型预测”改为“字节事实”。**权限边界**：多角色 uid 差分，前代 root-only 是其结构性盲区；实证是 `chown:0:1` 越权复现与 PR #4003、`fchmodat:1:0` 差分闭环。**有状态语义模型**：虚拟文件树、fd 编号镜像与角色语义同步推演，可判状态依赖与检查顺序。**shadow replay**：模型失同步后以内核自身应答重建期望态再判持久化，消除级联假阳性。**不依赖模型的两层**：写向与读向越权由内容字节、镜像属主、euid 时间线（`setresuid` 的纯算术）直接判定，模型 errno 缺陷无法污染。

- **L1（Crash / Hang 检查器）**：扫描串口日志中的 `Uncaught panic`、`Kernel panic`、`not yet implemented`、`attempt to divide by zero`、`Triple fault`，配合超时看门狗与墙钟后备捕获死循环与死锁。
- **L2（Linux 语义与特权边界检查器）**：guest 逐条回 `[SX i] <syscall> r=… e=…`。宿主机端 `model.py` 按标准 Linux VFS 语义同步推演虚拟文件树，逐条对账。一旦发现 **“模型预期 `EPERM/EACCES`，但内核返回 `rc=0`”**，立即标记为高危越权（`permission`）。
- **L3（重挂载持久化 + 内容 + 属主不变式）**：序列执行完后 `umount /mnt && mount -t ext2 /dev/vda /mnt`，比对重挂载后的树、每个文件的 **md5 内容**（程序写过的比模型推演，没写过的比 fixture），以及一条属主不变式：非 root 属主的文件内容变了，而 trace 里找不到“以 root 或属主身份写入”的记录，即为越权写。
- **L4（磁盘资源泄漏）**：超级块自由计数 vs 逐位走查位图真值，抓“已分配但无 inode 引用”的块。
- **L5（掉电一致性，移植 Hydra SymC3）**：掉电注入后按“名字提交了吗 / 元数据提交了吗”四 case 矩阵分类，加 rename 依赖链闭合与 nlink 自洽豁免。两处严于上游：case 3 上报“inode 已提交但 dirent 丢失”（htree 类 bug），case 4 拒绝超出 trace 写过的 size（e2fsck 判合法的撕裂写）。

---

## 三、 已经实现的demo

### 3.1 覆盖数据

**数据收集**：覆盖率全部来自 guest 端 `minicov` 源级插桩——QEMU monitor `memsave` 每轮把 guest 内存里的 profraw 计数器落成 blob，`llvm-profdata` 合并后按三个口径记账：
- **函数**：过滤器 `10aster_core2fs` 限定总盘 **19,997 个 fs 函数**；每个 fixture 先跑一次空程序 boot 的baseline，引擎只对增量覆盖做 novelty 判定——“覆盖了多少”与“fuzzer 贡献了多少”分开记账。
- **特征**：region 计数器按 AFL 分桶聚合为 `features_covered`/`fuzzer_added_features`，是语料 keep 与退场的实际反馈信号。
- **行级**：`llvm-cov report` + `tools/linecov.py` 离线归因。


**历史数据**：

| 指标（llvm-cov 行覆盖） | arm A（1h 基线） | arm D（+S1 修复） | arm E（+S1+xattr+镜像池） |
| :--- | :--- | :--- | :--- |
| `block_ptr_tree.rs`（687 行） | 343（50%） | 534–561（78–82%） | **561（81.7%）** |
| `inode/dir/mod.rs`（548 行） | 406（74%） | 411–418（75–76%） | **445（81.2%）** |
| `xattr.rs`（440 行） | 349（79%） | 259–260（59%，退步） | **386（87.7%，全库最高单文件）** |
| ext2 聚合（4,787 行） | 71.3%（未覆盖 1,375） | 77.4%（1,082） | **81.6%（未覆盖 879，−36%）** |
| fs 模块（23,069 行） | 33.1% | 35.6% | **36.9%** |

单实例最好覆盖从 arm A 的 5,553 函数推进到 arm E 的**5,849**。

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
是未来的todo，不是fuzzer 探索失败。




---

### 3.2 bug与crash

#### 类型一：内核崩溃与拒绝服务家族
1. **[已收录官方 Issue #3866] `ext2` 适配层 `root_inode().unwrap()` 内核 Panic**
   - **触发机制**：Fuzzer 的 `gd_alias` 策略将块组描述符 `bg_inode_table` 指向冲突块，挂载后普通用户执行 `mkdir/rm/ls` 触发 `lookup_inode` 返回 `ESTALE`，VFS 适配层 `fs.rs:36` 直接 `.unwrap()` 引发整机 Panic。
   - **状态**：与已收录的上游 issue 一致，未在本仓库复现。
2. **`ext2` 块分配器 `alloc_blocks` 超级块与块组数量失配 `unwrap()` Panic**
   - **触发机制**：畸形镜像篡改 `s_blocks_count` 与块组描述符边界，写入文件分配新块时触发越界 `unwrap()`。
   - **状态**：未在本仓库复现。
3. **`exFAT` FAT 簇链环路导致持续性挂起（Hang）或死循环，CPU 占用率达 100%**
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


---

## 四、 核心思考：如何高效利用 Fuzzer

### 4.1 为什么不能每次 Commit 都完整跑一次 Fuzzer？
现行引擎 KVM实测独占窗口 **7.8 s/exec**，共租窗口 10.9–12.8 s/exec。
- 如果每次 `git commit` 或每个 PR 都从头跑 1,000 轮 Fuzz，单次耗时 **2.2–3.6 小时**（7.8–12.8 s/轮），不仅拖垮开发迭代节奏，而且 90% 的算力都浪费在重复探索未改动代码的旧路径上。

---

### 4.2 方案一：Git Diff 驱动的靶向路由
每次 Commit/PR 触发时，先运行轻量级脚本解析 `git diff --name-only` 与改动的函数名，按改动位置划分**三类靶向测试策略**：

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

1. **行级归因驱动的靶向覆盖窗口**：
   - 若本次 Commit 只修改了 `ext2/inode.rs` 中的 4 个函数，脚本从 `llvm-cov` 行级报表提取这 4 个函数及其调用邻域的文件/行区间，把引擎的 novelty 判据过滤到该子集。
   - **效果**：以变更代码区域的增量覆盖作为 novelty 判据，使语料保留与反馈重点聚焦于变更代码。未触达该区域的变异不会因区域外的新覆盖而进入 `queue/`。
2. **按改动文件自动切换变异维度配比**（已实现：`tools/diff_router.py`）：
   - 修改 `super_block.rs / block_group.rs / indirect.rs` → **Image-Heavy**（`tools/diff_router.py` 实测输出 `image_w 1.0 / syscall_w 0.0`），预算推向镜像字节变异；
   - 修改 `vfs/path.rs / inode.rs / permission` 等身份相关 → **Syscall-Only**（`0.25 / 0.75`），镜像固定在干净 `seed_ext2.img`，预算推向多身份 Syscall 序列；
   - 命中的文件经 `ci/reach.json` 反查到可达的系统调用入口，一并作为靶向清单输出（例：`syscall/fcntl.rs` → `syscalls: [fcntl]`）。

---

### 4.3 方案二：分层探索


| 层级 | 触发时机 | 执行内容 | QEMU 启动次数 | 总耗时 | 解决什么问题 |
| :--- | :--- | :--- | :---: | :---: | :--- |
| **Tier 0：黄金语料打包回放** | **每次 `git commit` / Push** | 不做随机变异！将历史积累并蒸馏后的 `queue/` 精选种子+ 已知 Crash/LPE 最小化 PoC 一次性跑完 | **仅 1~2 次** | **< 45 秒** | 用不到 1 分钟的时间瞬间复现历史最高覆盖（~5,800+ fs 函数 / 12,600+ 特征）并拦截全部已知漏洞回退 |
| **Tier 1：宿主机/内核内极速 Fuzz** | **PR 涉及解析器逻辑时** | 绕过 QEMU 引导，在宿主机 Rust 测试桩或 `#[ktest]` 内存盘上直接调用挂载/解析函数 | **0 次 (进程内)** | **1 分钟 (跑 10 万次)** | 以 **500K/s** 速度瞬间筛出浅层 `unwrap()`、算术溢出与切片越界 |
| **Tier 2：热启动增量短跑** | **PR 合并前门禁** | **绝不从 `seed_0` 重跑！** 直接加载主干持久化的 `queue/` 语料库热启动，結合行级靶向窗口（§4.2）定向跑 15~20 轮变异 | **15~20 次** | **~2–4 分钟（7.8–12.8 s/轮）** | 在已有 ~5,700 函数地板的基础上专门探测 PR 新增分支的语义/权限偏离 |
| **Tier 3：Nightly 长跑 + 语料蒸馏** | **每日凌晨定时或闲时算力** | 全量双维变异长跑 4~8 小时；跑完后使用**集合覆盖算法（Set Cover / `cmin`）**对 `queue/` 去重蒸馏，将新增有效种子提交回仓库黄金语料库 | **500~1000 次** | **4~8 小时（异步）** | 深度挖掘复杂多步漏洞，并持续为 Tier 0/Tier 2 输送高浓缩种子 |

> **语料库蒸馏**：
> Nightly 任务每天自动运行一次最小覆盖集贪心筛选，从数百条规模的 `queue/`中蒸馏出能保住历史覆盖的精选种子，打包成 Tier 0 的单次启动批处理脚本。

---

## 五、 阶段性计划与工程 Todo List

### P0：近期计划（1~2 周）—— 增量回归闭环与存量漏洞收口
- [x] 完成 `asterfuzz` 双维输入。
- [x] 深度专项闭环：四墙诊断 → S1 修复 → xattr 补齐 + 深度镜像池 → arm E 实测 ext2 未覆盖 1,375→879（−36%）、xattr.rs 87.7%、单实例最好 5,849 函数；语义模型补全 + shadow replay，dep3 首场 1h 验证。
- [x] 修复 L2/L3 Oracle 误报，实现基线轮 0 误报并自动检出 `chown/chmod/utimensat/link` 越权。
- [x] **实现 Tier 0 黄金语料打包器**：`oracle/sysexec.c` 新增自描述 TOC（`AFBATCH1`），`tools/mkbatch.py` 建包 —— 实测 12 个种子一次启动 **8.0 s**（PR #3）。
- [x] **实现语料库最小化工具**：`tools/cmin.py` 贪心集合覆盖 —— 真实数据 12 → 保留 9，`features_lost == 0`（PR #6）。
- [x] **提交存量漏洞修复 PR**：`chown` 族已合并（PR #4003）；sticky 删除保护（PR #4031）在评审；GPT panic、ext2 root inode panic、xattr 顺序、fallocate 均已提 issue。

### P1：中期计划（3~6 周）—— Diff 感知路由、快照加速与多文件系统扩展
- [x] **实现 `diff_router.py`**：`git diff` → 逐文件行区间 → 定域（`ci/domain-map.json`）→ 反查可达系统调用（`ci/reach.json`）→ 镜像/程序权重；用真实 diff 验证两个方向（PR #5）。
- [x] **将 `syz` 裸系统调用注入器合入 syscall 程序层**：`ioprio_get`/`move_mount`/`listmount` 三个 glibc 无包装的裸号已进表，实测每条都到达内核（PR #5）。
- [x] **扩展 exFAT 与 OverlayFS 双维变异表**：`tools/exfat_poke.py`（boot 签名/fs 名/FAT 链 + 校验和重算）与 `AFASTYPE` 管道；OverlayFS 上下层切换算子已在探针里验证（PR #5）。
- [x] **补齐 syscall 入口缺口**：inotify 族、fcntl 锁族、`ioprio`/`move_mount`/`listmount` 模板 + 模型语义。实测：`inotify.rs` 0 → **81.2%**、`range_lock` 1.2 → **10.2%**、`notify/mod.rs` 19.8 → **41.2%**（PR #5）。
- [x] **VFS 核心深路径形状强化**：40 跳上限的 symlink 链、255/256 字符名边界、`d1//sub/../sub/deep` 解析、12 层目录嵌套全部实测；`path/dentry.rs` 覆盖 +129 行（36.0 → **55.3%**）。形状以探针形式验证，未进 canary 冻结集。
- [x] **补充资源 oracle**：`oracle/leakcheck.py` + `leak.py` —— 超级块自由计数 vs 逐位走查位图；注入“已分配但无 inode 引用”的块，两个半边都报（PR #4）。

### P2：远期计划（7~12 周）—— CI/CD 落地
- [x] **构建内核内 `#[ktest]` + Mock BlockDevice 极速 Fuzz 层（Tier 1）**：ktest 内核启动后跑 437 个用例（123 passed），新增一个畸形 ext2 超级块的 `#[ktest]` —— 改动在内核树（`ext2/fs.rs` +53 行），不在本仓库（PR 待提）。
- [x] **对接 GitHub Actions 分层流水线**：`l0`/`l1` 已有；`l2-nightly`（继承语料 → 引擎 → cmin 蒸馏 → 单调增长断言 → canary 判定 → issue 草稿）与 `l3-weekly`（新鲜种子 + 严格 oracle 复盘臂）已落地，`actionlint` 零发现（PR #6）。
- [x] **crash consistency 断电**：SymC3 移植完成 —— `CrashState`（fsync 只提交自身 inode + 子项名字、`fdatasync` 不提交 size、`close` 不是边界）+ `tools/crashcheck.sh`（SIGKILL 注入）+ `oracle/crashcase.py`（四 case 矩阵）。验收：干净 cut 判一致、撕裂写判违规，而撕裂写连 `e2fsck` 都判合法（PR #4、#8）。
