# 星绽OS文件系统模糊测试方案（v2）

> 本文取代 `docs/PILOT_PROPOSAL.md`（那份保留为历史：它描述的 TCG 插件覆盖、双模引擎、
> "覆盖反馈负收益"等结论都已被后续实测改写）。本文的每个数字都注明分母、基线与样本量；
> 出处见 §八 的产物清单。

---

## 一、目标与验收标准

**目标**：在 Asterinas（Rust framekernel）上找"不崩溃的错误"——errno 语义错、权限/边界错、
失败原子性破坏、panic 位点。Rust 让内存破坏类基本消失（syzkaller 的 KASAN 路线失效），
剩下的是语义类，必须用差分 oracle 而不是崩溃 oracle。

**判定层（三层，互相独立）**

| 层 | 判什么 | 依据 |
|---|---|---|
| L1 生存性 | panic / 挂起 | 串口日志（`Uncaught panic`、`unwrap` 位点…）+ 150 s 看门狗 |
| L2 差分 | guest errno ≠ 模型预期 | `model.py` 逐 op 预测（40+ 系统调用的可执行语义模型） |
| L3 完整性 | 重挂载后树/数据与模型不一致 | guest 在**重新挂载后**再列一遍目录树，与程序运行前的参照视图比对 |

**验收标准（可复核）**

1. 每条发现能归约成一条最小程序 + 一句"模型期望 vs guest 实测"（例：`chown:1:0`——
   非特权用户改他人文件属主，Linux 答 `EPERM`，guest 答 0）。
2. 每个覆盖率数字有分母与基线（"覆盖了 5,259 个 FS 函数"必须能说出"共 19,997，
   其中 4,654 是单张 pristine 镜像的 harness 基线，5 张镜像的池基线是 4,656"）。
3. 每次对照实验有 n、有同一 ISO/种子/预算，且离线工具能独立复算引擎的数字。

---

## 二、系统现状

**执行模型**：一次执行 = 一次完整 QEMU/KVM 启动（q35 + OVMF，双 virtio-blk：
被测盘 `/dev/vda`、负载盘 `/dev/vdb`）。guest 的 init 脚本固定做六件事：

```
mount ext2 /dev/vda /mnt → ls -laR(参照 LS0) → /bin/sysexec 执行 AFS1 程序
→ sync → umount → 重新 mount → ls -laR(复检 LS) → poweroff
```

`LS0` 与 `LS` 的差异就是 L3 判定的输入；程序是原始系统调用字节流（不是 shell 脚本），
路径相对挂载点（`d1/big1` 这种）。

**输入（程序）**：AFS1 序列化格式；40+ 文件系统相关系统调用模板，参数带类型门
（flags 的合法位域与互斥关系、`O_ACCMODE` 的 one-of-N）；路径从**镜像解析出的真实路径池**取
（open 从"必然 ENOENT"变成"必然命中真实对象"）；每个 open 强制 `O_NONBLOCK`（消 FIFO 阻塞假阳性）；
变异算子：结构类（insert/delete/split/duplicate/move，50%）+ 参数类（路径重指/变量重指/
`ret_index` 改指/字面量/flags 门控取值，50%）。

**覆盖（唯一机制：guest 内建 minicov）**：内核以 `--coverage` 构建；每次启动在退出前打印
`#### Coverage: <ptr> <len>`，引擎经 QEMU HMP monitor `memsave` 导出 profraw，`llvm-profdata`
解析成特征——**函数入口计数 + 每个 block/region 计数，各自按 AFL `count_class_lookup8` 分桶**，
特征 = (函数, 计数器, 桶)。按 `10aster_core2fs` 前缀过滤到 FS 模块。覆盖是**确定性的**：
同一程序两次 boot 的特征集差异为 0（含分桶，实测）。

**调度与归因**：AFL 队列纪律（轮转遍历池、保留项追加、种子永远在轮换里）+ 供体 splice
（把别的池成员用过的调用拿过来、用本程序状态重建参数）；`ASTERFUZZ_SCHEDULE=random` 可复原旧规则。
每个池内镜像的**空程序 boot 预先扣除**（多 blob 基线），镜像可归因的覆盖不会记到程序头上。

**判定与覆盖解耦**：每个输入都跑 oracle（与是否保留无关）；findings 按签名去重。

**吞吐**：KVM ~7 s/boot（单实例 300 s ≈ 43 boots）；覆盖管道开销 ~1.8 s/boot（其中
`llvm-profdata` 解析实测 0.29 s，其余是 14 MB blob 的 memsave/读回/等待）；64 核宿主上
每实例约 1 vCPU，**并行 ~20 实例**在能力范围内（每实例已有独立 `WORKDIR`/`FIXDIR`/`MON_SOCK`）。

**已删除的东西**（不是"关闭"，是删掉）：TCG 插件式覆盖（边位图 + ranges/`fncov` + `.edges` 落盘）
——插件回调在 KVM 下从不触发，构建机上根本没有插件，选中它只会打一行 `running blind`
并报一条平坦的曲线；libAFL 的 feedback/observer/state 随之删除，只剩 `Input`/`Mutator`
三个词汇。没有 `ASTERFUZZ_MINICOV` 时现在是**显式 BLIND**（首行警告 + 汇总行标注），
作为对照臂保留。

---

## 三、已确立的结论（都带数字）

### 3.1 内核缺陷

| 类别 | 缺陷 | 判定层 | 状态 |
|---|---|---|---|
| 自动变异发现 | `fallocate` mode 0 虚报成功（Linux `ENOTSUP`）、mode 3 打洞被拒（Linux 成功） | L2+L3 | 双向均已自动捕获 |
| 自动变异发现 | 非特权 `chown` 改他人文件属主成功（Linux `EPERM`） | L2 | 自动捕获，链由变异自行构造（`setresuid` 降权在前） |
| 自动变异发现 | `removexattr` 移除未设置的 POSIX ACL 名返回 `EINVAL`（Linux 0） | L2 | 11 次启动内命中 |
| 定向用例钉住 | `setxattr` 属性名前缀校验早于路径解析 | L2/L3 | 已写内核补丁 |
| 定向用例钉住 | `fchmodat`/`utimensat` 非特权篡改他人 mode/时间戳返回成功 | L2 | canary 钉住 |
| 定向用例钉住 | sticky 目录中普通用户 `unlink` 被拒但误报 `EACCES`（Linux `EPERM`） | L2 | canary 钉住 |
| 盘上解析边界 | `parse_gpt` 对 4 种畸形 GPT 头 panic（除零 ×2、unwrap ×2） | L1 | 已命中 |

### 3.2 覆盖率记账

- 整核函数覆盖（37k）是**启动噪声**：其中 63% 是 `alloc`/`raw_vec`，FS 模块只占 13%。
- FS 模块（`10aster_core2fs`）**分母 19,997 个函数**（按去重函数名计；同名多 codegen-unit
  行会多算 ~20%）。
- **harness 自身基线 4,654 个函数 / 6,321 个特征**：一次空程序启动（mount + `ls -laR`）就达到这个数。
- 10 条种子 4,889；300 s 运行（43 boots）4,900–5,260；池基线（5 张镜像各一次空程序 boot）8,090 特征。
- **行级覆盖已打通（§3.6）**：FS 模块 23,069 行插桩 / 33,945 个区域；单 boot 21.4% 行、
  1 小时整轮 33.1%，但 5,977 行（26%）在本 harness 里结构上不可达——**可达分母下 44.3%，
  被测的 ext2 71.3%**。以后所有覆盖率声明都报可达分母。

### 3.3 覆盖引导：结构缺陷已修，收益在现有预算下测不出来

修掉的四个**逻辑缺陷**（对照 AFL/Janus）：函数布尔量 → 分桶特征；池尾偏好 → AFL 队列轮转；
无重组 → 供体 splice；镜像功劳错记 → 按镜像基线。机制层面逐条验证过（保留的输入第一次成为
有效父代：保留父代迭代产出 267/43/424/46/3 个新特征，旧设置 10 次全 0；离线工具与引擎逐特征一致）。

但 **n=5 的配对对照测不出收益**：引导臂均值 +380 函数 vs 不引导 +353（配对差值
+361/−38/+20/−216/+11，均值 +28，sd ≈ 205），findings 8/9/9/12/10 vs 7/12/9/9/14。
结论：**43 boots/臂的预算下，结果由 1–3 个"成块解锁"支配**；此前两个方向的结论
（"少 326 个函数"、"多 361 个函数"）都是单次抽签。引导保持开启（不多花 boot），但不挂覆盖率声明。

### 3.4 镜像维度：不是覆盖率杠杆，是内容提供者

- 10 张几何镜像（深目录/1500 项目录/边界尺寸/6 MB 文件/300 硬链接/长符号链接链/带 xattr/20 MB 文件）
  **全部低于 pristine，没有一个新增函数**；`pristine + 300 个空文件` 与 pristine 的覆盖集合**逐字节相同**。
- 唯一的自变量是**走过的 inode 数**（覆盖只在 12、16–18、~200 处台阶跳变——fs 层 per-block-group
  inode 缓存 `BTreeMap<u16, Arc<Inode>>` 的节点/层级阈值）；文件大小、空洞、xattr 块、硬链接数、
  目录大小对函数覆盖**不可见**，因为一次 boot 只 mount + 列目录，从不读文件数据、也不读 xattr。
- 但把程序换成"会读数据"的形状，收益立刻出现（每个 1 boot）：`getxattr`+`listxattr`
  **+104 个函数**（整个 `ext2::xattr::*` 读取路径）；读文件越过直接块 +8…+52（`read_at`、块映射）；
  读一个不存在的路径（对照）只 +1。**"镜像带内容 × 程序去消费"才是杠杆**——Janus 的联合探索
  在本内核上的数字化版本。

### 3.5 模型侧待修（影响判定可信度）

`setresuid` 语义未建模（模型 `EPERM` / guest 0，触发 "model state differs" 使同程序后续 op 判定作废）；
`utimensat` `times=NULL` 应走写权限路径（Linux `EACCES`，模型答 `EPERM`）；模型不知道继承的
fd 0/1/2、不做 fd 32 位截断、不校验字面量缓冲指针（应 `EFAULT`）。这四类当前贡献了发现集里
约 4 个签名族（`openat:9:*`、`close:9:0`/`fsync:9:22`、`statx:0:14`、`utimensat:0:1`/`setresuid:1:0`）。

### 3.6 行级覆盖：能力、流水线、数字

**能力**：内核侧是 minicov crate 的 `capture_coverage`（`ostd/src/coverage.rs`），写 LLVM
**raw profile**（magic `ff6c70726f667281`，raw 格式版本 **10**），计数器即区域计数；计数器到
"文件:行:列"的映射在插桩 ELF 的 `__llvm_covmap`/`__llvm_covfun` 段里。我们手上的
`kernel/cov_kernel.elf` 与 `cov5.iso` 内 `/BOOT/ASTERINA.ELF` **逐字节相同**
（md5 `4b2e39aa…`，55,073,600 字节），所以行级映射可用。

**工具坑（一次性的）**：读工具必须来自 raw profile 版本还是 10 的 LLVM——**2026-07-07 的
1.99.0-nightly `llvm-tools` 能读**；07-14 及以后、系统 LLVM 18/23 全部报 `bad magic`
（`expected version = 11`）。已装 `llvm-profdata-0707` / `llvm-cov-0707`（来自官方 nightly 发行：
`static.rust-lang.org/dist/2026-07-07/llvm-tools-nightly-x86_64-unknown-linux-gnu.tar.xz`，
sha256 `f93f3e73…`，与当日 manifest 一致；配现成的 `libLLVM.so.22.1-rust-1.99.0-nightly`）。`llvm-cov` 不直接吃 raw profile，流程是
`llvm-profdata merge`（0.56 s/blob）→ `llvm-cov report`（1.2 s）；汇总用 `tools/linecov.py`。

**数字**（`kernel/core/src/fs`，arm A = 新引擎单实例 1 小时 462 blobs 合并）：

| | 文件 | 插桩行 | 覆盖行 | 行覆盖 | 区域覆盖 |
|---|---|---|---|---|---|
| 单 boot（一条种子） | 167 | 23,069 | 4,933 | 21.4% | 19.4% |
| arm A 整轮 | 167 | 23,069 | 7,633 | 33.1% | 31.0% |
| arm A · 只算可达子集 | 136 | 17,092 | 7,570 | **44.3%** | 41.5% |
| arm A · 只算 ext2 | 20 | 4,787 | 3,412 | **71.3%** | 64.7% |
| **整轮 campaign（20 实例合并）** | 167 | 23,069 | 8,141 | **35.3%** | 33.4% |
| campaign · 可达子集 | 136 | 17,092 | 8,082 | **47.3%** | 44.8% |
| campaign · ext2 | 20 | 4,787 | 3,757 | **78.5%** | 72.4% |

**26% 的行不可达是结构性的**：`exfat` 2,547 行 @0.4%、`virtiofs` 1,521 @0.6%、
`overlayfs` 919 @1.0%、`devpts` 462 @1.9%、`pipe` 319 @1.9%、`rootfs.rs` 91 @0%、
`configfs` 118 @9.3%——没有镜像可挂、init 里没有这些 mount、syscall 模板里没有 `pipe`。
这与函数级是同一个教训（19,997 里有 4,654 是 harness 基线）：**分母必须写清楚**。

**粒度口径**：dump 里的 `Block counts` 是计数器数组（按**区域**索引，区域是源码范围，不是
CFG 基本块；CFG 块/边是已删除的 TCG 插件那一套）。FS 模块 **33,945 区域 / 23,069 行 = 1.47**，
即分支密集的行会挂多个区域——这就是"比行细"的地方（能分辨行内控制流）；反方向是一个区域
跨多行，所以两者不是严格细化关系。区域覆盖严格低于行覆盖（行只要有一个区域跑过就算覆盖）。

**用途**：离线报告与归因（逐文件/逐行、未覆盖热点清单）、以及 CI"按改动路由"所需的
地址↔行映射（旧提案里 TCG 插件用 `fs_ranges.txt` 做的事，现在由 llvm-cov 在 KVM 数据上完成）。
它**不进每 boot 反馈**（1.8 s/次），也不需要：我们做 novelty 用的区域计数已经比行细。

**下一步的两个靶子**（都来自这张表）：① 把不可达变成可达（Tier 2-H：overlayfs 挂载、`pipe`
模板、exfat 镜像）；② 推 ext2 剩下的 28.7%——未覆盖集中在
`inode/block_manager/block_ptr_tree.rs`（17% 覆盖）与 `inode/dir/mod.rs`（15%），
即块分配/间接块映射与目录变更路径，正是 §3.4 里"数据消费形状"能打开的（行级已证：
`xattr.rs` 19→349 行、`block_ptr_tree.rs` 118→343 行）。

---

## 四、开放问题（按优先级）

| # | 问题 | 性质 |
|---|---|---|
| P1 | **预算太小**：43 boots/臂，任何结论都被 1–3 个事件支配 | 测量能力，不是搜索能力 |
| P2 | **两个维度不互相消费**：(image, program) 不成对、不可遗传；镜像是抽出来的环境参数而不是 testcase 的一部分 | 设计（Janus 的核心是成对 testcase） |
| P3 | **种子里没有"数据消费"形状**：模板里有 `read`/`getxattr`/`getdents64`，种子没有；已实测这是镜像内容变成覆盖的唯一通道 | 输入工程 |
| P4 | **oracle 两处模型错误**（§3.5）会污染同程序后续判定 | 判定正确性 |
| P5 | 覆盖率声明与发现声明必须分开，且单次运行不得下结论 | 纪律（本会话已两次撤回） |
| P6 | **覆盖率分母里 26% 结构不可达**：exfat/virtiofs/overlayfs/devpts/pipe/rootfs/configfs 共 5,977 行，本 harness 没有对应镜像、挂载或 syscall 模板 | 输入维度缺失（不是 fuzzer 能力） |

---

## 五、下一步（分档，含成本/预期/验收）

### Tier 1 — 本周，只加执行、不改设计

| 项 | 做法 | 成本 | 预期 | 验收 |
|---|---|---|---|---|
| **A. 并行实例** | 20 实例 × 300 s，每实例独立 `WORKDIR`/`FIXDIR`/`MON_SOCK`，`-seed` 不同 | ~10 分钟墙钟 | ~860 boots（vs 43） | guided/measure 各 ≥20 臂的配对差 + 置信区间；能分辨 ±5% 级效应 |
| **B. 读形状种子** | 把 reader 程序加入种子集（`open`+跨 offset `read`、`getxattr`+`listxattr`、`getdents64`），配内容镜像（`geom/` 里已有） | 半天 | 种子轮并集 4,889 → ≥5,000（其中 +104 已实测） | 并集增量可复算；findings 出现新签名族 |
| **C. 模型修复** | 纯 Python：`setresuid` 语义、`utimensat` 权限路径、fd 0/1/2 与 32 位截断、字面量缓冲 `EFAULT` | 一天 | §3.5 的四族签名从发现集消失 | 五条已审计 bug 仍在；四族消失且无新增误报 |
| **D. 行级报告进流程** | `llvm-profdata-0707 merge` → `llvm-cov-0707 report` → `tools/linecov.py`；覆盖率一律报可达分母，产出逐文件/逐行表与未覆盖热点 | 零 boot 成本 | 每轮有一份"可达分母 + ext2 + 热点"报告 | 行数可离线复算；未覆盖热点清单成为下一轮靶子 |

### Tier 2 — 两周，结构性

| 项 | 做法 | 验收 |
|---|---|---|
| **E. (image, program) 成对** | testcase 存 pair、镜像进语料（Janus `afl-image-syscall` 形态）；镜像 fitness = 空程序校准 boot 的覆盖，程序 fitness = 该镜像上的增量 | 成对语料在"内容 × 消费"上产生**非零**的镜像维度收益（当前 ≈0） |
| **F. 形状 novelty / 字典阶段** | 引导单位换成"未见过的 (call, 关键字段类别)"；对未试过的模板做一次确定性的插入枚举 | 每 boot 的"新形状数"进日志；n≥20 下引导臂超过不引导臂 |
| **G. 大解锁归因** | 对 Δ≥阈值 的程序做有界 ddmin（≤12 boots），把最小解锁形状沉淀为种子 | 每个大解锁产出一条可复跑复现的最小形状 |
| **H. 可达面扩展（按成本排序）** | ① overlayfs：在 guest init 里对已挂载的 ext2 树做 lower/upper 叠加（不需要新镜像）；② `pipe`/`pipe2` 进 syscall 表（模板 + 模型 handler）；③ exfat 镜像（需 `mkfs.exfat` 造镜像并挂载；L2 判定会弱，以 L1/L3 为主） | 919 / 319 / 2,547 行从"不可达"变"可达"；验收是这些文件的行覆盖从 ~0% 起来 |

### Tier 3 — 一个月，吞吐天花板

| 项 | 做法 | 预期 |
|---|---|---|
| **I. 批量/快照** | guest 循环跑 K 个程序（per-program marker + 镜像 rollback）或 QEMU savevm/loadvm | 程序吞吐 ~K×；启动 7 s → <1 s |
| **J. 移除 libafl 依赖** | 只剩 `Input`/`Mutator` 三个词汇在用；换成本地定义后 110 个 crate 的离线 vendor 树可整删 | 离线构建几乎零依赖 |
| **K. oops 模式** | `PANIC_ON_OOPS=false`（一行 + 重编）→ panic 变按线程事件 | 一次启动捕获多个 panic；附带幸存性/善后/泄漏三类新 oracle |

---

## 六、判定可信度纪律（本会话的教训，写进流程）

1. **每个数字要有**：分母、基线、样本量、以及离线工具的独立复核（引擎 ↔
   `tools/fsreplay.py` / `tools/blobfeatures.py` 逐项一致）。
2. **单次运行不得下结论**。本会话两次撤回（"引导少 326 个函数"、"引导多 361 个函数"）
   都源于单次抽样。
3. **"跑得动"与"判得准"必须分开验证**（旧提案 §3.3 的两个故障是同一类：指标在变，
   但指标不代表它声称的东西）。
4. **每个修复都要能单独关闭/对照**：`ASTERFUZZ_SCHEDULE=random`、`COV_MEASURE_ONLY`、
   `FIXTURE`、`NO_FIXBUILD`、`COV_BASELINE`（多 blob）就是为此存在。
5. **可复现性入口**：同 ISO、同种子、`-seed 0`、固定镜像池（确定性 fixture 生成），
   跑完的 blob 全部落盘，任何覆盖声明都能离线重算。

---

## 七、与 CI/CD 的融合（沿用旧提案的分层，两处更新）

分层不变：**L0**（每次 PR，≤5 分钟：oracle 纯 Python 回归 + 1 次启动冒烟）→
**L1**（每次 merge，~20 分钟：~50 条程序的固定基准集确定性重放，对照已知分歧清单）→
**L2**（每夜：增量 fuzzing，语料与内核 commit 绑定）→ **L3**（每周/发布前：换新镜像、
更长预算、语料晋升）。

**两处更新**：

1. 旧提案的"覆盖 diff 感知路由"依赖 TCG 插件的地址区间过滤——插件已删。替代方案：
   按 **FS 子模块的函数名前缀**路由（`10aster_core2fs8fs_impls4ext2` 等可解析），
   或 Tier2-F 的"形状级 novelty"。而**行级映射现在由 llvm-cov 提供**（§3.6：`llvm-cov
   report/export` 直接给"文件:行"级计数），所以"改动文件/行 → 定向加压"这条路是通的。
2. L1 的差分重放现在有**确定性保证**（同一程序两次 boot 覆盖差异为 0，已实测），
   50 条基准集 ≈ 50 boots ≈ 6 分钟（KVM），比旧提案的 TCG 估算快 3–4 倍。

其余旧提案条目仍然有效：已知分歧清单（集合差才能当门禁）、oops 模式（现列 Tier 3-K）、
快照恢复（Tier 3-I）、agent 调度变异算子。

---

## 八、产物与复现入口

| 类别 | 位置 |
|---|---|
| 引擎 | `engine/`（Rust，无 TCG 路径；`cargo build --release --offline`，离线 vendor 见 README） |
| oracle/模型 | `oracle/`（`model.py`、`oracle.py`、`program.py`；`engine/oracle_bridge.py` 为引擎侧入口） |
| 离线复核工具 | `tools/fsreplay.py`（函数级并集）、`tools/blobfeatures.py`（特征级，`fn=fn/region/all` 三种模式）、`tools/linecov.py`（行级汇总：FS 模块/可达子集/逐子系统） |
| 行级覆盖工具 | 宿主机 `llvm-profdata-0707` / `llvm-cov-0707`（2026-07-07 的 1.99.0-nightly llvm-tools，唯一能读 raw profile v10 的一批）+ `kernel/cov_kernel.elf`（= ISO 内内核，md5 一致） |
| 行级报告 | `/tmp/rep_1.txt`（单 boot）、`/tmp/rep_A.txt`（arm A 整轮）；流水线 `merge → report` |
| 实验脚本 | `tools/ab_arms.sh`（三臂）、`tools/covfix_ab.sh`（引导 A/B）、`tools/mkgeom.py`+`geom_*.sh`（镜像铸造/校准/扫描/读实验） |
| 实验数据（14 上） | `ab_*`（三臂）、`geom*/cal_*/rd_*`（镜像维度）、`cf_*`（引导 A/B，含 n=5）、`nr_A`/`nr_B1..15`/`nr_C1..4`（新引擎 campaign，20 实例 1 小时）+ `nr_collect/`（并集与 319 签名表） |
| 账本 | `docs/FINDINGS_LEDGER.md`（§1b 信号、§1c 镜像维度、§1d 内容提供者、§1e 引导修复与 n=5、§1f 新引擎 campaign、§1g 行级覆盖） |

---

## 参考资料

- **Janus**：Fuzzing File Systems via Two-Dimensional Input Space Exploration，IEEE S&P 2019
  ——[论文](https://taesoo.kim/pubs/2019/xu:janus.pdf) · [代码](https://github.com/sslab-gatech/janus)
- **Hydra**：Finding Semantic Bugs in File Systems with an Extensible Fuzzing Framework，
  SOSP 2019 / TOS 16(2)——[代码](https://github.com/sslab-gatech/hydra)
- **AFL / libFuzzer**：命中次数分桶（`count_class_lookup8`）与队列调度，本文覆盖信号与调度的直接来源
- **syzkaller**：内核模糊测试的工业基线（崩溃 + sanitizer 路线）
- SyzAgent、KnitFuzz：LLM 引导的内核直接模糊测试（用于 Tier 3 的 agent 调度设想）
