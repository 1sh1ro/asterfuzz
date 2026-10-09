# 星绽OS文件系统模糊测试方案

## 面向 Rust 内核的文件系统模糊测试：asterfuzz

## 一、背景：文件系统模糊测试

### 1.1 为什么文件系统值得专门的 fuzzer

文件系统是内核里状态最复杂、输入面最宽的子系统：

- **输入是二维的**。一维是系统调用序列；另一维是文件系统镜像。
- **状态是持久的**。一个 bug 的后果不止于崩溃，还包括数据丢失、
  权限逃逸、断电后无法恢复——这些"不崩溃的错误"恰恰最难被发现。
- **历史漏洞密度高**。Linux 文件系统栈常年是 CVE 重灾区，syzkaller
  的存量报告里文件系统相关占比长期名列前茅。

### 1.2 Oracle的演化


1. **崩溃oracle**：内核崩了才算crash。漏掉一切silent error。
2. **sanitizer**：KASAN/KCSAN 等插桩在崩溃发生
   之前捕获内存破坏。对 C 内核是主力，但仍然只能看见内存安全类。
3. **语义oracle**：不崩溃的 bug 也是 bug——把执行结果与标准参照做比对。这是唯一能抓到"错误码不对、状态被
   错误修改、一致性被破坏"这类问题的路线，本方案用的就是它。

### 1.3 主要参考论文

**Janus（IEEE S&P 2019，"Fuzzing File Systems via Two-Dimensional
Input Space Exploration"，Xu/Moon/Kashyap/Tseng/Kim）**——第一个同时探索二维输入空间的反馈驱动 fuzzer：用文件系统感知的变异器改写
**镜像元数据**（构造"合法但罕见"的盘上结构），同时用覆盖反馈变异
**系统调用序列**。在 8 个 Linux 文件系统上找到约 100 个崩溃、32 个
CVE。工程上它跑在 LKL（Linux Kernel Library，进程内 LibOS）之上，
因此获得 AFL 级的 fork 吞吐；oracle是崩溃 + 编译器插桩。

### 1.4 迁移到星绽要做哪些工程

这两套工具都不能拿来就用——它们与 Linux 测试基建深度绑定（LKL 端口、
gcc 插桩、ext4/btrfs 解析库、Ubuntu 18.04 环境）。星绽是一个 **Rust
实现、面向 QEMU、无 LKL 形态**的内核，迁移等于把"输入构造、执行、
覆盖反馈、判定"四层全部重做。

---

## 二、目前实现的demo

### 2.1 迁移的核心理由：Rust 改变了 bug 的分布

Rust 的所有权系统在编译期消灭了 safe 代码里的
UAF/越界/野指针——syzkaller 赖以为生的 **KASAN 类oracle在星绽os上基本
失效**。但 bug 总量并不因此变少：

| bug 类 | C 内核 | Rust 内核 | 对策 |
|---|---|---|---|
| 内存破坏 | 主要 | safe 代码基本消失 | oracle重心转移 |
| panic 类（unwrap/断言/下标） | 少（NULL 检查习惯） | **多**——panic 就是 Rust 的 NULL deref | L1 强化 + panic 位点定位 |
| errno 翻译 | 直接传 | 内部错误枚举→errno 翻译表，新的高发区 | 模型差分 L2 |
| 失败原子性 | 有 | 有（RAII 不跨系统调用回滚） | L3 强化 |
| panic 可恢复性 | 不存在此概念 | **语言级 unwind，按线程可捕获** | 独有 Oracle 机会 |

至今的全部内核发现里零个内存安全类，全是 panic（`parse_gpt` ×4）、errno 翻译错
（`fallocate`）、权限校验缺失（非特权 `chown` 改属主）、纯逻辑
（xattr 顺序、`removexattr` ACL）。测 C 内核的工具抓不到这些类，
测 Rust 内核必须用新的oracle。

星绽内核本身也在密集开发。上游全量 4589 个提交（2022-05 至2026-09，合并 2026-07 目录重组前后的路径）里，FS/VFS/syscall 层合计972 个、占 21.2%——每 5 个提交就有 1 个在改文件系统；2025-11 以来月均 40–73 个提交；errno 返回相关代码被 100 个提交修改过。fuzzer面对的是一块持续变化的语义接口面，这是第四章分层设计的现实依据。

### 2.2 demo实现细节

**执行层**
1. **双模式覆盖率反馈引擎**：
   - **TCG 细粒度边覆盖**：在 QEMU TCG 翻译层做基本块与边计数（512 KiB 共享内存），支持按 FS/VFS 地址区间过滤，对内核完全零侵入。
   - **KVM 硬件加速 + 内核原生 minicov 覆盖**：利用星绽原生 `ostd::coverage` 插桩（`cargo osdk build --release --coverage`），在系统退出前向串口打印覆盖率缓冲区指针。执行器通过 QEMU HMP Monitor socket 实时导出 profraw，集成 LLVM profdata 流式解析提取已执行函数集（全核 14.7 万函数中实时追踪 3.5 万+已执行函数），以增量新函数作为 novelty 反馈驱动语料库演化。单次执行由 TCG 的 ~22 秒缩减至 ~11 秒，吞吐提升一倍。
2. **LibAFL 0.13 引擎（Rust）**：语料池、`MaxMapFeedback` / 函数集合 novelty 准入判定、双维变异调度。
3. **全量启动执行器**：每次执行一个完整 QEMU 启动（q35 + OVMF +
   双 virtio-blk：被测盘与负载盘分离），结构化抓取退出码与串口 console 返回值。

**输入构造层**
4. **系统调用变异算子生成**（Python 生成 + Rust 变异），40 余个
   文件系统相关系统调用，参数带类型门（flags 的合法位域、互斥关系）。
5. **路径感知的测试用例构造**：生成器的路径变量不再随机字节，而是**从种子
   镜像解析真实路径进路径池**——随机 open 从"必然 ENOENT"变成"必然
   命中真实对象"。
6. **语义对账层**：`O_CREAT`/`O_EXCL` 按路径存在性对账（存在删
   `O_EXCL`、不存在补 `O_CREAT`）；每个 open 强制 `O_NONBLOCK`——
   后者是为了消一类假阳性：镜像自带 FIFO，阻塞打开吃掉 150 s/次
   并被记成"内核挂起"——修复前的诊断轮里有 5 次假挂起，最终完整运行
   挂起为 0。
7. **种子镜像工程 `mkseed2`**：8 MB ext2，8 个块组、权限阶梯（0000
   到 0755 + setuid/setgid）、sticky 目录、root-only 子树、5 名硬链
   组、真实 xattr、FIFO、socket、7 类符号链接。**同一程序对常规 12 inode 镜像 1755 边、对本镜像 2152 边（+22.7%）**。


**判定层（Oracle）**
8. **符号模型 `model.py`**：40+ 系统调用的可执行 POSIX/ext2 语义模型，
   逐 op 预测 errno，维护描述符表/凭据/树状态。
9. **三层判定**：L1 生存性（panic/挂起，按位置去重）、L2 差分
    （guest errno ≠ 模型预期）、L3 完整性（重挂载后目录树比对模型树）。
10. **质量验证管线**：冻结语料 A/B 重放，确保可复现性。



---

## 三、能测出什么 bug

### 3.1 已确认的内核 bug 与检出路径

根据检出路径与自动化可达性，当前确认的内核缺陷分为三类：

| 类别 | 具体缺陷表现 | 判定层 | 发现方式 / 产出 |
|---|---|---|---|
| **Fuzzer 自动变异发现** | `fallocate` mode 0 虚报成功却未预分配（Linux 答 `ENOTSUP` 95）；mode 3 `PUNCH_HOLE\|KEEP_SIZE` 打洞被拒（Linux 成功） | L2+L3 | Fuzzer 运行自动变异捕获（两向均命中） |
| **Fuzzer 自动变异发现** | `chown` 非特权用户跨属主修改他人文件 Owner 直接成功（Linux 答 `EPERM` 1） | L2 | Fuzzer 运行自动变异捕获 |
| **Fuzzer 自动变异发现** | `removexattr` 移除从未设置过的 `system.posix_acl_access` 返回 `EINVAL`（Linux 答 0） | L2 | 变异自动复现，11 次启动内命中 |
| **定向语义用例钉住** | `setxattr` 属性名前缀校验早于路径解析（参数校验顺序颠倒） | L2/L3 | 差分 Canary 用例钉住 + **已编写内核补丁** |
| **定向语义用例钉住** | `fchmodat` / `utimensat` 非特权用户篡改他人文件 mode 与时间戳返回成功（Linux 答 `EPERM`/`EACCES`） | L2 | 差分 Canary 用例钉住 |
| **定向语义用例钉住** | root 属主 sticky 目录中普通用户 `unlink`/`rmdir` 虽被拒但误报 `EACCES`（Linux 答 `EPERM`） | L2 | 差分 Canary 用例钉住 |
| **定向语义用例钉住** | ext2 根 inode 被删（`links_count=0`）时挂载路径 panic（VFS 适配层 `unwrap()`，上游 #3866） | L1 | 镜像变异定向 Canary 钉住 |
| **盘上解析边界测试** | `parse_gpt` 对 4 种畸形 GPT 头全部 panic（除零 ×2、`InvalidArgs` unwrap ×2），Linux 报解析失败安全退出 | L1 | 畸形分区表测试用例命中 |

### 3.2 实测覆盖率与吞吐

- **TCG 边覆盖模式**：运行 400 轮：33 条有效语料、边并集 3538、0 挂起、0 启动失败，平均约 22 秒/次完整启动。
- **KVM minicov 原生函数覆盖模式（tabby-14，完整 1 小时实测）**：
  - **启动吞吐**：3600 秒预算内完成 **501 次完整启动**（尝试 517 次），**7.2 秒/次**，
    较 TCG 的 ~22 秒/次提速约 3 倍。

#### 先说清楚这个数是什么：blob 是真实的代码覆盖，但引擎只用了最粗的一层

**内核里编进去的是真的代码覆盖插桩**（LLVM source-based coverage），一次启动的 blob 里有两层数据：

| 层 | 数量 | 说明 |
|---|---|---|
| 函数条目 | 147,831 | 每个函数一条记录 |
| 声明的计数槽位 | 214,014 | = 147,831 个函数入口计数 + 66,183 个函数内区域（region）计数 |
| 区域计数中非零的 | 8,414 | 未走到的分支区域为 0 |
| 最大计数值 | 1,454,010 | 计数器远宽于 8 位，不存在饱和 |

**但 `parse_profraw_hits` 只取 `Function count > 0`**，也就是"这个函数被进入过没有"，
把它哈希成一个布尔集合。同一份 blob 里的 `Block counts`（区域计数）**完全没被读取**——
外层循环只匹配函数名行和 `Function count:` 行。

所以准确的说法是：**采集到的是真的代码覆盖，使用的信号是函数级布尔覆盖**，
是这份数据里最粗的一层。同一次导出里还躺着 66,183 个区域计数，一个字节都不用多花就能用。

需要说明的是这一层在本构建里本来就偏薄：**147,831 个函数里有 114,250 个（77%）只有入口
计数、没有任何区域计数**（大量单态化后的叶子函数，加上内联折叠）。有区域计数的命中函数是
11,294 个，其中 6,357 个至少有一个区域非零。所以改用区域计数能把信号变细，但不会变成行级覆盖。

粒度上和 syzkaller 的差距也要说清楚：KCOV 记录的是**每执行一个基本块一个 PC**，
其全集是内核的基本块；我们能用的是 147,831 个函数位。函数级严格粗于基本块级。

#### 其次：整核函数数不是文件系统覆盖率

引擎报出的"覆盖 37,057 个函数"是**整个内核**的函数并集，它误导性很强。
对一次典型启动（blob 400）逐符号归因：

| 归属 | 已覆盖 | 占比 |
|---|---|---|
| `alloc` crate / `raw_vec` / 容器增长 | 22,695 | **63%** |
| `aster_core::fs` | 4,763 | 13% |
| `aster_core::net` | 1,419 | 4% |
| `aster_core::sched` | 350 | 1% |
| `aster_core::syscall` | 216 | 0.6% |
| 其余（core / ostd / 驱动 / ACPI 等） | ~6,500 | 18% |
| **合计** | **35,965** | |

**热启动基线 35,577 里几乎全是"内核启动"本身**——分配器、页表、调度、驱动探测、
initramfs 解压。换句话说，这个数有 ~99% 在任何一次启动里都会出现，与测试用例无关。

真正该看的是 FS 子系统的数（`aster_core::fs`，共 19,997 个函数）。用 `tools/fsreplay.py`
把保存下来的 500 个 blob 按启动顺序重放，只保留 FS 符号：

| 时刻 | 单次启动 FS 覆盖 | FS 累计并集 |
|---|---|---|
| boot 2（首个种子） | 4,654 | 4,654 |
| boot 10 | 4,675 | 4,889 |
| boot 50 | 4,658 | 4,939 |
| boot 100 | 4,794 | 5,270 |
| boot 200 | 4,738 | 5,376 |
| boot 300 | 4,966 | 5,419 |
| boot 500（结束） | 5,008 | **5,429** |

#### 但这个 4,654 也不是 fuzzer 的功劳——它是 harness 自己的基线

上面"第一条测试用例就覆盖 4,654"读起来像 fuzzer 一上来就很强，实际不是。
用一个**零系统调用的程序**（`AFS1` 头 + 0 变量 + 0 调用）跑一次，得到的数是：

| 程序 | 整核覆盖 | FS 覆盖 |
|---|---|---|
| `close3`（1 条调用） | 35,661 | 4,654 |
| **空程序（0 条调用）** | 35,667 | **4,654** |
| 变异体 | 35,674 | 4,655 |

**三者 FS 覆盖完全相同。** 那次空程序的 console 说明了原因：

```
[X1] MOUNT_OK          ← mount -t ext2 /dev/vda /mnt
[LS0_START] ... [LS0_END]   ← ls -laR /mnt，183 行递归遍历
[SXBEGIN] n=0          ← 测试用例一条系统调用都没有
[SXEND]
#### Coverage: ...
```

init 脚本每次启动都**挂载镜像并递归列出整个目录树**（这是 L3 完整性判据需要的
"内核自身视角"基线），这本身就把 ext2 的挂载路径、inode 读取、目录遍历、符号链接解析
全部跑了一遍。所以 4,654 是 harness 的固定开销，**与测试用例无关**。

**扣掉基线之后，fuzzer 一小时的真实 FS 贡献是 5,429 − 4,654 = 775 个函数（+16.7%）。**

- **语料增长里有一半是噪声**：同一份数据上模拟"novelty 只看 FS 函数"，
  500 次启动只会保留 **33 条**语料，而实际保留了 **59 条**。原因是 novelty 判据
  `+funcs > 0` 作用在**整核**集合上，其中 63% 是分配器代码——每次启动分配路径的
  形态本来就会随机漂移，于是引擎为**基础设施噪声**保留了一半的语料。
- **和 Hydra 的关系（两处必须说清楚）**：
  1. 本项目的前身 `hydra-asterinas` **不使用覆盖反馈**——它的 `corpus.py` 注释写明
     "Interesting heuristics without coverage feedback"，保留语料的判据是
     "mount/umount/remount 返回了非预期错误码"加低概率随机采样。它**根本没有覆盖率曲线**，
     所以"Hydra 的曲线长什么样"在本项目的对照里并不存在。
  2. 上游 Hydra（SOSP'19）是 AFL + kcov 的覆盖引导，跑在 LKL 进程内、镜像只在初始化时
     挂载一次；它不会在**每次执行**里重新挂载并递归遍历整棵树来产生覆盖基线。
     我们的 4,654 正是这个"每次执行的 harness 固定开销"，这是两者最不可比的一处。
     （上游论文的具体覆盖数值本地仓库里没有，不做引用。）
- **需要修的两处**：
  1. **过滤**：TCG 路径已按地址区间把覆盖限制在 FS 代码（`cov_ranges` / `fs_ranges.txt`，
     报 `fncov X/Y`），但 minicov 路径的 `parse_profraw_hits` 没有任何过滤。过滤应按
     Rust v0 mangling 的 crate/module 前缀（`10aster_core2fs`）做。注意不能用 `fs`、`file`
     这类裸词做子串匹配——`4file` 会命中 `_5alloc3vec9into_iter`，实测把数字抬高三分之一以上。
  2. **扣基线**：启动时用一次零系统调用的执行测出 harness 基线，后续每次测量减掉它，
     novelty 才反映测试用例真正碰到的代码。否则无论输入是什么，基线那 4,654 个函数
     都会把曲线垫高。

- **判定有效性**：变异在无 canary 输入的情况下自动复现三条审计漏洞，全部为
  模型预测 vs guest 实测的独立差分：
  - `removexattr:0:22` —— 移除从未设置过的 POSIX ACL 名字返回 `EINVAL`（Linux 答 0）；
  - `fallocate:0:95` 与 `fallocate:95:0` —— mode 0 虚报成功、mode 3 打洞被拒，**两个方向均被自动捕获**；
  - `chown:1:0` —— 非特权用户改属主返回成功（Linux 答 `EPERM`），调用序列由变异自行构造为
    `setresuid` 降权在前、`chown` 在后。
- **panic 位点命中**：`block` 组件 26 个已知位点已实测命中 4 个；
  另实测确认 `parse_gpt` 的 `unwrap()` panic（`partition.rs:214`）在负载盘小于两个扇区时
  于启动阶段直接触发（引擎的 `write_workload` 已用 4096 字节下限规避）。

### 3.3 覆盖管道必须"可验证"，不能只看数字

长跑流程本身暴露了两个"指标看着正常、实际无效"的故障模式，都已定位并修复：

**其一：两个启动镜像各缺一半。** 覆盖内核在 `kernel/cov*.iso`（内核会在退出时打印
`#### Coverage: <vaddr> <len>`），但它的 init 用 `sh` 执行负载——而负载是 AFS1 二进制
系统调用程序，不是 shell 脚本，`sh` 立即失败，一条系统调用都没进内核；`iso/asterfuzz.iso`
的 init 正确（`/bin/sysexec` 逐条发起系统调用），内核却没有覆盖插桩。
**两者单独都无法驱动一次覆盖引导的运行**：一个跑了但没有反馈，一个反馈了一个从未运行过的负载。
本机没有 xorriso/genisoimage/mkisofs，构建机也不可达，因此用 `tools/mkiso.py` 在 ISO9660
层面把两者拼接：覆盖写 initramfs extent 并修正目录记录的长度字段（替换件 1428055 字节，
小于原 1449498，尾部清零）。拼接后的镜像在同一次启动里同时具备真实系统调用执行与覆盖采集。

**其二：挂起判定里有一类假阳性。** 长跑报出 1 次 `hang:timeout`。逐条最小化后
（`tools/minrepro.py` + `tools/runmin.sh`，每例一个隔离目录）得到：

| 用例 | 传给 read 的 fd | 低 32 位 | 结果 |
|---|---|---|---|
| `fd_stdin` | 0 | 0 | **挂起** |
| `fd_2p32` | 0x1_0000_0000 | 0 | **挂起** |
| `fd_huge_lit` | 0x7F00_0000_0000 | 0 | **挂起** |
| `fd_huge_lit` 的原型 | `read(v0,v0,2)`，v0 被上一条 `truncate` 的返回值覆盖为 0 | 0 | **挂起** |
| `fd_small_bad` | 3 | 3 | EBADF |
| `fd_negative` | -1 | 0xFFFFFFFF | EBADF |
| `fd_2p32p1` / `fd_2p32p3` | 0x1_0000_0001 / 0x1_0000_0003 | 1 / 3 | EBADF |

**凡低 32 位为 0 的都挂起，非 0 的都正确返回 EBADF。** 内核按 Linux 的
`unsigned int fd` ABI 把 fd 截断到 32 位，于是这些调用都变成 `read(0, ...)`——
读串口标准输入；guest 没有输入可读，**阻塞是正确行为，不是内核挂起**。
这条假阳性的构造路径是：变异把 `truncate` 的返回下标指向了缓冲变量，0 覆盖进去之后
`read` 把它当作 LONG 读出来当 fd，正好是 0。`open` 已有强制 `O_NONBLOCK` 的对策，
`read`/`write` 直接落在 fd 0 上还没有——这是需要补的一处。

**结论**：覆盖数字与判定结果必须分别验证。这两次故障都不是"跑不起来"，
而是"跑起来了、数字也变了、但数字不代表它声称的东西"。

### 3.4 已知的 oracle 自身缺陷（影响判定可信度，必须先修）

以下是复核长跑结果时**在 oracle 侧**发现的错误，不是内核缺陷。它们的共同后果是
**污染同一程序中后续 op 的判定**，因此修好之前，长跑产出的发现集不能当作干净结论。

| 缺陷 | 现象 | 影响 |
|---|---|---|
| `setresuid` 语义未建模 | 模型对 `setresuid` 给出与 guest 不同的预测（模型 `EPERM` / guest 0），且变异会产出 `setresuid(1000, -6, 1000)` 这类无效 uid | 触发 oracle 的 "model state differs" 保护，**该点之后所有 op 判定作废**；`openat:13:0` 这类"权限绕过"很可能是它的派生伪影，须先修再判定 |
| `utimensat` 权限路径建模错误 | `times=NULL` 时 Linux 走**写权限**路径答 `EACCES`(13)，模型仍返回属主路径的 `EPERM`(1) | utimensat 类发现的判定不可信；ledger 已记录该 pending 项 |

本次 1 小时运行报出 48 个去重签名，但在上表两处修好之前，**这个数字不能当作发现数**。

结论：**判定层不需要新增能力，需要修正确性**。权限判定逻辑（属主门、写权限门）
模型层本就具备并已实测生效——`removexattr`/`fallocate`/`chown` 三条被自动捕获，
正说明判定机制是通的。

> **一处必须写明的负面结论**：此前一轮 KVM 长跑曾报出"25 项独立 L3 盘上数据完整性分歧"。
> 该结论**不成立**，已作废。事后复核发现那次运行使用了过期的启动 ISO——其 init
> 用 `sh` 执行一个被当作 shell 脚本的二进制负载，`sh` 立即失败，工作负载从未真正
> 执行；console 中 `[SXEND]`/`[LS_START]` 标记全部缺失。Oracle 把"guest 什么都没做"
> 读成"整个目录树消失"，于是把同一次失败按计数差异哈希成了 25 个签名。
> **1 小时内 25 个签名 ≠ 25 个 bug，而是一个 bug 被数了 25 次。**
> 触发条件是 ISO 与引擎协议不同步且运行前无自检。已修正环境并复跑验证。
> 这条记录的保留价值在于：它是"覆盖反馈跑得动"与"判定结果可信"必须分别验证的实例。


---

## 四、与 CI/CD 的融合

### 4.1 fuzzing 是持续资产，不是每次提交的门禁

全量 fuzzing 一次数小时，放在每次 commit 的路径上既不可行也无意义。
我的做法是分层——把"快速可判定的信号"放在 PR 路径上，把昂贵的随机探索放到后台周期，并用两个机制把后者的产出变成前者可用的确定性信号。

```mermaid
flowchart TB
    subgraph PR["L0 · 每次 PR（分钟级）"]
        a1["Oracle 自回归<br/>纯 Python，秒级<br/>（实测矩阵 / 模型 A/B）"]
        a2["启动冒烟<br/>1-2 个固定程序<br/>1 次 QEMU 启动"]
    end
    subgraph MERGE["L1 · 每次 merge（~20 分钟）"]
        b1["差分测试<br/>固定基准语料 ~50 程序重放<br/>对照已知分歧清单"]
    end
    subgraph NIGHT["L2 · 每夜（小时级）"]
        c1["增量 fuzzing<br/>语料库继承 + 版本化<br/>（不从头开始）"]
    end
    subgraph WEEK["L3 · 每周 / 发布前"]
        d1["全量运行<br/>新种子镜像 + 双模对照"]
    end
    PR --> MERGE --> NIGHT --> WEEK
    NIGHT -.->|"新发现归约后<br/>写入已知分歧清单"| MERGE
    WEEK -.->|"新语料晋升<br/>进基准集"| MERGE
```

### 4.2 各层定义

**L0（每次 PR，≤5 分钟）**：不跑 fuzzer。跑 oracle 自身的回归测试外加一次启动冒烟。

**L1（每次 merge，~20 分钟）**：**差分**——从语料库里精选约
50 个程序组成固定基准集，确定性重放，对照结果。
这一层是整个方案的关键：它把 fuzzing 的随机产出固定成确定性的语义回归——内核改动一旦引入新的行为变化，merge 阶段就暴露，代价只有 50 次启动 ≈ 18 分钟。

**L2（每夜，小时级）**：增量 fuzzing。LibAFL 语料目录持久化并与内核
commit 绑定——**运行是"继续"而不是"重来"**，每晚的探索在数周尺度上
持续累积。夜间任务发现的新分歧自动进入归约队列。
 
**L3（每周 / 发布前）**：全量运行（换新种子镜像、双模对照、更长轮数），
并做一次"语料晋升"——把夜间新发现的高价值程序补进 L1 基准集。

### 4.3 如何更精准地实现 CI/CD

1. **已知分歧清单（known-divergence registry）**：每条发现归约后
   入库（dedup key + 状态 + 指向 issue）。CI 比较的是集合差——这是
   fuzzing 结果能当门禁用的前提：**旧集已知、新集阻塞**。
2. **覆盖 diff 感知路由**：TCG 插件已支持按地址区间过滤；
   建立二进制地址段 ↔ 源码映射后，夜间任务可对"本次改动触碰的子
   系统"定向加压，而不是均匀撒网。
3. **oops 模式提升收集吞吐**：星绽源码里每个用户任务都包在
   `catch_panics_as_oops` 里，但 `PANIC_ON_OOPS` 硬编码为 true（整机
   死）。关掉它（一行改动 + 重编）后 panic 变成按线程事件——**一次
   22 秒的启动可以连续捕获多个 panic**，还附带幸存性/盘上善后/泄漏
   三类新oracle。
4. **快照恢复**：QEMU savevm/restore 把 22 s/exec 的启动
   摊销到 ~2 s 级——L1 的基准集可以从 50 个程序扩到数百个，L2 每夜
   轮数提高一个数量级。
5. **Agent 生成变异算子调度**：内核改动触发 agent（LLM）读 diff、
   产出"该上调哪些变异算子、打哪些参数域"的结构化调度建议，夜间运行按菜单
   定向执行；"改动签名 → 调度 → 产出"的经验逐轮回流，积累成知识库。
   实测依据：星绽 errno 接口被 100 个提交修改过，而
   `fallocate` 上游修过一类 errno 之后我仍测出分歧——上游修的是
   一类，mode×fd 组合空间里没修到的组合还在，agent 的调度就是把
   变异算子派到那些组合上去。

### 4.4 接入点

- **执行环境**：自托管 GitHub Actions runner，osdk 构建内核 + 引擎容器化。
- **失败归因**：panic 消息自带 `file:line`；引擎按位置去重并映射到
  源码，直接产出 issue 草稿——**issue 文档模板我已经在用**。
- **与星绽现有测试的关系**：不是替代而是补位——单元测试管函数级，
  asterfuzz 管"系统调用序列 + 盘上状态"这个集成面，尤其是回归测试覆盖
  不到的语义角落。

---

## 五、后续计划

| 阶段 | 内容 | 交付物 |
|---|---|---|
| 短期 | 测试收尾（已完成：模型已部署、发现全部归约） | 归约报告 |
| 短期 | **CI L0/L1 落地**（oracle 回归 + 差分金丝雀 + 已知分歧清单） | 可运行的 workflow |
| 中期 | **oops 模式 Oracle**（翻开关实验 → 幸存性/善后oracle → harness 改造） | 新oracle + 发现 |
| 长期 | errno 映射矩阵、失败原子性（per-op L3）、panic 位点清单（第二覆盖率） | oracle套件 |

## 六、未来计划

实现一套在星绽上的模糊测试设施，以及可落地的 CI/CD 流程。


---

## 参考资料

- Janus：**Fuzzing File Systems via Two-Dimensional Input Space
  Exploration**，IEEE S&P 2019（Xu, Moon, Kashyap, Tseng, Kim）——
  [论文](https://taesoo.kim/pubs/2019/xu:janus.pdf) ·
  [代码](https://github.com/sslab-gatech/janus)
- Hydra：**Finding Semantic Bugs in File Systems with an Extensible
  Fuzzing Framework**，SOSP 2019 / ACM TOS 16(2) 扩展版（Kim, Xu,
  Kashyap, Yoon, Xu, Kim）——
  [论文](https://compsec.postech.ac.kr/assets/publications/kim:hydra-tos.pdf) ·
  [代码](https://github.com/sslab-gatech/hydra)
- syzkaller（内核模糊测试的工业基线，oracle为崩溃 + sanitizer 报告）——
  <https://github.com/google/syzkaller>
- SyzAgent：**Towards Large Language Model Guided Kernel Direct
  Fuzzing**，2025——
  [论文](https://link.springer.com/chapter/10.1007/978-3-031-90900-9_2)
- KnitFuzz：**LLM-guided Kernel Fuzzing via Context-Sensitive
  Analysis**，ACM 2025——
  [论文](https://dl.acm.org/doi/pdf/10.1145/3800506.3803511)
