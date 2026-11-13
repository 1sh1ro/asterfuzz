# asterfuzz

面向 [Asterinas](https://github.com/asterinas/asterinas) 内核的覆盖率引导系统调用序列模糊测试工具。

这里的测试用例是**一个系统调用，而不是一坨字节**。一个完整的种子 = 一个 ext2 镜像，挂载起来，然后对它执行一串系统调用。模糊测试器同时变异这两个维度，并在真实的 QEMU 启动上判定结果。

> 英文版见 [README.md](README.md)

```
engine/   Rust 模糊测试引擎（LibAFL 0.13）。变异、语料、覆盖率。
oracle/   Python 符号模型 + 三层差分 oracle。同时也是一个可独立运行的双维测试驱动。
tools/    种子镜像构建脚本和独立的 ext2 结构分析器。
docs/     设计理由、测试实测数据、演进路线图。
```

## 两个维度

**维度 A —— 镜像。** 比特翻转加上校验和修复，按目标字节属于哪个磁盘结构来加权。变异器是有目的地戳的：翻坏一个 `i_mode` 远比翻坏一个数据字节值钱，因为稀疏镜像里 96% 都是数据。

**维度 B —— 系统调用程序。** 一个已挂载的镜像，加上一串带名参数的调用序列。正因为它是解析后的列表而不是字节流，所以可以按结构编辑：增删调用、把一个调用拆成两个、重排、从另一条语料里嫁接进来，或者只重抽某一个参数。这些类别分别加权。

镜像先选定并在该轮内冻结，之后在它之上做系统调用变异。

## 判定

覆盖率来自一个 QEMU TCG 插件，它把 512 KiB 的边位图写进共享内存。在这之上，三个 oracle 判定内核*做了什么*，而不只是走了哪些分支：

| 层 | 问题 | 信号 |
|---|---|---|
| L1 | 崩溃或挂死了吗？ | 控制台标记、墙钟超时上限 |
| L2 | 每个调用的 errno 对吗？ | 与符号 ext2 模型逐调用比对 |
| L3 | 这一轮之后文件系统还活着吗？ | 重新挂载、重新 stat，比对目录树 |

L2 是让这个工具不止于"找崩溃"的关键。内核在 Linux 返回 `EPERM` 的地方返回成功时会被抓到，哪怕什么都没崩、覆盖率也一模一样。

发现项按稳定的 SHA1 键去重，所以同一个 bug 无论被哪次变异撞到都只报一次。

## 路径池：照 Hydra 的做法

变异器生成的每个路径参数都从**镜像里真实存在的路径**中抽取，而不是凭空造一个名字。这是 Hydra 的 `src/istat/istat` 那一步：挂载镜像、走一遍、导出成 (路径, 类型) 列表；变异器随后用它填充路径参数。

`engine/src/image.rs` 是它的 Rust 版。它在启动时解析一次种子镜像，把结果按类型分区成 `dirs` / `non_dirs`，对应 Hydra 的 `avail_dirs` / `avail_non_dirs`。`want_for` 逐系统调用选分区，和 Hydra 的 mutator 一样：`getdents64` 和 `rmdir` 抽目录，`unlink` 抽非目录，创建类调用则在"已占用的名字"和"真实目录下的空闲叶子"之间交替（Hydra 的 `rand_path()`）。

为什么重要，这是量出来的不是论证出来的。加这个之前有两处独立的缺陷叠在一起：

引擎**根本没有路径池**。`pick_ref` 用 30% 概率吐一个随机整数、70% 概率抽一个程序里的变量来填路径位置，所以每个新插入的调用命中的都是碰巧躺在那里的东西。语料里之所以还能看到真实路径，只是因为那 12 个种子程序本身带着它们，而变异恰好保留了它们。

更麻烦的是**语料和镜像对不上**。`-seeds` 里的程序是针对 `seed_ext2.img` 生成的，而测试挂载的往往是另一张镜像。这两张图只共享 `d1` 和 `lost+found` 两项，于是实测 103 个路径参数里 66% 是只在旧镜像里存在的陈旧名字、20% 是凭空捏的、只有 12% 是真的。

两处都修好之后，同一批语料的真实路径占比是 **76%，陈旧路径 0%**。

真正说明问题的是 guest 的 errno 分布。同样从串口日志里统计 `[SX n] <syscall> r=… e=…`：

| errno | 路径池之前（随机路径，15115 次调用） | 路径池之后（真实路径，6517 次调用） |
|---|---|---|
| `0` 成功 | 12.8% | **57.2%** |
| `ENOENT` | **42.0%** | 不在前七名 |
| `EINVAL` | 13.8% | 23.2% |
| `EACCES` | 7.7% | 2.6% |
| `EBADF` | 6.7% | 6.0% |
| `EEXIST` | 5.0% | 不在前七名 |
| `EOPNOTSUPP` | 3.0% | 2.3% |
| `EFAULT` | 不在前七名 | 不在前七名 |

四成的调用在找一个根本不存在的路径，现在没了；成功率从八分之一涨到一半以上。排在最前面的系统调用也随之换血：改造前的头三名是 `getxattr`(2270)、`mkdirat`(1693)、`unlinkat`(1674)——一堆注定失败的调用；改造后是 `openat`(1078)、`fsync`(572)、`fchmodat`(416)、`utimensat`(413)，这些是真的在动文件系统的调用。

剩下的 `EINVAL` 占 23% 是下一个该收拾的东西。把产生 EINVAL 的调用和它们的参数逐条对回程序里，来源是三个具体的、都能指名道姓的缺陷，而不是一个模糊的"参数是垃圾"：

**`Flags` 位置被改指到任意变量。** Rust 变异器的"把这个参数指向另一个变量"算子不区分参数种类，于是一个标志字被填进了路径字符串的地址。内核把 ASCII 当位掩码读——`renameat2` 收到 flags = 0x35，也就是字符 `'5'`；`statx` 收到 0x0d00。这必然是 EINVAL，而 EINVAL 是死路，调用根本进不到系统调用体。

**`Buf` 位置同样被改指到任意变量**，包括路径字符串。于是 `readv(fd, <指向 "d1/a_rw" 的地址>, 64)` 让内核去读 `{iov_base = "d1/a_rw", iov_len = 8}`。

**`pick_flags` 独立地以 1/2 概率保留每一位。** 空集因此只有 1/2ⁿ 的概率，而其余每一种组合都是表从没承诺过合法的东西。`renameat2` 的 gate 是 `NOREPLACE|EXCHANGE|WHITEOUT`，7 个子集里有 5 个是 Linux 直接拒绝的组合（`WHITEOUT` 不许和别的标志同时出现）。**gate 是合法位的按位或，不是"这些位的子集都合法"的声明。**

三处都改了：`Flags` 和 `Const` 位置不再参与改指、`Buf` 位置只改指到非字符串变量、空集成为 `pick_flags` 的模态结果而不是最罕见的结果。

`oracle/mkseeds.py` 从镜像自己的目录树生成语料，把这个目录变成镜像的函数，而不是一件需要手工同步的产物。

## 运行

引擎需要一份构建好的 Asterinas 镜像、一个携带 `sysexec` 的 initramfs，以及覆盖率插件：

```sh
cd engine
cargo build --release
./target/release/asterafl -seedimg /path/to/seed.img -seeds /path/to/corpus -oracle oracle_bridge.py
```

`-seedimg` 值得单独说一句：种子镜像曾经是一个编译期写死的默认值，而指向了错误镜像的唯一症状，只是 fixture 是从错误的镜像构建的、程序也是按错误的镜像判定的。启动日志现在会明确打印它读的是哪个文件、以及从里面解析出了多大的路径池。

oracle 包也能独立运行，两个维度都不需要 Rust 引擎：

```sh
python3 -m oracle.main --help
```

完整调用方式、吞吐上限以及如何复现一个发现项，见 [engine/README.zh-CN.md](engine/README.zh-CN.md)。

## 构建种子镜像

`tools/mkseed2.sh` 构建一个 8 MB 的 ext2 镜像，为变异而调优，而不是为逼真而调优：8 个块组、116 个 inode、块占用率 83%、完整的权限阶梯（0000 到 0755，外加 setuid 和 setgid）、一个 sticky 目录、一个仅 root 可进的子树、一个 5 名字的硬链接集合、真实的 xattr、一个 FIFO、一个 socket，以及七个符号链接（能解析的、悬空的、自环的、超长的都有）。

最后这条属性才是关键。一个逼真但稀疏的镜像会把几乎每一次随机比特翻转都送进空闲空间或文件数据。实测：同一个 35 系统调用的程序，跑在这个种子上到达 **2152 条边，而对着一个常规的 12-inode 镜像只有 1755 条**；guest 的 errno 分布也从"几乎全是 `ENODATA`"变成横跨 `ENOENT`、`OK`、`EINVAL`、`EEXIST`、`EOPNOTSUPP`、`EISDIR`。

检查任意镜像：

```sh
python3 tools/seedan.py seed_ext2_v2.img
```

## 当前状态

### 本轮运行

路径感知语料上的一次完整 400 轮运行：**394 次启动、33 条语料、3538 条
边的并集、0 挂起、0 启动失败、21.9 秒/次**——这是第一次两个失败列
全程保持为零的完整运行。（此前用随机路径语料跑过一轮完整的：
3493 边、27 条语料；同等轮数下路径感知语料已经超过它。）

那一轮产出 6 个发现项。其中两条是已确认的 `fallocate` 分歧；两条是我们
自己模型的缺陷（一条已修，一条已记录）；两条 L3"文件被撑大"的记录
**重验失败、予以撤回**（见下）。凡是没有被撤下的发现，都必须过一次对照
才算数：把被点名的调用拆回到它实际收到的参数，再用同一个镜像、同一个
uid 在服务器自己的 Linux 上跑一遍。

这 6 条只是**那一轮**碰巧够到的。[docs/FINDINGS_LEDGER.md](docs/FINDINGS_LEDGER.md)
是取代它们的总账：它列出金丝雀当前钉住的每一条签名，把"能复现的"和
"只是声称的"分开，并写清撤回了什么、为什么。想问"到底找到了什么"，看
它，不要看状态段落里的数字。

为了让运行能干净跑完全程，先排掉了三个 harness 缺陷——其中两个一直在
悄悄污染前面每一轮的结果。

### 重验后的 bug 清单

全部结论都做过一次独立重验：每条声称的 bug 重新构造输入、重新 boot、
重新对照 Linux。结果 **11 条签名、7 个问题域**成立，每条都带复现程序、
新鲜重验和 Linux 对照（11 条签名归并到根因是 7 个：两条 `fallocate`
是同一规则的两面，两条 GPT panic 同一个解析器，`chown`/`fchmodat`/
`utimensat` 同属 setattr 家族缺属主门）：

| # | 问题域 | bug | 重验方式 |
|---|---|---|---|
| 1 | 块层输入校验 | `parse_gpt` 除零 panic（`size_of_partition_entry=0`），`partition.rs:223` | 重建畸形镜像现场 boot，逐字 panic |
| 2 | 块层输入校验 | `parse_gpt` 除零 panic（`size_of_partition_entry=1024`），`partition.rs:224` | 同上 |
| 3 | 块层输入校验 | `parse_gpt` `InvalidArgs` unwrap panic（`partition_entry_lba` 越界），`partition.rs:228` | 同上 |
| 4 | 块层输入校验 | `parse_gpt` `InvalidArgs` unwrap panic（设备只有 1 个扇区），`partition.rs:214` | 512 字节负载盘现场重触发 |
| 5 | errno 翻译 | `fallocate` mode 0 答 `EINVAL`，Linux 同镜像答 `ENOTSUP` | guest 353 条 console 记录 + 新鲜 boot；Linux 侧重测 |
| 6 | 假成功 | `fallocate` mode 5 返回**成功**且文件 100→4101，Linux 拒绝且分毫不动 | 现编两 op 程序（openat + fallocate），两侧同日实测 |
| 7 | xattr 语义 | 名字校验先于路径解析（带补丁）；`removexattr` 对 ACL 名误用 `getxattr` 语义 | Linux 对照重测（坏路径+坏前缀 → ENOENT；从未设置的 ACL → 0） |

Linux 对全部四张畸形 GPT 镜像只报一句 "failed to read partition
table"——内核没崩，报错给用户。这是 1–4 与它的全部差别。

**撤回 2 条**：L3 层记录的两个"报错却把文件撑大"实例（100→16384、
100→11219）在干净种子镜像上重放完整程序与全部相关前缀均无法复现，语料
里也没有任何成功的 truncate 能解释那两个大小；最可能是镜像管线的残留
状态。它们不再计入上面的清单。同一 bug 的"假成功"一半（第 6 条）是
端到端新鲜验证过的，不受影响。

**模型侧记录在案的缺陷与局限**（不算内核 bug，但同样是这次这轮测试的产出）：
降权后错误复检（99 个假发现，已修）、stdio 描述符未建模（`fsetxattr`
误报，已记录）、缓冲区下标混入字符串变量（引擎缺陷，已修）、`mknodat`
mode 校验缺失（已修）、`removexattr` 语义套用错误（已修）。

### 从第一次尝试到一次干净测试之间的三个 harness 缺陷

第一次全量尝试在 25 次启动后中止。这不是 fuzzer 的 bug，前后花了三次独立实验才定位清楚。

**1. 负载镜像可能只有一个扇区长。** 引擎把变异后的程序写进 `ops.img`，那是第二块 virtio 块设备。只做扇区对齐是不够的：Asterinas 在把设备交给 rootfs **之前**就会解析 LBA 1 处的 GPT 头，而 `parse_gpt` 把那次读取的结果直接 `.unwrap()`（`kernel/core/comps/block/src/partition.rs:214`）。变异体一旦删掉若干 op，程序就可能被剥到 512 字节，于是那次读取落到设备末尾之外、返回 `InvalidArgs`，guest 在设备初始化阶段就 panic——`sysexec` 根本没跑起来。而因为 `[SXBOOT]` 从未打印，这样一次启动会被记成 0 边的成功，悄悄稀释语料。

只改负载长度，镜像固定不变：

| `ops.img` | 退出码 | console | panic | `[SXBOOT]` |
|---|---|---|---|---|
| 4874 字节（一个真实程序） | 33 Success | 33 KB | 无 | 有 |
| **512 字节** | **65 Failure** | 8.6 KB | **有** | 无 |
| 4096 字节 | 33 Success | 32 KB | 无 | 有 |

现在负载统一补齐到 4 KiB——既是扇区的整数倍，也稳稳越过两扇区的下限。

**2. `[SXBOOT]` 之前的 panic 被当成了一次正常运行。** 补齐堵住了我们这次踩的洞，但这一类 bug 是真实存在的、也可能复发。现在只要 boot 标记之前出现 `Uncaught panic`，就直接作为启动错误抛出，让整轮响亮地中止，而不是给一次压根没执行过系统调用的启动记上一分。

**3. 诊断轮里每一条"内核挂起"都是 fuzzer 自己阻塞在 FIFO 上，而且吃掉了三分之一的时间。** 那一轮在 17 次迭代里记了 5 次挂起、63 秒/次，而正常是 22 秒/次。每一次都是同一个调用：

```
openat(AT_FDCWD, "d2/sub/fifo2", O_RDONLY|O_LARGEFILE, 0o41750)
```

`O_RDONLY` 就是 flags `0`，而 `32768 & 3 == 0`，所以这是一次以只读方式阻塞地打开镜像自带的那个 FIFO。POSIX 规定 FIFO 以 `O_RDONLY` 打开、且对端没人打开时会一直阻塞，而这里永远没有人来开。Linux 在同一张镜像、同一个 uid 上阻塞得一模一样——所以 Asterinas 是对的，fuzzer 是错的。这不是挂起，这是一段 150 秒的睡眠被记在了内核账上。

修法是两个生成器（`mutator.rs` 和 `generator.py`）里各加一个位：对每一次 `open` 强制加上 `O_NONBLOCK`，和 `O_CREAT`/`O_EXCL` 本来就在跟路径名对账的做法一致。对普通文件和目录没有任何代价，最终 400 轮运行的挂起数是 **0**。

### 一个跟系统调用无关的内核 bug

停在"补齐长度"这一步其实停早了。顺着查下去得到一个更干净的东西：`parse_gpt` 什么都不校验，四种不同的畸形 GPT 头各自能把 guest 打崩。Linux 能挂上这四张镜像，并且每张都只报一句 "failed to read partition table"。

| 样本 | 触发条件 | Asterinas | Linux |
|---|---|---|---|
| D（对照） | 签名合法、字段在范围内、**CRC 为零** | 正常启动 | failed to read partition table |
| A | `size_of_partition_entry = 0` | **panic：除零，partition.rs:223** | failed to read partition table |
| B | `size_of_partition_entry = 1024` | **panic：除零，partition.rs:224** | failed to read partition table |
| C | `partition_entry_lba = 0x00FFFFF0` | **panic：`InvalidArgs` unwrap，partition.rs:228** | failed to read partition table |
| E | 设备只有一个扇区 | **panic：`InvalidArgs` unwrap，partition.rs:214** | 不适用 |

对照样本那一行才是有信息量的。Linux **也**拒绝了这个格式完全正确的头，原因是它的 CRC 是零——也就是说 Linux 的校验比 Asterinas 更严。但错的偏的方向不对：少了 CRC 校验，后果是一块盘被拒绝；少了长度校验，后果是 guest 在执行第一个系统调用之前就 panic，而这在任何一块不可信的块设备上都会发生。

完整报告、逐字 panic 原文和三行修复方案见 `docs/github_issue_gpt_partition_parse_panics.md`。

### 确认的分歧：`fallocate`

把 `seed_ext2_v2.img` 挂成 loop 设备，以 uid 1000 在真实 Linux 上调用，再在 guest 里对同一张 ext2 镜像发同样的调用：

| mode | Asterinas | Linux |
|---|---|---|
| `0`（普通预分配） | `EINVAL` (22) | `ENOTSUP` (95) |
| `1` `KEEP_SIZE` | — | `ENOTSUP` |
| `5` `KEEP_SIZE\|NO_MODIFY_SIZE` | **`0` 成功** | `ENOTSUP` |
| `2` `PUNCH_HOLE` | — | `ENOTSUP` |
| `64` `UNSHARE_RANGE` | **`0` 成功** | `ENOTSUP` |

ext2 根本没有实现 `fallocate`，Linux 对每一种 mode 都答 `ENOTSUP`，文件大小始终是 100。Asterinas 对 mode 0 答 `EINVAL`，对带标志位的 mode **答成功**。返回成功而没有真正预留块，是这里最严重的一处：依赖预分配保证后续写入不会 `ENOSPC` 的程序会被静默骗过。

顺带纠正一个中途的误判：这个分歧跟 32 位边界**无关**。最早看到 `offset=2147483648` 报 `EINVAL` 而 `offset=2769` 报 `ENOTSUP`，很像 `off_t` 被当成 32 位。探针把 offset 从 0 扫到 2³²，**offset=0 同样报 `EINVAL`**，所以真正的分界线是 mode 而不是 offset。

运行从两个方向撞上了同一个 bug，而围绕它的几条发现项都值得写下来，因为它们对"到底是哪里错了"给出的答案并不一致：

| dedup key | 模型说 | guest 说 | 这是什么 |
|---|---|---|---|
| `fallocate:0:22` | `0` | `EINVAL` (22) | 已确认的分歧 |
| `fallocate:13:22` | `EACCES` (13) | `EINVAL` (22) | **我们自己的**模型，已修 |
| `integrity:…`（L3）×2 | 大小 100 | 16384 / 11219 | **重验后撤回** |
| `fsetxattr:9:95` | `EBADF` (9) | `EOPNOTSUPP` (95) | **我们自己的**模型（stdio fd），guest 与 Linux 一致 |

**那两条 L3 记录没有经受住重验，撤回。**在干净种子镜像上重放记录在案的完整程序和所有相关前缀：失败的 `fallocate` 没有任何副作用，语料里也没有哪个成功的 truncate 能解释那两个大小。最可能的解释是镜像管线的残留状态（脏镜像或陈旧镜像），不再计入。而同一 bug 的另一半是**端到端新鲜验证过的**：一个两 op 的程序——`openat("many/m8", O_RDWR)` 然后 `fallocate(fd, …, mode=5)`——guest 里 **`r=0`（成功）且文件从 100 长到 4101**，而 Linux 在同一镜像上答 `EOPNOTSUPP`、分毫不动。对没实现的操作宣称成功，这才是那处分歧；它随叫随到。

第二条完全是我们自己的问题，现在已修。`sc_fallocate` 之前对一个没有以写方式打开的描述符回 `EACCES`；Linux 先查描述符本身，回的是 `EBADF`。要把这个改对，所需的不只是换一个常量，所以是实测出来的而不是推理出来的。在种子镜像上、以 uid 1000、对 `O_RDONLY` 和 `O_RDWR` 两种描述符把 mode 从 0 扫到 63：

- **`0x04` 不是一个标志位。** 在这个内核的 `uapi/linux/falloc.h` 里它是保留码点，落在 `FALLOC_FL_SUPPORTED_MASK` 之外，所以任何带它的 mode 一律直接拒绝。旧模型把它当成 `NO_MODIFY_SIZE`，还另外把 `0x40`（其实是 `UNSHARE_RANGE`）当成了 `INSERT_RANGE`。
- **检查的顺序本身就是行为的大头。** 标志位校验跑在 `FMODE_WRITE` 检查**之前**，所以一个非法的 mode 即使对上一个根本没以写方式打开的描述符，也会报 `EOPNOTSUPP` 或 `EINVAL`。实测的 64 个 mode 里有 30 个回 `EOPNOTSUPP`，纯粹是因为哪个检查先命中。
- **ext2 不是完全没实现。** 对可写描述符，mode 0–63 里恰好只有一个能成功——mode 3，即 `PUNCH_HOLE|KEEP_SIZE`。打洞不改变大小，所以在 ext2 上没有任何一次 `fallocate` 会改动文件大小。
- **描述符的访问权在 open 时一次定型。** 语料里大量出现"以 root 打开文件、`setresuid(1000)` 降权、再对手里那个描述符发调用"的序列。模型之前用**当前** uid 复查 mode 位并答 `EACCES`；对照内核根本不做这种复检——对一个 0444 文件的 held `O_RDWR` 描述符，`fallocate`/`ftruncate`/`write`/`read`/`readdir` 在 `chmod 0000` 之后、在 `setresuid(1000)` 之后、在两者叠加之后全部照常成功，而降权状态下新 `open` 被拒。`vfs_fallocate` 的复检走 `f_cred`——open 时捕获的凭据——而它不跑任何 DAC mode 位检查。同样的错误复检还藏在 `ftruncate`、`read`/`write` 和 `getdents64` 里；五处都已去掉，而 open 路径上的检查（本来就该用当前 uid）原样保留，检查脚本也覆盖着它。

修好的模型把实测的 128 种组合连同 held-fd 用例全部对上；`oracle/_fallocate_check.py` 跑这两族检查，任何一处回退都会响亮地失败。这个修正特意压到运行结束才部署——oracle 每次运行都会调用 `model.py`，运行进行中改它会让前后的发现项无法互相比较——现在已经上线。

`fsetxattr:9:95` 也归约成了模型缺陷，而内核是对的，对得很有启发性。程序实际调用的是 `fsetxattr(0, "d1/a_priv", …, 4)`：fd 0 是 stdin，它是打开着的，所以这个调用不是 `EBADF`——而这个名字没有合法的 xattr 命名空间前缀，命名空间校验先于权限检查发生，答 `EOPNOTSUPP`。Linux 上实测：`fsetxattr(0, "d1/a_priv")` → `EOPNOTSUPP`；`fsetxattr(999, …)` → `EBADF`；`fsetxattr(0, "user.a_priv")` → `EPERM`——和 guest 的分裂一模一样。我们的模型不建模 stdio 描述符，所以答了 `EBADF`。这个局限如实记录而不糊弄：程序从未打开但碰巧有效的描述符（0/1/2）不在模型的 fd 表里。

把 138 个记录在案程序的冻结快照分别在旧模型和修好的模型下重放，可以量出这个缺陷原来的代价：**99 个凭空制造的发现项被消掉**（58 个 `fallocate:0:22`、40 个 `fallocate:13:22`、1 个 `ftruncate:13:0`），而 `fallocate:95:22`——那处真正的分歧，现在标着正确的对照值——从 58 次涨到 98 次。`fallocate` 剩下的 L2 发现项从此只说一件事：Linux 答 `EOPNOTSUPP` 的地方 guest 答 `EINVAL`。

### guest errno 分布：随机路径语料对路径感知语料

从 guest 打印的 `[SX n] <name> r=<ret> e=<errno>` 行统计。这一项与模型无关——它记的是内核说了什么，不是我们预测了什么。

| | 随机路径语料 | 路径感知语料 |
|---|---|---|
| 带负载的启动次数 | 377 | 366 |
| 调用数 | 10423 | 10653 |
| 成功 | 60.0% | 32.8% |
| `EINVAL` | 22.6% | 18.8% |
| `EBADF` | 5.8% | 14.3% |
| `EACCES` | 1.7% | 10.8% |
| `EPERM` | 3.0% | 6.2% |
| `EISDIR` | 0.6% | 1.1% |
| `EOPNOTSUPP` | 1.7% | 6.9% |
| `ENOTDIR` | 0.8% | 3.0% |
| `ENOSPC` | 1.2% | <0.1% |

两轮唯一的差别是种子语料——路径感知的这轮从镜像里读真实路径，早先那轮生成的是随机路径字节——所以这是对生成器本身的公平 A/B。两轮的调用样本一样大（10653 对 10423）。它真正说明的是广度：随机路径语料有 60% 的调用是直接成功的，这让 oracle 几乎无从判别；路径感知语料把三分之二的调用留在错误路径上，那些路径要么被模型算对，要么就变成发现项。

### 没有分歧的地方

同一支探针顺带验证了几件容易被怀疑的事，结果是内核**对的**：

- `truncate("d1/a_ro", 8192)`，`d1/a_ro` 属主 uid 1000、mode 0444、调用方 euid=1000 且能力位已清空 → guest 给 `EACCES`，Linux 同样给 `EACCES`。
- `setresuid(0,0,0)` 在 `setresuid(1000,1000,1000)` 之后 → guest 给 `EPERM`，Linux 同样给 `EPERM`（`CapEff` 从 `000001ffffffffff` 掉到 `0`，所以爬不回去）。**能力位确实被清掉了**，不是提权漏洞。
- `fchmodat` 改自己拥有的文件、euid=1000 → guest 给 `0`，Linux 同样给 `0`（属主改 mode 不看当前权限位）。

所以 `fchmodat:1:0`、`setresgid:1:0`、`openat:13:0` 这几条"内核放过了、模型报了 EPERM/EACCES"的发现项是**模型缺陷**：guest 以 `/bin/sysexec 0` 也就是 root 身份运行，而模型在同一次运行里已经因为更早的一次 `setresuid` 走偏了——这几条的 detail 里都带着 `[model state differs from here on]`。

### `removexattr` 上的三方分歧

`removexattr:61:1` 是三方不一致：模型预期 `ENODATA`(61)、guest 给 `EPERM`(1)、Linux 给 **`0`**。Linux 的答案来自一次实测：ACL 名字在命名空间分发之前就被截走了（`getxattr` 对同名仍然返回 ENODATA），所以"删掉一个本来就没有的 ACL"按定义是成功的。同一张镜像上 `user.foo` → `ENODATA`、`system.foo` → `ENOTSUP`、`trusted.foo`/`security.foo` → `EPERM` 都符合预期，只有 ACL 名这一条对不上。模型把 `getxattr` 的语义套到了 `removexattr` 上，这一半是模型缺陷。

### 已经修掉的模型缺陷

`mknodat` 的 `S_IFMT` 之前不做校验，任何 mode 都建出一个节点。Linux 只接受 `S_IFREG`、`S_IFIFO`、`S_IFSOCK` 和两种设备类型，缺省类型按 `S_IFREG` 处理，`S_IFLNK` 和 `0o110000` 一律 `EINVAL`。语料里靠变异 mode 撞出 `0o110000`，于是模型建了一个内核从未创建的文件，L3 报成"路径缺失"。这一条已修。

`readv:0:22` 是引擎缺陷：缓冲区参数被重新指向了字符串变量，于是变成 `readv(fd, <"d1/a_rw" 的地址>, 64)`。缓冲区下标现在会过滤掉 `T_STRING`。这个缺陷已修，之后任何一轮里都不再复现。

已知但尚未解决的瓶颈写在明处而不是藏起来：见 [engine/README.zh-CN.md](engine/README.zh-CN.md) 的"吞吐上限"一节——每次执行都是一次完整的 Asterinas QEMU 启动，约 22 秒，没有快照恢复。

`docs/DESIGN_AND_ROADMAP.md` 覆盖了从 Hydra 和 LFUZZ 延伸出来的技术脉络、完整的测试数据，以及计划中的 diff 感知路由和快照加速工作。该文档是中文的。

[docs/ORACLE_DESIGN.md](docs/ORACLE_DESIGN.md) 回答另一个问题：**测 Rust 内核，判定层该怎么设计**。主打提案针对一个 C 内核根本做不出的承诺：Asterinas 源码里有一套完整的按线程 panic 恢复机器（每个用户任务都包在 `catch_panics_as_oops` 里），但开关 `PANIC_ON_OOPS` 硬编码为关——把它打开，panic 就从"整轮报废的终点"变成"观察点"，配幸存性、盘上善后、泄漏、oops 风暴四类判据。配套提案：panic 位点清单（第二覆盖率）、失败原子性、errno 映射矩阵、资源普查、挂起分诊，附完整架构图和实施顺序。

[docs/PILOT_PROPOSAL.md](docs/PILOT_PROPOSAL.md) 是提交给星绽领航计划的完整方案：文件系统模糊测试背景（Janus S&P'19 / Hydra SOSP'19 两篇论文的解读）、迁移到 Rust 内核的工程清单与对比、已实证的 bug 与覆盖率数字、以及一套不必每次提交全量跑的 CI/CD 分层设计（差分金丝雀 + 已知分歧清单 + 增量语料库）。

[docs/CI_ROADMAP.md](docs/CI_ROADMAP.md) 是 CI/CD 的落地施工图：如实盘点现状（workflow/金丝雀/清单目前零实现），给出关键设计决策（金丝雀的三向判定——新分歧红、已知绿、消失黄；基准集 = 语料子集 + 每 bug 探针；infra/kernel 失败分色）、五个阶段的任务表（每项含文件名与验收标准）、依赖关键路径，以及今天就能跑的第一条命令。

[docs/IMAGE_RETENTION.md](docs/IMAGE_RETENTION.md) 是镜像留存的设计与实现：从一次已结束的运行里按"finding 背书 × 命名字段差异"选出值得固化的镜像（按字段签名去重），以可审查的 delta 形式（`tools/imagedelta.py`，种子 + 编辑列表，双哈希校验）进 `canary/images.json`，由 `tools/canary.py` 连同配对程序重放进金丝雀管线。

`docs/` 里还放着四个已写成报告的内核 bug（各自带复现方法，其中一个还带补丁）：GPT 分区解析 panic、ext2 上 `fallocate` 返回成功、`removexattr` 对 POSIX ACL 名字处理有误、以及 xattr 名字先于路径的顺序 bug。

`oracle/_fallocate_check.py` 是模型判错某个系统调用时值得照搬的做法：把对照内核在整个输入空间上跑一遍，而不是只跑你恰好想得到的那几个用例，把答案抄进检查里，再把这个检查放进仓库。

## 配置说明

`oracle/config.py` 和 `engine/src/main.rs` 里的路径默认值都指向开发时用的那台机器（`/home/ubuntu/...`）。每个路径都可以用参数或 `ASTERFUZZ_WORKDIR` 覆盖，换机器时基本都要改。
