# asterfuzz

面向 [Asterinas](https://github.com/asterinas/asterinas) 内核的覆盖率引导系统调用序列模糊测试工具。

这里的测试用例是**一个系统调用，而不是一坨字节**。一个完整的种子 = 一个 ext2 镜像，挂载起来，然后对它执行一串系统调用。模糊测试器同时变异这两个维度，并在真实的 QEMU 启动上判定结果。

> 英文版见 [README.md](README.md)

```
engine/   Rust 模糊测试引擎（LibAFL 0.13）。变异、语料、覆盖率。
oracle/   Python 符号模型 + 三层差分 oracle。同时也是一个可独立运行的双维 campaign 驱动。
tools/    种子镜像构建脚本和独立的 ext2 结构分析器。
docs/     设计理由、campaign 实测数据、演进路线图。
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

更麻烦的是**语料和镜像对不上**。`-seeds` 里的程序是针对 `seed_ext2.img` 生成的，而 campaign 挂载的往往是另一张镜像。这两张图只共享 `d1` 和 `lost+found` 两项，于是实测 103 个路径参数里 66% 是只在旧镜像里存在的陈旧名字、20% 是凭空捏的、只有 12% 是真的。

两处都修好之后，同一批语料的真实路径占比是 **76%，陈旧路径 0%**。

真正说明问题的是 guest 的 errno 分布。同样从串口日志里统计 `[SX n] <syscall> r=… e=…`：

| errno | v4（旧引擎 + 旧种子 + 旧语料，15115 次调用） | v5（路径池 + v2 种子 + 匹配语料，6517 次调用） |
|---|---|---|
| `0` 成功 | 12.8% | **57.2%** |
| `ENOENT` | **42.0%** | 不在前七名 |
| `EINVAL` | 13.8% | 23.2% |
| `EACCES` | 7.7% | 2.6% |
| `EBADF` | 6.7% | 6.0% |
| `EEXIST` | 5.0% | 不在前七名 |
| `EOPNOTSUPP` | 3.0% | 2.3% |
| `EFAULT` | 不在前七名 | 不在前七名 |

四成的调用在找一个根本不存在的路径，现在没了；成功率从八分之一涨到一半以上。v4 排在最前面的系统调用是 `getxattr`(2270)、`mkdirat`(1693)、`unlinkat`(1674)——一堆注定失败的调用；v5 是 `openat`(1078)、`fsync`(572)、`fchmodat`(416)、`utimensat`(413)，这些是真的在动文件系统的调用。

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

v5 跑满了 400 轮：**398 次启动、留存 27 条、并集 3493 条边、9 个不同的发现项、无挂起、22.3 秒/次**。

9 个发现项已经逐个归约过，结果是**一个确认的内核行为分歧，八个自己这边的缺陷**。归约的方法是把每一次被点名的调用拆回到它实际收到的参数，再用同一个镜像、同一个 uid 在服务器自己的 Linux 上跑一遍做对照。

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

`readv:0:22` 是引擎缺陷：缓冲区参数被重新指向了字符串变量，于是变成 `readv(fd, <"d1/a_rw" 的地址>, 64)`。缓冲区下标现在会过滤掉 `T_STRING`。这个缺陷已经由 v6 的引擎带上了。

已知但尚未解决的瓶颈写在明处而不是藏起来：见 [engine/README.zh-CN.md](engine/README.zh-CN.md) 的"吞吐上限"一节——每次执行都是一次完整的 Asterinas QEMU 启动，约 22 秒，没有快照恢复。

`docs/DESIGN_AND_ROADMAP.md` 覆盖了从 Hydra 和 LFUZZ 延伸出来的技术脉络、完整的 campaign 数据，以及计划中的 diff 感知路由和快照加速工作。该文档是中文的。`docs/` 里还放着 xattr 顺序那个 bug 的报告和补丁。

## 配置说明

`oracle/config.py` 和 `engine/src/main.rs` 里的路径默认值都指向开发时用的那台机器（`/home/ubuntu/...`）。每个路径都可以用参数或 `ASTERFUZZ_WORKDIR` 覆盖，换机器时基本都要改。
