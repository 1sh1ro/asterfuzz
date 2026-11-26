<div align="center">

# asterfuzz

面向 [Asterinas](https://github.com/asterinas/asterinas) 内核的语义模糊测试 ——
一个系统调用程序加一个文件系统镜像，一起变异，五层判定。

[![tests](https://img.shields.io/badge/tests-442%20passed-brightgreen)](#代码在哪里)
[![oracle](https://img.shields.io/badge/oracle-5%20层-blue)](#判定--五层)
[![findings](https://img.shields.io/badge/内核%20bug-9%20确认%20%2B%202%20已上游修复-orange)](#它找到了什么)
[![license](https://img.shields.io/badge/license-MIT-black)](#许可证)

**[English](README.md)**

</div>

---

这里的测试用例是**一个系统调用程序**：一张变量表加一串有序调用。一个完整用例 = 一个在 guest 里挂载好的
ext2 镜像（`--fs` 可换类型），加上一串对它发出的裸系统调用。模糊测试器同时变异这两个维度，然后每一轮都在
真实的 QEMU 启动上，拿一个 Linux 语义参照系判定结果。

> 英文版见 [README.md](README.md)

```
engine/   Rust 模糊测试引擎（LibAFL 0.13）。变异、语料、覆盖率、QEMU。
oracle/   Python：Linux 语义模型、oracle 注册表（一个缺陷类型一个 oracle）、
          程序/syscall 契约，以及 guest 执行器的源码（sysexec.c）。不含搜索。
runner/   Python 参考/对照驱动：harness、语料、生成器。不是产品搜索路径；
          仍是目前非 ext2 类型的驱动。
tools/    种子镜像构建、语料蒸馏、diff 路由、canary 回放、掉电分类工具。
canary/   40 个冻结的回归用例，加上已知分歧基线。
ci/       机器可读的表：系统调用可达性、算子知识、域映射。
docs/     设计文档：架构、输入程序、五层判定、CI、长跑。
tests/    CI 每个 pull request 都跑的 pytest 套件。
```

## 文档导航

[`docs/README.md`](docs/README.md) 是索引。`docs/` 下的设计文档用中文写；本文件与
`engine/README.md` 各有中英两份。

| 读什么 | 语言 | 回答什么 |
|---|---|---|
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | 中文 | 组件、一轮的完整生命周期、覆盖率流水线、语料与调度、镜像维度 |
| [docs/PROGRAM_FORMAT.md](docs/PROGRAM_FORMAT.md) | 中文 | 输入程序的数据模型、`AFS1` 线格式、guest 执行、变异算子与类型门 |
| [docs/ORACLE.md](docs/ORACLE.md) | 中文 | 判定：一个缺陷类型一个 oracle，各自的证据、门控、去重键，以及怎么加一个 |
| [docs/CI.md](docs/CI.md) | 中文 | L0–L3 四层 CI、canary 的三方判定、草稿流程 |
| [docs/LONGRUN.md](docs/LONGRUN.md) | 中文 | 长时间 campaign：实例工作目录、sbatch 模板、启动失败处理 |
| [runner/README.md](runner/README.md) | 英文 | Python 参考/对照驱动：为什么保留、包含什么、什么时候可以删 |
| [engine/README.md](engine/README.md) | 英文 | Rust 引擎：调用方式、覆盖率信号、吞吐上限、复现一条发现 |
| [engine/README.zh-CN.md](engine/README.zh-CN.md) | 中文 | 同上，中文 |
| [tools/README.md](tools/README.md) | 英文 | 工具索引：种子、蒸馏、diff 路由、canary |

## 它找到了什么

不是演示。下面每一条都是内核行为与 Linux 的实测对照（同一镜像、同一 uid），或者 guest
自己打印出来的 panic：

| 发现 | 性质 | 现状 |
|---|---|---|
| 无权限用户 `chown` 成功 | 越权 | 已上游修复（PR #4003）|
| sticky 目录的 `unlink`/`rmdir` 删除保护未执行 | 任何本地用户可删别人的文件 | 已上游修复（PR #4031）|
| `setxattr` 先判名字后判路径 | errno 顺序错误 | 已提 issue |
| `removexattr` 删除从未设置的 POSIX ACL | errno 错误 | 已提 issue |
| `fallocate` 两个方向 | 不支持的操作报成功 | 已提 issue |
| GPT 条目 size 0 / 1024、表越界 | panic（除零、unwrap）| 已提 issue |
| 挂载时根 inode 被删 | panic | 已提 issue（#3866）|
| uid 1000 对别人的文件 `fchmodat` | 越权 | 2026-10-25 确认，待上游 |
| `e2fsck` 判合法的撕裂写 | 掉电一致性 | 被 L5 抓住，机制已验证 |

其中五条是**盲跑**找到的 —— 没有 canary 输入，形状完全由变异拼出，由“模型 vs guest”的 errno
对账判定出来。

## 两个维度

**维度 A —— 镜像。** syzkaller 式的字节级算子：比特翻转、字节算术、块区间嫁接。guard 从超级块
推导，保证每次翻转都落在 boot 扇区和组描述符之外 —— 那里翻一下只会挂载失败、白烧一次什么都
观察不到的 boot。放弃字段级 poke 是实测结论：四个扰动 fixture 没有一个改变 guest 执行的
函数（其中两个改变了 `ls -laR` 的列表，覆盖率完全一致），十个手工构造的几何候选零函数
增量。镜像维度真正的用途是**被读** —— 内容只有在程序消费它的时候才付费：
两个系统调用解锁 104 个 xattr 函数。

**维度 B —— 系统调用程序。** 一串带名参数的有序调用。它是一份解析后的列表，所以能按结构编辑：插入、删除、拆分（一个长度 N 的写变成两个 N/2 —— 偏移算术正是局部状态出现的
地方）、复制、移动，或者从另一条语料条目里嫁接一条调用（按本程序自己的状态重建，保证可执行）。
参数算子把路径位置重新指向池子里*真实存在*的路径，变量位置只指向该位置能接受的类型 —— flag
字指向字符串等于把 ASCII 当位掩码读，那是 EINVAL，那是死路。

镜像先选定并在该轮内冻结，程序在它之上变异。变异器发出的每个路径都来自镜像里真实存在的
路径（Hydra 的 `istat` 一步，在 `engine/src/image.rs` 里重新实现）。

## 输入程序的设计

设计的出发点是跨调用的数据流。文件系统的漏洞出现在多步状态转移上，一个调用的返回值决定
下一条调用能不能到达目标状态；字节级的输入表达不了「这个参数是三步之前那个 `open` 返回的
描述符」，所以输入从一开始就被设计成一张变量表加一串有序的调用。

一个测试用例就是这张表和这串调用（`oracle/program.py`，移植 Hydra 的
`src/combined/Program`）。它在宿主侧和 guest 侧都以解析后的结构存在，`AFS1` 线格式只承担
传输：变量表和调用表各自带长度，读者不必知道总长度，写者也不必和读者约定一个。

| 组成 | 内容 |
|---|---|
| `variables` | 命名存储：整数、路径字符串、缓冲区 |
| `syscalls` | 编号、参数、返回值落在哪个变量 |
| `file_objects` | 初始镜像里有哪些对象，以及每个对象是镜像原有的还是序列里创建的 |
| `active_fds` | 生成器认为还活着的描述符：(变量下标, 路径, 类型) |

**参数是联合体：一个字面量，或者变量表的一个下标。** 整个设计围绕这一条。`openat` 把返回值
写进 `v14`，下一条 `close` 引用 `v14`，于是「三步之前返回的描述符」在程序里只是一个下标。
文件系统的 bug 住在多步序列里（先 link 再 unlink、先创建再 fchown 那个句柄、先 write 再
truncate 再 read），这些依赖只有程序能表达。

**返回值落点是一等公民。** `Syscall.ret_index` 指定返回值写进哪个变量，后续调用就能把它当
参数用。它也是一条实测假阳性的来源：一条变异的 `truncate` 把 0 写进缓冲区变量，下一次
`read` 把这个变量当 `LONG` 读成 fd 0，读串口永不返回，看起来像内核挂死。harness 对 `open`
强制 `O_NONBLOCK` 就是为了这一类。

**生成器的信念和判定的信念分开存放。** `Program.active_fds` 由 `Generator.track()` 维护；判定
侧在符号模型里独立重放同一份程序。一个「知道答案」的生成器报不出分歧，本项目确认的每一条
发现都来自这两个信念不一致。

**文件对象带来源标记。** `origin` 区分镜像原有的对象和序列里被认为创建出来的对象。两者在
`show()` 里用不同标签打印：把两种来源印成同一个样子，会让一个程序看起来是从一棵它并没有的
目录树开始的。

**参数位置带类型门。** 路径位置只指向镜像路径池里真实存在的路径，变量位置只指向该位置能
接受的类型。flags 字指向字符串等于把 ASCII 当位掩码读，结果是 `EINVAL`，那是一条死路。

**不用 shell 脚本执行。** 早期版本把负载写进 `/tmp/w.sh` 用 `sh` 跑，被测的成了 shell 从字节
里解析出的东西。现在 guest 的 `sysexec` 从 `/dev/vdb` 读 `AFS1`，逐条用内联汇编发原始系统
调用（`sc6`），路径相对 `/mnt`。每条调用对应它打印的那行
`[SX n] name r=... e=...`，复现和审计读的是同一份文本。

**它打印。** `Program.show()` 把程序排成 `[i] syscall(args)` 的清单，这份清单就是运行日志的
格式。一个打印不出来的测试用例无法审计，而无法审计的 fuzzer 会让人花一周去猜。

数据模型、逐字节的线格式、guest 执行器与每一个变异算子，见
[docs/PROGRAM_FORMAT.md](docs/PROGRAM_FORMAT.md)。

## 判定 —— 五层

覆盖率来自 guest 内建的 minicov（内核用 LLVM source-based coverage 构建）：内核在正常退出或
panic 前打印覆盖率缓冲区指针，引擎通过 QEMU HMP Monitor 的 `memsave` 导出原始 profile，再用
`llvm-profdata` 提取函数与区域特征（替换了在 KVM 下从不触发的 TCG 插件）。在此之上，五层判定
内核*做了什么*，而不只是走了哪些分支。

| 层 | 问题 | 证据 |
|---|---|---|
| L1 | 崩溃或挂死了吗？ | console 里的 panic 签名；超时标志加墙钟后备 |
| L2 | 每个调用的 errno 是 Linux 会给的吗？ | 与一个推演整个文件系统状态的符号模型逐条对账 |
| L3 | 这一轮之后文件系统还活着吗？ | 重新挂载后比对：树、文件*内容*、inode 支撑，外加水平/垂直越权 |
| L4 | 文件系统自己的账平了吗？ | 超级块自由计数 vs 逐位走查位图 |
| L5 | 掉电后的状态合法吗？ | 掉电注入，按 Hydra/SymC3 的四 case 矩阵分类 |

L2 是让这个工具不止于找崩溃的关键：内核在 Linux 返回 `EPERM` 的地方返回成功时会被抓到，
哪怕什么都没崩、覆盖率也一模一样。

**每个缺陷类型一个 oracle。** 判定代码在 `oracle/checks/` 下按缺陷类型分文件，`oracle.py`
只负责解析一次 console、按注册表派发、强制去重。加一个新检查就是加一个模块加两行注册；
`oracle.py` 不用改。门控由每个 oracle 自己声明——能不能说话是证据的性质，不是层编号的性质。

**五层里有几层为什么不信任模型。** L2 预测 errno，所以它继承手抄规则犯的每一个错 —— 一条
capability 规则抄错，一轮就产出十四条假签名。写向越权因此只看首尾两次快照：内容比对
fixture 与轮后镜像（md5 是 guest 自己打印的）、属主从镜像解析、判断「有没有有权改它的主体
在场」只看程序自己声明的 uid。读向越权仍需要 euid 时间线（读不留字节），但比对的两端同样
是字节。模型 errno 的缺陷结构上污染不了这些。

```
priv-escalation  属主 uid 1000，内容 c1bb4f81.. -> 3f17a71d..
                 （euid 1001 时有一次写到达它，既不是 0 也不是 1000）
```

发现项按稳定键去重，所以同一个 bug 无论被哪次变异撞到都只报一次。

每一层的门控、证据、去重键，以及两行加一个 oracle 的做法，见
[docs/ORACLE.md](docs/ORACLE.md)。

## 路径池：跟着 Hydra 走

变异器填的每个路径参数都来自镜像里真实存在的路径，只有**新名字**是随机的、并且挂在某个真实目录下。这是 Hydra 的 `src/istat/istat` 那一路：挂载镜像、走一遍、导出成 (路径, 类型) 列表，mutator 之后拿它来填参数。

`src/image.rs` 是它的 Rust 实现，在启动时解析一次镜像，产出一个按类型分区的池：`dirs` / `non_dirs`，对应 Hydra 的 `avail_dirs` / `avail_non_dirs`。`want_for` 逐系统调用挑分区，和 Hydra 的 mutator 一样：`getdents64`、`rmdir` 抽目录，`unlink` 抽非目录，创建类调用（`mkdirat`、`mknodat`、`symlinkat`）必抽新叶子，`openat` 有 30% 抽新叶子、其余抽已存在的对象（Hydra 的 `rand_path()`）。

这个池对保真度的影响是量出来的，不是论证出来的。修之前是两个缺陷叠在一起：

**引擎根本没有路径池。** `pick_ref` 有 30% 的概率把一个路径位置填成随机整数、70% 填成随机变量，于是每一条新插入的调用都撞上恰好躺在那里的东西。真实路径只出现在语料里，因为那 12 个种子程序自带它们、而变异恰好留住了。

更糟的是**语料和镜像不一致**：`-seeds` 里的程序是对着 `seed_ext2.img` 生成的，而运行挂载的是另一张镜像。两者只共享 `d1` 和 `lost+found`，所以 66% 的路径参数是只存在于旧镜像里的陈旧名字，20% 是编出来的，只有 12% 是真的。

两处都修好之后，同一批语料是 **76% 真实路径、0% 陈旧**。

最能说明问题的是 guest 的 errno 分布，直接从串口日志（`[SX n] <syscall> r=… e=…`）数出来：

| errno | 路径池之前（随机路径，15115 次调用） | 路径池之后（真实路径，6517 次调用） |
|---|---|---|
| `0` 成功 | 12.8% | **57.2%** |
| `ENOENT` | **42.0%** | 不进前七 |
| `EINVAL` | 13.8% | 23.2% |
| `EACCES` | 7.7% | 2.6% |
| `EBADF` | 6.7% | 6.0% |
| `EEXIST` | 5.0% | 不进前七 |
| `EOPNOTSUPP` | 3.0% | 2.3% |
| `EFAULT` | 不进前七 | 不进前七 |

修之前有五分之二的调用在找一个从不存在的路径；那部分没有了，成功率从八分之一涨到二分之一强。日志里占主导的系统调用也随之变了：之前前三名是 `getxattr`（2270）、`mkdirat`（1693）、`unlinkat`（1674），一堵注定失败的墙；之后是 `openat`（1078）、`fsync`（572）、`fchmodat`（416）、`utimensat`（413），都是真的在碰文件系统的调用。

剩下的 23% `EINVAL` 是下一个要清的东西。把每条返回 EINVAL 的调用对回它实际拿到的参数，指出来的是三个具体缺陷，而不是一句含糊的「参数是垃圾」：

**`Flags` 位置会被改指到任意变量。**「把这个参数指向另一个变量」那个算子不区分参数种类，于是 flag 字里装的是路径字符串的地址，内核把 ASCII 当位掩码读 —— `renameat2` 收到 flags = 0x35，也就是字符 `'5'`，`statx` 收到 0x0d00。那是 EINVAL，而 EINVAL 是死路：调用根本到不了 syscall 主体。

**`Buf` 位置有同样的问题**，路径字符串也算在内，于是 `readv(fd, <"d1/a_rw" 的地址>, 64)` 让内核读到 `{iov_base = "d1/a_rw", iov_len = 8}`。

**`pick_flags` 让每一位独立地以 1/2 概率保留。** 这让空集成为 1/2ⁿ 的结果，其余每种组合都是表从没承诺过合法的东西。`renameat2` 的 gate 是 `NOREPLACE|EXCHANGE|WHITEOUT`，它的 7 个子集里有 5 个是 Linux 直接拒绝的组合（`WHITEOUT` 不能和其它任何位一起用）。gate 是合法位的 OR，不是「它们的子集都合法」的声明。

三个都修了：`Flags` 与 `Const` 位置不再参与改指算子，`Buf` 位置只抽非字符串变量，空集现在是 `pick_flags` 的众数结果而不是最罕见的结果。

`runner/mkseeds.py` 从镜像自己的树生成语料，于是那个目录是镜像的函数，而不是一件需要手工同步的产物。

## 运行

引擎需要一份带覆盖率插桩的 Asterinas 镜像（`--coverage`）、一个带 `sysexec` 的 initramfs，以及宿主上的 `llvm-profdata`：

```sh
python3 tools/dumpsys.py table > engine/syscalls.txt   # 仓库里已存一份
python3 tools/dumpsys.py operators ci/operators.json > engine/operators.txt
python3 tools/dumpsys.py seeds canary/cases seeds
cd engine
cargo build --release
./target/release/asterafl -seedimg /path/to/seed.img -seeds ../seeds \
    -table syscalls.txt -operators operators.txt \
    -oracle oracle_bridge.py -out ../out -n 400
```

`-seedimg` 值得单独说一句。它曾经是编译期写死的默认值，而指向错误镜像的唯一症状，是 fixture 从错误的镜像构建、程序也按错误的镜像判定。现在启动日志会打印它读的是哪个文件、以及从里面解析出了多大的池。

参考驱动（`runner/`）也可以独立运行，完全不依赖 Rust 引擎就能驱动两个维度：

```sh
python -m runner.main --help
```

每次执行都是一次完整的 QEMU 启动，没有快照恢复：`14` 上约 22 秒，HPCCUBE 上约 40 秒，`122` 上约 15 秒（实测见 [docs/LONGRUN.md](docs/LONGRUN.md)）。引擎自己的调用方式、覆盖率环境变量与吞吐上限见 [engine/README.md](engine/README.md)。

## 被测文件系统

### 目前支持

| 类型 | 选择方式 | 镜像维度 | 种子构造 | 符号模型 |
|---|---|---|---|---|
| ext2 | 默认 | 在 metadata 区间（位图、inode 表、目录块）内 havoc / 块对齐 splice | `mke2fs -d` 从暂存目录填充；不需要 root，不需要 loop | 有（`MODEL = True`）：L2、L3 的模型半边、L4、L5 |
| exFAT | `--fs exfat` | 结构 poke（boot region 与 FAT 字段），每次写入都修复主 boot checksum 与备份 boot region；在 metadata 区间（FAT、目录簇、分配位图）内 havoc；块对齐 splice | `mkfs.exfat --full-format` + loop 挂载填充；需要一次 root，之后复用镜像 | 无（`MODEL = False`）：L1 与不依赖模型的检查（`l3.preserved`、`l3.content`、`l3.privilege`、`l3.read-privilege`） |

```sh
python -m runner.main run -n 50 --fs exfat
```

`ext2` 保留原来的扁平 `WORKDIR/...` 布局；其他类型用 `WORKDIR/fs/<name>/`
（种子、目标镜像、ISO、console 日志），两种类型不会互相覆盖；
`ASTERFUZZ_SEED_IMAGE` 与 `ASTERFUZZ_ISO` 对任何类型仍然优先。ISO 构建时把
`AFASTYPE=<MOUNT_TYPE>` 写进 guest 命令行，guest 用它挂载 `/dev/vda`。

### 怎么适配

一个驱动就是 `oracle/fs/<name>/` 一个包，再在 `oracle/fs/__init__.py` 里加一行，
`runner.main run --fs <name>` 即可使用：

| 接口 | 含义 |
|---|---|
| `NAME`、`MOUNT_TYPE` | `--fs` 的取值与 guest 的 `mount -t` 字符串 |
| `MODEL` | 符号模型是否认识这种 on-disk 格式 |
| `make_seed(path) -> bytes` | 造（或复用）一个已填充的原始镜像 |
| `make_image_mutator(seed)` | 可调用 `(base, donor, rng) -> bytes`，带 `.usable(img)` 可挂载性闸门 |
| `image_kinds(img)` | 生成器用的 `{path: FO_*}` 名字词表 |
| `tree(img)` | 模型回放用的起始 `Tree` |
| `metadata_ranges(img)` | 内核按元数据解析的字节区间；havoc 与 splice 只在其中进行（`[]` 回退到整条尾巴） |
| `detect(img)` | 按 magic 识别类型，`runner.mkseeds` 用 |

每一项实际要解决什么：

1. **种子。** 优先不需要 root 的构造方式（ext2 的 `mke2fs -d`）。格式没有
   populate-from-directory 选项时，loop 挂载一次、写树、卸载、保留成品镜像；
   需要 root 就明说，不能把空镜像喂给下游。
2. **Guard。** 解析出内核真正会读的元数据边界；边界之下做 havoc 只会让挂载失败、
   浪费一次 boot。
3. **`usable()`。** 挂不上的候选学不到东西：先检查内核最先检查的结构（magic、
   boot checksum、根簇/根 inode），并在每次结构 poke 后修复校验和——exFAT 要同时
   修复主 checksum 和备份 boot region。
4. **树读取器与 metadata 区间。** 名字、类型、大小是生成器取路径的来源，必须和
   变异器用同一份解析；同一份解析也给出变异器瞄准的 metadata 区间。落在文件数据或
   空闲块里的翻转会被原样读回，不会改变内核行为。
5. **能力差异。** 格式之间能表达的东西不同：exFAT 没有符号链接、FIFO、硬链接、
   POSIX 权限位和 xattr，uid/gid 来自挂载选项。种子树要按能力过滤，这些调用在模型
   支持之前应当预期 ENOTSUP。

`MODEL = True` 还要求在 `oracle/model/` 里有对应的 on-disk 语义：该格式的树构造，
以及文件系统特有的 errno 规则（ext2 模型里已有若干，例如 `FA_EXT2_MODES`）。没有
这些之前保持 `MODEL = False`：`main.py` 会传 `strict_image=False`，运行打印
`model=off (L1-only)`，L2、L3 的模型半边、L4、L5 静默，而不是对着空树制造差异。

`tests/test_fs_registry.py` 是模板：用真实 boot region 当 checksum 基准、用规格形状
的卷测读取器、测变异器长度与 `usable()`、注册表默认值、以及按类型的产物目录。

### 未来候选

| 候选 | 镜像变异 | 需要什么 |
|---|---|---|
| ext4 | 大部分适用 | extents / 64bit / checksum 解析；extent 出现后 ext2 模型不够用 |
| overlayfs | 部分（upper 层） | 两层 + 挂载选项枚举，以及带挂载点栈的模型 |
| procfs / cgroupfs | 不适用 | 伪文件系统：节点/控制文件模板，不是镜像 |
| tmpfs | 不适用 | 没有 on-disk 格式；分配器与 cgroup 语义 |
| btrfs / xfs | 可以，但昂贵 | 每种文件系统都要完整格式解析器与模型；工作量在解析器本身 |
| virtiofs | 不适用 | host 侧 `virtiofsd` + 第二个设备；属于部署，不是 fuzzer |

`mount(2)`、inotify、range lock 是**系统调用词表**，不是文件系统：需要的是
`oracle/syscalls.py` 的表项与模型状态，完全不涉及镜像。它们和 `--fs` 维度分开推进。

### 需要改动哪里

- `oracle/fs/<name>/` —— 驱动（种子、变异器、名字词表、树、detect）。
- `oracle/fs/__init__.py` —— `PROFILES` 里加一行。
- `oracle/config.py` —— 非 `ext2` 类型不需要改：按类型的目录与 seed/ISO 名字已经
  从 `--fs` 推导。
- `oracle/model/` —— 只在打开 `MODEL` 时需要：该格式的树构造与各系统调用族里的
  errno 规则。
- `engine/src/image.rs` 与 `engine/src/executor.rs` —— Rust 引擎的路径池仍只解析
  ext2，且写死 `seed_ext2.img`；要让引擎跑其他类型，得由 Python 侧提供路径池与
  fixture（计划中），或者再写一份 Rust 解析器。

完整调用方式、吞吐上限、以及如何复现一条发现，见 `engine/README.md`。

## 算子知识库

生成器越界 havoc 过去从五个固定字面量和两个随机数里取。那不是运气问题，是算术：在
64 位空间里，值得试的值是那些挨着别人写下的边界坐着的值 ——
`FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE` 几乎永远不会从 `randrange(0, 1 << 64)` 里出来。

`ci/operators.json` 就是这些值的表，每一条绑在让这个值变得有意思的那段代码上。两个驱动都读它：
Python 生成器直接读 JSON，Rust 引擎读由 `tools/dumpsys.py operators` 从同一份 JSON 生成的
`engine/operators.txt`，用 `-operators` 传入。之后每次 havoc 只多一次查表。**没有知识库时两个
驱动的行为与之前完全一致**，这正是这个文件可以放心长大的原因。

实测 4000 次 `fallocate` mode 参数的越界抽样：没有它时，值得试的四个 mode 占 13%（其中 `0`
还是靠通用池碰巧抽出来的）；有它时占 96% —— 而通用池仍然保留自己的份额，因为一个只会吐自己
值的知识库会让运行比它替换掉的那个更窄。

```sh
# 引擎那份表（仓库里存了一份 engine/operators.txt）
python3 tools/dumpsys.py operators ci/operators.json > engine/operators.txt

# 一个 Rust 函数由什么构成，作为摘要
python tools/operators.py extract /home/ubuntu/asterinas/kernel/core/src/syscall/fallocate.rs

# 一条锚定好、预填好、等着填值和理由的骨架条目
python tools/operators.py draft <file> --symbol try_from \
    --syscall fallocate --arg 1

# 每个锚点还指着它声称的那个函数吗？
python tools/operators.py validate

# 一份 diff，变成现在值得跑的算子
python tools/operators.py plan --changed kernel/core/src/syscall/fallocate.rs
```

锚点是 `{file, symbol, sha256}` —— 一个符号名加*那个函数体*的哈希，从不用行号。上游把
`parse_gpt` 往下挪了几行而不修它的三个 bug，按行号的基线因此把同一份内核报成四个幻影修复加
四个幻影回归。`validate` 把这种情形报成 `edited`（条目需要重读）、`moved`（符号换了文件）、
`ambiguous`（名字从来不够具体）或 `gone`；后三种让 CI 失败。同一套检查也覆盖
`ci/domain-map.json`，它的模式曾经烂成 29 条匹配不到任何真实文件的规则。

`l0.yml` 把依赖内核树的那一半放在 fuzzing 宿主上跑，其余在 stock runner 上。

## 构建种子镜像

`tools/mkseed2.sh` 构建一个 8 MB 的 ext2 镜像，为变异而调优：8 个块组、116 个 inode、块占用率 83%、完整的权限阶梯（0000 到 0755，外加 setuid 和 setgid）、一个 sticky 目录、一个仅 root 可进的子树、一个 5 名字的硬链接集合、真实的 xattr、一个 FIFO、一个 socket，以及七个符号链接（能解析的、悬空的、自环的、超长的都有）。

最后这条属性才是关键。一个逼真但稀疏的镜像会把几乎每一次随机比特翻转都送进空闲空间或文件数据。实测：同一个 35 系统调用的程序，跑在这个种子上到达 **2152 条边，而对着一个常规的 12-inode 镜像只有 1755 条**；guest 的 errno 分布也从"几乎全是 `ENODATA`"变成横跨 `ENOENT`、`OK`、`EINVAL`、`EEXIST`、`EOPNOTSUPP`、`EISDIR`。

检查任意镜像：

```sh
python3 tools/seedan.py seed_ext2_v2.img
```

**对着意图检查镜像，而不是对着构建日志。** 四趟 `debugfs` 各自报告成功、`e2fsck` 报告干净，镜像照样可能带着没人要求的 mode 出厂 —— 这事发生过：交付的镜像里 `/d1` 和 `/d1/a_ro` 是 mode 0 而不是 0755 和 0444，`/d1/a_rw` 是 0666 而不是 0644。之后每一次权限比对都被安静地扭曲了，而没人发现，因为错误的 mode 打印出来和正确的长得一模一样。`tools/verify_seed.py` 通过 `debugfs` 把成品镜像读回来，对 51 条路径 —— mode、类型、属主、全部七个符号链接目标、硬链接集合的链接数 —— 与 `mkseed2.sh` 声明的表比对：

```sh
python3 tools/verify_seed.py /path/to/seed.img   # 任何不匹配即退出 1
```

`mkseed2.sh` 在每次构建结束时调用它，于是失败落在造成它的那次构建上，而不是之后某次运行。

## 让声明保持诚实的工具链

让一句话不会活得比它描述的东西更久的那些工具。完整索引见 [tools/README.md](tools/README.md)。

**`tools/minimize.py`** —— 照 syz-repro 拆成两段：语法段（删掉没人引用的变量，**零次执行**）与语义段（按对半粒度删块，再双向逐条删，每个候选一次 boot，只有签名还在才保留）。实测把一个真实的 fchmodat 案例从 40 条压到 3 条、49 个变量压到 3 个，用 49 次 boot，落盘后重读再 boot 验证。

**`tools/verify_seed.py`** —— 种子镜像对着它的构建者声明的那张表检查（51 条路径：mode、类型、属主、符号链接目标、硬链接数），构建日志不作为依据。

**`tools/cmin.py`** —— 用集合覆盖蒸馏语料。真实数据实测：12 个种子 → 保留 9 个，`features_lost == 0`（7388 个特征一个不丢）。`--apply` 会带上每个附属文件，因为缺了镜像的 queue 条目不可复现。

**`tools/diff_router.py`** —— 把内核 diff 变成变异预算：逐文件行区间 → 定域（`ci/domain-map.json`）→ 反查可达的系统调用（`ci/reach.json`）→ 镜像/程序权重配比。没有任何系统调用可达的文件，权重推向镜像那一维。

**`tools/canary.py`** —— 回放 40 个冻结用例，并拿提交过的基线判定新条目。夜间和周级工作流（`l2-nightly.yml`、`l3-weekly.yml`）把它与引擎、cmin、`tools/draft_issues.py` 串起来，后者为每个新签名写一份 Markdown 草稿 —— 只出草稿；开 issue 是人的决定。

**`tools/priv_acceptance.py`**、**`tools/privread_acceptance.py`** 和 **`tools/crashcheck.sh`**（配 `tools/checkboot.sh` 做 guest 恢复半边）—— 越权与掉电一致性两层的验收脚本。各自跑真实启动并打印自己的结论。

## 代码在哪里

| 路径 | 是什么 |
|---|---|
| `oracle/model/` | Linux 语义模型，按职责拆分：`errors`/`xattr_rules`/`paths`/`perms`/`tree`/`state`/`image`/`shadow`，以及 `syscalls/` 下按系统调用族拆分的处理器（表里 84 个系统调用、82 个处理器）与 sync 边界持久层 |
| `oracle/oracle.py` | `check()` 和各层的辅助函数 |
| `oracle/checks/` | 一个缺陷族一个模块（一个模块可以注册多个 oracle）：`l1_crash`、`l2_errno`、`l3_preserved`、`l3_content`、`l3_privilege`、`l3_readback`、`l3_integrity`、`l3_inode_accounting`、`l4_leak`、`l5_crashcase` |
| `oracle/crashcase.py` | SymC3 的四 case 分类器（纯函数，无 I/O）|
| `oracle/sysexec.c` | guest 执行器：裸系统调用、批处理 TOC、逐调用 md5 摘要 |
| `engine/src/` | Rust 引擎：变异器、语料、执行器、oracle 桥 |
| `tests/` | 442 个通过、17 个在缺 fixture / 内核树 / cut 镜像 / 验收程序时跳过：模型语义、算子分布、各层检查器的门控、掉电矩阵、两个越权不变式 |

## 关于配置的说明

`oracle/config.py` 的默认值是开发机上的路径（`/home/ubuntu/...`），每一个都能用环境变量
覆盖：`ASTERFUZZ_WORKDIR`、`_QEMU`、`_CPU`、`_ACCEL`、`_ISO`、`_SEED_IMAGE`、`_OVMF`、
`_ASTERINAS`、`_MINICOV`、`_MON_SOCK`、`_LLVM_PROFDATA`、`_KERNEL_ELF`、`_LD_LIBRARY_PATH`、
`_HYDRA_CORPUS`、`_HYDRA_MUTATOR`、`_FS`、`_OPERATORS`。`ASTERFUZZ_SKIP_BUILD=1` 让 oracle 用
预构建的 ISO，不需要本机有内核源码树。引擎自己的变量（`ASTERFUZZ_COV_*`、`_FIXTURE`、
`_FIXDIR`、`_NO_FIXBUILD`、`_SCHEDULE`、`_KEEP_ON_FINDING`）见
[engine/README.zh-CN.md](engine/README.zh-CN.md)。

## 贡献

贡献路径就是 canary：一个声明变成一个用例，用例进入冻结集合，`tools/canary.py`
每次运行都回放它。带上证据（console、Linux 差分、或一个复现程序），而不只是声明 ——
这是每条现存条目都必须满足的规则。

## 许可证

[MIT](LICENSE)
