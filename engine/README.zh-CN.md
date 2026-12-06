# asterafl

Rust 引擎负责 ext2 用例执行、程序变异、覆盖率反馈和语料管理。
[Python oracle](../docs/ORACLE.md) 为引擎和参考驱动提供同一套判据。

[English](README.md) · [架构](../docs/ARCHITECTURE.md)

## 快速开始

```sh
# 1. 编译引擎（在 engine/ 下）
cargo build --release

# 2. 构建内核和 initramfs（首次克隆 Asterinas，约几分钟；增量构建约 1 分钟）
bash tools/build-kernel.sh        # 产出 engine/target/asterinas.elf（默认带覆盖率插桩）
bash tools/build-initramfs.sh     # 产出 engine/target/initramfs.cpio.gz

# 3. 准备运行目录和种子盘
bash tools/mkseed2.sh ~/af-run/seed_ext2.img

# 4. 跑
engine/target/release/asterafl -workdir ~/af-run \
    -kernel engine/target/asterinas.elf -initrd engine/target/initramfs.cpio.gz \
    -coverage
```

不写 `-t` 就一直跑，按 Ctrl+C 停止。引擎会先打印汇总再退出，连按两次则立即结束。
限时跑用 `-t 1800`（秒）。结果在 `~/af-run/out/`。

### 需要

| | |
|---|---|
| 系统包 | `qemu-system-x86`、`e2fsprogs`（提供 `mke2fs` 和 `debugfs`）；内核构建另需 `gcc`、`make`、`flex`、`bison`、`bc`、`git` |
| Python | 3.10 或更新，只用标准库，不需要装包 |
| Rust | rustup，工具链按 Asterinas 的 `rust-toolchain.toml` 自动安装 |
| 加速 | 默认用 KVM，需要对 `/dev/kvm` 有读写权限。没有就加 `-accel tcg`，实测每次启动约 11 秒，KVM 约 3 秒 |

不需要 OVMF、GRUB、xorriso 或 Nix。QEMU 直接 `-kernel` 启动，没有固件和镜像层次。

### 三个产物

**内核 ELF**（`-kernel`）由 `tools/build-kernel.sh` 构建：克隆 Asterinas 到 `/root/asterinas`
（可用第二个参数指向已有 checkout），`cargo osdk build` 编译，默认 `COVERAGE=1` 插桩。
脚本把编译用的工具链写在 `engine/target/asterinas.elf.toolchain`，引擎读它来选
`llvm-profdata`——profraw 的格式只有编译内核的那个 LLVM 认，这个匹配是自动的。
`COVERAGE=0` 构建则不插桩，`-coverage` 会报错。

**initramfs**（`-initrd`）由 `tools/build-initramfs.sh` 打包：busybox、静态编译的
`sysexec`、和一个把挂载留给程序的 init——**程序的第一个调用是
`mount("/dev/vda","/mnt","<文件系统>",...)`，init 之前不挂载任何东西**。init 在程序前后各拍一次
文件系统快照（挂载同一个盘），供 L3 判定比较。第二个参数选文件系统：
`bash tools/build-initramfs.sh engine/target/initramfs-exfat.cpio.gz exfat`，产物按文件系统分开。

**种子盘**（`-seedimg`，默认运行目录下的 `seed_<fs>.img`）按文件系统各建一次：

| `-fs` | 种子盘 | 怎么建 | 路径名 |
|---|---|---|---|
| `ext2`（默认） | `seed_ext2.img` | `bash tools/mkseed2.sh ~/af-run/seed_ext2.img`，不需要 root | 小写 |
| `exfat` | `seed_exfat.img` | `bash tools/build-exfat-seed.sh engine/target/seed_exfat.img`，需要 root 和一个空闲 loop 设备（脚本自动找；或 `ASTERFUZZ_EXFAT_SEED=` 指向现成镜像） | **大写** |
| `ramfs` | 无 | 内存文件系统，引擎自动铺一块空白占位盘，程序 `mount -t ramfs` 后从空目录开始 | 小写 |

exFAT 的路径名大写不是风格：Asterinas 的 exFAT 驱动按原始大小写算 name hash，而盘上的 hash 覆盖的是大写名，小写条目过不了 hash、目录列表在第一个失败处截断成空（[FINDINGS_LEDGER §3](../docs/FINDINGS_LEDGER.md#3-claimed-but-not-reproduced-here)）。种子、路径池、语料里每个程序的路径变量三处都大写化，缺一处都会让每个调用 ENOENT。

### 程序怎么执行

每轮冷启动：内核 + initramfs + 两块 virtio 盘（种子盘 `/dev/vda`、程序盘 `/dev/vdb`）。
init 起 devtmpfs 后调用 `sysexec`，它读 `/dev/vdb` 里的 AFS1 程序，从 `mount` 开始逐个
发出系统调用。串口上每个调用一行 `[SX n] name r=<ret> e=<errno>`。guest 退出时内核打印
`#### Coverage: <地址> <长度>`，引擎通过 QEMU monitor 把这段内存存成 profraw。

### 第一次跑会看到什么

启动时先构建 fixture 池，再把语料里的种子逐个跑一遍，然后开始变异。带证据采集的每轮约
7 秒（KVM），仓库自带的 37 个种子光种子阶段就要几分钟。所以 `-t 60` 会在种子阶段就结束，
这是正常的。要看变异阶段，给足时间：`-t 600` 以上。

日志里 `[afl] done:` 那一行是汇总，`boots` 是启动虚拟机的次数，`distinct_findings` 是发现数。
有发现时，可重放的用例在 `out/queue/`。

### 常用组合

```sh
# 开覆盖率反馈，4 个 worker 并行，跑 2 小时
asterafl -workdir ~/af-run -kernel engine/target/asterinas.elf \
    -initrd engine/target/initramfs.cpio.gz -t 7200 -coverage -workers 4

# 测 exFAT：initramfs 和种子盘都要按 exfat 建
bash tools/build-initramfs.sh engine/target/initramfs-exfat.cpio.gz exfat
bash tools/build-exfat-seed.sh engine/target/seed_exfat.img
asterafl -workdir ~/af-run -fs exfat -kernel engine/target/asterinas.elf \
    -initrd engine/target/initramfs-exfat.cpio.gz -seedimg engine/target/seed_exfat.img -t 600

# 测 ramfs：只要 initramfs，没有种子盘。语料默认用 engine/ramfs-seeds/——
# ramfs 挂载后是空的，canary 的语料第一个路径调用就会 ENOENT，所以它有一套
# 先建（mkdir、open O_CREAT、write）再测的种子。
bash tools/build-initramfs.sh engine/target/initramfs-ramfs.cpio.gz ramfs
asterafl -workdir ~/af-run -fs ramfs -kernel engine/target/asterinas.elf \
    -initrd engine/target/initramfs-ramfs.cpio.gz -t 600

# 固定随机种子，结果可复现
... -t 600 -seed 12345
```

建议开 `-coverage`。不开时引擎只靠崩溃和 errno 判定，不会保留触达新代码的输入，日志里会提示 `BLIND`。
插桩是构建时的事：`build-kernel.sh` 默认开，`COVERAGE=0 bash tools/build-kernel.sh` 关。

## 参数

16 个运行参数。`-kernel` 和 `-initrd` 必填，其余可选。`asterafl --help` 是最权威的列表。

| 参数 | 用途 |
|---|---|
| `-kernel FILE` | Asterinas 内核 ELF，由 `tools/build-kernel.sh` 构建。运行必填。 |
| `-initrd FILE` | initramfs，由 `tools/build-initramfs.sh` 打包，文件系统要与 `-fs` 一致。运行必填。 |
| `-fs NAME` | 被测文件系统：`ext2`（默认）、`exfat` 或 `ramfs`。决定 mount 的类型、种子盘默认名、路径池和判定面。 |
| `-t SECONDS` | 整个运行的时间预算，含启动和种子阶段。不写就一直跑。 |
| `-workdir DIR` | 运行目录，默认当前目录。报告和队列写入其中的 `out/`。 |
| `-seedimg PATH` | 种子盘，默认运行目录下的 `seed_<fs>.img`。`ramfs` 不需要，引擎自动铺空白占位盘。 |
| `-seeds DIR` | 程序语料，默认取仓库的 `canary/cases`。 |
| `-repo DIR` | 仓库目录，提供 `engine/` 下的两张表和 Python bridge，默认为构建时的仓库。 |
| `-seed N` | 随机种子，默认 0。 |
| `-workers N` | 并行 worker 数量，默认 1。 |
| `-snapshot` | 在执行之间恢复虚拟机快照，而不是每轮冷启动。 |
| `-accel kvm\|tcg` | 虚拟化方式，默认 `kvm`。 |
| `-fixtures DIR` | 复用预建的 fixture 池，跳过启动时的构建。 |
| `-fixture INDEX` | 每轮固定用同一个 fixture，0 是原始种子盘。 |
| `-coverage[=SUBSTRING]` | 开覆盖率反馈，原始 profile 写入 `mc/`。可按函数名子串筛选。 |
| `-toolchain DIR` | 覆盖率工具所在的 rustup 工具链。不写则读内核旁边的 `.toolchain` 记录。 |
| `-lkl LIB` | 用这个 LKL 共享库做 L2 errno 比对。不写则用内置模型。 |
| `-checkcov FILE` | 离线检查一个已有的覆盖率 profile，不启动虚拟机，不需要上面两个必填项。 |
| `-lsseed FILE` | 用引擎的 exFAT 读取器打印种子盘里的路径树，然后退出。不启动虚拟机。`build-exfat-seed.sh` 用它验收自己产出的盘。 |

## 与旧版启动方式的关系

`fcd8791` 之前引擎从 ISO 启动（OVMF + GRUB），init 脚本预先挂载镜像，挂载路径本身不被测试。
现在 ISO 路径已删除：内核和 initramfs 都是独立文件，改哪个重跑哪个脚本，挂载由程序自己做。
独立 Python runner 仍从 ISO 启动，见[它的说明](../runner/README.md)。

## 判定

种子和变异用例达到可判定阶段时，都会经过 [Python bridge](oracle_bridge.py)，
`-fs` 一并传给它。Bridge 返回带版本的 JSON，未知版本记为 bridge 失败。`distinct_findings` 是唯一
签名数，包含资源观测与待复核的语义差异。[Oracle 的证据要求](../docs/ORACLE.md)

判定面随 `-fs` 变化，因为符号模型是按文件系统各自校准的：

| `-fs` | L1 crash/hang | L2 errno 矩阵 | L3 字节事实（content/preserved/metadata/privilege/read-consistency） | L3 模型派生（integrity/inode-accounting） |
|---|---|---|---|---|
| `ext2` | 判 | 判 | 判 | 判 |
| `exfat` | 判 | 判（树来自引擎的读取器；能力集按实测） | 判 | 判 |
| `ramfs` | 判 | 判（空树；完整 POSIX 能力集） | 判 | 跳过：无后状态快照 |

模型的可信度取决于校准程度，非 ext2 的两个更年轻。exFAT 的模型知道：符号链接、硬链接、FIFO 返回 EINVAL，
xattr 返回 EOPNOTSUPP，`chmod`/`chown` 成功但无效果，非 root 的 `unlink` 是 EPERM，`MS_RDONLY` 挂载下所有写操作是 EROFS。
ramfs 的模型知道：挂载点不能删（EBUSY），第二次普通 mount 被允许，`RENAME_WHITEOUT` 是 EINVAL。
这两个文件系统上的 finding 在相信之前值得重放一遍；ledger 记录了哪些签名复现了、哪些没有。
L3 的 `preserved` 和 `content` 不需要模型——它们比较的是内核自己的两次列表和它写下的字节——确认的 exFAT readdir 缺陷就是从这里来的。

exFAT 的轮次要能触达代码，有两个前提：所有名字**大写**（驱动按原始大小写算 name hash，而盘上的 hash 覆盖大写形式，
小写条目过不了 hash、列表会截断），以及所有路径是**绝对路径**——init 在程序 mount 覆盖 `/mnt` 之前 `cd /mnt`，
相对路径从被覆盖的那一层解析，结果是 ENOENT。第二条在所有文件系统上都成立，所以引擎给三个文件系统的路径位置都加前缀。

### 镜像维度

| `-fs` | 镜像变异 | 在哪 |
|---|---|---|
| `ext2` | 启动时经 `oracle.fixtures` 冻结 4 个 fixture（Python 变异器，`mountable()` 门），之后池不变 | `oracle/fs/ext2/` |
| `exfat` | 启动时在 Rust 里建 4 个 fixture：结构化 poke（FAT 链自指、首簇置 0/1、valid size 超出簇链）、元数据区 havoc、簇对齐 splice；`usable()` 可挂载门 + 树变化门 + 池内去重。**运行中池会增长**（见下） | `engine/src/exfat.rs` |
| `ramfs` | 无（内存盘） | — |

exFAT 的镜像维度和程序维度一样有反馈闭环。每条语料条目记住它触达新代码时挂的那张盘（`SysInput.fixture`）：
一轮的镜像默认就是父辈的盘；25% 的轮次在父辈的盘之上再派生（`exfat::mutate`），派生盘写进 `<runtime>/images/it<N>.img`，
能挂载才进池；派生轮若触达新代码被保留，这条语料就绑定那张新盘，后续从它变异的程序都复现同一组字节。
日志里 `it<N>: fix<K>` 是本轮实际挂的池索引，`it<N> parent=pool[P] on it2.img ... img=K kept=true` 里 `on` 是父辈绑定的盘、`img≥5` 表示派生盘被保留。

一次派生会叠加 1–4 层算子（`1 + UR(3)`，和 AFL havoc 的叠加方式一致）：每层独立抽一个算子（结构化 poke / 元数据区 havoc / 簇对齐 splice），层间重新解析卷，因此第 N 层的 poke 瞄的是前几层改完之后的真实结构；某一层把卷改到无法解析时停止叠加。单层产出 3 字节变化，叠加后的盘可以是几十字节——这是单个算子做不到的形状（比如同时改 FAT 项和指向它的目录项）。
Python 侧的 exFAT 驱动已删除，`engine/src/exfat.rs` 是仓库里唯一的 exFAT 解析器；它的测试带着一个真实 `newfs_exfat` 卷的引导区校验和向量（`0x4127441f`），所以它不可能只和自己达成一致。

## Worker 与语料

单 worker 的运行磁盘放在运行目录。多 worker 时，第 N 个 worker 使用 `wN/` 存放运行文件、`out/wN/` 存放结果、`mc/wN/` 存放原始 profile。worker 通过 `out/shared/` 交流语料。
[调度器](src/main.rs) · [共享数据](src/shared.rs)

入队项以 `<tag>.prog` 和 `<tag>.feats` 写到 `queue/`，供语料蒸馏使用。
多 worker 的队列分别在 `out/wN/queue/` 下。日志里的 `boots` 统计执行次数，
包括快照轮。[运行日志](../docs/LONGRUN.md)

## 进阶阅读

- [输入格式与变异](../docs/PROGRAM_FORMAT.md)
- [快照隔离与历史耗时](../docs/SNAPSHOT.md)
- [实验记录与发现复核](../docs/FINDINGS_LEDGER.md)
- [原始引擎实验及离线构建记录](https://github.com/1sh1ro/asterfuzz/blob/ad05e945bc53a45ac4f15e33fa0d1b15996da863/engine/README.md)
