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
`mount("/dev/vda","/mnt","ext2",...)`，init 之前不挂载任何东西**。init 在程序前后各拍一次
文件系统快照（挂载同一个盘），供 L3 判定比较。

**种子盘**（`-seedimg`，默认运行目录下的 `seed_ext2.img`）由 `tools/mkseed2.sh` 生成，
不需要 root。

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

# 固定随机种子，结果可复现
... -t 600 -seed 12345
```

建议开 `-coverage`。不开时引擎只靠崩溃和 errno 判定，不会保留触达新代码的输入，日志里会提示 `BLIND`。
插桩是构建时的事：`build-kernel.sh` 默认开，`COVERAGE=0 bash tools/build-kernel.sh` 关。

## 参数

14 个运行参数。`-kernel` 和 `-initrd` 必填，其余可选。`asterafl --help` 是最权威的列表。

| 参数 | 用途 |
|---|---|
| `-kernel FILE` | Asterinas 内核 ELF，由 `tools/build-kernel.sh` 构建。运行必填。 |
| `-initrd FILE` | initramfs，由 `tools/build-initramfs.sh` 打包。运行必填。 |
| `-t SECONDS` | 整个运行的时间预算，含启动和种子阶段。不写就一直跑。 |
| `-workdir DIR` | 运行目录，默认当前目录。报告和队列写入其中的 `out/`。 |
| `-seedimg PATH` | 种子盘，默认运行目录下的 `seed_ext2.img`。 |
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

## 与旧版启动方式的关系

`fcd8791` 之前引擎从 ISO 启动（OVMF + GRUB），init 脚本预先挂载镜像，挂载路径本身不被测试。
现在 ISO 路径已删除：内核和 initramfs 都是独立文件，改哪个重跑哪个脚本，挂载由程序自己做。
独立 Python runner 仍从 ISO 启动，见[它的说明](../runner/README.md)。

## 判定

种子和变异用例达到可判定阶段时，都会经过 [Python bridge](oracle_bridge.py)。
Bridge 返回带版本的 JSON，未知版本记为 bridge 失败。`distinct_findings` 是唯一
签名数，包含资源观测与待复核的语义差异。[Oracle 的证据要求](../docs/ORACLE.md)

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
