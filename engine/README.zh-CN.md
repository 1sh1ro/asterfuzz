# asterafl

Rust 引擎负责 ext2 用例执行、程序变异、覆盖率反馈和语料管理。
[Python oracle](../docs/ORACLE.md) 为引擎和参考驱动提供同一套判据。

[English](README.md) · [架构](../docs/ARCHITECTURE.md)

## 快速开始

```sh
# 1. 编译引擎（在 engine/ 下）
cargo build --release

# 2. 准备一个运行目录，放入两个镜像
mkdir -p ~/af-run
cp /path/to/asterfuzz.iso ~/af-run/           # Asterinas 内核 ISO
bash tools/mkseed2.sh ~/af-run/seed_ext2.img  # 种子盘，脚本生成

# 3. 跑
engine/target/release/asterafl -workdir ~/af-run
```

不写 `-t` 就一直跑，按 Ctrl+C 停止。引擎会先打印汇总再退出，连按两次则立即结束。
限时跑用 `-t 1800`（秒）。结果在 `~/af-run/out/`。

### 需要

| | |
|---|---|
| 系统包 | `qemu-system-x86`、`ovmf`、`e2fsprogs`（提供 `mke2fs` 和 `debugfs`） |
| Python | 3.10 或更新，只用标准库，不需要装包 |
| 加速 | 默认用 KVM，需要对 `/dev/kvm` 有读写权限。没有就加 `-accel tcg`，实测每次启动约 11 秒，KVM 约 3 秒 |
| 引擎 | 在 `engine/` 下 `cargo build --release` |

### 两个镜像

引擎默认在运行目录里找 `asterfuzz.iso` 和 `seed_ext2.img`，也可以用 `-iso`、`-seedimg` 指定别处。

**种子盘**由仓库脚本生成，不需要 root：

```sh
bash tools/mkseed2.sh ~/af-run/seed_ext2.img
```

**内核 ISO** 需要自己准备。它是 initramfs 里带 `sysexec` 的 Asterinas 镜像，本仓库不构建内核。
没有它引擎跑不起来。`tools/mkiso.py` 能把 `sysexec` 的 initramfs 拼进一个已有的覆盖率 ISO，
但它要求你已经有一个覆盖率内核的 ISO。做法见[工具索引](../tools/README.md)。

固件 `OVMF.fd` 装 `ovmf` 包即可。引擎依次找运行目录下的 `OVMF.fd`、系统的三个常见路径，
最后是 `/root/ovmf/release/OVMF.fd`。

### 第一次跑会看到什么

启动时先构建 fixture 池，再把语料里的种子逐个跑一遍，然后开始变异。每轮冷启动约 3 秒，
仓库自带的 37 个种子光种子阶段就要两分钟左右。所以 `-t 30` 会在种子阶段就结束，
这是正常的。要看变异阶段，给足时间：`-t 600` 以上。

日志里 `[afl] done:` 那一行是汇总，`boots` 是启动虚拟机的次数，`distinct_findings` 是发现数。
有发现时，可重放的用例在 `out/queue/`。

### 常用组合

```sh
# 开覆盖率反馈，4 个 worker 并行，跑 2 小时
asterafl -workdir ~/af-run -t 7200 -coverage -workers 4

# 固定随机种子，结果可复现
asterafl -workdir ~/af-run -t 600 -seed 12345
```

建议开 `-coverage`。不开时引擎只靠崩溃和 errno 判定，不会保留触达新代码的输入，日志里会提示 `BLIND`。
开它需要用覆盖率插桩过的 ISO，普通 ISO 采不到数据。

## 参数

15 个运行参数，全部可选。`asterafl --help` 是最权威的列表。

| 参数 | 用途 |
|---|---|
| `-t SECONDS` | 整个运行的时间预算，含启动和种子阶段。不写就一直跑。 |
| `-workdir DIR` | 运行目录，默认当前目录。报告和队列写入其中的 `out/`。 |
| `-iso PATH`、`-seedimg PATH` | 内核 ISO 和种子盘，默认取运行目录下的 `asterfuzz.iso` 和 `seed_ext2.img`。 |
| `-seeds DIR` | 程序语料，默认取仓库的 `canary/cases`。 |
| `-repo DIR` | 仓库目录，提供 `engine/` 下的两张表和 Python bridge，默认为构建时的仓库。 |
| `-seed N` | 随机种子，默认 0。 |
| `-workers N` | 并行 worker 数量，默认 1。 |
| `-snapshot` | 在执行之间恢复虚拟机快照，而不是每轮冷启动。 |
| `-accel kvm\|tcg` | 虚拟化方式，默认 `kvm`。 |
| `-fixtures DIR` | 复用预建的 fixture 池，跳过启动时的构建。 |
| `-fixture INDEX` | 每轮固定用同一个 fixture，0 是原始种子盘。 |
| `-coverage[=SUBSTRING]` | 开覆盖率反馈，原始 profile 写入 `mc/`。可按函数名子串筛选。 |
| `-toolchain DIR` | 覆盖率工具所在的 rustup 工具链目录，默认自动找 nightly 工具链。 |
| `-lkl LIB` | 用这个 LKL 共享库做 L2 errno 比对。不写则用内置模型。 |
| `-checkcov FILE` | 离线检查一个已有的覆盖率 profile，不启动虚拟机。 |

从旧版本迁移时，把 `ASTERFUZZ_*` 环境变量换成对应的参数：输出位置用 `-workdir`，
bridge 和表的位置用 `-repo`。引擎从 `PATH` 查找 `python3`。
独立 Python runner 沿用自己的[配置](../oracle/config.py)，不受影响。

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
