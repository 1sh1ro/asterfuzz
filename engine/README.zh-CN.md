# asterafl

Rust 引擎负责 ext2 用例执行、程序变异、覆盖率反馈和语料管理。
[Python oracle](../docs/ORACLE.md) 为引擎和参考驱动提供同一套判据。

[English](README.md) · [架构](../docs/ARCHITECTURE.md)

## 运行

引擎需要 QEMU、OVMF、initramfs 中带 `sysexec` 的 Asterinas ISO、种子镜像和
配套语料。ISO 准备、种子构造和输入表生成见[工具索引](../tools/README.md)。
在 `engine/` 下执行 `cargo build --release`，产物为 `target/release/asterafl`。

在引擎目录下查看参数：

```sh
./target/release/asterafl --help
```

| 参数 | 用途 |
|---|---|
| `-workdir DIR` | 运行目录，默认为当前目录。报告和队列写入其中的 `out/`。 |
| `-iso PATH`、`-seedimg PATH` | guest ISO 和种子磁盘，默认取运行目录中的 `asterfuzz.iso` 和 `seed_ext2.img`。 |
| `-repo DIR`、`-seeds DIR` | 源码目录默认为构建时的仓库，提供 `engine/` 下的两张表和 Python bridge。程序语料默认取仓库的 `canary/cases`。 |
| `-n N`、`-t SECONDS`、`-seed N` | 限制变异轮数、设置总时间预算或指定随机种子。默认 60 轮。单设正数 `-t` 时取消默认轮数上限；两种上限都设时，先到的生效。 |
| `-workers N`、`-snapshot`、`-accel MODE` | worker 数量、复用快照和加速方式（`kvm` 或 `tcg`）。默认单 worker、冷启动、KVM。 |
| `-lkl LIB` | 指定用于比较 errno 的 LKL 库。 |
| `-coverage`、`-coverage=SUBSTRING` | 启用覆盖率，原始 profile 写入 `mc/`。可按函数名子串筛选。 |
| `-toolchain DIR` | 指定包含匹配 LLVM 工具和库的 rustup 工具链目录。 |
| `-fixtures DIR`、`-fixture INDEX` | 复用预建 fixture 目录并跳过构建，或固定 fixture 下标。 |
| `-checkcov FILE` | 单独检查已有的覆盖率 profile。 |

迁移 Rust 启动命令时，将旧的 `ASTERFUZZ_*` 环境变量换成参数。用 `-workdir` 定位输出，用 `-repo` 定位 bridge 和两张表。引擎从 `PATH` 查找 `python3`。独立 Python runner 沿用自己的[配置](../oracle/config.py)。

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
