# asterafl

Rust 引擎负责 ext2 用例执行、程序变异、覆盖率反馈和语料管理。
[Python oracle](../docs/ORACLE.md) 为引擎和参考驱动提供同一套判据。

[English](README.md) · [架构](../docs/ARCHITECTURE.md)

## 运行

引擎需要 QEMU、OVMF、initramfs 中带 `sysexec` 的 Asterinas ISO、种子镜像和
配套语料。ISO 准备、种子构造和输入表生成见[工具索引](../tools/README.md)。
在 `engine/` 下执行 `cargo build --release`，产物为 `target/release/asterafl`。

| 参数 | 用途 |
|---|---|
| `-seedimg <path>` | 指定种子镜像。省略时使用配置默认值，可在启动日志的路径池一行核对。 |
| `-seeds <dir>` | 加载与种子镜像匹配的程序。 |
| `-table <path>`、`-operators <path>` | 覆盖本目录中的系统调用表与算子表。 |
| `-oracle <path>` | 覆盖 Python bridge 路径，默认值来自构建该二进制的源码 checkout。 |
| `-out <dir>` | 指定引擎产物目录。QEMU 的工作路径另行配置。 |
| `-n <轮数>`、`-t <秒数>` | 设置变异迭代上限、秒数预算或两者。准备、基线和种子阶段之后，才在相邻变异轮之间检查截止时间。 |
| `-snapshot` | 对已有快照的 fixture 每轮恢复 guest。默认每轮冷启动。[VM 执行方式](../docs/SNAPSHOT.md) |

`ASTERFUZZ_WORKDIR` 调整引擎的 ISO、镜像和串口路径。覆盖率 monitor 的地址另用
`ASTERFUZZ_MON_SOCK` 配置。`ASTERFUZZ_ACCEL` 在两种执行路径下都可选择 KVM
（默认）或 TCG。Python runner 的 `ASTERFUZZ_ISO`、`ASTERFUZZ_QEMU` 和
`ASTERFUZZ_CPU` 只由 Python 配置读取。
[Rust 配置](src/executor.rs) · [Python 配置](../oracle/config.py)

`ASTERFUZZ_FIXDIR` 指定 fixture 目录。每个需要重建 fixture 的运行使用独立可写目录。
`ASTERFUZZ_NO_FIXBUILD=1` 读取预生成的池。`ASTERFUZZ_FIXTURE` 固定选择的下标。
当前在没有快照池的冷启动路径上，即使循环选择了其他 fixture，执行器仍以配置的种子镜像
准备磁盘。解释镜像差异前应核对实际使用的镜像。

## 覆盖率与判定

把 `ASTERFUZZ_MINICOV` 设为 profile 输出目录后，引擎经 monitor 读回 guest 的 LLVM
minicov profile。用 `ASTERFUZZ_LLVM_PROFDATA` 指定匹配的解析工具，函数入口与区域
计数按桶转成覆盖率特征。未启用 minicov 时报告为盲跑。

| 配置 | 作用 |
|---|---|
| `ASTERFUZZ_COV_FILTER` | 只保留函数名匹配的覆盖数据。 |
| `ASTERFUZZ_COV_BASELINE` | 预载用同一 ISO 采集的基线 profile。 |
| `ASTERFUZZ_COV_AUTOBASELINE=0` | 未给显式基线时，关闭默认的空程序基线。 |
| `ASTERFUZZ_COV_MEASURE_ONLY=1` | 收集覆盖率，停用按覆盖新颖性入队。 |
| `ASTERFUZZ_KEEP_ON_FINDING=0` | 引导运行只按覆盖率入队。默认也保留带来新发现签名的输入。 |
| `ASTERFUZZ_LKL_LIB` | `liblkl.so` 路径。设置后，每轮与 QEMU 并行运行 LKL，并用 LKL 的逐调用 errno 结果作为 L2 判据，不再使用 Python 模型的 errno 预测。 |

种子和变异用例达到可判定阶段时，都会经过 [Python bridge](oracle_bridge.py)。
Bridge 返回带版本的 JSON，未知版本记为 bridge 失败。`distinct_findings` 是唯一
签名数，包含资源观测与待复核的语义差异。[Oracle 的证据要求](../docs/ORACLE.md)

## Worker 与语料

调度器给每个 worker 单独建输出目录，使用 `<out>/shared` 交流语料。QEMU 工作路径和
fixture 配置由子进程继承。`-out` 分开之后，冷启动盘和 monitor 路径仍可能共用。
各 worker 各自记账覆盖率。可选的共享特征图按当前策略影响调度和发布。
[调度器](src/main.rs) · [共享数据](src/shared.rs)

入队项以 `<tag>.prog` 和 `<tag>.feats` 写到 `queue/`，供语料蒸馏使用。
多 worker 的队列分别在 `w0/`、`w1/` 等目录下。日志里的 `boots` 统计执行次数，
包括快照轮。[运行日志](../docs/LONGRUN.md)

## 进阶阅读

- [输入格式与变异](../docs/PROGRAM_FORMAT.md)
- [快照隔离与历史耗时](../docs/SNAPSHOT.md)
- [实验记录与发现复核](../docs/FINDINGS_LEDGER.md)
- [原始引擎实验及离线构建记录](https://github.com/1sh1ro/asterfuzz/blob/ad05e945bc53a45ac4f15e33fa0d1b15996da863/engine/README.md)
