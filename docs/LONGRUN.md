# 长时间运行

Rust 引擎的构建和参数见[引擎说明](../engine/README.zh-CN.md)。
默认每轮冷启动，传入 `-snapshot` 后优先使用 fixture 的快照。Python runner
每轮冷启动。[执行模式与历史耗时](SNAPSHOT.md)

## 工作目录

独立运行可以共享只读的 ISO、种子镜像和 OVMF。每个实例为可变的磁盘、程序、
串口日志、monitor socket 和覆盖率输出指定自己的路径。引擎的 `-out` 控制报告
和语料的输出位置，QEMU 路径通过 `ASTERFUZZ_WORKDIR` 和
`ASTERFUZZ_MON_SOCK` 等配置。自行构建 fixture 的并发引擎也需要独立的 fixture
目录。内置 `-workers` 调度器只拆分 `-out` 目录，worker 继承相同的 QEMU 工作路径和
fixture 配置。涉及并发冷启动或快照回退时，要核对这些路径是否存在共享写入。
[Rust 配置](../engine/README.zh-CN.md#运行) · [Python 配置](../oracle/config.py)

## 运行日志

| 信号 | 含义 |
|---|---|
| `boots=`（Rust） | 已执行的轮次，包含快照恢复后的轮次 |
| `coverage_dumps=`（Rust） | 成功与预期的覆盖率导出数 |
| `deaths=`、`recoveries=`（Rust） | 常驻快照进程退出和恢复的计数 |
| `LAUNCH_FAIL`（Python） | 本轮没有可供判定的 console |
| `qemu_stderr.log` 或快照 guest 的 `*.qemu_stderr.log` | QEMU 启动诊断 |
| `distinct_findings=`（Rust）或 `unique_bugs=`（Python） | 去重键数量，可据此定位待复核的发现 |

判断启动失败时，优先使用执行器状态、串口和 QEMU stderr。每轮耗时会随工作负载和
机器变化。Python runner 连续三次启动失败时中止运行。
[Python 运行循环](../runner/main.py) · [Rust 执行器](../engine/src/executor.rs)

## 产物

引擎用 `-seeds` 读取已有语料。入队的 `.prog` 和 `.feats` 可用
`tools/cmin.py` 蒸馏。Python runner 的 `queue/` 保存自己的程序和元数据，
与 Rust 的覆盖率文件布局不同。Python runner 的首次崩溃签名及现场在
`WORKDIR/crashes/`。[工具索引](../tools/README.md)

[历史 sbatch 模板](https://github.com/1sh1ro/asterfuzz/blob/ad05e945bc53a45ac4f15e33fa0d1b15996da863/docs/LONGRUN.md#sbatch-模板)使用 Python runner 和当时
的集群路径。
