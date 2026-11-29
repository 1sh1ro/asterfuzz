# 文档

`docs/` 下的设计文档用中文写；顶层的 [README.md](../README.md) /
[README.zh-CN.md](../README.zh-CN.md) 与 [engine/README.md](../engine/README.md) /
[engine/README.zh-CN.md](../engine/README.zh-CN.md) 各有中英两份。代码级的调用方式在
[engine/README.md](../engine/README.md) 和 [tools/README.md](../tools/README.md)。

| 文件 | 回答什么 |
|---|---|
| [ARCHITECTURE.md](ARCHITECTURE.md) | 组件、一轮的完整生命周期、覆盖率流水线、语料与调度、镜像维度 |
| [PROGRAM_FORMAT.md](PROGRAM_FORMAT.md) | 输入程序的数据模型、`AFS1` 线格式、guest 执行、变异算子与类型门 |
| [ORACLE.md](ORACLE.md) | 判定：一个缺陷类型一个 oracle，各自的证据、门控、去重键，以及怎么加一个 |
| [CI.md](CI.md) | L0–L3 四层 CI、canary 的三方判定、草稿流程 |
| [LONGRUN.md](LONGRUN.md) | 长时间 campaign：实例工作目录、sbatch 模板、启动失败处理 |
| [SNAPSHOT.md](SNAPSHOT.md) | 快照模式：一次启动跑多个程序、磁盘与内存回滚的实测、隔离性检查 |
| [../tools/README.md](../tools/README.md) | 工具索引；`checkdata.py` 检查部署的数据文件是否比代码旧 |
| [../engine/README.md](../engine/README.md) | Rust 引擎：调用方式、覆盖率信号、吞吐上限、复现一条发现 |
| [../runner/README.md](../runner/README.md) | Python 参考/对照驱动：为什么保留、包含什么、什么时候可以删 |
| [../engine/README.zh-CN.md](../engine/README.zh-CN.md) | 同上，中文 |

阅读顺序：先看顶层 README 的“两个维度”和“判定”，再按需进入本目录。改代码前值得读
`ARCHITECTURE.md` 的“探索与判定的分工”，它在解释为什么判定只有 Python 一份实现。
