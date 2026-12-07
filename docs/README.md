# 文档索引

项目入口见 [README](../README.zh-CN.md) 或 [English README](../README.md)。

## 实现与运行

| 文档 | 内容 |
|---|---|
| [ARCHITECTURE.md](ARCHITECTURE.md) | 一轮测试的数据流、代码职责、覆盖率和镜像类型 |
| [PROGRAM_FORMAT.md](PROGRAM_FORMAT.md) | 输入程序、AFS1、guest 执行和变异 |
| [ORACLE.md](ORACLE.md) | 各层判据、证据门控、去重和已知限制 |
| [SNAPSHOT.md](SNAPSHOT.md) | VM 执行模式、快照、恢复和隔离实测 |
| [CI.md](CI.md) | Workflow 当前实际执行的步骤及报告的含义 |
| [LONGRUN.md](LONGRUN.md) | 长时间运行时的工作目录、日志和故障排查 |
| [IMAGE_RETENTION.md](IMAGE_RETENTION.md) | 镜像留存、delta 和 canary 接入 |
| [引擎](../engine/README.zh-CN.md) · [English](../engine/README.md) | Rust 引擎的构建、参数和运行产物 |
| [Oracle](../oracle/README.md) | 判定层：模型、分层检查、注册表契约 |
| [Python runner](../runner/README.md) · [工具](../tools/README.md) | 参考驱动与辅助工具 |
| [数据表](../ci/README.md) | `ci/` 下各张表是什么、从哪来、谁读它 |

## 缺陷分析

| 文档 | 内容 |
|---|---|
| [IMAGE_MUTATION_SURVEY.md](IMAGE_MUTATION_SURVEY.md) | 镜像变异手段的调研与现状 |
| [gpt_partition_parse_panics.md](github_issue_gpt_partition_parse_panics.md) | GPT 解析 panic 的缺陷分析（内核侧，非本仓库代码） |

## 实验记录与提案

| 文档 | 内容 |
|---|---|
| [FINDINGS_LEDGER.md](FINDINGS_LEDGER.md) | 缺陷复核、对照实验和运行数据 |
| [DESIGN_AND_ROADMAP.md](DESIGN_AND_ROADMAP.md) · [PILOT_PROPOSAL.md](PILOT_PROPOSAL.md) | 原型设计、早期测量和项目提案 |
| [ORACLE_DESIGN.md](ORACLE_DESIGN.md) · [CI_ROADMAP.md](CI_ROADMAP.md) | Oracle 与 CI 的历史设计提案 |
| [Issue #99](https://github.com/1sh1ro/asterfuzz/issues/99) | 拟议的常驻 guest 与快照执行模式 |

较早的实验细节见整理前的 [英文 README](https://github.com/1sh1ro/asterfuzz/blob/ad05e945bc53a45ac4f15e33fa0d1b15996da863/README.md)、
[中文 README](https://github.com/1sh1ro/asterfuzz/blob/ad05e945bc53a45ac4f15e33fa0d1b15996da863/README.zh-CN.md)、[英文引擎记录](https://github.com/1sh1ro/asterfuzz/blob/ad05e945bc53a45ac4f15e33fa0d1b15996da863/engine/README.md)、
[中文引擎记录](https://github.com/1sh1ro/asterfuzz/blob/ad05e945bc53a45ac4f15e33fa0d1b15996da863/engine/README.zh-CN.md)和[快照记录](https://github.com/1sh1ro/asterfuzz/blob/ad05e945bc53a45ac4f15e33fa0d1b15996da863/docs/SNAPSHOT.md)。
