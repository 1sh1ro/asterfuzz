# 架构

| 位置 | 职责 |
|---|---|
| [`engine/`](../engine/README.zh-CN.md) | Rust 引擎的用例调度、程序变异、VM 执行和覆盖率反馈 |
| [`oracle/`](../oracle/README.md) | Python 模型与各层判定 |
| [`runner/`](../runner/README.md) | Python 参考驱动（对照臂），只支持 ext2 |
| [`oracle/sysexec.c`](../oracle/sysexec.c) | Guest 内的 AFS1 解析和系统调用执行 |
| [`tools/`](../tools/README.md) | 种子镜像、离线检查、canary 回放和语料蒸馏 |
| [`canary/`](../canary/) | 已签入的回归用例及分歧基线 |
| [`ci/`](../ci/README.md) | 引擎与工具读取的数据表（算子、可达性、系统调用表） |
| [`kernel-fixtures/`](../kernel-fixtures/README.md) | **不属于本仓库**：待 cherry-pick 进 asterinas 的测试用例暂存区 |
| [`tests/`](../tests/) | Python 单元测试与跨语言一致性测试 |

`kernel-fixtures/` 的文件不参与本仓库的任何构建或运行。它们是给
[asterinas](https://github.com/asterinas/asterinas) 仓库准备的测试用例，
接线方式见该目录自己的 README。

## 依赖方向

```
runner/ ──┐
          ├──> oracle/        判定：模型 + 分层检查
engine/ ──┘
```

`oracle/` 不导入 `runner/`，`engine/` 只通过 `engine/oracle_bridge.py` 的
JSON 契约调用 Python。一轮执行里 Rust 与 Python 唯一的接触面就是这个 bridge。

## 同一个概念的多份实现

AFS1 程序格式在四处各有一份实现，改动必须同步：

| 位置 | 角色 |
|---|---|
| [`oracle/program.py`](../oracle/program.py) | **权威定义**，序列化的唯一出处 |
| [`engine/src/prog.rs`](../engine/src/prog.rs) | Rust 侧镜像，注释里自称 "a mirror of it" |
| [`oracle/sysexec.c`](../oracle/sysexec.c) | Guest 内的 C 实现，解析并执行程序 |
| [`runner/generator.py`](../runner/generator.py) | Python 参考驱动的生成与变异 |
| [`engine/src/mutator.rs`](../engine/src/mutator.rs) | Rust 引擎自己的变异器 |

线格式由 `tests/test_model_semantics.py::test_serialization_roundtrip_is_stable`
和 `engine/src/prog.rs` 里的 canary 回环测试缝合。**变异语义没有对应的缝合
测试**：算子知识库同时存在于 `engine/operators.txt`、`ci/operators.json` 和
`oracle/operators.py` 三处，三者漂移时不会有测试变红。

## 一轮的边界

一次执行由磁盘镜像和一条 AFS1 程序组成。VM 的生命周期由执行模式管理，
每一轮仍有自己的输入和观测。Rust 引擎当前默认冷启动，`-snapshot` 会在有快照的
fixture 上复用 guest。[VM 执行方式](SNAPSHOT.md)

1. 引擎从种子镜像准备 fixture 池并提取路径池。变异轮先选 fixture，再编辑程序。
   **已知缺陷：冷启动路径不按选中的 fixture 下标取镜像。**
   `engine/src/main.rs` 的 `run_round` 在没有快照时走
   `unwrap_or_else(|| exec.cfg.seed_image.clone())`，即无论本轮抽到哪个 fixture
   都暂存同一份 pristine 种子镜像；`fixture` 下标被算出来但没有用上。
   因为默认模式就是冷启动（`-snapshot` 关闭），**默认配置下镜像维度完全空转**：
   fixture 池确实建出来了（ext2 走 `oracle.fixtures`，exFAT 走
   `engine/src/exfat.rs::build_fixtures`，共 `fix0` pristine 加 4 个扰动镜像），
   产物却从未送进 guest。快照模式下 `pool.image(fixture)` 生效，维度正常。
   [执行分派](../engine/src/main.rs)
2. 执行器写入序列化后的程序，启动或恢复 QEMU。Guest 从 workload 盘读入程序，
   在挂载的镜像上执行。[输入线格式](PROGRAM_FORMAT.md)
3. Guest 记录 syscall 结果，以及程序前和重挂载后的文件系统视图。轮前和轮后
   清单、文件校验和及可用镜像分别提供不同的证据。[Guest 入口](../runner/main.py)
4. 宿主机把程序、日志、运行状态和可用镜像交给 Python bridge。Oracle 独立于
   覆盖新颖性运行。各检查按其证据门控决定是否给出发现。[Bridge](../engine/oracle_bridge.py) ·
   [证据要求](ORACLE.md#轮次证据)
5. 在引导运行中，引擎按覆盖特征和新发现签名决定是否入队。覆盖率解析可与下一轮
   guest 执行重叠。[覆盖率与语料](../engine/README.zh-CN.md#判定)

## 覆盖率

Rust 和 Python 的执行路径都可从 LLVM 插桩过的 Asterinas guest 读取 minicov。
宿主经 QEMU monitor 导出 profile，再通过 `llvm-profdata` 得到计数。函数入口与
region 计数各自按桶组成特征。Rust 引擎可用空程序采集基线，把挂载、扫描等固定
步骤的覆盖率计入已见集合。[配置与字段](../engine/README.zh-CN.md#判定)

## 文件系统类型

Rust 引擎用 `-fs ext2|exfat|ramfs` 选择被测文件系统：mount 类型、种子盘、
路径池和判定面随之变化。ext2 的镜像变异器仍是 Python（`oracle/fs/ext2/`），
exFAT 的读取器、结构化 poke、引导区修复与可挂载闸门在 `engine/src/exfat.rs`，
ramfs 没有镜像维度。exFAT 和 ramfs 没有符号模型，只应用证据满足门控的检查。
[引擎参数](../engine/README.zh-CN.md#参数) · [Python runner](../runner/README.md)
（runner 只有 ext2）
