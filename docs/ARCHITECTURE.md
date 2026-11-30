# 架构

| 位置 | 职责 |
|---|---|
| [`engine/`](../engine/README.zh-CN.md) | Rust 引擎的用例调度、程序变异、VM 执行和覆盖率反馈 |
| [`oracle/`](ORACLE.md) | Python 模型与各层判定 |
| [`runner/`](../runner/README.md) | Python 参考驱动及 exFAT 执行入口 |
| [`oracle/sysexec.c`](../oracle/sysexec.c) | Guest 内的 AFS1 解析和系统调用执行 |
| [`tools/`](../tools/README.md) | 种子镜像、离线检查、canary 回放和语料蒸馏 |
| [`canary/`](../canary/) | 已签入的回归用例及分歧基线 |

## 一轮的边界

一次执行由磁盘镜像和一条 AFS1 程序组成。VM 的生命周期由执行模式管理，
每一轮仍有自己的输入和观测。Rust 引擎当前默认冷启动，`-snapshot` 会在有快照的
fixture 上复用 guest。[VM 执行方式](SNAPSHOT.md)

1. 引擎从种子镜像准备 fixture 池并提取路径池。变异轮先选 fixture，再编辑程序。
   当前无快照池时，冷启动路径实际暂存配置的种子镜像，选中的下标可能与实际磁盘
   不一致。[执行分派](../engine/src/main.rs)
2. 执行器写入序列化后的程序，启动或恢复 QEMU。Guest 从 workload 盘读入程序，
   在挂载的镜像上执行。[输入线格式](PROGRAM_FORMAT.md)
3. Guest 记录 syscall 结果，以及程序前和重挂载后的文件系统视图。轮前和轮后
   清单、文件校验和及可用镜像分别提供不同的证据。[Guest 入口](../runner/main.py)
4. 宿主机把程序、日志、运行状态和可用镜像交给 Python bridge。Oracle 独立于
   覆盖新颖性运行。各检查按其证据门控决定是否给出发现。[Bridge](../engine/oracle_bridge.py) ·
   [证据要求](ORACLE.md#轮次证据)
5. 在引导运行中，引擎按覆盖特征和新发现签名决定是否入队。覆盖率解析可与下一轮
   guest 执行重叠。[覆盖率与语料](../engine/README.zh-CN.md#覆盖率与判定)

## 覆盖率

Rust 和 Python 的执行路径都可从 LLVM 插桩过的 Asterinas guest 读取 minicov。
宿主经 QEMU monitor 导出 profile，再通过 `llvm-profdata` 得到计数。函数入口与
region 计数各自按桶组成特征。Rust 引擎可用空程序采集基线，把挂载、扫描等固定
步骤的覆盖率计入已见集合。[配置与字段](../engine/README.zh-CN.md#覆盖率与判定)

## 文件系统类型

Rust 引擎当前使用 ext2 路径池。Python runner 的 `--fs ext2|exfat`
选择镜像构造、路径解析和 guest 挂载类型。exFAT 的模型接口标为不可用于严格回放，
因此只应用证据满足门控的检查。[文件系统接口](../oracle/fs/) ·
[Python runner](../runner/README.md)
