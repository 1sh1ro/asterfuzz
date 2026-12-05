# oracle

判定层。给定一轮执行（guest 控制台日志、程序、模型回放、镜像），回答
"内核的行为是否和模型一致"。

这个包只做判定，不做搜索。搜索在 [`engine/`](../engine/README.zh-CN.md)
（Rust，产品路径）和 [`runner/`](../runner/README.md)（Python，对照臂）里。
判据的完整说明见 [docs/ORACLE.md](../docs/ORACLE.md)。

## 分层

| 层 | 问的问题 |
|---|---|
| L1 | 内核崩了吗？挂死了吗？ |
| L2 | 每个 errno 是 Linux 会给的吗？ |
| L3 | 文件系统状态对吗？（内容、inode 账目、元数据、权限、读回、卸载） |
| L4 | 文件系统的账目对吗？（块分配泄漏） |
| L5 | 掉电一致性对吗？（注册中，在离线检查里验证） |

## 目录结构

| 位置 | 职责 |
|---|---|
| `base.py` | **Oracle 接口与注册表**。`Oracle` 类定义了契约，`REGISTRY` 是全部检查的名单 |
| `oracle.py` | 一轮的调度器。构造 `Round`，跑注册表，算去重签名 |
| `roundctx.py` | 每轮构建一次的共享上下文，让解析器只跑一遍 |
| `checks/` | 每个缺陷类别一个模块，一个文件就是一类缺陷 |
| `model/` | 符号模型：内核应该怎么表现 |
| `model/syscalls/` | 模型对系统调用的处理，一个 `sc_<name>` 一个调用 |
| `fs/` | 文件系统维度：镜像怎么造、怎么读、怎么扰动 |
| `fs/ext2/` | ext2 自己的镜像构造、元数据读写与扰动 |
| `program.py` | **AFS1 程序格式的权威定义**，序列化的唯一出处 |
| `syscalls.py` | 系统调用登记表 `SYSCALLS` 与编号表 `NR` |
| `operators.py` | 参数值知识库的读取器（数据在 `ci/operators.json`） |
| `expect.py`、`imageread.py`、`analyze_img.py` | 读回与镜像差异分析 |
| `crashcase.py` | 掉电一致性判定（移植自 Hydra/SymC3） |
| `leak.py`、`leakcheck.py` | 块分配账目检查 |
| `config.py` | 路径、超时等配置 |
| `status.py` | 只读诊断：跑之前先打印这次会判定什么 |

**exFAT 不在这里。** 它的读取器、结构化 poke、引导区修复和可挂载闸门现在都在
`engine/src/exfat.rs`（Rust），Python 侧的 `oracle/fs/exfat/` 已经删除。
`oracle/fs/` 现在只有 ext2 一份实现。

## 两条判定路径

包里同时存在两套东西，用途不同：

**`oracle.py::check()` —— 活的判定路径。** 引擎的 bridge
（`engine/oracle_bridge.py`）和 runner 都调用它。它是**一轮**的入口：接收
guest 日志、程序、模型回放和镜像，返回发现项。

**`base.py` 的注册表 —— `check()` 内部用的。** `check()` 走到
`base.run_registry(r)`（`oracle/oracle.py:331`），由注册表逐个调用各个检查。

两者的分工是：**`base.py` 定义"一个检查是什么"**（契约、gate、去重键），
**`oracle.py` 定义"一轮里这些检查怎么协作"**（谁先跑、谁的结果影响谁、
去重怎么算）。所以 `oracle.py` 里那份 250 行的老 `check()` 已经被拆到
`checks/` 各个模块里，但 `oracle.py` 本身仍然是那个编排者。

## 一个缺陷类别 = 一个 Oracle

`base.py` 的文件头写着这条契约：

> Each Oracle answers exactly one question, names the defect it reports, and
> declares its own gate.

**gate 属于检查自己**，因为"某个检查为什么不能说话"是它自己证据的属性，
不是层级的属性：`content` 在任何可挂载镜像上都成立，`readback` 需要一个
能解析出同样字节的模型。

两者的分工是：**`base.py` 定义"一个检查是什么"**（契约、gate、去重键），
**`oracle.py` 定义"一轮里这些检查怎么协作"**（谁先跑、谁的结果影响谁、
去重怎么算）。

`oracle.py` 里还留着四个早期版本的 helper（`_untouched_content_mismatches`、
`_ownership_violations`、`_priv_read_violations`、`_written_readback_mismatches`）。
它们**不再被判定路径调用**——真正在跑的实现是 `checks/l3_content.py` 的
`untouched_mismatches` 和 `checks/l3_readback.py` 的 `readback_mismatches`，
`checks/l3_privilege.py` 自己实现了权限两端的比较。这四个只剩测试在引用，
是等待清理的死代码。

## 模型

`model/` 是内核行为的**参考实现**，用 Python 写的符号文件系统：

- `tree.py` —— 模型回放所针对的树，模型**假设文件系统已经挂载**（树以挂载点
  为根）。
- `syscalls/` —— 每个被建模的系统调用一个 `sc_<name>` 处理器。
- `mutators.py` —— 哪些调用会改变文件系统或描述符表。
- `perms.py` —— POSIX 权限算术，所有走路径的处理器共用。
- `paths.py` —— 路径规范化，**唯一决定一个路径名是什么意思的地方**。
- `errors.py` —— errno 编号、参数标志、模型强制的上限。
- `state.py` —— 回放结果、掉电一致性状态机。
- `shadow.py` —— 分歧之后，用内核自己的答案重建树。

**未建模的调用会被静默跳过。** `tests/test_model_coverage.py` 守住这条：
`SYSCALLS` 里的每个调用都必须有 `sc_<name>` 处理器，否则模型回放会跳过它，
后面每一个操作就会拿"模型从没建立过的状态"去判定。

`model/` 不 import `runner/` 或 `engine/`。它只依赖 `program.py` 和
`syscalls.py`。

## 两条判定路径的证据

`strict_image` 决定模型派生的检查能不能说话：

- `strict_image=True` —— guest 挂载的文件系统，模型完整读过。errno 矩阵和
  模型派生的持久化检查成立。
- `strict_image=False` —— 镜像被扰动过，模型和 guest 读的是**同一份损坏的
  字节**，模型不建模的结构会变成一处人为制造的"分歧"。此时只保留崩溃检测和
  纯字节事实类的检查。

`engine/oracle_bridge.py` 会按本轮挂载的是哪个镜像来选 `strict_image`。
