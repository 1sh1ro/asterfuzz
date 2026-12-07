# oracle

判定层。给定一轮执行（guest 控制台日志、程序、模型回放、镜像），回答
"内核的行为是否和模型一致"。

这个包只做判定，不做搜索。搜索在 [`engine/`](../engine/README.zh-CN.md)
（Rust，产品路径）和 [`runner/`](../runner/README.md)（Python，对照臂）里。

**判据本身不在这里。** 各层的判定对象、证据门控、去重键、`strict_image` 的
语义、模型的文件布局，都在 [docs/ORACLE.md](../docs/ORACLE.md)。这个 README
只讲这个包**怎么组织**，方便读代码时知道该先打开哪个文件。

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

**exFAT 的磁盘格式不在这里。** 它的读取器、结构化 poke、引导区修复和可挂载闸门
都在 `engine/src/exfat.rs`（Rust），仓库里只有这一个 exFAT 解析器。Python 侧
`oracle/fs/exfat/` 只剩模型视图：能力声明（无 symlink、无 mode 位、xattr 是
EOPNOTSUPP、非 root 不能 unlink）和名字的大写比较规则，树本身来自引擎 dump 的
JSON（`model.tree_from_engine_json`）。它没有 `make_seed`，所以 runner 驱动不了它
（`fs.runnable()` 只列 ext2），但引擎的 `-fs exfat` 靠它让 L2 判定。
`oracle/fs/ext2/` 仍是完整实现：种子、变异器、解析器都在 Python。

## `base.py` 和 `oracle.py` 的分工

**`base.py` 定义"一个检查是什么"** —— 契约、gate、去重键。

**`oracle.py` 定义"一轮里这些检查怎么协作"** —— 谁先跑、谁的结果影响谁、
去重怎么算。

`base.py` 的文件头写着这条契约：

> Each Oracle answers exactly one question, names the defect it reports, and
> declares its own gate.

**gate 属于检查自己**，因为"某个检查为什么不能说话"是它自己证据的属性，
不是层级的属性：`content` 在任何可挂载镜像上都成立，`readback` 需要一个
能解析出同样字节的模型。

引擎的 bridge（`engine/oracle_bridge.py`）和 runner 都调用
`oracle.py::check()`，它是**一轮**的入口：接收 guest 日志、程序、模型回放和
镜像，返回发现项。`check()` 走到 `base.run_registry(r)`
（`oracle/oracle.py:331`），由注册表逐个调用各个检查。

## 模型

`model/` 是内核行为的**参考实现**，用 Python 写的符号文件系统。模型**假设
文件系统已经挂载**（树以挂载点为根），所以 `mount` 不是要跟踪的状态变化。

**未建模的调用会被静默跳过。** `tests/test_model_coverage.py` 守住这条：
`SYSCALLS` 里的每个调用都必须有 `sc_<name>` 处理器，否则模型回放会跳过它，
后面每一个操作就会拿"模型从没建立过的状态"去判定。

`model/` 不 import `runner/` 或 `engine/`。它只依赖 `program.py` 和
`syscalls.py`。

## 死代码

`oracle.py` 里还留着四个早期版本的 helper（`_untouched_content_mismatches`、
`_ownership_violations`、`_priv_read_violations`、`_written_readback_mismatches`）。
它们**不再被判定路径调用**——真正在跑的实现是 `checks/l3_content.py` 的
`untouched_mismatches` 和 `checks/l3_readback.py` 的 `readback_mismatches`，
`checks/l3_privilege.py` 自己实现了权限两端的比较。这四个只剩测试在引用，
是等待清理的死代码。
