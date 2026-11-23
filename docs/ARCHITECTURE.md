# 架构

## 组件

| 位置 | 语言 | 职责 |
|---|---|---|
| `engine/` | Rust（LibAFL 0.13） | 决定下一轮跑什么：语料、调度、变异、覆盖率 |
| `oracle/` | Python | 判定：符号模型、oracle 注册表、发现去重、程序契约 |
| `oracle/checks/` | Python | 一个缺陷类型一个 oracle（见 `docs/ORACLE.md`） |
| `oracle/sysexec.c` | C（guest 内） | 执行：按 `AFS1` 逐条发原始系统调用 |
| `runner/` | Python | 参考/对照驱动：QEMU harness、语料、生成器；非 ext2 类型目前的唯一驱动 |
| `tools/` | Python / shell | 种子镜像、语料蒸馏、diff 路由、canary 回放 |
| `canary/` | JSON | 40 个冻结回归用例（33 个程序 + 7 个镜像探针）与已知分歧基线 |
| `ci/` | JSON | 系统调用可达性、算子知识、域映射 |

```mermaid
flowchart LR
    subgraph host[宿主机]
        E[engine<br/>探索] -->|写 ops.img| Q
        E -->|engine/oracle_bridge.py| O[oracle<br/>判定]
        Q[QEMU] -->|console + memsave| E
        O -->|findings JSON| E
    end
    subgraph guest[guest]
        S[sysexec] -->|raw syscall| K[Asterinas<br/>coverage 构建]
        K -->|mount / umount| D[(ext2 镜像)]
    end
    Q --- guest
```

## 一轮的边界

一次执行就是一个 `(镜像, 程序)` 对，完整结果由一次 QEMU 启动产生。

1. **选镜像。** 默认由引擎在启动时调 `oracle/fixtures.py` 造 5 个 fixture（也可以用 `python3 -m oracle.fixtures <seed> <dir> 4` 离线预生成，再用 `ASTERFUZZ_FIXDIR` + `ASTERFUZZ_NO_FIXBUILD=1` 让引擎只读，这样镜像策略完全归 Python）：`fix0` 是原始种子，`fix1..4` 是 Python 的 ext2 变异器产生的扰动镜像。候选先过 `mountable()` 可挂载性门控，再要求至少一个具名字段（inode 的 mode/uid/size/链接数/块指针、目录项或 superblock 字段）相对 `fix0` 真的变了 —— 只过 `mountable()` 的扰动大多落在文件数据和空闲空间里，guest 分辨不出来。之后镜像冻结。每轮以 `P_DIRTY = 0.25` 抽一个扰动镜像，其余用 `fix0`（`engine/src/main.rs`）。
2. **变异程序。** `SysMutator` 在上一轮选中的语料条目上做结构类或参数类编辑（见 `PROGRAM_FORMAT.md`）。
3. **写盘。** 程序序列化成 `AFS1`，补零到 512 字节整数倍，写到 `ops.img`。
4. **启动。** QEMU 用 q35 + OVMF，三块设备：CD-ROM（`--coverage` 构建的 Asterinas ISO）、`/dev/vda`（被测镜像）、`/dev/vdb`（程序）。
5. **guest 执行。** init 脚本按固定顺序做：`mount vda /mnt` → `[LS0_START]`/`[LS0_END]` 树列表 → `[CT0_START]`/`[CT0_END]` 每个文件的 md5 → `cd /mnt` → `sysexec 0` → `sync` → `umount` → 重新 `mount` → `[LS_START]`/`[LS_END]` 与 `[CT_START]`/`[CT_END]` → `[FDONE]` → `poweroff`。
6. **取覆盖率。** 内核在退出前打印 `#### Coverage: <vaddr> <len>`；引擎通过 QEMU HMP monitor 的 `memsave` 把这段内存导出成 profraw。
7. **判定。** 引擎调用 `engine/oracle_bridge.py`，把 console、程序、轮后镜像交给五层 oracle，拿回 findings。判定在每一轮都跑，与覆盖率无关 —— 覆盖率已经见过的 bug 仍然是 bug。
8. **入队。** 见下一节。

引擎的两个表都由仓库里的工具生成：`-table` 来自 `tools/dumpsys.py table`（从 `oracle/syscalls.py` 导出，仓库里存了一份 `engine/syscalls.txt`），`-operators` 来自 `tools/dumpsys.py operators ci/operators.json`（仓库里存了 `engine/operators.txt`，和 runner 读的是同一份 `ci/operators.json`）。种子语料用同一张镜像构建（`tools/dumpsys.py seeds` 或 `runner/mkseeds.py`）。

`[LS0_START]`/`[LS0_END]` 之间是 guest 在挂载后、程序运行前自己打印的 `ls -laR` 视图，L3 拿它当参照；`[CT0_START]`/`[CT0_END]` 之间是同一时刻每个文件的 md5，用来区分“文件还在”和“内容没被改”。

## 探索与判定的分工

Rust 侧只管搜索：下一轮跑哪个父代、怎么变异、保留谁。Python 侧只管判定：符号模型、errno 对账、发现去重。两边通过 `engine/oracle_bridge.py` 交换 JSON；bridge 输出带 `version`，引擎不认识的 schema 算 oracle 失败，不是空轮。

ext2 的搜索产品路径是 `engine/`；`runner/main.py run` 保留为参考/对照实现（同一套判定、独立的搜索策略），同时仍是非 ext2 类型的唯一驱动（引擎的路径池尚未支持其他格式）。新特性先进引擎，避免两个搜索栈继续各自演化。

这个切分有一条硬理由：判定规则在 Python 里只有一份实现。把它在 Rust 里再写一遍，两份规格会各自漂移，而判定偏了以后报出来的每条发现都要人工重新核对。

## 覆盖率

覆盖率来自 guest 内建 minicov（内核用 LLVM source-based coverage 构建），不经过 QEMU 的 TCG 插件 —— 插件在 KVM 下从不触发，那条路径已经删除。

`parse_profraw_features`（`engine/src/main.rs`）把 `llvm-profdata show --all-functions --counts` 的输出变成特征：**函数入口计数**与**每个 region 计数**，各自按 AFL 的 `count_class_lookup8` 分桶。分桶在这个目标上可用，因为覆盖率是确定性的：同一个程序在同一个镜像上两次启动，特征集差异为零（含分桶，`tools/blobfeatures.py` 测过）。

三个环境变量调整信号：

| 变量 | 作用 |
|---|---|
| `ASTERFUZZ_COV_FILTER` | 只保留名字包含该串的函数。`10aster_core2fs` 是 `aster_core::fs` 的 v0 mangling 形式；用裸词 `fs` 会误中泛型 `core` 符号 |
| `ASTERFUZZ_COV_BASELINE` | 冒号分隔的 blob 列表，启动前把它们覆盖的函数与特征预先计入已见集合。harness 每次启动都会挂载并递归列出整棵树，不扣掉这笔基线，第一个用例看起来就覆盖了 4,654 个文件系统函数 |
| `ASTERFUZZ_COV_MEASURE_ONLY` | 照常收集并报告覆盖率，但不按新特征保留输入。它让“信号有没有用”这个问题可以在两个都产出覆盖率数据的对照臂之间提问 |

minicov 打开且没有显式给基线时，引擎自己对每个 fixture 各启动一次空程序，把并集预先计入（`ASTERFUZZ_COV_AUTOBASELINE=0` 关闭这一行为）。

## 语料与调度

一条输入进入语料需要满足其一：

- 它带来了新的覆盖率特征；
- 它触发了一个本次运行尚未见过的发现（`dedup` 键决定，`ASTERFUZZ_KEEP_ON_FINDING`，默认开）。

第二条只在引导臂生效（minicov 打开且 `COV_MEASURE_ONLY` 未设）：盲跑臂与测量臂的定义就是“不按新特征保留”，在那两个臂里让发现保留输入会改变它们测的东西。

父代选择是 AFL 的队列轮转：`pick_queue` 按游标遍历池子，保留项追加在尾部，种子永远在轮换里。`ASTERFUZZ_SCHEDULE=random` 恢复旧的尾部偏置抽样（一半概率从最后四条里取），用于对照。

`splice` 是第三种变异来源：从另一个语料条目复制一段调用，按接收方自己的变量表重写参数。它引入的是运行里从未发出过的调用形状，这是纯局部编辑长不出来的。

## 镜像维度

镜像在轮的开始选定，之后不再变化。它的用途有两处：

- **路径池。** `engine/src/image.rs` 在启动时解析一次种子镜像，导出按类型分区的真实路径（目录 / 非目录）。变异器发出的每个路径参数都从这里取，创建类调用在“已占用的名字”和“真实目录下的新叶子”之间轮换。
- **内容提供者。** 覆盖率的增长来自程序读到镜像里的内容，镜像本身不产生新函数（见 `README.md` 的“两个维度”）。

预铸镜像池：`ASTERFUZZ_NO_FIXBUILD=1` 让引擎跳过 fixture 构建，直接使用 `ASTERFUZZ_FIXDIR` 里已有的镜像。标定阶段用它把“测过的”那组镜像原样喂给正式运行。

### 文件系统类型

runner 的镜像维度是可选的：`--fs ext2|exfat`（默认 ext2，环境变量
`ASTERFUZZ_FS` 同义）。每种类型是 `oracle/fs/<name>/` 下的一个包，提供四件事：

- `make_seed(path)`：造原始种子镜像；
- `make_image_mutator(seed)`：`(base, donor, rng) -> bytes`，附带 `.usable(img)` 可挂载性闸门；
- `image_kinds(img)`：镜像里的名字 → `FO_*`，供生成器取路径池；
- `tree(img)`：模型回放用的起始树。

`MODEL` 标记 `model.tree_from_image` 是否认识这种 on-disk 格式。exFAT 目前是
`False`，`main.py` 因此传 `strict_image=False`：只跑 L1 与不依赖模型的检查
（内核视角的保留性、越权不变式），L2、L3 模型半边、L4、L5 静默——这与“镜像被
扰动到模型读不懂”是同一个既有状态，只是按类型显式化。运行产物按类型分目录
（`WORKDIR/fs/<name>/`），ext2 保留原来的扁平布局。

Rust 引擎的路径池（`engine/src/image.rs`）仍然只解析 ext2，`--fs` 目前只作用于
runner。

## 配置

所有路径与执行器参数都能用环境变量覆盖（`oracle/config.py`、`engine/src/executor.rs`）：`ASTERFUZZ_QEMU`、`_CPU`、`_ACCEL`、`_ISO`、`_SEED_IMAGE`、`_OVMF`、`_ASTERINAS`、`_MINICOV`、`_MON_SOCK`、`_LLVM_PROFDATA`、`_KERNEL_ELF`、`_LD_LIBRARY_PATH`、`_WORKDIR`、`_FS`、`_OPERATORS`。`ASTERFUZZ_SKIP_BUILD=1` 让 oracle 直接使用预构建 ISO，不需要本机有内核源码树。引擎侧的覆盖率与 fixture 变量（`ASTERFUZZ_COV_*`、`_FIXTURE`、`_FIXDIR`、`_NO_FIXBUILD`、`_SCHEDULE`、`_KEEP_ON_FINDING`）见 `engine/README.md`。
