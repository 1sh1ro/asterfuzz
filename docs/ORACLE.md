# Oracle 判定

[`oracle.check()`](../oracle/oracle.py) 从程序、串口和镜像构建
[`Round`](../oracle/roundctx.py)，计算崩溃、挂死和模型分叉位置，再按
[`REGISTRY`](../oracle/base.py) 调用各个检查。一个发现项是一条需复核的签名。
同一轮内重复的 `dedup` 键合并，保留首次出现的详情，并以 `occurrences` 记录次数。

| 层 | 判定对象 | 检查 |
|---|---|---|
| L1 | 崩溃、挂死和资源耗尽 | `l1.crash`、`l1.hang` |
| L2 | 模型预期与实际 errno 的差异 | `l2.errno` |
| L3 | 文件系统持久性、内容、元数据、权限 | `l3.preserved`、`l3.content`、`l3.readback`、`l3.integrity`、`l3.inode-accounting`、`l3.metadata`、`l3.privilege`、`l3.read-privilege` |
| L4 | ext2 分配账目 | `l4.leak` |
| L5 | 掉电一致性 | `l5.crash-consistency`，普通运行中未激活 |

## 轮次证据

| 证据 | 来源与用途 |
|---|---|
| 程序及 syscall 结果 | 输入程序和 guest 的 `[SX i]` 记录。errno 供 L2 对账，返回值和摘要供部分 L3 检查。 |
| 轮前镜像 | 实际挂载的基础 fixture。模型的严格比较要求可读且受支持的初始镜像。 |
| 轮前和轮后视图 | Guest 的 `[LS0]`、`[CT0]` 及重挂后的 `[LS]`、`[CT]` 区段。 |
| 轮后镜像 | 当前轮的写回磁盘或快照导出。inode 和分配账目等检查需要这份镜像。 |
| 执行状态 | 超时、原生诊断、模型的 `stop_at`，供相应检查决定可用证据。 |

当前 init 脚本在重挂载成功的分支中打印 `[FDONE]`。扫描命令的退出状态没有单独校验。
Python runner 依赖 `[FDONE]` 选择轮后盘。快照引擎在超时、进程退出或导出失败时
不传轮后盘。Rust 冷启动路径会将目标盘路径传给 bridge，轮后状态的可用性还要看各检查
的门控。Rust bridge 在轮前镜像不可读时关闭 `strict_image`。
[Guest init](../runner/main.py) · [快照导出](../engine/src/snapshot.rs) ·
[Bridge](../engine/oracle_bridge.py)

当前 `parse_sx()` 按 syscall 序号扫描一轮的整段串口，较晚的匹配可以覆盖较早的
记录。`parse_ls()` 在缺少起始标记时返回空清单，也可以解析缺少结束标记的尾部。
解释基于这些记录的发现时，需要核对执行区段和清单的完整性。
[解析实现](../oracle/oracle.py)

engine（Rust）也报同一张表。`engine/oracle_bridge.py` 的信封里现在带 `oracles` 数组，
`engine/src/oracle.rs` 解析它并在运行结束时打印：

```
[afl] oracle status over 42 round(s):
[afl]   l1.crash             L1  applied  rounds 42   findings 0    gate: always
[afl]   l4.leak              L4  applied  rounds 42   findings 0    gate: boot finished + strict image + both images
[afl]   l5.crash-consistency L5  INACTIVE rounds 42   findings 0    gate: power cut + strict image + model
```

engine 的这张表覆盖**整个**运行（baseline、seed pass、mutation loop），
不只是 mutation loop——以前只有 mutation loop 被统计，预算全花在 seed pass 上的 campaign 一张表都没有。
没有这张表时，engine 只能说「没有发现」，而「oracle 跑了但没发现」和「oracle 根本没跑」在日志里长得一样。

## L1 崩溃与挂死

`l1.crash` 解析 Asterinas 的原生 panic 记录及 OSTD 的早期兜底诊断，也识别独立的
机器故障行。panic 消息与位置来自同一份记录。签名使用可用的源码路径和消息首行的
类别，行号保留在详情中。具有相应错误值形态的内存耗尽记录归为 `resource`。注册的
`l1.crash` 可以返回 `crash` 或 `resource`，Python runner 的 crash 语料只收
`crash` 和 `hang`。`l1.hang` 使用执行超时及墙钟余量作为依据。

错误类别由 `panic_kind()` 从 panic 消息本身判定。**unwrap 的错误值是类别的一部分**：
`called `Result::unwrap()` on an `Err` value: InvalidArgs` 和 `... : BadFd` 是两个不同的 bug，
旧签名在第一个冒号处截断，把它们并成了一个。

`tools/canary.py` 现在复用 `oracle.checks.l1_crash.panic_kind`，
不再自带一份分类表——两份表迟早会分叉，而分叉的两份表给出的基线无法比较。

[L1 实现](../oracle/checks/l1_crash.py)

## L2 errno 对账

L2 在线比较 [Python 模型](../oracle/model/)的预期 errno 与 guest 的记录，按
`<syscall>:<期望>:<实际>` 去重。它需要 `strict_image` 和模型。没有可用
trace 行时停止对账，未启用的调用跳过。模型和 guest 在可能改变状态的调用上分叉
时，保留当前有依据的差异并记录 `stop_at`。`ENOSYS` 本身不发出 errno 发现，
但出现在可能改变状态的调用上时同样截断后续比较。
[L2 实现](../oracle/checks/l2_errno.py)

[Linux/LKL 交叉验证](../tools/linux_crosscheck.py)是离线工具。参考内核适合核对
可重放的 errno 或权限语义。对比结论需要同一份初始镜像、同一条程序和可比的调用前状态。
对 L1 诊断和 L3/L4 的文件系统状态核对，主要证据来自实际执行的 guest。

### 模型必须和 Linux 一样才不算误报

L2 报出去的每一条 divergence 都是「模型说 X，guest 说 Y」。如果模型自己错了，那条 divergence 就是**误报**：guest 是对的，被指出来的是模型。三条规则曾经让模型在 Linux 明确有答案的地方给出另一个答案：

**描述符是 `int`，内核截断到 32 位再查表。** 模型原来读整个 64 位字，于是 `close(0x100000000)` 成了 EBADF —— Linux 上那是关掉描述符 0，成功返回 0。参数变异会画出 64 位的字，落在 2^32 以上的描述符并不罕见。

**缓冲区参数是指针，内核要往里写。** 字面量在那个位置就是一个没有映射的地址，写进去就 EFAULT。模型原来根本不看这个指针，预测成功：`statx` 带一个 -7 的缓冲区，模型说 0，guest 说 EFAULT。但不是每个缓冲区参数都会走到拷贝 —— `fcntl` 的那个参数是整数不是指针；属性不存在时内核先回 ENODATA，缓冲区根本没被碰；`readlink` 目标不是符号链接时先回 EINVAL。顺序也有讲究：路径查找在拷贝之前（`stat` 一个不存在的路径得到 ENOENT，不是 EFAULT），而描述符检查又在缓冲区检查之前（`write(99, -7, 10)` 是 EBADF）。

**空路径名不是当前目录，也不是挂载根。** 它根本没有名字，内核回 ENOENT —— 十一个吃路径的调用（`stat`、`access`、`getxattr`、`mkdirat`、`unlinkat`、`readlinkat`、`utimensat`、`truncate`、`chdir`、`statx`、`symlinkat`）实测都是这个答案，而且它在 dirfd 之前：`openat(99, "")` 是 ENOENT，不是 EBADF。模型原来把空名规范化成挂载根，预测成功。只有两个调用例外，因为它们根本不解析名字：`fstatat` 和 `statx` 带 `AT_EMPTY_PATH` 时操作描述符自身，空名不是错误。

这些答案在 Linux 5.15 上实测得到，记在 `tests/test_model_linux_errno_parity.py`。参考内核的对账（`tools/linux_crosscheck.py`）能抓到其中一部分 —— 它拿发现自己的程序在参考内核上重放 —— 但只有发现已经被报出来才轮得到对账，模型错了这一层就已经产生了一条误报。

## L3 持久与完整性

| 检查 | 主要证据 | 键前缀 |
|---|---|---|
| `l3.preserved` | 执行前与重挂后的目录视图，排除程序接触的路径 | `preserved:` |
| `l3.content` | 执行前后未写入文件的校验和 | `content:` |
| `l3.inode-accounting` | 轮后目录视图与镜像中的 inode | `inode:` |
| `l3.metadata` | 两份清单以及程序的元数据操作 | `metadata:` |
| `l3.integrity` | 重挂后的目录视图与模型树，或按 guest 结果重建的影子树 | `integrity:` |
| `l3.readback` | 写入记账与重挂后的内容校验和 | `readback:` |
| `l3.privilege` | 文件内容前后差异、初始属主及程序身份 | `priv:` |
| `l3.read-privilege` | 读回摘要、描述符、身份与文件权限位 | `privread:` |

模型侧比较依赖严格镜像。影子重放用 guest 实际结果重建状态，其结论取决于 trace
和重放规则。元数据检查在识别成功的 FD 操作时，用 trace 的实际返回值解析描述符。
文件长度比较使用模型节点的 `size_tol`。[元数据检查](../oracle/checks/l3_metadata.py) ·
[目录树检查](../oracle/checks/l3_integrity.py)

权限检查的输出需要结合实际权限规则解释。比如 `l3.read-privilege` 当前可能把另一位
非 root 用户合法读取非 root 属主的 `0644` 文件报为候选。仅凭 `privread:` 签名
无法确认越权。[权限检查](../oracle/checks/l3_privilege.py)

## L4 磁盘资源泄漏

L4 在启用 `strict_image`、两份镜像可用且未识别到超时、崩溃或卸载失败时运行。
轮前账目一致后，才检查轮后 ext2 超级块和位图的空闲计数。
在线层输出 `leak-sb:`。空闲块下降也可以来自本轮的合法写入，
所以 `leak-bmp` 作为离线诊断项保留。[L4 实现](../oracle/checks/l4_leak.py)

## L5 掉电一致性

注册的检查需要掉电点的 `crash_state`、轮后镜像和模型。普通驱动目前没构造
`crash_state`，因此报告中标成 `INACTIVE`。离线验收直接调用分类器，验证
名字和 inode 已持久、未持久的组合。键为 `crashcase:<类别>:<路径>`。
[L5 实现](../oracle/checks/l5_crashcase.py)

## 查看运行状态

从仓库根目录执行 `python3 -m runner.main oracles` 可列出当前注册的检查、层级和门控。
`oracle.check()` 返回每项的 `active`、`applied` 和发现数。
Python runner 汇总应用次数，`--oracle-trace` 可逐轮查看。
Rust bridge 当前向引擎返回带版本的发现列表。
[状态输出](../oracle/status.py) · [Bridge 格式](../engine/oracle_bridge.py)

## 添加检查

继承 [`Oracle`](../oracle/base.py)，声明 `name`、`layer`、`kind` 与
`gate`，在 `applies()` 中检查证据，在 `check()` 中返回发现，然后登记到
注册表。以现有 [检查模块](../oracle/checks/)和[回归测试](../tests/)为参考。
