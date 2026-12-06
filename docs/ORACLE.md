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
| L3 | guest 自己的 `umount` 失败了吗 | `l3.unmount` |
| L3 | O_DIRECT 和普通读读到的是同一份字节吗 | `l3.read-consistency` |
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

## 哪些层可以拿参考内核做差分

参考内核（宿主机 Linux，或者 LKL）能回答的问题是有限的：*某一个调用在真实 Linux 上会给什么 errno*。所以它只能查那些以「单次调用的 errno」为信号的层，其余的层要另想办法。

| 层 | 判据 | 参考内核能查吗 | 说明 |
|---|---|---|---|
| L1 `l1.crash` / `l1.hang` | console 里的 panic 特征 / 一轮的超时 | 否 | 绝对判据，没有「正确答案」可比；参考内核不会崩就是答案，但崩的是 guest |
| L2 `l2.errno` | 每个调用的 errno 对不对 | **能** | 这就是 `tools/linux_crosscheck.py` 做的事：把发现自己的 `.prog` 在参考内核上重放，比较三个答案（模型 / guest / 内核） |
| L3 `l3.preserved` / `l3.content` | 挂载前后目录树和内容一致吗 | 间接 | 判据是 guest 自己两端的快照之间的差，参考内核不参与；但它依赖的模型侧写回可以由参考内核校准 |
| L3 `l3.readback` | 写进去的内容和模型说的一样吗 | 间接 | 期望值来自模型的写账本，模型的写账本要由参考内核校准 |
| L3 `l3.integrity` | 挂载后的目录树和模型的树一样吗 | 间接 | 同上：树的期望值来自模型 |
| L3 `l3.integrity`（影子树） | 模型和 guest 分叉之后，guest 自己的树自洽吗 | 否 | 分叉之后的树是 guest 的事实，没有第二个来源可比 |
| L3 `l3.privilege` / `l3.read-privilege` | 有没有越权读写 | **能** | 「这个 uid 能不能读这个文件」正是参考内核的权限检查；但判据要换成「参考内核的答案和模型一致吗」，因为 guest 的越权本身已经由 L3 抓到 |
| L3 `l3.inode-accounting` | 每个路径都能落到一个 inode 上吗 | 否 | 判据是 guest 镜像的字节事实，只有 guest 的镜像有 |
| L3 `l3.metadata` | 两份 listing 的元数据一致吗 | 否 | 同上，两份 listing 都来自 guest |
| L3 `l3.read-consistency` | 同一文件同一段，O_DIRECT 与普通读一致吗 | 否 | 两边都是 guest 自己的 digest，不需要期望值 |
| L4 `l4.leak` | superblock 和位图对得上吗 | 否 | 判据是 guest 镜像的字节事实 |
| L5 `l5.crash-consistency` | 掉电后的状态合法吗 | 否 | 需要 guest 的掉电快照和模型的期望树 |

所以差分这一块真正能覆盖的是 **L2（逐调用 errno）** 和 **L3 里的权限两项**。其余各层的期望值都来自模型或者 guest 自己的字节，参考内核只能通过校准模型来间接帮忙。

当前 `parse_sx()` 按 syscall 序号扫描一轮的整段串口，较晚的匹配可以覆盖较早的
记录。`parse_ls()` 在缺少起始标记时返回空清单，也可以解析缺少结束标记的尾部。
解释基于这些记录的发现时，需要核对执行区段和清单的完整性。
[解析实现](../oracle/oracle.py)

**轮后镜像必须真的是这一轮产生的。** 轮后镜像是「程序跑完以后文件系统留下的样子」的证据，但它只在程序跑完、且 guest 的轮后重挂成功时才是那么回事：guest 死了、挂死了、或者重挂失败，磁盘上的文件是上一轮留下的字节；导出那一路在尝试之前会先把文件删掉，所以导出失败时那里什么都没有。把这样的文件当成「这个程序之后的状态」交给 oracle，就是拿程序去比一个它从没见过的文件系统，于是检查把这个差别报成 kernel 的 bug。

guest 自己说这一轮有没有完成：`[FDONE]` 在重挂和列目录都成功之后才打印。没有它的轮次没有轮后证据，需要轮后证据的检查保持沉默。引擎那边对应的是 `SnapshotExec::fresh_post_image()`：导出失败、超时、guest 死掉，都返回 `None`，而不是留着一个路径让 oracle 去读。

**引擎指名的镜像读不出来时，不再拿种子镜像顶上。** 种子镜像是另一个文件系统；拿它当模型树，模型的期望就是关于一棵 guest 从没挂载过的树。所以读不出来就把严格比对关掉（`strict_image = False`），让这一轮不去做那种比较，而不是换一个镜像继续比。

## 模型布局

L2 的判据全在 `oracle/model/`，按职责分文件，`__init__.py` 只做对外导出：

| 文件 | 内容 |
|---|---|
| `errors.py` | errno 常量、AT_*/RENAME_* 标志、模型强制的上限 |
| `xattr_rules.py` | xattr 名字合法性与值长度 |
| `paths.py` | `norm` / `canon`：路径名的唯一解释处 |
| `perms.py` | POSIX 权限位与 sticky 判定 |
| `tree.py` | `Tree`、`Fd` |
| `state.py` | `Replay`、`CrashState`、dirfd 故障 |
| `image.py` | ext2 镜像 → `Tree`（`tree_from_image`）；exFAT 的树来自引擎 dump 的 JSON（`tree_from_engine_json`，读 `engine/src/exfat.rs` 的输出——仓库里只有这一个 exFAT 解析器）；以及参数适配 |
| `caps.py`（`oracle/caps.py`） | 文件系统能力集：symlink / mode 位 / owner / xattr / 硬链接 / 特殊文件。ext2 全有；exFAT 只有 owner 语义（非 root 不能 unlink）；ramfs 全有。处理器在假设某个能力前先问它，顺序按 guest 实测（symlink/link/mknod/xattr 在路径解析**之后**拒绝，`chown` 在**之前**） |
| `shadow.py` | 分歧后用内核自己的回答重建树 |
| `syscalls/` | 按系统调用族拆分的处理器（namespace / fd / io / meta / xattr / watch / mount / cred / sync / legacy），`SysReplay` 由这些 mixin 组装 |
| `syscalls/base.py` | 描述符表、参数强制、路径解析、回放驱动 |

拆分是纯搬移：测试在拆分前后一致通过；处理器仍由 `getattr(self, "sc_"+name)` 派发，因此能力检测改为 `hasattr`（处理器分布在 mixin 里）。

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

模型在 `stop_at` 之后与内核不同步时，树比较改用影子重放（`shadow_tree`）。影子也解释不了程序时，比较保持沉默。

崩溃或挂死的一轮跳过全部模型侧检查。

**程序提到过的路径。** 「内核视图保持」和这一层的 `l3.metadata` 都要排除程序自己动过的路径：程序明确改过 mode/uid/gid 的路径，元数据变了是预期内的，不是 kernel 的问题。判定「程序提到过」不只看路径名 —— **描述符也算**。`fchmod`、`fchown`、`fsetxattr` 的目标是描述符，而描述符指向的就是那个 inode，和路径说的是同一件事。以前只认路径名，于是「openat 一个文件再 fchmod 它」看起来像程序从没碰过这个路径，oracle 把程序自己造成的改动当成无法解释的改动报了回来（实测 30 轮跑里 14 个唯一发现有 9 个是 `l3.metadata`）。现在描述符经 fd 表解析成路径，fd 表里的编号来自 trace 自己的返回值（是 kernel 的事实，不是模型的猜测）。

解析是**严格**的：描述符必须真的落在 fd 表里。查不到就不豁免任何路径 —— 豁免一条程序没碰过的路径，正是这个 oracle 要避免的假阳性。只有**成功**的调用才算改过（`errno == 0`）；失败的 `fchmod` 没有改任何东西，不豁免。描述符在调用之前已经 `close` 掉的，也不豁免。

**文件长度的容差随期望值走。** `l3.integrity` 比较文件大小时以前一律用 512 字节的容差（一个块）。那个容差是为模型**只能估算**的长度准备的 —— 从种子镜像继承来的长度，或者来自一次模型算不出长度的传输。但它被用在了**每一个**文件上，包括模型确切知道长度的那些：`truncate`/`ftruncate` 到一个明确的长度，`write`/`pwrite` 写一个已知缓冲区到一个已知偏移。对这些，期望值是精确的，100 字节的差就是一个真的落盘 bug，oracle 却一直看不见 —— 旧注释写的「anything larger hides a wrong-length write」说的正好是反的。

现在容差跟着期望值一起走：树节点自带它自己的长度该有多松（`size_tol`），由模型的 syscall 处理器设置。`truncate` 明确说出长度，期望精确，比对也就是精确的（`size_tol = 0`）；`write`/`pwrite` 说出范围，期望近乎精确，留 1 字节给短写；从镜像继承来的长度是估算，保留一个块（512）。

### umount 失败本身（`l3.unmount`，键 `umount:<errno 文本>`）

init 脚本在列目录前会 `sync`、`umount`、重新 `mount`。umount 失败时，字节证据是提前拍下的快照，所以 `l3.inode-accounting`、`l3.integrity`（树比较）和 `l4.leak` 都对这个信号关门（`Round.umount_failed`）。但「内核没能卸载它刚刚还在服务的文件系统」是这一轮自己的事实，关门不等于不存在——以前整轮就因此被报成 clean（实测：`setxattr` × 4064B × 3 的程序，guest 三次调用都返回 0，console 上两次 `umount: can't unmount /mnt: No space left on device`，findings 为 0）。

`l3.unmount` 独立于上面那些 gate 上报：console 上出现 `umount: can't unmount /mnt: <errno>`（或 `umount: /mnt: <errno>`）就产出一条 finding，去重键取**失败原因的原文**（`umount:No space left on device`、`umount:Device or resource busy`…），同一原因聚成一条，不同原因分开。证据只有 console 这一份，镜像是拍早了的快照，佐证不了也反驳不了它。
[umount 检查](../oracle/checks/l3_unmount.py)

### O_DIRECT 与普通读一致（`l3.read-consistency`，键 `readdirect:…`）

同一文件、同一偏移、同一字节数，经 O_DIRECT 打开的描述符和普通描述符读回来的字节必须一样。两边都是 guest 自己的 digest（执行器对每次读的前 `min(ret,256)` 字节做 md5），所以这个检查**不需要知道"正确字节是什么"**，也就不需要模型——exFAT 还没有模型时它是唯一能说话的内容检查；现在 exFAT 有了模型，它仍然是唯一一个不依赖模型的。

来源是上游 `f540f1254` 的实测：exFAT 驱动把 O_DIRECT 块的物理地址算成 `cluster_id * cluster_size` 而不是 `cluster_to_off(cluster_id)`，同一文件的第一页普通读是 `b04b206b..`、O_DIRECT 读是 `348a9791..`，后者精确等于按错误磁盘偏移读出的内容。这条不靠模型报出来，所以 exFAT 有没有模型都不影响它。

只比较**覆盖窗口完全相同**的读：digest 是对整个窗口做的，不能截短，所以一次短读和一次长读不是同一个声明，不比。只有 `read`/`pread64` 参与（执行器只给它们做 digest）。打开方式（是否带 `O_DIRECT`）从产生该描述符的 `openat` 的 flags 参数还原，trace 不记录 flags。

只有两次读**看到的是同一批字节**时才比较：程序在两次读之间写过文件，两次 digest 不同是因为文件变了，不是内核给了不同的字节。
[O_DIRECT 一致性检查](../oracle/checks/l3_readdirect.py)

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

`check()` 保证同一个去重键只出现一次，重复即抛 `AssertionError`。各层的键前缀互不重叠（有测试钉住这一点）：

| 层 | 键 |
|---|---|
| L1 | `crash:<文件>:<类别>`、`crash:fault:<类别>`、`hang:timeout` |
| L2 | `<syscall>:<期望>:<实际>` |
| L3 | `preserved:…`、`content:…`、`readback:…`、`integrity:…`、`inode:…`、`metadata:…`、`priv:…`、`privread:…`、`umount:<errno 文本>`、`readdirect:…` |
| L4 | `leak-sb:…`、`leak-bmp:…` |
| L5 | `crashcase:<类别>:<路径>` |

内容导出的键在 `…` 处放消息集合的 SHA1 前 12 位——不能用 Python 的 `hash()`，它按进程随机化，而桥接层每个 exec 起一个新的 `python3`，两次内容相同的发现会得到无关的键。
