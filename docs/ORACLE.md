# 判定

一个缺陷类型一个 oracle。入口是 `oracle/oracle.py::check()`：它把 console 解析一次、构造 `Round`、先算出崩溃/挂死/`stop_at` 这三个跨 oracle 的事实、按 `base.REGISTRY` 依次调用、强制「一个 dedup 键只出现一次」。

```
oracle/oracle.py     调度器（解析 + 预计算门控事实 + 派发 + 去重）
oracle/base.py       Oracle 接口 + 注册表
oracle/roundctx.py   Round：一轮的证据，只解析一次
oracle/checks/       一个缺陷族一个模块（一个模块可以注册多个 oracle）
```

| 层 | 问题 | oracle |
|---|---|---|
| L1 | 崩溃或挂死了吗？ | `l1.crash` / `l1.hang` |
| L2 | 每个调用的 errno 是 Linux 会给的吗？ | `l2.errno` |
| L3 | 这一轮之后文件系统还活着吗？ | `l3.preserved` / `l3.content` / `l3.readback` / `l3.integrity` / `l3.inode-accounting` / `l3.metadata` |
| L3 | guest 自己的 `umount` 失败了吗？ | `l3.unmount` |
| L3 | O_DIRECT 和普通读读到的是同一份字节吗？ | `l3.read-consistency` |
| L3 | 有没有越权？ | `l3.privilege`（写向，水平/垂直） / `l3.read-privilege`（读向） |
| L4 | 文件系统自己的账平了吗？ | `l4.leak` |
| L5 | 掉电后的状态合法吗？ | `l5.crash-consistency`（**未激活**，见下） |

每个 oracle 自己声明 `applies()`。**门控属于证据，不属于层编号**：`l3.content` 在任何可挂载镜像上都成立，`l3.readback` 需要模型解析过 guest 挂的那份字节。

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

这也是为什么 `tools/reference_kernel.py` 值得单独存在：差分要问内核的问题不止一种（errno、权限），而问法要一致 —— 一旦每个工具各带一份 syscall 号表，表的漂移就会表现成一个假的分歧。

## 加一个 oracle

```python
# oracle/checks/l3_whatever.py
from ..base import Oracle, digests

class WhateverOracle(Oracle):
    name = "l3.whatever"
    layer = "L3"
    kind = "integrity"

    def applies(self, r):
        return not r.hung and not r.crashed and r.fixture is not None

    def check(self, r):
        bad = find_bad_things(r)
        if not bad:
            return []
        return [{"kind": self.kind, "layer": self.layer,
                 "dedup": "whatever:" + digests(bad),
                 "detail": "; ".join(bad[:6])}]
```

`oracle/base.py` 里加两行（import + 进 `REGISTRY`），写一个测试。**`oracle.py` 不用改**。

`Round` 提供的东西（都是惰性，解析一次）：

| 属性 | 内容 |
|---|---|
| `trace` | 每条 syscall 的 `{name, ret, errno, md5}` |
| `ops` / `prog` | 程序本身 |
| `pre_ct` / `post_ct` | 轮前 / 轮后重挂的 md5 走查 |
| `pre_ls` / `real_ls` | 轮前 / 轮后的 `ls -laR` |
| `fixture` | 镜像的 Reader（**轮前**那份） |
| `owner_of(p)` / `mode_of(p)` | 路径的属主与权限位，从镜像解析 |
| `touched_paths` | 程序提到的所有路径（豁免集合） |
| `fixture_digest(p, limit)` | fixture 里某文件的 md5 |
| `model` / `stop_at` / `hung` / `crashed` / `strict_image` | 模型与门控状态 |

**拿轮后镜像的结构**要自己 `Reader(r.post_image)`——`Round` 目前只解析轮前那份。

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
| `image.py` | ext2 镜像 → `Tree`，以及参数适配 |
| `shadow.py` | 分歧后用内核自己的回答重建树 |
| `syscalls/` | 按系统调用族拆分的处理器（namespace / fd / io / meta / xattr / watch / mount / cred / sync / legacy），`SysReplay` 由这些 mixin 组装 |
| `syscalls/base.py` | 描述符表、参数强制、路径解析、回放驱动 |

拆分是纯搬移：测试在拆分前后一致通过；处理器仍由 `getattr(self, "sc_"+name)` 派发，因此能力检测改为 `hasattr`（处理器分布在 mixin 里）。

## 运行时的 oracle 状态

注册表里是 15 个 oracle。`python -m runner.main oracles` 不需要镜像或启动，直接列出每个
oracle 的 name / layer / gate。

每轮 `check()` 返回的 `oracles` 里，每个**已注册** oracle 都有一行
`{name, layer, kind, gate, applied, findings}`——gate 不成立时 `applied=false` 也有一行。
"这轮没读证据"和"读了但没发现"是两件事，只报 findings 会让前者看起来像后者。

- 运行结束打印汇总：每个 oracle 的 `applied N/轮数`、findings 数、gate；
- `--oracle-trace` 每轮打印启用了哪些、哪些被 gate；
- `cov_curve.csv` 追加 `oracles` 列（本轮的 applied/total）。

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

`l1.crash` 在 console 里找 `PANIC_SIGNS` 之一，再找 `FAULT_PATTERNS`（CPU 异常）。

签名由 `panic_signature()` 生成：**文件 + 错误类别**（`divide-by-zero`、`unwrap-none`、`index-oob` 等），丢弃行号。上游把 `parse_gpt` 往下挪几行而不修任何 bug，按行号的基线就会把每个用例同时报成新增和消失。行号仍作为 `panic_at` 记录在结果里，供人查看。

错误类别由 `panic_kind()` 从 panic 消息本身判定。**unwrap 的错误值是类别的一部分**：
`called `Result::unwrap()` on an `Err` value: InvalidArgs` 和 `... : BadFd` 是两个不同的 bug，
旧签名在第一个冒号处截断，把它们并成了一个。

`tools/canary.py` 现在复用 `oracle.checks.l1_crash.panic_kind`，
不再自带一份分类表——两份表迟早会分叉，而分叉的两份表给出的基线无法比较。

签名按产生者分组；Linux 专属的写法没有对应生产者，已删除：

| 产生者 | 签名 |
|---|---|
| Asterinas panic 打印器 | `Uncaught panic`、`not yet implemented`、`attempt to divide by zero` |
| rustc 生成的 panic 消息 | `panicked at`、`thread panicked` |
| 分配器失败 | `Failed to allocate`、`Heap allocation error`、`out of memory`、`OutOfMemory`、`NoMemory` |
| 启动级失败 | `Triple fault`、`unhandled signal`、`RUST_BACKTRACE` |
| CPU 异常（`FAULT_PATTERNS`） | 双/页/通用保护故障、`invalid opcode` |

`Kernel panic`、`AddressSanitizer`、`KASAN:`、`kernel BUG at` 这类 Linux 措辞不再匹配：Asterinas 是 no_std Rust，没有对应的 panic 宏，`osdk` 也没有 sanitizer 选项；留着它们只会让六个永远匹配不到的签名看起来像覆盖。

CPU 异常用正则锚定（`EXCEPTION:\s*Page Fault`）而不是裸子串：`page fault` 是 fuzzer 自己造的文件名的一部分，裸匹配会把一行 `ls` 输出判成 crash。

挂死来自 QEMU 超时；退出码丢失时用墙钟余量兜底。挂死的启动没有走完 `umount`，所以这一轮的 L2 尾部和 L3 重挂结果全部丢弃。

**内存耗尽不算 crash。** guest 的分配器拿不出内存时会用一个错误值说出来（Asterinas 的 `Error` 枚举有 `NoMemory` 变体，kernel 原样往上带：`spawn task failed: NoMemory`），这是一件关于这一轮的事，不是 kernel 的逻辑 bug。1 GB 的 guest 跑长程序时它会反复出现，算成 crash 就把「跑满了」说成了「发现了 bug」。所以这类 panic 仍然被检出、仍然被上报，但用的是自己的 kind `resource`，crash 计数因此只表示 kernel 逻辑 bug。分界线是**消息的形状**而不是关键词表：panic 发生在 kernel 的分配路径里（`failed to allocate a page table`、`out of memory while mapping the stack`）仍然是 crash —— 一个过度承诺的 kernel，或者一个无界分配的缺页路径，即使字面上提到内存也是 bug。只有**最后一行**是判据，因为 panic 把自己的理由写在最后一行，前面的行是 runtime 追加的注记。

去重键：`crash:<文件>:<类别>`、`crash:fault:<类别>`、`hang:timeout`、`resource:<文件>:<类别>`。`resource` 不进 crash corpus（`runner/main.py` 只收 `CRASH_KINDS`）。

## L2 errno 对账

`model.replay()` 用同一个镜像构建符号树，逐步重放程序，为每条调用给出期望 errno。divergence 的键是 `<syscall>:<期望>:<实际>`，例如 `fallocate:0:95`。

L2 只在 `strict_image` 为真时运行：镜像由模型完整解析，模型与 guest 看到的是同一份字节。扰动镜像上模型可能丢弃一棵内核仍然看得见的子树，之后的每条预测都是虚构。

四条不出声的规则：

- 模型没有该调用的处理器；
- 内核没实现该调用（`ENOSYS`）；
- 前一条 divergence 已经动了文件树、描述符表或 uid 状态（`stop_at`）。此后的预测都是在一个错误状态上做算术。

**截断点算的是两边的效果。** 模型侧的指纹只能看出模型自己有没有动。有一类 divergence 两边都看不出来：模型预测这次调用会失败（`EACCES`），guest 却做成了 —— guest 的文件系统多了一个名字，模型的那棵没有，模型的指纹纹丝不动。以前的截断点因此不触发，L2 接着把下一个普通的 `stat → ENOENT` 报成 `stat:0:2`，而那个 ENOENT 本来就是对的。

所以模型的重放现在带一个 `mutating` 标志：这条调用**如果成功**会不会改文件树、描述符表或者进程身份。标志与两边各自做了什么无关。divergence 落在这样的调用上，截断点就触发 —— 模型对之后的状态不再有话可说。第一条站得住的 divergence 保留，之后全部沉默。

`ENOSYS` 也算：内核没实现这次调用，guest 就没有执行模型执行了的事，两边可能已经不同步。

### 模型必须和 Linux 一样才不算误报

L2 报出去的每一条 divergence 都是「模型说 X，guest 说 Y」。如果模型自己错了，那条 divergence 就是**误报**：guest 是对的，被指出来的是模型。三条规则曾经让模型在 Linux 明确有答案的地方给出另一个答案：

**描述符是 `int`，内核截断到 32 位再查表。** 模型原来读整个 64 位字，于是 `close(0x100000000)` 成了 EBADF —— Linux 上那是关掉描述符 0，成功返回 0。参数变异会画出 64 位的字，落在 2^32 以上的描述符并不罕见。

**缓冲区参数是指针，内核要往里写。** 字面量在那个位置就是一个没有映射的地址，写进去就 EFAULT。模型原来根本不看这个指针，预测成功：`statx` 带一个 -7 的缓冲区，模型说 0，guest 说 EFAULT。但不是每个缓冲区参数都会走到拷贝 —— `fcntl` 的那个参数是整数不是指针；属性不存在时内核先回 ENODATA，缓冲区根本没被碰；`readlink` 目标不是符号链接时先回 EINVAL。顺序也有讲究：路径查找在拷贝之前（`stat` 一个不存在的路径得到 ENOENT，不是 EFAULT），而描述符检查又在缓冲区检查之前（`write(99, -7, 10)` 是 EBADF）。

**空路径名不是当前目录，也不是挂载根。** 它根本没有名字，内核回 ENOENT —— 十一个吃路径的调用（`stat`、`access`、`getxattr`、`mkdirat`、`unlinkat`、`readlinkat`、`utimensat`、`truncate`、`chdir`、`statx`、`symlinkat`）实测都是这个答案，而且它在 dirfd 之前：`openat(99, "")` 是 ENOENT，不是 EBADF。模型原来把空名规范化成挂载根，预测成功。只有两个调用例外，因为它们根本不解析名字：`fstatat` 和 `statx` 带 `AT_EMPTY_PATH` 时操作描述符自身，空名不是错误。

这些答案在 Linux 5.15 上实测得到，记在 `tests/test_model_linux_errno_parity.py`。参考内核的对账（`tools/linux_crosscheck.py`）能抓到其中一部分 —— 它拿发现自己的程序在参考内核上重放 —— 但只有发现已经被报出来才轮得到对账，模型错了这一层就已经产生了一条误报。

## L3 持久与完整性

五个互不依赖的检查，按证据来源分两类。

**不查模型，任何镜像上都成立：**

| 检查 | 证据 | 去重键 |
|---|---|---|
| 内核视图保持 | guest 自己打印的 `[LS0]`（执行前）与 `[LS]`（重挂后）对比，排除程序提到过的路径 | `preserved:…` |
| 未写文件内容不变 | `[CT0]` 与 `[CT]` 的 md5 对比，排除程序成功写过的文件 | `content:…` |
| inode 支撑 | 重挂后 guest 列出的路径，在镜像里必须解析到 inode | `inode:…` |

**查模型，仅 `strict_image`：**

| 检查 | 证据 | 去重键 |
|---|---|---|
| 树符合预期 | 重挂后的列表与模型的最终树（或分歧后由内核回答重建的影子树）比较 | `integrity:…` |
| 写入落盘 | 程序写过的文件在重挂后的 md5 与模型的写记账比较 | `readback:…` |

模型在 `stop_at` 之后与内核不同步时，树比较改用影子重放（`shadow_tree`）。影子也解释不了程序时，比较保持沉默。

崩溃或挂死的一轮跳过全部模型侧检查。

**程序提到过的路径。** 「内核视图保持」和这一层的 `l3.metadata` 都要排除程序自己动过的路径：程序明确改过 mode/uid/gid 的路径，元数据变了是预期内的，不是 kernel 的问题。判定「程序提到过」不只看路径名 —— **描述符也算**。`fchmod`、`fchown`、`fsetxattr` 的目标是描述符，而描述符指向的就是那个 inode，和路径说的是同一件事。以前只认路径名，于是「openat 一个文件再 fchmod 它」看起来像程序从没碰过这个路径，oracle 把程序自己造成的改动当成无法解释的改动报了回来（实测 30 轮跑里 14 个唯一发现有 9 个是 `l3.metadata`）。现在描述符经 fd 表解析成路径，fd 表里的编号来自 trace 自己的返回值（是 kernel 的事实，不是模型的猜测）。

解析是**严格**的：描述符必须真的落在 fd 表里。查不到就不豁免任何路径 —— 豁免一条程序没碰过的路径，正是这个 oracle 要避免的假阳性。只有**成功**的调用才算改过（`errno == 0`）；失败的 `fchmod` 没有改任何东西，不豁免。描述符在调用之前已经 `close` 掉的，也不豁免。

**文件长度的容差随期望值走。** `l3.integrity` 比较文件大小时以前一律用 512 字节的容差（一个块）。那个容差是为模型**只能估算**的长度准备的 —— 从种子镜像继承来的长度，或者来自一次模型算不出长度的传输。但它被用在了**每一个**文件上，包括模型确切知道长度的那些：`truncate`/`ftruncate` 到一个明确的长度，`write`/`pwrite` 写一个已知缓冲区到一个已知偏移。对这些，期望值是精确的，100 字节的差就是一个真的落盘 bug，oracle 却一直看不见 —— 旧注释写的「anything larger hides a wrong-length write」说的正好是反的。

现在容差跟着期望值一起走：树节点自带它自己的长度该有多松（`size_tol`），由模型的 syscall 处理器设置。`truncate` 明确说出长度，期望精确，比对也就是精确的（`size_tol = 0`）；`write`/`pwrite` 说出范围，期望近乎精确，留 1 字节给短写；从镜像继承来的长度是估算，保留一个块（512）。

### umount 失败本身（`l3.unmount`，键 `umount:<errno 文本>`）

init 脚本在列目录前会 `sync`、`umount`、重新 `mount`。umount 失败时，字节证据是提前拍下的快照，所以 `l3.inode-accounting`、`l3.integrity`（树比较）和 `l4.leak` 都对这个信号关门（`Round.umount_failed`）。但「内核没能卸载它刚刚还在服务的文件系统」是这一轮自己的事实，关门不等于不存在——以前整轮就因此被报成 clean（实测：`setxattr` × 4064B × 3 的程序，guest 三次调用都返回 0，console 上两次 `umount: can't unmount /mnt: No space left on device`，findings 为 0）。

`l3.unmount` 独立于上面那些 gate 上报：console 上出现 `umount: can't unmount /mnt: <errno>`（或 `umount: /mnt: <errno>`）就产出一条 finding，去重键取**失败原因的原文**（`umount:No space left on device`、`umount:Device or resource busy`…），同一原因聚成一条，不同原因分开。证据只有 console 这一份，镜像是拍早了的快照，佐证不了也反驳不了它。


### O_DIRECT 与普通读一致（`l3.read-consistency`，键 `readdirect:…`）

同一文件、同一偏移、同一字节数，经 O_DIRECT 打开的描述符和普通描述符读回来的字节必须一样。两边都是 guest 自己的 digest（执行器对每次读的前 `min(ret,256)` 字节做 md5），所以这个检查**不需要知道"正确字节是什么"**，也就不需要模型——它是 exFAT（`MODEL=False`）下唯一能说话的内容检查。

来源是上游 `f540f1254` 的实测：exFAT 驱动把 O_DIRECT 块的物理地址算成 `cluster_id * cluster_size` 而不是 `cluster_to_off(cluster_id)`，同一文件的第一页普通读是 `b04b206b..`、O_DIRECT 读是 `348a9791..`，后者精确等于按错误磁盘偏移读出的内容。没有 exFAT 模型时，没有任何 oracle 能报这条。

只比较**覆盖窗口完全相同**的读：digest 是对整个窗口做的，不能截短，所以一次短读和一次长读不是同一个声明，不比。只有 `read`/`pread64` 参与（执行器只给它们做 digest）。打开方式（是否带 `O_DIRECT`）从产生该描述符的 `openat` 的 flags 参数还原，trace 不记录 flags。

## L3 越权

两个方向，**写向只看首尾状态**，不再依赖逐调用时间线。

**写向（`l3.privilege`，键 `priv:…`）**

比较轮前与轮后重挂的两份 md5 走查，配上 fixture 里的属主表：

| 方向 | 定义 | 触发 |
|---|---|---|
| 垂直 | 低权限主体触及高于自己的资源 | 程序结束时的 uid 既不是 0 也不是属主 |
| 水平 | 同级主体触及别人的资源 | 同上，但轮次里 root 确实在场 |

用**结束时的 uid** 而不是「是否出现过 root」：程序 `setresuid(0)` → 降到 999 → 写文件，两个端点的字节一样、uid 集合也含 0，按「曾经有 root」会豁免，按结束 uid 才不会。

程序从头到尾没有成功写过任何文件时，任何变化都不能由它解释——空程序也会因此报出「文件在它眼皮底下变了」。

**代价**：两端视图无法知道**哪次调用**改了文件，所以「root 和普通 uid 都写过同一个文件」的轮次会被豁免。

**读向（`l3.read-privilege`，键 `privread:…`）**

读不留字节，所以两端视图无从判断「谁读的」，这一项仍需要每次读的 euid 时间线。判定用两个事实：`[SX i]` 行上的 `md5=`（guest 自己算的）、fixture 里该文件的内容与权限位。

违规两种形态：

- 别的属主的文件，在既非 root 也非属主的 euid 下读出了字节；
- 文件权限位里没有 others-read，却读出了字节（权限检查被绕过）。

root-owned 的 0644 文件被非 root 读是**合法**的——只查属主不查 mode 会把种子镜像里每个 0644 文件都报成越权。

## L4 磁盘资源泄漏

`leak.check_leak(pre, post)` 直接读两边的镜像字节，不需要 guest：

| 条件 | 含义 |
|---|---|
| `leak-sb` | 轮后超级块的自由计数与位图走查不一致 |
| `leak-bmp` | 轮后位图的空闲位少于轮前，块被永久丢失 |

`leak-bmp` 不进自动发现流：一轮合法地留下文件也会让空闲位下降，区分泄漏需要 trace 的结构增量，只有知道这一轮的调用方才有。两张镜像任一不可解析时返回空列表。只在无崩溃、无挂死、`strict_image` 的轮次上运行。

## L5 掉电一致性

`crashcase.classify(image, crash_state, tree)` 按 Hydra / SymC3 的矩阵给每个路径分类。两个布尔量决定类别：名字是否落盘、inode 是否落盘。

| 类别 | 名字 | inode | 允许的结论 |
|---|---|---|---|
| case1 | 已持久 | 已持久 | 完整存在 |
| case2 | 已持久 | 未持久 | 名字在、内容不完整或类型不符 |
| case3 | 未持久 | 已持久 | 名字丢失（`lenient_case3` 可放宽） |
| case4 | 未持久 | 未持久 | 可以不存在；rename 的两半必须同时成立或同时不成立 |

只在被真正截断的轮次上运行：那一轮带回了同步快照。`crash_state` 只由刻意切断 boot 的驱动构造，两个 live 驱动都不构作它，所以 L5 目前只在离线验收（`tools/crashcheck.sh`）里跑。**因此这一层在普通跑里是未激活的**：它在注册表里带着 `active = False`，跑报告里也标成 `INACTIVE`，而不是显示成「跑了但没发现」。判它需要三样东西，现在一个都没有——掉电本身（`crash_state`）、掉电后取的 post image、掉电那一刻的文件系统模型；前两样是 `engine/src/snapshot.rs` 加一个 kill 点，第三样是另一件事。去重键：`crashcase:<类别>:<路径>`。

## 去重

`check()` 保证同一个去重键只出现一次，重复即抛 `AssertionError`。各层的键前缀互不重叠（有测试钉住这一点）：

| 层 | 键 |
|---|---|
| L1 | `crash:<文件>:<类别>`、`crash:fault:<类别>`、`hang:timeout` |
| L2 | `<syscall>:<期望>:<实际>` |
| L3 | `preserved:…`、`content:…`、`readback:…`、`integrity:…`、`inode:…`、`metadata:…`、`priv:…`、`privread:…`、`umount:<errno 文本>`、`readdirect:…` |
| L4 | `leak-sb:…`、`leak-bmp:…` |
| L5 | `crashcase:<类别>:<路径>` |

内容导出的键在 `…` 处放消息集合的 SHA1 前 12 位——不能用 Python 的 `hash()`，它按进程随机化，而桥接层每个 exec 起一个新的 `python3`，两次内容相同的发现会得到无关的键。
