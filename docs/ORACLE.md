# 判定

五层，入口是 `oracle/oracle.py::check()`。每一层只回答一个问题，证据来源各不相同。

| 层 | 问题 | 实现 |
|---|---|---|
| L1 | 崩溃或挂死了吗？ | `check()` 前段 |
| L2 | 每个调用的 errno 是 Linux 会给的吗？ | `model.replay` + 逐调用对账 |
| L3 | 这一轮之后文件系统还活着吗？ | `parse_ls` / `parse_md5` / `_ownership_violations` / `_priv_read_violations` |
| L4 | 文件系统自己的账平了吗？ | `leak.check_leak` |
| L5 | 掉电后的状态合法吗？ | `crashcase.classify` |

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
| `syscalls/` | 按系统调用族拆分的处理器（namespace / fd / io / meta / xattr / watch / mount / cred / sync），`SysReplay` 由这些 mixin 组装 |
| `syscalls/base.py` | 描述符表、参数强制、路径解析、回放驱动 |

拆分是纯搬移：397 个测试在拆分前后一致通过；处理器仍由 `getattr(self, "sc_"+name)` 派发，因此能力检测改为 `hasattr`（处理器分布在 mixin 里）。

## L1 崩溃与挂死



console 里出现 `PANIC_SIGNS` 之一即判崩溃：`Uncaught panic`、`Kernel panic`、`not yet implemented`、`attempt to divide by zero`、`Triple fault`。

签名由 `panic_signature()` 生成：**文件 + 错误类别**（`divide-by-zero`、`unwrap-none`、`index-oob` 等），丢弃行号。上游把 `parse_gpt` 往下挪几行而不修任何 bug，按行号的基线就会把每个用例同时报成新增和消失。行号仍作为 `panic_at` 记录在结果里，供人查看。

挂死来自 QEMU 超时；退出码丢失时用墙钟余量兜底。挂死的启动没有走完 `umount`，所以这一轮的 L2 尾部和 L3 重挂结果全部丢弃。

去重键：`crash:<文件>:<类别>`、`hang:timeout`。

## L2 errno 对账

`model.replay()` 用同一个镜像构建符号树，逐步重放程序，为每条调用给出期望 errno。divergence 的键是 `<syscall>:<期望>:<实际>`，例如 `fallocate:0:95`。

L2 只在 `strict_image` 为真时运行：镜像由模型完整解析，模型与 guest 看到的是同一份字节。扰动镜像上模型可能丢弃一棵内核仍然看得见的子树，之后的每条预测都是虚构。

三条不出声的规则：

- 模型没有该调用的处理器；
- 内核没实现该调用（`ENOSYS`）；
- 前一条 divergence 已经动了文件树、描述符表或 uid 状态（`stop_at`）。此后的预测都是在一个错误状态上做算术，保留第一条、丢弃后续，比报一堆自己制造的级联有用。

## L3 持久与完整性

六个互不依赖的检查，按证据来源分两类。

**不查模型，任何镜像上都成立：**

| 检查 | 证据 | 去重键 |
|---|---|---|
| 内核视图保持 | guest 自己打印的 `[LS0]`（执行前）与 `[LS]`（重挂后）对比，排除程序提到过的路径 | `preserved:…` |
| 未写文件内容不变 | `[CT0]` 与 `[CT]` 的 md5 对比，排除程序成功写过的文件 | `content:…` |
| 写向越权 | 镜像里属主 uid、guest 自己的前后 md5、`setresuid` 的纯算术时间线；非 root 文件内容变化而轨迹里没有足够权限的写 | `priv:…` |
| 读向越权 | 读调用 `[SX i]` 行上的 `md5=` 摘要、镜像里该文件的内容、euid 时间线 | `privread:…` |

后两项刻意不看模型 errno：一条 capability 规则抄错，一轮就能产出十四条假签名，而字节不会抄错。

**查模型，仅 `strict_image`：**

| 检查 | 证据 | 去重键 |
|---|---|---|
| 树符合预期 | 重挂后的列表与模型的最终树（或分歧后由内核回答重建的影子树）比较 | `integrity:…` |
| 写入落盘 | 程序写过的文件在重挂后的 md5 与模型的写记账比较 | `readback:…` |

模型在 `stop_at` 之后与内核不同步时，树比较改用影子重放（`shadow_tree`）：一棵按内核自己的回答重建的树。影子也解释不了程序时，比较保持沉默。

崩溃或挂死的一轮跳过全部模型侧检查：那次启动没有走到 `umount`，重挂看到的是脏文件系统，与分歧无关。

## L4 磁盘资源泄漏

`leak.check_leak(pre, post)` 直接读两边的镜像字节，不需要 guest：

| 条件 | 含义 |
|---|---|
| `leak-sb` | 轮后超级块的自由计数与位图走查不一致 |
| `leak-bmp` | 轮后位图的空闲位少于轮前，块被永久丢失 |

两张镜像任一不可解析时返回空列表：没有预期，就不做断言。只在无崩溃、无挂死、`strict_image` 的轮次上运行。

## L5 掉电一致性

`crashcase.classify(image, crash_state, tree)` 按 Hydra / SymC3 的矩阵给每个路径分类。两个布尔量决定类别：名字是否落盘、inode 是否落盘。每个类别只允许一种结论，不符合的就是 violation：

| 类别 | 名字 | inode | 允许的结论 |
|---|---|---|---|
| case1 | 已持久 | 已持久 | 完整存在 |
| case2 | 已持久 | 未持久 | 名字在、内容不完整或类型不符 |
| case3 | 未持久 | 已持久 | 名字丢失（上游 Hydra 在这里的取舍与本实现不同，`lenient_case3` 可放宽） |
| case4 | 未持久 | 未持久 | 可以不存在；rename 的两半必须同时成立或同时不成立 |

只在被真正截断的轮次上运行：那一轮带回了同步快照。干净轮次的重挂已经在 L3 证明了持久性。去重键：`crashcase:<类别>:<路径>`。

## 去重

`check()` 保证同一个去重键只出现一次，重复即抛 `AssertionError`。这条是函数的不变式：L5 曾被接了两遍，每条违规报两次，任何按发现计算的数字都翻倍。

各层的键：

| 层 | 键 |
|---|---|
| L1 | `crash:<文件>:<类别>`、`hang:timeout` |
| L2 | `<syscall>:<期望>:<实际>` |
| L3 | `preserved:…`、`content:…`、`readback:…`、`priv:…`、`privread:…`、`integrity:…` |
| L4 | `leak-sb:…`、`leak-bmp:…` |
| L5 | `crashcase:<类别>:<路径>` |

可读的键用于调试（`fallocate:0:95` 直接说明了期望与实际），内容导出的键在 `…` 处放消息集合的 SHA1 前 12 位。
