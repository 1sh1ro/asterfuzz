# ci

数据表。这些文件是**数据**，不是代码：改动它们不会改变引擎的行为，改变行为的是
读取它们的代码。这里记录每张表是什么、从哪来、谁读它。

| 文件 | 生成者 | 读者 |
|---|---|---|
| `reach.json` | `tools/reach.py build` | `tools/diff_router.py`（路由 kernel diff）、`tests/test_reach.py` |
| `operators.json` | 人工维护，`tools/operators.py validate` 校验 | `oracle/operators.py`（Python runner）、`tools/diff_router.py` |
| `domain-map.json` | 人工维护 | `tools/diff_router.py`、`tests/test_operators.py` |
| `kernel_syscalls.json` | 从内核 dispatch 表读出 | `tests/test_case_args.py` |

## `reach.json`

内核文件 → 能到达它的系统调用入口。

- `by_file`：内核文件路径 → 该文件里能到达的系统调用名列表。
- `entries`：内核侧入口点符号（如 `sys_accept`）。
- `counts`：扫描统计，`kernel_head` 是生成时的内核 commit。

用途是 diff 路由：改了哪些内核文件，就能推出哪些系统调用值得多跑。
`tools/diff_router.py` 用它把一次 kernel diff 变成一份变异预算。

`reach.json` 里的可达性是**静态推导**的（扫 call graph），不是动态观测到的；
`unresolved_call_sites` 计数就是没能解析的调用点。

## `operators.json`

参数值知识库：某个系统调用的某个参数取某个值时，能走到值得跑的代码。

每条 entry 带 `syscall`、`arg`、`value`、`weight`，以及 `why`（为什么这个值
值得试）、`linux` / `asterinas` 两侧的预期差异、`status`、以及支撑它的证据
（内核文件、符号、sha256）。

```json
{"id": "fallocate-mode-allocate", "syscall": "fallocate", "arg": 1,
 "value": 0, "weight": 6, "domains": ["fallocate"],
 "why": "...ext2's fallocate has an explicit arm for FallocMode::Allocate...",
 "linux": "EOPNOTSUPP", "asterinas": "0", "status": "confirmed",
 "canary": "p01-fallocate-mode0"}
```

`None` 表示这张表对该项没有意见，调用方保持原有行为——所以这张表可以增长而不
改变不使用它的运行。

**注意三处副本。** 同一份知识在仓库里有三个地方：

- `ci/operators.json` —— 权威表，上面这种格式。
- `oracle/operators.py` —— Python 侧读取器。
- `engine/operators.txt` —— **Rust 引擎读的是这个**，由 `tools/dumpsys.py operators`
  从 `ci/operators.json` 生成。

`tools/checkdata.py` 会比对 `engine/operators.txt` 与生成器当前的输出，不一致
就报 `engine/operators.txt is stale`。改了 `ci/operators.json` 后必须跑
`python3 tools/dumpsys.py operators ci/operators.json > engine/operators.txt`。

## `domain-map.json`

内核路径模式 → 领域。第一匹配优先。

`tools/diff_router.py` 用它把改动的内核文件归到一个领域，再结合
`reach.json` 推出该领域涉及的系统调用，最后给出程序维度与镜像维度的权重分配。

## `kernel_syscalls.json`

内核自己的 dispatch 表：`名称 → [编号, 系统调用名, 参数个数]`。

它独立于 `oracle/syscalls.py`（那是本仓库的登记表），用来核对**内核实际**接受
哪些调用、参数各几个。`tests/test_case_args.py` 用它校验 canary 用例的参数
个数与内核一致。
