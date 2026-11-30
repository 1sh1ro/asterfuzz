# 输入程序

## 数据模型

一个测试用例是一张变量表加一串有序的调用，移植自 Hydra 的 `src/combined/Program`。宿主侧的实现在 `oracle/program.py`，Rust 引擎里是 `engine/src/prog.rs`，guest 侧由 `oracle/sysexec.c` 解析同一份线格式。

| 组成 | 内容 |
|---|---|
| `variables` | 命名存储。类型为 `LONG`（8 字节整数）、`STRING`（路径）、`PUCHAR`（缓冲区）、`PVOID` |
| `syscalls` | 系统调用编号、参数列表、返回值落进哪个变量（`ret_index`） |
| `file_objects` | 初始镜像里有哪些对象：相对路径、类型（文件 / 目录 / 符号链接 / FIFO）、xattr、来源标记 |
| `active_fds` | 生成器认为还活着的描述符，形如 `(变量下标, 路径, 类型)`。不进线格式，只用于生成侧 |

**参数是联合体**：一个字面量（归一化成 64 位），或者变量表的一个下标。`openat` 把返回值写进 `v14`，下一条 `close` 引用 `v14`，于是跨调用的数据依赖在程序里只是一个下标。

**`ret_index`** 指定返回值写进哪个变量。它是真实故障的来源：一条变异的 `truncate` 把 0 写进缓冲区变量，下一次 `read` 把这个变量当 `LONG` 读成 fd 0，于是阻塞在串口控制台。harness 对 `open` 强制 `O_NONBLOCK` 就是为了这一类。

**`origin`** 区分镜像原有的对象与序列里被认为创建出来的对象。`show()` 用不同标签打印两者，否则程序看起来像从一棵它并不拥有的目录树开始。

`Program.show()` 把程序排成 `[i] syscall(args)` 的清单，也是运行日志的格式：

```
[  5] setxattr(path=v15:v15 /* d1/sub/deep */, name=v16:v16 /* security.ima */,
               value=v17:v17, size=4064, flags=1)
[  7] fchmodat(dirfd=-100, path=v18:v18 /* d1/link */, mode=3688, flags=0)
```

## 线格式 AFS1

小端，自定界，每个段自带条数：

```
u32 变量数
  每个: u8 名字长度, 名字, u8 类型, u32 长度, u8 是否有值, 值
u32 调用数
  每条: i32 编号, u8 参数个数, 每个参数 (u8 是否变量, i64 载荷), i64 ret_index
u32 文件对象数
  每个: u32 路径变量, u8 类型, u8 xattr 个数, 每个 xattr 的名字与值
```

每条调用自带参数个数，读者不需要并行的 arity 表。变量表与调用表各自带计数，所以 `sysexec 0` 的 `0` 表示“读到设备末尾”，写入方与 init 脚本不必约定长度。

宿主侧把 blob 补零到 512 字节整数倍，作为第二块 virtio 设备 `/dev/vdb`（`serial=vw2`）交给 guest；被测文件系统是 `/dev/vda`（`serial=vfz`）。

`AFS1` 有三份实现：Python（`oracle/program.py`）、Rust（`engine/src/prog.rs`）、C（`oracle/sysexec.c`）。canary 的 `.prog` 由 Python 生成、引擎读取；`tests/test_program_wire.py` 和 `engine/src/prog.rs` 的 `python_serialized_canary_programs_round_trip` 用同一批文件钉住 Python 与 Rust 的字节表示，避免两边各自演化。

文件对象段在执行时被跳过（`deserialize(for_execution=True)`、C 侧的 `parse()`）：镜像本身携带这些信息，只有宿主侧的模型需要它来重放期望状态。

## guest 执行

`sysexec` 不经过 shell。init 脚本 `cd /mnt` 之后调用 `/bin/sysexec 0`，它：

1. `openat("/dev/vdb")`，循环 `read` 到设备末尾（或 `argc` 给的长度上限）；
2. 解析 `AFS1`；
3. 逐条把参数装进 6 个寄存器位置：变量参数取 `LONG` 的值，或者取缓冲区 / 字符串在 guest 内存里的地址；
4. 用内联汇编执行 `syscall`（`sc6()`），不经过 libc；
5. 打印 `[SX <i>] <name> r=<ret> e=<errno>`；读向调用额外打印 `md5=<hex>`，作为 L3 读回比对的证据。

路径全部相对 `/mnt`。早期版本把 blob 写成 `/tmp/w.sh` 用 `sh` 执行，被测的就成了 shell 从字节里解析出的东西。

## 变异

Rust 引擎每个变异轮尝试 1–3 次程序编辑。选到供体时可以做 splice，
其余编辑在结构类和参数类中选择。两类权重从各半开始，当前默认由调节器根据运行
记录调整。结构类包含插入、删除、拆分、复制和移动，参数类调整取值或变量引用。
Python runner 使用独立的一组权重。
[Rust 实现](../engine/src/mutator.rs) · [Python 实现](../runner/generator.py)

`splice` 从供体选取调用，并使用接收方的变量表重新构造参数，避免沿用供体的变量下标。

## 类型门

路径位置只从镜像路径池里取真实存在的路径；变量位置只接受该位置能接受的类型。flags 字指向字符串等于把 ASCII 当位掩码读，内核返回 `EINVAL`，那次调用根本到不了 syscall 主体。

被纠正过的三类具体错误：

- `Flags` 和 `Const` 位置不再参与“指向另一个变量”的算子；
- `Buf` 位置只抽非字符串变量，否则 `readv(fd, <"d1/a_rw" 的地址>, 64)`；
- `pick_flags` 让空集成为众数结果，避免 `renameat2` 的 `WHITEOUT` 和其它位组合成内核拒绝的形状。

模板表每行六列：编号、名字、每个参数的种类、`CONST` 位置的值、每张 flag 表的 gate、以及表的组合方式。组合方式有四种：`0` 任意子集，`E` 整表互斥，`L` 低三位互斥，`V` 枚举原值。`V` 是给 `WHENCE`、`FCNTL_CMDS`、`FADVISE` 这类表用的：gate 只是一个 OR，表达不了 `F_SETLK=6` 或 `SEEK_DATA=3`，所以这一列直接带全部原值（`FCNTL_CMDS:1|2|3|4|5|6|7`），变异器从中抽一个。

## 两个信念

生成器对“哪些描述符还活着”的信念在 `Program.active_fds`，由 `Generator.track()` 维护；判定侧的信念在符号模型里，独立重放同一份程序。两者分开存放：一个已经知道答案的生成器报不出分歧。

## 描述符自洽

程序里每一个描述符参数都必须指向**在那个位置之前就已经打开、并且还没有被关掉**的描述符。违反这条的程序不会测到任何东西：kernel 对一个不存在的描述符一律回 EBADF，于是后面那些调用全都在测 EBADF，跑出来和“故意测一个坏描述符”没法区分。

结构类编辑曾经破坏这条：

- `dup` 和 `split` 原样复制 `ret_index`，于是两个调用写同一个变量。第二个描述符盖掉第一个，第一个在 guest 里泄漏、又从模型的表里消失。
- `delete` 弹出一个调用就完事，于是所有引用它产出的那个描述符的调用，都指向一个没人打开过的描述符。
- `mutate_argument` 会把描述符参数改成字面量，而 `_fd_arg` 在给程序中段的调用挑描述符时，是从**程序末尾**的描述符集合里挑的 —— 一个调用会引用几十个调用之后才打开的描述符。
- `splice` 贴进来的片段可能 `close` 掉接收方自己的描述符，也可能复用接收方的描述符变量来接片段自己打开的描述符。

现在这几处都按位置算：`_fds_open_at(p, pos)` 重放程序的前 `pos` 个调用，得出那一刻活着的描述符变量。描述符参数永远不是字面量 —— 字面量只是一个编号，背后没有文件；没有可用描述符时，调用被删掉而不是塞一个 `-1`。每轮变异结束后还有一次修复：任何指向已死描述符的参数被改指到那个位置真正活着的描述符上。
