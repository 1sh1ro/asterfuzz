# asterafl —— 面向 Asterinas 的覆盖率引导系统调用序列模糊测试引擎

模糊测试器的第二阶段。Python 侧的 run（`oracle/`，历史上是 `/home/ubuntu/asterfuzz`）负责**接地**：它拥有符号模型、oracle 和发现项去重。这个 crate 是引擎：它负责**探索**，即根据 guest 报上来的覆盖率决定下一步执行什么。

> 英文版见 [README.md](README.md)

## 测试用例是一个系统调用，不是一坨字节

这里的测试用例字面上就是一串带括号参数的系统调用，序列化成 guest 的 `AFS1` 线格式（`src/prog.rs`）。一个完整的种子 = 一个镜像，挂载起来，加上对它执行的这段程序。

这也正是 LibAFL 的输入是 `Prog`（`src/input.rs`）而不是 `BytesInput` 的原因。变异器可以对单个系统调用做增、删、**拆分**和改指向；对线格式做字节级变异只能碰巧做到这些事，而且它完全不知道哪四个字节是 `mode` 参数。

## LibAFL 在这里负责什么

反馈来自 guest 内建的 minicov：内核在退出时打印覆盖率缓冲区指针，引擎通过 QEMU HMP Monitor 的 `memsave` 取回 profraw，再用 `llvm-profdata` 解析成 feature（函数入口计数 + 区域计数，各按 AFL `count_class_lookup8` 分桶）。`StdState` 保存新颖性历史。这就是"把覆盖率映射回 LibAFL 反馈、让它决定下一步"那个循环，而且是真正的 LibAFL 反馈。

QEMU 循环本身是手写的，没有走 LibAFL 的 `Executor` trait。那个 trait 要求把 observer 元组、事件管理器和退出类型一路穿过 target，而这里的 target 只做一件事——把一坨 blob 写进磁盘、启动、读回位图。直接调 `feedback.is_interesting` 和 LibAFL 自己的 fuzzer 做的是同一个判定，只是省掉了泛型。

### 覆盖率来自 guest 的 minicov，不是 TCG 插件

旧的 TCG 插件路径已删除：它的回调只在 TCG 下触发、KVM 下从不触发，而且本机没有安装该插件。现在唯一的覆盖率机制是内核自带的 minicov——引擎与 Python driver 用同一套 `llvm-profdata` 解析规则（函数入口计数 + 区域计数，各按 AFL `count_class_lookup8` 分桶），因此同一个程序在两边报出相同的 feature 数。

## 两个值得写下来的工具链问题

**LibAFL 0.13.2 的 observer 查找在当前 rustc 上是坏的。** `MatchName` 是给 `ObserversTuple` 实现的，靠比较类型名；这个比较（`libafl_bolts::tuples::type_eq`）写成了一个技巧：它依赖 `[T; 1]::clone()` 对 `Copy` 类型被*特化掉*，这样克隆只在 `T == U` 时才通过类型检查。当前 rustc 改用不稳定的 `TrivialClone` 标记来特化，而它只由 `#[derive(Clone, Copy)]` 自动实现——observer 的 `Copy` impl 是手写的。特化不触发，`type_eq` 对每一对（包括 `T == U`）都返回 `false`，`match_name` 对每个元组返回 `None`，第一次 `is_interesting` 就在 `observers.get(..).unwrap()` 上 panic。

修法是 vendor 一个只改了一个函数的 `libafl_bolts` 0.13.2——`type_eq` 现在比较 `type_name::<T>() == type_name::<U>()`，这既不需要特化也不需要 `'static` 约束，生命周期省略也正好符合文档契约。通过 `[patch.crates-io]` 接进来。被改的函数自带注释，crate 里别的什么都没动。升级 LibAFL 不是选项：离线只 vendor 了 0.16.1，而那个版本里 `tuples` 已经搬到了一个源码不存在的 crate。

**QEMU 的镜像锁过去是静默的。** 另一个 QEMU 持有 `disk.img` 写锁时，新的那个 33ms 就退出，错误信息在 stderr 上——而引擎过去把 stderr 丢给了 `/dev/null`——于是每一次"执行"都像是一次干净跑完、零覆盖。这不是无害的竞态：无人值守的 run 会把整个迭代预算耗在根本没发生的启动上，然后把结果报成覆盖率停滞。现在 executor 把 stderr 写进 console 旁边的 `qemu_stderr.log`，并把第一行带进启动失败的消息；"未被杀死的启动却给出空串口日志"仍算启动失败，连续三次仍会中止循环。

## 目录

| 文件 | 装了什么 |
|---|---|
| `src/image.rs` | 启动时解析种子镜像，按类型分区成路径池（Hydra `istat` 的 Rust 版） |
| `src/prog.rs` | `Prog`/`Sc`/`Arg`/`Var` 和 `AFS1` 序列化器 |
| `src/input.rs` | `SysInput` —— LibAFL 的 `Input` 实现 |
| `src/syscalls.rs` | 系统调用模板表，从 `syscalls.txt` 载入 |
| `src/operators.rs` | 评审过的参数值，从 `operators.txt` 载入 |
| `src/mutator.rs` | `SysMutator` —— 两类变异 |
| `src/executor.rs` | QEMU 启动、workload 暂存、位图读回 |
| `src/oracle.rs` | 通向 Python oracle 的桥，以及发现项去重 |
| `src/main.rs` | 主循环 |

## 路径池：跟着 Hydra 走

变异器填的每个路径参数都来自镜像里真实存在的路径，只有**新名字**是随机的、并且挂在某个真实目录下。这是 Hydra 的 `src/istat/istat` 那一路：挂载镜像、走一遍、导出成 (路径, 类型) 列表，mutator 之后拿它来填参数。

`src/image.rs` 是它的 Rust 实现，在启动时解析一次镜像，产出一个按类型分区的池：`dirs` / `non_dirs`，对应 Hydra 的 `avail_dirs` / `avail_non_dirs`。`want_for` 逐系统调用挑分区，和 Hydra 的 mutator 一样：`getdents64`、`rmdir` 抽目录，`unlink` 抽非目录，创建类调用（`mkdirat`、`mknodat`、`symlinkat`）必抽新叶子，`openat` 有 30% 抽新叶子、其余抽已存在的对象（Hydra 的 `rand_path()`）。

这个池对保真度的影响是量出来的，不是论证出来的。实测一批语料里路径参数的真实率：**修之前 12%（而且语料还是对着错误的镜像生成的，陈旧名字占 66%），修之后 76%，陈旧 0%**。errno 分布的对比见主 README 的"路径池"一节——`ENOENT` 从 42.0% 降到不进前七名，成功率从 12.8% 涨到 57.2%。

改完路径池之后剩下的 23% `EINVAL` 是变异器的三个缺陷造成的，都已修：`Flags` 和 `Const` 位置不再参与"改指到另一个变量"（标志字里装的是路径字符串的地址，内核把 ASCII 当位掩码读，`renameat2` 收到的是 flags = 0x35 也就是字符 `'5'`）、`Buf` 位置只抽非字符串变量、`pick_flags` 不再让每一位独立地以 1/2 概率保留——那样空集只有 1/2ⁿ 的概率，其余每种组合都是表从没承诺过合法的东西。细节在主 README 里。

### 描述符表

Hydra 设计的另一半是它的 FD 表：按 `fobj->type` 分区成 `active_file_fds` / `active_dir_fds`，在 `open` 时分派。`mutator.rs` 里的 `FdTable` 就是它——把程序重放一遍，每个把描述符落进某个变量的 `openat` 按它打开的路径类型记进文件分区或目录分区，而落在真实描述符上的 `close` 会终结它的生命。

这不是什么锦上添花。系统调用表此前把 `FD_FILE`、`FD_DIR`、`FD_ANY` 和 `DIRFD` 全塌成了"别的某种参数"，于是 `read(fd, ...)`、`fsync(fd)`、`getdents64(fd, ...)` 拿到的是一个随机整数，死在参数校验里。而描述符相对的操作恰恰是文件系统代码最密集的地方，一行都没走到。

`DIRFD` 单独立一种而不是当成常量，是因为这两者不可互换：相对路径挂在真实目录描述符上，解析到的父目录和 `AT_FDCWD` 不是同一个，而这是抵达那些路径池里没有任何绝对路径写得出的子树的唯一办法。

## 变异

两类，分别加权，每步随机挑一类：

**结构类**——加一个调用、删一个、拆一个、复制一个、移动一个。拆分是独立算子而不是两次插入，因为有意思的文件系统状态恰恰在调用**之间**：`openat` 后面跟一个对它返回的描述符做 `fchmodat`，能走到任何单独一个调用都走不到的代码。只能增删整调用的变异器必须把整对都猜出来，而同时猜中这一对和它们的参数，概率趋近于零。被拆开的那一调如果返回描述符，后半段会偏向去消费它。

**参数类**——改字面量、把参数指向另一个变量、挪动返回值落点。

插入的调用来自模板表而不是随机的，因为一个参数全是随机整数的调用会死在参数校验里，永远走不到文件系统，也就永远找不到东西。`Const` 位置保持钉死的值（`AT_FDCWD` 不是自由选择），`Flags` 位置从表里的合法位里挑，而空集是模态结果——"不带标志"才是能走到最多代码的那个答案。

标志表并不总是互相独立的开关集合，当成开关集合去抽子集，抽出来的字内核在做任何事之前就拒掉了。模板表的第六列说明每张表是哪种形状，因为只有生成器知道：`E` 表示表里的条目是互斥选项（`whence` 写成 `SEEK_SET|SEEK_END` 不是两个 whence；`mknodat` 恰好要一个文件类型位），`L` 表示低三位互斥而其余位独立（`O_ACCMODE`），`0` 是普通情况。

模板表由 `tools/dumpsys.py` 从 `syscalls.py` 生成，不在 Rust 里手抄，这样生成器和变异器不可能对"哪些参数位置是钉死的"产生分歧。仓库里存了一份 `engine/syscalls.txt`，`tests/test_syscalls_table.py` 在它和生成器不一致时报错。

## 运行

```sh
# 系统调用表，从 oracle/syscalls.py 生成。
python3 ../tools/dumpsys.py table > syscalls.txt

# 算子值，从 ci/operators.json 生成。
python3 ../tools/dumpsys.py operators ../ci/operators.json > operators.txt

# 种子：由引擎将要挂载的那张镜像构建出来的程序。
python3 ../tools/dumpsys.py seeds ../canary/cases seeds

# 镜像 fixture：预生成一次，引擎只读。引擎也能在启动时自己构建；
# 预生成让镜像策略完全归 Python。
(cd .. && python3 -m oracle.fixtures seed_ext2_v2.img engine/fixtures 4)

cargo build --release
ASTERFUZZ_FIXDIR=fixtures ASTERFUZZ_NO_FIXBUILD=1 \
./target/release/asterafl -n 400 -seed 777 \
    -table syscalls.txt \
    -operators operators.txt \
    -seedimg ../seed_ext2_v2.img \
    -seeds seeds \
    -out out
```

`-seedimg` 必须在命令行上给。曾经它是一个编译期写死的默认值，而指向错误镜像的唯一症状，是 fixture 从错误的镜像构建、程序也按错误的镜像判定——现在启动日志会打印它读的是哪个文件、以及从里面解析出了多大的池：

```
[afl] seed image: /home/ubuntu/asterfuzz/seed_ext2_v2.img
[afl] image path pool: 111 objects (13 dir, 98 non-dir) from /home/ubuntu/asterfuzz/seed_ext2_v2.img
```

语料必须由**同一张镜像**生成，否则大部分路径一出生就是死的：

```sh
python3 -m oracle.mkseeds ../seed_ext2_v2.img seeds_v2
```

## 覆盖率过滤（minicov 打开时）

这些变量决定测什么覆盖率、信号是什么。

| 变量 | 作用 |
|---|---|
| `ASTERFUZZ_COV_FILTER=10aster_core2fs` | 只保留名字包含该串的函数 —— `aster_core::fs` 的 v0 mangling 形式，不是整个内核 |
| `ASTERFUZZ_COV_BASELINE=<blob.raw>[:<blob>…]` | 用同一 ISO 的 blob（每张池镜像上跑一次空程序）预置已见集合，harness 与镜像池不会被算成新覆盖率；基线读不了就退出 |
| `ASTERFUZZ_COV_MEASURE_ONLY=1` | 照常收集并报告覆盖率，但不按新颖性保留输入 |
| `ASTERFUZZ_SCHEDULE=random` | 恢复 AFL 之前的父代规则（均匀，半数从池尾四条里取）；默认是 AFL 的队列轮转 |
| `ASTERFUZZ_FIXTURE=<n>` | 每次启动（含种子阶段）都钉在 fixture `n` 上 —— 镜像维度保持不变，用来测它，或重跑一条依赖它的发现 |
| `ASTERFUZZ_FIXDIR=<dir>` | fixture 目录；引擎自己构建时会清空重填，所以**并行运行不能共用默认值**；预生成的池按原样读取 |
| `ASTERFUZZ_NO_FIXBUILD=1` | 直接读 `ASTERFUZZ_FIXDIR`，不重建 —— 把预生成（或按覆盖率标定）的镜像池交给运行的方式 |
| `ASTERFUZZ_COV_AUTOBASELINE=0` | 关掉自动基线。默认：minicov 打开且没有 `ASTERFUZZ_COV_BASELINE` 时，引擎在种子阶段前对每个 fixture 各启动一次空程序，把并集预先计入 —— 就是人工标定用的那份 blob，于是引导臂不会悄悄退化到无基线状态（首次启动 "+35,666 个函数"，保留规则追着启动噪声跑）。钉住 `ASTERFUZZ_FIXTURE` 时只对自身做基线，`-n 0` 标定运行仍能收 `mc/1.raw` |
| `ASTERFUZZ_KEEP_ON_FINDING=0` | 恢复只按覆盖率准入（AFL 之前的规则）。默认：一轮启动产生了本次运行还没见过的发现时也保留输入，于是走到分歧的形状留在队列里继续变异；重新发现不再保留（去重键把关）。只对引导臂生效 —— 盲跑与测量臂是对照组，按定义不保留任何输入 |

覆盖率按 **feature** 计：每个函数的入口计数与每个块/区域计数，各自按 AFL 的
`count_class_lookup8` 分桶（`parse_profraw_features`）。这是 AFL 覆盖率图在 minicov 上的
对应物，也是保留规则读的东西。函数计数并排报告，因为文档里此前的每个数字都是函数计数。

这些变量默认全关，空值等于未设 —— 两个最新的除外，它们默认打开。最后一行同时报告两层、
基线，以及本次运行自己的增量：

```
[afl] done: boots=43 corpus=23 distinct_findings=8 functions_covered=5259 \
      fuzzer_added=603 features_covered=9359 fuzzer_added_features=1269 \
      filtered_total=19997 baseline=4656 baseline_features=8090 coverage_dumps=43/43
```

两个最新默认值是**开**而不是关，因为忘设一个变量曾经改变每个数字的含义：

* **自动基线**自己铸每 fixture 的基线（空程序，每个 fixture 一次启动，在种子阶段之前），
  于是「忘了做基线的引导运行」不再可能意外发生；
* **按发现保留**在 feature 新颖性之外，还接纳「这次启动产生了本次运行没见过的发现」的输入。
  覆盖率那一半的 A/B 从未显示它改变结果，而每一条确认的 bug 都来自变异加 oracle ——
  于是循环据以选择的判据现在包含 oracle 的结论。崩溃或挂死的复现程序同样会被保留，
  这是只按覆盖率的规则从来做不到的。

两者都还没有测过：判定要求并行杠杆上每臂 n >= 20 对实例，那个测量还没做。

## 离线构建

构建宿主（`tabby-14`）是个封闭容器：DNS 能解析，但所有出站 TCP 都超时 —— `crates.io`、
rsproxy/ustc/tuna 镜像和 apt 都一样。它有什么：带 libclang 的 clang 14/18、`libssl-dev`、
`libz3-dev`、`pkg-config`，以及 `/opt/rust` 下的 Rust 1.85.0 工具链（不在 `PATH` 上）。
唯一缺的是 crate 依赖树，所以在一台能到 crates.io 的机器上 vendor 好再搬过去：

```sh
# 在能到 crates.io 的机器上，在这个目录的副本里
cargo update -p uuid --precise 1.26.1          # 见下
cargo vendor --versioned-dirs vendor-deps
tar czf vendor-deps.tar.gz vendor-deps Cargo.lock
scp vendor-deps.tar.gz Cargo.lock tabby-14:/home/ubuntu/af14/
```

```sh
# 在 tabby-14 上
cd /home/ubuntu/af14 && tar xzf vendor-deps.tar.gz
mkdir -p engine/.cargo && cat > engine/.cargo/config.toml <<'EOF'
[source.crates-io]
replace-with = "vendored-sources"

[source.vendored-sources]
directory = "/home/ubuntu/af14/vendor-deps"
EOF
cd engine && PATH=/opt/rust/bin:$PATH cargo build --release --offline -j 32
```

三个坑，每个都付过一次学费：

- **`uuid` 必须钉住。** libafl 的 `std` feature 拉 `uuid`，1.27+ 声明 `rust-version = 1.89`，
  而宿主工具链是 1.85.0，cargo 拒绝构建。`cargo update -p uuid --precise 1.26.1` 选中最新的、
  仍声明 1.85.0 的版本。
- **压缩包必须在下一层解开。** 用 `--strip-components=1 --wildcards "vendor-deps/*"` 解会把
  110 个 crate 目录散到父目录；随后源替换读到一个空目录，cargo 报
  "no matching package named `libafl` found"。按原样解（压缩包自带目录），或者把散出去的
  搬回 `vendor-deps/`。
- **vendor 树里没有 `libafl_bolts`。** `Cargo.toml` 的 `[patch.crates-io]` 把它指向
  `vendor/libafl_bolts`（上游源码，替换了 `tuples::type_eq` —— 见那里的注释），所以该路径
  必须存在；它在仓库里，`cargo vendor` 会解析其余部分。

之后增量重建：只改源码时只重编 `asterafl`，64 核上约 1–2 秒。

## 吞吐上限，明说

每次执行都是一次完整的 Asterinas QEMU 启动，没有快照恢复：**v5 在 `14` 上实测 22.4 秒/次**；同一个 boot 在 HPCCUBE 上约 40 秒、在 `122` 上约 15 秒（见 `../docs/LONGRUN.md`）。这和 Python run 每轮的成本一样，所以这个引擎的产出速率就是 run 的速率，不是 LibAFL 惯常的每秒上千次执行。架构是对的——覆盖率驱动选择、结构化变异、新颖性门控的语料——但吞吐是被目标程序而不是被框架卡住的。

要补上这个差距，得让 target 可恢复：要么是 QEMU fork-server（`libafl_qemu` 基于 QMP `snapshot-save`/`snapshot-load` 的快照支持），要么是一个文件系统状态可快照可恢复的 Asterinas 构建。两个都是正经工程，这里一个都没开始。

## 判定仍然留在 Python

每一个到达新覆盖率的输入都会被写出来交给 `engine/oracle_bridge.py`，它跑 run 用的同一套模型和 oracle，以 `{"version": 1, "findings": [...]}` 返回发现项；引擎检查版本，未知 schema 算 oracle 失败而不是空轮。同一份规范的两份实现一定会漂移，而漂移会表现为既不是真 bug 也不是真误报的东西——那是最难和信号区分开的噪声。

引擎得告诉桥哪些启动没跑完。挂死的 guest 永远走不到 `umount`/`sync`，它的串口日志停在操作列表中间，它重挂载出来的 dump 描述的是一个从未卸载过的文件系统；把这个喂给完整性层，会让镜像里的每个路径都看起来丢了，于是一次挂起就变成一片幻影 `integrity` 发现项。所以 `Oracle::check` 同时接收挂起标志和这次启动的墙钟时长。

**崩溃**（panic）的 guest 需要同样处理，而且这处理放在 oracle 而不是引擎里：它同样没走到 `umount`，重挂载 dump 通常干脆不存在，于是每个路径都读成缺失。只用挂起标志去门控 L3 会把这扇门留着——一轮崩溃会同时产出一个真的 L1 崩溃发现项**和**十一个幻影完整性发现项。`oracle.py` 现在对 L3 和 kernel 视图保持性检查一律同等对待崩溃和挂起。

