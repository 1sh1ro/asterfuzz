# 快照模式：一次启动，跑很多程序

本文记录 AsterFuzz 如何在不重启 QEMU 的情况下跑完多个 guest 程序、这些测量
是怎么得到的，以及两种可用技术之间的差别。

有两种技术，它们**不可互换**：

| | guest 批量模式 | QEMU 快照模式（`-snapshot`） |
|---|---|---|
| 在哪里 | `oracle/sysexec.c`，在 guest 里 | `engine/src/snapshot.rs`，在 host 里 |
| 一次启动跑几个程序 | 很多 | 一次一个，但可以恢复 |
| 程序之间的文件系统状态 | **会残留** | 会回滚 |
| 每个程序的结果 | **会被覆盖** | 各自独立 |
| 每个程序的覆盖率 | 没有（一次启动一份） | 每轮一份 |
| 需要改 guest | 需要 | 不需要 |

guest 的批量模式改动更小，每个程序也更快。但它不能用来判定程序：文件系统
状态会在程序之间残留，oracle 的结果解析器也会把它们压到同一个下标上。引擎
用的是快照模式。

## guest 的批量模式，以及它为什么不够用

`oracle/sysexec.c` 有批量模式：workload 镜像里带一张程序表，guest 在一次
启动里把它们全跑一遍，前后打印 `[SXBEGIN]`、`[SXEND]` 和 `[SXBATCH] done
n=N`。`tools/mkbatch.py` 生成这种镜像。

它确实快：

| 程序数 | 各自启动 | 一次批量 | 加速比 |
|---|---|---|---|
| 8 | 61 s | 8.29 s | ~7.4× |
| 12 | 92 s | 8.35 s | ~11× |

但它有两个可测量的错误。

**状态会残留。** 一个创建目录的程序，会让批量里的下一个程序以 `EEXIST`
失败：

```
同一个批量里：程序 A mkdirat -> r=0  e=0
              程序 B mkdirat -> r=-17 e=17   （EEXIST）
程序 B 单独跑： mkdirat -> r=0  e=0
```

oracle 的约定是每个被判定的程序都从干净的文件系统开始。批量给不了这个。

**结果会覆盖。** `oracle/oracle.py` 里的 `parse_sx` 用一个全局正则，结果只
按下标存，所以批量里靠后的程序会覆盖靠前程序的结果。12 个程序的批量得到
的是一组 12 个结果，不是 12 组。

**覆盖率按启动算。** 一个 12 程序的批量只输出一份 `#### Coverage:`。每个
程序的覆盖率需要内核的 `COV_CAPTURE` / `COV_RESET` 原语（`SYS_COV = 1000`，
在 `kernel/core/src/syscall/cov.rs`），由 guest 驱动。

批量的缓冲区也是有限的：guest 的 vdb 缓冲区是 256 KiB，所以 12 个 canary
程序放得下，20 个就报 `batch too large`。

## 快照模式

### 它怎么工作

1. 引擎把原始文件系统镜像转成 qcow2 镜像。
2. 用这个 qcow2 镜像作可写文件系统盘启动 QEMU，另外挂一个**只读**的原始
   镜像作 workload 盘。
3. 等 guest 打印 `[X0] up`，停住 guest，发 `savevm <tag>`。tag 只是个名字，
   快照本身存在 qcow2 镜像里。
4. 每一轮：停住，`loadvm <tag>`，重写 workload 盘的字节，`cont`，等
   `[FDONE]`。

workload 盘**故意**是只读的。只读盘不参与快照回滚，所以 host 可以在恢复
之间换掉程序。可写盘就必须一起回滚，那会把换好的程序也回滚掉。

workload 在 `loadvm` **之后**写。先恢复内存、再换 workload，正是为了让 guest
不会读到上一轮的 `/tmp/prog.bin`。

### 磁盘的约束

```
Device 'x3' is writable but does not support snapshots
```

`savevm` 要求每个可写盘都能装下快照。原始可写盘不行，所以文件系统盘必须是
qcow2。

### workload 盘的大小在 QEMU 打开时就定死了

QEMU 只打开 workload 盘一次，并一直用那个打开的文件。只读原始盘的大小就是
那一刻文件的大小；之后 host 再往文件里写更长的程序，盘不会变大。

所以这个盘必须在 QEMU 打开之前就按最终大小建好。引擎把它建成 128 扇区 ——
正好是 guest 的 `dd` 读的量：

```
dd if=/dev/vdb of=/tmp/prog.bin bs=512 count=128
```

弄错这件事的症状很安静，也很误导人。占位文件比程序小的时候，guest 只读到
占位文件的字节，然后报：

```
[SXERR] parse magic at=-4096 var=0 call=0 i=0 bad=0
[SXERR] bad program
```

而那是一份完全合法的程序 —— 同样的字节让 guest 直接从它启动时跑得好好的。
现在引擎每一轮都按盘的完整大小写程序，这同时解决了大小问题和"上一轮的
字节留下来了"的问题。

写完还要同步。这个盘用 `cache.direct=on` 打开，也就是 O_DIRECT：QEMU 的读
绕过 page cache，所以没落盘的缓冲写会让 QEMU 读到**上一次**的内容。

### 快照点

快照取在 `[X0] up` —— 挂载之前、预扫描之前、读 workload 之前。

这是量出来的，不是猜的。取在 `MOUNT_OK` 之后的快照，恢复出来的 guest 已经
挂载过了，所以恢复出来的那一轮会缺掉 oracle 需要的 `MOUNT_OK` 和 `LS0`
标记。取在 `[X0] up` 的快照，恢复出来的一轮，其标记序列和冷启动的一模一样，
除了快照本身之前打印的那个 `[X0] up`（oracle 不读它）。

恢复出来的一轮里有 `MOUNT_OK`、`LS0`、`CT0`、`SXBEGIN`、`SXEND`、程序后的
目录列表、程序后的校验和，以及 `FDONE`。

### 到底回滚了什么

磁盘和内存都回滚，都是量出来的：

* 八轮各自创建同一个 `/mnt/SHARED`。每次 `mkdirat` 都返回 `r=0`，从来没出现
  `EEXIST`。每一轮的文件系统都是干净的。
* 一个在内存里创建 `/tmp/marker` 的探针，每一轮都返回 `openat r=-2 e=2`。
  每一轮的内存都是干净的。

### 控制台是切段的，不是累积的

QEMU 在串口控制台文件上保留自己的文件偏移。就地截断这个文件，会在中间留
下一段 NUL 空洞，oracle 的解析器会把这些 NUL 当成输出的一部分读进去。

所以引擎记录每一轮开始时的字节偏移，只把这一轮到达的字节交给 oracle。
oracle 的解析器取每个标记的**第一次**出现，所以一轮如果看到累积的控制台，
就会被永远拿第一轮的结果去判定。

### 后镜像

oracle 需要程序跑完**之后**的文件系统镜像，去和模型的预期比。引擎在每一轮
之后导出它：

```
qemu-img convert -U -f qcow2 -O raw <fs.qcow2> <post.img>
```

耗时约 0.01 s。导出发生在**下一次恢复之前**，所以后镜像属于刚结束的那一轮。

### 测量

在 `122`（QEMU 6.2，TCG，无 KVM）上：

| | 耗时 |
|---|---|
| 冷启动 | ~7.26 s |
| `savevm` | ~0.30–0.44 s |
| `loadvm` | ~0.18–0.27 s |
| 一次启动 12 个程序 | 共 9.73 s，约 0.81 s/程序 |
| 一次启动 30 个程序 | 共 25.11 s，约 0.84 s/程序，0 处不一致 |

一个快照轮大约是冷启动的**九分之一**。

引擎自己的实测（`122`，TCG，5 个 fixture 的快照池，45 次执行）：

| | 耗时 |
|---|---|
| 冷启动 | ~15 s/次 |
| 快照 | **1.4 s/次** |

### KVM 上的实测

在 `172.28.102.14`（QEMU 8.2.2，KVM，64 核，503 GB 内存）上：

| | 耗时 |
|---|---|
| 冷启动到 `[FDONE]` | ~4.74 s |
| 快照轮总计 | **0.83 s** |
| 其中 `loadvm` | ~0.22–0.26 s |
| 其中 guest 执行 | ~0.50–0.57 s |
| 其中写 workload + 导出后镜像 | ~0.03 s |

一轮的各阶段可以用 `ASTERFUZZ_TRACE_ROUND=1` 打出来：

```
[afl] round: stop=0.001 loadvm=0.264 write=0.015 guest=0.565 export=0.009
```

开着覆盖率时，一轮是 ~2.0 s 而不是 0.8 s：差的 1.2 s 是把 ~14 MB 的
minicov blob 从 guest 内存里读回来的时间。

### 并行才是速度

单轮 0.8 s 并不快。syzkaller 的吞吐也不是靠单轮快，而是靠很多个并行的
worker。这台机器 64 核，实测的并行吞吐：

| 并行 worker 数 | 总执行数 | 墙钟 | 吞吐 |
|---|---|---|---|
| 8 | 504 | 81 s | 6.2 次/秒 |
| 24 | 1512 | 156 s | 9.7 次/秒 |
| 48 | 3024 | 261 s | **11.6 次/秒** |

48 个 worker 时 load average 是 72（64 核），机器已经饱和，所以 ~12 次/秒
差不多就是这台机器的上限。

不过这些数字是**盲跑**（不开覆盖率），所以只是吞吐量，不是有效覆盖率增长。
引擎本身还没有多 worker 的调度 —— 现在是拿多个引擎进程并行来测的，不是引擎
内置的。

### 和同一台机器上的 syzkaller 对比

这台机器上本来就跑着四个 syzkaller manager（`cfgA74` 到 `cfgD74`，各自 4 个
VM），所以拿它们当参照最合适。从 manager 日志里量的执行速率：

```
candidates=0 corpus=54050 coverage=364977 exec total=20812492 (576/min)
```

四个 manager 合起来是 **2147 次/分钟 ≈ 35.8 次/秒**；单独测 60 秒的窗口是
**50 次/秒**。

上面那张表里的 AsterFuzz 数字是在 syzkaller 同时在跑的时候测的，也就是两边在
抢同一批 CPU，所以那个 11.6 次/秒是**被压低**的。真正能说明差距的是覆盖率
开着的那一组：16 个 worker 在 282 秒里跑了 1002 次，即 **3.6 次/秒**，
而同一窗口 syzkaller 是 ~50 次/秒。

差距不在"恢复快照比启动 guest 快多少" —— 那一项已经赢了（0.83 s 对 4.74 s）。
差距在两件事：

1. **覆盖率读回太贵**。一轮 2.0 s 里有 1.2 s 是把 14 MB 的 blob 从 guest
   内存读出来。syzkaller 用的是共享内存 + 增量覆盖率，不是整块 dump。
2. **引擎没有 worker 调度**。多个引擎进程各自跑，语料不共享，也不会像
   syzkaller 那样互相喂新输入。

也就是说，快的那部分已经做到了；剩下的是覆盖率传输和调度这两块工程活。

## 覆盖率通道

一轮开覆盖率的成本由三块组成：`memsave` 把 blob 从 guest 内存读出来、
`llvm-profdata` 把它变成文本、引擎把文本变成特征集。三块分别处理。

### 读回：0.55 s → 0.019 s

原来 `memsave` 之后有两个固定 sleep。实测 `memsave` 本身只要 ~0.02 s，那
0.55 s 几乎全是 sleep。现在 monitor 命令改成**等提示符**：`stop` 之后等 HMP
的 `(qemu)` 提示符，`memsave` 之后再等一次，然后轮询输出文件的大小直到它
达到请求的长度。

```
[afl] cov: dump=0.019 bytes=14201032
```

超时的时候报的是实际写进去多少字节，而不是一句"读回失败"：

```
memsave wrote 4096 of 14201032 bytes
```

### 解析：0.44 s → 0.30 s，特征集不变

`llvm-profdata show --all-functions --counts` 对一个 14 MB 的 raw profile 会
输出约 38 MB、738788 行。加上 `--value-cutoff=1` 之后输出降到约 12 MB、
49305 个函数。

cutoff 是作用在**计数值**上的，所以它不可能藏掉一个跑过的函数：计数值非零
的函数一定留下，计数值为零的函数本来就不贡献任何特征。特征集因此完全不变
——这一点是量出来的，不是推出来的。KVM 上同一个 blob 两种 cutoff 各跑一遍：

```
[afl] checkcov: no cutoff: 36252 fns, 49503 feats, 0.447s
[afl] checkcov: cutoff=1: 36252 fns, 49503 feats, 0.335s
[afl] checkcov: the feature set is unchanged: true
```

引擎的 `-checkcov <blob>` 做的就是这件事：同一个 blob 两种 cutoff 各解析一遍
再比集合，所以这个结论可以随时拿手上的 blob 重新验。

### 流水化：解析和下一轮并行

剩下那 0.30 s 花在 `llvm-profdata` 读那 14 MB 上，绕不过去 —— 就算一个
flag 都不加，它也要 0.26 s。但它**不需要 guest**。所以解析放到后台线程上，
和下一轮的 guest 同时跑。

引擎的循环因此变成三段：上一轮的解析结果在这里收，走的是上一轮 blob 的
特征；本轮照常跑；本轮的 blob 在这一轮末尾交给后台线程。

**语料的判定因此比 guest 晚一轮**。这是有意的，而且和 AFL 的队列走法一致：
一个队列项是被判定之后才被变异的，不是判定之前。搜索本身没变，变的只是两
半谁先跑。

代价是引擎的 `seen_features` 比 guest 慢一轮。这是流水线的定义，不是 bug。

## worker 调度与共享语料

`-workers N` 让引擎起 N 个 worker 进程，而不是一个。共享的是**语料**：

```
-workers N          起 N 个 worker
-shared <dir>       worker 之间交换输入的目录
-worker-id <i>      worker 自己的编号（调度器内部用）
-worker-count <N>   worker 总数（调度器内部用）
```

worker 是进程而不是线程，因为 guest 本来就是另一个进程，而引擎的状态
（覆盖率图、变异 RNG、语料池）全是进程内的：线程要拿到这些就得全部加锁，
guest 仍然是进程。

### 共享目录的格式

单位是 `.prog` 文件，就是一轮真正跑的东西：同样的字节，任何 worker 都能在
任何 fixture 上重放。文件名是输入的 key，所以两个 worker 发布同一个输入
写的是同一个名字，只有一份。

写的时候先写临时名再 `rename`，所以读者永远看不到写了一半的程序。

### 抢占：lease，而不是锁

两个 worker 同时扫目录会读到同一个文件，各自变异一遍 —— 那正是共享语料要
消除的重复工作。所以取输入之前先**抢占**：把文件改名成一个只有这个 worker
用的名字。`rename` 只有一个赢家，输家直接跳过。

但抢占不能把输入一起带走：worker 在半路死掉，它的输入就再也不会被跑。这是
共享语料唯一不能有的失败模式 —— 崩溃不能弄丢 campaign 已经找到的东西。所以
claim 有一个 lease（120 s），过期之后另一个 worker 可以把它重新拿回队列。

已测过的性质：

* 发布的输入能被另一个 worker 取走
* 同一个输入发布两次只有一份文件
* 一个 worker 不会取到同一个输入两次
* 两个 worker 不会取到同一个输入
* worker 死掉之后被抢走的输入还在
* lease 过期的 claim 会被收回，fresh 的 claim 不会被

### 覆盖图不共享

每个 worker 有自己的 `seen_features`。别的 worker 已经有的特征，在这一个
worker 看来还是新的，于是它会把这个输入留下。这是保守的选择：只可能多留，
不可能少留，全局语料因此长得比共享覆盖图时更快。代价是语料里有一些重复，
进来时的"已经见过"检查会把它们去掉。

### 崩溃的 worker 会被重启

调度器盯着 worker 进程。死掉的 worker 会被重启（最多 8 次），重启后的 worker
从共享目录把语料接回来，所以它找到的东西不会丢。重启的次数、每个 worker 最后
的退出码都在日志里。

## 崩溃恢复

内核 panic 会终结 guest。引擎现在会自己发现这件事，然后自己恢复。

### 死和挂不是一回事

挂是 guest 还活着但没跑完；死是 guest 整个没了。原来的实现里两者都等
150 s 超时，所以一个 panic 会被报成一次挂 —— 那是不同的 bug 类别、不同的
finding。现在每一轮都问一次 guest 还在不在（`try_wait`，不阻塞）：

```
[afl] guest died: qemu exited with 0
[afl] it11: the guest died during the round
```

### 恢复路径是带 `-loadvm` 重起一个 QEMU

guest 死了之后**不能就地恢复**：QEMU 已经没了，没有机器可以恢复进去。恢复是
起一个**新的** QEMU，带 `-loadvm <tag>`，从快照里出来，文件系统是回滚过的。

`-no-shutdown` 必须留着：恢复出来的 guest 跑的是同一份 init 脚本，那份脚本
最后是 `poweroff -f`；没有这个 flag，QEMU 会在 guest 关机时一起退出，于是
每一轮结束时 guest 看起来都是死的。

`-loadvm` 恢复的机器停在快照点，也就是挂载之前 —— 和原来那个 guest 的快照
点一样，所以恢复出来的 guest 看到的东西和冷启动一致。

### 恢复的代价

恢复要起一个新进程、重新绑定 QMP 和 monitor socket、等它就绪。实测约 1.2 s，
和之前手工测的 `system_reset` 恢复路径是同一个量级。

### 恢复路径早就是量过的

恢复路径是"带 `-loadvm` 重起一个 QEMU 进程"，而不是就地恢复。这一点在实现
之前就量过：`system_reset` 之后就地恢复留下的 guest 还是死的；用 `-loadvm`
重新起一个 QEMU 可以救回来，并跑完一个程序，耗时约 1.21 s。

guest 走到正常的 init 结束关机状态之后，恢复同样有效：三轮恢复各自约
0.95 s 跑完。

上面那个"真正的内核 panic 走同一条路，但没单独测过"的缺口，现在由引擎自己
的检测和恢复补上了：引擎每一轮都检查 guest 还在不在，死了就带 `-loadvm`
重起一个 QEMU，然后继续 fuzz。日志里能同时看到死和恢复：

```
[afl] guest died: qemu exited with 0
[afl] recovering the guest: relaunching with -loadvm
[afl] it11: the guest died during the round
```

最终报告里有一行 `deaths=` 和 `recoveries=`，两个数一起说明"死了几次"和
"救回来几次"。`deaths` 是**所有阶段**的死亡总数：baseline 阶段、seed 阶段、
mutation 阶段都算，因为计数放在 executor 里，而这三个阶段都走 executor。
（早先只数 seed 和 mutation 两段，于是 baseline 阶段的一次死亡会报成
`deaths=0 recoveries=1`——两个数自相矛盾，看起来像一次干净跑。）

guest 还可以死在**两轮之间**——上一轮正常结束了，guest 之后才死。这种死亡没
有任何一轮观察到，所以只能在恢复点计数：恢复点看到 guest 已经不在，就说明
上一轮之后死过一次。恢复点用一个"上一轮是否已报过死亡"的标记避免同一次死
亡数两次。

KVM 上实测：在 baseline 阶段把 guest 的 QEMU 从外面杀掉，引擎发现了它、带
`-loadvm` 重起了一个 QEMU，然后**继续跑完了剩下的轮次**：

```
[afl] guest died: qemu exited with -1
[afl] recovering the guest: relaunching with -loadvm
...
[afl] it22 ... it23 ... it24
[afl] done: boots=63 corpus=51 distinct_findings=5 functions_covered=37737
           fuzzer_added=1186 features_covered=53497 fuzzer_added_features=4488
           filtered_total=36395 baseline=36551 baseline_features=49009
           coverage_dumps=62/63 hangs=0 deaths=1 seed_deaths=0
           baseline_deaths=0 recoveries=1
```

`recoveries=1` 是一次真的恢复，`deaths=1` 是对应的那次死亡，两个数对得上。
轮次从被打断的地方一路跑到 it24，campaign 没有因为 guest 死掉而中断。
`coverage_dumps=62/63` 里少的那个是死掉的那一轮——它没有 blob 可读，这也是对的。

`seed_deaths` 和 `baseline_deaths` 是**被某一轮观察到**的分段计数；`deaths` 是
总数，多出来的那部分（这里是 1）是在两轮之间观察到的死亡——没有任何一轮看到
它，只有恢复点看到。

### 内存

一个 1 GB guest 约占 300 MB RSS。3.7 GB 的机器大概能带四到五个快照 guest；
三个并发的 1 GB guest 实测把机器压进了内存紧张的状态。

因为一个快照钉住一个文件系统，池是**按文件系统 fixture** 分配的，不是按程序。
轮换 fixture 的 campaign 每个 fixture 留一个常驻 guest，拿不到 guest 的
fixture 退回冷启动。

### 隔离性检查

`tools/snapshot_isolation.py` 直接检查上面的性质。它启动一次 guest，快照，
恢复 N 次，断言每一轮看到的都是干净的文件系统和干净的内存：

```sh
python3 tools/snapshot_isolation.py
```

它自己驱动 QEMU 的 `savevm`/`loadvm`，所以测的是**机制**本身，不是引擎对
它的使用。它跑的 workload（`tools/mkisolation.py`）是一个程序：先探内存里
上一轮留下的标记，再探文件系统里上一轮留下的目录，然后把两处痕迹都留下给
下一轮去找。

断言看的是返回值，不是标记个数：`mkdirat r=0` 说明目录不在，`mkdirat r=-17`
（EEXIST）说明文件系统没有回滚，`openat r=-2`（ENOENT）说明内存没有回滚。

### 与引擎的兼容性

引擎自己的 workload 格式（`AFS1`）在只读 workload 槽里原样可用。四个引擎
生成的 workload 在一次启动里跑完，每个都产出自己的结果：

```
[SX 0] renameat r=-2 e=2
```

## 这个模式不做的事

* **它没有省掉收尾的耗时。** 程序后的收尾是 0.4–13.9 s（取决于机器上的并发
  负载），快照并不会缩短它。
* **它没有白送每个程序的覆盖率。** 内核的覆盖率计数器在恢复的内存里，所以
  某一轮的覆盖率 blob 反映的就是那一轮；把它取出来需要一次活的 monitor 读回。
* **它没有让崩溃可以就地复现。** 崩溃复现仍然是单程序的：崩溃的程序从快照
  重跑，而不是在恢复出来的批量里重跑。
