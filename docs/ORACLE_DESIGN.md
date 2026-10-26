# Oracle 架构设计：Rust 内核该用什么判据

本文回答一个问题：**测一个用 Rust 写的内核（Asterinas），和测 C 内核
（Hydra 测 Linux）相比，判定层（Oracle）应该怎么变。**

结论先行：Rust 把"静默的内存损坏"换成了"响亮的 abort"，把 bug 分布从
内存安全类整体搬向 panic 类和逻辑类。C 内核模糊测试的主力判据——
sanitizer 报告（KASAN/KCSAN 那一族）——在 safe Rust 上基本失业；而
Rust 语言原生提供的 **panic 可恢复性（`catch_unwind`）** 是 C 内核不具
备的能力，围绕它可以建一个 C 内核根本无法拥有的判据。本文第三节是
主打提案，其余是配套。

技术脉络与运行数据见 `DESIGN_AND_ROADMAP.md`；本文只管判定层。

## 一、现状架构

```mermaid
flowchart TB
    subgraph ENGINE["asterafl 引擎 (Rust, LibAFL 0.13)"]
        SEED[("Hydra 式<br/>路径感知种子")] --> POOL[("语料池<br/>按新边留取")]
        POOL -->|"父本选择（随机）"| MUT["变异器 mutator.rs<br/>程序: 换参/换路径/splice/增删 op<br/>镜像: ext2 字节变异"]
        MUT --> RECON["确定性对账<br/>O_CREAT/O_EXCL 按路径存在性<br/>每个 open 强制 O_NONBLOCK"]
        RECON --> WL["ops.img 负载<br/>≥4 KiB 扇区对齐"]
        MUT -.->|"img=N"| DISK["disk.img 镜像维度"]
    end

    subgraph GUEST["QEMU KVM 全量启动 ~8 s"]
        WL -->|"virtio-blk"| BOOT["Asterinas 内核<br/>[SXBOOT] 后执行 /bin/sysexec"]
        DISK --> BOOT
        BOOT --> CONSOLE["console: [SX n] name r= e=<br/>逐调用返回值"]
        BOOT -.->|"guest minicov + monitor memsave"| COV["profraw blob<br/>llvm-profdata → features"]
    end

    subgraph ORACLE["asterfuzz 判定 (Python)"]
        CONSOLE --> L1
        MODEL["model.py 符号重放<br/>逐 op 预期 errno"] --> L2
        REMT["重挂载后镜像"] --> L3
        subgraph L1["L1 生存性"]
            l1a["panic / 异常退出"]
            l1b["超时挂起"]
        end
        subgraph L2["L2 差分"]
            l2a["guest errno ≠ 模型预期"]
        end
        subgraph L3["L3 完整性"]
            l3a["重挂载目录树 ≠ 模型树"]
            l3b["文件内容 md5 ≠ 期望"]
            l3c["非 root 属主文件变了而无特权写入"]
            l3d["越权读：数据在非特权 euid 下被服务"]
        end
        subgraph L4["L4 泄漏"]
            l4a["超级块计数 ≠ 位图真值"]
        end
        subgraph L5["L5 掉电一致性"]
            l5a["cut 镜像不落在四 case 合法集合"]
        end
    end

    COV -->|"新 feature &gt; 0 才留取（确定性）"| POOL
    L1 & L2 & L3 & L4 & L5 --> FINDINGS[("findings.json<br/>dedup 去重")]
```

随机与确定的分工：

| 环节 | 性质 |
|---|---|
| 父本选择 / 变异算子 / 变异步数 / splice 供体 | 随机（`-seed` 固定，可复现） |
| 路径名来源 | **确定**——路径池读镜像真实内容（照 Hydra） |
| `O_CREAT`/`O_EXCL`/`O_NONBLOCK` 对账 | **确定** |
| 语料留取（`+feat &gt; 0` 或新 finding） | **确定** |
| L2 预期 / L3 比对 / L4 计数 / L5 分类 | **确定**（`model.py` 逐 op 重放 + 纯函数分类器） |

注意 `ops.img` 补齐到 4 KiB 与 `[SXBOOT]` 前 panic 记为启动失败这两处，
是流程正确性的前提而不是优化——历史上它们分别造成过第一次全量尝试的连环中止和
0 边假成功稀释语料。

## 二、Rust 相对 C，bug 分布怎么偏移

至今的全部内核发现：4 个 `parse_gpt` panic、`fallocate` 的 errno
映射错、`fallocate` 假成功并撑大文件（实测 100→4101，Linux 同镜像 `ENOTSUP`）、xattr 顺序 bug、
`removexattr` ACL——**零内存安全类**。全是 panic / 逻辑 / 错误翻译。
这个样本量小，但方向与语言机制的预测完全一致。

| bug 类 | C 内核 | Rust 内核 | Oracle 含义 |
|---|---|---|---|
| UAF / 越界 / 野指针 | 主粮，KASAN 抓 | safe 代码基本消失 | **sanitizer 型判据失业** |
| 逻辑 / 规范分歧 | 有 | **一样多，占比上升** | L2 升为主力 |
| errno 翻译 | 直接传 | 内部错误枚举→errno 翻译表 | 翻译表是虫窝 |
| 失败原子性 | 有 | 有（RAII 不跨系统调用回滚） | L3 需强化 |
| panic 及其善后 | oops=杀任务，无真恢复 | **语言级 unwind，按线程可恢复** | **本文主打** |
| 资源泄漏 | 有 | **还在**（`mem::forget` 是 safe 的） | 需新判据 |
| 死锁 | 有 | **还在**（数据竞争消失，死锁不消失） | 挂起分诊 |
| 算术溢出 / `as` 截断 | 静默 | **默认静默**（release 无 overflow-checks） | 需定向手段 |

源码实测（`grep -rE`，2026-10）：panic 位点密度极高——`ostd` 599 个
`.unwrap()` + 1131 个 assert；**virtio 驱动 261 个 unwrap，而我们恰好用
virtio-blk 设备**；`block` 组件 13 个 unwrap，已被打掉 4 个 panic（约
15%）。全仓 `unsafe` 1353 处，无任何 sanitizer 等价物覆盖。

## 三、主打提案：panic 语义善后（oops 模式）

### 3.1 源码事实

Asterinas 的 panic 语义不是一个开关，是一套造好了但没接线的机器：

- `kernel/core/src/thread/task.rs:130`——**用户任务的整个入口被
  `oops::catch_panics_as_oops(user_task_func)` 包住**。系统调用路径上的
  一切 panic 都在捕获范围内。
- `kernel/core/src/thread/oops.rs:25`——`PANIC_ON_OOPS` 硬编码为
  `true`，且全仓没有任何写点、没有命令行解析（源码 TODO 自认应接
  cmdline）。所以现状是：**任何 panic 仍然走 `Uncaught panic` →
  `panic::abort()` 整机死**。
- 若把它关掉：panic 会 `begin_panic(Box::new(OopsInfo{..}))`，被任务入口
  的 `catch_unwind` 按线程捕获，打印 `Oops! {message}`，oops 计数 +1，
  线程结束，**内核继续运行**；累计 10000 次（`MAX_OOPS_COUNT`，对齐
  Linux 默认值）才 abort。
- 语义已知不完整（作者自留 TODO）：oops 只结束线程、**不杀整个进程**。

### 3.2 为什么这是 Rust 独有的判据

`catch_unwind` + panic payload 下溯是 Rust 语言原生能力。C 内核想做按
任务恢复只有 `setjmp/longjmp`（内核里被禁用）；Linux 的 oops 实际是
"标记上下文脏然后杀死任务"，不是真 unwind。所以"**panic 是可控控制
流**"是一个只有 Rust 内核才尝试兑现的承诺——**测这个承诺兑现得好不好，
就是 Hydra 在 Linux 上没有对应物的那个 Oracle**。

### 3.3 核心思想：把 panic 从终点变成实验点

现状：panic → 整机死 → 每个 panic 花掉一次 ~22 s 启动，且只知道"这里
有 bug"，panic 之后的世界完全不可见。

oops 模式：panic → 线程死、内核活 → **同一个 boot 里连续捕获多个
panic，并且能观察每个 panic 留下了什么**。

### 3.4 五个判据

| # | 判据 | 做法 | 复用 |
|---|---|---|---|
| J1 幸存性 | oops 后内核还健全吗 | oops 后跑预置探针序列（stat/读写/列目录），探针挂/再 panic/超时即 finding | L1 |
| J2 盘上善后 | oops 后磁盘还完整吗 | 风暴跑完取镜像，ext2fmt 解析 + host 侧 `fsck -n`；结构坏即 finding。unwind 释放 RAII 锁但**不回滚半写的脏缓冲** | L3 |
| J3 泄漏善后 | oops 后资源对得上吗 | oops 前后 fd/inode/内存计数对比；手动 refcount 与手动锁是 RAII 的盲区 | 资源普查 |
| J4 吞吐经济性 | 一次启动收一串 panic | 上限 10000：L1 从"22 s 一个 panic"变成"一次启动一串"；`Oops! ...` 行按 location 去重成独立事件流 | 引擎日志解析 |
| J5 双模对照 | 同语料两种模式分歧 | mode A（默认整机死）拿位置和栈；mode B（oops 开）看善后。A 有 B 吞、或 B 出次生灾害，都是 finding | 全部 |

### 3.5 落地路径与已知未知

1. **一行内核补丁**：`oops.rs:25` 的 `AtomicBool::new(true)` → `false`
   （更优：接 cmdline，即内核作者自己的 TODO）。服务器上有完整源码与
   构建链，改后重编并回归启动。
2. **guest 端适配（最大未知点，第一步先实验）**：`sysexec` 目前单线程
   顺序执行。oops 会 unwind 穿过 syscall 边界直接回到任务闭包——用户态
   **不会拿到正常返回值**，该线程直接没了，console 停在中途。因此探针
   序列需要逐 op 派生子进程（fork 每段），或验证 oops 后进程的实际可见
   行为再定 harness 结构。**先翻开关跑一次看 console 长什么样，再设计
   harness，不倒过来。**
3. **overflow-checks 构建**：fuzz 构建开 `overflow-checks = true` +
   `debug_assertions`，把静默算术回绕也变成可捕获的 oops——配合 oops
   模式，不需要整机死就能记录这一类。这是 Rust 独有的便宜开关（C 的
   对应物 UBSan 要插桩）。
4. **engine 侧**：解析 `Oops! {msg} at {file}:{line}` 为独立事件流，
   按 location 去重；J5 的双模对照需要两次 boot，只对命中过 panic 的
   语料条目做定向重放，控制成本。

## 四、配套提案

| 序 | 提案 | 一句话 | Rust 特有？ |
|---|---|---|---|
| C1 | 失败原子性 | 返回错误的调用不得留痕；L3 加 per-op 检查点（已捡到 `fallocate` 假成功 + 100→4101 实例；两条旧 L3 记录重验后撤回） | 否，通用 |
| C2 | errno 映射矩阵 | 每个 syscall × 每种失败前置条件逐格注入对照 Linux；先例 `oracle/_fallocate_check.py` 128 格 | 否，通用 |
| C3 | panic 位点清单 | grep 全部 unwrap/assert 位点进插件 ranges，"高风险位点触达数"当第二覆盖率（`block` 已打掉 4/26） | 是 |
| C4 | 资源普查 | `[FDONE]` 时 dump 计数对比模型，抓泄漏 | 否，通用 |
| C5 | 挂起分诊 | 超时 dump 等待原因，分死锁与 POSIX 阻塞（FIFO 假挂起 5 次×150 s 的教训）；`-smp 1` 下死锁类不可达 | 否，通用 |

C3 与主打提案直接互补：清单负责把变异**导向**高风险位点，oops 模式负责被触发了
**继续排下一颗**。

## 五、实施顺序

| 序 | 项 | 碰内核 | 碰引擎 | 复用现有 |
|---|---|---|---|---|
| 0 | oops 开关实验（翻开关跑一次看 console） | 一行 | 否 | 全部 |
| 1 | 三.5 主打 Oracle（J1/J2/J4 先行） | 一行+重编 | 是（事件流） | L1/L3 |
| 2 | C2 errno 矩阵 | 否 | 否 | 生成器+模型 |
| 3 | C1 失败原子性 | 否 | 是（快照点） | L3 全套 |
| 4 | C3 panic 清单 | 否 | 是（计数） | ranges/插件 |
| 5 | overflow-checks 构建 | 是（重编） | 否 | 全部 |
| 6 | C5 挂起分诊 / C4 资源普查 | 是 | 是 | 挂起路径/[FDONE] |

第 0 步是半天级实验，其结果决定主打 Oracle 的 harness 形态；它不改任何
现有行为（改回来的代价为零）。

## 六、与运行数据的互相印证

- 判定层已在产出的：L1 panic（`parse_gpt` ×4）、L2 errno（`fallocate`）、
  L3 完整性（`fallocate` 假成功 + 文件 100→4101，与 L2 互相印证）——三层各有着实产出，无一来自内存安全。
- 判定层已排除的：FIFO 假挂起（L1 分诊缺失的代价）、降权后凭据复检
  造成的 99 个假 L2 发现（`oracle/_fallocate_check.py` 固化）。
- 尚未打开的类：panic 善后（开关焊死）、死锁（`-smp 1`）、泄漏（无
  普查）、溢出（无 overflow-checks）、unsafe 前沿（无 sanitizer 等价物）。

一句话：**Rust 没有让内核更少 bug，它把 bug 搬了家——Oracle 要跟着搬家；
而搬家后唯一一块 C 内核给不了的新地皮，是"panic 之后还活着"这件事本身。**
