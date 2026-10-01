# Oracle 架构设计：Rust 内核该用什么判据

本文回答一个问题：**测一个用 Rust 写的内核（Asterinas），和测 C 内核
（Hydra 测 Linux）相比，判定层（Oracle）应该怎么变。**

结论先行：Rust 把"静默的内存损坏"换成了"响亮的 abort"，把 bug 分布从
内存安全类整体搬向逻辑类和错误翻译类。因此 C 内核模糊测试的主力
Oracle——sanitizer 报告（KASAN/KCSAN 那一族）——在 safe Rust 上基本失业，
而 **panic 枚举、失败原子性、errno 映射、资源普查** 这四类判据的价值
相应上升。下面先给现状架构，再给分布分析，最后是五个具体 Oracle
提案和实施顺序。

技术脉络与战役数据见 `DESIGN_AND_ROADMAP.md`；本文只管判定层。

## 一、现状架构

```mermaid
flowchart TB
    subgraph ENGINE["asterafl 引擎 (Rust, LibAFL 0.13)"]
        SEED[("seeds_v4<br/>Hydra 式路径感知种子")] --> POOL[("语料池<br/>按新边留取")]
        POOL -->|"父本选择（随机）"| MUT["变异器 mutator.rs<br/>程序: 换参/换路径/splice/增删 op<br/>镜像: ext2 字节变异"]
        MUT --> RECON["确定性对账<br/>O_CREAT/O_EXCL 按路径存在性<br/>每个 open 强制 O_NONBLOCK"]
        RECON --> WL["ops.img 负载<br/>≥4 KiB 扇区对齐"]
        MUT -.->|"img=N"| DISK["disk.img 镜像维度"]
    end

    subgraph GUEST["QEMU TCG 全量启动 ~22 s"]
        WL -->|"virtio-blk"| BOOT["Asterinas 内核<br/>[SXBOOT] 后执行 /bin/sysexec"]
        DISK --> BOOT
        BOOT --> CONSOLE["console: [SX n] name r= e=<br/>逐调用返回值"]
        BOOT -.->|"TCG 插桩"| COV["cov_edge 插件<br/>512 KiB 边表"]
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
        end
    end

    COV -->|"新边 &gt; 0 才留取（确定性）"| POOL
    L1 & L2 & L3 --> FINDINGS[("findings.json<br/>dedup 去重")]
```

随机与确定的分工：

| 环节 | 性质 |
|---|---|
| 父本选择 / 变异算子 / 变异步数 / splice 供体 | 随机（`-seed` 固定，可复现） |
| 路径名来源 | **确定**——路径池读镜像真实内容（照 Hydra） |
| `O_CREAT`/`O_EXCL`/`O_NONBLOCK` 对账 | **确定** |
| 语料留取（`+edges > 0`） | **确定** |
| L2 预期 / L3 比对 | **确定**（`model.py` 逐 op 重放） |

注意 `ops.img` 补齐到 4 KiB 与 `[SXBOOT]` 前 panic 记为启动失败这两处，
是流程正确性的前提而不是优化——历史上它们分别造成过 v6 的连环中止和
0 边假成功稀释语料。

## 二、Rust 相对 C，bug 分布怎么偏移

v5+v8 至今的全部内核发现：4 个 `parse_gpt` panic、`fallocate` 的 errno
映射错、`fallocate` 失败不原子（size 100→16384）、xattr 顺序 bug、
`removexattr` ACL——**零内存安全类**。全是 panic / 逻辑 / 错误翻译。
这个样本量小，但方向与语言机制的预测完全一致。

| bug 类 | C 内核 | Rust 内核 | Oracle 含义 |
|---|---|---|---|
| UAF / 越界 / 野指针 | 主粮，KASAN 抓 | safe 代码基本消失 | **sanitizer 型判据失业** |
| 逻辑 / 规范分歧 | 有 | **一样多，占比上升** | L2 升为主力 |
| errno 翻译 | 直接传 | 内部错误枚举→errno 翻译表 | 翻译表是虫窝 |
| 失败原子性 | 有 | 有（RAII 不跨系统调用回滚） | L3 需强化 |
| 死锁 | 有 | **还在**（数据竞争消失，死锁不消失） | 挂起分诊 |
| 资源泄漏 | 有 | **还在**（`mem::forget` 是 safe 的） | 需新判据 |
| 算术溢出 / `as` 截断 | 静默 | **默认静默**（release 无 overflow-checks） | 需定向手段 |

源码实测（`grep -rE`，2026-10）：panic 位点密度极高——`ostd` 599 个
`.unwrap()` + 1131 个 assert；**virtio 驱动 261 个 unwrap，而我们恰好用
virtio-blk 设备**；`block` 组件 13 个 unwrap，已被打掉 4 个 panic（约
15%）。全仓 `unsafe` 1353 处。

**关键换形：Rust 内核里，panic 就是 C 内核的 NULL deref**——可枚举、
可瞄准、可当覆盖目标。而 `unsafe` 前沿（ostd / 页表 / virtio）没有任何
等价 sanitizer，是当前唯一的真盲区，只能靠 L2/L3 从行为面兜。

## 三、五个 Oracle 提案（按性价比排序）

### ① 失败原子性 —— 强化版 L3

**判据：凡是返回错误的系统调用，不得留下任何持久痕迹。**

现在 L3 只比对最终目录树；改为模型在每个"预期失败"的 op 之后落一个
中间状态，逐点校验。已白捡一个实例：`integrity:…` 的
`size /many/m8: 100 != 16384`——调用报错却把文件撑大。这个 Oracle 把
它从运气变成一类系统性检查。

- 依赖：不改内核；引擎在预期失败 op 后取一次镜像快照（现在只在
  `[FDONE]` 后取）。
- 成本：引擎侧加快照点；模型已有逐 op 预测。
- 预期：直接命中"报错但改了状态"整类（多步系统调用半途失败不回滚）。

### ② errno 映射矩阵 —— 确定性 L2

**判据：每个 syscall × 每种失败前置条件，与 Linux 逐条对照。**

现在 L2 的覆盖是随机撞的。改为枚举注入：只读 fd、不存在路径、坏
flags、跨界 offset、已存在目标……各造一条。Rust 内核的 errno 来自
内部错误枚举的翻译表，表就是用来系统对账的。`fallocate` 那个
EINVAL-vs-EOPNOTSUPP 若有此矩阵，第一轮即跳出。

- 依赖：纯 Python 侧，一个"带目的的生成模式"，不动引擎不动内核。
- 成本：每 syscall 一张注入清单；对照值来自本仓库已有的实测方法
  （见 `oracle/_fallocate_check.py` 的做法：先测对照内核，再抄进检查）。
- 预期：把 L2 从"随机覆盖错误空间"变成"穷举错误空间"。

### ③ Panic 位点清单 —— 第二覆盖率

**判据：已触达多少个 `unwrap/expect/assert/slice-index` 位点。**

把位点清单（`grep -rE` 即得）写进 coverage 插件的 ranges 文件，
"panic 位点触达数"与边数并列为语料留取指标，变异器据此瞄准。

- 依赖：一个 grep 脚本 + ranges 文件；引擎加一个计数。
- 成本：最低，半天级。
- 预期：把 L1 从"等 panic 自己发生"变成"瞄准 panic 必然发生的地方"。

### ④ 资源普查 —— L3 扩展

**判据：跑完一轮后 fd 数 / inode 数 / 分配器计数与模型预期一致。**

`[FDONE]` 时 guest 顺手 dump 计数即可。专抓泄漏——Rust 程序员最容易
误以为不存在的类（所有权 ≠ 不泄漏，`mem::forget` 是 safe 的， Rc 环
也 safe）。

- 依赖：改 guest 端 `sysexec`（加计数 dump），模型加预期。
- 成本：中等；收益长尾。

### ⑤ 挂起分诊 —— L1 强化

**判据：超时时 dump 等待原因，把死锁和 POSIX 阻塞分开。**

FIFO 假挂起吃掉 150 s × 5 次的教训就是没有这个判据的代价：v6b 的
全部"内核挂起"其实是 fuzzer 自己阻塞在镜像自带的 FIFO 上。有分诊，
这类误报当场排除，而真死锁（数据竞争消失后 Rust 剩下的主要并发 bug）
直接带现场。

- 依赖：内核配合输出等待点；引擎解析。
- 现有限制：我们 `-smp 1`，死锁类目前**不可达**——要 `-smp 2` 才打开。

### 附：白送的构建开关

fuzz 专用构建开 `overflow-checks = true` + `debug_assertions`——一行
Cargo 配置，把"算术回绕静默错"变成 panic，从不可见挪进 L1。这是
Rust 独有的便宜开关（C 的对应物 UBSan 要插桩）。代价：内核需重编并
回归启动验证。

## 四、实施顺序

| 序 | 项 | 碰内核 | 碰引擎 | 复用现有 |
|---|---|---|---|---|
| 1 | ② errno 矩阵 | 否 | 否 | 生成器 + 模型 |
| 2 | ① 失败原子性 | 否 | 是（快照点） | L3 全套 |
| 3 | ③ panic 清单 | 否 | 是（计数） | ranges/插件 |
| 4 | ⑤ 挂起分诊 | 是 | 是 | L1 挂起路径 |
| 5 | ④ 资源普查 | 是 | 是 | [FDONE] 通道 |
| 6 | overflow-checks 构建 | 是（重编） | 否 | 全部 |

①② 完全不碰内核且复用现有基建，先做；可以在冻结语料上先验证 ① 的
判定逻辑（对历史 run 离线重放），再上引擎。③ 便宜顺手。④⑤ 需要内核
或 guest 端配合，排在 v8 结束、模型修正部署之后。

## 五、与战役数据的互相印证

- 判定层已在产出的：L1 panic（`parse_gpt` ×4）、L2 errno（`fallocate`）、
  L3 完整性（`size 100 != 16384`）——三层各有着实产出，无一来自内存安全。
- 判定层已排除的：FIFO 假挂起（L1 分诊缺失的代价）、降权后凭据复检
  造成的 99 个假 L2 发现（`oracle/_fallocate_check.py` 固化）。
- 尚未打开的类：死锁（`-smp 1`）、泄漏（无普查）、溢出（无
  overflow-checks）、unsafe 前沿（无 sanitizer 等价物）。

一句话：**Rust 没有让内核更少 bug，它把 bug 搬了家——Oracle 也要跟着搬家。**
