# 星绽OS文件系统模糊测试方案

## 面向 Rust 内核的文件系统模糊测试：asterfuzz

## 一、背景：文件系统模糊测试

### 1.1 为什么文件系统值得专门的 fuzzer

文件系统是内核里状态最复杂、输入面最宽的子系统：

- **输入是二维的**。一维是系统调用序列；另一维是文件系统镜像。
- **状态是持久的**。一个 bug 的后果不止于崩溃，还包括数据丢失、
  权限逃逸、断电后无法恢复——这些"不崩溃的错误"恰恰最难被发现。
- **历史漏洞密度高**。Linux 文件系统栈常年是 CVE 重灾区，syzkaller
  的存量报告里文件系统相关占比长期名列前茅。

### 1.2 判据（Oracle）的演化

fuzzer 的核心不只是"造输入"，更是"判断这次执行算不算 bug"。判据
经历了三代：

1. **崩溃判据**（最早期）：进程/内核崩了才算。漏掉一切"安静的错误"。
2. **sanitizer 判据**（syzkaller 时代）：KASAN/KCSAN 等插桩在崩溃发生
   之前捕获内存破坏。对 C 内核是主力，但仍然只能看见内存安全类。
3. **语义判据**：不崩溃的 bug 也是 bug——把执行结果与
   一个"应当如何"的参照做比对。这是唯一能抓到"错误码不对、状态被
   错误修改、一致性被破坏"这类问题的路线，也是我方案的地基。

### 1.3 两篇参考论文

**Janus（IEEE S&P 2019，"Fuzzing File Systems via Two-Dimensional
Input Space Exploration"，Xu/Moon/Kashyap/Tseng/Kim）**——第一个
同时探索二维输入空间的反馈驱动 fuzzer：用文件系统感知的变异器改写
**镜像元数据**（构造"合法但罕见"的盘上结构），同时用覆盖反馈变异
**系统调用序列**。在 8 个 Linux 文件系统上找到约 100 个崩溃、32 个
CVE。工程上它跑在 LKL（Linux Kernel Library，进程内 LibOS）之上，
因此获得 AFL 级的 fork 吞吐；判据是崩溃 + 编译器插桩。

**Hydra（SOSP 2019，"Finding Semantic Bugs in File Systems with an
Extensible Fuzzing Framework"，Kim/Xu/Kashyap/Yoon/Xu/Kim；ACM TOS
扩展版）**——把"找什么"与"怎么造输入"解耦：框架提供镜像变异器与
系统调用变异器的联合调度，bug 判定交给**可插拔的 checker**。随论文
发布的 SymC3 崩溃一致性 checker 在 ext4/btrfs/F2FS 及两个形式化验证
文件系统上找出 11 个新的一致性 bug。它同样基于 LKL。对我的直接
启发还有一处：**它的种子程序从镜像内容里推导**（把盘上真实路径喂给
系统调用生成），我照此改造了生成器。

### 1.4 迁移到星绽要做哪些工程

这两套工具都不能拿来就用——它们与 Linux 测试基建深度绑定（LKL 端口、
gcc 插桩、ext4/btrfs 解析库、Ubuntu 18.04 环境）。星绽是一个 **Rust
实现、面向 QEMU、无 LKL 形态**的内核，迁移等于把"输入构造、执行、
覆盖反馈、判定"四层全部重做。

---

## 二、目前实现的demo

### 2.1 迁移的核心理由：Rust 改变了 bug 的分布

这是整个方案的支点。Rust 的所有权系统在编译期消灭了 safe 代码里的
UAF/越界/野指针——syzkaller 赖以为生的 **KASAN 类判据在星绽上基本
失效**。但 bug 总量并不因此变少：

| bug 类 | C 内核 | Rust 内核 | 对策 |
|---|---|---|---|
| 内存破坏 | 主要 | safe 代码基本消失 | 判据重心转移 |
| panic 类（unwrap/断言/下标） | 少（NULL 检查习惯） | **多**——panic 就是 Rust 的 NULL deref | L1 强化 + panic 位点定位 |
| errno 翻译 | 直接传 | 内部错误枚举→errno 翻译表，**新虫窝** | 模型差分 L2 |
| 失败原子性 | 有 | 有（RAII 不跨系统调用回滚） | L3 强化 |
| panic 可恢复性 | 不存在此概念 | **语言级 unwind，按线程可捕获** | 独有 Oracle 机会 |

至今的全部内核发现里零个内存安全类，全是 panic（`parse_gpt` ×4）、errno 翻译错
（`fallocate`）、权限校验缺失（非特权 `chown` 改属主）、纯逻辑
（xattr 顺序、`removexattr` ACL）。测 C 内核的工具抓不到这些类，
测 Rust 内核必须换判据——这正是迁移的价值，也是我重造判定层的
依据。

而且这个目标**在持续变化**。对星绽上游仓库全量 4589 个提交（2022-05 至
2026-09，合并 2026-07 目录重组前后的路径）的统计：**FS/VFS/syscall
层合计 972 个提交、占全部的 21.2%**——每 5 个提交就有 1 个在改文件
系统；2025-11 以来月均 40–73 个提交，正处于密集开发期；errno 返回
相关代码被 **100 个提交**修改过。fuzzer 面对的不是一个静态内核，
而是一个持续变化的语义接口面——这也是第四章 CI/CD 分层设计的现实依据。

### 2.2 demo实现细节

**执行层**
1. **QEMU TCG 边覆盖插件（自研 C 插件）**。星绽没有 kcov，也无法像
   Janus 那样用 gcc 插桩；我在 TCG 翻译层做边计数，对内核零侵入，支持按地址 ranges 过滤。覆盖图
   512 KiB，经共享内存回传引擎。
2. **LibAFL 0.13 引擎（Rust）**：语料池、`MaxMapFeedback` 新边留取、双维变异调度。
3. **全量启动执行器**：每次执行一个完整 QEMU 启动（q35 + OVMF +
   双 virtio-blk：被测盘与负载盘分离），`isa-debug-exit` 拿结构化退出
   码，串口 console 落盘逐调用返回值。

**输入构造层**
4. **系统调用变异算子生成**（Python 生成 + Rust 变异），40 余个
   文件系统相关系统调用，参数带类型门（flags 的合法位域、互斥关系）。
5. **路径感知的测试用例构造**：生成器的路径变量不再随机字节，而是**从种子
   镜像解析真实路径进路径池**——随机 open 从"必然 ENOENT"变成"必然
   命中真实对象"。
6. **语义对账层**：`O_CREAT`/`O_EXCL` 按路径存在性对账（存在删
   `O_EXCL`、不存在补 `O_CREAT`）；每个 open 强制 `O_NONBLOCK`——
   后者是一次假阳性治理的产物：镜像自带 FIFO，阻塞打开吃掉 150 s/次
   并被记成"内核挂起"——修复前的诊断轮里有 5 次假挂起，最终完整运行为 0。
7. **种子镜像工程 `mkseed2`**：8 MB ext2，8 个块组、权限阶梯（0000
   到 0755 + setuid/setgid）、sticky 目录、root-only 子树、5 名硬链
   组、真实 xattr、FIFO、socket、7 类符号链接。**同一程序对常规12 inode 镜像 1755 边、对本镜像 2152 边（+22.7%）**。


**判定层（Oracle）**
8. **符号模型 `model.py`**：40+ 系统调用的可执行 POSIX/ext2 语义模型，
   逐 op 预测 errno，维护描述符表/凭据/树状态。
9. **三层判定**：L1 生存性（panic/挂起，按位置去重）、L2 差分
    （guest errno ≠ 模型预期）、L3 完整性（重挂载后目录树比对模型树）。
10. **质量验证管线**：冻结语料 A/B 重放，确保可复现性。



---

## 三、能测出什么 bug

### 3.1 已确认的内核 bug（7 个问题域、11 条签名，全部带复现与 Linux 对照）

| 类别 | bug | 判定层 | 产出 |
|---|---|---|---|
| 块层输入校验 | `parse_gpt` 对 4 种畸形 GPT 头全部 panic（除零 ×2、`InvalidArgs` unwrap ×2），Linux 对同镜像报"failed to read partition table" | L1 | issue 文档 |
| errno 翻译 / 能力虚报 | `fallocate` mode 0 返回**成功却没有真正预分配**（Linux 答 `ENOTSUP` 95）；反向的 mode 3 `PUNCH_HOLE｜KEEP_SIZE` 被拒（Linux 成功）。同一规则的两面 | L2+L3 | issue 文档 |
| 语义顺序 | xattr 名字校验先于路径解析（顺序反了）+ 补丁 | L2/L3 | issue 文档 + **补丁** |
| POSIX ACL | `removexattr` 对 ACL 名字报错，Linux 答成功 | L2 | issue 文档 |
| 权限校验缺失 | setattr 家族缺属主门：非特权用户 `chown` 改属主、`fchmodat` 改他人文件模式、`utimensat` 伪造他人文件时间戳，全部返回成功（Linux 各答 `EPERM`/`EPERM`/`EACCES`） | L2 | chown 有 issue 文档，其余 canary 钉住 |
| 权限 errno 错误 | root 属主 sticky 目录里的 `unlink`/`rmdir`，guest 拒绝但答 `EACCES`，Linux 答 `EPERM` | L2 | canary 钉住 |
| 挂载健壮性 | ext2 根 inode 被删（`links_count=0`）时挂载路径 panic（VFS 适配层 `unwrap()`，上游 #3866），Linux 报可恢复错误 | L1 | canary 钉住（一维镜像变异一步可达） |

后四条签名不是战役自己撞到的，而是把人工审计点名的"面内可达"缺口编码
成 canary 用例、由模型按 Linux 语义做预测、再由 guest 实测裁决的验证
轮产物：四条复现，一条证伪——审计认为 sticky 位完全没查、任意用户可删
root 的文件，实测 guest 拒绝了这两个操作，只是 errno 错了。`utimensat`
的对照还纠了我们自己一次：`times=NULL` 时 Linux 走写权限路径答
`EACCES` 而非 `EPERM`，模型的属主检查对这个形态也是错的，已记入修正。
完整口径见 `docs/FINDINGS_LEDGER.md`（可复现 / 只是声称 / 已撤回，三者
分开）。


### 3.2 覆盖率与质量数字

- **边覆盖**：完整 400 轮运行：33 语料、edge-coverage 3538、0 挂起、0 启动失败。
- **错误路径深度**：guest errno 分布里"直接成功"的占比从随机路径
  语料的 60.0% 降到路径感知语料的 **32.8%**（调用样本同量级：10653 对
  10423）——
  意味着三分之二的调用落在需要精确建模的错误路径上，这正是语义判据
  的工作区。
- **信噪比**：一次模型修正消除 99 个假发现；fallocate 的 128 格
  Linux 实测矩阵全绿作为回归（已随修正后的模型部署到运行环境）。
  **判定层的输出是可解释、可复现的**（冻结语料重放，同输入同判决）。
- **组件穿透力**：仅 `block` 组件 26 个 panic 位点已命中 4 个，ext2 挂载路径另有 1 个（上游 #3866）。


---

## 四、与 CI/CD 的融合

### 4.1 fuzzing 是持续资产，不是每次提交的门禁

全量 fuzzing 一次数小时，放在每次 commit 的路径上既不可行也无意义。
我的答案是**分层金字塔**——把"快速可判定的信号"放在 PR 路径上，把昂贵的随机探索放到后台周期，并用两个机制把后者的产出变成前者可用的确定性信号。

```mermaid
flowchart TB
    subgraph PR["L0 · 每次 PR（分钟级）"]
        a1["Oracle 自回归<br/>纯 Python，秒级<br/>（实测矩阵 / 模型 A/B）"]
        a2["启动冒烟<br/>1-2 个固定程序<br/>1 次 QEMU 启动"]
    end
    subgraph MERGE["L1 · 每次 merge（~20 分钟）"]
        b1["差分金丝雀<br/>固定基准语料 ~50 程序重放<br/>对照已知分歧清单"]
    end
    subgraph NIGHT["L2 · 每夜（小时级）"]
        c1["增量 fuzzing<br/>语料库继承 + 版本化<br/>（不从头开始）"]
    end
    subgraph WEEK["L3 · 每周 / 发布前"]
        d1["全量运行<br/>新种子镜像 + 双模对照"]
    end
    PR --> MERGE --> NIGHT --> WEEK
    NIGHT -.->|"新发现归约后<br/>写入已知分歧清单"| MERGE
    WEEK -.->|"新语料晋升<br/>进基准集"| MERGE
```

### 4.2 各层定义

**L0（每次 PR，≤5 分钟）**：不跑 fuzzer。跑 oracle 自身的回归测试
（实测矩阵、模型快照 A/B——纯 Python 秒级），外加一次启动冒烟
（固定程序、一次 QEMU 启动，验证"内核还能启动 + 判定链还活着"）。
失败 = 基础设施或启动损坏，立即红。

**L1（每次 merge，~20 分钟）**：**差分金丝雀**——从语料库里精选约
50 个程序组成固定基准集，确定性重放（同输入必同输出），把结果对照
**已知分歧清单**：清单内的分歧 = 已知问题（不阻塞，可标记），清单外
的新分歧 = 阻塞。这一层是整个方案的关键：它把 fuzzing 的随机产出
**沉淀成确定性的语义 canary**——内核改动一旦引入新的行为变化
（哪怕不崩溃），merge 阶段就暴露，代价只有 50 次启动 ≈ 18 分钟。

**L2（每夜，小时级）**：增量 fuzzing。LibAFL 语料目录持久化并与内核
commit 绑定——**运行是"继续"而不是"重来"**，每晚的探索在数周尺度上
复利积累。夜间任务发现的新 divergence 自动进入归约队列。

**L3（每周 / 发布前）**：全量运行（换新种子镜像、双模对照、更长轮数），
并做一次"语料晋升"——把夜间新发现的高价值程序补进 L1 基准集。

### 4.3 如何更精准地实现 CI/CD

1. **已知分歧清单（known-divergence registry）**：每个 finding 归约后
   入库（dedup key + 状态 + 指向 issue）。CI 比较的是集合差——这是
   fuzzing 结果能当门禁用的前提：**旧集已知、新集阻塞**。
2. **覆盖 diff 感知路由**：TCG 插件已支持按地址 ranges 过滤；
   建立二进制地址段 ↔ 源码映射后，夜间任务可对"本次改动触碰的子
   系统"定向加压，而不是均匀撒网。
3. **oops 模式提升收集吞吐**：星绽源码里每个用户任务都包在
   `catch_panics_as_oops` 里，但 `PANIC_ON_OOPS` 硬编码为 true（整机
   死）。关掉它（一行改动 + 重编）后 panic 变成按线程事件——**一次
   22 秒的启动可以连续捕获多个 panic**，还附带幸存性/盘上善后/泄漏
   三类新判据（`ORACLE_DESIGN.md` 第三节）。这是 L1/L2 吞吐的直接
   倍增器。
4. **快照恢复（路线图）**：QEMU savevm/restore 把 22 s/exec 的启动
   摊销到 ~2 s 级——L1 的基准集可以从 50 个程序扩到数百个，L2 每夜
   轮数提高一个数量级。这是对 Janus LKL 吞吐优势的正面回应。
5. **Agent 生成变异算子调度**：内核改动触发 agent（LLM）读 diff、
   产出"该上调哪些变异算子、打哪些参数域"的结构化调度建议（温度 0、
   JSON、人工可审、只进冷路径不进 fuzzing 热循环），夜间运行按菜单
   定向执行；"改动签名 → 调度 → 产出"的经验三元组逐场回流，沉淀成
   **知识库**。实测依据：星绽 errno 接口被 100 个提交修改过，而
   `fallocate` 上游修过一类 errno 之后我仍测出分歧——上游修的是
   一类，mode×fd 组合空间里的缝隙正是 agent 该把变异器对准的地方。

### 4.4 接入点

- **执行环境**：自托管 GitHub Actions runner，osdk 构建内核 + 引擎容器化。
- **失败归因**：panic 消息自带 `file:line`；引擎按位置去重并映射到
  源码，直接产出 issue 草稿——**issue 文档模板我已经在用**。
- **与星绽现有测试的关系**：不是替代而是补位——单元测试管函数级，
  asterfuzz管"系统调用序列 + 盘上状态"这个集成面，尤其是回归测试覆盖
  不到的语义角落。

---

## 五、后续计划

| 阶段 | 内容 | 交付物 |
|---|---|---|
| 短期 | 测试收尾（已完成：模型已部署、发现全部归约） | 归约报告 |
| 短期 | **CI L0/L1 落地**（oracle 回归 + 差分金丝雀 + 已知分歧清单） | 可运行的 workflow |
| 中期 | **oops 模式 Oracle**（翻开关实验 → 幸存性/善后判据 → harness 改造） | 新判据 + 发现 |
| 中期 | errno 映射矩阵、失败原子性（per-op L3）、panic 位点清单（第二覆盖率） | 判据套件 |
| 中期 | **快照恢复**（22 s → ~2 s）与多 VM 并行 | 吞吐提升 |
| 长期 | 结构化镜像变异（对标 Janus per-FS 解析）、`-smp 2` 打开死锁类、系统调用广度扩展 | 对标学术界 |

## 六、目标与验收指标

**工程指标**

| 指标 | 基线（当前） | 目标 |
|---|---|---|
| CI L0（每次 PR） | 无 | ≤5 分钟，oracle 回归 + 启动冒烟 |
| CI L1（每次 merge） | 无 | ≤20 分钟，差分金丝雀 + 清单门禁 |
| 已知分歧清单覆盖 | 历史 findings 5 域 | 历史与新增 100% 入库带状态 |
| 单次执行耗时 | 21.9 s（实测均值） | 快照恢复后 ≤3 s |
| 判定可复现性 | 100%（冻结重放验证） | 保持 |

**发现与覆盖指标**

| 指标 | 基线 | 目标 |
|---|---|---|
| 确认内核 bug | 11 条签名 / 7 问题域（5 issue + 1 补丁，其余 canary 钉住） | 持续产出，每条带复现、重验与 Linux 对照 |
| 边并集（400 轮） | 3538 | 随 syscall 扩展单调上升 |
| 错误路径占比（非成功调用） | 67.2% | 维持 ≥60% |
| panic 位点命中 | block 组件 4/26 | 全仓清单建立后按组件跟踪 |
| 假阳性 | 一次修正消除 99 个 | 每次模型修正必须附 A/B 量化 |


## 七、未来计划

实现一套在星绽上的模糊测试设施，以及可落地的 CI/CD 流程。


---

## 参考资料

- Janus：**Fuzzing File Systems via Two-Dimensional Input Space
  Exploration**，IEEE S&P 2019（Xu, Moon, Kashyap, Tseng, Kim）——
  [论文](https://taesoo.kim/pubs/2019/xu:janus.pdf) ·
  [代码](https://github.com/sslab-gatech/janus)
- Hydra：**Finding Semantic Bugs in File Systems with an Extensible
  Fuzzing Framework**，SOSP 2019 / ACM TOS 16(2) 扩展版（Kim, Xu,
  Kashyap, Yoon, Xu, Kim）——
  [论文](https://compsec.postech.ac.kr/assets/publications/kim:hydra-tos.pdf) ·
  [代码](https://github.com/sslab-gatech/hydra)
- syzkaller（内核模糊测试的工业基线，判据为崩溃 + sanitizer 报告）——
  <https://github.com/google/syzkaller>
- SyzAgent：**Towards Large Language Model Guided Kernel Direct
  Fuzzing**，2025——
  [论文](https://link.springer.com/chapter/10.1007/978-3-031-90900-9_2)
- SyzHarness：**Patch-Based Kernel Bug Reproduction with LLM**，
  arXiv 2025——[论文](https://arxiv.org/html/2609.23889v1)
- KnitFuzz：**LLM-guided Kernel Fuzzing via Context-Sensitive
  Analysis**，ACM 2025——
  [论文](https://dl.acm.org/doi/pdf/10.1145/3800506.3803511)
- 本仓库：`DESIGN_AND_ROADMAP.md`（技术脉络与运行数据）、
  `ORACLE_DESIGN.md`（Rust 特化 Oracle 设计）、`CI_ROADMAP.md`
  （CI 落地施工图与 agent 调度设计）、`README.zh-CN.md`
  （复现步骤）、`FINDINGS_LEDGER.md`（发现总账：可复现 / 只是声称 /
  已撤回，三者分开）、`docs/github_issue_*.md`（5 份内核 bug 报告与补丁）
