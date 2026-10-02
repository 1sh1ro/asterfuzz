# CI/CD 落地方案：从零到分层金丝雀

本文回答一个问题：**把 asterfuzz 接进星绽的 CI/CD，具体怎么落地。**

诚实的现状声明：截至本文写作，仓库里 CI 相关的实现是**零**——没有
workflow 文件、没有测试目录、没有金丝雀脚本、没有分歧清单。已有的
是零件（引擎、插件、oracle、模型、两套检查脚本、一场跑完的战役），
以及一套设计（`PILOT_PROPOSAL.md` 第四节的四层金字塔）。本文把"零件
+ 设计"变成一张可以逐项打勾的施工图。每一项都给出：要新建的文件、
关键内容、验收标准、依赖。

## 一、现状盘点

**已实现（可直接复用）**

| 件 | 位置 | 状态 |
|---|---|---|
| 引擎（LibAFL，可重放） | `engine/` | 已发布二进制；语料条目落盘，天然可继承 |
| TCG 覆盖插件 | 服务器侧 `.so` | 稳定，一次安装 |
| oracle 判定链 | `oracle/oracle.py` | 冻结重放已验证确定（同输入同判决） |
| 模型回归检查 | `oracle/_fallocate_check.py` | 128 格 + held-fd 全绿，秒级 |
| 已知 bug 的最小复现 | GPT 构造脚本、mode-5 两 op 程序 | 手上现成，可直接变探针 |
| 战役语料 | 33 条 `.prog`（每条几 KB） | 小到可以直接进 git |
| findings 的 dedup key | `fallocate:95:22` 等 | 清单主键已存在 |

**未实现（本文要补的）**

| 件 | 说明 |
|---|---|
| `.github/workflows/*.yml` | 一行都没有 |
| 金丝雀重放器 | 没有 `tools/canary.py` |
| 已知分歧清单 | 没有 `known-divergences.json` |
| oracle 的 pytest 化 | 检查脚本存在但不在测试框架里 |
| 基准程序集 | 没有 `corpus/canary/` 固定集 |
| runner | 未注册 self-hosted runner |

**一个必须先堵的坑**：`tools/mkseed2.sh` 造的 8 MB 种子镜像如果含
时间戳或随机成分，金丝雀的重放就不确定性（模型从镜像起建，镜像变
则预期全变）。要么验证它确定性，要么把镜像作为缓存产物固定下来。
列为阶段 0 的第一项。

## 二、关键设计决策（先想清楚再动手）

**1. 金丝雀比什么——三个独立信号，不是一个。**

重放每个基准程序得到 findings 的 dedup key 集合，然后：

| 信号 | 判定 | 动作 |
|---|---|---|
| 清单**外**新 key | 新分歧 | **红，阻塞** |
| 清单**内** key | 已知分歧 | 绿（不阻塞），照常记录 |
| 清单内 key **消失** | 内核行为变了 | 黄，要求人工确认——可能是有意修复（清单条目"毕业"），也可能是意外回归 |

第三个信号和前两个同样重要：它让清单成为双向账本，内核开发者修掉
`fallocate` 之后，CI 不是永远绿着假睡，而是明确报告"这条毕业了，请
确认并更新清单"。

**2. case 怎么选——静态起步，按改动升级。**

CI 不跑 fuzzer，跑一个从 fuzzer 资产里提炼出的**精选 case 集**。
预算数学：一次 boot ≈ 22 s，PR 路径 20 分钟 → 上限 ~45 个 case，
实际选 35 个（约 13 分钟，留余量）。三个来源：

- **探针（~10 个）**：每个已知 bug 一个最小复现。parse_gpt 的畸形
  镜像构造、`fallocate` mode-5 两 op 程序都是现成的；预期结果
  （panic 位置 / errno 对）硬编码在探针旁的 `expected.json` 里，
  不依赖清单——探针兼任"判定链活着"的自检，必跑。
- **语料精选（~25 条）**：夜间 fuzzer 留下的语料按覆盖贡献排 top-K，
  静态选定进 git。管行为广度：内核改动若引起可观测语义变化，
  大概率被其中某条踩到。
- **判定对照清单**：每个 case 重放产出 findings 的 dedup key 集合，
  与 `known-divergences.json` 三向比较（见决策 1）。

**升级：按 PR 改动选 case（diff-aware 选择器）。** 离线构建
**程序 × 源文件覆盖矩阵**——内核带调试信息，addr→file 映射一次
建表；每个语料程序跑一次 TCG 插件（ranges 过滤基建已有）即得它的
覆盖文件集。PR 触发时：解析改动文件 → 子系统 → 从矩阵选覆盖命中
这些文件的 25 条 + 全部探针。同样的时间预算，case 集自动聚焦改动面。
这是 L1 的 v2，选择器替换即可，判定链不动。

**诚实的边界**：精选 case 集抓的是"已有覆盖面内的回归"，不是新
bug——发现新 bug 是夜间全量的职责。两层分工：CI 回归网（分钟级，
挡 PR），夜间 fuzzer（小时级，不挡 PR 但每天推进语料与清单）。
"每次 commit 全量 400 轮 ≈ 2.5 小时"被明确排除。

**3. 失败必须分色。**

boot 偶发失败（infrastructure）与语义回归（kernel）在报告里是两种红。
策略：启动失败重试一次；两次都失败 → `infra-failure`，不阻塞 PR 但
必须告警——它意味着判定链瞎了，比某个具体回归更紧急。

**4. 内核产物按 hash 缓存。**

runner 上内核 ISO + OVMF 是现成的；CI 层面以内核源码树 hash 为缓存
键，命中即跳过构建。没命中才跑 osdk 构建（十几分钟级，一天不会超过
一次）。fuzz 专用构建（`overflow-checks`）是后续独立分支的事，不进
这条路径。

**5. 语料库状态化。**

程序条目（几 KB）直接进 git；语料目录 = fuzzer 的 `-out` 输出，每夜
战役结束后由晋升脚本把新增高价值条目 commit 回来。fuzzer 因此"接着
昨晚继续"，而不是每天从零开始。

## 三、施工图（按阶段，每项可打勾）

### 阶段 0：仓库可测化（已完成 ✅）

- [x] `tools/mkseed2.sh` 确定性验证：**实测不确定，已修复**。逐字节
      对比两次构建把三个随机源全部揪出：①填充文件内容来自
      `/dev/urandom`（91 个块、8508 字节差异——注释里"Content is
      filler"正是它该被替换的理由）→ 改 `seq` 数字流；②`mke2fs` 的
      **`s_hash_seed`** 默认随机、且落在主 superblock 和全部 4 个组
      副本（16 字节 × 5 处）→ `-E hash_seed=` 钉死；③构建时间戳 →
      CI 侧用 `faketime` 包一层。修复后两次构建 md5 完全一致
      （`6f269e4e…`），且新种子模型解析 112 节点、真实 boot 通过。
      **验收**：达成（脚本已带三处修复注释）。
- [x] `tests/` 目录 + pytest 化：`tests/test_model_fallocate.py`
      （实测矩阵 128 组合参数化）+ `tests/test_model_semantics.py`
      （语义快照：降权后 held fd 不复检、字面量路径 EFAULT、close 后
      EBADF、AFS1 魔数）。**验收**：达成——`pytest -q` 133 用例全绿、
      0.12 s、无 QEMU 依赖。
- [x] `tools/smoke.sh` + `tools/mksmoke.py`：固定 2-op 程序一次 boot，
      断言退出码 33、`[SXBOOT]`、`[FDONE]`、无 panic；路径全部环境
      变量可覆盖，infra 缺失与 guest 失败退出码分色（2/1）。**验收**：
      达成——服务器实跑 `SMOKE OK`（~25 s）。

### 阶段 1：L0 进 PR 路径（半天）

- [ ] 注册 self-hosted runner（单并发，与夜间任务错峰）。
- [ ] `.github/workflows/l0.yml`：

```yaml
on: [pull_request]
jobs:
  oracle-regression:
    runs-on: [self-hosted]
    steps:
      - uses: actions/checkout@v4
      - run: pytest tests/ -q
  boot-smoke:
    runs-on: [self-hosted]
    steps:
      - uses: actions/checkout@v4
      - run: bash tools/smoke.sh
```

**验收**：PR 上出现两个绿勾；故意改坏模型一处常数 → oracle-regression
变红；故意损坏 ISO 路径 → boot-smoke 变 `infra-failure` 红。

### 阶段 2：L1 差分金丝雀（1–2 天，核心）

- [ ] `tools/mkcanary.py`：从战役语料按覆盖贡献挑 25 条拷入
      `corpus/canary/`；从现有构造脚本生成 10 个探针程序入
      `corpus/probes/`（每个探针旁放一个 `expected.json`：预期 panic
      位置或预期 errno）。**验收**：`corpus/` 总大小 < 1 MB。
- [ ] `known-divergences.json` 初始建档：

```json
{"divergences": [
  {"dedup": "fallocate:95:22",
   "status": "confirmed-kernel-bug",
   "evidence": "docs/github_issue_fallocate_returns_success_on_ext2.md",
   "note": "guest EINVAL (mode 0) / 假成功 (mode 5) vs Linux ENOTSUP"},
  {"dedup": "parse_gpt:panic:223", "status": "confirmed-kernel-bug", "...": "..."}
]}
```

- [ ] `tools/canary.py`：重放 `corpus/canary/` + `corpus/probes/`，
      产出 findings 集合，与清单做三向比较（决策表见上），写
      `canary-report.json`，按信号决定退出码。**验收**：
      - 手动注入一个清单外的假 finding → 红；
      - 从清单删掉一条真实存在的 → 黄（毕业报告）；
      - 全对 → 绿。整轮 ≤20 分钟。
- [ ] `.github/workflows/l1.yml`：merge 到主线时跑 canary，报告作为
      artifact 上传。

### 阶段 3：L2 每夜增量（1 天）

- [ ] `.github/workflows/l2-nightly.yml`（cron 凌晨）：从
      `corpus/nightly/` 继承启动引擎跑 N 轮；结束后 `tools/promote.py`
      扫描新语料条目，按边贡献挑出晋升候选，开 PR 把它们 commit 回
      `corpus/nightly/`。
- [ ] 新 findings 自动开 issue 草稿（标题 = dedup key，正文 = console
      片段 + 复现命令），人工归约后更新清单。**验收**：连跑三晚，
      语料单调增长、无人工干预、每晨有 PR。

### 阶段 4：L3 每周全量（半天配置）

- [ ] `.github/workflows/l3-weekly.yml`：换新种子镜像、双模对照、
      长轮数（400）。产出直接喂给阶段 3 的晋升管道。**验收**：一次
      完整战役的数字进入 README 的战役段。

### 阶段 5：吞吐加速器（与上面并行推进）

- [ ] **oops 开关实验**（独立分支，半天）：`PANIC_ON_OOPS` 翻 false、
      重编、跑一次现有战役语料，读 console 看 oops 后的实际行为——
      这一步的结果决定"panic 善后"Oracle（`ORACLE_DESIGN.md` 第三节）
      的 harness 形态。改动只在一行 + 重编，合不合主线等实验结论。
- [ ] **快照恢复**（数天）：QEMU savevm/restore 把 22 s 摊销到 ~2 s，
      直接把 L1 基准集从 35 扩到数百、L2 每夜轮数提一个量级。
      先做可行性 spike（对 q35+OVMF+virtio 的 savevm 是否稳定）。

## 四、依赖关系与关键路径

```
mkseed2 确定性 ──> 阶段0 ──> 阶段1 (L0) ──┐
                                          ├──> 阶段2 (L1 金丝雀) ──> 阶段4 (L3)
探针构造脚本(已有) ──> 阶段2 的 mkcanary ──┘         │
                                                    └──> 阶段3 (L2 继承它)
oops 实验 (独立分支, 不阻塞任何人)
快照恢复 (独立, 完成后反哺 L1/L2)
```

关键路径是 **mkseed2 确定性 → 阶段 0 → 阶段 2**；L1 上线即获得
"merge 路径 ≤20 分钟出语义信号"的核心能力。oops 实验和快照恢复
不阻塞任何人，随时可插入。

## 五、Agent 引导的定向 fuzzing（演进方向）

L1 金丝雀是"从已有资产里**选** case"；这一节是它的主动版：让 agent
读内核改动、**调度变异算子**，并把学到的对应关系沉淀成知识库。

### 5.1 星绽的靶子密度（2026-10 全量 git 历史分析）

对上游仓库全量 4589 个提交（2022-05 .. 2026-09）的统计——注意 2026-07
有一次目录重组（`kernel/src` → `kernel/core/src`），统计合并了两代路径：

| 范围 | 提交数 | 占比 |
|---|---|---|
| **FS+VFS+syscall 层合计** | **972** | **21.2%** |
| 其中 syscall 层 | 517 | 11.3% |
| 其中 VFS 核心 | 108 | 2.4% |
| 其中 syscall 分发表 `mod.rs` | 58 | 1.3% |

**结论一：文件系统是星绽的第一大活动面**——每 5 个提交就有 1 个碰
FS/VFS/syscall。月度分布显示 2025-11 起持续爆发（月均 40–73 个提交）。

**结论二：改动确实落在 syscall 语义上**。errno 返回相关代码被
**100 个提交**修改过（占 syscall 层约 19%）；提交消息里 semantics×10、
invalid×12、errno×8、reject×5、incorrect×4、wrong×3。

与我们战役发现直接同域的样本：

| 上游提交 | 日期 | 同域关系 |
|---|---|---|
| `e8090466` Fix **fallocate errno** for special files | 2026-06-22 | 我们实测发现 fallocate mode 处理仍与 Linux 不一致——**上游修了一类，未必覆盖全部 mode×fd 组合**，缝隙正是靶子 |
| `2396a21e` Add file **capability xattr** handling | 2026 | 新增的 xattr 语义面（name 域扩大） |
| `6ca99102` Fix incorrectly setting `stx_btime`/`stx_mtime` in **statx** | — | 时间戳语义修复——statx 的字段域 |
| `6d115589` Fix OOM in `getdents(64)` | — | 目录读取的缓冲区域 |
| `ef26fadf` Fix NixOS boot **partition** exhaustion | — | 我们报过 parse_gpt panic 的同一模块 |

### 5.2 三层知识库

"隐含关系"分三层，逐层建设、相互校验：

| 层 | 内容 | 来源 |
|---|---|---|
| 结构层 | 程序 × 源文件覆盖矩阵（哪条语料穿过哪些地址段） | TCG 插件 + addr→file 映射，**确定性数据** |
| 语义层 | "改动区域 ↔ 有效输入域"映射：`parse_gpt` ↔ GPT 头字段（entry_size/entry_lba/CRC）；`fallocate` ↔ mode 位 × fd 状态；statx ↔ 时间戳字段；xattr ↔ ACL/file-cap 名字域 | **agent 读 diff 产出**（温度 0、JSON、可人工审核）；种子条目直接抄自我们的归约报告 |
| 经验层 | (改动签名 → 算子调度 → 产出) 三元组，哪类建议历史产出高置信度自动上调 | 每场战役回写 |

### 5.3 运行约束（agent 不进热循环）

- agent 在**每个 PR 冷路径上出一次**结构化调度建议（算子族权重、
  参数域提示、镜像字段域清单），夜间战役按菜单执行；LibAFL 热循环
  零开销。
- 同一 diff 温度 0 重放得到同一份建议——可评审、可存档、可回滚。

### 5.4 验收与第一步

**A/B 验收**：同时间预算、同起始语料，agent 调度 vs 均匀权重各跑一场，
比**改动区域上的**新边数与 finding 数。没有这个对照，agent 的价值
无从证明。

**第一步（种子条目闭环，无需任何新基建）**：手写两条知识库条目
（`parse_gpt` ↔ GPT 头字段域；`fallocate` ↔ mode×fd 域——素材即
`docs/github_issue_*.md` 两份报告），据此构造一场定向夜间战役的
ops 集，与同预算的随机战役对照改动区域产出。

## 六、验收指标（对齐 PILOT_PROPOSAL 第六节）

| 指标 | 目标 | 由哪阶段交付 |
|---|---|---|
| L0 耗时 | ≤5 分钟 | 阶段 1 |
| L1 耗时 | ≤20 分钟 | 阶段 2 |
| 新分歧必红 | 注入测试通过 | 阶段 2 |
| 清单毕业必黄 | 删除测试通过 | 阶段 2 |
| infra/kernel 分色 | 故障注入测试 | 阶段 1/2 |
| 语料夜间单调增长 | 连续三晚 | 阶段 3 |
| 单次执行 | ≤3 s（快照后） | 阶段 5 |

## 七、今天就跑的命令

阶段 0 已完成。它的验证命令现在是这样（faketime 是确定性的第三块拼图）：

```sh
# 种子镜像确定性（已验证：两次 md5 一致）
faketime '2026-01-01 00:00:00 UTC' bash tools/mkseed2.sh /tmp/s1.img 8
faketime '2026-01-01 00:00:00 UTC' bash tools/mkseed2.sh /tmp/s2.img 8
md5sum /tmp/s1.img /tmp/s2.img

# oracle 回归（133 用例，秒级，无 QEMU）
python -m pytest tests/ -q

# 启动冒烟（~25 s，一次 boot）
bash tools/smoke.sh
```

下一项是阶段 1：注册 self-hosted runner，写 `l0.yml`——把上面两条
本地命令变成 PR 路径上的两个绿勾。
