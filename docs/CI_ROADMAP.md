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

**2. 基准集 = 语料子集 + 每 bug 一个探针。**

- 语料子集（~25 条）：从战役 33 条里按覆盖贡献挑，管"行为广度"——
  任何内核改动若引起可观测的语义变化，大概率被其中某条踩到。
- 探针（~10 个）：每个已知分歧一个最小复现，管"已知 bug 的回归测试"。
  parse_gpt 四连、fallocate mode 0/5、xattr 顺序、ACL、stdio fd——
  构造脚本全部现成。探针的预期结果直接写死（panic 位置 / errno 对），
  不依赖清单。

总量 ~35 次启动 ≈ 13 分钟，加余量预算 20 分钟。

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

### 阶段 0：仓库可测化（半天）

- [ ] `tools/mkseed2.sh` 确定性验证：连跑两次 md5 对比；不确定则改造
      （固定时间戳字段）或改为 CI 缓存产物。**验收**：两次构建 md5 一致。
- [ ] `tests/` 目录 + pytest 化：把 `oracle/_fallocate_check.py` 变成
      `tests/test_model_fallocate.py`（函数化，去掉 `__main__` 壳），
      再补一个模型语义快照测试（固定程序 → 固定预期 errno 序列，
      防模型回归）。**验收**：`pytest -q` 本地全绿、<10 s、无 QEMU 依赖。
- [ ] `tools/smoke.sh`：一个 hand-crafted 程序跑一次 boot，断言
      `[SXBOOT]` 与 `[FDONE]` 存在、无 `Uncaught panic`。**验收**：
      ~25 s 出结果，退出码语义 0/非 0。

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

## 五、验收指标（对齐 PILOT_PROPOSAL 第六节）

| 指标 | 目标 | 由哪阶段交付 |
|---|---|---|
| L0 耗时 | ≤5 分钟 | 阶段 1 |
| L1 耗时 | ≤20 分钟 | 阶段 2 |
| 新分歧必红 | 注入测试通过 | 阶段 2 |
| 清单毕业必黄 | 删除测试通过 | 阶段 2 |
| infra/kernel 分色 | 故障注入测试 | 阶段 1/2 |
| 语料夜间单调增长 | 连续三晚 | 阶段 3 |
| 单次执行 | ≤3 s（快照后） | 阶段 5 |

## 六、今天就跑的命令

文档不替代动手。当前仓库里能立刻执行的下一行：

```sh
# 阶段 0 第一项:验证种子镜像确定性(在装了工具链的机器上)
bash tools/mkseed2.sh /tmp/s1.img && bash tools/mkseed2.sh /tmp/s2.img \
  && md5sum /tmp/s1.img /tmp/s2.img
```

md5 一致 → 直接进 pytest 化；不一致 → 先修确定性，这是整条链的地基。
