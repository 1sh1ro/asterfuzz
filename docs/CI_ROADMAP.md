# CI/CD 落地方案：从零到分层金丝雀

本文回答一个问题：**把 asterfuzz 接进星绽的 CI/CD，具体怎么落地。**

诚实的现状声明：截至本文写作，仓库里 CI 相关的实现是**零**——没有
workflow 文件、没有测试目录、没有金丝雀脚本、没有分歧清单。已有的
是零件（引擎、插件、oracle、模型、两套检查脚本、一次跑完的测试），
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
| 测试语料 | 33 条 `.prog`（每条几 KB） | 小到可以直接进 git |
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

> 本文写作时这张表已经过期。阶段 0、1、2 全部完成，`l0.yml` 与
> `l1.yml` 已落地，`tools/canary.py`、`canary/known-divergences.json`
>（6 条）、`tools/select_cases.py` 全部就位，183 个 pytest 全绿。
> 唯一剩下的机械动作是注册 self-hosted runner。
> 目录名也变了：基准集在 `canary/`，不在 `corpus/canary/`。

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
运行结束后由晋升脚本把新增高价值条目 commit 回来。fuzzer 因此"接着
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

### 阶段 1：L0 进 PR 路径（已完成 ✅）

- [x] `.github/workflows/l0.yml`，两个 job 两种失败原因：
      `oracle-regression` 跑在 `ubuntu-latest`（纯 Python、无三方依赖、
      0.3 s），`boot-smoke` 跑在 self-hosted `fuzzing` runner（需要
      QEMU + 内核 ISO）。单个红 job 说明不了是哪一边坏了。
      两个 job 共用 `concurrency: asterfuzz-boot`，与夜间运行错峰——
      同一个 scratch 目录里跑两个 QEMU，产生的故障和内核 bug 长得
      一模一样。
- [x] `tools/select_cases.py` + `ci/domain-map.json`：改动路径 → 用例
      域 → 用例 id。**实测**：`syscall/fallocate.rs` 选中 **13/35**，
      `fs/vfs/path/mod.rs` 选中 17/35，`syscall/mod.rs` 与
      `syscall/mount.rs` 选中 35/35（catch-all 与 VFS-文件系统边界
      按 `full` 处理——在那里做选择等于没做）。
- [x] `.github/workflows/l1.yml`：合并到主线跑金丝雀，按新/已知/消失
      三色出 annotation，报告与选例结果作为 artifact 上传。
- [x] **差分选择的端到端实测**：目标改动选 13 个 case 实跑 **69 s**
      （全量 35 个是 201 s），判定结果与全量**完全一致**——6 个签名
      全部命中、0 个新增。快 3 倍，结论不变。

**尚未完成**：self-hosted runner 尚未在服务器上注册（workflow 按
`[self-hosted, fuzzing]` 标签写好，注册是一条命令的事）。

### 阶段 2：L1 差分金丝雀（已完成 ✅）

- [x] `tools/mkcanary.py`：35 个确定性用例（25 程序 + 10 探针），无
      任何 RNG，字节级可复现。`mkcanary.py --check canary` 在 CI 里
      当一步跑，防止基线描述着一批没人执行的用例。**实测**：
      `canary/` 144 KB。
- [x] `canary/known-divergences.json`：6 条，每条带 `cases` / `note` /
      `issue`，且有 pytest 强制这些字段非空、issue 文档存在、引用的
      用例确实存在于 manifest（一条引用了已删除用例的基线项会在每次
      构建都报"消失"，变成没人看的常驻黄灯）。
- [x] `tools/canary.py`：三向判定，退出码 0/1/2（干净 / 有新增 /
      harness 跑不起来）。harness 错误与语义回归分开报——判定链瞎了
      比任何单点回归都更紧急。
- [x] **35 个用例服务端实跑校准**：`--jobs 4` 共 **201 s**，观察���
      **6 个签名，与预期逐条一致**。过程中修掉 6 个假阳性：4 个来自
      `can()` 对 root 的执行位豁免过宽（Linux 的豁免只适用于普通
      文件，目录 mode 0000 对 root 仍可搜索），2 个来自 `fallocate`
      参数顺序错误。

**这一轮暴露出的最重要的一件事**：那 6 个假阳性不是模型的小 bug，而是
**判定链自己的参照物错了**。`fallocate` 的参数顺序整个整轮测试都是错的
（`mode` 从第四个槽位读），所以"mode N 返回 X"其实都是"别的参数里恰好
是 N"。已 filed 的那份缺陷报告因此重写了——详见
`docs/github_issue_fallocate_returns_success_on_ext2.md` 的更正段落。
差分判定的参照物如果是另一个模型，就必须再有一个不依赖任何模型的对照
（这里是在服务器自己的 Linux 上编译运行的 C 程序）。

### 阶段 2.5：种子镜像自检（计划外，已完成 ✅）

排查假阳性时发现镜像 `/d1`、`/d1/a_ro` 的 mode 是 0，而
`mkseed2.sh` 声明的是 0755/0444——**三个 inode 全错，且没有任何报错**：
构建日志里每个 `sif` 都记录为已执行，`e2fsck` 报告文件系统干净。

根因不是脚本 bug，是**服务器上那张镜像是旧的**，早于 mode 那一遍
补丁。用当前脚本重建两次，md5 完全一致（`86cf1eafa48230d…`），
36 个路径的 mode/类型/属主全部正确。

新增 `tools/verify_seed.py`：把意图表放在检查器旁边，重读成品镜像，
比对 **51 个路径**的 mode、类型、属主、7 个符号链接目标和硬链接链数，
不匹配就退出 1。`mkseed2.sh` 每次构建末尾调用它——失败落在造成它的
那次构建上，而不是几周后的某轮运行。

教训写进 README：**错的 mode 和对的 mode 打印出来长得一模一样**，
所以"检查构建日志"和"重读产物"不是同一件事。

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
      完整运行的数字进入 README 的测试段。

### 阶段 4.5：镜像留存（已完成 ✅）

- [x] 从已结束的运行把有测试价值的 ext2 镜像固化成回归种子：
      `tools/retain_images.py`（指标 = finding 背书 × `describe_bytes`
      命名字段差异，按字段签名去重，字典序排序而非加权和）+
      `tools/imagedelta.py`（种子 delta，双哈希校验）+
      `tools/canary.py`/`tools/mkcanary.py` 的 `image_delta` 用例接线
      （带配对程序的留存用例跑完整 oracle，覆盖 L3/L4 证据）。
      设计与验证记录见 `docs/IMAGE_RETENTION.md`。

### 阶段 5：吞吐加速器（与上面并行推进）

- [ ] **oops 开关实验**（独立分支，半天）：`PANIC_ON_OOPS` 翻 false、
      重编、跑一次现有运行语料，读 console 看 oops 后的实际行为——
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

### 5.1 星绽的高风险区域密度（2026-10 全量 git 历史分析）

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

与我们运行发现直接同域的样本：

| 上游提交 | 日期 | 同域关系 |
|---|---|---|
| `e8090466` Fix **fallocate errno** for special files | 2026-06-22 | 我们实测发现 fallocate mode 处理仍与 Linux 不一致——**上游修了一类，未必覆盖全部 mode×fd 组合**，缝隙正是重点 |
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
| 经验层 | (改动签名 → 算子调度 → 产出) 三元组，哪类建议历史产出高置信度自动上调 | 每轮运行回写 |

### 5.3 运行约束（agent 不进热循环）

- agent 在**每个 PR 冷路径上出一次**结构化调度建议（算子族权重、
  参数域提示、镜像字段域清单），夜间运行按菜单执行；LibAFL 热循环
  零开销。
- 同一 diff 温度 0 重放得到同一份建议——可评审、可存档、可回滚。

### 5.4 验收与第一步

**A/B 验收**：同时间预算、同起始语料，agent 调度 vs 均匀权重各跑一场，
比**改动区域上的**新边数与 finding 数。没有这个对照，agent 的价值
无从证明。

**第一步（种子条目闭环，无需任何新基建）**：手写两条知识库条目
（`parse_gpt` ↔ GPT 头字段域；`fallocate` ↔ mode×fd 域——素材即
`docs/github_issue_*.md` 两份报告），据此构造一次定向夜间运行的
ops 集，与同预算的随机运行对照改动区域产出。

### 5.5 已落地：算子知识库（2026-10-03）

上面那个"第一步"已经做完，落地形态是三个文件：

| 文件 | 作用 |
|---|---|
| `ci/operators.json` | 知识库本体。每条 = 一个 `(syscall, arg, value)` 三元组 + 权重 + **锚点** `{file, symbol, sha256}` |
| `tools/operators.py` | 四个子命令：`extract` / `draft` / `validate` / `plan` |
| `oracle/operators.py` | 热循环侧的唯一读取点：构造时读一次，之后只是一次查表 + 一次 bisect |

**为什么锚在符号上，不锚在行号上。** 这是本阶段最贵的一课，而且是实测
来的。上游把 `parse_gpt` 整体下移了几行，**三个 bug 一个都没修**——按
`file:line` 记的基线于是把同一条内核同时报成"4 个新问题 + 4 个已消失"，
红黄两色一起炸，训练所有人忽略这两种颜色。金丝雀的 panic 签名因此改成
`file + 崩溃类别`（`divide-by-zero` / `unwrap-none` / `index-oob` …），
行号仍然记进报告里给人看，但不再是身份。

代价是粒度变粗：`entry_size=0` 和 `entry_size=1024` 两个不同的 bug 死在
同一个除零上。所以报告额外给出 `cases_no_longer_reproducing`——**签名说
"什么类型的崩溃"，case id 说"哪个输入引起的"**，修好其中一个的情况只有
在 per-case 视图里才看得见。

同理，知识库条目也不能锚在行号上，改锚在符号 + **该符号函数体的
sha256**（不是整文件的——同文件里改别处不该让条目失效）。`validate`
把漂移分成几档：

| 状态 | 含义 | 是否让 CI 变红 |
|---|---|---|
| `ok` | 符号还在，函数体没变 | 否 |
| `edited` | 符号还在，函数体变了 → **待复核**，不是"错" | 否（提示重读该函数） |
| `moved` | 符号换文件了 → 结论还成立，地址变了 | 是 |
| `ambiguous` | 符号不在原文件，且这个名字全树都有（如 `try_from`）→ 锚点从来就不够具体 | 是 |
| `gone` | 全树都没有 → 要么 bug 修了，要么改了名，得有人说 | 是 |

**顺带查出来的一件事**：`ci/domain-map.json` 里有 **29 条 pattern 指向
内核里根本不存在的文件**——`syscall/openat.rs`、`fs/vfs/inode_ext.rs`、
`syscall/utimensat.rs`，以及一整棵幻想出来的 `kernel/src/...` 树。这些
规则**一次都没有生效过**，选择器一直在静默落到 catch-all 域，却报出一份
看起来很窄、很自信的选择。现在死 pattern 直接让构建变红，
`select_cases.py` 的输出因此第一次是可验证的（`utimens.rs` 的改动从
"全量 35 个 case"变成 14 个，命中了 `time` 域——这才是本意）。

**闭环现在是通的**：`extract` 把一个 Rust 函数压成"常量 / 掩码 / 比较 /
unwrap 点"的摘要（这正是判断"哪个值值得试"需要的全部上下文，而且不占
token）；`draft` 把锚点和候选值填好，留给模型/人的只有 `value` 和 `why`
两个字段；`validate` 事后核对每个锚点；`plan` 把一次 diff 变成可直接喂
给生成器的三元组集合。生成器侧只改了 out-of-range 分支那一行
（`generator.py:_out_of_range`）——**没有知识库时行为与从前一致**，
这一点由 `tests/test_operator_pool.py` 钉住。

**还没做的**：A/B 对照运行（§5.4 的验收本身），以及结构层（覆盖矩阵）。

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

阶段 1、2 已完成。下一个动作只剩一条命令：在服务器上注册带
`fuzzing` 标签的 self-hosted runner，两个 workflow 就会真正跑起来。

差分选择器的端到端验证（目标改动 → 13 个 case → 与全量同判定）：

```sh
python tools/select_cases.py --explain     --changed kernel/core/src/syscall/fallocate.rs
python tools/canary.py --only "$(python tools/select_cases.py     --changed kernel/core/src/syscall/fallocate.rs | paste -sd,)"     --jobs 4 --out /tmp/l1.json
```
