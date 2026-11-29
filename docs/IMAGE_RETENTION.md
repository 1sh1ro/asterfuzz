# 镜像留存：把跑 fuzzing 时遇到的"有测试价值"的 ext2 镜像固化成回归种子

需求（MAC-19）：fuzzing 过程中把容易出 bug 的、比较完整、有测试价值的镜像保存
下来，作为主仓库回归测试的一部分种子。本文回答"以什么指标选"，以及实现
（`tools/retain_images.py` + `tools/imagedelta.py` + canary 接线）。

## 一、先回答"以什么指标选"——三个候选指标为什么只有一个能用

**候选 1：镜像对 fuzzer 的"新颖性"。不可用，因为这个信号不存在。**
引擎的镜像维度是启动时冻结的 fixture 池（`oracle/fixtures.py`，index 0 纯净
种子，其余受双闸门扰动），一轮运行期间**没有任何镜像被新造出来**——
"fixture perturbation, not evolution"（`engine/src/main.rs:134-143`）。
对镜像谈覆盖新颖性等于对一个不变量谈变化。

**候选 2：覆盖贡献。不可用，且实测已饱和。**
覆盖是"程序在固定镜像上"的测量；FINDINGS_LEDGER §1f 实测 15× boots 只换来
约 +2% 覆盖。拿饱和信号做排序，等于随机选。

**候选 3（采用）：镜像让内核答错过，或镜像本身是 guest 能分辨的状态。**
两条证据轴，全部复用仓库里已有的、load-bearing 的判定：

1. **finding-backed**：`findings.json` 的每条 finding 已带
   `fixture`/`image_id`（FNV 内容哈希）/`input`/`dirty` 四字段
   （`engine/src/oracle.rs:16-31`）。镜像在 confirmed divergence 背后，
   它天然是回归用例——与 `canary/known-divergences.json` 钉签名同一逻辑。
2. **字段差分闸门**：`analyze_img.describe_bytes`（`oracle/analyze_img.py:91`）
   把镜像对种子的差异报成 ext2 具名字段行（i_mode/i_uid/i_size/i_links_count/
   i_block[]/dirent/超级块字段）。`mountable()` 单独用是弱闸门——
   `oracle/fixtures.py:15-25` 实测 26/30 扰动可挂载，其中 3/4 四次 boot 字节级
   同一结果（翻转落在文件数据里，guest 分辨不出）。所以候选必须**命名至少一个
   被改字段**，且该闸门与 fixture 构建器共用同一函数，不会漂移。

**一条修正（真实数据验证出来的）**：finding 在 dirty 镜像上被记录，不代表
镜像是原因。122 服务器 queue 的 12 个脏镜像条目里，有 4 个带
`priv-escalation` finding 但 `describe_bytes` 报零字段差异（meta 里
`l2_skipped: true`）——分歧由程序造成，镜像字节与种子语义等同，留存它钉不住
任何东西（纯净种子 + 同程序即可复现）。所以 finding-backed 也要求 ≥1 命名字段
差异；被跳过的条目在 stderr 里说明原因。

**去重**：`i_block[3]` 属于 inode 12 还是 inode 3000 是同一个测试值——VFS 读
块指针时不关心 inode 是谁。delta 签名 = 命名字段集合的哈希
（`retain_images.field_signature`），同签名留证据最强的一条。这是
`tools/cmin.py` 集合覆盖的同型逻辑：一个值一个用例。

**排序**：刻意不用加权分数（和式隐藏了哪一轴赢，且 panic 与 3 个 errno
分歧不可通约），用字典序元组：最强 layer > finding 数 > 字段广度 > 覆盖增量 >
来源。`--min-score` 可调下限。

## 二、存什么——delta，不是 blob

8 MiB 镜像不进 git（`.gitignore` 已忽略 `*.img`；`mkcanary.py:607-615` 的
先例：recipe 进库、字节在 runner 上重建）。queue 镜像通常离种子只有几十个
字节，所以：

- `tools/imagedelta.py`：`(offset, hex bytes)` run 列表 + 基镜像 sha256 +
  成品 sha256。apply 时**先验基镜像哈希、后验成品哈希**——delta 解码出一个
  "看起来像镜像"的错误字节序列，是审查者看不见的唯一失败模式。
- 实测（122 `/home/ubuntu/asterfuzz/queue`，12 条）：gzip 全镜像 8.9 KB，
  gzip delta 7.3 KB——delta 不是为了体积，是为了**可审查**：8 MiB 的 blob
  diff 没人读得了，`offset + 字段名` 的编辑列表可以。
- 一个 64 MB 队列条目（大小变异轮的产物）对 8 MB 种子的 delta 是一条 64 MB
  run——直接跳过（`--seed` 与镜像尺寸不等即 skip），而不是 re-base。
- 留存物：`canary/images.json`（用例清单 + `delta_fields` 摘要 + provenance）
  + `canary/images/<id>.afimg`（delta 文本）+ 配对的 `<id>.prog`。

## 三、怎么进回归——canary 接线

- `tools/canary.py` 把 `canary/images.json` 的用例追加进 case 列表（不动手写
  的 `manifest.json`，两者生成方式不同，`mkcanary.py --check` 不应看见它
  重建不了的条目）。
- boot 路径：`image_delta` 用例 → `mkcanary.build_image_delta`（种子 + delta，
  哈希校验）→ `disk.img`；带配对 `.prog` 的用例用它做 workload，成为语义探针；
  不带的用 carrier（最小程序），退化为 bare-mount 探针。
- **判定**：带程序的留存用例跑完整 oracle（`oracle.check`，pre = 种子+delta，
  post = guest 回写的 `disk.img`）——L1/L2 的串口解析看不到 L3/L4 的
  ownership/integrity 证据，而留存用例的证据通常恰恰是 L3（实测重放
  `priv:dd8b4383a440`，见下）。旧 oracle（无 `base_image` 形参）按
  `inspect.signature` 降级为 L1-only，不会崩。
- 三向判定（new/known/vanished）与基线机制不变；留存用例的签名按
  `canary/known-divergences.json` 同样入库。

## 四、验证记录（2026-11-14，122 服务器）

- `tests/test_image_retention.py` 14 项：delta 往返/错基拒绝/篡改拒绝/越界
  拒绝/增长；selector 留存 finding-backed 条目并带程序、同字段去重、跨种子
  拒绝合并；`mkcanary.build_image_delta` 正反两向；judgement 路径对旧 oracle
  降级、对新 oracle 传 pre/post。全套 `pytest tests/ -q`：
  **367 passed, 5 skipped**（122 python3.10；本地 3.9 同绿）。
- 真实数据（`/home/ubuntu/asterfuzz/queue` 14 镜像 + `seed_ext2_v2.img`）：
  12 候选 → 留存 1 条 `i-l3-id-0030-r042-feats128`（40 个命名字段变化，
  delta 178 KB 文本 vs 8 MB blob，配对程序 24 KB），并正确跳过 3 个 64 MB
  条目与 4 个"finding 但零字段差异"条目。
- **重放**：`tools/canary.py --only i-l3-id-0030-r042-feats128` 实 boot 8.7 s，
  完整 oracle 重新产出与留存时一致的签名 `priv:dd8b4383a440`——delta 重建的
  镜像确实是产生该 finding 的那块字节。

## 五、定期运行的接线方式

留存工具读的是**已结束的运行**（queue/ + findings.json），不参与 fuzzing 循环。
建议挂在 l2-nightly 的 artifact 步骤之后（engine 的 `-out` 目录 +
`findings.json` 即输入），`--dry-run` 先看选择、人工确认后去掉 flag 提交。
`--force` 只在换种子镜像后重选时使用；跨种子合并会被拒绝（delta 对错基静默
解码出"合理"镜像，宁可挡下）。

限制：engine 侧冷启动运行没有 queue/（`out/` 只有 `int*.prog`/console/
findings.json），此类运行靠 `findings.json` 的 fixture 路径回溯；fixture
目录仍在盘上时可用，已清理时无源可留——这是引擎"镜像冻结、不落盘"现状的
边界，不是本机制能单方面解决的。
