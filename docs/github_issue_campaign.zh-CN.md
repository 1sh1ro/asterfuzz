# asterfuzz 模糊测试 Asterinas：覆盖率引导的 syscall fuzzing —— campaign 结果

> **即贴即用**：本文件按 GitHub issue 正文格式撰写。两张曲线图在本仓库
> `docs/img/` 下；跨仓库粘贴请用 raw URL
> `https://raw.githubusercontent.com/1sh1ro/asterfuzz/main/docs/img/campaign_best_curve_zh.png`
> 与
> `https://raw.githubusercontent.com/1sh1ro/asterfuzz/main/docs/img/campaign_baseline_subtracted_zh.png`。
>
> 英文版：[github_issue_campaign.md](github_issue_campaign.md)

[asterfuzz](https://github.com/1sh1ro/asterfuzz) 是针对 Asterinas 内核的
覆盖率引导 syscall 序列模糊测试器：一个测试用例 = 一张 ext2 镜像 + 一段
解析后的 syscall 列表，两个维度都参与变异，在真实 QEMU 启动中执行，由
三层差分 oracle 判定（崩溃 / 逐 syscall 的 errno 与 Linux 语义模型比对 /
重挂载后的文件系统一致性）。

## 这次运行

2026-10-12 campaign：两个独立的 10 对 A/B 样本（共 40 个实例，每个 1 小时，
合计约 9,000 次 boot；每个实例都以 KVM 启动覆盖率构建的内核，每次 boot
导出一份 LLVM profile）。下图是该 campaign 中覆盖率最好的单实例。

![覆盖率最好的单实例曲线](img/campaign_best_curve_zh.png)

实例 `fk2/off9`（seed 19，仅覆盖保留规则）：**1 小时完成 458 次 boot，
覆盖 19,997 个 `aster_core::fs` 函数名中的 5,514 个（27.6%）**，这一个小时
里产出 43 个独立的分歧签名。这张阶梯图就是覆盖率故事的全部：每一级台阶
是一次*形状解锁*——某次变异拼出了一个触及新代码的 syscall 组合（xattr
家族拼出完整读取器、目录 churn 把 create/unlink/rename 带进新的 entry
集形状、`truncate` 链走过 block-pointer 树）——而台阶之间的平台期
说明了为什么：这里的覆盖是新程序形状的属性，不是重复执行已知形状的属性。

## 如何诚实地读这条曲线

- 每条曲线里的 4,656（23.3%）是 harness 本身——mount、`ls -laR`、teardown
  ——通过 boot 空程序测得并自动扣除（该实例 `fuzzer_added` = +858）。
- 总量，给出刻度：`aster_core::fs` 模块共 **19,997 个函数名 / 23,069 条
  插桩行**。这套配置在地板之上能找到的全部——16 个实例、约 7,400 次 boot
  的并集——是 5,665，即 **+1,009**；最好单小时拿到的 +858 约为这份可发现
  总量的 85%。
- 上方点线是此前的小时纪录（5,553，ledger §1f arm A）：单实例的天花板
  稳定在 5,500 出头；随实例数扩展的是 findings（n=20 × 1 小时共 319 个
  独立签名，§1f），不是覆盖（15 倍 boot 只多买 2%）。
- 剩下的部分拆得干净：5,977 行（模块的 26%）属于本 harness 从不挂载的
  文件系统（exfat、virtiofs、overlayfs、devpts、pipe、rootfs、configfs）。
  可达的 17,092 行里 campaign 覆盖 47.3%（单个 1 小时运行 44.3%）——
  被测文件系统 ext2 本体为 78.5%。

把这份基线扣掉之后，同一个小时从 0 起步、终值 **+858 函数 / +2,512 特征**
——这才是 Janus/Hydra 式曲线实际在画的量：

![扣除 harness 基线后的同一条曲线](img/campaign_baseline_subtracted_zh.png)

Janus/Hydra 从 0 附近起步，不是因为它们跑得多，而是因为它们的计数窗口
根本不含内核启动：内核以用户态库（LKL）跑在 AFL forkserver 之后，Janus
的目标代码用 `__afl_in_trace` 把计数卡在 `mount` 到 `umount` 之间
（`lkl/tools/lkl/combined.cpp`），boot 从不计入，镜像经 `userfaultfd`
从 AFL 共享内存送入。星绽 OS 没有 LKL 模式——目标是一枚必须真实启动的
内核映像——4,656 的地板是这个目标的价格，我们扣掉它，而不是藏起它。

## campaign 找到了什么

本 harness 已确认的内核 bug（全部可通过 `tools/canary.py` 复跑，钉在
`canary/known-divergences.json`）：畸形头部引发 GPT 分区解析器 panic、
`fallocate` 在 ext2 上 Linux 拒绝时报告成功（且 Linux 成功时拒绝）、
setattr 家族（`chown`/`fchmodat`/`utimensat`）缺失属主校验、
`removexattr` 对 POSIX ACL 名字处理错误、xattr 的名字先于路径校验顺序
错误。完整账目——含已撤回与被驳回的声明——见 `docs/FINDINGS_LEDGER.md`。

## 下一步：深度

地板、总数、平台期三个数字说的是同一件事：这里的覆盖是"进入过这个函数
吗"的口径，而一小时已经进入了这套配置下可进入函数的 ~85%——更多 boot
也推不动这个数字（15 倍只买到 +2%）。余量在**函数内部**：可达行覆盖
47.3%，ext2 剩余约 1,000 条未覆盖行（单小时 1,375 条）集中在间接块写路径
（`block_ptr_tree.rs`，17%）和目录突变（`dir/mod.rs`，15%）——正是 reader
种子臂已经证明撬得开
的数据消费形状（78 个函数只有它到达，features/boot 高 20-29%）。下一步
的跑法推深度，而不是推预算。

## 复现

```sh
# 引擎：单实例、1 小时、同 fixture 池与自动 baseline
cd engine && cargo build --release
ASTERFUZZ_MINICOV=<dir> ./target/release/asterafl -t 3600 -seed 19 \
    -seedimg seed_ext2_v2.img -seeds <corpus> -oracle oracle_bridge.py

# 整个 campaign（20 个配对实例）
tools/findkeep_campaign.sh launch 3600 10
```

上文每个数字都可以从运行自身的 log 与 blob 重新推导；没有任何数字出自
记忆。账本：`docs/FINDINGS_LEDGER.md` §1f/§1h。
