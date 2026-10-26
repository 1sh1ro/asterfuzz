# 快照执行器设计：把 22 s/exec 压到 5-8 s

> **状态：已废弃（2026-10-24 实测封闭）。**两个前提后来都变了：
> 1. 冷启动基线：本文写的是 v5/TGC 时代的 **22.4 s/exec**；能跑 KVM 之后
>    冷启动降到 **~8 s/exec**，快照能省的那截本来就小了。
> 2. 机制实测封闭：QEMU 6.2 下逐项实测 —— `savevm` 0.7 s、`loadvm` 0.53 s
>    （但要求所有可写盘是 qcow2，raw 驱动被拒）；而 **`loadvm` 只能在 CPU 启动前
>    （`-S`）用**，对运行中的 guest 执行会挂起 monitor；从 mid-boot 快照 `cont`
>    后串口 60 s 无输出（guest 不开口）。复现细节见 FINDINGS_LEDGER 的相关条目。
> 3. 还有一个结构障碍：内部快照把盘状态烘进去，而本 harness 每轮都要换镜像，
>    真做需要每轮 qcow2 overlay + block-commit —— 那是 executor 重写，不是一个开关。
>
> 结论：每轮耗时无法诚实地报出一个收益，冷启动维持 ~8 s。本文保留为**已封闭的设计
> 记录**：下面的 Phase 1-5 清单不再执行，但它们记录了一个被实测否定的方向及其原因。
>
P1 路线图项「接入 QEMU `savevm/loadvm` 快照执行器」的实施方案。现状：每次
execution 是一次完整 QEMU 冷启动（v5 实测 22.4 s/exec；fk10 campaign 在共享
负载下 12 s/exec），快照化的收益与代价都写在这里——没测的部分标为待测，
不把估算当数字用。

## 一、为什么"直接续用"不行，快照才行

L2 差分判定的前提是每次 trial 从**完全已知**的文件系统状态出发。guest 不复位
直接跑下一个程序，文件系统就带着上一个程序的增删改，模型对 `mkdir d1/x` 的
预言从 0 变成 EEXIST——L2 从第二次执行起整体失效。所以状态必须精确复位，
复位手段就是快照，而不是省掉复位。

## 二、现状流程与快照点

现有 INIT_SH 的执行序列（`oracle/main.py`）：

```
mount → [X1] MOUNT_OK → [LS0_START]/[LS0_END] → dd vdb → /bin/sysexec 0
      → sync → umount → remount → [LS_START]/[LS_END] → [FDONE] → poweroff
```

**快照点打在 `[LS0_END]` 之后、`dd` 之前。** 两个理由，各对应一个坑：

1. **vdb 页缓存陷阱。** 程序从 vdb 读入，`dd` 过的字节进了 guest 页缓存；
   `loadvm` 恢复 RAM 时页缓存一起回滚——若快照打在 dd 之后，恢复出来的是
   "缓存里装着旧程序"的状态，每一轮执行的其实是第一轮的程序。快照打在
   dd 之前，则每次 loadvm 后 guest 从 dd 重新执行，自然读到新写入的 vdb。
2. **[LS0] 已在快照状态里。** 保全性检查（L3 preservation）需要的"程序运行
   前内核自己的视图"恰好是快照状态的一部分，语义与冷启动完全一致。

vda（被测文件系统）不需要特殊处理：`savevm`/`loadvm` 基于 qcow2 内部快照，
恢复时 **RAM 和磁盘一起回滚**——guest 页缓存里缓存的块由 RAM 回滚恢复，
没缓存的块从回滚后的磁盘读，两侧一致。宿主机侧 `disk.img` 不会被写脏，
连 `-snapshot` overlay 都不需要。

vdb 是 raw 文件，`savevm` 会拒绝（"does not have snapshot support"）。
解法：vdb 挂载时加 `snapshot=on`——QEMU 为它建一个临时 qcow2 overlay，
savevm 即可生效；overlay 只存写过的块，读穿透到底层 raw 文件，所以每轮
把新程序写进底层 raw 文件后，loadvm 重新执行的 dd 读到的就是新程序。

## 三、串口日志的偏移陷阱（容易被忽略的第三个坑）

`-serial file:console.log` 的写偏移是 **QEMU 进程的宿主机侧状态**，不在
guest RAM 里。loadvm 回滚不了它：QEMU 持续在旧偏移之后追加，外部 truncate
只会制造 NUL 稀疏洞。而持久化 QEMU 意味着多轮执行共享一个 console 文件，
`[SX n]` 行会跨轮串线（`parse_sx` 按 op 序号索引，跨轮碰撞）。

解法：init 脚本在 dd 前加一行 `echo "[EXEC_START]"`，oracle 侧按最后一个
`[EXEC_START]` 切片后再交给 `parse_sx`/`parse_ls`/`check`。engine 侧的
console 探测（`wait_with_timeout` 轮询 `#### Coverage:`）同步改为从上次
读取的文件偏移之后探测。initramfs 随 ISO 一并重建，属于我们自己的产物。

## 四、进程拓扑

每 fixture 一个持久 QEMU 实例（5 个），各自冷启动一次、`savevm` 一次；
迭代循环按现行的 fixture 抽样（P_DIRTY=0.25）把变异后的程序路由到对应
实例的 loadvm 循环。内存 5 × 1 GB，本机 503 GB 无压力。

替代方案（单实例 + fixture 变化时重启）会被 25% 的轮次拖回 7 s 冷启动，
均值 ~4.5 s/exec，且顺序化——不采用，仅作为内存受限环境的退路。

minicov 的 monitor 流程天然契合：guest `poweroff -f` 后 halt 不退出
（为了等 blob 被读），现在的结尾是 `stop → memsave → quit`，改成
`stop → memsave → loadvm` 即成循环。冷启动只发生在每个 fixture 的第一次。

## 五、Phase 0 实测：22 s 的账和设计时的假设不一样

`tools/exec_decomp.py`（空程序、KVM+monitor、与 executor.rs 同参数），
2026-10-12，主机 loadavg 15-21（syzkaller 同机共租），5 次采样：

| 成分 | 实测 | 与设计假设的出入 |
|---|---|---|
| OVMF+GRUB+内核+init → `[X0]` | **4.2-5.4 s**（均值 ~4.6） | 假设 ~7 s——高估了；快照能省的上限比预想小 |
| `[X0]` → 快照点 `[LS0_END]` | +0.1-0.8 s | mount+LS0，符合预期 |
| 程序执行（空程序） | +0.04 s | 真实 35-op 程序另测（Phase 3 等价门时） |
| teardown（sync/umount/remount/LS） | **0.4 – 13.9 s** | 设计里没单列。**强负载敏感**（co-tenant 下 40×）；且 loadvm 后每轮仍要完整执行——**快照省不掉这段** |
| minicov memsave（14.2 MB） | **0.55 s** | 引擎注释的 2.2 s 已过时；见下方的 monitor 交互坑 |
| llvm-profdata 解析 | 0.28 s | |
| oracle bridge | 0.05 s | |
| 端到端（空程序冷链，含 QEMU 退出） | **13.2 s** | v5 的 22.4 s/exec 含真实程序与旧工具链，见 §八 |

两个 Phase 0 学到的、写进方案里的教训：

1. **monitor 交互必须单连接复刻 executor.rs**。`stop`/`memsave` 分连接发送时，
   命令被接受但 dump 永不产生，且无任何报错——测量脚本第一版把这种静默
   失败记成了"30.5 s 的 memsave"，实际是自己的轮询超时。快照执行器的
   `loadvm` 循环沿用同一交互模式，不另发明。
2. **独占窗口本身是 5-10× 的免费杠杆**。teardown 的 sync/umount 在共租下
   从 0.4 s 涨到 14 s。任何计时口径（本表、等价性门、s/exec 入账）都必须
   附 loadavg，共租窗口的数字不得与独占窗口混表。

### 修正后的收益预期（待 Phase 3 等价门实测）

冷链（空程序）13.2 s 中，快照可省的是冷启动 ~4.6 s 与 QEMU spawn/teardown
~1 s；teardown（负载敏感）、memsave 0.55 s、profdata、bridge 全部保留。
**修正预估：空程序口径 ~7-9 s/exec（约 1.5-2×），显著低于本方案初稿的
3-4×**；真实程序的差值要等 Phase 3 用 35-op 程序测。若要更大加速比，
优先级应重排为：① 独占调度窗口（免费）→ ② teardown 减负（L3 的二次
`ls -laR` 与 remount 可否合并/裁剪，需 oracle 语义评估）→ ③ 快照 →
④ blob 落盘替代 monitor 拖取。路线图 "~26 s → ~3 s" 的表述按本表修订。

## 六、重校准（不重校准的快照化是假迁移）

覆盖计数器在 guest RAM 里，`loadvm` 把计数器一并回滚到快照点——即每次
exec 的 blob 自动携带 mount+LS0 的已花费计数，**语义与现在的 baseline
预扣完全一致**，且确定性保持（同一程序同一 fixture，计数器初态相同）。
顺带一笔：Janus/Hydra 在进程内本来就靠门控做到这一点——Janus 的目标
代码用 `__afl_in_trace` 把计数窗口显式卡在 `mount`→`umount` 之间
（`lkl/tools/lkl/combined.cpp`），内核启动从不计入。它们靠门控，当前的
冷启动引擎靠事后预扣基线，快照执行器的计数器回滚是同一语义的第三种
实现——三条路通向同一个 `fuzzer_added` 口径。
需要重做的：

1. baseline 重铸：快照执行器下跑空程序 per fixture，替代冷启动铸的
   baseline（`ASTERFUZZ_COV_BASELINE` / auto-baseline 机制不变，只换
   blob 来源）；
2. canary 全量过一遍快照执行器：`tools/canary.py` 的 35 个 case 必须复现
   `canary/known-divergences.json` 的每一签名——这是判定链在新底座上的
   端到端验收；
3. 历史 1a-1g 数字保持为冷启动纪元的历史；快照纪元新开一节，旧语料不
   迁移（语料本来就该由 mkseeds 按镜像重铸）。

## 七、施工阶段（每项可打勾）

### Phase 0：时间分解实测（已完成 ✅ 2026-10-12）

- [x] `tools/exec_decomp.py`：实测表与三个假设修正见 §五（冷启动 ~4.6 s
      非 7 s；teardown 负载敏感且快照省不掉；memsave 0.55 s 且 monitor
      必须单连接交互）。数字采自共租窗口（loadavg 15-21），切换默认前的
      验收计时须在独占窗口重跑。

### Phase 1：guest 侧改造（半天）

- [ ] INIT_SH 加 `[EXEC_START]` 标记；确认快照点（`[LS0_END]` 后）无其他
     副作用；重建 initramfs 与 ISO；冷启动回归 `tools/smoke.sh` 通过。

### Phase 2：快照铸造与单实例 smoke（一天）

- [ ] `tools/mksnap.sh`：fixture（fix0..fix4）逐个转 qcow2（`qemu-img
      convert`）、冷启动至快照点、`savevm snap0`、`qemu-img snapshot -l`
      验证；vdb 改挂 `snapshot=on`。
- [ ] 手工 loadvm 循环 smoke：同一程序连续两轮，console 从 `[EXEC_START]`
      起逐字节一致（时间戳除外）。

### Phase 3：executor.rs 的 SnapshotExec（两三天）

- [ ] `ASTERFUZZ_EXEC=snapshot` 模式：每 fixture 持久 QEMU、loadvm 循环、
      console 按标记切片 + 文件偏移探测。**冷启动路径保持默认与现状逐字节
      一致**，直至 Phase 4 验收门通过后才讨论切换默认。
- [ ] 等价性门（本方案的灵魂，全过才算数）：
  1. **快照等价**：同一程序，冷启动 vs loadvm 执行，`[EXEC_START]` 后
     console 一致、feature 集合逐字节一致；
  2. **回滚完备**：程序 A（写操作）→ 程序 B，B 的"loadvm 执行"与"B 的
     冷启动执行"console 与 feature 一致（抓 vda 脏写、页缓存残留）；
  3. **vdb 新鲜度**：连续两轮不同程序产出不同 `[SX]` 流（抓页缓存陷阱）；
  4. fixture 路由正确性：dirty 抽样的 5 个实例各就各位（`findings.json`
     的 `fixture`/`image_id` 字段与实例对应）。

### Phase 4：重校准与验收（一天）

- [ ] baseline 重铸（快照执行器空程序 per fixture）；
- [ ] canary 35 case 全量过快照执行器，签名与 `known-divergences.json`
      三向对账；
- [ ] `experiments/findkeep_ab.sh` 在新底座重跑一对臂，s/exec 实测分布（≥100 次）
      进 ledger。

### Phase 5：入账（半天）

- [ ] FINDINGS_LEDGER 新节：时间分解、等价性门结果、s/exec 前后对比、
      canary 对账；DESIGN_AND_ROADMAP P1 勾选。

## 八、风险与边界

- **loadvm 对定制 virtio 参数的兼容性**：`queue-size=64、
  request-merging=off` 等参数属于设备 vmstate，理论随快照回滚，但必须靠
  Phase 3 的等价性门实证，不许"理论上没问题"。
- **共享主机协调**：本机同时跑着 syzkaller 实例；5 × 1 GB 与其共存无碍，
  但 Phase 0/4 的计时测量应在独占时段做，否则数字混入外部负载。
- **不动的东西**：变异器、oracle、dedup、fixture 语义、迭代语义
  （P_DIRTY 抽样由"抽镜像"变为"路由到持该镜像的实例"）、A/B 开关
  全部保持。本方案只换计时的底座，不换测量的定义。
