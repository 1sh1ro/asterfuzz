# 快照执行器设计：把 22 s/exec 压到 5-8 s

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

## 五、预期收益（待 Phase 0 实测校准）

| 成分 | 现状（估） | 快照后 |
|---|---|---|
| OVMF + GRUB + 内核冷启动 | ~7 s | 0（每 fixture 一次） |
| loadvm 恢复 | — | ~1-2 s（待测） |
| dd + 程序执行 + teardown | ~2 s | ~2 s |
| minicov blob memsave | 2.2 s | 2.2 s（不动，是地板） |
| llvm-profdata 解析 | ~1-2 s | ~1-2 s（不动） |
| oracle bridge（每轮 fork python3） | ~1-2 s | ~1-2 s（不动） |

**预估 6-8 s/exec（≈3×）**；路线图里的 ~3 s 对应的是 blind 臂（无 minicov
拖取与解析）。blob 拖取 2.2 s 是新地板——要再往下只能改内核侧（把 blob
直接写到盘上而不是 monitor 拖取），列为后续独立项，不阻塞本方案。

吞吐的真正意义不在数字本身：§1e 的裁决协议（n ≥ 20 对）从"一个下午"
压到"两三个小时"，findings 轴的复利实验才跑得起多个预算档位。

## 六、重校准（不重校准的快照化是假迁移）

覆盖计数器在 guest RAM 里，`loadvm` 把计数器一并回滚到快照点——即每次
exec 的 blob 自动携带 mount+LS0 的已花费计数，**语义与现在的 baseline
预扣完全一致**，且确定性保持（同一程序同一 fixture，计数器初态相同）。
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

### Phase 0：时间分解实测（先行，一天）

- [ ] `tools/exec_decomp.sh`：在冷启动日志里按标记计时——QEMU 起到
      `[X1]`、`[X1]` 到 `[LS0_END]`、dd 到 `[FDONE]`、monitor memsave、
      profdata 解析、oracle bridge 各占多少。第五节的表用实测数字替换。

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
- [ ] `findkeep_ab.sh` 在新底座重跑一对臂，s/exec 实测分布（≥100 次）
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
