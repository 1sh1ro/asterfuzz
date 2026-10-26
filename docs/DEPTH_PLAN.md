# 深度路线：把覆盖从"函数级饱和"推进到函数内部

> **定位**：覆盖率的"推深度"施工文档，与 `SNAPSHOT_EXECUTOR.md` 同级。
> 诊断部分的每个数字都来自 2026-10-12 的语料普查——fk2/off9 一小时的全部
> 603 条保留语料，用 `oracle/program.py` 自己的 `deserialize` 解析（主机
> 副本 `/tmp/fk2_off9_out/`）。相关账目：FINDINGS_LEDGER §1c/§1d/§1g/§1h/§5。

## 一、诊断：数据路径在语料里近乎灭绝

一小时 603 条保留语料的操作族计数：

| 族 | 计数 | | 族 | 计数 |
|---|---|---|---|---|
| setxattr | 597 | | read | **2** |
| truncate | 430 | | sendfile | **1** |
| openat | 412 | | write | **17**（最大字面量 −8） |
| removexattr | 404 | | lseek | **0** |
| mkdirat/unlinkat/renameat2 | 101/83/99 | | ftruncate | **0** |
| fgetxattr | 101 | | getdents64 | **0** |
| fallocate | 259 | | readv/writev | **0** |

种群是元数据操作支配的：数据路径操作族接近灭绝。这不是采样波动，是四堵墙
的机械结果，每堵墙都有代码与实测两重证据：

### 墙 1：lseek 物理不可达（三道门全关）

- **种子门**：`oracle/generator.py` 的 `_has_operand` 把 `FD_ANY` 映射成
  `FD_NONE` 再查 `p.fds()`，而 `Program.fds(kind)` 是 `f[2] == kind` 的精确
  相等过滤——没有任何 fd 的 kind 是 `FD_NONE`，检查恒假。带 `FD_ANY` 参数且
  在 `NEEDS_OPERAND` 里的 8 个调用因此**在 mkseeds 里永远生成不出来**：
  `lseek`、`fchmod`、`fchown`、`flock`、`fsetxattr`、`fgetxattr`、
  `flistxattr`、`fremovexattr`。（`_fd_arg` 本身对 FD_NONE 是对的——
  `p.any_fds()`——只有 `_has_operand` 这一处错。）实测：本地 4000 个生成
  程序 0 条 lseek；主机 `ab_seeds` 是 10 条**每条 1-4 个 op**的种子，同样没有。
- **split 门**：`engine/src/mutator.rs` 的 `FD_CONSUMERS`（18 个 fd 消费
  op，split 给返回 fd 的调用接后半段时用）**没有 lseek**。
- **insert 门**：引擎只插入 `path_touching()` 的模板；lseek 的表行是
  `8 lseek ait`，没有 `p`。

### 墙 2：整数字典天花板 ~4KB

`engine/src/mutator.rs` 的 `pick_int`（`INTERESTING` 16 个值，最大 4097）是
**所有**新插入调用参数和被变异参数的取值来源（`build_call` 与 `argument()`
都从这里画）。48KB（12 个直接块）与 4.05MB（12+1024 块，单→双间接边界）
两个磁盘布局边界上没有任何值可达。语料里 write 的字面量最大值是 −8
（`18446744073709551608`，即 `pick_int` 的负数抽样）。

### 墙 3：生长到不了双间接

单次写 ≤8KB（缓冲 8KB；12288 的抽样会短传输），`MAX_SYSCALLS=96` →
理论字面上限 768KB < 4.05MB。唯一的深跳是稀疏写 `lseek(2^31/2^33) + write`，
而它被墙 1 杀死。block_ptr_tree.rs 停在 17%（单小时）就是这两个事实的和。

### 墙 4：getdents64 缺 `count` 参数

`oracle/syscalls.py:319` 的模板只有 `[fd, dirp]`（真 syscall 是
`getdents64(fd, dirp, count)`），引擎表行同为 `217 getdents64 db`。每次调用
的 rdx 是垃圾值，返回 EINVAL/EFAULT——语料里 0 次出现正是因为它从未成功过。

### 推论

- §1c 的"镜像维度是装饰性的"是这四堵墙的**推论**：图像带 3.2MB/6MB/20MB
  实块文件和 600 字节 EA，但没有程序会读、会截断到深处、会写过大。
- §1d 与 §1f arm C 是反证：手写 reader（自带 `lseek`+`read`）在内容镜像上
  拿到 +52/+104 函数、features/boot 6.5-6.9（+20-29%）。形状一旦存在，
  内容就付钱。

## 二、S0：探针（本次执行）

12 条手写单 boot 探针 × 配对镜像，度量 = 相对**同镜像空程序 boot** 的
llvm-cov 行级增量（block_ptr_tree.rs / inode/dir/mod.rs / xattr.rs /
ext2/fs.rs 四个目标文件 + ext2 聚合 + 新函数数）。每条探针先在模型里
replay 校验再执行。`tools/experiments/depthprobe.sh`（探针与执行）、
`tools/depthcov.py`（报告汇总）。

| # | 探针 | 镜像 | 目标形状 |
|---|---|---|---|
| 1 | sparse_jump | pristine | `lseek(2^31)+write`、`lseek(2^33)+write`、`ftruncate(0)`：双/三间接 insert+free |
| 2 | grow_48k | pristine | 7×8KB 写跨 13 块界、offset 49152 读、截到 24576：单间接 insert/读/释放 |
| 3 | falloc_ind | pristine | `fallocate(0,0,49153)`：一调用跨入单间接，再截到 4096 |
| 4 | trunc_s49153 | sizes | 边界文件（13 块）的间接块读 + 释放 |
| 5 | read_dbl | bigfile | 6MB 文件 `lseek 5M` 读：双间接 lookup（§1d 对照组） |
| 6 | falloc_dbl | bigfile | `fallocate(0,0,4243457)`：一调用跨入双间接，再释放 |
| 7 | trunc_dbl | bigholes | 20MB 文件截到 4096：整棵双间接子树释放 |
| 8 | dir_churn | wide | 1500 项目录里 create×40 / unlink×20 / rename×8：目录块增长、槽复用、分裂 |
| 9 | xattr_sizes | xattr | `setxattr` 值 8/100/500/2000/4000B：内联与 EA 块边界（4000B 期望溢出错误路径） |
| 10 | getdents_wide | wide | 大目录 `getdents64`（预期直接暴露墙 4） |
| 11 | enospc | nearfull（新铸，<60 空闲块） | 连续写至 ENOSPC：balloc 失败与回滚 |
| 12 | read_ctl | pristine | 不存在路径的读（阴性对照，期望 ≈ 0 增量） |

基线：每个用到的镜像跑一次空程序 boot（7 次）。总计 19 次 boot。

### S0 结果（2026-10-12 执行）

12/12 探针在模型里 replay 通过；行数为覆盖行数（括号为文件覆盖率；文件
总行数：block_ptr_tree 687 / dir/mod 548 / xattr 440 / ext2-agg 4,787）。

| 探针 | 镜像 | block_ptr_tree | dir/mod | xattr.rs | 新函数 |
|---|---|---|---|---|---|
| sparse_jump | pristine | 118→**373** (54.3%) | 82→180 (32.9%) | 19→63 (14.3%) | +237 |
| grow_48k | pristine | 118→**393** (57.2%) | 82→180 | 19→63 | +239 |
| falloc_ind | pristine | 118→**393** (57.2%) | 82→180 | 19→63 | +232 |
| falloc_dbl | bigfile | 118→**403** (58.7%) | 82→180 | 19→63 | +229 |
| enospc | nearfull | 118→**501** (72.9%) | 82→180 | 19→63 | +244 |
| dir_churn | wide | 118→256 (37.3%) | 84→**336** (61.3%) | 19→31 | **+496** |
| xattr_sizes | xattr | 118→118 (+0) | 82→82 (+0) | 19→**310** (70.5%) | +141 |
| trunc_s49153 | sizes | 118→161 (+43) | +0 | 19→63 | +72 |
| trunc_dbl | bigholes | 118→155 (+37) | +0 | 19→63 | +64 |
| read_dbl | bigfile | 118→136 (**+18**) | +0 | +0 | +8 |
| getdents_wide | wide | **+0** | +0 | +0 | **+0** |
| read_ctl（阴性对照） | pristine | +0 | +1 | +0 | +1 |

对照行：§1g arm A（同一 pristine 镜像，整整 **1 小时** 462 boots）——
block_ptr_tree 343（50%）、dir/mod 406（74%）、xattr 349（79%）、
ext2 聚合 71.3%、fs 模块 33.1%。S0 的关键读数（每条机制都由 SX 轨迹核对）：

1. **稀疏跳成功**：`[SX 1] lseek r=2147483648 e=0`、`[SX 2] write r=8192
   e=0`、`[SX 3] lseek r=8589934592 e=0`——星绽 ext2 接受 2GiB/8GiB 偏移的
   稀疏文件，双/三间接的 insert 与 free 路径被真实走到。**一条 7 op 探针
   把 block_ptr_tree 推到 54.3%，超过整个模糊小时的 50%。**
2. **ENOSPC 是最大单矿**：近满镜像（free 29 blocks）上写 192KB，第 18 次
   写起连续 `[SX] write r=-28 e=28`。27 op → block_ptr_tree 72.9%
   （+383 行，比小时多 158 行）、ext2 聚合 54.4%。分配失败与回滚路径是
   当前最大的未覆盖矿脉。
3. **目录深度在 churn**：1500 项目录上 40 create / 20 unlink / 8 rename →
   dir/mod 61.3%（+252 行），一条探针逼近小时的 74%；+496 新函数为全表之最。
4. **xattr 深度在值尺寸**：8/100/500/2000/4000B 五次 setxattr → xattr.rs
   70.5%（+291 行），逼近小时的 79%。
5. **读便宜、写/分配贵**：6MB 文件 `lseek 5M` 读只有 +18 行（复现 §1d 的
   +8 函数）——深度集中在 mutation 一侧，lookup 是薄路径。
6. **getdents64 = +0**，除阴性对照外唯一全零探针：`[SX 1] ? r=0 e=0`
   （缺 count → rdx=0，"读 0 条"）。墙 4 由测量确认，修复列 S1。
7. 阴性对照合格（+1 行）。

工程备注（探针脚本的坑）：引擎的 auto-baseline 会在每个 run 里先跑一次
空程序 boot，脚本必须取**最后一个** dump（或设
`ASTERFUZZ_COV_AUTOBASELINE=0`）。第一版取 `mc/1.raw` 拿到的正是自动基线
的空 boot blob，结果全表 +0——已修进 `tools/experiments/depthprobe.sh`。

**结论**：四个目标文件各自的深矿都有一条 3-27 op 的形状直达，而这些形状
在当前 corpus 里物理不存在（墙 1-3）；S1 的优先级按实测重排为——可携带
这些形状的种子与字典（稀疏跳/跨界 fallocate/超 12 块写序/大 xattr 值）
先于镜像池；镜像池里 nearfull 与 wide 收益最大（enospc 与 dir_churn）。

## 三、S1：修复清单（每项一行级，除注明外）

1. `oracle/generator.py` `_has_operand`：`FD_ANY` 改用 `p.any_fds()`。
2. `engine/src/mutator.rs` `FD_CONSUMERS` 补 `lseek`；split 的
   fd 来源要按"返回的是描述符"判断（lseek 返回 off_t，其后续 split 应跳过
   或改用其 fd 参数——实现时加保护，否则 `write(fd=offset)` 是纯 EBADF）。
3. `pick_int` 的 `INTERESTING` 扩为磁盘布局边界：
   `{12287,12288,12289, 49151,49152,49153, 4243455,4243456,4243457,
   4194304, 2^31, 2^63−1}`（表里 Int 不区分 LEN/OFF；理想是按 syscall+位置
   给字典，最小版先进公共字典）。
4. `oracle/syscalls.py` getdents64 补 `ArgSpec("count","LEN")`；重生成
   `syscalls.txt`（引擎表由 Python 表导出，导出脚本与流程见 engine/README）。
5. 种子重生成（mkseeds，24 op 以上）+ `depth_seeds/`：把 S0 验证有效的形状
   固化成"镜像×程序"配对种子（种子必须钉在它读得懂的镜像上）。

### S1 执行结果（2026-10-12）

五项全部落地：`_has_operand` 的 FD_ANY 改读 `any_fds()`；`FD_CONSUMERS`
补 `lseek`；`split_call` 增加 `FD_RETURNERS` 保护（lseek 的 offset、
getdents64 的字节数不再被当 fd 塞给后续调用）；`pick_int` 字典 16→29
（加入 12288/49152/4243456 边界族与 2^31/2^32−1/2^63−1 稀疏偏移）；
getdents64 补 `count`，主机表行改为 `dbi`。pytest 273 通过；主机引擎
重编（13.7 s）；`experiments/findkeep_campaign.sh` 增加 `SEEDS` 覆盖。

种子重建：mkseeds 对 v2 镜像重生成 10 条 × 24 op（旧 `ab_seeds` 是
1–4 op 的种子），外加 `churn_many.prog`（83 op：/many 上 30 create +
15 unlink + 8 rename）与 S0 三条探针种子（sparse_jump / grow_48k /
falloc_ind）。本地 600 程序统计：lseek 出现于 **35%** 的程序（107/600 带
≥2^31 的偏移），read/write/ftruncate/f\*xattr ~45%，getdents64 9.5%。

冒烟（`TAG=smoke SEEDBASE=90`，420 s 预算，1 对实例）：

- **58 个 boot：functions_covered=5548（fuzzer_added +892）、
  features=11061（+2971）、25 findings、dumps 58/58**——已经超过旧
  campaign 最好实例（fk2/off9，458 boots：5514 / +858）。
- 种子 pass 本身即解锁：`churn_many` 一条 +466 函数；`sparse_jump`
  单 boot +137 features（深 insert 是少数函数、多条 region 的形状）。
- 语料操作族普查（新 58 boots vs 旧 fk2/off9 的 458 boots）：

| 操作 | 旧（603 条语料 / 1 h） | 新（78 条语料 / 58 boots） |
|---|---|---|
| lseek | 0 | **50** |
| ftruncate | 0 | **46** |
| getdents64 | 0 | **14** |
| readv + writev | 0 | **56** |
| read | 2 | **32** |
| write | 17 | **63** |
| sendfile | 1 | **16** |
| flock | 0 | **57** |
| fchmod + fchown | 0 | **47** |

- getdents64 定点验证：三参数探针 `[SX 1] r=456 e=0`（修复前永远 `r=0`），
  但单探针行覆盖 **+0**——readdir 路径本就在 harness `ls -laR` 的地板里；
  它的价值在"边改边读"的组合形状。

arm D 已启动（`TAG=dep1 SEEDS=depth_seeds SEEDBASE=100`，10 对 × 3600 s，
20 实例并行），验收按 §五。

## 四、S2：镜像池与覆盖门

- 用 `tools/mkgeom.py` 铸"深度池"：nearfull（ENOSPC）、碎片空闲、大目录、
  6MB/20MB 实块、大 xattr、边界尺寸组（已有 `sizes.img`）。
- 池子的选择门从"命名字段变了"换成**深度探针覆盖率增量**——§1c 自己给出
  的结论，现成机制：`experiments/geom_calib.sh` + `ASTERFUZZ_COV_BASELINE` 的
  per-image 预扣。
- A/B 用的 fixture 池从"5 个无内容扰动"换成 pristine + 内容池（arm C 已
  验证过该配置能付钱）。

### S2 执行结果（2026-10-12）

池已铸（`tools/experiments/mkdepth_pool.sh`），关键设计是**同树**：四个变体全部从
campaign 实际启动的 `seed_ext2.img` 生成，语料里的路径参数不失效——arm C
的教训是异树镜像会把大多数程序变成 ENOENT：

| 镜像 | 内容 | 空闲块 |
|---|---|---|
| fix0 | pristine 拷贝 | 339 |
| fix1 | nearfull（连续填充） | **29**（ENOSPC 必撞） |
| fix2 | bigdir：/many +1400 项 | 334（inode +1400） |
| fix3 | bigdeep：/d1/big1 换成 4.3 MB 实块（跨 4,243,456 B 单→双间接界） | 63 |

四张全部 e2fsck 干净；选择门即 S0 的测量（nearfull=最大单矿、bigdir/churn
=dir 深矿、bigdeep=free 深路径），per-image 预扣由 auto-baseline 自动完成
（启动日志：`one empty-program boot per fixture (4 of 4)`）。

① xattr 缺口同步补齐：`_xattr_value` draws 0..4096（4064 = 一块减 EA 头），
且 `_reconcile_xattr` 让声明 size 与 value 长度对齐（778 调用零失配）——
生成器不再把"内核读到的值"和"模型看到的值"分开。

冒烟（`TAG=dpsmoke`，420 s，SEEDS=depth_seeds2）：**48 boots → 5,671
函数 / +1,017**，比 S1-only 冒烟（58 boots → 5,548 / +892）更快到更高。

arm E = S1 + ① + S2 全量，已启动（`TAG=dep2 SEEDBASE=300`，10 对 × 3600 s，
`POOL=depthfx`、`SEEDS=depth_seeds2`），验收同 §五。

### arm E 结果（S1 + ① + S2 全量，2026-10-12，TAG=dep2）

10 对 × 3600 s、20 实例、**5,757 boots**（286/290，12.4-12.6 s/exec——内容
镜像略慢于 S1-only 的 10.9-11.8 s/exec，幅度比 arm C 的教训小）；hangs
32/5,757（0.56%）；1 个截断 dump（`coverage_dumps=283/284`，引擎记账诚实）。

配对（on − off）：corpus **+40.8（10/10）**、findings **+12.0（8/10，
sd 17.1）**、fns_added +59.5（7/10）、features_added +656（8/10）。findings
均值 on 84.2 / off 72.2，比 arm D（64/71）与 arm A（30/28）都高一截——
语料换血后信号变强；但 +12.0 在 1 小时预算下仍不宣称规则有效（sd 17，
1 h 判词不变），只说明新 corpus 把差异放大了。

单实例最好：`dep2_on7` = **5,849 函数（+1,195）**；前四名连续落在
5,840-5,849（arm D 最好 5,748，arm A 5,553，fk2 5,514）。

四目标文件行覆盖（全量 blob 合并，arm E 两实例）：

| 文件 | arm A | arm D（S1-only） | **arm E**（on7 / on4） |
|---|---|---|---|
| block_ptr_tree.rs | 343 (50%) | 534-561 | **561 / 530（81.7% / 77.2%）** |
| inode/dir/mod.rs | 406 (74%) | 411-418 | **445 / 437（81.2% / 79.7%）** |
| xattr.rs | 349 (79%) | 259-260 (59%) | **386 / 375（87.7% / 85.2%）** |
| ext2 聚合 | 71.3%（未覆盖 1,375） | 77.4%（1,082） | **81.6% / 80.1%（879 / 955）** |
| fs 模块 | 33.1% | 35.6% | **36.9% / 36.6%** |

读数：

1. **xattr 缺口被 ① 完全追回并反超**：59% → 87.7%（386 行，全库最高单文件
   覆盖率）。`_xattr_value` 边界 draws + size/value 对齐 + S2 池三者叠加。
2. **dir/mod 从 418 推到 445**（+27 行）：bigdir 镜像上的 churn 形状付钱了。
3. **ext2 未覆盖行只剩 879**，相对 arm A 减少 36%；block_ptr_tree 剩余
   126 行、dir/mod 剩余 103 行、xattr 剩余 54 行——四个数字都已经进入
   "错误/边界分支收尾"区间。
4. 详细配对账等原始 artifacts 在 `/home/ubuntu/af14/dep2_*/`、合并报告
   `dep2_on{4,7}/rep_hour.txt`。

## 五、S3：arm D 与验收

- arm D = S1 修复 + 新种子 + S2 池，与 arm A 同预算（1 小时 × 10 对）。
- 指标：四个目标文件的行覆盖（llvm-cov，`tools/depthcov.py`）、
  features/boot（arm C 的 6.5-6.9 为参照）、落在这些路径上的新 finding。
- 通过线（先定后测）：block_ptr_tree.rs 行覆盖 ≥2×（对照 arm A 的
  118→343 一小时轨迹），dir/mod.rs ≥1.5×。

### arm D 结果（2026-10-12，TAG=dep1，S1-only）

10 对 × 3600 s、20 实例并行，`SEEDS=depth_seeds`、`SEEDBASE=100`。
注意本 arm 只含 S1（S2 内容镜像池未做）。主机共租 loadavg ~29，每实例
273-352 boots（均值 317，10.9-11.8 s/exec），合计 **6,342 boots**；
hangs 40/6,342（0.63%，fk2 窗口是 0.06%——新形状里的极值参数偶尔让
guest 走满 boot_timeout，仍 <1%）。

覆盖（done 行均值，20 实例）：**fuzzer_added 函数 1,006（on）/ 1,012
（off）**，旧两个 campaign 是 758 / 716；**features_added 4,624 / 4,732**，
旧 2,478 / 2,428（≈1.9×）；findings 64.0 / 71.4，旧 47 / 48.8。单实例最好
`dep1_on7` = **5,748 函数（+1,092）**——已超过旧 16 实例并集（5,665）。

四目标文件行覆盖（**全量 blob 合并**，两个最好实例）：

| 文件 | arm A（1 h，旧） | dep1_on7 | dep1_off7 | 未覆盖行变化 |
|---|---|---|---|---|
| block_ptr_tree.rs | 343 (50%) | **534 (77.7%)** | **561 (81.7%)** | 344 → 153 / 126（**−56~63%**） |
| inode/dir/mod.rs | 406 (74%) | 418 (76.3%) | 411 (75.0%) | 142 → 130 / 137 |
| xattr.rs | 349 (79%) | 259 (58.9%) | 260 (59.1%) | 91 → 181 / 180（**退步**） |
| ext2 聚合 | 71.3% | **77.4%** | **77.5%** | 1,375 → 1,082 / 1,075（−21%） |
| fs 模块 | 33.1% | 35.6% | 35.8% | — |

读数：

1. **block_ptr_tree 的 insert/free 深路径被真正打开**：从 50% 到 78-82%，
   剩余只有 126-153 行（多为错误/边界分支）；ext2 未覆盖行整体减掉约
   300 行（1,375 → ~1,080）。通过线的"添加行数翻倍"口径（+225 → +450）
   达到 93-98%（dep1 为 +416 / +443）；"总行 2×"口径不可达——文件只有
   687 行。
2. **xattr 退步，原因已知**：arm A 的语料是病态的 xattr 偏置（597/603
   条带 setxattr），新语料 rebalance 后 xattr.rs 掉到 59%。而 xattr 写侧
   的深路径要的是**大 value 尺寸**——生成器的 `_xattr_value` draws 仍是
   {0,1,4,8,16,64}（S0 的 xattr_sizes 探针单 boot 就到 310 行）。这是
   S1 留下的缺口，进后续项：扩 value draws，或把大值 xattr 固化进
   depth_seeds。
3. **dir/mod 只 +3%**：arm A 已到 74%，churn 形状的边际小；dir 侧的
   深矿（entry 分裂/槽复用）在 76% 附近见顶，与 S0 的 dir_churn 探针
   （61%）叠加后的实际位置一致。
4. keep 规则在新语料上：corpus +17.5（9/10）与旧结论一致；findings
   −7.4（2/10）、features −108（4/10）都在 1 h 噪声内——**1 h 判词不变**，
   晚上的复判仍需过夜窗。

后续项（按收益排序）：① xattr value draws 扩容（缺口明确、改动一行）；
② S2 内容镜像池（nearfull 已在 S0 证明是最大单矿；wide/xattr 镜像
进池并过覆盖门）；③ 用 dep1 的语料并集重算一遍全 campaign 行覆盖，
确认 ext2 聚合的天花板移动。

### 现场运行的 integrity 分歧归因（2026-10-12，已结案）

第一个 10 分钟现场运行冒出 **9 个 L3 完整性分歧**（旧 campaign 十小时
只有 1 个反复出现的），当时列为重点嫌疑。逐个重判（`oracle.check` 对
每个原始程序 + 它自己的 console 重放）后**全部结案为 L2 级联噪声**：

- 每个程序的 `l2_desynced_at` 都有值（分歧点 op 2-21，正是那些新形状的
  errno 分歧）——模型终态是从内核从未有过的状态重放出来的；
- 两个最硬的嫌疑各做了最小复现：`fallocate(49,153)` 与对 5 路硬链接的
  写入，**会话内 size 正确、经 harness 自己的 sync/umount/remount 后
  依然正确**（49,153 / 16,384 都在）——内核没有丢数据；
- 其中一个程序的内核列表甚至**带着 finding 声称缺失的值**（LS1 里
  hard2 = 14,554，而 finding 说"!= 100"的另一侧是模型的虚构状态）。

这暴露并修复了一个 harness 缺陷（FINDINGS_LEDGER §5）：L3 的模型比对
只对 hang/crash 门控，没对 L2 失同步门控。现在
`_integrity_finding_due` 三重门控（hang/crash、L2 失同步、扰动镜像），
4 个单测；主机同步后 int38/int35 重判：integrity finding 抑制、L2 保留。

现场运行 29 个签名的最终归因：**1 个 canary 真 bug 复现**
（fallocate:95:0）+ 2 个已知模型家族 + **~13 个新形状 errno 分歧**
（lseek/readv/writev/ftruncate/f-\*xattr/linkat 族——模型还没学过这些
形状的语义，是模型侧待办）+ **9 个级联噪声**（本节，已由门控消除）。
真正的"新 finding → 新 bug"判定仍需模型补齐新形状语义之后才能做——
这是下一个自然任务。

### 语义补全与 shadow replay（2026-10-12，完整实现）

**模型语义修复**（`oracle/model.py`，每项都有单测，全套 302 通过）：

1. **描述符编号镜像 + stdio**：Fd 带内核编号，0/1/2 是 console（char），
   open 自低向空分配；fd 位置的字面量与"变量字节里的 fd 号"都经编号表
   解析。消除 close:9:0 / lseek:9:29 / ftruncate:9:22 / fsync:9:22 /
   fchmod:9:0 / fchown:9:0/9:22 / fchmodat:9:20 / readv:9:22 / write:9:0
   / write:9:14 / readlinkat:9:20 / fchownat:20:22 等 EBADF 族。
2. console 语义：write 成功、read EOF、lseek ESPIPE、ftruncate/fsync/
   fallocate EINVAL、fchmod/fchown root 成功否则 EPERM。
3. openat 对已存在目录带 O_CREAT → EISDIR（openat:0:21、openat:21:13）。
4. lseek 对非 regular → ESPIPE（fifo 一直被记成 file）。
5. linkat flags 词校验（0/AT_SYMLINK_FOLLOW/AT_EMPTY_PATH 之外 EINVAL）
   （linkat:0:22/1:22/2:22）。
6. statx flags 词校验（statx:0:22）。
7. setxattr 族顺序：size<0 ERANGE → **size>65536 E2BIG** → flags 非法
   EINVAL → 名字 → 权限（fsetxattr:22:7、fsetxattr:61:22、setxattr:0:22）。
8. xattr 权限序：system./trusted. 写非 root → EACCES 先于名字查找
   （fremovexattr:22:13）；user.* 读无权限 → EACCES 先于 ENODATA
   （fgetxattr:61:13）。
9. read/write 的 count 超出缓冲映射 → EFAULT（read:0:14、write:0:14、
   write:9:14）；utimensat 的 32 字节 timespec 超出变量映射 → EFAULT
   （utimensat:0:14）。
10. mkdirat 的 '..' 改为**逐段解析**：中间段不存在 → ENOENT、是文件 →
    ENOTDIR（mkdirat:0:2）。

**shadow replay**（同文件 `ShadowReplay`/`shadow_tree` + `oracle.check`
接线）：L2 失同步后，用内核自己的应答（parse_sx 的 errno/ret）从 base
树重建"内核真实的最终状态"，L3 的模型比对改对 shadow 树进行——门控从
"失同步即静默"变成"失同步但有 shadow 则继续判"。影子无法解释的程序
（fd 不可归因、RENAME_WHITEOUT 等）保持静默。重判四个运行的全部程序：
integrity finding 从"0（静默）"恢复为 **81 条 shadow 支持的可信记录**
（21 个独立签名——这些现在是**真实的持久化分歧线索**，待归因）。

**重判总账**（4 个运行的每一条 finding 重过）：unique L2 签名
**61 → 53，消除 29**（全部是模型侧错账，清单见上）；保留 **53 个中的
32 个旧签名 + 若干新签名作为内核分歧积压**，其中明确候选：
lseek SEEK_DATA/SEEK_HOLE → EINVAL（Linux ENXIO）、mknodat S_IFLNK →
EPERM（Linux EINVAL）、ftruncate:0:27（EFBIG 上限未定性）、
setresgid:0:1（setres\* 缺陷族）、removexattr:13:95 等。

## 六、正交与风险

- **快照/预算不换深度**：15× boot 只买 +2% 函数；深度靠形状。快照的收益
  是"更多形状组合的尝试次数"，排在 S1-S3 之后。
- **L2 模型噪声先修**（setresuid 家族、fd 处理），否则深路径产出的新签名
  会被已知模型缺陷淹没。
- 风险：ENOSPC/大目录镜像会拖慢 boot（arm C 教训：340-432 boots vs 463）；
  稀疏 2GB 文件的 L3 重挂载/列举只走元数据，预期无影响但要实测（S0 探针
  1 的第 5 个 op 之后就看得到）。`2^62/2^63` 的量级可能被内核截为 EFBIG——
  S0 会给出答案，用 2^33 作为三间接试探。

### VFS 层对账（2026-10-13，dep2_on7 全量合并报告 + 空程序地板对照）

`fs/vfs/` 16 个文件、3,836 行、覆盖 **48.4%**（missed 1,980；空程序地板
missed 2,511——一小时程序推掉 531 行，其中 dentry.rs 435→195 贡献最大）。
缺口结构与 fs 模块同构，分三类：

| 类别 | 行数 | 内容 |
|---|---|---|
| 零入口 | ~780 | inotify.rs 331 行 **0%**、range_lock 311 行 3.8%（无 `fcntl(F_SETLK)`）、notify/mod.rs 138 行——表里没有这些 syscall |
| 无 mount 入口 | ~304 | path/mount.rs 197（现覆盖全是 boot 自挂载）、mount_namespace.rs 107——沙箱化后才可开 |
| 核心深路径 | ~570 | path/mod.rs 239、resolver.rs 177、dentry.rs 195、fs_apis/inode.rs 151——symlink 长链、NAME_MAX 组件、跨挂载解析、dentry 重验证 |

已写入 Roadmap（`DESIGN_AND_ROADMAP.md` §五）：P1 增"入口缺口五族 +
VFS 深路径形状"，P2 增"mount 沙箱 + 伪 fs 暴露 + 覆盖积压归因"。
