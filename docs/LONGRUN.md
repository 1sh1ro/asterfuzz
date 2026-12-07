# 长时间运行

Rust 引擎的构建和参数见[引擎说明](../engine/README.zh-CN.md)。
默认每轮冷启动，传入 `-snapshot` 后优先使用 fixture 的快照。Python runner
每轮冷启动。[执行模式与历史耗时](SNAPSHOT.md)

## 预算是墙钟时间，不是轮数

轮数不是可靠的预算：一轮的长度取决于 guest 会不会挂死（上限 `BOOT_TIMEOUT_S`，150s），也取决于机器。
定时窗口只有一个截止时间，所以两个入口都接受 `-t <秒>`：

```bash
# Rust engine（-kernel 和 -initrd 必填，产物来自 tools/build-kernel.sh 和 tools/build-initramfs.sh）
asterafl -t 3600 -seed 1 -workdir "$WD" \
    -kernel "$AF/engine/target/asterinas.elf" \
    -initrd "$AF/engine/target/initramfs.cpio.gz"

# Python driver（仍从 ISO 启动，不受引擎改动影响）
python3 -m runner.main run -t 3600 --seed 1
```

`-t` 覆盖**整个**运行，包括 baseline 阶段和 seed pass。这两个阶段以前不计入：
engine 的 `-t 5` 实测跑了 217 秒然后报 `wall_s=0.0`——因为时钟是在 seed pass 之后才起的。
现在 `t0` 在进程启动时就起，`wall_s` 与 `-t` 是同一个量纲，可以直接比较。

引擎没有轮数预算。不写 `-t` 时运行没有结束条件，按 Ctrl+C 停止：引擎会停掉当前 guest、
打印汇总后以 0 退出，连按两次则立即结束。多 worker 时调度器会把停止转给每个 worker。
需要固定工作量做等量对比时（A/B 覆盖率曲线、冻结语料重放），固定 `-seed` 和 `-t`，并在同一台机器上比较。

### 预算到点时留下可读的结果

被预算打断的运行必须留下它已经拿到的结果，否则一次定时 campaign 结束时什么也留不下：

* Python driver 每轮写一次 `run_report.json`（`findings` / `unique_bugs` / `rounds` / `elapsed_s` / `oracles`），
  并在退出前打印 `[af] done` 和逐 oracle 记分板。
* Rust engine 打印同样的逐 oracle 记分板：

  ```
  [afl] oracle status over 18 round(s):
  [afl]   l1.crash             L1  applied  rounds 18   findings 0    gate: always
  [afl]   l4.leak              L4  skipped  rounds 18   findings 0    gate: boot finished + strict image + both images
  [afl]   l5.crash-consistency L5  INACTIVE rounds 18   findings 0    gate: power cut + strict image + model
  ```

  `applied` / `skipped` / `INACTIVE` 三态必须区分：**INACTIVE** 表示这个 oracle 在当前构建里根本不可能触发，
  `skipped` 表示它这一轮的门没开。两者和「跑了但没发现」在日志里长得一样，就是缺陷本身。

### 引擎的 Python 依赖

bridge 需要 Python ≥ 3.10（oracle 用了 `X | None` 注解）。engine 在 spawn bridge 前检查版本，
过低就带名字报错退出，而不是让每一轮都报「oracle failed rc=1」。
引擎从 `PATH` 查找 `python3`。

### `deaths=` 必须是真的

冷启动没有常驻 guest，但「常驻 guest 不存在」不等于「guest 没死」。
kernel 打完 `[FDONE]` 才算活着：boot 说了话但没到 `[FDONE]`、也没超时，就是死了。
以前这里无条件报 `dead: false`，于是 40 次 boot、40 次 panic 的 campaign 报 `deaths=0`。

三个计数器分相位：`baseline_deaths`（baseline 阶段）、`seed_deaths`（seed pass）、`loop_deaths`（mutation loop），
加起来是 `deaths`。

### 启动失败要报真正的原因

QEMU 启动失败时 stderr 第一行往往是加速器的 feature warning（`host doesn't support requested feature: CPUID...`），
真正的原因在后面几行。engine 现在在 stderr 里找**致命行**（镜像打不开、拿不到锁、选项不认识），
找不到才退而显示 warning。两个 engine 共享一个工作目录时，真实原因就是 `disk.img` 的写锁争用。

## 工作目录

独立运行可共享只读的内核 ELF、initramfs 和种子镜像。为每次运行指定独立的 `-workdir`，结果写入其中的 `out/`。单 worker 的运行磁盘位于工作目录；多 worker 时，第 N 个 worker 的运行文件、结果和原始覆盖率 profile 分别位于 `wN/`、`out/wN/` 和 `mc/wN/`。
[Rust 配置](../engine/README.zh-CN.md#参数) · [Python 配置](../oracle/config.py)

## 运行日志

| 信号 | 含义 |
|---|---|
| `boots=`（Rust） | 已执行的轮次，包含快照恢复后的轮次 |
| `coverage_dumps=`（Rust） | 成功与预期的覆盖率导出数 |
| `deaths=`、`recoveries=`（Rust） | 常驻快照进程退出和恢复的计数 |
| `LAUNCH_FAIL`（Python） | 本轮没有可供判定的 console |
| `qemu_stderr.log` 或快照 guest 的 `*.qemu_stderr.log` | QEMU 启动诊断 |
| `distinct_findings=`（Rust）或 `unique_bugs=`（Python） | 去重键数量，可据此定位待复核的发现 |

判断启动失败时，优先使用执行器状态、串口和 QEMU stderr。每轮耗时会随工作负载和
机器变化。Python runner 连续三次启动失败时中止运行。
[Python 运行循环](../runner/main.py) · [Rust 执行器](../engine/src/executor.rs)

## 产物

引擎用 `-seeds` 读取已有语料。入队的 `.prog` 和 `.feats` 可用
`tools/cmin.py` 蒸馏。Python runner 的 `queue/` 保存自己的程序和元数据，
与 Rust 的覆盖率文件布局不同。Python runner 的首次崩溃签名及现场在
`WORKDIR/crashes/`。[工具索引](../tools/README.md)

[历史 sbatch 模板](https://github.com/1sh1ro/asterfuzz/blob/ad05e945bc53a45ac4f15e33fa0d1b15996da863/docs/LONGRUN.md#sbatch-模板)使用 Python runner 和当时
的集群路径。
