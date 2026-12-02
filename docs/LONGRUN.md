# 长时间运行

一次 campaign 的预算是 boot 次数，每轮一次完整 QEMU 启动。实测：14 上约 22 秒一轮（`-accel kvm`），HPCCUBE 上约 40 秒（`-accel kvm`），122 上约 15 秒（`-accel tcg`，该机没有 `/dev/kvm`）。启动耗时取决于机器，无法从加速器直接推断。几个小时就是几百到一千轮。

## 预算是墙钟时间，不是轮数

轮数不是可靠的预算：一轮的长度取决于 guest 会不会挂死（上限 `BOOT_TIMEOUT_S`，150s），也取决于机器。
定时窗口只有一个截止时间，所以两个入口都接受 `-t <秒>`：

```bash
# Rust engine
asterafl -t 3600 -seed 1 -out $WD/out ...

# Python driver
python3 -m runner.main run -t 3600 --seed 1
```

`-t` 覆盖**整个**运行，包括 baseline 阶段和 seed pass。这两个阶段以前不计入：
engine 的 `-t 5` 实测跑了 217 秒然后报 `wall_s=0.0`——因为时钟是在 seed pass 之后才起的。
现在 `t0` 在进程启动时就起，`wall_s` 与 `-t` 是同一个量纲，可以直接比较。

`-n` 仍然可用：它是确定性的轮数预算，仓库里所有等轮数对比（A/B 覆盖率曲线、冻结语料重放）都依赖它。
它的墙钟上界是 `N * 150s`（每轮最多一个挂死超时），不是 `N`。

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
需要指定别的解释器时用 `ASTERFUZZ_PYTHON=/path/to/python3.11`。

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

## 每个实例一份工作目录

并行实例之间只允许共享只读文件（ISO、种子镜像、OVMF）。其余全部跟着 `ASTERFUZZ_WORKDIR` 走：

| 文件 | 用途 |
|---|---|
| `disk.img` | 本轮被测镜像 |
| `ops.img` | 本轮程序 |
| `console.log` | 本轮串口输出 |
| `qemu_stderr.log` | QEMU 启动失败的原因 |
| `mon.sock` | HMP monitor |
| `mc/` | 覆盖率 blob |
| `crashes/` | 崩溃现场 |

早先 `qemu_stderr.log` 放在 `ASTERFUZZ_ASTERINAS` 下，所有实例共用一个文件：一个实例删除它时另一个正在写，HPCCUBE 上 wd8 因此抛 `FileNotFoundError` 退出。现在它在工作目录里。

## sbatch 模板

```bash
#!/bin/bash
#SBATCH -p Agent0
#SBATCH -t 40
#SBATCH --cpus-per-task=8
#SBATCH -o /public/home/USER/camp/summary.log

BASE=/public/home/USER/camp
mkdir -p "$BASE"
cd /public/home/USER/asterfuzz
export PATH=/public/software/apps/anaconda3/2023.09/bin:$PATH
export ASTERFUZZ_ISO=$HOME/asterfuzz.iso
export ASTERFUZZ_SEED_IMAGE=$HOME/seed_ext2.img
export ASTERFUZZ_OVMF=$HOME/OVMF.fd
export ASTERFUZZ_ASTERINAS=$HOME
export ASTERFUZZ_QEMU=$HOME/qemu62/bin/qemu-system-x86_64
export ASTERFUZZ_CPU=host
export ASTERFUZZ_ACCEL=kvm
export ASTERFUZZ_SKIP_BUILD=1
export ASTERFUZZ_LLVM_PROFDATA=$(find $HOME/llvm-tools-nightly-* -name llvm-profdata | head -1)

ROUNDS=${1:-500}
for i in 1 2 3 4 5 6 7 8; do
  W=$BASE/wd$i
  rm -rf "$W"; mkdir -p "$W/mc"
  (
    export ASTERFUZZ_WORKDIR=$W
    export ASTERFUZZ_MINICOV=$W/mc
    export ASTERFUZZ_MON_SOCK=$W/mon.sock
    python3 -m runner.main run -n "$ROUNDS" --seed "$i" > "$BASE/log$i.txt" 2>&1
  ) &
done
wait
echo "== DONE =="
```

`ASTERFUZZ_SKIP_BUILD=1` 让驱动直接用预构建 ISO，不再找内核树编译 `sysexec`。

## 启动失败的处理

QEMU 没起来时串口是空的。这种轮次不进判定：没有 console 就没有内核行为可读，硬判会把镜像里每个路径都报成 `missing`。HPCCUBE 上被锁住的 `disk.img` 就是这样变成每轮十几条 L3 发现的。

现在的行为：

- `Executor.boot()` 返回第四个值 `launched`，等于 `bool(console.strip())`；
- 未启动的轮次打印 `[af] LAUNCH_FAIL round N (0.2s); not judged`，跳过判定，也不把该程序记为已跑过；
- 连续三次启动失败直接 `SystemExit`，因为那说明 harness 坏了，与内核无关。

配套的清理改了：QEMU 跑在 `sh -c 'cd ... && timeout N qemu'` 下面，直接子进程是 shell。`_kill_tree` 用 `os.killpg` 杀掉整个进程组（`start_new_session=True`），否则 QEMU 会活着继续持有 `disk.img` 的写锁，后面每一轮都在 0.2 秒内失败。

## 看什么

| 位置 | 含义 |
|---|---|
| `logN.txt` 的 `[NNN] ... new_feats= cov_total= queue= dur=` | 每轮的覆盖率增量、并集、队列长度、耗时 |
| `logN.txt` 的 `findings=` 行 | 结束时去重后的发现数 |
| `crashes/crashes.jsonl` | 每次崩溃一行：轮次、签名、父代 |
| `crashes/<round>_<idx>.{prog,img,console,txt}` | 某个签名第一次出现时的现场，可直接重放 |
| `LAUNCH_FAIL` | harness 层面的失败，与内核无关 |

一轮 `dur` 明显低于常态（0.2 秒）就是启动失败，不是跑得快。`ops=0/70` 同理：一条调用都没执行。

## 结束之后

崩溃现场在 `WORKDIR/crashes/`。先用 `tools/repro.sh <prog> <workdir>` 单独重放，确认签名仍在，再用 `tools/minimize.py` 缩减。

`WORKDIR/queue/` 里是本次运行保留的程序：`.prog`、`.txt`（可读形式）、`_meta.json`，扰动轮还带 `.img`。runner 没有“继承上次语料”的参数，这些条目作为现场记录保留；要续跑就从同一条命令重新开始（`--seed` 固定时轨迹可复现）。

Rust 引擎可以从已有语料续跑：`-seeds <dir>`。语料蒸馏用 `tools/cmin.py --features <dir-of-.feats> --apply <dest> --queue <src>`，其中 `.feats` 是引擎每轮 dump 的特征文件，runner 的队列不产出这些文件。

对照基线跑 `tools/canary.py --scratch <dir> --out report.json`，ISO、OVMF、种子镜像从 `SMOKE_ISO`、`SMOKE_OVMF`、`SMOKE_SEED` 读，或在命令行直接给。
