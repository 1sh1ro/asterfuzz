# 长时间运行

一次 campaign 的预算是 boot 次数，每轮一次完整 QEMU 启动。实测：14 上约 22 秒一轮（`-accel kvm`），HPCCUBE 上约 40 秒（`-accel kvm`），122 上约 15 秒（`-accel tcg`，该机没有 `/dev/kvm`）。启动耗时取决于机器，无法从加速器直接推断。几个小时就是几百到一千轮。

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
    python3 -m oracle.main run -n "$ROUNDS" --seed "$i" > "$BASE/log$i.txt" 2>&1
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

`WORKDIR/queue/` 里是本次运行保留的程序：`.prog`、`.txt`（可读形式）、`_meta.json`，扰动轮还带 `.img`。Python 驱动没有“继承上次语料”的参数，这些条目作为现场记录保留；要续跑就从同一条命令重新开始（`--seed` 固定时轨迹可复现）。

Rust 引擎可以从已有语料续跑：`-seeds <dir>`。语料蒸馏用 `tools/cmin.py --features <dir-of-.feats> --apply <dest> --queue <src>`，其中 `.feats` 是引擎每轮 dump 的特征文件，Python 驱动的队列不产出这些文件。

对照基线跑 `tools/canary.py --scratch <dir> --out report.json`，ISO、OVMF、种子镜像从 `SMOKE_ISO`、`SMOKE_OVMF`、`SMOKE_SEED` 读，或在命令行直接给。
