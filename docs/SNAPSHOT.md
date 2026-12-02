# QEMU 快照模式

## 当前使用方式

Rust 引擎默认每轮冷启动。传入 `-snapshot` 后，引擎为每个 fixture 尝试启动一个
guest，并复用成功建立快照的 QEMU 进程。某个 fixture 的快照初始化失败时，
当前实现对该 fixture 回退到冷启动。启动日志的 `snapshot mode: X/Y guests up`
显示快照池可用情况。

KVM 和 TCG 由 `ASTERFUZZ_ACCEL` 选择，和是否启用快照独立。Python runner、独立
canary 和仓库的 nightly、weekly 引擎调用目前使用冷启动路径。
[引擎调度](../engine/src/main.rs) · [CI](CI.md)

Guest 里的 `SXBATCH` 可以在一次启动内执行多个程序。它共享挂载后的文件系统，
当前 trace 解析也会按 syscall 序号覆盖前一个程序的记录。因此批量模式用于实验，
逐条判定和逐条覆盖率需要各自的证据边界。常驻 guest 执行器由
[Issue #99](https://github.com/1sh1ro/asterfuzz/issues/99)跟踪。

## 状态与轮次边界

1. 引擎从基础 fixture 准备可写的 qcow2 文件系统盘，为同一台 QEMU 挂只读的 raw
   workload 盘。
2. Guest 打印 `[X0] up` 后，引擎暂停并保存快照。这个位置在挂载文件系统、预扫描
   以及读取 workload 之前，因此恢复后会重新生成 oracle 需要的轮前观测。
3. 每轮暂停 guest 并通过 QMP 请求 `loadvm`，恢复 guest 内存和文件系统盘的状态。
   宿主机写入并同步新 workload，然后继续 guest。只读 workload 盘在快照之外。
4. 引擎记录每轮串口起始偏移，按该轮范围取日志。轮后镜像在下一次恢复之前导出。
   启用 minicov 时还等待内核的覆盖率标记，再由 monitor 读回该轮的 profile。

[快照执行器](../engine/src/snapshot.rs) · [Oracle 的证据要求](ORACLE.md#轮次证据)

QEMU 打开 raw workload 盘时确定它的容量。引擎预分配磁盘，在每轮覆盖程序内容并保持
容量，同时把写入同步到磁盘。这样 QEMU 使用 direct I/O 读到的是本轮程序。

### 轮后证据

当前 init 脚本进入成功重挂载的分支后才打印 `[FDONE]`。目录扫描和校验和命令
的退出状态并未单独验证。快照导出需要本轮结束且转换成功，超时、进程退出或导出失败时
bridge 收不到轮后镜像。依赖目录清单的检查仍受串口解析完整性的限制。
[Guest init](../runner/main.py) · [当前解析限制](ORACLE.md#轮次证据)

### Guest 退出与恢复

`-no-shutdown` 使正常关机后 QEMU 保持可恢复。如果 QEMU 进程已经退出，下一次需要
该 guest 时，执行器会带上 `-loadvm` 从已有快照拉起新进程。超时与进程退出分别
记录。出现快照恢复错误时，轮次按执行失败处理。
[执行器](../engine/src/executor.rs)

运行日志中 `boots` 在冷启动和快照轮都会递增，表示执行次数。`deaths` 与
`recoveries` 用于观察进程退出及快照恢复。设定 `ASTERFUZZ_TRACE_ROUND=1`
可查看当前的停止、恢复、写程序、guest 执行和导出耗时。

## 隔离验证

仓库已有两种回归观测。连续八轮从同一快照创建同名目录，`mkdirat` 八次均成功。
在另一轮创建的 `/tmp` 标记，在下一次恢复后读不到。前者验证可写盘回滚，后者验证
上一轮的内存文件状态已经消失。批量模式下执行同样的目录创建，后续程序会收到
`EEXIST`。
[快照隔离检查](../tools/snapshot_isolation.py) · [原始记录](https://github.com/1sh1ro/asterfuzz/blob/ad05e945bc53a45ac4f15e33fa0d1b15996da863/docs/SNAPSHOT.md#隔离性检查)

## 历史测量

| 环境 | 项目 | 记录值 |
|---|---|---:|
| TCG，QEMU 6.2 | 冷启动 | 约 7.26 秒 |
| TCG，QEMU 6.2 | 30 个程序的快照运行 | 约 0.84 秒/程序 |
| KVM，QEMU 8.2.2 | 冷启动到 `[FDONE]` | 约 4.74 秒 |
| KVM，QEMU 8.2.2 | 快照一轮 | 约 0.83 秒 |
| KVM，QEMU 8.2.2 | 其中 `loadvm` | 约 0.22–0.26 秒 |

早期 KVM 实验中，开启 minicov 后单轮约 2 秒。随后对 monitor 等待和 profile 解析
分别做过优化，并让解析和下一轮 guest 执行重叠。表格及覆盖率耗时来自当时的实验条件。
[原始测量](https://github.com/1sh1ro/asterfuzz/blob/ad05e945bc53a45ac4f15e33fa0d1b15996da863/docs/SNAPSHOT.md#测量) · [覆盖率通道记录](https://github.com/1sh1ro/asterfuzz/blob/ad05e945bc53a45ac4f15e33fa0d1b15996da863/docs/SNAPSHOT.md#覆盖率通道)

并行 worker 各自维护 VM 池，常驻 guest 数量随 worker 和 fixture 数增加。
关于 worker、共享语料及报告见[引擎说明](../engine/README.md#workers-and-the-corpus)。
