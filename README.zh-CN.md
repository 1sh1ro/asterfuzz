# AsterFuzz

AsterFuzz 为 [Asterinas](https://github.com/asterinas/asterinas) 文件系统测试磁盘镜像和
系统调用程序的组合。Rust 引擎在 QEMU 里执行 ext2 用例，Python oracle 根据这一轮的证据
判断结果。Python 参考驱动还支持 exFAT。

[English](README.md) · [文档索引](docs/README.md)

## 工作方式

- **镜像。** ext2 引擎由种子镜像构建或加载 fixture 池，也从种子镜像提取路径池，
  供生成文件系统调用的参数。
- **程序。** 引擎编辑有序的系统调用列表。Guest 执行器读取
  [AFS1 线格式](docs/PROGRAM_FORMAT.md)，记录每次调用的返回值和 errno。
- **覆盖率。** 插桩后的 guest 提供 LLVM minicov profile。宿主机通过 QEMU monitor
  读取数据，提取特征用于语料反馈。这条收集路径同时支持 KVM 和 TCG。
- **判定。** [Python oracle](docs/ORACLE.md) 检查崩溃和挂死、模型预期的 errno、
  文件系统状态及块分配账目。各检查有各自的证据要求。L5 掉电一致性已注册，
  当前在离线检查中验证。运行产生的是待复核的发现项。[发现记录](docs/FINDINGS_LEDGER.md)

## 运行

| 入口 | 用途 | 当前 VM 行为 |
|---|---|---|
| [Rust 引擎](engine/README.zh-CN.md) | ext2 主驱动 | 默认每轮冷启动。使用 `-snapshot` 时，有快照的 fixture 每轮恢复已有 guest。 |
| [Python runner](runner/README.md) | 参考驱动及 exFAT 支持 | 每轮冷启动。 |
| [Canary](docs/CI.md#l1-差分-canary) | 回放仓库中的回归用例 | 每个用例冷启动。 |

构建、fixture 和配置见[引擎运行说明](engine/README.zh-CN.md#运行)。生成种子镜像和
离线检查见[工具索引](tools/README.md)。

Rust 引擎和 Python runner 用 `ASTERFUZZ_ACCEL` 选择 KVM 或 TCG。
[快照模式](docs/SNAPSHOT.md)单独管理 VM 的复用。常驻 guest 执行器及两种模式的
迁移方案见 [Issue #99](https://github.com/1sh1ro/asterfuzz/issues/99)。

### 用 LKL 跑固定 ext2 回归

这项可选回归让 Asterinas 和 Linux Kernel Library（LKL）分别执行三条固定程序，
覆盖打开并关闭文件、调整文件长度、创建并删除目录，每一步都比较两边的 errno。
Asterinas 一侧复用 canary 的 guest ISO、OVMF 固件和 ext2 种子镜像。Linux 一侧需要单独构建的 `liblkl.so`。

在装有内核编译工具链的 Linux 主机上，从 AsterFuzz 仓库根目录执行以下命令。
命令将指定版本的 LKL 下载到新建的同级目录 `../lkl-linux`，只需构建一次。[LKL 上游构建说明](https://github.com/lkl/linux/blob/d0f76a77e8c2ca68bd7d96190b8da09040eab072/Documentation/lkl/lkl.txt#L28-L46)

```sh
git init ../lkl-linux
git -C ../lkl-linux fetch --depth=1 https://github.com/lkl/linux.git d0f76a77e8c2ca68bd7d96190b8da09040eab072
git -C ../lkl-linux checkout --detach FETCH_HEAD
make -C ../lkl-linux/tools/lkl -j4
export LKL_LIB="$(realpath ../lkl-linux/tools/lkl/lib/liblkl.so)"
```

已有这个库时，把 `LKL_LIB` 设为库文件的绝对路径即可。将 `SMOKE_ISO`、`SMOKE_OVMF`、
`SMOKE_SEED` 分别设为 canary ISO、固件和 ext2 种子镜像的文件路径，然后在 AsterFuzz
仓库根目录运行。下面使用 KVM，使用软件模拟时可将 `--accel kvm` 改为 `--accel tcg`。

```sh
python3 -m tools.lkl_regression --lkl-lib "$LKL_LIB" \
  --iso "$SMOKE_ISO" --ovmf "$SMOKE_OVMF" --seed "$SMOKE_SEED" --accel kvm
```

输出逐步列出两边的 errno。退出码 `0` 表示所有步骤一致，`1` 表示有差异，`2` 表示证据不全。
