# 文件系统目标清单：tag、能不能测、怎么测、用哪些 oracle

本文给出每个文件系统的**状态 tag**、**可测性判断**和**接入方案**。针对的是
Asterinas 内核 + asterfuzz（`AFS1` syscall 程序 + QEMU + minicov）这套组合，
结论来自代码阅读与 122 服务器上的实机试验。

## Tag 定义

| Tag | 含义 |
|---|---|
| `SUPPORTED` | 已接通，能跑 case 并用 oracle 判定 |
| `PARTIAL` | 部分可达：能跑，但只有部分 oracle 生效或覆盖明显不完整 |
| `BLOCKED` | 基础设施已就绪，但被已知 bug 或其他前置条件卡住 |
| `NOT_SUPPORTED` | 尚未接入，需要新增 syscall / 模型 / 部署 |

## 五层 oracle 的能力边界（先统一口径）

| 层 | 回答什么 | 需要什么证据 |
|---|---|---|
| **L1** | 崩了 / 挂了吗 | 串口 panic 签名、QEMU 超时 |
| **L2** | 每个 syscall 的 errno 是否等于 Linux | 内存树模型 + 逐调用 `[SX n]` 对账；只在 pristine 镜像上判定 |
| **L3** | 程序跑完后树还在吗、内容对吗 | `[LS0]`/`[CT0]` vs `[LS]`/`[CT]`（guest 重挂载后的输出）+ 属主检查 |
| **L4** | 磁盘账平不平 | 解析 **ext2** superblock 的 free blocks/inodes，与模型期望比 |
| **L5** | 掉电后状态合法吗 | crashcase 分类；需要截断的同步快照轮次 |

**关键**：L2/L3 只依赖"路径树"这个概念，跨 fs 可用；L4/L5 依赖 **ext2 的
on-disk 字节**，只在 ext2 上成立。下面每张卡都按这个口径标注。

## 带 tag 的目标总表

| 目标 | Tag | 需要镜像？ | 变异对象 | oracle 组合 | 当前覆盖 |
|---|---|---|---|---|---|
| ext2 | `SUPPORTED` | ✅ | on-disk 字节 | L1+L2+L3+L4+L5 | 81.4%（644 轮长跑） |
| ramfs / tmpfs | `PARTIAL` | ❌ | 无（程序用 `/tmp`） | L1+L2（L3 受限） | 34.6% |
| exfat | `BLOCKED` | ✅ | boot/FAT 链 | L1+L2+L3 + 新 L4/L5 | 0.4% |
| procfs / cgroupfs | `PARTIAL` | ❌ | 无（节点模板） | L1+L2（节点规则） | 16% / 14% |
| devtmpfs / sysfs / configfs / rootfs | `PARTIAL` | ❌ | 无 | L1+L2 | 被动覆盖 |
| inotify | `NOT_SUPPORTED` | ❌ | 无（VFS 机制） | L1+L2（新 watch 模型） | 0% |
| range_lock | `NOT_SUPPORTED` | ❌ | 无（VFS 机制） | L1+L2（新锁模型） | 4% |
| mount / umount2 | `NOT_SUPPORTED` | ⚠️ 第二设备 | 新挂载的 fs | L1+L2（挂载栈模型） | ~48% |
| overlayfs | `NOT_SUPPORTED` | ✅ 双层目录 | lower/upper 内容 | L1+L2+L3 | 1.0% |
| virtiofs | `NOT_SUPPORTED` | ❌ host 目录 | host 侧文件 | L1+L2+L3 | 0.6% |

## 目标明细

### ext2 —— `SUPPORTED`

- **怎么测**：`AFASTYPE=ext2`；seed 用 `mke2fs -d` 构造的 8MiB 镜像（`SEED_TREE`：
  d1/sub、f1/f2/top 等）；`ext2fmt` 解析 superblock 做 guard，变异用 metadata 区
  byte havoc + 结构 poke
- **oracle**：五层全开——这是唯一 L4/L5 成立的目标
- **数据**：40 case 时 70%，644 轮长跑 81.4%（4787 行）
- **限制**：O_DIRECT 走独立实现（file.rs:55），需专门模板才能进；
  `io_range.rs` 29 行是上游未接线死代码，fuzzer 侧无法覆盖

### ramfs / tmpfs —— `PARTIAL`

- **怎么测**：无需镜像；init 里 `mount -t ramfs ramfs /tmp`，让程序用 `/tmp/...`
  路径（generator PATH 词表加前缀）。实测 `mount` + `echo > /tmp/rp1` +
  `mkdir -p /tmp/d1/d2` 全过。Asterinas 的根 fs 本身就是 ramfs，读路径一直在被测
- **oracle**：L1 复用；L2 的 POSIX errno 复用（避开 ext2 专属 op）；L3 树比对代码
  可用但"持久化"语义不成立，建议 `l3_skipped`；L4/L5 传 `base_image=None` 自动跳过
- **模型**：当前单树（`/mnt`），要么加多根（`/mnt`→ext2、`/tmp`→ramfs），
  要么把 `/tmp` 标"只刷覆盖不判定"
- **为何不是 SUPPORTED**：写路径未接入生成器，L3 语义未定，只覆盖读路径 34.6%

### exfat —— `BLOCKED`

- **怎么测**：`AFASTYPE=exfat`；`mkfs.exfat --full-format` + loop 挂载填充
  （实测 `[X1] MOUNT_OK`）；`tools/exfat_poke.py` 已有 boot signature / FAT 链 /
  checksum 重算，但未接进 `make_image_mutator`
- **oracle**：L1 可用；L2 需 exFAT 专属 errno 规则（无 xattr、无 symlink）；
  L3 依赖目录读取（当前失效）；L4/L5 需新写 exFAT 版 `Reader`/`Expected`
- **阻塞原因（实测）**：正常 `mkfs.exfat` 镜像含 4 个条目，guest `ls -laR /mnt`
  只列出 `.` 和 `..`，随后 sysexec **段错误**。复现材料（122）：
  `/tmp/exseed.img`、`/tmp/asterfuzz-exfat.iso`、`/tmp/exfat-crash-console.log`
- **收益**：2547 行，当前 0.4%——单项最大

### procfs / cgroupfs —— `PARTIAL`

- **怎么测**：伪文件系统，无镜像。常见节点 `openat`+`read` 已被部分覆盖；
  未覆盖的是写控制文件和特定节点。做法是**按节点路径的专用模板**：枚举
  `/proc/sys/*`、`/proc/self/*`、`cgroup.*` 控制文件，配 `openat(O_WRONLY)`+`write`
- **oracle**：L1 复用；L2 需节点专属规则；L3/L4/L5 不适用（动态内容）
- **为何不是 SUPPORTED**：只有部分节点可达，无系统性的模板覆盖

### devtmpfs / sysfs / configfs / rootfs —— `PARTIAL`

- **怎么测**：内核启动流程自动挂载（`devtmpfs` 挂 `/dev` 等），每次 boot 都在读，
  覆盖随基础流程获得
- **oracle**：L1/L2 被动生效；剩余未覆盖是专属写控制路径，无 FS 语义收益

### inotify —— `NOT_SUPPORTED`

- **怎么测**：它不是文件系统，是 VFS 通知机制，可在任何已挂载 fs 上测。加
  `inotify_init1` / `inotify_add_watch` / `inotify_rm_watch` 三个 syscall；要进入事件
  投递深处需"watch → 另一 syscall 改路径 → `read(inotify_fd)` 拿事件"的模板
- **oracle**：L1 复用；L2 需模型维护 watch 表 + 事件队列（新增）；其余层跳过
- **收益**：`vfs/notify/inotify.rs` 331 行，当前 0%

### range_lock —— `NOT_SUPPORTED`

- **怎么测**：`fcntl(fd, F_SETLK/F_GETLK, struct flock*)`；需 `struct flock` 序列化，
  模板造"两 fd 冲突锁 → GETLK 探冲突"
- **oracle**：L1 复用；L2 需锁冲突表（纯逻辑，工作量小）；其余层跳过
- **收益**：`vfs/range_lock/` 311 行，当前 4%

### mount / umount2 —— `NOT_SUPPORTED`

- **怎么测**：不是文件系统，是挂载动作。挂 ramfs/tmpfs 不要源设备；挂第二个
  ext2 要第二块 qcow2（`vdb` 已被程序盘占用，需加 `vdc`）
- **oracle**：L1 复用；L2 errno 规则复用；**模型必须支持挂载点栈**，否则挂载后
  所有路径解析判定都是错的——这是主要工作量
- **收益**：`vfs/path/mount*.rs` 591 行，当前约 48%

### overlayfs —— `NOT_SUPPORTED`

- **怎么测**：需 lower + upper + workdir 三个目录，可放同一块 ext2 盘的不同目录；
  `mount -t overlay -o lowerdir=...,upperdir=...,workdir=...`
- **oracle**：L1/L2/L3 复用（L3 看 upper 持久化）；L4/L5 不适用
- **变异对象**：lower/upper 里的文件内容，不是 overlay 本身
- **收益**：919 行，当前 1.0%

### virtiofs —— `NOT_SUPPORTED`

- **怎么测**：不是镜像 fs，是协议转发：host 跑 `virtiofsd`，QEMU 加
  `-device vhost-user-fs-pci`，guest `mount -t virtiofs`。仓库已有
  `tools/run_virtiofsd.sh` 和 `qemu_args.sh` 的 `VIRTIOFS` 开关可参考
- **oracle**：L1/L2/L3 复用；L4/L5 不适用；变异对象是 host 侧目录里的文件
- **收益**：1521 行，当前 0.6%

## 结论

**Tag 反映的是 oracle 闭环程度**：只有 ext2 五层判定全通，标 `SUPPORTED`；ramfs/procfs
能跑但 oracle 不完整或有语义限制，标 `PARTIAL`；exfat 被内核 bug 卡住标 `BLOCKED`；
其余未接入标 `NOT_SUPPORTED`。

真正靠**变异镜像**测试的只有 ext2、exfat（底座）、overlayfs 的 lower/upper；
其余目标是"加 syscall 词表 + 模型状态"或"部署 host 基础设施"。
