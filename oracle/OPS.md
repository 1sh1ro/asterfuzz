# asterfuzz:syscall 维度参考

## 为什么没有"官方参数范围文档"

syscall 的参数范围不是内核的属性,是 fuzzer 的设计决策。POSIX 只给限制
(NAME_MAX=255、mode_t 位布局、uid_t 宽度),ext2 只给几何(块大小、dirent
对齐),内核侧没有也不会有"chmod 的 mode 该取哪些值"的文档。本文档记录
asterfuzz 的取值及依据;所有与语义耦合的假设(truncate -c、mkdir -m、rm
交互提示)都经 guest 内探针验证,见 `_perm.py`/`_trunc.py`/`_umask.py`。

## 覆盖面

内核 dispatch 表(`kernel/core/src/syscall/arch/generic.rs`)共 210 项,
文件系统相关 58 项。asterfuzz 刻意参数化 **12 个**(下表),其余经由
busybox/init 顺带触达。

| verb | 目标 syscall | guest 侧渲染 | 参数 |
|------|--------------|--------------|------|
| mkdir | mkdirat | `busybox mkdir -m MODE P` | mode ∈ {755,777,1777} |
| creat | openat(O_CREAT) | `busybox touch P` | (mode 固定 644) |
| write | openat+write | `busybox dd if=/dev/zero of=P bs=B seek=S count=C conv=notrunc` | length/offset 见下 |
| truncate | truncate | `busybox truncate -c -s N P` | length ∈ BOUNDARY |
| chmod | chmod/fchmodat | `busybox chmod MODE P` | mode ∈ MODES |
| chown | chown/fchownat | `busybox chown UID P` | uid ∈ UIDS |
| unlink | unlinkat | `busybox rm P` | — |
| rmdir | rmdir(经 unlinkat AT_REMOVEDIR) | `busybox rmdir P` | — |
| rename | renameat2 | `busybox mv P T` | target=树中新名 |
| link | linkat | `busybox ln P T` | target=树中新名 |
| symlink | symlinkat | `busybox ln -s T P` | target=现存 file/dir(造多跳链) |
| utimensat | utimensat | `busybox touch -c -d @N P` | N ∈ [0, 2^31) |
| setxattr | setxattr | `xt set P user.k V` | **禁用**:guest 缺 `xt` 二进制,缺失命令 rc=127 会被 oracle 误读为 denied;放进 initramfs 后打开 `XATTR_ENABLED` |

角色:role ∈ {0, 1000},经 `dropexec`(setresuid)切换;1000 必须与
`config.UID_USER` 一致。顺带覆盖的 syscall:mount/umount/sync(init)、
getdents64/lstat/readlinkat(`ls -laR`)、openat/close/lseek/fstat(dd、
busybox 内部)、setresuid。

## 参数取值与依据

| 常量 | 值 | 依据 |
|------|----|------|
| BOUNDARY(length) | 0,1,511,512,4095,4096,4097,65535,65536,1048576 | 种子 ext2 块大小 4096(dumpe2fs 证实);块边界两侧是洞/直接块/大小类别的转换点;512=扇区;65535=uint16 上限;1MB=大文件阈值 |
| NAME_LENS | 1,2,8,127,250,255 | ext2 dirent rec_len=roundup(8+len,4) 最小 12;NAME_MAX=255,250/255 踩 ENAMETOOLONG 边界 |
| MODES(chmod) | 600,644,755,000,4755,2755,1777 | setuid/setgid/sticky 三个特权位各配一个 + 全零;权限检查的目标位 |
| UIDS(chown) | 0,1000,65534 | root / dropexec 目标 / nobody;65535 是 (uid_t)-1(chown 语义为"不更改"),避开 |
| write offset | 0,512,4096,8192 | 扇区/块对齐;8192 越过 EOF 制造稀疏 |
| 路径 | 85% 取 replay 后符号树的现存节点,否则现存子目录下 n%04d;15% 换长名 | 保证 op 打在上一代建出的状态上 |
| symlink target | 现存 files+dirs | 多跳链与环,ELOOP 可观测 |

dd 参数由 `write_extent()` 统一推导(length<阈值→bs=1,否则 512 对齐),
渲染与模型共用,保证对文件最终大小的预测不漂移。

## 变异算子

### 序列级(`Sequencer.mutate`,每轮二选一分支)

| 概率 | 算子 | 效果 |
|------|------|------|
| 20% | delete | 随机删一个 op |
| 20% | duplicate | 随机复制一个 op 并插到随机位置 |
| 20% | swap | 相邻两个 op 交换(改变先后因果) |
| 20% | splice | 从 donor 语料条目搬 1-3 个 op 插入随机位置 |
| 20% | (无) | 本轮不动序列,只做参数扰动 |

```python
r = rng.random()
if r < 0.2 and len(ops) > 2:
    del ops[rng.randrange(len(ops))]
elif r < 0.4:
    ops.insert(rng.randrange(len(ops) + 1),
               ops[rng.randrange(len(ops))].copy())
elif r < 0.6 and len(ops) > 2:
    i = rng.randrange(len(ops) - 1)
    ops[i], ops[i + 1] = ops[i + 1], ops[i]
elif r < 0.8 and donor and donor.ops:
    for _ in range(rng.randint(1, 3)):
        ops.insert(rng.randrange(len(ops) + 1),
                   donor.ops[rng.randrange(len(donor.ops))].copy())
```

### 参数级(per-verb 分派,每个 syscall 只动自己真正有的字段)

旧的单一 (length, mode) 通用扰动是字段泛化的:它永远碰不到 chown 的
uid_target、rename 的 target、write 的 offset——这些参数只能靠每轮新生成
的 op 碰运气。现在按 verb 查 `ARG_MUTATORS` 表。**role(执行 uid)是每个
syscall 都有的参数,单独翻转(20%)**:对同一棵树状态重问一遍权限问题,
正是 chmod/chown/sticky 一族 bug 的入口。

| verb | 算子 | 取值空间 |
|------|------|----------|
| chmod | _m_chmod | 50% 边界 MODES / 50% 翻 mode_t 低 12 位任意一位 |
| mkdir | _m_mkdir | 同上,choices 换目录集(含 000/4755/2755) |
| chown | _m_chown | UIDS 里换一个;30% 概率换成 op.role(chown-to-self 形态) |
| truncate/creat | _m_len | 50% BOUNDARY / 50% ±{1,4096} 步进 |
| write | _m_write | length 同上;offset ∈ {0,512,4096,8192, EOF, EOF+4096}(末两个把写变成打洞) |
| utimensat | _m_time | TIMES = {0, 1, 2^31-1, 2^31, 2^32-1}(2038 悬崖两侧) |
| rename/link | _m_dst | 40% 指向现存文件(覆盖语义)/ 30% 同目录新名 / 30% 跨目录 |
| symlink | _m_symlink_target | 链到现存节点 / 指向自身父目录(环诱饵)/ "/" / dangling |
| unlink/rmdir | (无字段) | 只有路径维度,见下 |

### 路径级(全 verb 共享,每 op 30%)

`_mut_path` 四种形态:重定向到符号树里同类型现存节点(35%)/ 加深一级
(20%)/ 剥掉一级(15%)/ 换成 NAME_LENS 长名兄弟(15%)。所有拼接经
`_join()`,不产生双斜杠(Linux 会把 //x 归一化而模型树键是单斜杠,双斜杠
意味着模型 ENOENT、内核找到——制造假 finding;模型入口另有 norm() 兜底)。

### 种群级(main.py 每轮)

- 变异后 `rebuild_tree()` 重放得到新符号树,再生成 2-5 个新 op 追加
  (`_gen_one` 85% 瞄准现存节点 → 上一代建的目录成为下一代的靶子)
- 选择:按 total_new_features 加权 + 双轴老化(无新覆盖 ×0.72/轮;
  只复读已知 finding ×0.45/轮)
- 入队:仅 new_features>0;身份=op 列表哈希(镜像不参与)

## 可靠性边界

- 选错范围不会制造假 finding(oracle 只比对模型预期 vs 内核实际),
  代价是漏状态;跨代漂移能走出种子集合,但走不出步长决定的邻域
- 12/58:FS syscall 中刻意覆盖 12 个,无 fd 级参数(open flags、AT_ 变体)、
  无 xattr(开关在,缺二进制)
- 未做:按覆盖率反馈自动扩界、从内核 struct 自动挖边界值
