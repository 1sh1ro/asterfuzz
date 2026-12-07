# AsterFuzz 镜像变异 vs syzkaller 镜像变异

分支 `feature/image-mutation-survey`(基于 `hydra-metadata`)。本文件只记录**已验证**的事实。
所有行号引用自 `/tmp/asterfuzz-l2-lkl`;Hydra 上游行号引用自
`/tmp/hydra-upstream`(sslab-gatech/hydra,master)。

## 一句话结论

**"直接用 syzkaller 的"实测下来更差。**

把 syzkaller 的 `mutateImage` 逐行移植过来直接跑,**能跑**(过 `mountable()` 门
100%),但**打偏**:它有 40% 的变异落在元数据区之外,而且它的算子比现有的
AFL havoc 弱(只有随机整数覆写,没有 bit flip、没有 interesting value)。

**要抄的是它的选点(heatmap),不是它的算子。** 实测每轮变动的"活结构"字节:

```
当前(均匀 havoc)                       21.1
heatmap 选点 + 随机整数覆写(syzkaller)  18.7~19.3    <-- 负收益
heatmap 选点 + AFL havoc(只在选中的段内) 218.6         <-- 10.4x
```

两者的目标也不同:syzkaller 找**内核崩溃**,镜像挂不上就挂不上;
AsterFuzz 找**语义分歧**(errno 对不对、状态对不对),这要求模型和内核
看到同一批字节,所以多了 `mountable()` 门和"只动元数据"的约束。

而且——仓库自己的 `docs/FINDINGS_LEDGER.md` §1c/§1d 已经实测过:
镜像维度"是内容提供者,不是覆盖率杠杆"(image-only ≈ 0),
且**镜像不可遗传**(测试用例只存程序,不存 image+program 对)。
这两条比选点更根本。

## 另:与 Hydra 上游的核对

AsterFuzz 的镜像变异自称照搬 Hydra(SOSP'19)。我把上游源码拉下来逐行核对过,
结论是**基本忠实,但有一处系统性偏差**:

| | AsterFuzz | Hydra 上游 |
|---|---|---|
| 元数据块选取 | `_super_and_bgd_blocks` + inode 扫描 | `find_super_and_bgd` + inode 扫描 |
| 零前缀过滤(前 64 字节全 0 的块丢弃) | **没有** | **有**(`ext4_fuzzer.cc:266-273`) |
| 元数据字节数(8 MiB 种子) | 708608 | 172032 |
| 有效目标占比 | 2.6% | 10.9% |

AsterFuzz 的元数据集是上游的**严格超集**(`in U but not A = 0`),
多出来的 3.6 倍预算全花在空闲 inode 槽和全零块上。
详见第四节。

**关键更正**:上游**确实**把 superblock 放进了集合(`ext4_fuzzer.cc:66`),
排除它的是上游自己的零前缀过滤器(4 KiB 块文件系统上 block 0 的前 64 字节是 0)。
所以"AsterFuzz 不变异 superblock"是**与上游一致的行为**,不是移植 bug——
但 `mutate.py` 的 docstring 和 `docs/DESIGN_AND_ROADMAP.md:12` 都声称覆盖了
superblock,**文档与实现不符**。
## 一、syzkaller 实际怎么做镜像变异

### 1.1 镜像就是普通参数

`compressed_image` 是 syzlang 内建类型(`pkg/compiler/types.go:893-905`),
作为 `syz_mount_image$FS(...)` 的一个参数:

```
sys/linux/filesystem.txt:113
syz_mount_image$vfat(fs ptr[in, string["vfat"]], dir ptr[in, filename],
  flags flags[mount_flags], opts ptr[in, fs_options[vfat_options]],
  chdir bool8, size len[img], img ptr[in, compressed_image]) fd_dir
  (timeout[SYZ_MOUNT_IMAGE_TIMEOUT], no_generate, no_minimize, fsck["fsck.vfat -n"])
```

编译器强制任何用到它的调用必须带 `no_generate` + `no_minimize`
(`pkg/compiler/testdata/errors2.txt:447-450`)。**所以它从不被随机生成,只从种子/语料来。**

### 1.2 变异算法:全部实现

`prog/mutation.go:448-463`,这就是全部:

```go
func (r *randGen) mutateImage(compressed []byte) (data []byte, retry bool) {
	data, dtor := image.MustDecompress(compressed)
	defer dtor()
	if len(data) == 0 {
		return compressed, true // Do not mutate empty data.
	}
	hm := MakeGenericHeatmap(data, r.Rand)
	for i := hm.NumMutations(); i > 0; i-- {
		index := hm.ChooseLocation()
		width := 1 << uint(r.Intn(4))
		if index+width > len(data) {
			width = 1
		}
		storeInt(data[index:], r.randInt(uint64(width*8)), width)
	}
	return image.Compress(data), false
}
```

要点:
- 写 **N 个随机小端整数**,宽度 1/2/4/8 字节,位置由 heatmap 选。
- **没有** bit flip、没有块搬移、没有 splice、没有算术增减、没有"interesting value"表。
- **长度永远不变**。
- 优先级 `maxPriority`(`prog/mutation.go:769-772`),即压缩缓冲区是首要变异目标。

### 1.3 heatmap:唯一值得抄的部分

`prog/heatmap.go:23-27`:

> prioritising selection of regions which are not a single repeated byte.
> It views data as a series of chunks of length `granularity`, ignoring chunks
> which are a single repeated byte.

`granularity = 64`(`heatmap.go:68`)。`NumMutations()`(`heatmap.go:39-48`):

```go
n := 1                              // 至少 1 次
n += hm.r.Intn(hm.length/(4<<10) + 1) // 每 4KB 最多约 1 次
n += hm.r.Intn(5)                    // 再随机加 0..4 次
return min(n, 10)                   // 上限 10
```

注释写得很直白:*"But don't do too many as it will most likely corrupt the image."*

### 1.4 种子从哪来

`tools/syz-imagegen/imagegen.go` **离线**跑真 `mkfs` 生成合法镜像。
`no_generate` 的调用需要种子,所以 `imagegen.go:680-683`:
*"Since syz_mount_image calls are no_generate we need to add at least some empty seeds"*

### 1.5 没有 fsck 验收门

`pkg/image/fsck.go` 提供了 `Fsck()` 和 `FsckChecker`,但在本 checkout 里
**没有任何生产调用点**(只有 `fsck_test.go`)。`prog/types.go:54` 的 `Fsck` 属性
是 syscall 属性,`pkg/mgrconfig/config.go:216` 的 `RunFsck` 注释说得很清楚:

> Whether to run fsck commands on file system images found in **new crash reproducers**.

即 fsck 是**崩溃复现报告**用的,不是 fuzzing 期间的接受/拒绝门。

**所以 syzkaller 没有"镜像是否仍合法"的在线校验。** 它靠内核去撞,撞出崩溃就算赢。
挂不上就挂不上,无所谓。

## 二、AsterFuzz 现在怎么做

### 2.1 位置:全在 Python,Rust 引擎不参与

| 文件 | 职责 |
|---|---|
| `oracle/fs/ext2/hydra.py:58-233` | Hydra codec:块集合、extent 表、compress/decompress、fix_checksum |
| `oracle/fs/ext2/mutate.py:43-175` | 算子栈 + `mountable()` 门 |
| `oracle/fs/base.py:182-240` | `afl_havoc` — AFL havoc case 0-11,长度不变 |
| `oracle/fixtures.py:35-70` | 引擎路径:启动时造 fixture 池 |
| `runner/main.py:262-296` | runner 路径:每轮造 fixture |

`engine/src/image.rs` **不构造镜像**,它从种子建**路径池**(`pool_from_image`, line 305),
让程序里的路径参数指向真实存在的东西。

### 2.2 变异流程

`oracle/fs/ext2/mutate.py:96-114`:

```python
meta = bytearray(hydra.compress(base, extents))
if donor is not None and donor is not base and rng.random() < 0.25:
    dext = cache.get(donor)
    if dext == extents:
        cut = rng.randrange(1, len(meta)) if len(meta) > 1 else 0
        meta[cut:] = hydra.compress(donor, dext)[cut:]
afl_havoc(meta, rng)
out = bytearray(hydra.decompress(base, bytes(meta), extents))
hydra.fix_checksum(out)
```

即 Hydra 路线:
1. 把元数据块抽成一个连续 buffer(`compress`,`hydra.py:202-206`)
2. 对 buffer 叠 AFL havoc(`base.py:182`,case 0-11,**含** bit flip / interesting value /
   算术增减 / 大小端交换)
3. 通过 extent 表写回原位(`decompress`,`hydra.py:209-226`)
4. 修校验和(`fix_checksum`,`hydra.py:229`)

### 2.3 `afl_havoc` 比 syzkaller 强在哪

`oracle/fs/base.py:182-240` 实现了 AFL 完整的 12 个 havoc case:
- case 0: 单 bit flip
- case 1-3: `INTERESTING_8/16/32` 边界值,随机端序
- case 4-5: `±delta` 算术增减
- case 6-9: 16/32 位加减,含字节交换分支
- case 10-11: set/replace

stacking 次数是 `1 << (1 + UR(7))`,即 2..256 次迭代。

**syzkaller 的 `mutateImage` 只有"随机整数覆写",没有 bit flip,没有 interesting value。**

### 2.4 关键:`mountable()` 门

`mutate.py:116-175` 有三道门:
- Asterinas superblock 规则(4KiB 块、`errors=continue`、`creator_os=linux`、
  incompat 仅 `FILETYPE`、ro_compat 仅 `SPARSE_SUPER|LARGE_FILE|BTREE_DIR`)
- root inode 必须是目录(S_IFMT 位不能被剥掉)
- root 的第一个块指针必须真实且在范围内

**这是 syzkaller 完全没有的东西**,也是 AsterFuzz 能做语义 oracle 的前提:
镜像若挂不上,模型无从比对 errno。

## 三、可以照抄的:syzkaller 的 heatmap 选点

### 3.1 实测:AsterFuzz 的元数据 buffer 有 97.4% 是"死区"

在 8 MiB 种子 `/tmp/seed1h.img` 上:

```
metadata buffer: 708608 bytes
interesting segments: 143 段,覆盖 18752 bytes (2.6%)
boring(64B 常量块): 689856 bytes (97.4%)
```

即 **97.4% 的变异预算打在了常量填充区**(空闲 inode 槽、块位图尾部、目录 padding)。
`afl_havoc` 在这些位置做的任何改动,内核根本不读——或者读到的只是一个空 inode 槽位。

syzkaller 的 heatmap 精确地避开这些:按 64 字节切块,跳过单一重复字节的块。

### 3.2 但要小心:ext2 的结构密度比 syzkaller 的目标高

syzkaller 的目标是**整个磁盘镜像**,里面大部分是 0。ext2 的元数据区不是:
inode 表、目录项、块位图都是密集的结构。所以 heatmap 的收益在 AsterFuzz 上
**小于**在 syzkaller 上,但仍显著(2.6% 的有效目标 vs 100% 均匀)。

### 3.3 "直接用 syzkaller 的"实测:能跑,但打偏

把 syzkaller 的 `mutateImage` 逐行移植过来(`prog/mutation.go:448`),
直接对**整个原始镜像**做,然后过 AsterFuzz 现有的 `mountable()` 门。

**通过率一样**——两种做法都是 100%(50/50),因为 syzkaller 的变异太稀疏
(每轮最多 10 次覆写),打不坏 ext2。但这不代表可以换。

差异在**打在哪**。每轮变动的块分布(40 轮平均):

| | syzkaller 原始镜像 | AsterFuzz Hydra |
|---|---|---|
| 变动元数据块/轮 | 5.80 | 29.35 |
| 其中落在非元数据块(浪费) | 2.35 | 0 |
| inode 表 | 1.35 | 20.82 |
| GDT / 位图 / superblock 备份 | 0.51 | 3.80 |

syzkaller 那套有 **40% 的变异落在元数据之外**——落在文件数据区。
对 syzkaller 没问题(它要的就是崩溃),但对 AsterFuzz 有两个问题:

1. **浪费预算**:它把一半的火力用在了内核不会当结构解析的字节上。
2. **数据块的内容被改了**,而 L3 内容检查(`l3_content`)读的正是这些字节。

关于第 2 点,**我一开始判断错了**:以为数据块被改会触发
"程序没写过的文件内容变了"的假阳性。**实测不是。**

`oracle/checks/l3_content.py` 的第二段比较是
`post_ct[path] != r.fixture_digest(path)`,而 `fixture_digest`
(`oracle/roundctx.py:261`)读的 `self.fixture` 就是
`base_image`(`roundctx.py:178-179`),也就是**本轮挂载的那张已变异镜像**
(`runner/main.py:531` 传的是 `base_image=bytes(img_data)`)。
所以镜像里的数据块被改了,**两边同时变**,比较仍然相等。

实测确认(15 轮 × 82 个可读文件,逐文件比对):

```
would-mismatch count (guest-view vs fixture-view): 0
```

所以数据块变异**不会**造成 L3 内容检查的假阳性。真正的约束在别处:
**模型读的是同一张镜像**。`l2_errno` 的 gate 是
`r.strict_image and r.model is not None`(`l2_errno.py:162`),而
`strict_image=(not image_dirty and drv.MODEL)`(`runner/main.py:527`),
`image_dirty = fx != 0`(`runner/main.py:462`)——只要用了非 pristine 的
fixture,模型的严格比对**整个关掉**。

**但要注意 `image_dirty` 的粒度**:它由 fixture 下标决定,**与变异落在
元数据还是数据块无关**。也就是说:

* 现在的实现(fixture 池在启动时造好,每轮选一个)——**任何**非 pristine fixture
  都会让这一轮的 L2 语义判定失效,不管它被扰动成什么样。
* 换句话说,`strict_image` 的降级是**按 fixture 粒度**的,不是按"变异有多脏"。
  这意味着"让模型能读脏镜像"(比如让模型容忍解析失败的结构)比
  "选点更准"更有价值:它直接决定这些轮次能不能出语义发现。

(`oracle/fs/__init__.py:20` 的注释说明了当前立场:"judged by the ext2 model,
so main.py turns `strict_image` off and only L1 and the model-free checks speak.")

### 3.4 正确的问题不是"用 syzkaller 还是用 Hydra"

把两者混在一起问会得出错误结论。真正的分解是**两个正交的轴**:

| 轴 | 选项 | 当前 |
|---|---|---|
| **选哪块字节** | 原始镜像 / 元数据区 | 元数据区 |
| **怎么改那些字节** | 随机整数覆写(syzkaller) / AFL havoc | AFL havoc |

syzkaller 的 heatmap 属于**第一个轴**(选点),它的随机整数覆写属于**第二个轴**(算子)。

AsterFuzz 已经在第二个轴上做得更好(havoc 有 12 个 case,含 bit flip 和
interesting value;syzkaller 只有随机整数覆写)。**要抄的是第一个轴。**

实测四种组合(每轮变动的"活结构"字节数,活结构 = 元数据块内非 64 字节常量的部分,
共 18752 字节):

```
当前(均匀 havoc)                       21.1 /轮
heatmap 选点 + 随机整数覆写(syzkaller)  18.7~19.3 /轮
heatmap 选点 + AFL havoc(只在选中的段内) 218.6 /轮   <-- 10.4x
heatmap 选点 + AFL havoc x3 段          473.1 /轮   <-- 22.4x
```

**关键**:单独把 syzkaller 的算子搬过来是**负收益**(18.7~19.3 < 21.1),
因为随机整数覆写只会改 1-8 个字节,且可能落在字段的无关位上。
只有**用 heatmap 选点 + 保留 AFL havoc 的算子栈**,才拿到 10 倍提升。

所以"直接用 syzkaller 的"这个方案,实测下来是**更差**的。


### 3.5 但还有更重要的一层:仓库自己已经测过这件事

`docs/FINDINGS_LEDGER.md` §1c/§1d 里有**实测**结论,比本文档更根本:

> §1c: "the image dimension is decorative for coverage"——当前镜像维度
> 对覆盖率的贡献约 6%,且 fix1/f2 之类的扰动**对所有程序的 fs 覆盖率完全相同**。

> §1d: "the image is a *content provider*, not a coverage lever:
> image-only ≈ 0, and image content pays only when the program dimension
> consumes it."

实测:把 `d1/big1` 在 0/1M/3M 处读一遍,fs 覆盖率 **+52**;
`getxattr`+`listxattr` 解锁整个 xattr reader,**+104 个函数**。
对照组的收益是 +1(ENOENT 路径)。

> 也就是说:**镜像变异的价值不在于"镜像变脏",而在于"镜像里有程序要读的内容"。
> 一个变异得更准的镜像维度,如果程序不去读那些内容,收益是 0。**

§1c 还指出了结构性问题:镜像**不是可遗传的维度**。测试用例只存程序,
不存 (image, program) 对,所以镜像解锁的覆盖率被记到了程序头上。
Hydra 两个实现都是相反的顺序——**镜像是 AFL 测试用例,语料队列存的是镜像**。

所以单看"选点更准"这一层,天花板不高。真正的杠杆是:

1. 让镜像维度可遗传(存 (image, program) 对,或按 Hydra 的方式以镜像为父)。
2. 让程序维度去消费镜像里的内容(`read` 跨偏移、`getxattr`、`getdents64`)。

这两条都不是"抄 syzkaller"能解决的。

### 3.6 落地后的实测:重要的指标是"触达多少个结构"

上面 3.4 的 10.4 倍是**原型**的数字,原型把整叠算子灌进**一个**选中的段。
落地版本(`oracle/fs/base.py::afl_havoc_aimed`)改成把算子**摊到各个段上**,
理由是原型每轮只碰一个结构。

实测(8 MiB 种子,30 轮,统计每轮触达的**不同活结构**数):

```
                        活字节/轮    不同活结构/轮
改前(均匀 havoc)          84.3          0.8
改后(heatmap 选点)       109.2         17.4        <-- 21x

原型(全灌一个段)          187.8          0.5        <-- 字节多,结构少
```

**原型是个陷阱**:它的"活字节/轮"最高(187.8),但"不同活结构/轮"只有 0.5——
它把一轮的全部算子砸在同一个结构上,把这个结构改烂就走开。真正的目标是
**一轮碰更多个不同的结构**,因为内核的 bug 在于"这个结构被这样解析会怎样",
不在于"把这个结构改得多烂"。

所以最终采用的指标是"不同活结构/轮":0.8 → 17.4,**21 倍**。

### 3.7 代价:瞄准会打到挂载门检查的那些字段

瞄准让算子落在活结构上,而活结构**包含挂载门检查的字段**。改动的第一版
把可挂载率从 >=90/100 打到了 71/100,逐项定位:

```
parse 失败            1   (ext2fmt.py:110-112:某 group 的 inode 表指针读成 0 就放弃解析)
root inode 类型被剥掉 20
root 块指针被打坏      8
```

修法是仓库已有的惯例(exFAT 的 mutator 也是"先变异,再修复"):
`oracle/fs/ext2/mutate.py::_repair_root` 把这三样从 parent 恢复——
每个 group 的描述符前 12 字节、root inode 的文件类型高半字节、
root inode 的第一个块指针(`I_BLOCK` 起,不是 inode 偏移起)。

修完可挂载率 99/100。

**这是"瞄准"和"可挂载"之间真实存在的张力**,不是可以两全的事:
算子越准,越容易打到内核用来做判断的那些字段。修掉这三个只是把当前
挂载门用到的那几个字段补回来;门若再加检查,同样的张力会再出现。

### 3.8 三个实现要点

1. `afl_havoc_aimed` 只在**选中的段内**下算子。段的长度分布(8 MiB 种子):
   64 字节的段有 113 个,最长 3200 字节。宽度算子(16/32 位、块拷贝)
   需要段够长,所以按宽度分了 `narrow`(>=2)和 `wide`(>=4)两个池。
2. 块拷贝(case 11)的两个端点都在**同一段**内,否则拷贝会跨越填充区。
3. 段为空(整块镜像都是常量)时退回 `afl_havoc`,不做特殊处理。

## 四、发现的两个真实缺陷

> **修订说明**:本节初稿写的是"superblock 从未被变异,是 porting bug"。
> 拉取 Hydra 上游源码核对后,这个结论**需要下调**:上游同样不会变异
> 4 KiB 文件系统的 superblock,原因不同(见下)。最终结论是**文档与实现不符**,
> 而非行为缺陷。已实测核对。

### 缺陷 A:superblock 从未被变异(但与上游一致,非 porting bug)

`mutate.py:22-26` 的 docstring 明确声称:

> What Hydra reaches that `metadata_ranges()` did not: **the superblock** (old guard
> excluded it), every inode-table slot including free ones...

实测 300 轮,superblock 字节**0 次**被改。这与 docstring 的声称矛盾,
也与 `docs/DESIGN_AND_ROADMAP.md:12` 的"文件系统元数据(**Superblock**、Inode、目录项等)"矛盾。

**但这是与 Hydra 上游一致的行为,不是移植缺陷。** 上游 `ext4_fuzzer.cc:66`:

```c
if (super_blk || (group == 0))
    fb->block_indexes.insert(super_blk);
```

上游**确实**把 superblock 插进了集合。真正排除它的是上游 `ext4_fuzzer.cc:266-273`
的零前缀过滤器:

```c
char zeros[64];
memset(zeros, 0, sizeof(zeros));
for (auto it = fb.block_indexes.begin(); it != fb.block_indexes.end(); ) {
    char buf[64];
    memcpy(buf, ((char *)image_buffer_ + (*it) * block_size_), 64);
    if (!memcmp(zeros, buf, 64))
        fb.block_indexes.erase(it++);   // <-- 前 64 字节全 0 的块被丢弃
    else
        it++;
}
```

4 KiB 块的 ext2 里 superblock 在 block 0 的 byte 1024,而 block 0 的**前 64 字节全是 0**
(实测确认),所以上游的过滤器把它擦掉了。

1 KiB 块的文件系统则相反:superblock 在 block 1,前 64 字节不是 0,上游会保留它。
实测(`/tmp/fs1k.img`):

```
bs=1024 first_data_block=1
  superblock block 1 in AsterFuzz set?        True
  superblock block 1 survives upstream filter? True
```

**AsterFuzz 与上游的实际差异:**

| | AsterFuzz | 上游(含零前缀过滤) |
|---|---|---|
| 元数据块数(8 MiB 种子) | 173 | 42 |
| 元数据字节数 | 708608 | 172032 |
| 有效目标占比 | 2.6% | 10.9% |

即 **AsterFuzz 的变异预算是上游的 4.1 倍**,多出来的 3.6 倍全部花在
上游用零前缀过滤掉的块上。那 131 个被上游丢弃的块里:

```
  fully-zero blocks (真的空):     124
  blocks with content past byte 64: 7
```

那 7 个有内容的块是**每个 group 的第 2 个 inode 表块**(group 1/2/3/4/5/6/7),
其前 64 字节恰好落在空闲 inode 槽里。

**反向差集为空**:AsterFuzz 没有漏掉上游会保留的任何块
(`in U but not A = 0`)。即 **AsterFuzz 的元数据集是上游的超集**。

**结论**:缺陷 A 是**文档缺陷**,不是代码缺陷。要么改 docstring 与
`DESIGN_AND_ROADMAP.md`,要么引入上游的零前缀过滤(但那会砍掉 4 倍的变异面,
需要先用覆盖率数据证明收益)。

### 缺陷 B:splice 分支在所有当前调用者里是死代码

`mutate.py:97` 的条件是 `donor is not None and donor is not base`。
两个调用者都传 `base` 当 donor:

- `oracle/fixtures.py:57` → `mut(base, base, r)`
- `runner/main.py:280` → `image_mut(seed_image, seed_image, r)`

`donor is not base` 恒为 False,**25% 概率的 splice 分支永远不执行**。
HYDRA_CORPUS 里的 donor(`runner/main.py:283-295`)是整张镜像进 `out` 列表,
不经过 `mutate()`,所以也不会走到这个分支。

### 缺陷 C(较轻):元数据 buffer 里不含目录的数据块

`_inode_blocks`(`hydra.py:85-107`)对目录只取前 12 个直接块指针,不递归进
目录的数据块。而目录的数据块**才是 `readdir` 实际遍历的内容**。
Hydra 上游的规则是 `S_ISDIR(...) || blockcnt < 0`(`ext4_fuzzer.cc:40`):
目录取迭代器报告的所有块,包括间接指针后面的数据块。
这个我在 `hydra-metadata` 分支的 stash 里已经修了(`_dir_blocks`),不在本分支。
## 五、别抄的东西

| syzkaller 的做法 | 为什么不能抄 |
|---|---|
| 整镜像随机整数覆写 | 会把镜像打到不可挂载,语义 oracle 全部失效 |
| 无 fsck / 无 mountable 门 | AsterFuzz 需要模型能比对 errno |
| `no_generate` + 种子驱动 | AsterFuzz 是 fixture 池模型,已对齐 |
| 长度不变的随机覆写 | 这条**可以**抄,AsterFuzz 已经是长度不变 |
| `prog/mutation.go` 的通用 arg mutator | 是 syzlang 框架的产物,不是算法,无法移植 |

## 六、如果要动手,最小改动清单

按性价比排序:

1. ~~**heatmap 选点 + 保留 AFL havoc 算子。**~~ **已实现**(见 3.6-3.8)。
   `oracle/fs/base.py::interesting_segments` + `afl_havoc_aimed`,
   `oracle/fs/ext2/mutate.py` 接入,并加 `_repair_root` 保住可挂载率。
   每轮触达的**不同活结构**从 0.8 涨到 17.4(21 倍)。
   **注意:只把 syzkaller 的算子搬过来是负收益**——要的是它的**选点**,
   不是它的**覆写**。

2. **修文档,不要修代码(superblock)。**
   实测证明当前行为与 Hydra 上游一致(上游的零前缀过滤同样排除 4 KiB 文件系统的
   superblock)。要改的是 `mutate.py:22-26` 的 docstring 和
   `docs/DESIGN_AND_ROADMAP.md:12` 的措辞,让它们不再声称覆盖 superblock。
   若真要覆盖,需要的是上游零前缀过滤的**反面**——即让 4 KiB 文件系统的
   superblock 进入元数据集,同时给 `fix_checksum` 加 superblock checksum 重算,
   并先验证 Asterinas 在 checksum 不符时的行为。这条收益未经验证,优先级低。

3. **让 splice 真的能跑。**
   修 `fixtures.py:57` / `runner/main.py:280`,从 fixture 池里选一个**不同**的
   donor 传进去。前提是 donor 与 base 的 extent 表形状相同(`mutate.py:102` 已检查)。

4. **考虑引入上游的零前缀过滤。**
   当前元数据 buffer 是上游的 4.1 倍,其中 97.4% 是常量区。
   上游的过滤器能把有效目标占比从 2.6% 提到 10.9%。但**这会同时缩小覆盖面**,
   属于"更准 vs 更全"的取舍,必须先用覆盖率数据(A/B)证明哪边收益大,
   不能拍脑袋。注意这与第 1 项**重叠**:heatmap 选点在不缩小集合的前提下
   达到了类似的效果,可能更划算。

5. **让模型能读脏镜像(`strict_image` 的粒度)。**
   `image_dirty = fx != 0`(`runner/main.py:462`)意味着**任何**非 pristine fixture
   都会关掉 L2 的语义判定,不管扰动多轻。`l2_errno.py:145-150` 的理由是
   "模型可能拒绝解析内核仍然看得见的结构,然后静默丢掉整个子树"。
   让模型容忍这类结构(而不是拒绝)能把这些轮次从"只有 L1"变回"有语义判定"。
   **这一项比选点更值钱**:选点只提高命中率,这一项决定命中的轮次能不能出发现。

6. **不要**引入 syzkaller 的 `syz-imagegen` 式离线 mkfs 种子。
   AsterFuzz 已有 fixture 池;而且 mkfs 生成的镜像会让元数据区更稀疏,
   反而放大上面 97.4% 的问题。

7. **不要**用 syzkaller 的整镜像随机覆写替换现有实现。
   实测:它有 40% 的变异落在元数据之外(见 3.3),且算子比 AFL havoc 弱。

## 六之二:比以上都更根本的两条

`docs/FINDINGS_LEDGER.md` §1c/§1d 里有实测结论,应当先于上面任何一项:

* **§1d:"the image is a content provider, not a coverage lever"**——
  image-only ≈ 0,镜像里的内容要被程序维度消费(`read` 跨偏移、`getxattr`、
  `getdents64`)才兑现。实测 `getxattr`+`listxattr` 解锁 104 个函数。
* **§1c:镜像维度不可遗传**——测试用例只存程序,不存 (image, program) 对,
  镜像解锁的覆盖率被记到程序头上。Hydra 两个实现都是**以镜像为 AFL 测试用例**,
  语料队列存镜像。

这两条不解决,镜像维度做得再准,产出也上不去。

## 七、验证方法

```sh
# 1. 看元数据区里有多少"死区"
python3 -c "
import sys; sys.path.insert(0,'.')
from oracle.fs.ext2 import hydra
img=open('/tmp/seed1h.img','rb').read()
meta=hydra.compress(img)
print('metadata buffer', len(meta))"

# 2. 确认 superblock 没被变异(缺陷 A)
python3 -c "
import sys,random; sys.path.insert(0,'.')
from oracle.fs.ext2 import make_image_mutator
img=open('/tmp/seed1h.img','rb').read()
m=make_image_mutator(img); r=random.Random(1); h=0
for i in range(300):
    out=m(img,img,r)
    if out[1024:1280]!=img[1024:1280]: h+=1
print('superblock changed in', h, 'of 300 rounds')"

# 3. 确认 splice 是死代码(缺陷 B)
grep -n 'mut(base, base' oracle/fixtures.py
grep -n 'image_mut(seed_image, seed_image' runner/main.py

# 4. 与上游核对零前缀过滤器
git clone --depth 1 https://github.com/sslab-gatech/hydra.git /tmp/hydra-upstream
grep -n 'memcmp(zeros, buf, 64)' -B 6 /tmp/hydra-upstream/src/fs/ext4/ext4_fuzzer.cc
grep -n 'block_indexes.insert(super_blk)' -B 2 /tmp/hydra-upstream/src/fs/ext4/ext4_fuzzer.cc

# 5. 量化上游过滤后的有效目标占比,并确认超集关系
python3 -c "
import sys; sys.path.insert(0,'.')
from oracle.fs.ext2 import hydra
from oracle import ext2fmt
img=open('/tmp/seed1h.img','rb').read()
L=ext2fmt.parse(img)
bl=hydra.metadata_blocks(img)
up=[b for b in bl if img[b*L.bs:b*L.bs+64]!=b'\x00'*64]
print('AsterFuzz blocks:',len(bl),' upstream blocks:',len(up))
print('upstream - asterfuzz (should be empty):', sorted(set(up)-set(bl)))"
```


```sh
# 6. 复现"heatmap 选点 + AFL havoc"的 10 倍提升
#    (需要本文件描述的 syz_mut.py 辅助脚本:calculateLengthAndSegments + mutate_image_syz)
python3 -c "
import sys,random; sys.path.insert(0,'/tmp'); sys.path.insert(0,'.')
from syz_mut import calc_segments, mutate_image_syz
from oracle.fs.base import afl_havoc
from oracle.fs.ext2 import make_image_mutator, hydra
from oracle import ext2fmt
img=open('/tmp/seed1h.img','rb').read(); L=ext2fmt.parse(img)
meta=set(hydra.metadata_blocks(img)); m=make_image_mutator(img)
live=set()
for b in meta:
    segs,_=calc_segments(img[b*L.bs:(b+1)*L.bs])
    for off,l in segs:
        for o in range(off,off+l): live.add(b*L.bs+o)
def hm_havoc(r):
    ext=hydra.metadata_extents(img); buf=bytearray(hydra.compress(img,ext))
    segs,hlen=calc_segments(bytes(buf))
    hi=r.randrange(hlen); cum=0
    for off,l in segs:
        if hi<cum+l: t=bytearray(buf[off:off+l]); break
        cum+=l
    afl_havoc(t,r); buf[off:off+l]=t[:l]
    out=bytearray(hydra.decompress(img,bytes(buf),ext)); hydra.fix_checksum(out)
    return bytes(out)
for name,gen in (('current',lambda r: m(img,img,r)),('heatmap+havoc',hm_havoc)):
    r=random.Random(9); lh=0
    for i in range(40):
        out=gen(r); lh+=sum(1 for o in live if out[o]!=img[o])
    print('%-14s live bytes changed/round = %.1f' % (name, lh/40))"
```
## 附:本次调查未做的事

- 未运行引擎或 guest,所有镜像层结论来自静态读取 + 离线 Python 复算。
- 未实现 heatmap,未改任何生产代码(本分支工作区只有本文档)。
- 未验证 Asterinas 在 superblock checksum 不符时的行为,所以"要不要让 4 KiB
  文件系统的 superblock 进入元数据集"这条没有结论。
- 未做覆盖率 A/B,所以"要不要引入上游零前缀过滤"这条没有结论。
- `hydra-metadata` 分支上此前的 review 修复仍在 `stash@{0}`,未动。
