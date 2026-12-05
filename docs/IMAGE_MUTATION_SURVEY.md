# AsterFuzz 镜像变异 vs syzkaller 镜像变异

分支 `feature/image-mutation-survey`(基于 `hydra-metadata`)。本文件只记录**已验证**的事实。
所有行号引用自 `/tmp/asterfuzz-l2-lkl`;Hydra 上游行号引用自
`/tmp/hydra-upstream`(sslab-gatech/hydra,master)。

## 一句话结论

**不能直接抄 syzkaller,而且方向是反的。**

syzkaller 的镜像变异是**整镜像随机字节覆写**,简单到只有 15 行,但它把"镜像是否合法"
完全交给内核去撞;AsterFuzz 的镜像是**元数据区定向 Havoc**,复杂得多,但它保证了镜像
仍是"能挂载的 ext2",这才是它能做语义 oracle 的前提。

两者的目标不同:syzkaller 找**内核崩溃**,AsterFuzz 找**语义分歧**(errno 对不对、
状态对不对)。后者要求镜像可解析,否则模型无法比对。

想从 syzkaller 抄的,只有一样东西值得抄:**它的 heatmap 选点**。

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

### 3.3 一个反直觉的实测

我测了 300 轮,看 inode 表前 256 字节(第一个活跃 inode)被改的概率:

```
300 rounds: superblock bytes changed in 0 rounds
              inode-table bytes changed in 3 rounds
```

而整块 4KiB 被改的概率是 15/60。**说明 havoc 确实在做改动,但改的字节大多落在
结构性弱的位置**——恰好是 heatmap 会跳过、但内核不读的地方。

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

1. **在 `afl_havoc` 之前加 heatmap 选点。**
   在 `oracle/fs/ext2/mutate.py` 里实现 syzkaller 的 `calculateLengthAndSegments`
   (64 字节粒度、跳过常量块),把选点权重从均匀改为按"有趣段"长度加权。
   约 30 行,直接针对上面 97.4% 的死区。**这是本调查唯一推荐动手的项。**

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
   不能拍脑袋。

5. **不要**引入 syzkaller 的 `syz-imagegen` 式离线 mkfs 种子。
   AsterFuzz 已有 fixture 池;而且 mkfs 生成的镜像会让元数据区更稀疏,
   反而放大上面 97.4% 的问题。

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

## 附:本次调查未做的事

- 未运行引擎或 guest,所有镜像层结论来自静态读取 + 离线 Python 复算。
- 未实现 heatmap,未改任何生产代码(本分支工作区只有本文档)。
- 未验证 Asterinas 在 superblock checksum 不符时的行为,所以"要不要让 4 KiB
  文件系统的 superblock 进入元数据集"这条没有结论。
- 未做覆盖率 A/B,所以"要不要引入上游零前缀过滤"这条没有结论。
- `hydra-metadata` 分支上此前的 review 修复仍在 `stash@{0}`,未动。
