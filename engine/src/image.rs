//! The paths that actually exist in the seed image.
//!
//! This is Hydra's `src/istat/istat`, in Rust. Hydra mounts the image, walks
//! it, and writes a flat list of (path, type); the mutator then draws *every*
//! non-creating path argument from that list, and only invents a name when it
//! is creating something. `Program` there holds it as `avail_files` /
//! `avail_dirs` / `avail_non_dirs`, which is the shape reproduced here.
//!
//! Why it matters, measured rather than argued: before this existed, 101 of 103
//! path arguments across three corpus programs named something the image did
//! not contain. The programs invented plausible names -- `d1/sub`, `d1/sub/deep`,
//! `f1` -- under a real top-level directory, so the lookup walked most of the
//! way and then failed on the last component. ENOENT, no filesystem code
//! reached, and the image dimension had nothing to perturb that a program would
//! ever read.
//!
//! The on-disk offsets are a deliberate mirror of `oracle/ext2fmt.py`, which is
//! the version already validated against `e2fsck` and against the kernel. Two
//! parsers of the same format is one more than this project should have; the
//! point of the note in that file about `s_desc_size` living at 0xF0 rather
//! than 0xFC applies here with full force.

use std::collections::HashSet;

use rand::Rng;

const S_IFIFO: u16 = 0x1000;
const S_IFCHR: u16 = 0x2000;
const S_IFDIR: u16 = 0x4000;
const S_IFBLK: u16 = 0x6000;
const S_IFREG: u16 = 0x8000;
const S_IFLNK: u16 = 0xA000;
const S_IFSOCK: u16 = 0xC000;

const SB_BLOCKS_COUNT: usize = 0x04;const SB_FIRST_DATA_BLOCK: usize = 0x14;
const SB_LOG_BLOCK_SIZE: usize = 0x18;
const SB_BLOCKS_PER_GROUP: usize = 0x20;
const SB_INODES_PER_GROUP: usize = 0x28;
const SB_MAGIC: usize = 0x38;
const SB_REV_LEVEL: usize = 0x4C;
const SB_INODE_SIZE: usize = 0x58;
const SB_FEATURE_INCOMPAT: usize = 0x60;
/// `s_desc_size` is at 0xF0. 0xFC is the high half of `s_default_mount_opts`,
/// and reading that word instead is what made every multi-group image parse
/// group 0 correctly and every later group as noise.
const SB_DESC_SIZE: usize = 0xF0;
const INCOMPAT_64BIT: u32 = 0x80;

const I_MODE: usize = 0x00;
const I_BLOCK: usize = 0x28;
const I_BLOCKS: usize = 15;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Dir,
    File,
    Symlink,
    Fifo,
    Sock,
    Chr,
    Blk,
}

#[derive(Clone, Debug)]
pub struct Obj {
    pub path: String,
    pub kind: Kind,
}

fn kind_of(mode: u16) -> Option<Kind> {
    Some(match mode & 0xF000 {
        S_IFREG => Kind::File,
        S_IFDIR => Kind::Dir,
        S_IFLNK => Kind::Symlink,
        S_IFIFO => Kind::Fifo,
        S_IFSOCK => Kind::Sock,
        S_IFCHR => Kind::Chr,
        S_IFBLK => Kind::Blk,
        _ => return None,
    })
}

/// What a path argument should name, the way Hydra's mutators choose between
/// `avail_files` / `avail_dirs` / `avail_non_dirs`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Want {
    /// Any existing object.
    Any,
    /// An existing directory -- `getdents64` and `rmdir` are only meaningful
    /// on one, and drawing a regular file makes every call a dead ENOTDIR.
    Dir,
    /// An existing non-directory. `unlink` on a directory is EISDIR, so the
    /// partition is what keeps that op worth running.
    NonDir,
    /// A name that does not exist yet, in a directory that does. Hydra's
    /// `rand_path()`: the parent is real, the leaf is not.
    Fresh,
}

pub struct PathPool {
    pub objs: Vec<Obj>,
    /// Indices into `objs`, partitioned the way Hydra partitions its pools.
    pub dirs: Vec<u32>,
    pub non_dirs: Vec<u32>,
}

impl PathPool {
    pub fn len(&self) -> usize {
        self.objs.len()
    }

    /// A path to hand a call that wants an existing object.
    ///
    /// Falls back through the partitions rather than giving up, because a pool
    /// holding only directories is a legitimate image and a mutator that
    /// returns nothing there simply stops inserting the calls that reach the
    /// most code.
    pub fn pick(&self, want: Want, r: &mut impl Rng) -> Option<&Obj> {
        if self.objs.is_empty() {
            return None;
        }
        let order: &[Want] = match want {
            Want::Dir => &[Want::Dir, Want::Any, Want::NonDir],
            Want::NonDir => &[Want::NonDir, Want::Any, Want::Dir],
            _ => &[Want::Any],
        };
        for w in order {
            let idx = match w {
                Want::Dir => pick_from(&self.dirs, r),
                Want::NonDir => pick_from(&self.non_dirs, r),
                _ => Some(r.random_range(0..self.objs.len()) as u32),
            };
            if let Some(i) = idx {
                return self.objs.get(i as usize);
            }
        }
        None
    }

    /// What a path in the pool is, for the FD table's benefit.
    ///
    /// Linear rather than a `HashMap` because it is consulted once per `openat`
    /// in a replayed program -- a few dozen times -- and scanning 111 entries
    /// costs less than building a map would.
    pub fn kind_of(&self, path: &str) -> Option<Kind> {
        self.objs.iter().find(|o| o.path == path).map(|o| o.kind)
    }
}

pub(crate) fn pick_from(v: &[u32], r: &mut impl Rng) -> Option<u32> {
    if v.is_empty() {
        None
    } else {
        Some(v[r.random_range(0..v.len())])
    }
}

struct Layout<'a> {
    img: &'a [u8],
    bs: usize,
    inode_size: usize,
    inodes_per_group: usize,
    /// (inode_table_block, first_block) per group descriptor.
    groups: Vec<(u32, u32)>,
}

fn u16le(b: &[u8], o: usize) -> Option<u16> {
    b.get(o..o + 2).map(|s| u16::from_le_bytes(s.try_into().unwrap()))
}
fn u32le(b: &[u8], o: usize) -> Option<u32> {
    b.get(o..o + 4).map(|s| u32::from_le_bytes(s.try_into().unwrap()))
}

impl<'a> Layout<'a> {
    fn parse(img: &'a [u8]) -> Option<Layout<'a>> {
        let sb = 1024usize;
        if img.len() < 2048 || u16le(img, sb + SB_MAGIC) != Some(0xEF53) {
            return None;
        }
        let log_bs = u32le(img, sb + SB_LOG_BLOCK_SIZE)?;
        if log_bs > 6 {
            return None;
        }
        let bs = 1024usize << log_bs;
        let rev = u32le(img, sb + SB_REV_LEVEL)?;
        let inode_size = if rev >= 1 {
            u16le(img, sb + SB_INODE_SIZE)? as usize
        } else {
            128
        };
        // Must be a power of two in [128, 256]; an unaligned read here is the
        // signature of an image that is not ext2 at all.
        if !(128..=256).contains(&inode_size) || inode_size & (inode_size - 1) != 0 {
            return None;
        }
        let first_data_block = u32le(img, sb + SB_FIRST_DATA_BLOCK)?;
        if first_data_block > 1 {
            return None;
        }
        let blocks_per_group = u32le(img, sb + SB_BLOCKS_PER_GROUP)? as usize;
        let inodes_per_group = u32le(img, sb + SB_INODES_PER_GROUP)? as usize;
        if !(8..=32768).contains(&blocks_per_group) || !(8..=bs * 8).contains(&inodes_per_group)
        {
            return None;
        }
        // Stride is 32 unless the filesystem is 64bit *and* says otherwise --
        // which is what the kernel does. Guessing "64 above a 1K block size",
        // as an earlier version here did, reads group 0 right by luck and
        // every later group as noise.
        let incompat = u32le(img, sb + SB_FEATURE_INCOMPAT)?;
        let mut desc = 32usize;
        if incompat & INCOMPAT_64BIT != 0 && rev >= 1 {
            if let Some(raw) = u16le(img, sb + SB_DESC_SIZE) {
                if raw >= 32 {
                    desc = raw as usize;
                }
            }
        }
        let gd_off = (first_data_block as usize + 1) * bs;
        let total_blocks = u32le(img, sb + SB_BLOCKS_COUNT)?;
        if total_blocks as usize * bs > img.len() || gd_off + desc > img.len() {
            return None;
        }
        let n = (total_blocks as usize - first_data_block as usize + blocks_per_group - 1)
            / blocks_per_group;
        let mut groups = Vec::new();
        for g in 0..n.min(64) {
            let o = gd_off + g * desc;
            if o + desc > img.len() {
                break;
            }
            let it = match u32le(img, o + 8) {
                Some(v) if v != 0 => v,
                // A group with no inode table means the descriptor stride is
                // wrong; bail rather than return a pool built from noise.
                _ => return None,
            };
            groups.push((it, first_data_block + g as u32 * blocks_per_group as u32));
        }
        if groups.is_empty() {
            return None;
        }
        Some(Layout { img, bs, inode_size, inodes_per_group, groups })
    }

    /// Byte offset of inode number `ino`. Numbers are 1-based: inode 1 sits at
    /// byte 0 of its table, so number n is index n-1. Using `ino` directly
    /// addresses the inode *after* the wanted one, which is how root (number 2)
    /// comes back zeroed and the whole walk collapses to an empty root.
    fn inode_off(&self, ino: u32) -> Option<usize> {
        if ino < 1 {
            return None;
        }
        let (g, idx) = ((ino - 1) as usize / self.inodes_per_group, (ino - 1) as usize % self.inodes_per_group);
        let _first_block = self.groups.get(g)?.1;
        let it = self.groups[g].0 as usize;
        let byte = idx * self.inode_size;
        let off = (it + byte / self.bs) * self.bs + byte % self.bs;
        (off + self.inode_size <= self.img.len()).then_some(off)
    }

    fn inode_mode(&self, ino: u32) -> Option<u16> {
        u16le(self.img, self.inode_off(ino)? + I_MODE)
    }

    /// Direct block numbers only. Indirect blocks are skipped rather than
    /// followed: a fuzzed image can point them anywhere, and chasing that here
    /// would mean chasing it in the guest too.
    fn block_ptrs(&self, ino: u32) -> Vec<u32> {
        let Some(off) = self.inode_off(ino) else { return Vec::new() };
        (0..I_BLOCKS)
            .filter_map(|k| u32le(self.img, off + I_BLOCK + k * 4))
            .collect()
    }

    /// One directory block, self-validating: `rec_len` must be 4-aligned, stay
    /// inside the block, and the walk must land exactly on the end. A block
    /// that fails is declined rather than half-parsed.
    fn read_dir_block(&self, blk: u32) -> Option<Vec<(u32, String)>> {
        let base = blk as usize * self.bs;
        if blk == 0 || base + self.bs > self.img.len() {
            return None;
        }
        let mut out = Vec::new();
        let mut cur = 0usize;
        while cur + 8 <= self.bs {
            let rec = u16le(self.img, base + cur + 4)? as usize;
            let nlen = *self.img.get(base + cur + 6)? as usize;
            if rec < 12 || rec & 3 != 0 || cur + rec > self.bs || 8 + nlen > rec {
                return None;
            }
            let ino = u32le(self.img, base + cur)?;
            let name = String::from_utf8_lossy(self.img.get(base + cur + 8..base + cur + 8 + nlen)?)
                .into_owned();
            if ino != 0 && !name.is_empty() {
                out.push((ino, name));
            }
            cur += rec;
        }
        (cur == self.bs).then_some(out)
    }
}

/// Walk `img` and return everything it contains.
pub fn pool_from_image(img: &[u8]) -> Option<PathPool> {
    let l = Layout::parse(img)?;
    let max_nodes = 4000usize;
    let max_depth = 12usize;

    let mut pool = PathPool { objs: Vec::new(), dirs: Vec::new(), non_dirs: Vec::new() };
    // Directory cycles are what make the naive recursion unbounded. Files are
    // deliberately *not* guarded: a hardlinked file has several names and every
    // one of them is a distinct path a caller can open, with its own link-count
    // semantics. Guarding on the inode drops the alternate names, which on the
    // current seed is four of the paths it should have found.
    let mut visited: HashSet<u32> = HashSet::new();

    fn add(l: &Layout, pool: &mut PathPool, visited: &mut HashSet<u32>,
           ino: u32, path: &str, depth: usize, max_nodes: usize, max_depth: usize) {
        if depth > max_depth || pool.objs.len() >= max_nodes {
            return;
        }
        let Some(mode) = l.inode_mode(ino) else { return };
        let Some(kind) = kind_of(mode) else { return };
        if kind == Kind::Dir && !visited.insert(ino) {
            return;
        }
        if !path.is_empty() {
            let i = pool.objs.len() as u32;
            pool.objs.push(Obj { path: path.to_string(), kind });
            match kind {
                Kind::Dir => pool.dirs.push(i),
                _ => pool.non_dirs.push(i),
            }
        }
        if kind != Kind::Dir {
            return;
        }
        for blk in l.block_ptrs(ino).into_iter().take(12) {
            let Some(ents) = l.read_dir_block(blk) else { continue };
            for (child_ino, name) in ents {
                if name == "." || name == ".." || name.contains('/') || name.contains('\0') {
                    continue;
                }
                let child = if path.is_empty() {
                    name.clone()
                } else {
                    format!("{path}/{name}")
                };
                add(l, pool, visited, child_ino, &child, depth + 1, max_nodes, max_depth);
            }
        }
    }

    // Inode 2 is root, always.
    add(&l, &mut pool, &mut visited, 2, "", 0, max_nodes, max_depth);
    if pool.objs.is_empty() {
        return None;
    }
    Some(pool)
}

/// The path pool for a filesystem that mounts empty: just the root.
///
/// ramfs starts with nothing on it, so every "existing" path the seed tree
/// would name is a lie -- `openat("/mnt/d1/a_rw")` answers ENOENT, and the
/// model (correctly) agrees, so the round judges cleanly but reaches no
/// code. With only the root in the pool, every path a call names is a
/// fresh one under it (`fresh_path`), and a program builds the filesystem
/// it then exercises: mkdirat, openat O_CREAT, write, readdir over what it
/// made. That is the only corpus shape an empty filesystem can be tested
/// with.
pub fn pool_for_empty_fs() -> PathPool {
    PathPool {
        objs: vec![Obj { path: String::new(), kind: Kind::Dir }],
        dirs: vec![0],
        non_dirs: Vec::new(),
    }
}

/// The path pool for a filesystem without an image dimension (ramfs) or one
/// the engine cannot parse (exfat): the shared seed tree `oracle/fs/base.py`
/// stages on every mountable filesystem. The engine's ext2 reader cannot
/// walk an exFAT cluster heap, and ramfs mounts empty, so in both cases the
/// vocabulary comes from the tree both filesystems are built to hold rather
/// than from the image bytes. Paths the filesystem cannot represent are not
/// here (base.py documents why the shared tree carries none).
///
/// `upper` names every entry in uppercase, which exFAT needs: Asterinas'
/// exFAT driver hashes the stream name from the case it sees while the
/// on-disk hash covers the uppercased name (FINDINGS_LEDGER §3,
/// dentry.rs:402), so a lowercase entry fails the hash and the listing
/// truncates to an empty root. The exFAT seed is built uppercase for the
/// same reason (`tools/build-exfat-seed.sh`); ramfs has no such rule and
/// takes the tree as written.
pub fn pool_from_seed_tree(upper: bool) -> PathPool {
    // The shared seed tree (`oracle/fs/base.py` SEED_TREE) plus the paths
    // `tools/mkseed2.sh` lays down, minus FIFOs, sockets and symlinks, which
    // exFAT cannot express. The committed canary corpus names the mkseed2
    // paths, so a pool without them would hand every seed an ENOENT on its
    // first path call. Both sources are kept in sync by hand: the list is
    // short and changes rarely.
    const TREE: &[(&str, Kind)] = &[
        ("d1", Kind::Dir),
        ("d1/x", Kind::File),
        ("d1/sub", Kind::Dir),
        ("d1/sub/deep", Kind::File),
        ("d1/empty", Kind::Dir),
        ("f1", Kind::File),
        ("f2", Kind::File),
        ("top", Kind::File),
        ("d1/a_exec", Kind::File),
        ("d1/a_none", Kind::File),
        ("d1/a_other", Kind::File),
        ("d1/a_priv", Kind::File),
        ("d1/a_ro", Kind::File),
        ("d1/a_rw", Kind::File),
        ("d1/a_setgid", Kind::File),
        ("d1/a_setuid", Kind::File),
        ("d1/big1", Kind::File),
        ("d1/hl", Kind::Dir),
        ("d1/hub", Kind::File),
        ("d1/xattr_f", Kind::File),
        ("d2", Kind::Dir),
        ("d2/sub", Kind::Dir),
        ("d2/sub/big2", Kind::File),
        ("d2/sub/sub2", Kind::Dir),
        ("d2/sub/sub2/sub3", Kind::Dir),
        ("d2/sub/sub2/sub3/deep1", Kind::File),
        ("d2/sub/sub2/sub3/deep2", Kind::File),
        ("d3", Kind::Dir),
        ("d3/s1", Kind::File),
        ("d3/s2", Kind::File),
        ("d3/s3", Kind::File),
        ("d3/s4", Kind::File),
        ("empty", Kind::Dir),
        ("lost+found", Kind::Dir),
        ("many", Kind::Dir),
        ("many/n1", Kind::Dir),
        ("many/n2", Kind::Dir),
        ("ro", Kind::Dir),
        ("ro/big3", Kind::File),
        ("ro/none", Kind::File),
        ("ro/priv", Kind::File),
        ("ro/secret", Kind::File),
    ];
    let mut pool = PathPool { objs: Vec::new(), dirs: Vec::new(), non_dirs: Vec::new() };
    for (path, kind) in TREE {
        let path = if upper { path.to_uppercase() } else { (*path).to_string() };
        let i = pool.objs.len() as u32;
        pool.objs.push(Obj { path, kind: *kind });
        match kind {
            Kind::Dir => pool.dirs.push(i),
            _ => pool.non_dirs.push(i),
        }
    }
    pool
}
