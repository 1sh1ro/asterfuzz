//! Native Rust ext2 image mutator for online image evolution and crash hunting.
//!
//! Previously, `ext2` in the Rust engine built four perturbed fixtures once at
//! startup via Python (`oracle.fixtures`), filtered them through `mountable()`,
//! and froze the pool for the entire run. That prevented image-space evolution
//! and filtered out the severely corrupted metadata structures that trigger
//! Rust `unwrap()`, `debug_assert!`, arithmetic overflow, and parser faults.
//!
//! This module parses ext2 on-disk geometry directly in Rust (sub-millisecond
//! per mutation, zero Python subprocess overhead) and supports two modes:
//! - normal evolution (`crash_hunt = false`): mutates metadata structures while
//!   preserving basic mountability (`usable()`), mirroring `exfat.rs`;
//! - crash-hunting (`crash_hunt = true`): bypasses the mountability gate and
//!   applies targeted destructive mutations across root inode #2, superblock
//!   bounds, block-group/bitmap accounting, indirect block pointer trees, xattr
//!   blocks, and directory entry framing.

use rand::Rng;

const SB_OFF: usize = 1024;
const EXT2_MAGIC: u16 = 0xEF53;
const EXT2_XATTR_MAGIC: u32 = 0xEA02_0000;

// Superblock field offsets (relative to SB_OFF = 1024)
const SB_INODES_COUNT: usize = 0x00;
const SB_BLOCKS_COUNT: usize = 0x04;
const SB_R_BLOCKS_COUNT: usize = 0x08;
const SB_FREE_BLOCKS_COUNT: usize = 0x0C;
const SB_FREE_INODES_COUNT: usize = 0x10;
const SB_FIRST_DATA_BLOCK: usize = 0x14;
const SB_LOG_BLOCK_SIZE: usize = 0x18;
const SB_BLOCKS_PER_GROUP: usize = 0x20;
const SB_INODES_PER_GROUP: usize = 0x28;
const SB_MAGIC: usize = 0x38;
const SB_REV_LEVEL: usize = 0x4C;
const SB_FIRST_INO: usize = 0x54;
const SB_INODE_SIZE: usize = 0x58;
const SB_FEATURE_INCOMPAT: usize = 0x60;
const SB_FEATURE_RO_COMPAT: usize = 0x64;
const SB_DESC_SIZE: usize = 0xF0;
const INCOMPAT_64BIT: u32 = 0x80;

// Block group descriptor offsets
const BG_BLOCK_BITMAP: usize = 0x00;
const BG_INODE_BITMAP: usize = 0x04;
const BG_INODE_TABLE: usize = 0x08;
const BG_FREE_BLOCKS_COUNT: usize = 0x0C;
const BG_FREE_INODES_COUNT: usize = 0x0E;
const BG_USED_DIRS_COUNT: usize = 0x10;

// Inode field offsets
const I_MODE: usize = 0x00;
const I_UID: usize = 0x02;
const I_SIZE_LO: usize = 0x04;
const I_DTIME: usize = 0x14;
const I_GID: usize = 0x18;
const I_LINKS_COUNT: usize = 0x1A;
const I_BLOCKS: usize = 0x1C;
const I_FLAGS: usize = 0x20;
const I_BLOCK: usize = 0x28;
const I_FILE_ACL: usize = 0x68;
const I_SIZE_HIGH: usize = 0x6C;

const S_IFIFO: u16 = 0x1000;
const S_IFCHR: u16 = 0x2000;
const S_IFDIR: u16 = 0x4000;
const S_IFBLK: u16 = 0x6000;
const S_IFREG: u16 = 0x8000;
const S_IFLNK: u16 = 0xA000;

#[derive(Clone, Copy, Debug)]
struct GroupDesc {
    block_bitmap: u32,
    inode_bitmap: u32,
    inode_table: u32,
}

#[derive(Clone, Debug)]
pub struct Ext2Geom {
    pub block_size: usize,
    pub blocks_count: u32,
    pub inodes_count: u32,
    pub first_data_block: u32,
    pub blocks_per_group: u32,
    pub inodes_per_group: u32,
    pub inode_size: usize,
    pub desc_size: usize,
    pub gd_off: usize,
    groups: Vec<GroupDesc>,
}

fn r_u16(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off + 2)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn r_u32(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off + 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn w_u16(b: &mut [u8], off: usize, v: u16) {
    if let Some(s) = b.get_mut(off..off + 2) {
        s.copy_from_slice(&v.to_le_bytes());
    }
}

fn w_u32(b: &mut [u8], off: usize, v: u32) {
    if let Some(s) = b.get_mut(off..off + 4) {
        s.copy_from_slice(&v.to_le_bytes());
    }
}

impl Ext2Geom {
    pub fn parse(img: &[u8]) -> Option<Self> {
        if img.len() < SB_OFF + 256 {
            return None;
        }
        if r_u16(img, SB_OFF + SB_MAGIC)? != EXT2_MAGIC {
            return None;
        }
        let log_bs = r_u32(img, SB_OFF + SB_LOG_BLOCK_SIZE)?;
        if log_bs > 6 {
            return None;
        }
        let block_size = 1024usize.checked_shl(log_bs)?;
        let inodes_count = r_u32(img, SB_OFF + SB_INODES_COUNT)?;
        let blocks_count = r_u32(img, SB_OFF + SB_BLOCKS_COUNT)?;
        let first_data_block = r_u32(img, SB_OFF + SB_FIRST_DATA_BLOCK)?;
        let blocks_per_group = r_u32(img, SB_OFF + SB_BLOCKS_PER_GROUP)?;
        let inodes_per_group = r_u32(img, SB_OFF + SB_INODES_PER_GROUP)?;
        if blocks_count == 0
            || inodes_count == 0
            || blocks_per_group == 0
            || inodes_per_group == 0
        {
            return None;
        }
        let rev = r_u32(img, SB_OFF + SB_REV_LEVEL)?;
        let inode_size = if rev >= 1 {
            r_u16(img, SB_OFF + SB_INODE_SIZE)? as usize
        } else {
            128
        };
        if inode_size < 128 || inode_size > block_size {
            return None;
        }
        let incompat = r_u32(img, SB_OFF + SB_FEATURE_INCOMPAT)?;
        let desc_size = if (incompat & INCOMPAT_64BIT) != 0 {
            let d = r_u16(img, SB_OFF + SB_DESC_SIZE)? as usize;
            if d >= 32 { d } else { 32 }
        } else {
            32
        };
        let gd_block = if block_size == 1024 { 2usize } else { 1usize };
        let gd_off = gd_block.checked_mul(block_size)?;
        let ngroups_raw = ((blocks_count as u64).saturating_sub(first_data_block as u64)
            + blocks_per_group as u64
            - 1)
            / blocks_per_group as u64;
        let ngroups = (ngroups_raw as usize).clamp(1, 1024);
        let mut groups = Vec::with_capacity(ngroups);
        for g in 0..ngroups {
            let off = gd_off.checked_add(g.checked_mul(desc_size)?)?;
            if off + 32 > img.len() {
                break;
            }
            let block_bitmap = r_u32(img, off + BG_BLOCK_BITMAP)?;
            let inode_bitmap = r_u32(img, off + BG_INODE_BITMAP)?;
            let inode_table = r_u32(img, off + BG_INODE_TABLE)?;
            groups.push(GroupDesc {
                block_bitmap,
                inode_bitmap,
                inode_table,
            });
        }
        if groups.is_empty() {
            return None;
        }
        Some(Ext2Geom {
            block_size,
            blocks_count,
            inodes_count,
            first_data_block,
            blocks_per_group,
            inodes_per_group,
            inode_size,
            desc_size,
            gd_off,
            groups,
        })
    }

    pub fn block_off(&self, blk: u32, img_len: usize) -> Option<usize> {
        let off = (blk as usize).checked_mul(self.block_size)?;
        if off.checked_add(self.block_size)? <= img_len {
            Some(off)
        } else {
            None
        }
    }

    pub fn inode_off(&self, ino: u32, img_len: usize) -> Option<usize> {
        if ino == 0 || ino > self.inodes_count {
            return None;
        }
        let idx = (ino - 1) as usize;
        let g = idx / (self.inodes_per_group as usize);
        let local = idx % (self.inodes_per_group as usize);
        let gd = self.groups.get(g)?;
        if gd.inode_table == 0 {
            return None;
        }
        let table_off = (gd.inode_table as usize).checked_mul(self.block_size)?;
        let off = table_off.checked_add(local.checked_mul(self.inode_size)?)?;
        if off.checked_add(128)? <= img_len {
            Some(off)
        } else {
            None
        }
    }

    /// Collect up to 64 active (nonzero mode) inodes plus their byte offsets.
    fn active_inodes(&self, img: &[u8]) -> Vec<(u32, usize, u16)> {
        let mut out = Vec::new();
        let max_ino = self.inodes_count.min(256);
        for ino in 2..=max_ino {
            if let Some(off) = self.inode_off(ino, img.len()) {
                if let Some(mode) = r_u16(img, off + I_MODE) {
                    if mode != 0 {
                        out.push((ino, off, mode));
                        if out.len() >= 64 {
                            break;
                        }
                    }
                }
            }
        }
        out
    }
}

/// Minimum mountability gate for normal (non-crash-hunt) online ext2 evolution.
pub fn usable(img: &[u8]) -> bool {
    let Some(g) = Ext2Geom::parse(img) else {
        return false;
    };
    let Some(root_off) = g.inode_off(2, img.len()) else {
        return false;
    };
    let Some(mode) = r_u16(img, root_off + I_MODE) else {
        return false;
    };
    if (mode & 0xF000) != S_IFDIR {
        return false;
    }
    let Some(links) = r_u16(img, root_off + I_LINKS_COUNT) else {
        return false;
    };
    if links == 0 {
        return false;
    }
    let Some(b0) = r_u32(img, root_off + I_BLOCK) else {
        return false;
    };
    b0 != 0 && b0 < g.blocks_count && g.block_off(b0, img.len()).is_some()
}

/// Mutate an ext2 disk image in memory.
/// Coarse on-disk ext2 metadata regions used for exact credit assignment and
/// adaptive avoidance when a region repeatedly hits an already-seen crash.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(usize)]
pub enum Ext2Region {
    RootInode = 0,
    Superblock = 1,
    BgdtPointers = 2,
    BgdtCountersAndBitmaps = 3,
    NonRootInode = 4,
    IndirectTree = 5,
    XattrBlock = 6,
    DirEntries = 7,
    HavocGpt = 8,
}

impl Ext2Region {
    pub const COUNT: usize = 9;
    pub const ALL: [Ext2Region; Self::COUNT] = [
        Ext2Region::RootInode,
        Ext2Region::Superblock,
        Ext2Region::BgdtPointers,
        Ext2Region::BgdtCountersAndBitmaps,
        Ext2Region::NonRootInode,
        Ext2Region::IndirectTree,
        Ext2Region::XattrBlock,
        Ext2Region::DirEntries,
        Ext2Region::HavocGpt,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Ext2Region::RootInode => "root_inode",
            Ext2Region::Superblock => "superblock",
            Ext2Region::BgdtPointers => "bgdt_ptrs",
            Ext2Region::BgdtCountersAndBitmaps => "bgdt_bitmaps",
            Ext2Region::NonRootInode => "non_root_inode",
            Ext2Region::IndirectTree => "indirect_tree",
            Ext2Region::XattrBlock => "xattr",
            Ext2Region::DirEntries => "dir_entries",
            Ext2Region::HavocGpt => "havoc_gpt",
        }
    }

    fn allowed_in_normal(self) -> bool {
        matches!(
            self,
            Ext2Region::BgdtCountersAndBitmaps
                | Ext2Region::NonRootInode
                | Ext2Region::IndirectTree
                | Ext2Region::XattrBlock
                | Ext2Region::DirEntries
                | Ext2Region::HavocGpt
        )
    }
}

/// Adaptive region scheduler for ext2 image mutations.
///
/// Regions that trigger repeated (already-seen) crashes decay exponentially
/// and enter an escalating cooldown window, automatically steering mutation
/// budget away from shallow known crash walls toward unexplored post-mount
/// metadata structures.
#[derive(Clone, Debug)]
pub struct RegionBandit {
    weights: [f64; Ext2Region::COUNT],
    cooldown: [u32; Ext2Region::COUNT],
    repeat_crashes: [u32; Ext2Region::COUNT],
    cov_gains: [u32; Ext2Region::COUNT],
}

impl Default for RegionBandit {
    fn default() -> Self {
        Self::new()
    }
}

impl RegionBandit {
    pub fn new() -> Self {
        Self {
            weights: [0.6, 0.8, 0.6, 1.2, 1.2, 1.4, 1.0, 1.3, 0.6],
            cooldown: [0; Ext2Region::COUNT],
            repeat_crashes: [0; Ext2Region::COUNT],
            cov_gains: [0; Ext2Region::COUNT],
        }
    }

    /// Advance one round, decrementing active region cooldowns.
    pub fn tick(&mut self) {
        for c in &mut self.cooldown {
            if *c > 0 {
                *c -= 1;
            }
        }
    }

    pub fn weight(&self, r: Ext2Region) -> f64 {
        self.weights[r as usize]
    }

    pub fn cooldown(&self, r: Ext2Region) -> u32 {
        self.cooldown[r as usize]
    }

    /// Pick one ext2 region weighted by current bandit scores, skipping
    /// regions currently in cooldown (unless every eligible region is cooling).
    pub fn pick(&self, rng: &mut impl Rng, crash_hunt: bool) -> Ext2Region {
        let mut total = 0.0f64;
        for r in Ext2Region::ALL {
            if !crash_hunt && !r.allowed_in_normal() {
                continue;
            }
            if self.cooldown[r as usize] == 0 {
                total += self.weights[r as usize];
            }
        }
        let ignore_cd = total <= 0.0;
        if ignore_cd {
            for r in Ext2Region::ALL {
                if !crash_hunt && !r.allowed_in_normal() {
                    continue;
                }
                total += self.weights[r as usize];
            }
        }
        let mut draw = rng.random::<f64>() * total;
        let mut fallback = Ext2Region::DirEntries;
        for r in Ext2Region::ALL {
            if !crash_hunt && !r.allowed_in_normal() {
                continue;
            }
            if !ignore_cd && self.cooldown[r as usize] > 0 {
                continue;
            }
            fallback = r;
            draw -= self.weights[r as usize];
            if draw <= 0.0 {
                return r;
            }
        }
        fallback
    }

    /// Suppress a region that just produced an already-seen crash.
    pub fn penalize_repeated_crash(&mut self, r: Ext2Region) {
        let idx = r as usize;
        self.repeat_crashes[idx] = self.repeat_crashes[idx].saturating_add(1);
        self.weights[idx] = (self.weights[idx] * 0.2).max(0.01);
        let shift = self.repeat_crashes[idx].saturating_sub(1).min(4);
        let cd = (64u32 << shift).min(1024);
        self.cooldown[idx] = self.cooldown[idx].max(cd);
    }

    /// Reward a region that reached new coverage without crashing.
    pub fn reward_coverage(&mut self, r: Ext2Region) {
        let idx = r as usize;
        self.cov_gains[idx] = self.cov_gains[idx].saturating_add(1);
        self.weights[idx] = (self.weights[idx] * 1.15 + 0.05).min(4.0);
    }

    /// Reward a region that discovered a brand-new crash signature.
    pub fn reward_novel_crash(&mut self, r: Ext2Region) {
        let idx = r as usize;
        self.weights[idx] = (self.weights[idx] * 1.3 + 0.1).min(4.0);
    }

    /// Compact diagnostic line of current weights, cooldowns, and repeat hits.
    pub fn summary(&self) -> String {
        Ext2Region::ALL
            .iter()
            .map(|&r| {
                let i = r as usize;
                format!(
                    "{}={:.2}(cd={},rep={},cov={})",
                    r.name(),
                    self.weights[i],
                    self.cooldown[i],
                    self.repeat_crashes[i],
                    self.cov_gains[i]
                )
            })
            .collect::<Vec<_>>()
            .join(" ")
    }
}

/// Mutate an ext2 disk image using `bandit` weights and return both the
/// mutated bytes and the exact metadata regions touched.
pub fn mutate_with_bandit(
    base: &[u8],
    donor: &[u8],
    rng: &mut impl Rng,
    crash_hunt: bool,
    bandit: &RegionBandit,
) -> (Vec<u8>, Vec<Ext2Region>) {
    if base.is_empty() {
        return (Vec::new(), Vec::new());
    }
    let mut out = base.to_vec();
    let Some(geom) = Ext2Geom::parse(&out) else {
        if !donor.is_empty() && donor.len() == out.len() && rng.random_bool(0.35) {
            out = donor.to_vec();
        } else {
            let limit = out.len().min(65536);
            havoc_range(&mut out, 0, limit, rng, 4);
        }
        ensure_diff(&mut out, base, rng);
        return (out, vec![Ext2Region::HavocGpt]);
    };

    let n_ops = if crash_hunt {
        // Keep most crash-hunt mutations single-region so credit assignment
        // isolates repeat-crash regions without penalizing innocent regions.
        if rng.random_bool(0.75) { 1 } else { 2 }
    } else {
        1 + rng.random_range(0..3usize)
    };
    let mut touched: Vec<Ext2Region> = Vec::with_capacity(n_ops);
    for _ in 0..n_ops {
        let region = bandit.pick(rng, crash_hunt);
        if !touched.contains(&region) {
            touched.push(region);
        }
        match region {
            Ext2Region::RootInode => poke_root_inode(&mut out, &geom, rng),
            Ext2Region::Superblock => poke_superblock_extreme(&mut out, &geom, rng),
            Ext2Region::BgdtPointers => poke_bgdt_pointers(&mut out, &geom, rng),
            Ext2Region::BgdtCountersAndBitmaps => poke_bgdt_and_bitmaps(&mut out, &geom, rng),
            Ext2Region::NonRootInode => poke_non_root_inode(&mut out, &geom, rng, crash_hunt),
            Ext2Region::IndirectTree => poke_indirect_tree(&mut out, &geom, rng),
            Ext2Region::XattrBlock => poke_xattr_block(&mut out, &geom, rng),
            Ext2Region::DirEntries => poke_dir_entries(&mut out, &geom, rng, crash_hunt),
            Ext2Region::HavocGpt => {
                if crash_hunt {
                    poke_havoc_or_gpt(&mut out, donor, &geom, rng);
                } else {
                    poke_metadata_havoc(&mut out, donor, &geom, rng);
                }
            }
        }
    }
    if !crash_hunt {
        repair_root_and_tables(&mut out, base, &geom);
    }

    ensure_diff(&mut out, base, rng);
    (out, touched)
}

/// Mutate an ext2 disk image using default region weights.
pub fn mutate(base: &[u8], donor: &[u8], rng: &mut impl Rng, crash_hunt: bool) -> Vec<u8> {
    let bandit = RegionBandit::new();
    mutate_with_bandit(base, donor, rng, crash_hunt, &bandit).0
}

fn ensure_diff(out: &mut [u8], base: &[u8], rng: &mut impl Rng) {
    if out == base && !out.is_empty() {
        let idx = if out.len() > SB_OFF + 64 {
            SB_OFF + SB_FREE_BLOCKS_COUNT + rng.random_range(0..4)
        } else {
            rng.random_range(0..out.len())
        };
        out[idx] ^= 1u8 << rng.random_range(0..8);
    }
}

fn repair_root_and_tables(out: &mut [u8], base: &[u8], base_geom: &Ext2Geom) {
    // Keep magic, block size, and group descriptor table pointers from base
    // so non-crash-hunt derived images stay mountable.
    w_u16(out, SB_OFF + SB_MAGIC, EXT2_MAGIC);
    if let Some(bs) = r_u32(base, SB_OFF + SB_LOG_BLOCK_SIZE) {
        w_u32(out, SB_OFF + SB_LOG_BLOCK_SIZE, bs);
    }
    for g in 0..base_geom.groups.len() {
        let o = base_geom.gd_off + g * base_geom.desc_size;
        if o + 12 <= out.len() && o + 12 <= base.len() {
            out[o..o + 12].copy_from_slice(&base[o..o + 12]);
        }
    }
    if let Some(root_off) = base_geom.inode_off(2, out.len()) {
        if let (Some(cur_mode), Some(base_mode)) =
            (r_u16(out, root_off + I_MODE), r_u16(base, root_off + I_MODE))
        {
            w_u16(
                out,
                root_off + I_MODE,
                (base_mode & 0xF000) | (cur_mode & 0x0FFF),
            );
        }
        if r_u16(out, root_off + I_LINKS_COUNT).unwrap_or(0) == 0 {
            if let Some(bl) = r_u16(base, root_off + I_LINKS_COUNT) {
                w_u16(out, root_off + I_LINKS_COUNT, bl.max(2));
            }
        }
        if let Some(b0) = r_u32(base, root_off + I_BLOCK) {
            w_u32(out, root_off + I_BLOCK, b0);
        }
    }
}

/// 1. Root inode #2 destruction & type confusion (targets VFS root_inode().unwrap()
/// and mount-time directory setup).
fn poke_root_inode(out: &mut [u8], geom: &Ext2Geom, rng: &mut impl Rng) {
    let Some(off) = geom.inode_off(2, out.len()) else {
        return;
    };
    match rng.random_range(0..6u32) {
        0 => {
            // Deleted root inode (reproduces p11-ext2-root-inode-deleted style crash).
            w_u16(out, off + I_MODE, 0);
            w_u16(out, off + I_LINKS_COUNT, 0);
            w_u32(out, off + I_DTIME, 1);
            w_u32(out, off + I_BLOCKS, 0);
            w_u32(out, off + I_BLOCK, 0);
        }
        1 => {
            // Non-directory root inode type.
            const TYPES: [u16; 6] = [S_IFREG, S_IFLNK, S_IFIFO, S_IFCHR, S_IFBLK, 0xF000];
            let ty = TYPES[rng.random_range(0..TYPES.len())];
            let perm = r_u16(out, off + I_MODE).unwrap_or(0o755) & 0x0FFF;
            w_u16(out, off + I_MODE, ty | perm);
        }
        2 => {
            // Zero links on a live root inode or u16::MAX overflow setup.
            let v = *[0u16, 1, 0xFFFE, 0xFFFF]
                .get(rng.random_range(0..4))
                .unwrap();
            w_u16(out, off + I_LINKS_COUNT, v);
        }
        3 => {
            // Corrupt root's first data block pointer.
            let bad = pick_bad_block(geom, rng);
            w_u32(out, off + I_BLOCK, bad);
        }
        4 => {
            // Extreme root directory size.
            let sz = *[0u32, 3, 7, 127, 4097, 0x7FFF_FFFF, 0xFFFF_FFFF]
                .get(rng.random_range(0..7))
                .unwrap();
            w_u32(out, off + I_SIZE_LO, sz);
        }
        _ => {
            // Clear root inode's bit in group 0 inode bitmap while leaving inode live.
            if let Some(gd) = geom.groups.first() {
                if let Some(boff) = geom.block_off(gd.inode_bitmap, out.len()) {
                    out[boff] &= !0x02;
                }
            }
        }
    }
}

/// 2. Superblock arithmetic & parser boundary corruption.
fn poke_superblock_extreme(out: &mut [u8], geom: &Ext2Geom, rng: &mut impl Rng) {
    const EXTREME_U32: [u32; 12] = [
        0,
        1,
        2,
        7,
        64,
        128,
        1024,
        4096,
        0x7FFF_FFFF,
        0x8000_0000,
        0xFFFF_FFFE,
        0xFFFF_FFFF,
    ];
    match rng.random_range(0..10u32) {
        0 => w_u32(
            out,
            SB_OFF + SB_BLOCKS_COUNT,
            EXTREME_U32[rng.random_range(0..EXTREME_U32.len())],
        ),
        1 => w_u32(
            out,
            SB_OFF + SB_INODES_COUNT,
            EXTREME_U32[rng.random_range(0..EXTREME_U32.len())],
        ),
        2 => w_u32(
            out,
            SB_OFF + SB_BLOCKS_PER_GROUP,
            EXTREME_U32[rng.random_range(0..EXTREME_U32.len())],
        ),
        3 => w_u32(
            out,
            SB_OFF + SB_INODES_PER_GROUP,
            EXTREME_U32[rng.random_range(0..EXTREME_U32.len())],
        ),
        4 => {
            let v = *[0u32, 1, 2, 3, 4, 10, 20, 31, 32, 0xFF, 0xFFFF_FFFF]
                .get(rng.random_range(0..11))
                .unwrap();
            w_u32(out, SB_OFF + SB_LOG_BLOCK_SIZE, v);
        }
        5 => {
            let v = *[0u16, 1, 64, 127, 128, 256, 4096, 4097, 0xFFFF]
                .get(rng.random_range(0..9))
                .unwrap();
            w_u16(out, SB_OFF + SB_INODE_SIZE, v);
        }
        6 => {
            let v = *[0u32, 1, 2, geom.blocks_count, u32::MAX]
                .get(rng.random_range(0..5))
                .unwrap();
            w_u32(out, SB_OFF + SB_FIRST_DATA_BLOCK, v);
        }
        7 => {
            // Superblock free count mismatch vs bitmaps.
            let v = *[0u32, 1, 2, geom.blocks_count.saturating_add(100), u32::MAX]
                .get(rng.random_range(0..5))
                .unwrap();
            let field = if rng.random_bool(0.5) {
                SB_FREE_BLOCKS_COUNT
            } else {
                SB_FREE_INODES_COUNT
            };
            w_u32(out, SB_OFF + field, v);
        }
        8 => {
            // Feature flags & desc_size edge cases.
            let f = r_u32(out, SB_OFF + SB_FEATURE_INCOMPAT).unwrap_or(0);
            let bit = 1u32 << rng.random_range(0..12);
            w_u32(out, SB_OFF + SB_FEATURE_INCOMPAT, f ^ bit);
            if rng.random_bool(0.5) {
                let ds = *[0u16, 16, 31, 32, 64, 65535]
                    .get(rng.random_range(0..6))
                    .unwrap();
                w_u16(out, SB_OFF + SB_DESC_SIZE, ds);
            }
        }
        _ => {
            let v = EXTREME_U32[rng.random_range(0..EXTREME_U32.len())];
            let field = *[SB_R_BLOCKS_COUNT, SB_FIRST_INO, SB_FEATURE_RO_COMPAT]
                .get(rng.random_range(0..3))
                .unwrap();
            w_u32(out, SB_OFF + field, v);
        }
    }
}

/// 3. Block group descriptor & bitmap desync (targets block_group.rs debug_assert!
/// such as `free_blocks_count >= alloc_count` and bitmap/table bounds).
fn poke_bgdt_and_bitmaps(out: &mut [u8], geom: &Ext2Geom, rng: &mut impl Rng) {
    if geom.groups.is_empty() {
        return;
    }
    let g = rng.random_range(0..geom.groups.len());
    let gd_off = geom.gd_off + g * geom.desc_size;
    let gd = geom.groups[g];
    match rng.random_range(0..5u32) {
        0 => {
            // Set bg_free_blocks_count to 0/1 while leaving free bits in bitmap
            // (triggers underflow or debug_assert! on allocation).
            let v = *[0u16, 1, 2, 0xFFFF].get(rng.random_range(0..4)).unwrap();
            w_u16(out, gd_off + BG_FREE_BLOCKS_COUNT, v);
            if v <= 2 {
                w_u32(out, SB_OFF + SB_FREE_BLOCKS_COUNT, v as u32);
            }
        }
        1 => {
            // Set bg_free_inodes_count to 0/1/0xFFFF while leaving free inodes.
            let v = *[0u16, 1, 2, 0xFFFF].get(rng.random_range(0..4)).unwrap();
            w_u16(out, gd_off + BG_FREE_INODES_COUNT, v);
            if v <= 2 {
                w_u32(out, SB_OFF + SB_FREE_INODES_COUNT, v as u32);
            }
        }
        2 => {
            // Corrupt bg_used_dirs_count (0 or 0xFFFF -> underflow on rmdir / overflow on mkdir).
            let v = *[0u16, 0xFFFF].get(rng.random_range(0..2)).unwrap();
            w_u16(out, gd_off + BG_USED_DIRS_COUNT, v);
        }
        3 => {
            // Flip bits in block bitmap (either clear allocated metadata bits or saturate).
            if let Some(boff) = geom.block_off(gd.block_bitmap, out.len()) {
                let span = geom.block_size.min(256);
                match rng.random_range(0..3u32) {
                    0 => {
                        // Clear a slice so allocator hands out already-in-use metadata blocks!
                        let pos = rng.random_range(0..span);
                        out[boff + pos] = 0x00;
                    }
                    1 => {
                        // Fill bitmap near exhaustion so ENOSPC rollback triggers quickly.
                        let end = (boff + span).min(out.len());
                        for b in &mut out[boff..end] {
                            *b = 0xFF;
                        }
                        if boff + 32 < out.len() {
                            out[boff + 32] = 0xFE; // leave 1 free block
                        }
                    }
                    _ => {
                        let pos = rng.random_range(0..geom.block_size);
                        out[boff + pos] ^= 1u8 << rng.random_range(0..8);
                    }
                }
            }
        }
        4 => {
            // Flip bits in inode bitmap (mark root/active inodes free or fill all).
            if let Some(boff) = geom.block_off(gd.inode_bitmap, out.len()) {
                let pos = rng.random_range(0..geom.block_size.min(64));
                out[boff + pos] ^= rng.random::<u8>().max(1);
            }
        }
        _ => {}
    }
}

/// 3b. Block group descriptor table pointer corruption (bitmap/inode table pointers).
fn poke_bgdt_pointers(out: &mut [u8], geom: &Ext2Geom, rng: &mut impl Rng) {
    if geom.groups.is_empty() {
        return;
    }
    let g = rng.random_range(0..geom.groups.len());
    let gd_off = geom.gd_off + g * geom.desc_size;
    let field = *[BG_BLOCK_BITMAP, BG_INODE_BITMAP, BG_INODE_TABLE]
        .get(rng.random_range(0..3))
        .unwrap();
    w_u32(out, gd_off + field, pick_bad_block(geom, rng));
}

fn pick_non_root_inode(
    out: &[u8],
    geom: &Ext2Geom,
    rng: &mut impl Rng,
) -> Option<(u32, usize, u16)> {
    let active = geom.active_inodes(out);
    if active.is_empty() {
        return None;
    }
    let non_root: Vec<_> = active.iter().copied().filter(|(ino, _, _)| *ino != 2).collect();
    if non_root.is_empty() {
        Some(active[rng.random_range(0..active.len())])
    } else {
        Some(non_root[rng.random_range(0..non_root.len())])
    }
}

/// 4a. Non-root inode metadata, link_count overflow/underflow, size and mode confusion.
fn poke_non_root_inode(
    out: &mut [u8],
    geom: &Ext2Geom,
    rng: &mut impl Rng,
    aggressive: bool,
) {
    let Some((_ino, off, mode)) = pick_non_root_inode(out, geom, rng) else {
        return;
    };
    match rng.random_range(0..6u32) {
        0 => {
            // Link count edge cases (targets inode/mod.rs link_count debug_assert!).
            let v = *[0u16, 1, 2, 0xFFFE, 0xFFFF]
                .get(rng.random_range(0..5))
                .unwrap();
            w_u16(out, off + I_LINKS_COUNT, v);
        }
        1 => {
            // Size crossing direct / single-indirect / double-indirect / triple-indirect boundaries.
            const SIZES: [u64; 10] = [
                0,
                60,
                61,
                4096,
                49152,
                49153,
                4_243_456,
                4_299_210_752,
                0x7FFF_FFFF,
                0xFFFF_FFFF,
            ];
            let sz = SIZES[rng.random_range(0..SIZES.len())];
            w_u32(out, off + I_SIZE_LO, sz as u32);
            if aggressive {
                let hi = if sz > u32::MAX as u64 {
                    (sz >> 32) as u32
                } else if rng.random_bool(0.3) {
                    *[0u32, 1, 0x7FFF_FFFF, 0xFFFF_FFFF]
                        .get(rng.random_range(0..4))
                        .unwrap()
                } else {
                    0
                };
                w_u32(out, off + I_SIZE_HIGH, hi);
            }
        }
        2 => {
            // i_blocks mismatch vs actual allocated blocks (targets truncate/unlink accounting).
            let v = *[0u32, 1, 7, 8, 0xFFFF, 0xFFFF_FFFF]
                .get(rng.random_range(0..6))
                .unwrap();
            w_u32(out, off + I_BLOCKS, v);
        }
        3 => {
            // Mode / file type confusion (fast symlink, device node, FIFO, invalid type).
            let new_type = if aggressive {
                *[S_IFREG, S_IFDIR, S_IFLNK, S_IFIFO, S_IFCHR, S_IFBLK, 0, 0xF000]
                    .get(rng.random_range(0..8))
                    .unwrap()
            } else {
                mode & 0xF000
            };
            let new_perm = *[0o000u16, 0o444, 0o644, 0o755, 0o777, 0o4755, 0o2755, 0o1777]
                .get(rng.random_range(0..8))
                .unwrap();
            w_u16(out, off + I_MODE, new_type | new_perm);
        }
        4 => {
            // Inode flags (immutable, append-only, extents, inline-data, etc.).
            let fl = r_u32(out, off + I_FLAGS).unwrap_or(0);
            let mask = *[0x10u32, 0x20, 0x80000, 0x1000_0000, 0xFFFF_FFFF]
                .get(rng.random_range(0..5))
                .unwrap();
            w_u32(out, off + I_FLAGS, fl ^ mask);
        }
        _ => {
            // uid / gid / dtime perturbation.
            let v = *[0u16, 1, 1000, 65534, 65535]
                .get(rng.random_range(0..5))
                .unwrap();
            if rng.random_bool(0.5) {
                w_u16(out, off + I_UID, v);
            } else {
                w_u16(out, off + I_GID, v);
            }
            if aggressive && rng.random_bool(0.3) {
                w_u32(out, off + I_DTIME, 12345);
            }
        }
    }
}

/// 4b. Direct and singly/doubly/triply indirect block pointer trees on non-root inodes.
fn poke_indirect_tree(out: &mut [u8], geom: &Ext2Geom, rng: &mut impl Rng) {
    let Some((_ino, off, _mode)) = pick_non_root_inode(out, geom, rng) else {
        return;
    };
    let slot = if rng.random_bool(0.65) {
        rng.random_range(12..15usize)
    } else {
        rng.random_range(0..12usize)
    };
    let bad = if slot >= 12 && rng.random_bool(0.6) {
        let blk = rng
            .random_range(1..geom.blocks_count.max(2))
            .min(geom.blocks_count.saturating_sub(1));
        if let Some(boff) = geom.block_off(blk, out.len()) {
            let poison = if rng.random_bool(0.5) {
                blk
            } else {
                pick_bad_block(geom, rng)
            };
            for k in 0..8usize {
                w_u32(out, boff + k * 4, poison);
            }
        }
        let min_sz: u32 = match slot {
            12 => (13 * geom.block_size) as u32,
            13 => ((12 + geom.block_size / 4 + 2) * geom.block_size) as u32,
            _ => 0x7FFF_FFFF,
        };
        w_u32(out, off + I_SIZE_LO, min_sz);
        blk
    } else {
        pick_bad_block(geom, rng)
    };
    w_u32(out, off + I_BLOCK + slot * 4, bad);
}

/// 5. Crafted / corrupted ext2 xattr block attached to `i_file_acl`
/// (targets `ext2/xattr.rs` header/entry parsing and `block_buf.as_ref().unwrap()`).
fn poke_xattr_block(out: &mut [u8], geom: &Ext2Geom, rng: &mut impl Rng) {
    let Some((_ino, off, _mode)) = pick_non_root_inode(out, geom, rng) else {
        return;
    };
    if rng.random_bool(0.2) {
        // Out-of-range or zero/superblock xattr block pointer.
        w_u32(out, off + I_FILE_ACL, pick_bad_block(geom, rng));
        return;
    }
    // Pick a high block near the end of the image as a synthetic xattr block.
    let blk = geom.blocks_count.saturating_sub(1 + rng.random_range(0..4).min(geom.blocks_count.saturating_sub(2)));
    let Some(boff) = geom.block_off(blk, out.len()) else {
        return;
    };
    w_u32(out, off + I_FILE_ACL, blk);
    let end = (boff + geom.block_size).min(out.len());
    out[boff..end].fill(0);

    // Ext2XattrHeader (32 bytes): h_magic, h_refcount, h_blocks, h_hash, h_reserved[4]
    let magic = if rng.random_bool(0.85) {
        EXT2_XATTR_MAGIC
    } else {
        0xDEAD_BEEF
    };
    let refcount = *[0u32, 1, 2, u32::MAX].get(rng.random_range(0..4)).unwrap();
    let h_blocks = *[0u32, 1, 2, u32::MAX].get(rng.random_range(0..4)).unwrap();
    w_u32(out, boff, magic);
    w_u32(out, boff + 4, refcount);
    w_u32(out, boff + 8, h_blocks);

    // Ext2XattrEntry at boff + 32:
    //   e_name_len(u8), e_name_index(u8), e_value_offs(u16),
    //   e_value_block(u32), e_value_size(u32), e_hash(u32), e_name[...]
    let eoff = boff + 32;
    if eoff + 24 <= end {
        let name_len = *[0u8, 3, 16, 255].get(rng.random_range(0..4)).unwrap();
        let name_idx = *[0u8, 1, 2, 3, 4, 6, 7, 255]
            .get(rng.random_range(0..8))
            .unwrap();
        let val_offs = *[
            0u16,
            32,
            (geom.block_size as u16).saturating_sub(4),
            geom.block_size as u16,
            0xFFFF,
        ]
        .get(rng.random_range(0..5))
        .unwrap();
        let val_blk = if rng.random_bool(0.25) { 1u32 } else { 0u32 };
        let val_sz = *[0u32, 4, 4096, 65536, u32::MAX]
            .get(rng.random_range(0..5))
            .unwrap();
        out[eoff] = name_len;
        out[eoff + 1] = name_idx;
        w_u16(out, eoff + 2, val_offs);
        w_u32(out, eoff + 4, val_blk);
        w_u32(out, eoff + 8, val_sz);
        w_u32(out, eoff + 12, 0);
        // Write "foo" as the entry name bytes.
        out[eoff + 16..eoff + 19].copy_from_slice(b"foo");
    }
}

/// 6. Directory entry block corruption (`rec_len`, `name_len`, `inode`, `file_type`).
fn poke_dir_entries(out: &mut [u8], geom: &Ext2Geom, rng: &mut impl Rng, aggressive: bool) {
    let dirs: Vec<(u32, usize)> = geom
        .active_inodes(out)
        .into_iter()
        .filter(|(_, _, m)| (*m & 0xF000) == S_IFDIR)
        .map(|(ino, off, _)| (ino, off))
        .collect();
    if dirs.is_empty() {
        return;
    }
    let (_ino, ioff) = dirs[rng.random_range(0..dirs.len())];
    let Some(b0) = r_u32(out, ioff + I_BLOCK) else {
        return;
    };
    let Some(boff) = geom.block_off(b0, out.len()) else {
        return;
    };

    // Walk entries in block 0 to find real entry offsets.
    let mut entry_offs = Vec::new();
    let mut pos = 0usize;
    while pos + 8 <= geom.block_size && entry_offs.len() < 64 {
        entry_offs.push(boff + pos);
        let rec_len = r_u16(out, boff + pos + 4).unwrap_or(0) as usize;
        if rec_len < 8 || pos + rec_len > geom.block_size {
            break;
        }
        pos += rec_len;
    }
    if entry_offs.is_empty() {
        return;
    }
    // Skip `.` and `..` unless aggressive.
    let start = if !aggressive && entry_offs.len() > 2 { 2 } else { 0 };
    let eoff = entry_offs[rng.random_range(start..entry_offs.len())];

    match rng.random_range(0..4u32) {
        0 => {
            // Corrupt rec_len (targets dir_entry.rs & dir/mod.rs framing asserts).
            let rl = if aggressive {
                *[0u16, 1, 4, 7, 8, 9, geom.block_size as u16 - 1, geom.block_size as u16, geom.block_size as u16 + 4, 0xFFFF]
                    .get(rng.random_range(0..10))
                    .unwrap()
            } else {
                *[8u16, 12, 16, geom.block_size as u16]
                    .get(rng.random_range(0..4))
                    .unwrap()
            };
            w_u16(out, eoff + 4, rl);
        }
        1 => {
            // Corrupt name_len (0, > rec_len, 255).
            let nl = *[0u8, 1, 64, 255].get(rng.random_range(0..4)).unwrap();
            out[eoff + 6] = nl;
        }
        2 => {
            // Corrupt inode number (0, 1, root 2, out-of-range, u32::MAX).
            let target = *[0u32, 1, 2, geom.inodes_count + 1, u32::MAX]
                .get(rng.random_range(0..5))
                .unwrap();
            w_u32(out, eoff, target);
        }
        _ => {
            // Corrupt file_type byte.
            let ft = *[0u8, 1, 2, 3, 4, 5, 6, 7, 8, 255]
                .get(rng.random_range(0..10))
                .unwrap();
            out[eoff + 7] = ft;
        }
    }
}

/// 7. Raw metadata havoc, donor splice, or crafted GPT header for block-layer parsers.
fn poke_havoc_or_gpt(out: &mut [u8], donor: &[u8], geom: &Ext2Geom, rng: &mut impl Rng) {
    if rng.random_bool(0.15) && out.len() >= 2048 {
        // Plant a malformed GPT header in LBA 1 (offset 512) while keeping ext2 SB at 1024.
        // Targets partition table parsers if scanned at mount/probe time.
        out[512..520].copy_from_slice(b"EFI PART");
        w_u32(out, 512 + 8, 0x0001_0000); // revision
        w_u32(out, 512 + 12, 92); // header size
        let entries_lba = *[2u64, (out.len() / 512) as u64 + 10, u64::MAX]
            .get(rng.random_range(0..3))
            .unwrap();
        out[512 + 72..512 + 80].copy_from_slice(&entries_lba.to_le_bytes());
        let num_entries = *[0u32, 128, u32::MAX].get(rng.random_range(0..3)).unwrap();
        let entry_size = *[0u32, 128, 1024, u32::MAX]
            .get(rng.random_range(0..4))
            .unwrap();
        w_u32(out, 512 + 80, num_entries);
        w_u32(out, 512 + 84, entry_size);
        return;
    }
    poke_metadata_havoc(out, donor, geom, rng);
}

fn poke_metadata_havoc(out: &mut [u8], donor: &[u8], geom: &Ext2Geom, rng: &mut impl Rng) {
    // Pick a metadata region (superblock, BGDT, bitmaps, inode table) and apply AFL-style havoc
    // or splice from donor.
    let mut regions: Vec<(usize, usize)> = vec![
        (SB_OFF, (SB_OFF + 1024).min(out.len())),
        (
            geom.gd_off,
            (geom.gd_off + geom.groups.len() * geom.desc_size).min(out.len()),
        ),
    ];
    for gd in &geom.groups {
        if let Some(o) = geom.block_off(gd.block_bitmap, out.len()) {
            regions.push((o, o + geom.block_size));
        }
        if let Some(o) = geom.block_off(gd.inode_bitmap, out.len()) {
            regions.push((o, o + geom.block_size));
        }
        if let Some(o) = geom.block_off(gd.inode_table, out.len()) {
            let end = (o + (geom.block_size * 4)).min(out.len());
            regions.push((o, end));
        }
    }
    let (lo, hi) = regions[rng.random_range(0..regions.len())];
    if hi <= lo {
        return;
    }
    if donor.len() == out.len() && rng.random_bool(0.25) {
        let len = (hi - lo).min(64).max(1);
        let at = lo + rng.random_range(0..=(hi - lo - len));
        out[at..at + len].copy_from_slice(&donor[at..at + len]);
    } else {
        let steps = 1 + rng.random_range(0..4);
        havoc_range(out, lo, hi, rng, steps);
    }
}

fn havoc_range(buf: &mut [u8], lo: usize, hi: usize, rng: &mut impl Rng, steps: usize) {
    if hi <= lo || hi > buf.len() {
        return;
    }
    for _ in 0..steps {
        let pos = rng.random_range(lo..hi);
        match rng.random_range(0..4u32) {
            0 => buf[pos] ^= 1u8 << rng.random_range(0..8),
            1 => buf[pos] = *[0u8, 1, 0x7F, 0x80, 0xFF].get(rng.random_range(0..5)).unwrap(),
            2 if pos + 2 <= hi => {
                let v = *[0u16, 1, 0x7FFF, 0x8000, 0xFFFF]
                    .get(rng.random_range(0..5))
                    .unwrap();
                w_u16(buf, pos, v);
            }
            _ if pos + 4 <= hi => {
                let v = *[0u32, 1, 0x7FFF_FFFF, 0x8000_0000, 0xFFFF_FFFF]
                    .get(rng.random_range(0..5))
                    .unwrap();
                w_u32(buf, pos, v);
            }
            _ => buf[pos] = buf[pos].wrapping_add(rng.random_range(1..=35)),
        }
    }
}

fn pick_bad_block(geom: &Ext2Geom, rng: &mut impl Rng) -> u32 {
    let vals = [
        0,
        1,
        geom.first_data_block,
        geom.blocks_count.saturating_sub(1),
        geom.blocks_count,
        geom.blocks_count.saturating_add(1),
        0x7FFF_FFFF,
        u32::MAX,
    ];
    vals[rng.random_range(0..vals.len())]
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::StdRng;
    use rand::SeedableRng;

    /// Build a minimal valid 1 MiB ext2 image (block_size=4096, 1 group, root inode #2 + /f1).
    fn synthetic_ext2() -> Vec<u8> {
        let bs = 4096usize;
        let blocks = 256u32;
        let mut img = vec![0u8; bs * blocks as usize];

        // Superblock at 1024
        w_u32(&mut img, SB_OFF + SB_INODES_COUNT, 128);
        w_u32(&mut img, SB_OFF + SB_BLOCKS_COUNT, blocks);
        w_u32(&mut img, SB_OFF + SB_FREE_BLOCKS_COUNT, 200);
        w_u32(&mut img, SB_OFF + SB_FREE_INODES_COUNT, 110);
        w_u32(&mut img, SB_OFF + SB_FIRST_DATA_BLOCK, 0);
        w_u32(&mut img, SB_OFF + SB_LOG_BLOCK_SIZE, 2); // 4096
        w_u32(&mut img, SB_OFF + SB_BLOCKS_PER_GROUP, blocks);
        w_u32(&mut img, SB_OFF + SB_INODES_PER_GROUP, 128);
        w_u16(&mut img, SB_OFF + SB_MAGIC, EXT2_MAGIC);
        w_u32(&mut img, SB_OFF + SB_REV_LEVEL, 1);
        w_u16(&mut img, SB_OFF + SB_INODE_SIZE, 128);

        // Group 0 descriptor at block 1 (offset 4096)
        let gd = bs;
        w_u32(&mut img, gd + BG_BLOCK_BITMAP, 2);
        w_u32(&mut img, gd + BG_INODE_BITMAP, 3);
        w_u32(&mut img, gd + BG_INODE_TABLE, 4);
        w_u16(&mut img, gd + BG_FREE_BLOCKS_COUNT, 200);
        w_u16(&mut img, gd + BG_FREE_INODES_COUNT, 110);
        w_u16(&mut img, gd + BG_USED_DIRS_COUNT, 1);

        // Root inode #2 in inode table at block 4 (index 1 => +128)
        let root_off = 4 * bs + 128;
        w_u16(&mut img, root_off + I_MODE, S_IFDIR | 0o755);
        w_u32(&mut img, root_off + I_SIZE_LO, bs as u32);
        w_u16(&mut img, root_off + I_LINKS_COUNT, 2);
        w_u32(&mut img, root_off + I_BLOCKS, 8);
        w_u32(&mut img, root_off + I_BLOCK, 10);

        // File inode #12
        let f_off = 4 * bs + 11 * 128;
        w_u16(&mut img, f_off + I_MODE, S_IFREG | 0o644);
        w_u32(&mut img, f_off + I_SIZE_LO, 16);
        w_u16(&mut img, f_off + I_LINKS_COUNT, 1);
        w_u32(&mut img, f_off + I_BLOCKS, 8);
        w_u32(&mut img, f_off + I_BLOCK, 11);

        // Root directory entries at block 10: ".", "..", "f1"
        let d = 10 * bs;
        w_u32(&mut img, d, 2);
        w_u16(&mut img, d + 4, 12);
        img[d + 6] = 1;
        img[d + 7] = 2;
        img[d + 8] = b'.';

        w_u32(&mut img, d + 12, 2);
        w_u16(&mut img, d + 16, 12);
        img[d + 18] = 2;
        img[d + 19] = 2;
        img[d + 20..d + 22].copy_from_slice(b"..");

        w_u32(&mut img, d + 24, 12);
        w_u16(&mut img, d + 28, (bs - 24) as u16);
        img[d + 30] = 2;
        img[d + 31] = 1;
        img[d + 32..d + 34].copy_from_slice(b"f1");

        img
    }

    #[test]
    fn parses_and_validates_synthetic_ext2() {
        let img = synthetic_ext2();
        let g = Ext2Geom::parse(&img).expect("valid ext2");
        assert_eq!(g.block_size, 4096);
        assert_eq!(g.groups.len(), 1);
        assert!(usable(&img));
    }

    #[test]
    fn normal_mutate_always_differs_and_stays_usable() {
        let base = synthetic_ext2();
        let mut rng = StdRng::seed_from_u64(42);
        for _ in 0..50 {
            let cand = mutate(&base, &base, &mut rng, false);
            assert_ne!(cand, base);
            assert!(usable(&cand), "normal ext2 mutation must preserve usable()");
        }
    }

    #[test]
    fn crash_hunt_mutate_reaches_unusable_and_root_corruption() {
        let base = synthetic_ext2();
        let mut rng = StdRng::seed_from_u64(7);
        let mut unusable_seen = 0usize;
        let mut root_deleted_seen = 0usize;
        for _ in 0..300 {
            let cand = mutate(&base, &base, &mut rng, true);
            assert_ne!(cand, base);
            if !usable(&cand) {
                unusable_seen += 1;
            }
            if let Some(g) = Ext2Geom::parse(&cand) {
                if let Some(off) = g.inode_off(2, cand.len()) {
                    if r_u16(&cand, off + I_MODE) == Some(0) {
                        root_deleted_seen += 1;
                    }
                }
            }
        }
        assert!(unusable_seen >= 15, "crash_hunt must generate unusable/corrupted images (got {unusable_seen})");
        assert!(root_deleted_seen > 0, "crash_hunt must be able to delete root inode #2");
    }

    #[test]
    fn region_bandit_suppresses_repeated_crash_region_and_shifts_traffic() {
        let mut bandit = RegionBandit::new();
        let mut rng = StdRng::seed_from_u64(99);
        let w0 = bandit.weight(Ext2Region::RootInode);
        bandit.penalize_repeated_crash(Ext2Region::RootInode);
        bandit.penalize_repeated_crash(Ext2Region::BgdtPointers);
        assert!(bandit.weight(Ext2Region::RootInode) < w0 * 0.3);
        assert!(bandit.cooldown(Ext2Region::RootInode) >= 64);
        assert!(bandit.cooldown(Ext2Region::BgdtPointers) >= 64);
        for _ in 0..50 {
            let r = bandit.pick(&mut rng, true);
            assert_ne!(r, Ext2Region::RootInode);
            assert_ne!(r, Ext2Region::BgdtPointers);
            bandit.tick();
        }
        let ind0 = bandit.weight(Ext2Region::IndirectTree);
        bandit.reward_coverage(Ext2Region::IndirectTree);
        assert!(bandit.weight(Ext2Region::IndirectTree) > ind0);
    }
}
