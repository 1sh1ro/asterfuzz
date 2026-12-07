//! Zero-copy live coverage reader over QEMU's shared guest RAM file.
//!
//! Traditional minicov collection stops the guest, asks QEMU's HMP monitor to
//! `memsave` a ~13 MiB profraw blob to disk (~550 ms), and then spawns
//! `llvm-profdata show --all-functions --counts` (~560 ms) to parse it.
//!
//! When QEMU runs with `-object memory-backend-file,id=mem,size=2G,mem-path=...,share=on`,
//! the kernel's `__llvm_prf_cnts` section lives at a fixed physical address
//! recorded directly in the ELF64 `PT_LOAD` and section headers. Parsing
//! `__llvm_prf_names` and `__llvm_prf_data` once at startup gives us the exact
//! mapping from function name to counter slice, so each round only snapshots
//! and diffs the live `u64` counters in host memory (< 1 ms per round, read-only
//! on guest RAM, and producing the same function/feature hashes as
//! `llvm-profdata`).

use std::collections::hash_map::DefaultHasher;
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::hash::{Hash, Hasher};
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

/// Coverage delta extracted from one round via direct RAM counter diffing.
#[derive(Clone, Debug, Default)]
pub struct RamCovDelta {
    pub functions: HashSet<u64>,
    pub features: HashSet<u64>,
    pub matching_names: usize,
    pub feature_ids: HashSet<String>,
}

/// One instrumented function kept by the active filter.
#[derive(Clone, Debug)]
struct FnCovEntry {
    name: String,
    fn_hash: u64,
    counter_start: usize,
    num_counters: usize,
}

/// Static ELF profile metadata parsed once per campaign.
#[derive(Clone, Debug)]
pub struct RamCovIndex {
    pub cnts_paddr: u64,
    pub cnts_len: usize,
    pub matching_names: usize,
    entries: Vec<FnCovEntry>,
}

/// AFL's `count_class_lookup8` over a 64-bit counter.
#[inline]
pub fn count_class(c: u64) -> u8 {
    match c {
        0 => 0,
        1 => 1,
        2 => 2,
        3 => 3,
        4..=7 => 4,
        8..=15 => 5,
        16..=31 => 6,
        32..=127 => 7,
        _ => 8,
    }
}

/// One coverage feature: `(fn_hash, slot, bucket)` hashed identically to
/// `main.rs::feature`.
#[inline]
pub fn feature_hash(fn_hash: u64, slot: usize, bucket: u8) -> u64 {
    let mut h = DefaultHasher::new();
    fn_hash.hash(&mut h);
    slot.hash(&mut h);
    bucket.hash(&mut h);
    h.finish()
}

#[inline]
fn hash_fn_name(name: &str) -> u64 {
    let mut h = DefaultHasher::new();
    name.hash(&mut h);
    h.finish()
}

impl RamCovIndex {
    /// Parse `__llvm_prf_cnts`, `__llvm_prf_data`, and `__llvm_prf_names` from
    /// an instrumented ELF64 kernel image.
    pub fn from_elf(kernel: &Path, filter: Option<&str>) -> Result<Self, String> {
        let data = std::fs::read(kernel)
            .map_err(|e| format!("read kernel {}: {e}", kernel.display()))?;
        Self::from_elf_bytes(&data, filter)
    }

    pub fn from_elf_bytes(data: &[u8], filter: Option<&str>) -> Result<Self, String> {
        if data.len() < 64 || &data[0..4] != b"\x7fELF" || data[4] != 2 || data[5] != 1 {
            return Err("kernel is not a 64-bit little-endian ELF".into());
        }
        let e_phoff = u64_le(data, 32)? as usize;
        let e_shoff = u64_le(data, 40)? as usize;
        let e_phentsize = u16_le(data, 54)? as usize;
        let e_phnum = u16_le(data, 56)? as usize;
        let e_shentsize = u16_le(data, 58)? as usize;
        let e_shnum = u16_le(data, 60)? as usize;
        let e_shstrndx = u16_le(data, 62)? as usize;

        // Collect PT_LOAD segments to translate virtual addresses to physical
        // guest RAM offsets.
        let mut phdrs: Vec<(u64, u64, u64)> = Vec::new();
        for i in 0..e_phnum {
            let off = e_phoff
                .checked_add(i.checked_mul(e_phentsize).ok_or("phdr overflow")?)
                .ok_or("phdr overflow")?;
            if off + 56 > data.len() {
                return Err("truncated ELF program header".into());
            }
            let p_type = u32_le(data, off)?;
            if p_type == 1 {
                let p_vaddr = u64_le(data, off + 16)?;
                let p_paddr = u64_le(data, off + 24)?;
                let p_memsz = u64_le(data, off + 40)?;
                phdrs.push((p_vaddr, p_paddr, p_memsz));
            }
        }

        let shstr_hdr = e_shoff
            .checked_add(e_shstrndx.checked_mul(e_shentsize).ok_or("shstr overflow")?)
            .ok_or("shstr overflow")?;
        let shstr_off = u64_le(data, shstr_hdr + 24)? as usize;
        let shstr_size = u64_le(data, shstr_hdr + 32)? as usize;
        let shstr = data
            .get(shstr_off..shstr_off.checked_add(shstr_size).ok_or("shstr size")?)
            .ok_or("truncated section header string table")?;

        let mut secs: HashMap<&str, (u64, usize, usize)> = HashMap::new();
        for i in 0..e_shnum {
            let off = e_shoff
                .checked_add(i.checked_mul(e_shentsize).ok_or("shdr overflow")?)
                .ok_or("shdr overflow")?;
            if off + 64 > data.len() {
                return Err("truncated ELF section header".into());
            }
            let sh_name = u32_le(data, off)? as usize;
            let sh_addr = u64_le(data, off + 16)?;
            let sh_offset = u64_le(data, off + 24)? as usize;
            let sh_size = u64_le(data, off + 32)? as usize;
            if let Some(tail) = shstr.get(sh_name..) {
                let end = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
                if let Ok(name) = std::str::from_utf8(&tail[..end]) {
                    if name == "__llvm_prf_cnts"
                        || name == "__llvm_prf_data"
                        || name == "__llvm_prf_names"
                    {
                        secs.insert(name, (sh_addr, sh_offset, sh_size));
                    }
                }
            }
        }

        let (c_vaddr, _c_off, c_size) = *secs
            .get("__llvm_prf_cnts")
            .ok_or("kernel has no __llvm_prf_cnts section (build with COVERAGE=1)")?;
        let (d_vaddr, d_off, d_size) = *secs
            .get("__llvm_prf_data")
            .ok_or("kernel has no __llvm_prf_data section")?;
        let (_n_vaddr, n_off, n_size) = *secs
            .get("__llvm_prf_names")
            .ok_or("kernel has no __llvm_prf_names section")?;

        let cnts_paddr = phdrs
            .iter()
            .find_map(|&(pv, pp, pm)| {
                if c_vaddr >= pv && c_vaddr < pv.saturating_add(pm) {
                    Some(pp + (c_vaddr - pv))
                } else {
                    None
                }
            })
            .ok_or("could not translate __llvm_prf_cnts virtual address via PT_LOAD")?;

        let cnts_len = c_size / 8;
        if cnts_len == 0 {
            return Err("__llvm_prf_cnts section is empty".into());
        }

        let names_raw = data
            .get(n_off..n_off.checked_add(n_size).ok_or("prf_names overflow")?)
            .ok_or("truncated __llvm_prf_names section")?;
        let all_names = decode_prf_names(names_raw)?;
        let mut name_by_md5: HashMap<u64, String> = HashMap::with_capacity(all_names.len());
        for nm in all_names {
            name_by_md5.insert(llvm_md5_u64(nm.as_bytes()), nm);
        }

        let prf_data = data
            .get(d_off..d_off.checked_add(d_size).ok_or("prf_data overflow")?)
            .ok_or("truncated __llvm_prf_data section")?;

        // Auto-detect LLVM __llvm_prf_data record stride (72 in LLVM 19-22,
        // 64/56/48 in older toolchains) by MD5 name-ref hit rate.
        let (stride, nc_off) = detect_prf_data_layout(prf_data, &name_by_md5)?;
        let nrec = prf_data.len() / stride;

        let mut entries = Vec::new();
        let mut distinct_names: HashSet<u64> = HashSet::new();
        for i in 0..nrec {
            let rec = &prf_data[i * stride..(i + 1) * stride];
            let name_ref = u64_le(rec, 0)?;
            let Some(name) = name_by_md5.get(&name_ref) else {
                continue;
            };
            if let Some(sub) = filter {
                if !sub.is_empty() && !name.contains(sub) {
                    continue;
                }
            }
            let cptr_rel = i64_le(rec, 16)?;
            let num_counters = u32_le(rec, nc_off)? as usize;
            if num_counters == 0 {
                continue;
            }
            let rec_vaddr = d_vaddr.wrapping_add((i * stride) as u64);
            let cnt_vaddr = rec_vaddr.wrapping_add(cptr_rel as u64);
            if cnt_vaddr < c_vaddr {
                continue;
            }
            let byte_delta = (cnt_vaddr - c_vaddr) as usize;
            if byte_delta % 8 != 0 {
                continue;
            }
            let counter_start = byte_delta / 8;
            if counter_start
                .checked_add(num_counters)
                .is_none_or(|end| end > cnts_len)
            {
                continue;
            }
            let fn_hash = hash_fn_name(name);
            distinct_names.insert(fn_hash);
            entries.push(FnCovEntry {
                name: name.clone(),
                fn_hash,
                counter_start,
                num_counters,
            });
        }

        Ok(RamCovIndex {
            cnts_paddr,
            cnts_len,
            matching_names: distinct_names.len(),
            entries,
        })
    }

    pub fn entry_count(&self) -> usize {
        self.entries.len()
    }
}

/// Live read-only mmap view of `__llvm_prf_cnts` inside a QEMU guest's
/// `memory-backend-file`.
pub struct RamCovView {
    index: Arc<RamCovIndex>,
    map_ptr: *mut libc::c_void,
    map_len: usize,
    cnts_offset_in_map: usize,
    prev: Vec<u64>,
}

// Safety: the mmap is read-only (`PROT_READ`) and owned exclusively by this view.
unsafe impl Send for RamCovView {}

impl Drop for RamCovView {
    fn drop(&mut self) {
        if !self.map_ptr.is_null() && self.map_ptr != libc::MAP_FAILED {
            unsafe {
                libc::munmap(self.map_ptr, self.map_len);
            }
        }
    }
}

impl RamCovView {
    /// Attach to QEMU's shared guest RAM backing file at `ram_path`.
    pub fn attach(index: Arc<RamCovIndex>, ram_path: &Path) -> Result<Self, String> {
        let file = File::open(ram_path)
            .map_err(|e| format!("open guest RAM {}: {e}", ram_path.display()))?;
        let file_len = file
            .metadata()
            .map_err(|e| format!("stat guest RAM {}: {e}", ram_path.display()))?
            .len();
        let cnts_bytes = index.cnts_len * 8;
        let end = index
            .cnts_paddr
            .checked_add(cnts_bytes as u64)
            .ok_or("cnts physical range overflow")?;
        if end > file_len {
            return Err(format!(
                "guest RAM {} too small ({file_len} bytes) for __llvm_prf_cnts ending at {end:#x}",
                ram_path.display()
            ));
        }

        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(4096) as u64;
        let aligned_off = index.cnts_paddr & !(page_size - 1);
        let delta = (index.cnts_paddr - aligned_off) as usize;
        let map_len = delta + cnts_bytes;

        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                map_len,
                libc::PROT_READ,
                libc::MAP_SHARED,
                file.as_raw_fd(),
                aligned_off as libc::off_t,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(format!(
                "mmap {} at {aligned_off:#x} len {map_len}: {}",
                ram_path.display(),
                std::io::Error::last_os_error()
            ));
        }

        let mut view = RamCovView {
            prev: vec![0u64; index.cnts_len],
            index,
            map_ptr: ptr,
            map_len,
            cnts_offset_in_map: delta,
        };
        view.snapshot_before();
        Ok(view)
    }

    /// Snapshot all live counters for kept functions right before a round starts.
    pub fn snapshot_before(&mut self) {
        let live = unsafe {
            let base = (self.map_ptr as *const u8).add(self.cnts_offset_in_map) as *const AtomicU64;
            std::slice::from_raw_parts(base, self.index.cnts_len)
        };
        for entry in &self.index.entries {
            let end = entry.counter_start + entry.num_counters;
            for idx in entry.counter_start..end {
                self.prev[idx] = live[idx].load(Ordering::Relaxed);
            }
        }
    }

    /// Diff live counters against the pre-round snapshot and update `prev` in
    /// place. Produces the exact same feature hashes and `eb:`/`rb:` IDs as
    /// `parse_profraw_features`.
    pub fn diff_after(&mut self) -> RamCovDelta {
        let live = unsafe {
            let base = (self.map_ptr as *const u8).add(self.cnts_offset_in_map) as *const AtomicU64;
            std::slice::from_raw_parts(base, self.index.cnts_len)
        };
        let mut functions = HashSet::new();
        let mut features = HashSet::new();
        let mut feature_ids = HashSet::new();

        for entry in &self.index.entries {
            let start = entry.counter_start;
            for slot in 0..entry.num_counters {
                let idx = start + slot;
                let cur = live[idx].load(Ordering::Relaxed);
                let prev = self.prev[idx];
                self.prev[idx] = cur;
                let delta = cur.wrapping_sub(prev);
                if delta == 0 {
                    continue;
                }
                let bucket = count_class(delta);
                if slot == 0 {
                    functions.insert(entry.fn_hash);
                    features.insert(feature_hash(entry.fn_hash, 0, bucket));
                    feature_ids.insert(format!("eb:{}:{bucket}", entry.name));
                } else {
                    features.insert(feature_hash(entry.fn_hash, slot, bucket));
                    feature_ids.insert(format!("rb:{}#{}:{bucket}", entry.name, slot - 1));
                }
            }
        }

        RamCovDelta {
            functions,
            features,
            matching_names: self.index.matching_names,
            feature_ids,
        }
    }
}

/// Pure-slice diff helper for unit tests without requiring a backing file.
#[cfg(test)]
fn diff_slices(index: &RamCovIndex, before: &[u64], after: &[u64]) -> RamCovDelta {
    let mut functions = HashSet::new();
    let mut features = HashSet::new();
    let mut feature_ids = HashSet::new();
    for entry in &index.entries {
        for slot in 0..entry.num_counters {
            let idx = entry.counter_start + slot;
            let delta = after[idx].wrapping_sub(before[idx]);
            if delta == 0 {
                continue;
            }
            let bucket = count_class(delta);
            if slot == 0 {
                functions.insert(entry.fn_hash);
                features.insert(feature_hash(entry.fn_hash, 0, bucket));
                feature_ids.insert(format!("eb:{}:{bucket}", entry.name));
            } else {
                features.insert(feature_hash(entry.fn_hash, slot, bucket));
                feature_ids.insert(format!("rb:{}#{}:{bucket}", entry.name, slot - 1));
            }
        }
    }
    RamCovDelta {
        functions,
        features,
        matching_names: index.matching_names,
        feature_ids,
    }
}

/// Detect `(record_stride, num_counters_offset)` for `__llvm_prf_data`.
fn detect_prf_data_layout(
    prf_data: &[u8],
    name_by_md5: &HashMap<u64, String>,
) -> Result<(usize, usize), String> {
    // (stride, offset of NumCounters u32) across LLVM profdata formats:
    // v10 (LLVM 19+): stride 72, NumCounters at +56 (after BitmapPtr +64)
    // v9  (LLVM 18):  stride 64, NumCounters at +56
    // v8  (LLVM 14-17): stride 56, NumCounters at +48
    // v5-7:           stride 48, NumCounters at +40
    let candidates: [(usize, usize); 4] = [(72, 56), (64, 56), (56, 48), (48, 40)];
    let mut best: Option<(usize, usize, usize)> = None;
    for (stride, nc_off) in candidates {
        if prf_data.len() % stride != 0 {
            continue;
        }
        let sample = (prf_data.len() / stride).min(256);
        let mut hits = 0usize;
        for i in 0..sample {
            if let Ok(nref) = u64_le(prf_data, i * stride) {
                if name_by_md5.contains_key(&nref) {
                    hits += 1;
                }
            }
        }
        if best.is_none_or(|(_, _, bh)| hits > bh) {
            best = Some((stride, nc_off, hits));
        }
    }
    match best {
        Some((stride, nc_off, hits)) if hits > 0 => Ok((stride, nc_off)),
        _ => Err("could not detect __llvm_prf_data record layout".into()),
    }
}

fn read_uleb128(buf: &[u8], pos: &mut usize) -> Result<usize, String> {
    let mut val = 0usize;
    let mut shift = 0u32;
    loop {
        let &b = buf.get(*pos).ok_or("truncated ULEB128 in __llvm_prf_names")?;
        *pos += 1;
        val |= ((b & 0x7f) as usize) << shift;
        if b & 0x80 == 0 {
            return Ok(val);
        }
        shift += 7;
        if shift >= 63 {
            return Err("ULEB128 overflow in __llvm_prf_names".into());
        }
    }
}

fn decode_prf_names(raw: &[u8]) -> Result<Vec<String>, String> {
    let mut pos = 0usize;
    let mut out = Vec::new();
    while pos < raw.len() {
        if raw[pos] == 0 {
            pos += 1;
            continue;
        }
        let uncomp = read_uleb128(raw, &mut pos)?;
        let comp = read_uleb128(raw, &mut pos)?;
        let decompressed: Vec<u8>;
        let chunk: &[u8] = if comp == 0 {
            let end = pos
                .checked_add(uncomp)
                .ok_or("prf_names uncompressed slice overflow")?;
            let s = raw.get(pos..end).ok_or("truncated uncompressed prf_names")?;
            pos = end;
            s
        } else {
            let end = pos
                .checked_add(comp)
                .ok_or("prf_names compressed slice overflow")?;
            let s = raw.get(pos..end).ok_or("truncated compressed prf_names")?;
            pos = end;
            decompressed = miniz_oxide::inflate::decompress_to_vec_zlib(s)
                .map_err(|e| format!("zlib inflate __llvm_prf_names: {e:?}"))?;
            &decompressed
        };
        for piece in chunk.split(|&b| b == 0x01) {
            if !piece.is_empty() {
                out.push(String::from_utf8_lossy(piece).into_owned());
            }
        }
    }
    Ok(out)
}

#[inline]
fn u16_le(b: &[u8], off: usize) -> Result<u16, String> {
    let s = b.get(off..off + 2).ok_or("truncated u16")?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

#[inline]
fn u32_le(b: &[u8], off: usize) -> Result<u32, String> {
    let s = b.get(off..off + 4).ok_or("truncated u32")?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

#[inline]
fn u64_le(b: &[u8], off: usize) -> Result<u64, String> {
    let s = b.get(off..off + 8).ok_or("truncated u64")?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

#[inline]
fn i64_le(b: &[u8], off: usize) -> Result<i64, String> {
    Ok(u64_le(b, off)? as i64)
}

/// First 64 bits (little-endian) of RFC 1321 MD5, matching LLVM's
/// `IndexedInstrProf::ComputeHash` (`MD5Hash`).
fn llvm_md5_u64(input: &[u8]) -> u64 {
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];

    let mut a0: u32 = 0x67452301;
    let mut b0: u32 = 0xefcdab89;
    let mut c0: u32 = 0x98badcfe;
    let mut d0: u32 = 0x10325476;

    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(((input.len() + 9 + 63) / 64) * 64);
    msg.extend_from_slice(input);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    for block in msg.chunks_exact(64) {
        let mut m = [0u32; 16];
        for i in 0..16 {
            m[i] = u32::from_le_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let tmp = d;
            d = c;
            c = b;
            b = b.wrapping_add(
                a.wrapping_add(f)
                    .wrapping_add(K[i])
                    .wrapping_add(m[g])
                    .rotate_left(S[i]),
            );
            a = tmp;
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    (a0 as u64) | ((b0 as u64) << 32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn llvm_md5_matches_rfc1321_vectors() {
        let empty = llvm_md5_u64(b"");
        assert_eq!(empty, u64::from_le_bytes([0xd4, 0x1d, 0x8c, 0xd9, 0x8f, 0x00, 0xb2, 0x04]));
        let abc = llvm_md5_u64(b"abc");
        assert_eq!(abc, u64::from_le_bytes([0x90, 0x01, 0x50, 0x98, 0x3c, 0xd2, 0x4f, 0xb0]));
    }

    #[test]
    fn decode_uncompressed_and_zlib_prf_names() {
        let plain = b"fn_a\x01ext2::read";
        let mut raw = Vec::new();
        raw.push(plain.len() as u8);
        raw.push(0);
        raw.extend_from_slice(plain);
        let plain2 = b"ext2::write\x01ramfs::open";
        let comp = miniz_oxide::deflate::compress_to_vec_zlib(plain2, 6);
        raw.push(plain2.len() as u8);
        raw.push(comp.len() as u8);
        raw.extend_from_slice(&comp);

        let names = decode_prf_names(&raw).unwrap();
        assert_eq!(names, vec!["fn_a", "ext2::read", "ext2::write", "ramfs::open"]);
    }

    #[test]
    fn diff_extracts_entry_and_region_features_matching_main() {
        let index = RamCovIndex {
            cnts_paddr: 0x1000,
            cnts_len: 4,
            matching_names: 1,
            entries: vec![FnCovEntry {
                name: "ext2::lookup".into(),
                fn_hash: hash_fn_name("ext2::lookup"),
                counter_start: 1,
                num_counters: 3,
            }],
        };
        let before = [0, 10, 0, 5];
        let after = [99, 11, 4, 5];
        let d = diff_slices(&index, &before, &after);
        assert_eq!(d.matching_names, 1);
        assert!(d.functions.contains(&hash_fn_name("ext2::lookup")));
        assert!(d.features.contains(&feature_hash(hash_fn_name("ext2::lookup"), 0, 1)));
        assert!(d.features.contains(&feature_hash(hash_fn_name("ext2::lookup"), 1, 4)));
        assert_eq!(d.features.len(), 2);
        assert!(d.feature_ids.contains("eb:ext2::lookup:1"));
        assert!(d.feature_ids.contains("rb:ext2::lookup#0:4"));
    }

    #[test]
    fn ram_cov_view_mmap_reads_live_counter_deltas() {
        let dir = std::env::temp_dir().join(format!("af-ramcov-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let ram = dir.join("ram.bin");
        let mut buf = vec![0u8; 8192];
        buf[0x1010..0x1018].copy_from_slice(&5u64.to_le_bytes());
        buf[0x1018..0x1020].copy_from_slice(&2u64.to_le_bytes());
        std::fs::write(&ram, &buf).unwrap();

        let index = Arc::new(RamCovIndex {
            cnts_paddr: 0x1010,
            cnts_len: 2,
            matching_names: 1,
            entries: vec![FnCovEntry {
                name: "ext2::mount".into(),
                fn_hash: hash_fn_name("ext2::mount"),
                counter_start: 0,
                num_counters: 2,
            }],
        });
        let mut view = RamCovView::attach(index, &ram).unwrap();
        assert!(view.diff_after().features.is_empty());

        use std::os::unix::fs::FileExt;
        let f = std::fs::OpenOptions::new().write(true).open(&ram).unwrap();
        f.write_all_at(&8u64.to_le_bytes(), 0x1010).unwrap();
        f.write_all_at(&10u64.to_le_bytes(), 0x1018).unwrap();

        let d = view.diff_after();
        assert_eq!(d.functions.len(), 1);
        assert!(d.feature_ids.contains("eb:ext2::mount:3"));
        assert!(d.feature_ids.contains("rb:ext2::mount#0:5"));
        assert!(view.diff_after().features.is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
