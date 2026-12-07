//! Mutation of a syscall program.
//!
//! Two classes, separately weighted, chosen at random per step:
//!
//!   structural -- add, delete, split, duplicate, reorder syscalls
//!   argument   -- change an argument's value, or point it at another variable
//!
//! Splitting is a distinct operation rather than two inserts because the
//! interesting filesystem states are *between* calls: an `openat` followed by a
//! `fchmodat` on the returned descriptor reaches code that either call reaches
//! alone. A mutator that can only add or delete whole syscalls has to guess the
//! whole pair to get there, and the odds of guessing both the right pair and
//! the right arguments are vanishing.

use libafl::mutators::MutationResult;
use rand::Rng;

use crate::image::{pick_from, PathPool, Want};
use crate::operators::OpKb;
use crate::prog::{Arg, Prog, Sc, Var};
use crate::syscalls::{ArgKind, Excl, SysTable};

/// Which class of mutation an edit came from.
///
/// The two classes reach different code: a structural edit changes the
/// *shape* of the program -- which calls it makes, and in what order --
/// while an argument edit changes a value inside a call.  A kernel's
/// answers usually turn on the shape, but not always, and the run measures
/// which one is paying rather than assuming.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MutClass {
    Structural,
    Argument,
}
pub struct SysMutator {
    /// A prefix every `ArgKind::Path` value gets, `""` for none.
    ///
    /// exFAT resolves relative paths against cwd incorrectly (measured:
    /// `openat("D1/A_RW")` from /mnt answers ENOENT while
    /// `openat("/mnt/D1/A_RW")` opens the file), so a corpus written with
    /// relative paths reaches nothing on that filesystem. Prefixing here
    /// covers both the pool values and the invented names, and leaves the
    /// strings a syscall takes (xattr names, the mount type) alone -- those
    /// are `ArgKind::Str`, not `ArgKind::Path`.
    path_prefix: String,
    table: SysTable,
    inserts: Vec<usize>,
    /// Paths that really exist in the frozen seed image, partitioned by type.
    /// `None` only when the seed could not be parsed, in which case the
    /// mutator falls back to inventing names and says so.
    pool: Option<PathPool>,
    /// How often a mutation is a structural one (an edit to the *shape* of
    /// the program -- inserting, deleting, splitting, duplicating or moving
    /// a call) rather than an argument one (an edit to a value inside a
    /// call).
    ///
    /// The weight was a hardcoded 0.5, on the reasoning that "an argument
    /// tweak and a sequence edit get comparable numbers of attempts".  That
    /// is a guess about a kernel, not a measurement of one, and it is the
    /// knob the run's own yield can settle: the caller counts how often
    /// each class produced new coverage and moves the weight towards
    /// whichever class is paying.  `set_structural_weight` is how.
    p_structural: f64,
    max_ops: usize,
    /// Values reviewed for specific (syscall, argument) pairs. Empty when the
    /// run has no `operators.txt`, which is the old behaviour.
    kb: OpKb,
    /// Higher weight on multi-step indirect-block / ENOSPC / O_DIRECT stress chains.
    crash_hunt: bool,
}

impl SysMutator {
    /// Set the prefix `ArgKind::Path` values carry. `""` disables it.
    pub fn with_path_prefix(mut self, prefix: &str) -> Self {
        self.path_prefix = prefix.to_string();
        self
    }

    /// Bias structural mutation toward multi-step I/O, ENOSPC, and indirect-block stress chains.
    pub fn with_crash_hunt(mut self, on: bool) -> Self {
        self.crash_hunt = on;
        self
    }

    pub fn new(table: SysTable, max_ops: usize, pool: Option<PathPool>, kb: OpKb) -> Self {
        let inserts = table.path_touching();
        SysMutator {
            table,
            inserts,
            pool,
            path_prefix: String::new(),
            p_structural: 0.5,
            max_ops,
            kb,
            crash_hunt: false,
        }
    }

    /// Set the weight of the structural class.
    ///
    /// The weight is a probability, so it is clamped to the range a
    /// probability can take.  A weight of zero would mean "never mutate the
    /// shape", which would leave the run able to change values but not the
    /// program -- so the floor is a small positive number rather than zero.
    pub fn set_structural_weight(&mut self, p: f64) {
        self.p_structural = p.clamp(0.05, 0.95);
    }

    /// The current weight of the structural class.
    pub fn structural_weight(&self) -> f64 {
        self.p_structural
    }


    /// Structural class: insert, delete, split, duplicate, move, and I/O stress chains.
    fn structural(&mut self, rng: &mut impl Rng, p: &mut Prog) -> MutationResult {
        if p.syscalls.is_empty() {
            return self.insert_call(rng, p);
        }
        let roll = rng.random_range(0..100u32);
        if self.crash_hunt {
            match roll {
                0..=34 => self.insert_stress_chain(rng, p),
                35..=57 => self.insert_call(rng, p),
                58..=72 => self.delete_call(rng, p),
                73..=87 => self.split_call(rng, p),
                88..=94 => self.duplicate_call(rng, p),
                _ => self.move_call(rng, p),
            }
        } else {
            match roll {
                0..=14 => self.insert_stress_chain(rng, p),
                15..=44 => self.insert_call(rng, p),   // add
                45..=61 => self.delete_call(rng, p),   // delete
                62..=79 => self.split_call(rng, p),    // slice
                80..=91 => self.duplicate_call(rng, p),
                _ => self.move_call(rng, p),
            }
        }
    }

    /// Insert a compound multi-step filesystem stress sequence targeting
    /// indirect block pointer trees, ENOSPC rollback, O_DIRECT boundaries,
    /// and xattr/hardlink/rename-exchange invariants.
    fn insert_stress_chain(&mut self, rng: &mut impl Rng, p: &mut Prog) -> MutationResult {
        if p.syscalls.len() + 6 > self.max_ops {
            return self.insert_call(rng, p);
        }
        let at = rng.random_range(self.first_mutable()..=p.syscalls.len());
        let buf_var = ensure_io_buf(p, 4096);
        let chain: Vec<Sc> = match rng.random_range(0..4u32) {
            0 => {
                // Indirect / double-indirect / triple-indirect sparse pwrite + resize + readback + fsync.
                let path = if rng.random_bool(0.6) {
                    self.fresh_path(rng, p)
                } else {
                    self.path_arg(rng, p, "openat")
                };
                let fd_var = alloc_scalar_var(p);
                // O_RDWR | O_CREAT | O_NONBLOCK = 2 | 0o100 | 0o4000
                let mut open = Sc::new(
                    257,
                    vec![Arg::lit(AT_FDCWD), path, Arg::lit(0o4102), Arg::lit(0o644)],
                );
                open.ret_index = fd_var as i64;
                const OFFSETS: [i64; 8] = [
                    0,
                    4096,
                    49_152,
                    4_243_456,
                    8_388_608,
                    2_147_483_648,
                    4_294_967_296,
                    4_299_210_752,
                ];
                let off = OFFSETS[rng.random_range(0..OFFSETS.len())];
                let trunc_len = *[0i64, 512, 4096, 49_152, 4_243_456, 8_388_608]
                    .get(rng.random_range(0..6))
                    .unwrap();
                let pwrite = Sc::new(
                    18,
                    vec![Arg::var(fd_var), Arg::var(buf_var), Arg::lit(4096), Arg::lit(off)],
                );
                let ftrunc = Sc::new(77, vec![Arg::var(fd_var), Arg::lit(trunc_len)]);
                let pread = Sc::new(
                    17,
                    vec![Arg::var(fd_var), Arg::var(buf_var), Arg::lit(4096), Arg::lit(off)],
                );
                let fsync = Sc::new(74, vec![Arg::var(fd_var)]);
                let close = Sc::new(3, vec![Arg::var(fd_var)]);
                vec![open, pwrite, ftrunc, pread, fsync, close]
            }
            1 => {
                // ENOSPC exhaustion + partial-allocation rollback (targets block_group.rs & block_ptr_tree.rs).
                let path = self.fresh_path(rng, p);
                let fd_var = alloc_scalar_var(p);
                let mut open = Sc::new(
                    257,
                    vec![Arg::lit(AT_FDCWD), path, Arg::lit(0o4102), Arg::lit(0o644)],
                );
                open.ret_index = fd_var as i64;
                let falloc_mode = *[0i64, 1, 3, 16, 32].get(rng.random_range(0..5)).unwrap();
                let falloc_len = *[1_048_576i64, 4_194_304, 6_291_456, 8_388_608, 16_777_216]
                    .get(rng.random_range(0..5))
                    .unwrap();
                let falloc = Sc::new(
                    285,
                    vec![Arg::var(fd_var), Arg::lit(falloc_mode), Arg::lit(0), Arg::lit(falloc_len)],
                );
                let pwrite = Sc::new(
                    18,
                    vec![Arg::var(fd_var), Arg::var(buf_var), Arg::lit(4096), Arg::lit(49_152)],
                );
                let shrink = Sc::new(77, vec![Arg::var(fd_var), Arg::lit(0)]);
                let close = Sc::new(3, vec![Arg::var(fd_var)]);
                let unlink = Sc::new(263, vec![Arg::lit(AT_FDCWD), path, Arg::lit(0)]);
                vec![open, falloc, pwrite, shrink, close, unlink]
            }
            2 => {
                // O_DIRECT (0o40000) aligned/unaligned pwrite/pread + resize.
                let path = if rng.random_bool(0.5) {
                    self.fresh_path(rng, p)
                } else {
                    self.path_arg(rng, p, "openat")
                };
                let fd_var = alloc_scalar_var(p);
                let mut open = Sc::new(
                    257,
                    vec![Arg::lit(AT_FDCWD), path, Arg::lit(0o44102), Arg::lit(0o644)],
                );
                open.ret_index = fd_var as i64;
                let cnt = *[512i64, 4096, 4097, 0].get(rng.random_range(0..4)).unwrap();
                let off = *[0i64, 512, 4096, 49_152].get(rng.random_range(0..4)).unwrap();
                let pwrite = Sc::new(
                    18,
                    vec![Arg::var(fd_var), Arg::var(buf_var), Arg::lit(cnt), Arg::lit(off)],
                );
                let pread = Sc::new(
                    17,
                    vec![Arg::var(fd_var), Arg::var(buf_var), Arg::lit(cnt), Arg::lit(off)],
                );
                let ftrunc = Sc::new(77, vec![Arg::var(fd_var), Arg::lit(off + 4096)]);
                let close = Sc::new(3, vec![Arg::var(fd_var)]);
                vec![open, pwrite, pread, ftrunc, close]
            }
            _ => {
                // Xattr boundary + hardlink + renameat2(EXCHANGE/NOREPLACE) + unlink.
                let p1 = self.path_arg(rng, p, "setxattr");
                let p2 = self.fresh_path(rng, p);
                let xname = Arg::var(intern(
                    p,
                    *["user.foo", "user.bar", "system.posix_acl_access"]
                        .get(rng.random_range(0..3))
                        .unwrap(),
                ));
                let xsz = *[0i64, 64, 4096, 65536].get(rng.random_range(0..4)).unwrap();
                let setx = Sc::new(188, vec![p1, xname, Arg::var(buf_var), Arg::lit(xsz), Arg::lit(0)]);
                let link = Sc::new(265, vec![Arg::lit(AT_FDCWD), p1, Arg::lit(AT_FDCWD), p2, Arg::lit(0)]);
                let rflags = *[0i64, 1, 2].get(rng.random_range(0..3)).unwrap();
                let ren = Sc::new(316, vec![Arg::lit(AT_FDCWD), p2, Arg::lit(AT_FDCWD), p1, Arg::lit(rflags)]);
                let getx = Sc::new(191, vec![p1, xname, Arg::var(buf_var), Arg::lit(4096)]);
                let unl = Sc::new(263, vec![Arg::lit(AT_FDCWD), p2, Arg::lit(0)]);
                vec![setx, link, ren, getx, unl]
            }
        };
        for (offset, sc) in chain.into_iter().enumerate() {
            p.syscalls.insert(at + offset, sc);
        }
        MutationResult::Mutated
    }

    fn insert_call(&mut self, rng: &mut impl Rng, p: &mut Prog) -> MutationResult {
        if p.syscalls.len() >= self.max_ops || self.inserts.is_empty() {
            return MutationResult::Skipped;
        }
        let ti = self.inserts[rng.random_range(0..self.inserts.len())];
        let t = self.table.tmpls[ti].clone();
        // The entry call, when the table names one, stays at index 0: it is
        // the mount, and every later call acts on what it mounted.
        let at = rng.random_range(self.first_mutable()..=p.syscalls.len());
        let sc = self.build_call(rng, &t, p, at);
        p.syscalls.insert(at, sc);
        MutationResult::Mutated
    }

    /// Creating calls are the exception to "name something that exists": half
    /// the time an `openat` with `O_CREAT`, a `mkdirat` or a `symlinkat`
    /// wants a *free* name, and a pool entry would turn every one of them into
    /// `EEXIST`. Hydra's `rand_path()` splits the difference -- the parent is
    /// a real directory, only the leaf is new -- so a fresh name still tests
    /// the create path rather than the lookup.
    fn fresh_path(&self, rng: &mut impl Rng, p: &mut Prog) -> Arg {
        let Some(pool) = &self.pool else { return pick_ref(rng, p) };
        let Some(dir) = pool.pick(Want::Dir, rng) else { return pick_ref(rng, p) };
        let mut name = String::with_capacity(8);
        const ALPHA: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
        for _ in 0..8 {
            name.push(ALPHA[rng.random_range(0..ALPHA.len())] as char);
        }
        // The root pool entry has an empty path; a "//" there is accepted
        // by the kernel but is not what a program would spell.
        let fresh = if dir.path.is_empty() { name } else { format!("{}/{}", dir.path, name) };
        self.intern_path(p, &fresh)
    }


    /// A call whose arguments respect the template's fixed positions.
    ///
    /// `Const` positions keep their value (AT_FDCWD is not a free choice), and
    /// `Flags` positions get a random legal subset -- including the empty set,
    /// because "no flag" is the most common correct answer for most of them.
    ///
    /// Takes `&mut Prog` because a `Path` position now materialises a variable
    /// holding a real image path rather than pointing at whatever integer or
    /// unrelated variable happened to be lying around.
    fn build_call(
        &self,
        rng: &mut impl Rng,
        t: &crate::syscalls::SysTmpl,
        p: &mut Prog,
        at: usize,
    ) -> Sc {
        // `at` is where the call will be inserted. The descriptor table is
        // the program *up to* that point: a `close` after `at` has not run
        // when the guest reaches the new call, and an `open` after `at` has
        // not produced its fd yet. The whole-program table handed the new
        // call descriptors from both sides of its own position.
        let mut args = Vec::with_capacity(t.kinds.len());
        let mut ci = 0usize;
        let mut gi = 0usize;
        let mut si = 0usize;
        // Built from the program as it stands *before* this call goes in, so an
        // inserted call can only use descriptors the earlier calls opened.
        let fds = build_fd_table_upto(&self.table, self.pool.as_ref(), p, at);
        for (ai, k) in t.kinds.iter().enumerate() {
            // A reviewed value for this exact position wins over the
            // positional draw. That is the point of the knowledge base: it
            // names values the positional model cannot produce.
            if let Some(v) = self.kb.pick(rng, t.name, ai) {
                match k {
                    ArgKind::Const => ci += 1,
                    ArgKind::Flags => gi += 1,
                    ArgKind::Str => si += 1,
                    _ => {}
                }
                args.push(Arg::lit(v));
                continue;
            }
            match k {
                ArgKind::Const => {
                    args.push(Arg::lit(*t.consts.get(ci).unwrap_or(&-100)));
                    ci += 1;
                }
                ArgKind::Str => {
                    // The template names the legal values; pick one. The
                    // string lives in the program's variable table so the
                    // guest can pass a pointer to it.
                    let choices = t.strs.get(si).cloned().unwrap_or_default();
                    si += 1;
                    if choices.is_empty() {
                        args.push(Arg::lit(0));
                    } else {
                        let s = &choices[rng.random_range(0..choices.len())];
                        args.push(Arg::var(intern(p, s)));
                    }
                }
                ArgKind::Flags => {
                    let gate = t.gates.get(gi).copied().unwrap_or(0);
                    let excl = t.excl.get(gi).cloned().unwrap_or(Excl::Any);
                    gi += 1;
                    let mut f = pick_flags(rng, gate, &excl);
                    // O_NONBLOCK is forced onto every open. The seed image
                    // carries two FIFOs (d1/fifo, d2/sub/fifo2), and a FIFO
                    // opened O_RDONLY or O_WRONLY without O_NONBLOCK blocks
                    // until a peer opens the other end. Nothing ever does, so
                    // the guest wedges there for the full boot timeout: v6b
                    // spent 150s a run on that, a third of its iterations, and
                    // recorded each one as a kernel hang. It is not one. Linux
                    // blocks identically -- measured on the same image, the
                    // same fifo, as the same uid:
                    //
                    //   O_RDONLY                 -> blocks
                    //   O_WRONLY                 -> blocks
                    //   O_RDONLY|O_NONBLOCK      -> fd, immediately
                    //   O_RDWR                   -> fd, immediately
                    //
                    // so this is POSIX, and Asterinas is right to block.
                    // Forcing the bit costs nothing on a regular file or a
                    // directory, and it leaves the oracle's answer unchanged:
                    // the model already answers a non-blocking open of a fifo
                    // with a successful descriptor, which is what Linux
                    // returns. 0o4000 is O_NONBLOCK; it does not overlap
                    // O_ACCMODE in the low two bits.
                    if t.nr == 257 || t.nr == 2 {
                        f |= 0o4000;
                    }
                    args.push(Arg::lit(f));
                }
                ArgKind::Int => {
                    let v = pick_int(rng);
                    args.push(Arg::lit(v));
                }
                ArgKind::Path => {
                    args.push(self.path_arg(rng, p, t.name));
                }
                ArgKind::Buf => {
                    args.push(pick_buf(rng, p));
                }
                ArgKind::FdFile | ArgKind::FdDir | ArgKind::FdAny | ArgKind::DirFd => {
                    args.push(fd_arg(rng, &fds, *k));
                }
            }
        }
        Sc::new(t.nr, args)
    }

    /// An argument naming a path that exists in the image.
    ///
    /// The partition is chosen per syscall the way Hydra chooses between
    /// `avail_files` / `avail_dirs` / `avail_non_dirs`: `getdents64` and
    /// `rmdir` want a directory, `unlink` wants something that is not one, and
    /// creating calls mostly want a name that is *not* taken yet. The point of
    /// partitioning is not tidiness -- it is that drawing a regular file for
    /// `getdents64` produces ENOTDIR and reaches nothing, so the operator would
    /// spend its budget on calls that cannot succeed.
    fn path_arg(&self, rng: &mut impl Rng, p: &mut Prog, name: &str) -> Arg {
        let Some(pool) = &self.pool else {
            return pick_ref(rng, p);
        };
        match want_for(name, rng) {
            Want::Fresh => self.fresh_path(rng, p),
            // A pool with nothing of the wanted kind (ramfs has only the
            // root, so no file and no directory below it) used to fall back
            // to `pick_ref`, which hands the call a literal integer for a
            // path -- and the guest maps that address, so `mkdirat(0x400000)`
            // *succeeds* while the model answers EFAULT. A fresh name is
            // the honest answer: there is nothing to look up, so the call
            // can only be creating.
            want => match pool.pick(want, rng) {
                Some(o) => self.intern_path(p, &o.path),
                None => self.fresh_path(rng, p),
            },
        }
    }

    /// Intern a path with the filesystem's prefix, when it has one.
    ///
    /// A path already carrying the prefix is left alone: the pool and the
    /// corpus agree on the prefixed form, so interning twice would name
    /// `/mnt/mnt/d1` -- a path the guest answers ENOENT for, which is how
    /// the first attempt at this produced a finding on every program.
    fn intern_path(&self, p: &mut Prog, path: &str) -> Arg {
        if self.path_prefix.is_empty() {
            return Arg::var(intern(p, path));
        }
        let prefixed = format!("{}/{}", self.path_prefix.trim_end_matches('/'), path);
        Arg::var(intern(p, &prefixed))
    }


    /// Give every path-typed argument of a loaded program the prefix.
    ///
    /// A program from the corpus names `d1/a_rw`; on a filesystem whose
    /// relative resolution does not work (exFAT, measured) the call has to
    /// name `/mnt/d1/a_rw`. The *positions* come from the table, so an
    /// xattr name or the mount type in the same program is left alone.
    pub fn prefix_seed_paths(&self, mut prog: Prog) -> Prog {
        if self.path_prefix.is_empty() {
            return prog;
        }
        for sc in prog.syscalls.iter_mut() {
            let Some(t) = self.table.get(sc.nr) else { continue };
            for (ai, kind) in t.kinds.iter().enumerate() {
                if *kind != ArgKind::Path {
                    continue;
                }
                let Some(a) = sc.args.get_mut(ai) else { continue };
                if a.is_variable == 0 {
                    continue;
                }
                let Some(v) = prog.variables.get_mut(a.payload as usize) else { continue };
                if v.vtype != T_STRING || v.value.is_empty() {
                    continue;
                }
                let cur = String::from_utf8_lossy(&v.value)
                    .trim_end_matches('\0')
                    .to_string();
                if cur.starts_with('/') {
                    continue;
                }
                let mut with = format!("{}/{}", self.path_prefix.trim_end_matches('/'), cur);
                with.push('\0');
                v.size = with.len() as u32;
                v.value = with.into_bytes();
            }
        }
        prog
    }

    /// Index of the first call a mutation may touch. 1 when the program
    /// opens with an entry call that must stay first, else 0.
    fn first_mutable(&self) -> usize {
        usize::from(self.table.entry.is_some())
    }


    /// Make a program start with the entry call, when the table names one.
    ///
    /// Seeds written before the table had an entry call do not open with
    /// it, and a program that never mounts has nothing for its later calls
    /// to act on. The call is built fresh -- not copied from another program
    /// -- so it carries this program's own variable indices.
    pub fn ensure_entry(&self, rng: &mut impl Rng, p: &mut Prog) -> bool {
        let Some(nr) = self.table.entry else { return false };
        if p.syscalls.first().is_some_and(|c| c.nr == nr) {
            return false;
        }
        let Some(t) = self.table.get(nr).cloned() else { return false };
        let sc = self.build_call(rng, &t, p, 0);
        p.syscalls.insert(0, sc);
        true
    }
    fn delete_call(&mut self, rng: &mut impl Rng, p: &mut Prog) -> MutationResult {
        let first = self.first_mutable();
        if p.syscalls.len() <= first {
            return MutationResult::Skipped;
        }
        let i = rng.random_range(first..p.syscalls.len());
        p.syscalls.remove(i);
        MutationResult::Mutated
    }

    /// Turn one call into two: keep the original, and follow it with a call
    /// that consumes whatever the original returned.
    ///
    /// The whole reason this is its own operator. `openat` returning a
    /// descriptor followed by `fchmodat` on that descriptor is the shape of
    /// nearly every finding this fuzzer produces, and neither call on its own
    /// gets there.
    fn split_call(&mut self, rng: &mut impl Rng, p: &mut Prog) -> MutationResult {
        if p.syscalls.len() >= self.max_ops || p.syscalls.len() <= self.first_mutable() {
            return MutationResult::Skipped;
        }
        let i = rng.random_range(self.first_mutable()..p.syscalls.len());
        let orig = p.syscalls[i].clone();
        // Does the original actually produce a descriptor? Only then is there
        // anything for the second half to consume -- and only for the calls
        // that really mint descriptors, not merely record a return value
        // (see FD_RETURNERS).
        let fd_ret = self
            .table
            .get(orig.nr)
            .map(|t| Self::FD_RETURNERS.contains(&t.name))
            .unwrap_or(false);
        let ret_var = if orig.ret_index >= 0 && fd_ret {
            Some(orig.ret_index as usize)
        } else {
            None
        };
        let follow = match ret_var {
            Some(v) => {
                let pool = self.fd_follow_pool();
                if pool.is_empty() {
                    None
                } else {
                    let ti = pool[rng.random_range(0..pool.len())];
                    self.fd_follow(rng, p, v, ti, i + 1)
                }
            }
            None => self
                .inserts
                .get(rng.random_range(0..self.inserts.len().max(1)))
                .map(|i| {
                    let t = self.table.tmpls[*i].clone();
                    self.build_call(rng, &t, p, i + 1)
                }),
        };
        match follow {
            Some(sc) => {
                p.syscalls.insert(i + 1, sc);
                MutationResult::Mutated
            }
            None => MutationResult::Skipped,
        }
    }

    /// Templates whose first argument is a descriptor.
    ///
    /// The table cannot say this itself: `i` covers free integers and
    /// descriptor ids alike, so the fd consumers are named here. This used to
    /// be one hardcoded name -- fchmodat -- which made every split of an
    /// fd-returning call produce the same follow-up: the operator had a random
    /// first stage and no random second stage, and the write/ftruncate/xattr
    /// chains were never generated at all.
    ///
    /// `lseek` is here because of what S0 measured: `lseek(2^31)` + `write`
    /// is the one shape that jumps straight into the double-indirect region,
    /// and with the seed door shut too (the generator's FD_ANY check) lseek
    /// had been unreachable in the entire loop. One op in this list is what
    /// lets `openat -> lseek` ever be assembled.
    const FD_CONSUMERS: &[&str] = &[
        "write", "read", "pwrite64", "pread64", "readv", "writev", "sendfile", "ftruncate",
        "fchmod", "fchown", "fsetxattr", "fgetxattr", "flistxattr",
        "fremovexattr", "fdatasync", "fsync", "fallocate", "getdents64",
        "flock", "lseek", "close",
    ];

    /// Calls that return a fresh descriptor.
    ///
    /// A recorded return slot is not the same as "returns a descriptor":
    /// `lseek` returns an offset and `getdents64` a byte count, and driving a
    /// follow-up's fd position from one of those is an EBADF that costs a
    /// boot. Only these names get the fd-follow half of `split_call`;
    /// everything else takes the ordinary insert path.
    const FD_RETURNERS: &[&str] =
        &["openat", "open", "creat", "dup", "dup2", "dup3", "memfd_create",
          "socket", "accept", "accept4"];

    fn fd_follow_pool(&self) -> Vec<usize> {
        self.table
            .tmpls
            .iter()
            .enumerate()
            .filter(|(_, t)| Self::FD_CONSUMERS.contains(&t.name))
            .map(|(i, _)| i)
            .collect()
    }

    fn fd_follow(&self, rng: &mut impl Rng, p: &mut Prog, fd_var: usize,
                 ti: usize, at: usize) -> Option<Sc> {
        let t = self.table.tmpls[ti].clone();
        let mut sc = self.build_call(rng, &t, p, at);
        // Every template in the pool takes the descriptor in its first
        // argument -- plain fd calls there, and fchmodat's dirfd. Driving that
        // position from the first call's return is what connects the two
        // halves of the split. (For fchmodat specifically, AT_EMPTY_PATH then
        // makes the path argument irrelevant, which is why it is left alone.)
        if let Some(a) = sc.args.first_mut() {
            *a = Arg::var(fd_var as u32);
        }
        Some(sc)
    }

    fn duplicate_call(&mut self, rng: &mut impl Rng, p: &mut Prog) -> MutationResult {
        if p.syscalls.len() >= self.max_ops || p.syscalls.len() <= self.first_mutable() {
            return MutationResult::Skipped;
        }
        let i = rng.random_range(self.first_mutable()..p.syscalls.len());
        // The entry call is never duplicated. A second `mount` of the same
        // source is not a second filesystem: the guest stacks it over the
        // first, so every path below the mount point afterwards belongs to
        // whichever layer the kernel picks, and a rename across the two is
        // EXDEV. The model cannot predict that split, and a program that
        // mounts twice is not a shape worth testing -- the engine's entry
        // call is the same call.
        if let Some(entry) = self.table.entry {
            if p.syscalls[i].nr == entry {
                return MutationResult::Skipped;
            }
        }
        let c = p.syscalls[i].clone();
        p.syscalls.insert(i + 1, c);
        MutationResult::Mutated
    }

    fn move_call(&mut self, rng: &mut impl Rng, p: &mut Prog) -> MutationResult {
        if p.syscalls.len() <= self.first_mutable() + 1 {
            return MutationResult::Skipped;
        }
        // Both indices stay past the entry, so removing one call and
        // inserting it at the other can never land at or before index 0.
        let i = rng.random_range(self.first_mutable()..p.syscalls.len());
        let j = rng.random_range(self.first_mutable()..p.syscalls.len());
        let sc = p.syscalls.remove(i);
        p.syscalls.insert(j, sc);
        MutationResult::Mutated
    }

    /// Argument class: retarget a value, or repoint it at another variable.
    ///
    /// The new argument is computed before the assignment rather than inside
    /// it, because `path_arg` may append a variable to `p` and that needs
    /// `&mut Prog` while `p.syscalls[si]` is already borrowed.
    fn argument(&mut self, rng: &mut impl Rng, p: &mut Prog) -> MutationResult {
        if p.syscalls.is_empty() {
            return MutationResult::Skipped;
        }
        let si = rng.random_range(0..p.syscalls.len());
        if p.syscalls[si].args.is_empty() {
            return MutationResult::Skipped;
        }
        let ai = rng.random_range(0..p.syscalls[si].args.len());
        let nr = p.syscalls[si].nr;

        // A position the template pins must stay pinned: flipping AT_FDCWD to
        // a random integer turns every *at call into EBADF, which again
        // reaches no filesystem code.
        let tmpl = self.table.get(nr);
        let kind = tmpl.and_then(|t| t.kinds.get(ai).copied());
        // Two positions must not be re-pointed at an arbitrary variable.
        //
        // `Const` is the obvious one: AT_FDCWD is not a free choice, and
        // turning it into a pointer to a path string turns every `*at` call
        // into EBADF, which again reaches no filesystem code.
        //
        // `Flags` is the one that was actually costing coverage. A flag word
        // read out of a STRING variable is ASCII, not a bitmask: `renameat2`
        // was being called with flags = 0x35, which is the character '5', and
        // `statx` with 0x0d00. Those are EINVAL, and EINVAL is a dead end --
        // the call never reaches the syscall body. Measured over a 400-run
        // run, EINVAL was 23% of every operation the guest executed, and
        // this branch was the largest single source of it.
        //
        // `Str` is pinned for the same reason as `Const`: the template names
        // the only values the kernel accepts there, and a random integer in
        // the filesystem-type slot of `mount` is ENODEV before any filesystem
        // code runs.
        let pinned = matches!(
            kind,
            Some(ArgKind::Const) | Some(ArgKind::Flags) | Some(ArgKind::Str)
        );
        // A value somebody reviewed for this (syscall, argument) pair is not
        // a randomisation of a pinned position; it is the reason that
        // position is worth touching at all.
        if let Some(v) = tmpl.and_then(|t| self.kb.pick(rng, t.name, ai)) {
            p.syscalls[si].args[ai] = Arg::lit(v);
            return MutationResult::Mutated;
        }
        // A path position is re-pointed at another *real* path rather than at a
        // random variable. This is Hydra's `StatMutator::havoc`, and it is the
        // argument-class operator's whole contribution on filesystem calls:
        // re-reading a different existing object is the mutation that turns
        // `stat(a_rw)` into `stat(a_ro)` and reaches the permission check that
        // the original never did.
        let is_path =
            tmpl.map(|t| t.kinds.get(ai) == Some(&ArgKind::Path)).unwrap_or(false)
                && self.pool.is_some();
        match rng.random_range(0..100u32) {
            0..=34 if is_path => {
                let name = tmpl.map(|t| t.name).unwrap_or("");
                let a = self.path_arg(rng, p, name);
                p.syscalls[si].args[ai] = a;
                MutationResult::Mutated
            }
            // Point the argument at a different variable -- this is how a call
            // that was reading a constant starts reading a descriptor, and
            // descriptor-relative operations are where most of the kernel's
            // filesystem code lives.
            //
            // The variable still has to be one of a kind the position can
            // accept. A `Buf` position pointed at a path string makes the
            // kernel read `{iov_base = "d1/a_rw", iov_len = 8}`, which is
            // EINVAL -- the same dead end, reached more quietly -- and a
            // descriptor position pointed at anything but a live descriptor is
            // EBADF.
            35..=64 if !p.variables.is_empty() && !pinned => {
                let want = kind.unwrap_or(ArgKind::Int);
                let v = if want == ArgKind::Buf {
                    pick_buf_index(rng, p)
                } else if want.is_fd() {
                    // The descriptor table as it stands *when call `si`
                    // runs*: the calls after it have not executed, so a
                    // descriptor they open is not live here, and one they
                    // close is not closed yet.
                    let fds =
                        build_fd_table_upto(&self.table, self.pool.as_ref(), p, si);
                    match fds.pick(want, rng) {
                        Some(v) => v,
                        // Nothing live to point at. Skipping is the honest
                        // answer: the alternative is a stale integer, which is
                        // EBADF and costs a 25-second boot to learn nothing.
                        None => return MutationResult::Skipped,
                    }
                } else if kind == Some(ArgKind::Path) && self.pool.is_some() {
                    let name = tmpl.map(|t| t.name).unwrap_or("");
                    p.syscalls[si].args[ai] = self.path_arg(rng, p, name);
                    return MutationResult::Mutated;
                } else if want == ArgKind::Int || want == ArgKind::Const
                    || want == ArgKind::Flags
                {
                    // A scalar position points at a *scalar* variable. It
                    // used to draw from every variable, string ones included,
                    // and the guest then read the string's bytes as the
                    // number: measured, `fchownat(..., uid=<var holding
                    // "/mnt/many/n1/m13">)` set the inode's uid to 4914107,
                    // which is that path's first four bytes. The oracle
                    // reported it as a metadata finding -- a harness artifact
                    // wearing a kernel finding's clothes.
                    let scalars: Vec<u32> = p
                        .variables
                        .iter()
                        .enumerate()
                        .filter(|(_, v)| v.vtype != T_STRING)
                        .map(|(i, _)| i as u32)
                        .collect();
                    if scalars.is_empty() {
                        return MutationResult::Skipped;
                    }
                    scalars[rng.random_range(0..scalars.len())]
                } else {
                    rng.random_range(0..p.variables.len()) as u32
                };
                p.syscalls[si].args[ai] = Arg::var(v);
                MutationResult::Mutated
            }
            // Change where the return value lands, which is what makes a later
            // call able to consume it.
            65..=74 => {
                if p.variables.is_empty() {
                    return MutationResult::Skipped;
                }
                p.syscalls[si].ret_index = rng.random_range(0..p.variables.len()) as i64;
                MutationResult::Mutated
            }
            _ => {
                if pinned {
                    return MutationResult::Skipped;
                }
                // A path position never takes a literal integer. The guest
                // maps the integer as an address, and sysexec's own buffers
                // land low -- measured: `mkdirat(0x400000)` *succeeded* on
                // ramfs because 0x400000 happened to be a mapped buffer, and
                // the same value ended up as an inode's uid on ext2
                // (`metadata /d1/a_ro: uid 1000 -> 4194304`). That is a
                // harness artifact wearing a kernel finding's clothes.
                if kind == Some(ArgKind::Path) && self.pool.is_some() {
                    let name = tmpl.map(|t| t.name).unwrap_or("");
                    p.syscalls[si].args[ai] = self.path_arg(rng, p, name);
                    return MutationResult::Mutated;
                }
                p.syscalls[si].args[ai] = Arg::lit(pick_int(rng));
                MutationResult::Mutated
            }
        }
    }

    /// One mutation, and which class it came from.
    ///
    /// The class is reported so that the caller can measure what each class
    /// is worth: the run knows how often a structural edit produced new
    /// coverage and how often an argument edit did, and that is what the
    /// weight should be set from.
    pub fn mutate_once(
        &mut self,
        rng: &mut impl Rng,
        p: &mut Prog,
    ) -> (MutationResult, MutClass) {
        if rng.random::<f64>() < self.p_structural {
            (self.structural(rng, p), MutClass::Structural)
        } else {
            (self.argument(rng, p), MutClass::Argument)
        }
    }

    /// AFL's splice, expressed in the discrete program space: re-issue a call
    /// the *donor* made, rebuilt against this program's own state.
    ///
    /// Rebuilding the arguments rather than copying the donor's variable table
    /// is what keeps the result executable: a variable index in the donor means
    /// something else here, or nothing at all. What migrates is the *shape* --
    /// which syscall -- and shape is what unlocks code: the biggest single
    /// gains came from compound programs built by editing
    /// diverse seeds, and this is the only operator that moves a shape between
    /// lineages instead of re-rolling one.
    pub fn splice_from(&mut self, rng: &mut impl Rng, p: &mut Prog, donor: &Prog) -> MutationResult {
        if donor.syscalls.is_empty() || p.syscalls.len() >= self.max_ops {
            return MutationResult::Skipped;
        }
        // The donor's entry call is not spliced. A program that mounts a
        // second time mounts a *second filesystem* over the same point, and
        // every path below it afterwards belongs to whichever layer the
        // kernel picks (measured: a rename across the two is EXDEV). The
        // model cannot predict that split, and a second mount is not a
        // shape worth testing -- the engine's entry call is always the same.
        let pick = rng.random_range(0..donor.syscalls.len());
        let d = &donor.syscalls[pick];
        if Some(d.nr) == self.table.entry {
            return MutationResult::Skipped;
        }
        let Some(t) = self.table.get(d.nr).cloned() else {
            return MutationResult::Skipped;
        };
        let at = rng.random_range(self.first_mutable()..=p.syscalls.len());
        let sc = self.build_call(rng, &t, p, at);
        p.syscalls.insert(at, sc);
        MutationResult::Mutated
    }
}

pub(crate) fn pick_flags(rng: &mut impl Rng, gate: u64, excl: &Excl) -> i64 {
    // An enum draws one complete value. The bit logic below cannot produce
    // F_SETLK (6) out of an OR of 7, nor SEEK_DATA (3) out of a whence OR.
    if let Excl::Values(vals) = excl {
        if vals.is_empty() {
            return 0;
        }
        return vals[rng.random_range(0..vals.len())] as i64;
    }
    if gate == 0 {
        return 0;
    }
    // How many of the gate's bits to set.
    //
    // This used to keep each bit independently with probability 1/2, which
    // makes the empty set a 1-in-2^n outcome and every *other* outcome a
    // combination the table never promised was valid. `renameat2`'s gate is
    // RENAME_NOREPLACE|RENAME_EXCHANGE|RENAME_WHITEOUT, and 5 of those 7
    // subsets are combinations Linux rejects outright: WHITEOUT may not be
    // combined with anything else. The gate is an OR of legal bits, not a
    // claim that their subsets are legal.
    //
    // "No flag" is the answer that reaches the most code, so it is the modal
    // outcome rather than the rarest.
    let bits = gate.count_ones() as usize;
    let k = match rng.random_range(0..100u32) {
        0..=49 => 0,
        50..=79 => 1,
        80..=94 => 2,
        _ => 3,
    }
    .min(bits);
    if k == 0 {
        return 0;
    }
    let all: Vec<u64> = {
        let mut v = Vec::with_capacity(bits);
        let mut b = gate;
        while b != 0 {
            let low = b & b.wrapping_neg();
            v.push(low);
            b &= b - 1;
        }
        v
    };
    // `Excl::One`: the whole table is one-of-N, so at most one bit total.
    // `Excl::Low3`: the low three bits are one-of-N and everything above them
    // is independent -- O_ACCMODE is the only one, and O_WRONLY|O_RDWR is an
    // invalid word rather than two open modes.
    match excl {
        Excl::One => {
            let b = all[rng.random_range(0..all.len())];
            return b as i64;
        }
        Excl::Low3 => {
            let (low3, rest): (Vec<u64>, Vec<u64>) =
                all.iter().partition(|b| **b < 8);
            let mut v = 0u64;
            if !low3.is_empty() && rng.random_bool(0.6) {
                v |= low3[rng.random_range(0..low3.len())];
            }
            let n = rng.random_range(0..(rest.len() + 1).min(3));
            for i in 0..n {
                v |= rest[i];
            }
            return v as i64;
        }
        Excl::Any => {}
        Excl::Values(_) => return 0,
    }
    let mut chosen = all;
    // Partial Fisher-Yates: keep the first k, shuffle the rest behind them.
    for i in 0..k {
        let j = i + rng.random_range(0..(chosen.len() - i));
        chosen.swap(i, j);
    }
    chosen[..k].iter().fold(0u64, |acc, b| acc | b) as i64
}

/// Literals worth trying. Random integers alone almost always land on
/// nonsense; these are the values that actually change which branch the kernel
/// takes (empty, 1, -1, the boundary sizes, and the directory modes).
///
/// The tail of the list is the ext2 on-disk layout boundary set, added after
/// a 2026-10-12 probe measured what its absence cost: with nothing past
/// 4097 in this dictionary, no op the loop can invent ever crosses 48 KiB
/// (12 direct blocks) or 4,243,456 B (the last single-indirect byte), so the
/// indirect-block insert paths were unreachable by construction.
fn pick_int(rng: &mut impl Rng) -> i64 {
    const INTERESTING: [i64; 40] = [
        0, 1, -1, 2, -2, 4095, 4096, 4097, 511, 512, 513, 255, 256, 0o777, 0o644, 0o700,
        12287, 12288, 12289, 49151, 49152, 49153, 65535, 65536, 65537,
        1_048_576, 2_097_152, 4_194_304, 4_243_455, 4_243_456, 4_243_457,
        6_291_456, 8_388_608, 16_777_216,
        2_147_483_648, 4_294_967_295, 4_299_210_751, 4_299_210_752, 4_299_210_753,
        9_223_372_036_854_775_807,
    ];
    if rng.random_bool(0.65) {
        INTERESTING[rng.random_range(0..INTERESTING.len())]
    } else {
        rng.random_range(-8i64..8)
    }
}

/// Allocate a scalar variable slot suitable for receiving a syscall return value (e.g. fd).
fn alloc_scalar_var(p: &mut Prog) -> u32 {
    let idx = p.variables.len() as u32;
    p.variables.push(Var {
        name: format!("r{idx}"),
        vtype: 0x01,
        size: 8,
        value: vec![0u8; 8],
    });
    idx
}

/// Find or allocate a non-string data buffer of at least `min_size` bytes.
fn ensure_io_buf(p: &mut Prog, min_size: u32) -> u32 {
    if let Some(i) = p
        .variables
        .iter()
        .position(|v| v.vtype != T_STRING && v.size >= min_size)
    {
        return i as u32;
    }
    let idx = p.variables.len() as u32;
    p.variables.push(Var {
        name: format!("io{idx}"),
        vtype: 0x03,
        size: min_size,
        value: vec![0x41u8; min_size as usize],
    });
    idx
}

/// Reference an existing variable when one exists, otherwise fall back to a
/// literal -- a program with no variables yet has nothing to point at.
fn pick_ref(rng: &mut impl Rng, p: &Prog) -> Arg {
    if p.variables.is_empty() || rng.random_bool(0.3) {
        Arg::lit(pick_int(rng))
    } else {
        Arg::var(rng.random_range(0..p.variables.len()) as u32)
    }
}

/// 0x02 is `STRING` in program.py's tag set -- the type every path, xattr name
/// and xattr value carries. A `Buf` argument wants the opposite: an address the
/// kernel can write a `struct iovec`, a `struct timespec` or a result buffer
/// into.
const T_STRING: u8 = 0x02;

/// An index of a variable that is a buffer rather than a string.
fn pick_buf_index(rng: &mut impl Rng, p: &Prog) -> u32 {
    let bufs: Vec<u32> = (0..p.variables.len() as u32)
        .filter(|&i| p.variables[i as usize].vtype != T_STRING)
        .collect();
    if bufs.is_empty() {
        rng.random_range(0..p.variables.len()) as u32
    } else {
        bufs[rng.random_range(0..bufs.len())]
    }
}

/// A `Buf` argument. Same shape as `pick_ref`, except that a string variable is
/// only used when the program holds nothing else -- pointing a buffer argument
/// at a path turns whatever the kernel writes there into garbage, and the call
/// usually rejects it before it does any work.
fn pick_buf(rng: &mut impl Rng, p: &Prog) -> Arg {
    if p.variables.is_empty() || rng.random_bool(0.2) {
        Arg::lit(pick_int(rng))
    } else {
        Arg::var(pick_buf_index(rng, p))
    }
}

/// Find or create the variable holding `path`, and return its index.
///
/// One variable per distinct path, not one per use. Hydra keeps the same thing
/// in `file_paths` (`map<FileObject*, int64_t>`), and the reason is the same:
/// a program that re-derives `d1/a_rw` for every call grows a variable per call,
/// hits the guest's argument limits, and makes its own dedup key churn.
fn intern(p: &mut Prog, path: &str) -> u32 {
    let mut buf = path.as_bytes().to_vec();
    buf.push(0);
    if let Some(i) = p
        .variables
        .iter()
        .position(|v| v.value == buf && v.size as usize == buf.len())
    {
        return i as u32;
    }
    let name = format!("p{}", p.variables.len());
    p.variables.push(Var {
        name,
        // 0x02 is `STRING` in program.py's tag set, and it is what the
        // generator already emits for every path: the length covers the
        // terminating NUL and the value carries it.
        vtype: 0x02,
        size: buf.len() as u32,
        value: buf,
    });
    (p.variables.len() - 1) as u32
}

/// Which partition of the pool a given syscall should draw from.
fn want_for(name: &str, rng: &mut impl Rng) -> Want {
    // Creating calls alternate: with the flag the kernel creates, without it
    // the same path is a lookup. Drawing a pool entry for the first kind is an
    // instant EEXIST, so a minority of fresh names is what keeps both halves
    // of each call exercised.
    if matches!(name, "openat" | "open" | "creat") {
        return if rng.random_bool(0.3) { Want::Fresh } else { Want::Any };
    }
    if matches!(name, "mkdirat" | "mkdir" | "mknodat" | "mknod" | "symlinkat" | "symlink") {
        return Want::Fresh;
    }
    match name {
        // These are the ones where the type is the whole question. Hydra
        // guards them on the matching partition, and so does this.
        "getdents64" | "rmdir" | "readdir" | "scandir" => Want::Dir,
        "unlink" | "unlinkat" => Want::NonDir,
        // `rename` and `link` take two paths; the first is what decides whether
        // the op does anything, so it gets the real object and the second is
        // left to the generator's own choice.
        "rename" | "renameat" | "renameat2" => Want::Any,
        _ => Want::Any,
    }
}


// --- the descriptor table ---------------------------------------------------

/// Live descriptors a program holds, partitioned the way Hydra partitions its
/// `active_file_fds` / `active_dir_fds`.
///
/// This is Hydra's `Program::add_file` / `remove_file`, replayed. Without it the
/// mutator has no way to hand a `read`, a `fsync` or a `getdents64` anything
/// but an integer, and every one of those calls dies in argument validation
/// having reached no filesystem at all. It is also why `DirFd` is worth its own
/// kind: a relative path resolved against a real directory descriptor reaches
/// a different parent than AT_FDCWD does, which is the only way at a subtree
/// that no absolute path in the pool names.
#[derive(Clone, Debug, Default)]
pub struct FdTable {
    /// Variable indices holding a descriptor on a non-directory.
    pub file: Vec<u32>,
    /// Variable indices holding a descriptor on a directory.
    pub dir: Vec<u32>,
}

impl FdTable {
    /// One of `self`, chosen for a position that wants `want`.
    ///
    /// The fallbacks mirror `PathPool::pick`: a position asking for a directory
    /// descriptor and finding none takes a file descriptor, because a program
    /// that only ever opened files should still emit descriptor-taking calls,
    /// and the resulting `ENOTDIR` is a real answer from a real code path. It
    /// is strictly better than the integer that used to go there.
    pub fn pick(&self, want: ArgKind, r: &mut impl Rng) -> Option<u32> {
        let order: &[&Vec<u32>] = match want {
            ArgKind::FdDir => &[&self.dir, &self.file],
            ArgKind::FdFile => &[&self.file, &self.dir],
            // FdAny and DirFd both fall through to the union: for FdAny the
            // order does not matter, and for DirFd the caller decides whether
            // AT_FDCWD is the better answer.
            _ => &[],
        };
        for v in order {
            if let Some(i) = pick_from(v, r) {
                return Some(i);
            }
        }
        let both: Vec<u32> = self.file.iter().chain(self.dir.iter()).copied().collect();
        pick_from(&both, r)
    }

    fn remove(&mut self, var: u32) {
        self.file.retain(|&v| v != var);
        self.dir.retain(|&v| v != var);
    }

    fn add(&mut self, var: u32, is_dir: bool) {
        self.remove(var);
        if is_dir {
            self.dir.push(var);
        } else {
            self.file.push(var);
        }
    }
}

/// Replay `p` and work out which variables hold live descriptors.
///
/// Only `openat` is treated as producing one, because it is the only call in
/// the table that opens a path and returns a descriptor; `dup` is not in the
/// table. An `openat` whose path is not a pool path -- a freshly invented name,
/// or one this round already created -- is recorded as a non-directory, which
/// is the common case and the one that matters for the file-descriptor
/// partition.
fn build_fd_table(table: &SysTable, pool: Option<&PathPool>, p: &Prog) -> FdTable {
    build_fd_table_upto(table, pool, p, p.syscalls.len())
}

/// The descriptor table as it stands after the first `upto` calls.
///
/// The whole-program version lies to a call that will be *inserted* at
/// position `at`: it sees the `close` that comes after `at` as if it had
/// already run, and hands the new call a descriptor that is closed by the
/// time the guest reaches it -- or misses one opened after `at` that is
/// still live there. An EBADF from such a call is indistinguishable from
/// the EBADF the mutation meant to produce, so the generator's own timing
/// error hid inside the intended error rate.
fn build_fd_table_upto(
    table: &SysTable,
    pool: Option<&PathPool>,
    p: &Prog,
    upto: usize,
) -> FdTable {
    let mut fds = FdTable::default();
    for sc in &p.syscalls[..upto.min(p.syscalls.len())] {
        let Some(t) = table.get(sc.nr) else { continue };
        match t.name {
            "openat" => {
                if sc.ret_index < 0 {
                    continue;
                }
                // openat(dirfd, path, flags, mode): the path is argument 1.
                let is_dir = sc
                    .args
                    .get(1)
                    .filter(|a| a.is_variable != 0)
                    .and_then(|a| p.variables.get(a.payload as usize))
                    .map(|v| str_of(v))
                    .and_then(|s| pool.and_then(|pl| pl.kind_of(&s)))
                    .map_or(false, |k| k == crate::image::Kind::Dir);
                fds.add(sc.ret_index as u32, is_dir);
            }
            // Hydra never closes, so its table only grows. A `close` that
            // lands on a real descriptor does end its life, and pretending
            // otherwise would hand later calls a descriptor the kernel has
            // already released -- which is EBADF, again a dead end.
            "close" => {
                if let Some(a) = sc.args.first() {
                    if a.is_variable != 0 {
                        fds.remove(a.payload as u32);
                    }
                }
            }
            _ => {}
        }
    }
    fds
}

/// A string variable's value, with its terminating NUL removed.
fn str_of(v: &Var) -> String {
    let bytes = &v.value;
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

/// `AT_FDCWD`, which is what `DirFd` resolves to when no directory descriptor
/// is worth using. The same value the Python generator emits.
const AT_FDCWD: i64 = -100;

/// An argument naming a descriptor.
fn fd_arg(rng: &mut impl Rng, fds: &FdTable, want: ArgKind) -> Arg {
    // A `DirFd` position is a genuine choice between the cwd and a real
    // directory descriptor, and AT_FDCWD is the more common correct answer, so
    // it stays the modal one. The rest are always a descriptor: there is no
    // sensible constant to fall back on, and a stale integer is worse than
    // either real answer.
    if want == ArgKind::DirFd && (fds.dir.is_empty() || rng.random_bool(0.5)) {
        return Arg::lit(AT_FDCWD);
    }
    match fds.pick(want, rng) {
        Some(v) => Arg::var(v),
        None => Arg::lit(AT_FDCWD),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prog::Prog;
    use rand::{rngs::StdRng, SeedableRng};

    #[test]
    fn the_weight_decides_which_class_an_edit_comes_from() {
        // The tuner's whole job is to move this weight, so the weight has
        // to actually decide the class.  At 0.05 nearly every edit is an
        // argument one; at 0.95 nearly every edit is a structural one.
        let table = SysTable::load("syscalls.txt").expect("table");
        let kb = OpKb::load("operators.txt").expect("knowledge base");
        let mut rng = StdRng::seed_from_u64(5);

        for (weight, want, other) in [
            (0.05f64, MutClass::Argument, MutClass::Structural),
            (0.95f64, MutClass::Structural, MutClass::Argument),
        ] {
            let mut m = SysMutator::new(table.clone(), 96, None, kb.clone());
            m.set_structural_weight(weight);
            assert_eq!(m.structural_weight(), weight);
            let mut counts = [0usize, 2];
            for _ in 0..400 {
                let mut p = Prog::default();
                p.syscalls.push(crate::prog::Sc::new(0, vec![]));
                let (_, class) = m.mutate_once(&mut rng, &mut p);
                let i = match class {
                    MutClass::Structural => 0,
                    MutClass::Argument => 1,
                };
                counts[i] += 1;
            }
            let want_i = match want {
                MutClass::Structural => 0,
                MutClass::Argument => 1,
            };
            let other_i = match other {
                MutClass::Structural => 0,
                MutClass::Argument => 1,
            };
            assert!(
                counts[want_i] > counts[other_i] * 3,
                "at a weight of {weight} the class {want:?} should dominate: {counts:?}"
            );
        }
    }

    #[test]
    fn the_weight_stays_inside_the_range_a_probability_can_take() {
        let table = SysTable::load("syscalls.txt").expect("table");
        let kb = OpKb::load("operators.txt").expect("knowledge base");
        let mut m = SysMutator::new(table, 96, None, kb);
        m.set_structural_weight(2.0);
        assert_eq!(m.structural_weight(), 0.95);
        m.set_structural_weight(-1.0);
        assert_eq!(m.structural_weight(), 0.05);
    }

    #[test]
    fn insertion_draws_the_reviewed_fallocate_modes() {
        let table = SysTable::load("syscalls.txt").expect("table");
        let kb = OpKb::load("operators.txt").expect("knowledge base");
        let mut m = SysMutator::new(table, 96, None, kb);
        let t = m
            .table
            .tmpls
            .iter()
            .find(|t| t.name == "fallocate")
            .unwrap()
            .clone();
        let mut rng = StdRng::seed_from_u64(11);
        let mut reviewed = std::collections::HashSet::new();
        let mut generic = 0;
        for _ in 0..2000 {
            let mut p = Prog::default();
            let sc = m.build_call(&mut rng, &t, &mut p, 0);
            let a = &sc.args[1];
            assert_eq!(a.is_variable, 0, "the mode is always a literal");
            let v = a.payload as i64;
            if [0i64, 2, 3, 4].contains(&v) {
                reviewed.insert(v);
            } else {
                generic += 1;
            }
        }
        assert_eq!(reviewed, [0i64, 2, 3, 4].iter().copied().collect());
        assert!(generic > 0, "the gate must still be drawn sometimes");
    }

    #[test]
    fn the_entry_call_is_first_builds_its_strings_and_stays_first() {
        let table = SysTable::load("syscalls.txt").expect("table");
        let kb = OpKb::load("operators.txt").expect("knowledge base");
        let mut m = SysMutator::new(table, 96, None, kb);
        assert_eq!(m.table.entry, Some(165), "mount is the entry call");

        // Building the entry call yields its three fixed strings as
        // variables, in the template's order, and a flags word inside the gate.
        let t = m.table.get(165).cloned().expect("mount template");
        assert_eq!(t.kinds.len(), 5);
        let mut rng = StdRng::seed_from_u64(7);
        let mut seen_types = std::collections::HashSet::new();
        for _ in 0..200 {
            let mut p = Prog::default();
            let sc = m.build_call(&mut rng, &t, &mut p, 0);
            let strs: Vec<String> = sc.args[..3]
                .iter()
                .map(|a| {
                    assert_eq!(a.is_variable, 1, "source, target and type are variables");
                    let vi = a.payload as usize;
                    let v = &p.variables[vi];
                    assert_eq!(v.vtype, 0x02, "the guest passes a STRING as a pointer");
                    String::from_utf8_lossy(&v.value[..v.size as usize - 1]).into_owned()
                })
                .collect();
            assert_eq!(strs[0], "/dev/vda");
            assert_eq!(strs[1], "/mnt");
            seen_types.insert(strs[2].clone());
            assert_eq!(sc.args[3].is_variable, 0, "flags is a literal");
            assert_eq!(sc.args[3].payload as u64 & !0x9ff, 0, "flags inside the gate");
        }
        assert_eq!(seen_types, ["ext2"].iter().map(|s| s.to_string()).collect());

        // Whatever the mutation, index 0 is still the entry call.
        let mut p = Prog::default();
        let entry = m.build_call(&mut rng, &t, &mut p, 0);
        p.syscalls.push(entry);
        for _ in 0..400 {
            let _ = m.mutate_once(&mut rng, &mut p);
            assert_eq!(p.syscalls[0].nr, 165, "the mount must stay first");
            assert!(p.syscalls.len() >= 1);
        }
    }
}

#[cfg(test)]
mod fd_timing_tests {
    use super::*;
    use crate::syscalls::SysTable;

    /// The table the tests load: openat/lseek/close cover the fd lifecycle.
    fn table() -> SysTable {
        SysTable::load("syscalls.txt").expect("committed table loads")
    }

    /// openat(dirfd=-100, path, flags=0) -> v0 ; close(v0)
    fn open_then_close() -> Prog {
        let mut p = Prog::default();
        let mut open = Sc::new(257, vec![
            Arg::lit(-100), // AT_FDCWD
            Arg::var(0),                    // a path variable the caller adds
            Arg::lit(0),                    // O_RDONLY
            Arg::lit(0),
        ]);
        open.ret_index = 0;
        p.syscalls.push(open);
        p.syscalls.push(Sc::new(3, vec![Arg::var(0)]));
        p.variables.push(crate::prog::Var {
            name: "p0".into(),
            vtype: 2,
            size: 8,
            value: b"d1/a_rw\0".to_vec(),
        });
        p
    }

    /// A call inserted *between* the open and the close sees the fd as live;
    /// one inserted *after* the close does not. The whole-program table used
    /// to answer "live" for both, so an inserted call after the close carried
    /// a descriptor the guest had already closed -- an EBADF the generator
    /// manufactured, indistinguishable from one it meant to produce.
    #[test]
    fn an_inserted_call_sees_only_the_descriptors_live_at_its_position() {
        let t = table();
        let p = open_then_close();
        let tmpl = t.get(72).expect("flock is in the table").clone(); // flock(fd, op)

        let mid = build_sc(&t, &p, 1); // inserted at index 1: after open, before close
        let fd_mid = mid.args[0].clone();
        assert!(
            matches!(&fd_mid, crate::prog::Arg { is_variable: 1, .. }),
            "between open and close the descriptor is live: {:?}",
            fd_mid
        );
        if let crate::prog::Arg { is_variable: 1, payload, .. } = &fd_mid {
            assert_eq!(*payload, 0, "and it is the fd openat returned");
        }

        let after = build_sc(&t, &p, 2); // inserted after the close
        if let crate::prog::Arg { is_variable: 1, payload, .. } = &after.args[0] {
            assert_ne!(*payload, 0, "after the close that fd is gone");
        }
    }

    fn build_sc(t: &SysTable, p: &Prog, at: usize) -> Sc {
        let mut m = SysMutator::new(t.clone(), 8, None, OpKb::default());
        let tmpl = t.get(72).unwrap().clone();
        use rand::SeedableRng;
        let mut rng = rand::rngs::StdRng::seed_from_u64(1);
        let mut prog = p.clone();
        m.build_call(&mut rng, &tmpl, &mut prog, at)
    }
}

#[cfg(test)]
mod stress_chain_tests {
    use super::*;
    use crate::prog::Var;
    use rand::SeedableRng;

    fn str_var(name: &str, s: &str) -> Var {
        let mut value = s.as_bytes().to_vec();
        value.push(0);
        Var {
            name: name.into(),
            vtype: 2,
            size: value.len() as u32,
            value,
        }
    }

    fn buf_var(name: &str, size: u32) -> Var {
        Var {
            name: name.into(),
            vtype: 1,
            size,
            value: Vec::new(),
        }
    }

    #[test]
    fn crash_hunt_stress_chains_keep_entry_and_wire_valid_vars() {
        let table = SysTable::load("syscalls.txt").expect("committed table loads");
        let mut m = SysMutator::new(table, 48, None, OpKb::default())
            .with_path_prefix("/mnt")
            .with_crash_hunt(true);
        let mut rng = rand::rngs::StdRng::seed_from_u64(1337);

        let mut base = Prog::default();
        base.variables = vec![
            buf_var("v0", 4096),
            buf_var("v1", 4096),
            str_var("v2", "/dev/vda"),
            str_var("v3", "/mnt"),
            str_var("v4", "ext2"),
        ];
        base.syscalls = vec![Sc::new(
            165, // mount
            vec![
                Arg::var(2),
                Arg::var(3),
                Arg::var(4),
                Arg::lit(0),
                Arg::lit(0),
            ],
        )];

        let mut saw_large_offset = false;
        for _ in 0..40 {
            let mut p = base.clone();
            let res = m.insert_stress_chain(&mut rng, &mut p);
            assert_eq!(res, MutationResult::Mutated);
            assert_eq!(p.syscalls[0].nr, 165, "entry mount must stay at index 0");
            assert!(p.syscalls.len() <= 48, "must respect max_ops");
            assert!(p.syscalls.len() >= 3, "stress chain must insert multiple ops");
            for sc in &p.syscalls {
                for a in &sc.args {
                    if a.is_variable == 1 {
                        assert!(
                            (a.payload as usize) < p.variables.len(),
                            "variable reference {} out of bounds ({})",
                            a.payload,
                            p.variables.len()
                        );
                    } else if (a.payload as i64) >= 49152 {
                        saw_large_offset = true;
                    }
                }
            }
            base = p;
            if base.syscalls.len() > 28 {
                base.syscalls.truncate(1);
            }
        }
        assert!(
            saw_large_offset,
            "stress chains must emit indirect-block / large-offset boundaries"
        );
    }
}
