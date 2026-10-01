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

use std::borrow::Cow;

use libafl::mutators::{MutationResult, Mutator};
use libafl_bolts::Named;
use rand::Rng;

use crate::input::SysInput;
use crate::prog::{Arg, Sc};
use crate::syscalls::{ArgKind, SysTable};

pub struct SysMutator {
    table: SysTable,
    inserts: Vec<usize>,
    /// Structural mutations are the rarer, higher-leverage ones; weighting
    /// them at ~50% means an argument tweak and a sequence edit get comparable
    /// numbers of attempts, which matches how often each is what changes the
    /// kernel's answer.
    p_structural: f64,
    max_ops: usize,
    pub name: Cow<'static, str>,
}

impl SysMutator {
    pub fn new(table: SysTable, max_ops: usize) -> Self {
        let inserts = table.path_touching();
        SysMutator {
            table,
            inserts,
            p_structural: 0.5,
            max_ops,
            name: Cow::from("sysmut"),
        }
    }

    /// Structural class: insert, delete, split, duplicate, move.
    fn structural(&mut self, rng: &mut impl Rng, p: &mut Prog) -> MutationResult {
        if p.syscalls.is_empty() {
            return self.insert_call(rng, p);
        }
        match rng.random_range(0..100u32) {
            0..=34 => self.insert_call(rng, p),   // add
            35..=54 => self.delete_call(rng, p),  // delete
            55..=74 => self.split_call(rng, p),    // slice
            75..=89 => self.duplicate_call(rng, p),
            _ => self.move_call(rng, p),
        }
    }

    fn insert_call(&mut self, rng: &mut impl Rng, p: &mut Prog) -> MutationResult {
        if p.syscalls.len() >= self.max_ops || self.inserts.is_empty() {
            return MutationResult::Skipped;
        }
        let ti = self.inserts[rng.random_range(0..self.inserts.len())];
        let t = self.table.tmpls[ti].clone();
        let at = rng.random_range(0..=p.syscalls.len());
        let sc = self.build_call(rng, &t, p);
        p.syscalls.insert(at, sc);
        MutationResult::Mutated
    }

    /// A call whose arguments respect the template's fixed positions.
    ///
    /// `Const` positions keep their value (AT_FDCWD is not a free choice), and
    /// `Flags` positions get a random legal subset -- including the empty set,
    /// because "no flag" is the most common correct answer for most of them.
    fn build_call(&self, rng: &mut impl Rng, t: &crate::syscalls::SysTmpl, p: &Prog) -> Sc {
        let mut args = Vec::with_capacity(t.kinds.len());
        let mut ci = 0usize;
        let mut gi = 0usize;
        for k in &t.kinds {
            match k {
                ArgKind::Const => {
                    args.push(Arg::lit(*t.consts.get(ci).unwrap_or(&-100)));
                    ci += 1;
                }
                ArgKind::Flags => {
                    let gate = t.gates.get(gi).copied().unwrap_or(0);
                    gi += 1;
                    args.push(Arg::lit(pick_flags(rng, gate)));
                }
                ArgKind::Int => {
                    let v = pick_int(rng);
                    args.push(Arg::lit(v));
                }
                ArgKind::Path | ArgKind::Buf => {
                    args.push(pick_ref(rng, p));
                }
            }
        }
        Sc::new(t.nr, args)
    }

    fn delete_call(&mut self, rng: &mut impl Rng, p: &mut Prog) -> MutationResult {
        let i = rng.random_range(0..p.syscalls.len());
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
        if p.syscalls.len() >= self.max_ops || p.syscalls.is_empty() {
            return MutationResult::Skipped;
        }
        let i = rng.random_range(0..p.syscalls.len());
        let orig = p.syscalls[i].clone();
        // Does the original actually produce a descriptor? Only then is there
        // anything for the second half to consume.
        let ret_var = if orig.ret_index >= 0 {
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
                    self.fd_follow(rng, p, v, ti)
                }
            }
            None => self
                .inserts
                .get(rng.random_range(0..self.inserts.len().max(1)))
                .map(|i| self.table.tmpls[*i].clone())
                .map(|t| self.build_call(rng, &t, p)),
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
    const FD_CONSUMERS: &[&str] = &[
        "write", "read", "readv", "writev", "sendfile", "ftruncate",
        "fchmod", "fchown", "fsetxattr", "fgetxattr", "flistxattr",
        "fremovexattr", "fdatasync", "fsync", "fallocate", "getdents64",
        "flock", "close",
    ];

    fn fd_follow_pool(&self) -> Vec<usize> {
        self.table
            .tmpls
            .iter()
            .enumerate()
            .filter(|(_, t)| Self::FD_CONSUMERS.contains(&t.name))
            .map(|(i, _)| i)
            .collect()
    }

    fn fd_follow(&self, rng: &mut impl Rng, p: &Prog, fd_var: usize,
                 ti: usize) -> Option<Sc> {
        let t = self.table.tmpls[ti].clone();
        let mut sc = self.build_call(rng, &t, p);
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
        if p.syscalls.len() >= self.max_ops || p.syscalls.is_empty() {
            return MutationResult::Skipped;
        }
        let i = rng.random_range(0..p.syscalls.len());
        let c = p.syscalls[i].clone();
        p.syscalls.insert(i + 1, c);
        MutationResult::Mutated
    }

    fn move_call(&mut self, rng: &mut impl Rng, p: &mut Prog) -> MutationResult {
        if p.syscalls.len() < 2 {
            return MutationResult::Skipped;
        }
        let i = rng.random_range(0..p.syscalls.len());
        let j = rng.random_range(0..p.syscalls.len());
        let sc = p.syscalls.remove(i);
        p.syscalls.insert(j, sc);
        MutationResult::Mutated
    }

    /// Argument class: retarget a value, or repoint it at another variable.
    fn argument(&mut self, rng: &mut impl Rng, p: &mut Prog) -> MutationResult {
        if p.syscalls.is_empty() {
            return MutationResult::Skipped;
        }
        let si = rng.random_range(0..p.syscalls.len());
        let sc = &mut p.syscalls[si];
        if sc.args.is_empty() {
            return MutationResult::Skipped;
        }
        let ai = rng.random_range(0..sc.args.len());

        // A position the template pins must stay pinned: flipping AT_FDCWD to
        // a random integer turns every *at call into EBADF, which again
        // reaches no filesystem code.
        let pinned = self
            .table
            .get(sc.nr)
            .map(|t| t.kinds.get(ai) == Some(&ArgKind::Const))
            .unwrap_or(false);
        match rng.random_range(0..100u32) {
            // Point the argument at a different variable -- this is how a call
            // that was reading a constant starts reading a descriptor, and
            // descriptor-relative operations are where most of the kernel's
            // filesystem code lives.
            0..=34 if !p.variables.is_empty() => {
                sc.args[ai] = Arg::var(rng.random_range(0..p.variables.len()) as u32);
                MutationResult::Mutated
            }
            // Change where the return value lands, which is what makes a later
            // call able to consume it.
            35..=44 => {
                if p.variables.is_empty() {
                    return MutationResult::Skipped;
                }
                sc.ret_index = rng.random_range(0..p.variables.len()) as i64;
                MutationResult::Mutated
            }
            _ => {
                if pinned {
                    return MutationResult::Skipped;
                }
                sc.args[ai] = Arg::lit(pick_int(rng));
                MutationResult::Mutated
            }
        }
    }

    pub fn mutate_once(&mut self, rng: &mut impl Rng, p: &mut Prog) -> MutationResult {
        if rng.random::<f64>() < self.p_structural {
            self.structural(rng, p)
        } else {
            self.argument(rng, p)
        }
    }
}

impl Named for SysMutator {
    fn name(&self) -> &Cow<'static, str> {
        &self.name
    }
}

impl<S> Mutator<SysInput, S> for SysMutator {
    fn mutate(&mut self, _state: &mut S, input: &mut SysInput) -> Result<MutationResult, libafl::Error> {
        Ok(self.mutate_once(&mut rand::rng(), &mut input.prog))
    }
}

fn pick_flags(rng: &mut impl Rng, gate: u64) -> i64 {
    if gate == 0 {
        return 0;
    }
    // Walk the gate bit by bit and keep each with probability 1/2. Keeping the
    // empty set in the distribution matters: for most of these tables "no flag"
    // is the answer that reaches the most code.
    let mut v: u64 = 0;
    let mut b = gate;
    while b != 0 {
        let low = b & b.wrapping_neg();
        if rng.random_bool(0.5) {
            v |= low;
        }
        b &= b - 1;
    }
    v as i64
}

/// Literals worth trying. Random integers alone almost always land on
/// nonsense; these are the values that actually change which branch the kernel
/// takes (empty, 1, -1, the boundary sizes, and the directory modes).
fn pick_int(rng: &mut impl Rng) -> i64 {
    const INTERESTING: [i64; 16] = [
        0, 1, -1, 2, -2, 4095, 4096, 4097, 511, 512, 513, 255, 256, 0o777, 0o644, 0o700,
    ];
    if rng.random_bool(0.6) {
        INTERESTING[rng.random_range(0..INTERESTING.len())]
    } else {
        rng.random_range(-8i64..8)
    }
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

use crate::prog::Prog;
