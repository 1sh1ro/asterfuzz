//! The syscall table, loaded from the file `_dumpsys.py` writes out of
//! `syscalls.py`.
//!
//! The mutator needs this to *insert* a call rather than emit noise: picking a
//! syscall at random and filling every argument with a random integer produces
//! a call that dies in argument validation, which never reaches a filesystem
//! and therefore never finds anything. Knowing which argument is a fixed
//! constant and which is a flag bitmask is what makes an inserted call worth
//! executing.

/// What an argument position accepts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArgKind {
    /// A fixed constant, e.g. the `AT_FDCWD` in front of every `*at` call.
    Const,
    /// A bitmask drawn from a named table.
    Flags,
    /// A path or string reference.
    Path,
    /// One of a fixed set of strings the template names, e.g. a filesystem
    /// type. Not a path: nothing in the image pool is ever `ext2`.
    Str,
    /// A free integer literal.
    Int,
    /// A buffer or timespec reference.
    Buf,
    /// A live descriptor opened on a non-directory.
    FdFile,
    /// A live descriptor opened on a directory.
    FdDir,
    /// Any live descriptor.
    FdAny,
    /// `AT_FDCWD`, or occasionally a live directory descriptor.
    ///
    /// A separate kind from `Const` because the two are not interchangeable: a
    /// relative path resolved against a real directory descriptor reaches
    /// dentry lookup on a *different* parent than AT_FDCWD does, and that is
    /// the only way to reach a subtree by a name that is not spelled out in
    /// full.
    DirFd,
}

impl ArgKind {
    /// Whether this position wants a descriptor rather than a value.
    pub fn is_fd(self) -> bool {
        matches!(
            self,
            ArgKind::FdFile | ArgKind::FdDir | ArgKind::FdAny | ArgKind::DirFd
        )
    }
}

#[derive(Clone, Debug)]
pub struct SysTmpl {
    pub nr: i32,
    pub name: &'static str,
    pub kinds: Vec<ArgKind>,
    /// Values for the `Const` positions, in order.
    pub consts: Vec<i64>,
    /// Candidate strings for each `Str` position, in order.
    pub strs: Vec<Vec<String>>,
    /// Whether this call is the one every program must start with.
    pub is_entry: bool,
    /// The OR of every legal bit, for each `Flags` position, in order.
    pub gates: Vec<u64>,
    /// One `Excl` per `Flags` position, in order.
    ///
    /// Not every flag table is a set of independent switches, and a subset
    /// draw over one that is not produces words the kernel rejects before it
    /// does any work. This is the one piece of per-table knowledge the wire
    /// format has to carry, because only the generator knows the difference.
    pub excl: Vec<Excl>,
}

/// How a flag table's bits may be combined.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Excl {
    /// Any subset. The usual case.
    Any,
    /// At most one of the low three bits; the rest are independent.
    ///
    /// `O_ACCMODE` is the only one of these: `O_WRONLY | O_RDWR` is not two
    /// open modes, it is an invalid word.
    Low3,
    /// The whole table is one-of-N.
    ///
    /// A `whence` of `SEEK_SET | SEEK_END` is not two whences.
    One,
    /// An enum: draw one of these complete values verbatim.
    ///
    /// A bit gate cannot express this class. `F_SETLK` is 6, and the OR of
    /// the fcntl command table is 7, so one-bit draws would never produce it.
    Values(Vec<u64>),
}

#[derive(Clone, Debug, Default)]
pub struct SysTable {
    pub tmpls: Vec<SysTmpl>,
    /// The call every program starts with, when the table names one.
    ///
    /// `mount`: the program mounts the image itself, so the call has to be
    /// first and has to stay first -- nothing after it can reach the
    /// filesystem if it is moved or dropped.
    pub entry: Option<i32>,
}

impl SysTable {
    pub fn load(path: &str) -> Result<Self, String> {
        let raw = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
        let mut tmpls = Vec::new();
        for (ln, line) in raw.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            let f: Vec<&str> = line.split('\t').collect();
            if f.len() < 3 {
                return Err(format!("{path}:{}: expected 5 columns, got {}", ln + 1, f.len()));
            }
            let kinds = f[2]
                .bytes()
                .map(|c| match c {
                    b'c' => ArgKind::Const,
                    b't' => ArgKind::Flags,
                    b'p' => ArgKind::Path,
                    b's' => ArgKind::Str,
                    b'b' => ArgKind::Buf,
                    b'f' => ArgKind::FdFile,
                    b'd' => ArgKind::FdDir,
                    b'a' => ArgKind::FdAny,
                    b'D' => ArgKind::DirFd,
                    _ => ArgKind::Int,
                })
                .collect();
            let consts = split_i64(f.get(3).copied().unwrap_or(""));
            let (gates, exact) = split_gates(f.get(4).copied().unwrap_or(""));
            let excl: Vec<Excl> = f
                .get(5)
                .copied()
                .unwrap_or("")
                .split(',')
                .filter(|x| !x.is_empty())
                .enumerate()
                .map(|(i, x)| match x {
                    "E" => Excl::One,
                    "L" => Excl::Low3,
                    "V" => Excl::Values(exact.get(i).cloned().unwrap_or_default()),
                    _ => Excl::Any,
                })
                .collect();
            // Column 7: the candidates for each `Str` position, one
            // `;`-separated group per position, `|` between candidates.
            let strs: Vec<Vec<String>> = f
                .get(6)
                .copied()
                .unwrap_or("")
                .split(';')
                .filter(|g| !g.is_empty())
                .map(|g| g.split('|').map(str::to_owned).collect())
                .collect();
            let is_entry = f.get(7).copied() == Some("entry");
            tmpls.push(SysTmpl {
                nr: f[0].parse().map_err(|_| format!("{path}:{}: bad nr", ln + 1))?,
                name: Box::leak(f[1].to_string().into_boxed_str()),
                kinds,
                consts,
                gates,
                excl,
                strs,
                is_entry,
            });
        }
        let entry = tmpls.iter().find(|t| t.is_entry).map(|t| t.nr);
        Ok(SysTable { tmpls, entry })
    }

    pub fn get(&self, nr: i32) -> Option<&SysTmpl> {
        self.tmpls.iter().find(|t| t.nr == nr)
    }

    /// Syscalls that take at least one path, i.e. the ones that can actually
    /// touch the filesystem. Inserting `sync` or `close` adds a syscall
    /// without adding a filesystem edge, so they are weighted out of the
    /// insert pool rather than excluded: a few of them are still worth having
    /// as separators.
    pub fn path_touching(&self) -> Vec<usize> {
        self.tmpls
            .iter()
            .enumerate()
            .filter(|(_, t)| t.kinds.contains(&ArgKind::Path))
            .map(|(i, _)| i)
            .collect()
    }
}

fn split_i64(s: &str) -> Vec<i64> {
    s.split(',').filter(|x| !x.is_empty()).map(|x| x.parse().unwrap_or(0)).collect()
}

/// Split the gate column into, per flag position, the OR of the table's
/// values and -- for an enum position -- the exact values themselves.
///
/// A position reads `TABLE:hex` for flag tables or `TABLE:v1|v2|...` for
/// enums. The OR is kept in both cases so a caller that only wants a mask
/// still has one.
fn split_gates(s: &str) -> (Vec<u64>, Vec<Vec<u64>>) {
    let mut ors = Vec::new();
    let mut exact = Vec::new();
    for tok in s.split(',').filter(|x| !x.is_empty()) {
        let payload = tok.rsplit(':').next().unwrap_or("0");
        if payload.contains('|') {
            let vals: Vec<u64> = payload
                .split('|')
                .map(|x| u64::from_str_radix(x, 16).unwrap_or(0))
                .collect();
            let mut o = 0u64;
            for v in &vals {
                o |= *v;
            }
            ors.push(o);
            exact.push(vals);
        } else {
            ors.push(u64::from_str_radix(payload, 16).unwrap_or(0));
            exact.push(Vec::new());
        }
    }
    (ors, exact)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_gates_reads_masks_and_enums() {
        let (ors, exact) = split_gates("WHENCE:0|1|2|3|4,AT_FLAGS:1f00");
        assert_eq!(ors, vec![7, 0x1f00]);
        assert_eq!(exact[0], vec![0, 1, 2, 3, 4]);
        assert!(exact[1].is_empty());
    }

    #[test]
    fn the_committed_table_keeps_enum_values() {
        let t = SysTable::load("syscalls.txt").expect("committed table loads");
        assert!(t.tmpls.len() > 60, "{} templates", t.tmpls.len());
        let lseek = t.tmpls.iter().find(|x| x.name == "lseek").unwrap();
        assert_eq!(lseek.excl[0], Excl::Values(vec![0, 1, 2, 3, 4]));
        // F_SETLK is 6; an OR-of-bits gate over 1..7 would never produce it.
        let fcntl = t.tmpls.iter().find(|x| x.name == "fcntl").unwrap();
        match &fcntl.excl[0] {
            Excl::Values(v) => assert!(v.contains(&6), "{v:?}"),
            other => panic!("fcntl cmd is {other:?}"),
        }
    }

    #[test]
    fn an_enum_draw_stays_inside_its_list() {
        use rand::{rngs::StdRng, SeedableRng};
        let mut rng = StdRng::seed_from_u64(3);
        let excl = Excl::Values(vec![5, 6, 7]);
        let mut seen = std::collections::HashSet::new();
        for _ in 0..200 {
            seen.insert(crate::mutator::pick_flags(&mut rng, 7, &excl));
        }
        assert!(seen.iter().all(|v| [5, 6, 7].contains(v)), "{seen:?}");
        assert_eq!(seen.len(), 3, "{seen:?}");
    }
}
