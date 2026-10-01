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
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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
}

#[derive(Clone, Debug, Default)]
pub struct SysTable {
    pub tmpls: Vec<SysTmpl>,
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
                    b'b' => ArgKind::Buf,
                    b'f' => ArgKind::FdFile,
                    b'd' => ArgKind::FdDir,
                    b'a' => ArgKind::FdAny,
                    b'D' => ArgKind::DirFd,
                    _ => ArgKind::Int,
                })
                .collect();
            let consts = split_i64(f.get(3).copied().unwrap_or(""));
            let gates = split_gates(f.get(4).copied().unwrap_or(""));
            let excl: Vec<Excl> = f
                .get(5)
                .copied()
                .unwrap_or("")
                .split(',')
                .filter(|x| !x.is_empty())
                .map(|x| match x {
                    "E" => Excl::One,
                    "L" => Excl::Low3,
                    _ => Excl::Any,
                })
                .collect();
            tmpls.push(SysTmpl {
                nr: f[0].parse().map_err(|_| format!("{path}:{}: bad nr", ln + 1))?,
                name: Box::leak(f[1].to_string().into_boxed_str()),
                kinds,
                consts,
                gates,
                excl,
            });
        }
        Ok(SysTable { tmpls })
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

fn split_gates(s: &str) -> Vec<u64> {
    s.split(',')
        .filter(|x| !x.is_empty())
        .map(|x| u64::from_str_radix(x.rsplit(':').next().unwrap_or("0"), 16).unwrap_or(0))
        .collect()
}
