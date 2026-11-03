//! The argument-value knowledge base, generated from `ci/operators.json` by
//! `tools/dumpsys.py operators`.
//!
//! An entry claims that a specific value at a specific (syscall, argument)
//! reaches code worth exercising: `fallocate(fd, PUNCH_HOLE|KEEP_SIZE, ...)`
//! survives every check in the syscall layer and then reaches ext2's own arm,
//! which a random 64-bit draw essentially never does.
//!
//! The draw mixes the file's entries against the generic choice with the
//! generic side carrying weight 1.0, which is the same rule
//! `oracle/operators.py` applies for the Python driver. `None` means the file
//! has no opinion, and the caller keeps its old behaviour -- the file must be
//! able to grow without changing a run that does not use it.

use std::collections::HashMap;

use rand::Rng;

#[derive(Clone, Debug, Default)]
struct Entry {
    values: Vec<(i64, u32)>,
    total: u32,
}

#[derive(Clone, Debug, Default)]
pub struct OpKb {
    by_syscall: HashMap<String, HashMap<usize, Entry>>,
    entries: usize,
}

impl OpKb {
    pub fn load(path: &str) -> Result<Self, String> {
        let raw = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
        let mut kb = OpKb::default();
        for (ln, line) in raw.lines().enumerate() {
            if line.trim().is_empty() || line.starts_with('#') {
                continue;
            }
            let f: Vec<&str> = line.split('\t').collect();
            if f.len() < 4 {
                return Err(format!(
                    "{path}:{}: expected at least 4 columns, got {}",
                    ln + 1,
                    f.len()
                ));
            }
            let arg: usize = f[1]
                .parse()
                .map_err(|_| format!("{path}:{}: bad argument index", ln + 1))?;
            let value: i64 = f[2]
                .parse()
                .map_err(|_| format!("{path}:{}: bad value", ln + 1))?;
            let weight: u32 = f[3].parse().unwrap_or(1);
            let e = kb
                .by_syscall
                .entry(f[0].to_string())
                .or_default()
                .entry(arg)
                .or_insert_with(Entry::default);
            e.values.push((value, weight));
            e.total += weight;
            kb.entries += 1;
        }
        Ok(kb)
    }

    pub fn len(&self) -> usize {
        self.entries
    }

    pub fn is_empty(&self) -> bool {
        self.entries == 0
    }

    pub fn knows(&self, syscall: &str, arg: usize) -> bool {
        self.by_syscall
            .get(syscall)
            .map_or(false, |m| m.contains_key(&arg))
    }

    /// One value, or `None` when the file has no opinion about this pair.
    ///
    /// The generic side has weight 1.0 rather than its own list: the caller's
    /// positional draw is what "generic" means here, and it already differs by
    /// argument kind.
    pub fn pick(&self, rng: &mut impl Rng, syscall: &str, arg: usize) -> Option<i64> {
        let e = self.by_syscall.get(syscall)?.get(&arg)?;
        let draw = rng.random::<f64>() * (e.total as f64 + 1.0);
        if draw >= e.total as f64 {
            return None;
        }
        let mut acc = 0.0;
        for (value, weight) in &e.values {
            acc += *weight as f64;
            if draw < acc {
                return Some(*value);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{rngs::StdRng, SeedableRng};

    #[test]
    fn the_committed_base_loads() {
        let kb = OpKb::load("operators.txt").expect("operators.txt loads");
        assert_eq!(kb.len(), 6);
        assert!(kb.knows("fallocate", 1));
        assert!(!kb.knows("openat", 2));
    }

    #[test]
    fn draws_come_from_the_file_and_only_from_it() {
        let kb = OpKb::load("operators.txt").unwrap();
        let mut rng = StdRng::seed_from_u64(9);
        let mut seen = std::collections::HashSet::new();
        for _ in 0..2000 {
            if let Some(v) = kb.pick(&mut rng, "fallocate", 1) {
                seen.insert(v);
            }
        }
        // arg 1's entries are 0, 2, 3, 4; weight 6/3/6/4 against generic 1.0,
        // so 2000 draws must reach all four and nothing else.
        assert_eq!(seen, [0i64, 2, 3, 4].iter().copied().collect());
    }
}
