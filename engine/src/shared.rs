//! The corpus the workers share.
//!
//! A fuzzer with several workers is only better than one worker if the
//! workers learn from each other: a mutation one worker found interesting
//! has to reach the others, or each worker explores the same neighbourhood
//! on its own and the run is just N fuzzers pretending to be one.
//!
//! The exchange is through the filesystem rather than through memory, which
//! is what makes it work across processes: a worker writes the inputs it
//! kept into a shared directory, and every worker reads that directory and
//! picks up what it has not seen. The filesystem is the only thing the
//! workers already share, and it needs no server, no lock and no protocol.
//!
//! The unit is the `.prog` file, because that is what a round actually
//! runs: the same bytes the fuzzer produced, replayable by any worker
//! against any fixture.
//!
//! What is *not* shared is the coverage map. Each worker keeps its own
//! `seen_features`, so a feature another worker already has is still novel
//! to this one, and it keeps the input. That is the conservative choice:
//! it can only keep more, never fewer, and the global corpus grows faster
//! than it would with a shared map. The cost is a corpus with some
//! duplicates, which the "already seen" check on the way in removes.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use libafl::inputs::Input;

use crate::input::SysInput;

/// How long a claim on an input is honoured before another worker may take
/// it.
///
/// A worker claims an input by renaming it, so two workers never mutate the
/// same program. The claim has to expire, or a worker that dies mid-round
/// would take its claim with it and the input would never be run again.
/// The lease is long enough that a claim outlives any ordinary round --
/// a round is a second or two -- and short enough that a crashed worker's
/// inputs come back within one lease period.
pub const CLAIM_LEASE: Duration = Duration::from_secs(120);

pub struct SharedCorpus {
    /// The directory the workers exchange inputs through.
    dir: PathBuf,
    /// The inputs this worker has already taken off the shared directory.
    taken: HashSet<u64>,
    /// The inputs this worker has put into the shared directory.
    published: HashSet<u64>,
    /// How many inputs this worker has published.
    published_count: u64,
    /// How many inputs this worker has taken from the shared directory.
    taken_count: u64,
    /// Whether this worker publishes at all.
    publish: bool,
    /// This worker's tag, which makes its claim names unique.
    tag: String,
}

impl SharedCorpus {
    /// Open (or create) the shared directory.
    ///
    /// `tag` names this worker among the claim files; it only has to be
    /// unique per concurrently running worker, and the scheduler's worker
    /// id plus the process id is enough.
    pub fn open(dir: &Path, publish: bool, tag: &str) -> std::io::Result<Self> {
        std::fs::create_dir_all(dir)?;
        Ok(SharedCorpus {
            dir: dir.to_path_buf(),
            taken: HashSet::new(),
            published: HashSet::new(),
            published_count: 0,
            taken_count: 0,
            publish,
            tag: tag.to_string(),
        })
    }

    /// The directory, for the log line.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Whether this worker publishes into the shared directory.
    pub fn publishes(&self) -> bool {
        self.publish
    }

    /// Put an input into the shared directory.
    ///
    /// The file is named after the input's key, so two workers publishing
    /// the same input write the same name and there is only one copy. The
    /// write goes to a temporary name first and is renamed into place, so a
    /// reader never sees a half-written program.
    pub fn publish(&mut self, input: &SysInput) -> bool {
        if !self.publish {
            return false;
        }
        let key = input.key();
        if !self.published.insert(key) {
            return false;
        }
        let name = format!("{key:016x}.prog");
        let tmp = self.dir.join(format!(".{name}.tmp{}", self.tag));
        let final_path = self.dir.join(&name);
        // Another worker may already have published this input. Overwriting
        // the file would reset its modification time and re-queue an input
        // that somebody has already taken, so the existing file is left
        // alone. The bytes would be identical anyway: the file is named
        // after the content.
        if final_path.exists() {
            return false;
        }
        if input.to_file(&tmp).is_err() {
            self.published.remove(&key);
            return false;
        }
        if std::fs::rename(&tmp, &final_path).is_err() {
            let _ = std::fs::remove_file(&tmp);
            self.published.remove(&key);
            return false;
        }
        self.published_count += 1;
        true
    }

    /// Take one input from the shared directory that this worker has not
    /// seen yet.
    ///
    /// The scan is by directory modification time, so a worker takes the
    /// oldest unpublished input first and the queue is walked the way AFL
    /// walks it. The whole directory is listed rather than tracked
    /// incrementally: the directory is small (one file per kept input), and
    /// a listing that is slightly stale costs a duplicate rather than a
    /// lost input.
    pub fn take(&mut self) -> Option<SysInput> {
        self.reclaim_expired(SystemTime::now());
        let mut entries: Vec<(SystemTime, PathBuf)> = Vec::new();
        let rd = match std::fs::read_dir(&self.dir) {
            Ok(rd) => rd,
            Err(_) => return None,
        };
        for e in rd.flatten() {
            let path = e.path();
            if path.extension().and_then(|s| s.to_str()) != Some("prog") {
                continue;
            }
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            let Ok(key) = u64::from_str_radix(stem, 16) else {
                continue;
            };
            if self.taken.contains(&key) {
                continue;
            }
            let mtime = e
                .metadata()
                .and_then(|m| m.modified())
                .unwrap_or(SystemTime::UNIX_EPOCH);
            entries.push((mtime, path));
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        for (_, path) in entries {
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            let Ok(key) = u64::from_str_radix(stem, 16) else {
                continue;
            };
            // Claim the file before reading it. Two workers scanning at the
            // same time would otherwise both read the same program and both
            // mutate it, which is exactly the duplicated work the shared
            // corpus is supposed to avoid. Renaming the file to a name only
            // this worker uses is the claim: exactly one worker wins the
            // rename, the others see it fail and move on.
            let claim = self.dir.join(format!("{stem}.claim.{}", self.tag));
            if std::fs::rename(&path, &claim).is_err() {
                // Someone else claimed it first.
                continue;
            }
            let input = match SysInput::from_file(&claim) {
                Ok(i) => i,
                Err(_) => {
                    // A file that does not parse is not an input; drop it
                    // rather than retrying it on every scan.
                    self.taken.insert(key);
                    let _ = std::fs::remove_file(&claim);
                    continue;
                }
            };
            self.taken.insert(key);
            self.taken_count += 1;
            // The claimed file is kept: it is the only copy, and a worker
            // that dies must not take the input with it. The claim expires
            // and another worker picks it up.
            return Some(input);
        }
        None
    }

    /// Give back the claims whose lease has expired.
    ///
    /// A worker that died mid-round leaves its claim behind. Without this
    /// the input would never run again, which is the one failure mode a
    /// shared corpus cannot have: a crash must not lose what the campaign
    /// already found.
    fn reclaim_expired(&mut self, now: SystemTime) {
        let rd = match std::fs::read_dir(&self.dir) {
            Ok(rd) => rd,
            Err(_) => return,
        };
        for e in rd.flatten() {
            let path = e.path();
            let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if !name.contains(".claim.") {
                continue;
            }
            let age = e
                .metadata()
                .and_then(|m| m.modified())
                .ok()
                .and_then(|m| now.duration_since(m).ok())
                .unwrap_or_default();
            if age < CLAIM_LEASE {
                continue;
            }
            // Back to a plain `.prog` name, so any worker may claim it.
            let Some(stem) = name.split(".claim.").next() else {
                continue;
            };
            let back = self.dir.join(format!("{stem}.prog"));
            let _ = std::fs::rename(&path, &back);
        }
    }

    /// How many inputs this worker published and took.
    pub fn stats(&self) -> (u64, u64) {
        (self.published_count, self.taken_count)
    }
}

/// The coverage map the workers share.
///
/// The corpus is shared through the filesystem, but the *coverage map* was
/// not: each worker kept its own `seen_features`, so a feature another
/// worker had already reached was still novel to this one, and this worker
/// kept the input that reached it. Measured on the KVM host, that made
/// 82-87% of the discovered features known to more than one worker, and the
/// corpus grew to 43-47% more programs than the same run needed -- for
/// exactly the same feature set.
///
/// The map is a set of *shards*: one file per worker, each holding that
/// worker's own features. A shard is never rewritten by anybody else, so
/// two workers can never clobber each other's features -- the failure mode
/// of a single shared file, where the last rename wins and the other
/// worker's features are lost until it flushes again.
///
/// A worker reads the shards to learn what everybody else has, and writes
/// its own shard. The shards are re-read only when their modification time
/// has changed, so the cost is not a directory scan and a full parse per
/// round.
///
/// The alternative -- one map in memory, shared by a lock -- would need the
/// workers to be threads. They are processes because the guest is a
/// process, so the map has to live somewhere the processes can all reach.
pub struct SharedFeatures {
    /// The directory the shards live in.
    dir: PathBuf,
    /// This worker's shard: the file it writes.
    own_path: PathBuf,
    /// The features this worker has seen.
    mine: HashSet<u64>,
    /// The other workers' features, and the modification time each shard
    /// was read at. A shard whose time has not moved is not re-read.
    others: HashMap<PathBuf, (HashSet<u64>, SystemTime)>,
}

impl SharedFeatures {
    /// Open the shared map, creating the shard directory if it does not exist.
    pub fn open(dir: &Path, tag: &str) -> Self {
        let _ = std::fs::create_dir_all(dir);
        let own_path = dir.join(format!("features.{tag}"));
        let mine = read_features(&own_path);
        SharedFeatures {
            dir: dir.to_path_buf(),
            own_path,
            mine,
            others: HashMap::new(),
        }
    }

    /// Pre-load the features the run already had before it started.
    ///
    /// The baseline -- what the guest reaches on an empty program -- is
    /// known to every worker from the first second. Without seeding it, the
    /// first round of every worker would be told it discovered all of it,
    /// and the input that carried it would be kept once per worker.
    pub fn seed(&mut self, feats: &HashSet<u64>) {
        self.mine.extend(feats.iter().copied());
    }

    /// This worker's own features.
    pub fn mine(&self) -> &HashSet<u64> {
        &self.mine
    }

    /// The features every worker has seen, this one included.
    pub fn union(&mut self) -> HashSet<u64> {
        self.refresh();
        let mut u: HashSet<u64> = self.mine.clone();
        for (set, _) in self.others.values() {
            u.extend(set.iter().copied());
        }
        u
    }

    /// Add the features a round reached, and report how many were new to
    /// *everybody*.
    ///
    /// This is the map the proposal describes: a feature another worker
    /// already has is not novel to this one, so the input that reached it is
    /// not kept a second time.
    pub fn insert_all(&mut self, feats: &HashSet<u64>) -> usize {
        self.refresh();
        // The union of the other workers' features, built once. Asking each
        // feature whether it is in every shard in turn would be O(features
        // x shards) per round, and the round carries tens of thousands of
        // features.
        let others: HashSet<u64> = self
            .others
            .values()
            .flat_map(|(s, _)| s.iter().copied())
            .collect();
        let mut gained = 0;
        for f in feats {
            if !self.mine.contains(f) && !others.contains(f) {
                gained += 1;
            }
        }
        // The worker's own map absorbs everything it saw, whether or not the
        // feature was new: a feature is never novel twice to the same
        // worker.
        self.mine.extend(feats.iter().copied());
        gained
    }

    /// Write this worker's shard.
    ///
    /// The write goes to a temporary name and is then renamed into place,
    /// so a reader never sees a half-written shard.
    pub fn flush(&self) {
        let mut body = String::with_capacity(self.mine.len() * 17);
        for f in self.mine.iter() {
            body.push_str(&format!("{f:016x}\n"));
        }
        let tmp = self.own_path.with_extension(format!("tmp{}", std::process::id()));
        if std::fs::write(&tmp, body).is_err() {
            let _ = std::fs::remove_file(&tmp);
            return;
        }
        if std::fs::rename(&tmp, &self.own_path).is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
    }

    /// Re-read the shards that have changed.
    ///
    /// A shard is re-read only when its modification time moved, so the
    /// steady-state cost is a directory listing and a few stat calls.
    fn refresh(&mut self) {
        let Ok(rd) = std::fs::read_dir(&self.dir) else {
            return;
        };
        for e in rd.flatten() {
            let path = e.path();
            let name = e.file_name().to_string_lossy().to_string();
            if !name.starts_with("features.") || name.contains(".tmp") {
                continue;
            }
            if path == self.own_path {
                continue;
            }
            let mtime = e
                .metadata()
                .and_then(|m| m.modified())
                .unwrap_or(SystemTime::UNIX_EPOCH);
            if let Some((_, seen_at)) = self.others.get(&path) {
                if *seen_at >= mtime {
                    continue;
                }
            }
            let set = read_features(&path);
            self.others.insert(path, (set, mtime));
        }
    }
}

/// Read a feature shard. A missing or unreadable file is an empty set.
fn read_features(path: &Path) -> HashSet<u64> {
    let mut set = HashSet::new();
    let Ok(text) = std::fs::read_to_string(path) else {
        return set;
    };
    for line in text.lines() {
        if let Ok(v) = u64::from_str_radix(line.trim(), 16) {
            set.insert(v);
        }
    }
    set
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prog::{Arg, Prog, Sc, Var};

    fn tmpdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "asterafl-shared-{}-{}-{}",
            tag,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// A program with one syscall numbered `n`, so different inputs have
    /// different keys.
    fn prog_with(n: i32) -> SysInput {
        let p = Prog {
            variables: vec![Var {
                name: "p".into(),
                vtype: 1,
                size: 8,
                value: Vec::new(),
            }],
            syscalls: vec![Sc {
                nr: n,
                args: vec![Arg { is_variable: 1, payload: 0 }],
                ret_index: -1,
            }],
            file_objects: Vec::new(),
        };
        SysInput::new(p)
    }

    /// Count the input files, claimed or not.
    ///
    /// A claimed input is still the only copy of that input, so it counts.
    fn count_progs(dir: &Path) -> usize {
        std::fs::read_dir(dir)
            .unwrap()
            .flatten()
            .filter(|e| {
                let n = e.file_name().to_string_lossy().to_string();
                n.ends_with(".prog") || n.contains(".claim.")
            })
            .count()
    }

    /// A published input must come back out of the shared directory.
    ///
    /// This is the whole contract of the shared corpus: what one worker
    /// publishes, another worker can take.
    #[test]
    fn published_input_is_taken_by_another_worker() {
        let dir = tmpdir("basic");
        let mut pubr = SharedCorpus::open(&dir, true, "pub").unwrap();
        let mut taker = SharedCorpus::open(&dir, false, "taker").unwrap();
        let inp = prog_with(1);
        assert!(pubr.publish(&inp));
        let got = taker.take().expect("the published input must be takeable");
        assert_eq!(got.prog.syscalls.len(), inp.prog.syscalls.len());
        assert_eq!(got.prog.syscalls[0].nr, inp.prog.syscalls[0].nr);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The same input published twice is one file, not two.
    ///
    /// Two workers that independently find the same interesting mutation
    /// must not double the corpus.
    #[test]
    fn publishing_the_same_input_twice_makes_one_file() {
        let dir = tmpdir("dup");
        let mut a = SharedCorpus::open(&dir, true, "a").unwrap();
        let mut b = SharedCorpus::open(&dir, true, "b").unwrap();
        let inp = prog_with(2);
        assert!(a.publish(&inp));
        assert!(!b.publish(&inp), "the second publish must be a no-op");
        assert_eq!(count_progs(&dir), 1, "the same input must be one file");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A worker must not take the same input twice.
    ///
    /// Replaying an input the worker already has costs a round and teaches
    /// nothing.
    #[test]
    fn a_worker_does_not_take_the_same_input_twice() {
        let dir = tmpdir("once");
        let mut pubr = SharedCorpus::open(&dir, true, "pub").unwrap();
        let mut taker = SharedCorpus::open(&dir, false, "taker").unwrap();
        pubr.publish(&prog_with(3));
        assert!(taker.take().is_some());
        assert!(taker.take().is_none(), "the input must not be taken twice");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Two workers must not take the same input.
    ///
    /// This is the race the claim-by-rename exists to prevent: without it
    /// both workers read the same file and both mutate it, which is the
    /// duplicated work the shared corpus is supposed to remove.
    #[test]
    fn two_workers_do_not_take_the_same_input() {
        let dir = tmpdir("race");
        let mut pubr = SharedCorpus::open(&dir, true, "pub").unwrap();
        pubr.publish(&prog_with(4));
        let mut a = SharedCorpus::open(&dir, false, "a").unwrap();
        let mut b = SharedCorpus::open(&dir, false, "b").unwrap();
        let first = a.take();
        let second = b.take();
        assert!(
            !(first.is_some() && second.is_some()),
            "two workers took the same input"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A worker's claim must not take the input with it when the worker dies.
    ///
    /// The claim file is the only copy of the input. If a crashed worker's
    /// claim deleted the file, the campaign would lose what it found.
    #[test]
    fn a_claimed_input_survives_the_claiming_worker() {
        let dir = tmpdir("survive");
        let mut pubr = SharedCorpus::open(&dir, true, "pub").unwrap();
        pubr.publish(&prog_with(5));
        let mut dead = SharedCorpus::open(&dir, false, "dead").unwrap();
        assert!(dead.take().is_some());
        assert_eq!(count_progs(&dir), 1, "the claimed input must still exist");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A claim whose lease has expired must be handed back.
    ///
    /// A worker that died mid-round leaves its claim behind. Without the
    /// lease the input would never run again, which is the one failure a
    /// shared corpus cannot have.
    #[test]
    fn an_expired_claim_is_reclaimed() {
        let dir = tmpdir("lease");
        let mut pubr = SharedCorpus::open(&dir, true, "pub").unwrap();
        let inp = prog_with(6);
        pubr.publish(&inp);
        // Claim it as a worker that then dies.
        let mut dead = SharedCorpus::open(&dir, false, "dead").unwrap();
        assert!(dead.take().is_some());
        let claim = dir.join(format!("{:016x}.claim.dead", inp.key()));
        assert!(claim.exists(), "the claim file must be where it was renamed");

        // Age the claim past the lease and reclaim it.
        let future = SystemTime::now() + CLAIM_LEASE + std::time::Duration::from_secs(60);
        let mut survivor = SharedCorpus::open(&dir, false, "survivor").unwrap();
        survivor.reclaim_expired(future);
        assert!(
            !claim.exists(),
            "the expired claim must be handed back to the queue"
        );
        assert_eq!(count_progs(&dir), 1, "the input must be back in the queue");
        assert!(survivor.take().is_some(), "the input must be takeable again");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A fresh claim must not be reclaimed.
    ///
    /// The lease has to actually hold, or two workers mutate the same input
    /// and the claim is worthless.
    #[test]
    fn a_fresh_claim_is_not_reclaimed() {
        let dir = tmpdir("fresh");
        let mut pubr = SharedCorpus::open(&dir, true, "pub").unwrap();
        pubr.publish(&prog_with(7));
        let mut dead = SharedCorpus::open(&dir, false, "dead").unwrap();
        assert!(dead.take().is_some());
        let mut survivor = SharedCorpus::open(&dir, false, "survivor").unwrap();
        survivor.reclaim_expired(SystemTime::now());
        assert_eq!(count_progs(&dir), 1, "the fresh claim must stay claimed");
        assert!(survivor.take().is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A feature set for the shared-map tests.
    fn feats(v: &[u64]) -> HashSet<u64> {
        v.iter().copied().collect()
    }

    /// A feature another worker already has is not new to this one.
    ///
    /// This is the whole point of the shared map: the second worker to
    /// reach a feature must not be told it is novel, because the input that
    /// reached it has already been kept by the first worker.
    #[test]
    fn a_feature_another_worker_has_is_not_new() {
        let dir = tmpdir("sharedmap");
        let mut a = SharedFeatures::open(&dir, "a");
        let mut b = SharedFeatures::open(&dir, "b");

        assert_eq!(a.insert_all(&feats(&[1, 2, 3])), 3, "the first worker sees them as new");
        a.flush();

        // The second worker learns about them from the shard.
        assert_eq!(
            b.insert_all(&feats(&[1, 2, 3])),
            0,
            "a feature another worker has must not be novel here"
        );
        // A feature nobody has is still new.
        assert_eq!(b.insert_all(&feats(&[4])), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The per-worker map is not weakened by the shared one.
    ///
    /// A feature is never novel twice to the same worker, shared map or
    /// not: the second round that reaches it must not be credited again.
    #[test]
    fn a_feature_is_never_new_twice_to_the_same_worker() {
        let dir = tmpdir("sharedmap2");
        let mut a = SharedFeatures::open(&dir, "a");
        assert_eq!(a.insert_all(&feats(&[7, 8])), 2);
        assert_eq!(
            a.insert_all(&feats(&[7, 8])),
            0,
            "the same worker must not be told a feature is new twice"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// One worker's shard must not be lost to another's write.
    ///
    /// A single shared file would lose whichever worker renamed last. The
    /// shards are per worker, so both survive.
    #[test]
    fn a_workers_shard_survives_another_workers_write() {
        let dir = tmpdir("sharedmap3");
        let mut a = SharedFeatures::open(&dir, "a");
        let mut b = SharedFeatures::open(&dir, "b");
        a.insert_all(&feats(&[1]));
        b.insert_all(&feats(&[2]));
        a.flush();
        b.flush();

        // A third worker reads the map and must see both features.
        let mut c = SharedFeatures::open(&dir, "c");
        assert_eq!(c.insert_all(&feats(&[1])), 0, "a must still be there");
        assert_eq!(c.insert_all(&feats(&[2])), 0, "b must still be there");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The union is what every worker has seen.
    #[test]
    fn the_union_covers_every_worker() {
        let dir = tmpdir("sharedmap4");
        let mut a = SharedFeatures::open(&dir, "a");
        let mut b = SharedFeatures::open(&dir, "b");
        a.insert_all(&feats(&[10, 11]));
        b.insert_all(&feats(&[20]));
        a.flush();
        b.flush();

        let mut c = SharedFeatures::open(&dir, "c");
        let u = c.union();
        assert!(u.contains(&10) && u.contains(&11) && u.contains(&20));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The baseline is pre-spent: it is not discovered by the first round.
    ///
    /// Without seeding, the first round of every worker would be told it
    /// discovered the whole baseline, and the input carrying it would be
    /// kept once per worker.
    #[test]
    fn the_seeded_baseline_is_not_discovered() {
        let dir = tmpdir("sharedmap5");
        let mut a = SharedFeatures::open(&dir, "a");
        a.seed(&feats(&[100, 101, 102]));
        assert_eq!(
            a.insert_all(&feats(&[100, 101, 102])),
            0,
            "the baseline must be pre-spent"
        );
        assert_eq!(a.insert_all(&feats(&[103])), 1, "a real feature is still new");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
