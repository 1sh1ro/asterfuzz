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
use std::fmt::Write as _;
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

/// How a round's input is judged for *publication* into the shared corpus.
///
/// Publication and coverage tracking are different questions, and the
/// shared map answers only one of them. This enum makes the policy that
/// answers the other one explicit and measurable, so the two can be
/// compared instead of argued about.
///
/// The policy is about *publication* only. What the worker keeps for its
/// own mutation is a separate decision and is not affected by any of these.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublishPolicy {
    /// Publish only what reached something nobody had reached.
    ///
    /// This is the rule the shared map was built for. It keeps the shared
    /// corpus small and free of programs that would find the same features
    /// again -- and it throws away inputs that are worth running, which is
    /// what a campaign that re-runs other workers' inputs needs.
    CampaignNovelty,
    /// Publish everything the worker kept.
    ///
    /// The pre-map behaviour. The shared corpus grows with the duplicate
    /// programs in it, but nothing is withheld on the strength of a
    /// coverage judgement.
    Always,
    /// Publish what reached something nobody had reached, plus a fixed
    /// share of the rest.
    ///
    /// The middle ground: the shared corpus keeps its shape, and a fixed
    /// fraction of the inputs that reached nothing new is handed over
    /// anyway. `ASTERFUZZ_PUBLISH_DIVERSITY` is the fraction, as a
    /// percentage.
    CampaignNoveltyPlusDiversity,
}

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
    /// How many times a taken input was one this worker had already taken
    /// before.
    ///
    /// The claim expires, so a worker that runs long enough takes the same
    /// input again. That is the repeated-take rate: the share of the
    /// campaign's shared-corpus draws that were re-runs of an input the
    /// worker had already executed. A high rate means the shared corpus is
    /// small and being drawn over, not that it is being explored.
    retaken_count: u64,
    /// How many inputs the other workers had already taken when this
    /// worker took one.
    ///
    /// The inputs another worker has taken are the ones it is running right
    /// now. Taking one of those is the cross-worker overlap: two workers
    /// spending the same boot on the same program.
    contended_count: u64,
    /// The claims this worker has seen, and the workers that own them.
    ///
    /// A claim file is named `<stem>.claim.<tag>`; the tag says which
    /// worker holds it. The map is what lets a worker tell "nobody has this
    /// one" from "worker 2 is running this one right now".
    claims: HashMap<u64, String>,
    /// In-memory cache of immutable `<key>.feats` files parsed by `take_rarest`,
    /// avoiding re-reading hundreds of megabytes from disk every 5 rounds.
    feats_cache: HashMap<u64, HashSet<u64>>,
}

/// What the run measured about the shared corpus.
#[derive(Debug, Default, Clone, Copy)]
pub struct SharedStats {
    /// How many inputs this worker published.
    pub published: u64,
    /// How many inputs this worker took.
    pub taken: u64,
    /// How many of the taken inputs this worker had already taken before.
    pub retaken: u64,
    /// How many of the taken inputs another worker was holding a claim on.
    pub contended: u64,
    /// How many rounds reached a feature nobody in the campaign had reached.
    pub campaign_novel: u64,
    /// How many rounds the policy withheld from publication.
    pub publish_suppressed: u64,
    /// How many rounds the policy published anyway.
    pub publish_allowed: u64,
}

impl SharedStats {
    /// The share of the takes that were re-runs of an input this worker had
    /// already executed.
    pub fn retake_rate(&self) -> f64 {
        if self.taken == 0 {
            return 0.0;
        }
        self.retaken as f64 / self.taken as f64
    }

    /// The share of the takes that were inputs another worker was running
    /// at the same time.
    pub fn contention_rate(&self) -> f64 {
        if self.taken == 0 {
            return 0.0;
        }
        self.contended as f64 / self.taken as f64
    }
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
            retaken_count: 0,
            contended_count: 0,
            claims: HashMap::new(),
            feats_cache: HashMap::new(),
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

    /// What this worker measured about the shared corpus.
    pub fn stats(&self) -> SharedStats {
        SharedStats {
            published: self.published_count,
            taken: self.taken_count,
            retaken: self.retaken_count,
            contended: self.contended_count,
            campaign_novel: 0,
            publish_suppressed: 0,
            publish_allowed: 0,
        }
    }

    /// Put an input into the shared directory, with the features it reached.
    ///
    /// The file is named after the input's key, so two workers publishing
    /// the same input write the same name and there is only one copy. The
    /// write goes to a temporary name first and is renamed into place, so a
    /// reader never sees a half-written program.
    ///
    /// The features travel with the program because they are what makes
    /// the *choice* of which input to run next a scheduling decision rather
    /// than a queue walk: an input that reached rare code is worth another
    /// worker's boot, and the rarity is only known from the features it
    /// reached. Writing them next to the program means a worker that takes
    /// an input can score it without asking anybody.
    pub fn publish(&mut self, input: &SysInput, feats: &HashSet<u64>) -> bool {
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
        // Stage all sidecars (.feats, .img, .image) *before* renaming `.prog`
        // into place. Takers discover entries by scanning `*.prog`, so the
        // `.prog` rename is the visibility barrier: once a reader sees the
        // program, its features and bound image are already present.
        let mut body = String::with_capacity(feats.len() * 17);
        for f in feats.iter() {
            let _ = writeln!(body, "{f:016x}");
        }
        let feats_tmp = self.dir.join(format!(".{key:016x}.feats.tmp{}", self.tag));
        let feats_path = self.dir.join(format!("{key:016x}.feats"));
        if std::fs::write(&feats_tmp, body).is_err()
            || std::fs::rename(&feats_tmp, &feats_path).is_err()
        {
            let _ = std::fs::remove_file(&feats_tmp);
            let _ = std::fs::remove_file(&tmp);
            self.published.remove(&key);
            return false;
        }
        // The image the entry is bound to, by content hash, when it is not
        // the seed. The program file alone names only the program; without
        // this the taker would replay a dirty-image entry on the seed and
        // reach none of the code it was kept for. The hash, not the path:
        // the path is in the publisher's worker directory and means
        // nothing to a taker. The image bytes themselves are copied beside
        // it under the same hash, so a taker that has no such image can
        // add this one to its pool.
        if let Some(ik) = input.image_key {
            if let Some(src) = input.fixture.as_deref() {
                let img_path = self.dir.join(format!("{ik:016x}.img"));
                if !img_path.exists() {
                    let img_tmp = self.dir.join(format!(".{ik:016x}.img.tmp{}", self.tag));
                    if std::fs::copy(src, &img_tmp).is_err()
                        || std::fs::rename(&img_tmp, &img_path).is_err()
                    {
                        let _ = std::fs::remove_file(&img_tmp);
                        let _ = std::fs::remove_file(&tmp);
                        self.published.remove(&key);
                        return false;
                    }
                }
            }
            // The sidecar names the image by the *program* key, since that
            // is what the `.prog` file is called and all the taker knows.
            let side_tmp = self.dir.join(format!(".{key:016x}.image.tmp{}", self.tag));
            let side = self.dir.join(format!("{key:016x}.image"));
            if std::fs::write(&side_tmp, format!("{ik:016x}\n")).is_err()
                || std::fs::rename(&side_tmp, &side).is_err()
            {
                let _ = std::fs::remove_file(&side_tmp);
                let _ = std::fs::remove_file(&tmp);
                self.published.remove(&key);
                return false;
            }
        }
        if final_path.exists() {
            let _ = std::fs::remove_file(&tmp);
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
    ///
    /// `counts` is the campaign's feature histogram, when the shared map is
    /// on. It is what makes the choice of which input to run next a
    /// *scheduling* decision rather than a queue walk: an input that
    /// reached code only one worker has reached is worth more of the
    /// campaign's boots than one that reached code everybody has already
    /// reached. With no map, the oldest input is taken, which is the
    /// behaviour the engine has always had.
    pub fn take(&mut self, counts: Option<&HashMap<u64, u32>>) -> Option<SysInput> {
        self.take_rarest(counts).map(|(i, _)| i)
    }

    /// Take one input from the shared directory, together with the features
    /// it reached.
    ///
    /// The features come back with the input for two reasons: the caller
    /// can record what the shared corpus is actually reaching, and the
    /// input can be scored again later without re-reading the file.
    pub fn take_rarest(
        &mut self,
        counts: Option<&HashMap<u64, u32>>,
    ) -> Option<(SysInput, HashSet<u64>)> {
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
        // Score every candidate and take the best one. The score is the
        // share of the input's features that only one worker has reached:
        // the rarer the code it reached, the more it is worth another
        // worker's boot. Ties go to the oldest, which is the queue walk.
        const MAX_FEATS_CACHE: usize = 8192;
        let mut best: Option<(f64, SystemTime, PathBuf, u64)> = None;
        if counts.is_none() {
            // Without a feature histogram all scores tie at 0.0, so the oldest
            // entry wins directly without reading every sidecar on disk.
            for (mtime, path) in entries {
                let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                    continue;
                };
                let Ok(key) = u64::from_str_radix(stem, 16) else {
                    continue;
                };
                best = Some((0.0, mtime, path, key));
                break;
            }
        } else {
            let c = counts.unwrap();
            for (mtime, path) in entries {
                let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                    continue;
                };
                let Ok(key) = u64::from_str_radix(stem, 16) else {
                    continue;
                };
                if !self.feats_cache.contains_key(&key) {
                    if self.feats_cache.len() >= MAX_FEATS_CACHE {
                        self.feats_cache.clear();
                    }
                    let parsed = read_features(&self.dir.join(format!("{stem}.feats")));
                    self.feats_cache.insert(key, parsed);
                }
                let score = rarity_score(&self.feats_cache[&key], c);
                let better = match &best {
                    None => true,
                    Some((bs, bm, _, _)) => score > *bs || (score == *bs && mtime < *bm),
                };
                if better {
                    best = Some((score, mtime, path, key));
                }
            }
        }
        let (_score, _mtime, path, key) = best?;
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            return None;
        };
        let feats = self
            .feats_cache
            .remove(&key)
            .unwrap_or_else(|| read_features(&self.dir.join(format!("{stem}.feats"))));
        // Is another worker running this input right now? The check is made
        // before the claim, so the worker's own claim is never counted
        // against it.
        let contended = self.claimed_by_others(key);
        // Claim the file before reading it. Two workers scanning at the
        // same time would otherwise both read the same program and both
        // mutate it, which is exactly the duplicated work the shared
        // corpus is supposed to avoid. Renaming the file to a name only
        // this worker uses is the claim: exactly one worker wins the
        // rename, the others see it fail and move on.
        let claim = self.dir.join(format!("{stem}.claim.{}", self.tag));
        if std::fs::rename(&path, &claim).is_err() {
            // Someone else claimed it first.
            return None;
        }
        let mut input = match SysInput::from_file(&claim) {
            Ok(i) => i,
            Err(_) => {
                // A file that does not parse is not an input; drop it
                // rather than retrying it on every scan.
                let _ = std::fs::remove_file(&claim);
                return None;
            }
        };
        // Rebind the entry to its image. The sidecar is looked up by the
        // program key the file is named after; the image, if this worker
        // does not already hold one with that hash, is the `.img` the
        // publisher copied beside it.
        let side = self.dir.join(format!("{key:016x}.image"));
        if let Ok(text) = std::fs::read_to_string(&side) {
            if let Ok(ik) = u64::from_str_radix(text.trim(), 16) {
                input.image_key = Some(ik);
                input.fixture = Some(self.dir.join(format!("{ik:016x}.img")));
            }
        }
        // The metrics.
        //
        // A repeat draw is an input somebody had already run: the campaign
        // spent a boot on a program it had already executed. Whether the
        // worker that ran it before was this one or another, the campaign
        // got nothing new from the draw.
        //
        // A contended draw is an input another worker was running at the
        // same moment: two workers about to spend the same boot on the
        // same program.
        if contended {
            self.contended_count += 1;
        }
        let prior_takers = self.record_taker(key);
        if !prior_takers.is_empty() {
            self.retaken_count += 1;
        }
        // This worker does not run the same input twice. The input comes
        // back when the claim's lease expires, but this worker has already
        // had its turn with it -- another worker may have it instead.
        self.taken.insert(key);
        self.taken_count += 1;
        // The claimed file is kept: it is the only copy, and a worker
        // that dies must not take the input with it. The claim expires
        // and another worker picks it up.
        Some((input, feats))
    }

    /// Record that this worker ran an input, and return who had run it
    /// before.
    ///
    /// The taker list lives in a sidecar file next to the input, so the
    /// workers share it without needing a protocol between them. The file
    /// is written atomically -- a temporary name and a rename -- because a
    /// half-written list would lose a taker and understate the overlap.
    fn record_taker(&self, key: u64) -> Vec<String> {
        let path = self.dir.join(format!("{key:016x}.taken"));
        let prior = std::fs::read_to_string(&path)
            .unwrap_or_default()
            .lines()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty() && s != &self.tag)
            .collect::<Vec<_>>();
        let mut body = prior.join("\n");
        if !body.is_empty() {
            body.push('\n');
        }
        body.push_str(&self.tag);
        let tmp = self.dir.join(format!(".{key:016x}.taken.tmp{}", self.tag));
        if std::fs::write(&tmp, body).is_ok() {
            let _ = std::fs::rename(&tmp, &path);
        } else {
            let _ = std::fs::remove_file(&tmp);
        }
        prior
    }

    /// Whether another worker is running this input right now.
    ///
    /// The claim files are named `<stem>.claim.<tag>`, so the owner is in
    /// the name. This worker's own claim is named after this worker, so
    /// any *other* claim on the input is a contention: two workers about
    /// to spend the same boot on the same program.
    ///
    /// The check is made before this worker makes its own claim, so the
    /// worker's own claim is never counted against it.
    fn claimed_by_others(&self, key: u64) -> bool {
        let stem = format!("{key:016x}");
        let Ok(rd) = std::fs::read_dir(&self.dir) else {
            return false;
        };
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if name.starts_with(&stem) && name.contains(".claim.") && !name.ends_with(&self.tag) {
                return true;
            }
        }
        false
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
    /// Cached union of `others` rebuilt only when a peer shard actually changed.
    others_union: HashSet<u64>,
    /// How many workers have reached each feature.
    ///
    /// The count is what makes the map useful for *scheduling* rather than
    /// only for novelty: a feature one worker reached is rare, and an input
    /// that reached mostly rare features is worth more of the campaign's
    /// boots than one that reached code everybody has already reached.
    ///
    /// The histogram is derived from the shards, so it is as fresh as the
    /// last refresh -- no extra file, no extra protocol.
    counts: HashMap<u64, u32>,
}

/// The share of an input's features that only one worker has reached.
///
/// A feature nobody but one worker has reached is worth more of the
/// campaign's boots than a feature everybody has reached, so the share of
/// rare features is the input's scheduling score. An input with no
/// features at all scores zero: there is nothing to say about it.
pub fn rarity_score(feats: &HashSet<u64>, counts: &HashMap<u64, u32>) -> f64 {
    if feats.is_empty() {
        return 0.0;
    }
    let rare = feats
        .iter()
        .filter(|f| counts.get(*f).copied().unwrap_or(1) <= 1)
        .count();
    rare as f64 / feats.len() as f64
}

impl SharedFeatures {
    /// Open the shared map, creating the shard directory if it does not exist.
    pub fn open(dir: &Path, tag: &str) -> Self {
        let _ = std::fs::create_dir_all(dir);
        let own_path = dir.join(format!("features.{tag}"));
        let mine = read_features(&own_path);
        let mut counts = HashMap::with_capacity(mine.len());
        for f in &mine {
            *counts.entry(*f).or_insert(0) += 1;
        }
        SharedFeatures {
            dir: dir.to_path_buf(),
            own_path,
            mine,
            others: HashMap::new(),
            others_union: HashSet::new(),
            counts,
        }
    }

    /// Pre-load the features the run already had before it started.
    ///
    /// The baseline -- what the guest reaches on an empty program -- is
    /// known to every worker from the first second. Without seeding it, the
    /// first round of every worker would be told it discovered all of it,
    /// and the input that carried it would be kept once per worker.
    pub fn seed(&mut self, feats: &HashSet<u64>) {
        for &f in feats {
            if self.mine.insert(f) {
                *self.counts.entry(f).or_insert(0) += 1;
            }
        }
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
        let mut gained = 0;
        for &f in feats {
            if self.mine.insert(f) {
                if !self.others_union.contains(&f) {
                    gained += 1;
                }
                *self.counts.entry(f).or_insert(0) += 1;
            }
        }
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
        let mut changed = false;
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
            changed = true;
        }
        if changed {
            self.rebuild_counts();
        }
    }

    /// Rebuild the feature histogram from the shards.
    ///
    /// The histogram says how many workers reached each feature, which is
    /// what the scheduler needs to tell a rare input from a common one.
    /// It is rebuilt from scratch when a shard moves rather than kept
    /// incrementally: the shards are read a few hundred times a run and
    /// the rebuild is a pass over a set the map already holds.
    fn rebuild_counts(&mut self) {
        let mut counts: HashMap<u64, u32> = HashMap::new();
        let mut others_union: HashSet<u64> = HashSet::new();
        for &f in self.mine.iter() {
            *counts.entry(f).or_insert(0) += 1;
        }
        for (set, _) in self.others.values() {
            for &f in set.iter() {
                others_union.insert(f);
                *counts.entry(f).or_insert(0) += 1;
            }
        }
        self.others_union = others_union;
        self.counts = counts;
    }

    /// The feature histogram: how many workers have reached each feature.
    ///
    /// This is what the scheduler scores the shared corpus by. A feature
    /// only one worker has reached is rare, and an input that reached
    /// mostly rare features is worth more of the campaign's boots than one
    /// that reached code everybody has already reached.
    pub fn counts(&mut self) -> &HashMap<u64, u32> {
        self.refresh();
        &self.counts
    }
}

/// Campaign-wide crash signature registry shared across workers via atomic
/// file creation (`O_CREAT | O_EXCL`) under `<shared_dir>/crashes/`.
///
/// Exactly one worker across the entire campaign observes `true` for a given
/// crash signature; every subsequent hit on any worker observes `false` so it
/// avoids saving duplicate crash reproducers and immediately penalizes the
/// mutation region that produced the repeat crash.
pub struct SharedCrashes {
    dir: PathBuf,
    seen: HashSet<String>,
}

impl SharedCrashes {
    pub fn open(shared_dir: &Path) -> Self {
        let dir = shared_dir.join("crashes");
        let _ = std::fs::create_dir_all(&dir);
        let mut seen = HashSet::new();
        if let Ok(rd) = std::fs::read_dir(&dir) {
            for e in rd.flatten() {
                let p = e.path();
                if p.extension().and_then(|s| s.to_str()) == Some("sig") {
                    if let Ok(sig) = std::fs::read_to_string(&p) {
                        let sig = sig.trim();
                        if !sig.is_empty() {
                            seen.insert(sig.to_string());
                        }
                    }
                }
            }
        }
        SharedCrashes { dir, seen }
    }

    /// Atomically register `sig`. Returns `true` iff this call is the first
    /// across the whole campaign to record `sig`.
    pub fn record_and_check_novel(&mut self, sig: &str) -> bool {
        if self.seen.contains(sig) {
            return false;
        }
        let h = fnv1a_str(sig);
        let path = self.dir.join(format!("{h:016x}.sig"));
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(mut f) => {
                use std::io::Write;
                let _ = f.write_all(sig.as_bytes());
                self.seen.insert(sig.to_string());
                true
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                self.seen.insert(sig.to_string());
                false
            }
            Err(_) => {
                self.seen.insert(sig.to_string());
                true
            }
        }
    }
}

fn fnv1a_str(s: &str) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in s.as_bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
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
        assert!(pubr.publish(&inp, &HashSet::new()));
        let got = taker.take(None).expect("the published input must be takeable");
        assert_eq!(got.prog.syscalls.len(), inp.prog.syscalls.len());
        assert_eq!(got.prog.syscalls[0].nr, inp.prog.syscalls[0].nr);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An entry bound to a derived image arrives at the taker still bound
    /// to it, and the image bytes travel beside it.
    ///
    /// The program file names only the program. Without the sidecar the
    /// taker would replay a dirty-image entry on the seed -- and reach none
    /// of the code it was kept for, while its key (which names the pair)
    /// would no longer match the program it is running.
    #[test]
    fn a_taken_entry_keeps_its_image() {
        let dir = tmpdir("image");
        let img_dir = tmpdir("image-src");
        let img = img_dir.join("it7.img");
        std::fs::write(&img, b"perturbed volume").unwrap();
        let mut pubr = SharedCorpus::open(&dir, true, "pub").unwrap();
        let mut taker = SharedCorpus::open(&dir, false, "taker").unwrap();
        let inp = SysInput::on_image(prog_with(3).prog, Some(img.clone()));
        let want_key = inp.key();
        assert!(pubr.publish(&inp, &HashSet::new()));
        let got = taker.take(None).expect("the published input must be takeable");
        assert_eq!(got.key(), want_key, "the pair's key survives the hand-off");
        let bound = got.fixture.expect("the entry is still bound to an image");
        assert!(bound.exists(), "the image bytes travelled: {}", bound.display());
        assert_eq!(
            crate::input::image_hash(&bound),
            inp.image_key,
            "and they are the publisher's bytes"
        );
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&img_dir);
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
        assert!(a.publish(&inp, &HashSet::new()));
        assert!(!b.publish(&inp, &HashSet::new()), "the second publish must be a no-op");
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
        pubr.publish(&prog_with(3), &HashSet::new());
        assert!(taker.take(None).is_some());
        assert!(taker.take(None).is_none(), "the input must not be taken twice");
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
        pubr.publish(&prog_with(4), &HashSet::new());
        let mut a = SharedCorpus::open(&dir, false, "a").unwrap();
        let mut b = SharedCorpus::open(&dir, false, "b").unwrap();
        let first = a.take(None);
        let second = b.take(None);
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
        pubr.publish(&prog_with(5), &HashSet::new());
        let mut dead = SharedCorpus::open(&dir, false, "dead").unwrap();
        assert!(dead.take(None).is_some());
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
        pubr.publish(&inp, &HashSet::new());
        // Claim it as a worker that then dies.
        let mut dead = SharedCorpus::open(&dir, false, "dead").unwrap();
        assert!(dead.take(None).is_some());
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
        assert!(survivor.take(None).is_some(), "the input must be takeable again");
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
        pubr.publish(&prog_with(7), &HashSet::new());
        let mut dead = SharedCorpus::open(&dir, false, "dead").unwrap();
        assert!(dead.take(None).is_some());
        let mut survivor = SharedCorpus::open(&dir, false, "survivor").unwrap();
        survivor.reclaim_expired(SystemTime::now());
        assert_eq!(count_progs(&dir), 1, "the fresh claim must stay claimed");
        assert!(survivor.take(None).is_none());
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

    /// The rarity score counts the features only one worker has reached.
    ///
    /// This is what makes the choice of which input to run next a
    /// scheduling decision rather than a queue walk: an input that reached
    /// mostly rare code is worth more of the campaign's boots than one that
    /// reached code everybody has already reached.
    #[test]
    fn the_rarity_score_counts_the_features_only_one_worker_reached() {
        let mut counts = HashMap::new();
        counts.insert(1u64, 1u64 as u32); // only this worker reached it
        counts.insert(2, 1);
        counts.insert(3, 4); // everybody reached it

        // Half the features are rare.
        let s = rarity_score(&feats(&[1, 3]), &counts);
        assert!((s - 0.5).abs() < 1e-9, "expected 0.5, got {s}");

        // Every feature is common: nothing here is worth a boot.
        let s = rarity_score(&feats(&[3]), &counts);
        assert!(s.abs() < 1e-9, "expected 0.0, got {s}");

        // Every feature is rare: this input is worth a boot.
        let s = rarity_score(&feats(&[1, 2]), &counts);
        assert!((s - 1.0).abs() < 1e-9, "expected 1.0, got {s}");

        // An input with no features has nothing to say.
        let s = rarity_score(&HashSet::new(), &counts);
        assert!(s.abs() < 1e-9, "expected 0.0, got {s}");
    }

    /// The features travel with the program into the shared corpus.
    ///
    /// Without them a worker that takes an input cannot tell how rare the
    /// code it reached is, and the map is back to being only a novelty
    /// filter instead of also being the scheduler's evidence.
    #[test]
    fn a_published_input_carries_the_features_it_reached() {
        let dir = tmpdir("feats");
        let mut pubr = SharedCorpus::open(&dir, true, "pub").unwrap();
        let mut taker = SharedCorpus::open(&dir, false, "taker").unwrap();
        let inp = prog_with(7);
        let reached = feats(&[0xaa, 0xbb]);
        assert!(pubr.publish(&inp, &reached));

        let (_got, carried) = taker.take_rarest(None).expect("takeable");
        assert!(
            carried.contains(&0xaa) && carried.contains(&0xbb),
            "the features must travel with the program, got {carried:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The rarest candidate is the one taken.
    ///
    /// With the shared map on, the worker takes the input that reached the
    /// code nobody else has reached, rather than the oldest one.
    #[test]
    fn the_rarest_candidate_is_taken() {
        let dir = tmpdir("rarest");
        let mut pubr = SharedCorpus::open(&dir, true, "pub").unwrap();
        // Two inputs: one reached only common features, one reached a
        // feature nobody else has.
        let common = prog_with(1);
        let rare = prog_with(2);
        pubr.publish(&common, &feats(&[3, 4]));
        pubr.publish(&rare, &feats(&[1, 2]));

        let mut counts = HashMap::new();
        counts.insert(1u64, 1u32);
        counts.insert(2, 1);
        counts.insert(3, 4);
        counts.insert(4, 4);

        let mut taker = SharedCorpus::open(&dir, false, "taker").unwrap();
        let (got, _) = taker.take_rarest(Some(&counts)).expect("takeable");
        assert_eq!(
            got.prog.syscalls[0].nr,
            rare.prog.syscalls[0].nr,
            "the input that reached the rare code must be the one taken"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// If staging a dirty entry's image fails, the program must not become
    /// visible to takers without its image sidecar.
    #[test]
    fn failed_image_stage_does_not_publish_orphan_prog() {
        let dir = tmpdir("orphan");
        let mut pubr = SharedCorpus::open(&dir, true, "pub").unwrap();
        let mut taker = SharedCorpus::open(&dir, false, "taker").unwrap();
        let missing = dir.join("does-not-exist.img");
        let inp = SysInput::on_image_with_key(prog_with(9).prog, Some(missing), Some(0xdead_beef));
        assert!(!pubr.publish(&inp, &feats(&[1, 2])));
        assert_eq!(count_progs(&dir), 0, "no .prog may appear if image staging failed");
        assert!(taker.take(None).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A taker racing with a publisher must see features and bound image as
    /// soon as `.prog` becomes visible.
    #[test]
    fn concurrent_taker_always_sees_sidecars_with_prog() {
        let dir = tmpdir("publish-order");
        let img_dir = tmpdir("publish-order-src");
        let payload = vec![0x5au8; 256 * 1024];
        let img_paths: Vec<PathBuf> = (0..16)
            .map(|i| {
                let p = img_dir.join(format!("img{i}.img"));
                let mut b = payload.clone();
                b[0] = i as u8;
                std::fs::write(&p, &b).unwrap();
                p
            })
            .collect();

        let taker_dir = dir.clone();
        let handle = std::thread::spawn(move || {
            let mut taker = SharedCorpus::open(&taker_dir, false, "taker").unwrap();
            let mut taken = 0usize;
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            while taken < 16 && std::time::Instant::now() < deadline {
                if let Some((got, carried)) = taker.take_rarest(None) {
                    assert!(!carried.is_empty(), "taker saw .prog before .feats was visible");
                    let bound = got.fixture.expect("taker saw .prog before .image was visible");
                    assert!(bound.exists(), "taker saw .image before .img bytes were visible");
                    taken += 1;
                } else {
                    std::thread::yield_now();
                }
            }
            taken
        });

        let mut pubr = SharedCorpus::open(&dir, true, "pub").unwrap();
        for (i, img) in img_paths.iter().enumerate() {
            let inp = SysInput::on_image(prog_with(100 + i as i32).prog, Some(img.clone()));
            assert!(pubr.publish(&inp, &feats(&[1000 + i as u64])));
        }
        let taken = handle.join().unwrap();
        assert_eq!(taken, 16);
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&img_dir);
    }

    #[test]
    fn shared_crashes_deduplicates_atomically_across_workers() {
        let dir = tmpdir("crashes");
        let mut w0 = SharedCrashes::open(&dir);
        let mut w1 = SharedCrashes::open(&dir);
        assert!(w0.record_and_check_novel("crash:fs.rs:unwrap-none:Error:ESTALE"));
        assert!(!w0.record_and_check_novel("crash:fs.rs:unwrap-none:Error:ESTALE"));
        assert!(!w1.record_and_check_novel("crash:fs.rs:unwrap-none:Error:ESTALE"));
        assert!(w1.record_and_check_novel("crash:fs.rs:unwrap-none:Error:EIO"));
        let mut w2 = SharedCrashes::open(&dir);
        assert!(!w2.record_and_check_novel("crash:fs.rs:unwrap-none:Error:EIO"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
