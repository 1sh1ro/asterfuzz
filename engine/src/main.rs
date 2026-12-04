//! asterafl: coverage-guided syscall-sequence fuzzing for Asterinas.
//!
//! The test case is a syscall program, not a byte blob. The image is mounted
//! and the program is executed against it, which is a complete seed; LibAFL's
//! job is to decide what to run next from the coverage the guest reports, and
//! the Python oracle's job is to say whether the kernel's answers matched the
//! model.
//!
//! Coverage comes from the guest's own minicov instrumentation (the kernel is
//! built with LLVM source-based coverage): each boot dumps a profile through
//! the monitor, and `llvm-profdata` turns it into features -- function entry
//! counts and every region counter, bucketed AFL-style. Nothing else feeds the
//! loop. The QEMU TCG-plugin path this engine started with was removed: its
//! callbacks never fired under KVM, which is the only accelerator these runs
//! use, and the plugin is not installed on the build host at all -- a run that
//! selected it printed "running blind" and reported a flat, plausible-looking
//! coverage curve. The QEMU loop is written out rather than going through
//! libAFL's `Executor` trait because that trait's signature wants an observer
//! tuple, an event manager and exit-kind plumbing that a full-system boot does
//! not use -- the executor here does one thing, and does it directly.

mod executor;
mod image;
mod input;
mod mutator;
mod operators;
mod oracle;
mod pool;
mod prog;
mod shared;
mod snapshot;
mod tuner;

mod syscalls;

use std::collections::HashSet;
use std::process::{Command, Stdio};
use std::time::Instant;

use libafl::inputs::Input;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

use executor::{QemuCfg, QemuExec};
use input::SysInput;
use mutator::SysMutator;
use operators::OpKb;
use oracle::{Dedup, Finding, Oracle};
use pool::SnapshotPool;
use syscalls::SysTable;

/// Load the seed corpus: programs the Python side already found interesting,
/// one serialized program per file.
fn load_seeds(dir: &str) -> Vec<SysInput> {
    let mut v = Vec::new();
    let Ok(rd) = std::fs::read_dir(dir) else { return v };
    let mut paths: Vec<_> = rd.filter_map(|e| e.ok()).map(|e| e.path()).collect();
    paths.sort();
    for p in paths {
        if p.extension().and_then(|e| e.to_str()) != Some("prog") {
            continue;
        }
        if let Ok(blob) = std::fs::read(&p) {
            if let Ok(pr) = prog::Prog::deserialize(&blob) {
                v.push(SysInput::new(pr));
            }
        }
    }
    v
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    // The clock starts here, at the very top of the run, before the
    // baseline phase and the seed pass. It used to start after the seed
    // pass, so `wall_s` measured only the mutation phase: a run that spent
    // all 217s in the seed pass reported `wall_s=0.0` and 42886 exec/s,
    // which reads like a spectacularly fast campaign that did nothing.
    // The budget is a promise about the whole run, so the clock has to
    // cover the whole run.
    let t0 = Instant::now();
    let arg = |k: &str, d: &str| -> String {
        a.iter()
            .position(|x| x == k)
            .and_then(|i| a.get(i + 1))
            .cloned()
            .unwrap_or_else(|| d.to_string())
    };
    // Two budget units. `-n` is rounds -- the deterministic budget every
    // published comparison in this repo depends on (equal-round coverage
    // curves, frozen-corpus A/B replay). `-t` is seconds of wall clock, for
    // the nightly layer: a scheduled window has a deadline, not a round
    // count. Only `-t` given lifts the round cap; both given means whichever
    // runs out first stops the run. The check happens between boots, so the
    // overshoot is bounded by one exec (a hang is bounded by its timeout).
    let time_budget: u64 = arg("-t", "0").parse().unwrap_or(0);
    let iters: u64 = if a.iter().any(|x| x == "-n") {
        arg("-n", "60").parse().unwrap_or(60)
    } else if time_budget > 0 {
        u64::MAX
    } else {
        60
    };
    // The deadline is measured from the same instant as `wall_s`, so the
    // budget and the reported duration are the same quantity. Otherwise
    // the run stops at `budget` seconds from the deadline's own origin and
    // then reports a different (shorter) `wall_s`, and the two numbers
    // cannot be compared.
    let deadline = if time_budget > 0 {
        Some(t0 + std::time::Duration::from_secs(time_budget))
    } else {
        None
    };
    let total_disp = if time_budget > 0 {
        format!("t{}s", time_budget)
    } else {
        iters.to_string()
    };
    let seed: u64 = arg("-seed", "0").parse().unwrap_or(0);
    // Defaults are resolved from the checkout this crate was built in, not a
    // hardcoded deployment directory: the old `/home/ubuntu/asterafl/*`
    // defaults named a `_oracle_bridge.py` that no longer exists, so a run
    // that omitted `-oracle` judged nothing while looking healthy. Paths
    // passed on the command line still win.
    let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let repo_root = manifest_dir
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| std::path::PathBuf::from("."));
    let table_default = manifest_dir.join("syscalls.txt");
    let seeds_default = repo_root.join("canary").join("cases");
    let oracle_default = manifest_dir.join("oracle_bridge.py");
    let operators_default = manifest_dir.join("operators.txt");
    let lkl_replay_script = repo_root.join("tools").join("lkl_replay.py");
    let lkl_lib: Option<std::path::PathBuf> = std::env::var("ASTERFUZZ_LKL_LIB")
        .ok()
        .filter(|s| !s.is_empty())
        .map(std::path::PathBuf::from);
    let lkl_python =
        std::env::var("ASTERFUZZ_PYTHON").unwrap_or_else(|_| "python3".to_string());
    let table_path = arg("-table", table_default.to_str().unwrap_or("syscalls.txt"));
    let seed_dir = arg("-seeds", seeds_default.to_str().unwrap_or("canary/cases"));
    let oracle_script = arg(
        "-oracle",
        oracle_default.to_str().unwrap_or("oracle_bridge.py"),
    );
    let out_dir = arg("-out", "out");
    // The output directory and the corpus queue inside it. The queue is what
    // the nightly pipeline reads: `tools/cmin.py` distils a corpus by
    // reading `<tag>.feats` files, and the workflow looks for them under
    // `$WORKDIR/out/queue`. The engine wrote its artifacts flat into `out/`
    // and never created the queue, so every nightly step that wanted it
    // found nothing and the distill/promote/inherit chain was a no-op that
    // still looked green.
    let queue_dir = std::path::Path::new(&out_dir).join("queue");
    if let Err(e) = std::fs::create_dir_all(&queue_dir) {
        eprintln!(
            "[afl] WARN: cannot create the corpus queue {}: {e}",
            queue_dir.display()
        );
    }
    // The knowledge base is a prior, so a missing default file is not an
    // error -- but a path named on the command line that cannot be read is.
    let ops_path = arg(
        "-operators",
        operators_default.to_str().unwrap_or("operators.txt"),
    );
    let ops_explicit = a.iter().any(|x| x == "-operators");
    // Snapshot mode: one boot, many rounds.
    //
    // A cold boot costs ~7.3s under TCG and the guest itself takes well
    // under a second, so the boot is where a fuzzing run spends nearly all
    // of its wall clock. `-snapshot` takes the boot out of the per-round
    // cost by snapshotting the guest once and restoring it before every
    // round; see `engine/src/snapshot.rs` for the mechanism and the
    // measurements.
    //
    // It is off by default because it changes what a round *is*: the
    // filesystem is rewound by the restore rather than copied per round,
    // and the guest's RAM comes back with it -- including the kernel's
    // coverage counters, so each round measures its own program rather
    // than accumulating over the run.
    let snapshot_mode = a.iter().any(|x| x == "-snapshot");

    // The worker scheduler.
    //
    // `-workers N` runs N worker processes instead of one. Each worker is
    // the same engine with its own guest, its own coverage map and its own
    // mutations; what they share is the corpus, through `-shared <dir>`.
    //
    // The workers are separate processes rather than threads because the
    // guest is a separate process anyway and the engine's state is all
    // process-local: the coverage map, the mutation RNG and the corpus are
    // per worker. A thread would need all of that behind a lock, and the
    // guest would still be a process.
    //
    // `-shared <dir>` names the directory the workers exchange inputs
    // through. Without it each worker keeps its own corpus and the run is
    // N independent fuzzers, which is a throughput measurement and not a
    // fuzzing campaign.
    let workers: usize = arg("-workers", "1").parse().unwrap_or(1);
    let shared_dir = arg("-shared", "");
    // A worker that only reads the shared corpus is useful as a control --
    // it shows what the shared corpus is worth -- so `-workers` with no
    // `-shared` still runs the workers, they just do not exchange.
    let worker_id: usize = arg("-worker-id", "0").parse().unwrap_or(0);
    // The tag the corpus queue entries carry. A worker needs its own, or
    // two workers writing the same round index would overwrite each
    // other's queue entry.
    let queue_tag = format!("{worker_id}-{}", std::process::id());
    let worker_count: usize = arg("-worker-count", "0").parse().unwrap_or(0);
    let is_worker = worker_count > 1 && worker_id < worker_count;
    if workers > 1 && !is_worker {
        // This is the scheduler: spawn the workers and wait for them.
        let rc = run_scheduler(&a, workers, &out_dir);
        std::process::exit(rc);
    }

    // `-checkcov <blob>`: check that the coverage channel's counter cutoff
    // does not change the feature set.
    //
    // The cutoff drops the functions a round never entered, so the text
    // `llvm-profdata` prints drops from 38 MB to 12 MB. The claim is that
    // the features come out the same, because a function with a zero
    // counter contributes no feature either way. This parses the same blob
    // both ways and compares, so the claim is checked on real data rather
    // than argued.
    if let Some(i) = a.iter().position(|x| x == "-checkcov") {
        let blob = a.get(i + 1).map(std::path::PathBuf::from).unwrap_or_default();
        if blob.as_os_str().is_empty() {
            eprintln!("[afl] FATAL -checkcov needs a blob path");
            std::process::exit(2);
        }
        let pd = std::path::PathBuf::from(crate::executor::profdata_path());
        let ld = std::path::PathBuf::from(crate::executor::profdata_libdir());
        let filter = std::env::var("ASTERFUZZ_COV_FILTER").ok();
        let t = Instant::now();
        let (fns_a, feats_a, _, _) =
            parse_profraw_features_cutoff(&pd, &ld, &blob, filter.as_deref(), 0)
                .unwrap_or_else(|e| {
                    eprintln!("[afl] FATAL {e}");
                    std::process::exit(2);
                });
        let t_uncut = t.elapsed().as_secs_f64();
        let t = Instant::now();
        let (fns_b, feats_b, _, _) =
            parse_profraw_features_cutoff(&pd, &ld, &blob, filter.as_deref(), 1)
                .unwrap_or_else(|e| {
                    eprintln!("[afl] FATAL {e}");
                    std::process::exit(2);
                });
        let t_cut = t.elapsed().as_secs_f64();
        eprintln!(
            "[afl] checkcov: no cutoff: {} fns, {} feats, {t_uncut:.3}s",
            fns_a.len(),
            feats_a.len()
        );
        eprintln!(
            "[afl] checkcov: cutoff=1: {} fns, {} feats, {t_cut:.3}s",
            fns_b.len(),
            feats_b.len()
        );
        let same = fns_a == fns_b && feats_a == feats_b;
        eprintln!("[afl] checkcov: the feature set is unchanged: {same}");
        if !same {
            eprintln!(
                "[afl] checkcov: only without the cutoff: {} fns, {} feats",
                fns_a.difference(&fns_b).count(),
                feats_a.difference(&feats_b).count()
            );
            eprintln!(
                "[afl] checkcov: only with the cutoff:    {} fns, {} feats",
                fns_b.difference(&fns_a).count(),
                feats_b.difference(&feats_a).count()
            );
        }
        std::process::exit(if same { 0 } else { 1 });
    }

    let table = match SysTable::load(&table_path) {
        Ok(t) => {
            eprintln!("[afl] syscall table: {} templates", t.tmpls.len());
            t
        }
        Err(e) => {
            eprintln!("[afl] FATAL {e}");
            std::process::exit(2);
        }
    };
    let kb = match OpKb::load(&ops_path) {
        Ok(k) => {
            eprintln!("[afl] operator knowledge base: {} entries", k.len());
            k
        }
        Err(e) if ops_explicit => {
            eprintln!("[afl] FATAL {e}");
            std::process::exit(2);
        }
        Err(e) => {
            eprintln!("[afl] operator knowledge base: none ({e})");
            OpKb::default()
        }
    };

    let cfg = QemuCfg::from_env();
    let mut exec = QemuExec::new(cfg);
    // Which image this run fuzzes. Left as a compiled-in default it is the
    // one thing most likely to be silently wrong: an earlier run pointed
    // at `seed_ext2.img` while a much denser `seed_ext2_v2.img` sat next to it,
    // and the only symptom was fixtures that were built from, and programs that
    // were judged against, the older image. The path pool below reports which
    // image it actually read, which is the check that would have caught it.
    if let Some(p) = a.iter().position(|x| x == "-seedimg").and_then(|i| a.get(i + 1)) {
        exec.cfg.seed_image = std::path::PathBuf::from(p);
    }
    // The ISO is printed for the same reason the seed image is: it is the
    // one thing most likely to be silently wrong, and the symptom is a run
    // that measured a kernel other than the one it was pointed at. The
    // engine used to read `ASTERFUZZ_ISO` from nowhere, so a run pointed at
    // one ISO booted `<workdir>/asterfuzz.iso` and said nothing.
    eprintln!("[afl] seed image: {}", exec.cfg.seed_image.display());
    eprintln!("[afl] guest ISO: {}", exec.cfg.iso.display());
    let mut oracle = Oracle::new(&oracle_script, &out_dir);
    oracle.set_post_image(Some(exec.cfg.target_image.clone()));
    if let Some(lib) = &lkl_lib {
        eprintln!("[afl] L2 reference: parallel LKL ({})", lib.display());
    }
    let mut dedup = Dedup::default();
    let mut all_findings: Vec<Finding> = Vec::new();

    // The divergences already on record. `canary/known-divergences.json`
    // lists the signatures where Asterinas answers differently from Linux;
    // they are real, and they are also *known*, so reporting them as fresh
    // findings on every run says nothing except that the fuzzer ran. They
    // are counted separately so the run still reports them.
    let baseline_path = repo_root
        .join("canary")
        .join("known-divergences.json");
    let baseline = oracle::Baseline::load(&baseline_path);
    if baseline.entries > 0 {
        eprintln!(
            "[afl] known divergences on record: {} (from {})",
            baseline.entries,
            baseline_path.display()
        );
    } else {
        eprintln!(
            "[afl] WARNING: no known-divergence baseline at {}; \
             every known divergence will be reported as a new finding",
            baseline_path.display()
        );
    }
    let mut known_findings: Vec<Finding> = Vec::new();

    // The image dimension, settled first and then frozen.
    //
    // A test case here is (image, syscall program), and the image comes
    // first: a fixed set of fixtures is built once at startup -- index 0 the
    // pristine seed, the rest perturbed by the Python run's ext2-aware
    // mutator under its mountable() gate -- and after that no image is ever
    // touched again during the run. Per iteration the engine draws which
    // filesystem the program runs against BEFORE the program's mutation steps
    // run, and those steps then never move the image. Building via the Python
    // mutator keeps one source of truth for image semantics; its pokes encode
    // months of measured corrections that a Rust port would get wrong first.
    const P_DIRTY: f64 = 0.25;
    const N_FIXTURES: usize = 4;
    // Per-run fixture directory. The default is the historical path, but two
    // engines starting at once both call the builder, which deletes and
    // repopulates this directory -- so parallel runs (or a repro booting
    // alongside a campaign) need their own copy or they race on the files.
    let fixdir = std::path::PathBuf::from(
        std::env::var("ASTERFUZZ_FIXDIR")
            .unwrap_or_else(|_| "/home/ubuntu/asterfuzz/fixtures".to_string()),
    );
    // A pre-minted pool replaces the builder: a calibration phase writes its
    // kept images into the fixdir and starts the run with the builder
    // disabled, so the pool is exactly what was measured rather than four
    // fresh random pokes.
    let no_fixbuild = std::env::var("ASTERFUZZ_NO_FIXBUILD")
        .ok()
        .filter(|s| !s.is_empty())
        .is_some();
    // The builder is `oracle.fixtures`, resolved from the repository this
    // crate was built in, not from a hardcoded deployment path. It used to say
    // `asterfuzz.fixtures`, the pre-rename package name, which does not exist
    // here: every run silently continued pristine-only.
    let built: Option<std::io::Result<std::process::ExitStatus>> = if no_fixbuild {
        None
    } else {
        Some(
            Command::new("python3")
                .args([
                    "-m", "oracle.fixtures",
                    exec.cfg.seed_image.display().to_string().as_str(),
                    fixdir.display().to_string().as_str(),
                    &N_FIXTURES.to_string(),
                ])
                .current_dir(&repo_root)
                .stdin(Stdio::null())
                .status(),
        )
    };
    let mut fixtures: Vec<std::path::PathBuf> = match std::fs::read_dir(&fixdir) {
        Ok(rd) => rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.to_string_lossy().contains("fix"))
            .collect(),
        Err(_) => Vec::new(),
    };
    fixtures.sort();
    let fix_build_ok = matches!(&built, Some(Ok(st)) if st.success());
    if no_fixbuild && !fixtures.is_empty() {
        eprintln!(
            "[afl] image fixtures: {} (pre-minted, builder disabled)",
            fixtures.len()
        );
    } else if no_fixbuild {
        eprintln!(
            "[afl] WARNING: ASTERFUZZ_NO_FIXBUILD is set but {} has no \
             fix* images; running pristine-only",
            fixdir.display()
        );
        fixtures = vec![exec.cfg.seed_image.clone()];
    } else if fix_build_ok && !fixtures.is_empty() {
        eprintln!("[afl] image fixtures: {} (fix0 pristine, frozen)", fixtures.len());
    } else {
        let why = match &built {
            Some(Err(e)) => e.to_string(),
            Some(Ok(st)) => format!("exit {st}"),
            None => "builder disabled".to_string(),
        };
        eprintln!(
            "[afl] WARNING: fixture build failed ({why}); running pristine-only"
        );
        fixtures = vec![exec.cfg.seed_image.clone()];
    }

    // The snapshot pool: one booted guest per fixture image.
    //
    // A snapshot pins one filesystem, so a run that draws a different
    // image per round needs a guest per image -- the boot is then paid
    // once per fixture instead of once per round. The guests cost about
    // 300 MB of RSS each, so a machine that cannot hold them all falls
    // back to cold boots for the fixtures it could not start.
    let mut snap_pool: Option<SnapshotPool> = None;
    if snapshot_mode {
        let snapdir = std::path::PathBuf::from(&out_dir).join("snapshots");
        match SnapshotPool::start(&fixtures, &snapdir, |qmp, mon, console, workload, fs| {
            exec.snapshot_qemu_args(fs, qmp, mon, console, workload)
        }) {
            Ok(p) => {
                let live = p.live_count();
                eprintln!(
                    "[afl] snapshot mode: {live}/{} guests up",
                    fixtures.len()
                );
                snap_pool = Some(p);
            }
            Err(e) => {
                eprintln!("[afl] FATAL: snapshot pool: {e}");
                std::process::exit(2);
            }
        }
    }

    // Optional: pin every boot -- the seed pass included -- to one fixture
    // image.
    //
    // Normally the fixtures are drawn per iteration (25% dirty) and the seed
    // pass always runs against the pristine seed, so no single run can answer
    // "how much of this coverage is the image's doing?" -- the same program
    // never runs against two images. Pinning the index turns that into a
    // five-run matrix over one program set, and it is also what a finding's
    // repro wants when the image turned out to matter.
    let force_fixture: Option<usize> = std::env::var("ASTERFUZZ_FIXTURE")
        .ok()
        .filter(|s| !s.is_empty())
        .map(|s| {
            s.parse().unwrap_or_else(|_| {
                eprintln!("[afl] FATAL: ASTERFUZZ_FIXTURE={s} is not a number");
                std::process::exit(2);
            })
        });
    if let Some(i) = force_fixture {
        if i >= fixtures.len() {
            eprintln!(
                "[afl] FATAL: ASTERFUZZ_FIXTURE={i} but only {} fixtures exist",
                fixtures.len()
            );
            std::process::exit(2);
        }
        eprintln!(
            "[afl] image pinned: every boot runs against {}",
            fixtures[i].display()
        );
    }

    let mut rng = StdRng::seed_from_u64(seed);
    // The path pool, built from the same frozen seed the fixtures derive from.
    //
    // Hydra's `istat` step, done once at startup. It is deliberately built from
    // `seed_image` and not from whichever fixture a given iteration will run
    // against: the pool is a *naming* aid, and a perturbed image still has the
    // same names far more often than it has different ones, while parsing five
    // images per round to keep the pool in sync with bytes that are about to be
    // thrown away would buy nothing.
    let pool = std::fs::read(&exec.cfg.seed_image)
        .ok()
        .and_then(|b| image::pool_from_image(&b));
    match &pool {
        Some(p) => eprintln!(
            "[afl] image path pool: {} objects ({} dir, {} non-dir) from {}",
            p.len(),
            p.dirs.len(),
            p.non_dirs.len(),
            exec.cfg.seed_image.display()
        ),
        None => eprintln!(
            "[afl] WARNING: could not parse {} -- path arguments will be invented",
            exec.cfg.seed_image.display()
        ),
    }
    let mut mutator = SysMutator::new(table, 48, pool, kb);

    // The queue of inputs the run kept. This used to be libAFL's `StdState` +
    // `InMemoryCorpus`; with the plugin feedback gone there is nothing for the
    // state to hold that a `Vec` does not, and a `Vec` is what the AFL queue
    // discipline (round-robin over entries, append on keep) wants anyway.
    // How many inputs the run kept. A Vec used to live here, but nothing
    // ever read it back -- the pool below is what mutation draws from -- so
    // the count is the whole state.
    let mut corpus: usize = 0;

    let seeds = load_seeds(&seed_dir);
    eprintln!(
        "[afl] seeds={} iters={} boot_timeout={}s",
        seeds.len(),
        iters,
        exec.cfg.boot_timeout_s
    );
    if seeds.is_empty() {
        eprintln!("[afl] WARNING: no seeds in {seed_dir}; starting from one built-in");
    }

    // Coverage is on iff a dump directory was given. Without it the run is
    // BLIND -- no profiles, nothing kept on novelty, and the faster boot that
    // comes with skipping the dump. A blind run is a legitimate control arm,
    // but it must say so.
    let coverage = exec.cfg.minicov.is_some();
    if !coverage {
        eprintln!(
            "[afl] WARNING: ASTERFUZZ_MINICOV is unset -- running BLIND \
             (no coverage collected, nothing kept on novelty)"
        );
    }
    // Same default as the executor's preflight (engine/src/executor.rs): the
    // rustup toolchain that builds the kernel. A system llvm-profdata is
    // usually older than the kernel's instrumentation and silently parses
    // every blob to zero features.
    let profdata_bin = std::path::PathBuf::from(crate::executor::profdata_path());
    let profdata_ld = std::path::PathBuf::from(crate::executor::profdata_libdir());
    let mut seen_functions: HashSet<u64> = HashSet::new();
    // The feature set is what the keep rule reads (functions + bucketed
    // counters, see parse_profraw_features); the function set is kept beside it
    // because every earlier number in the docs is a function count.
    let mut seen_features: HashSet<u64> = HashSet::new();
    let mut fs_total: usize = 0;
    let mut baseline_functions: usize = 0;
    let mut baseline_features: usize = 0;
    // Rounds whose guest died during the auto-baseline phase. That phase
    // runs before the seed pass, so its deaths are counted nowhere else.
    let mut baseline_deaths = 0u64;
    // A hang is not a death: the guest is stuck rather than gone, and the
    // executor recovers it. Counted over the whole run -- the baseline and
    // seed phases hang too (a FIFO the guest never drains, a model that
    // predicted the wrong blocking call), and a report that said `hangs=0`
    // while the seed pass had hung three times was describing a different
    // run than the one that happened.
    let mut hangs = 0u64;

    // Coverage filtering, both optional and both off by default so a run with
    // neither behaves exactly as before.
    //
    // `ASTERFUZZ_COV_FILTER` keeps only functions whose mangled name contains
    // the string -- `10aster_core2fs` is the length-prefixed v0-mangling form
    // of the crate `aster_core`'s `fs` module, and substring matching on bare
    // words like "fs" is not usable because `2fs` occurs inside generic `core`
    // symbols. `ASTERFUZZ_COV_BASELINE` names a blob from the same ISO whose
    // covered functions are seeded into the seen set before the run starts:
    // the harness mounts the image and recursively lists it on every boot, so
    // without subtracting that boot-shaped baseline the first testcase already
    // looks like it covered 4,654 filesystem functions and every later "new
    // function" is allocator drift.
    //
    // Exiting when a requested baseline cannot be read is deliberate. An
    // unreadable baseline would degrade silently to "no baseline", i.e. every
    // boot looks novel and the run reports a number that means something other
    // than what its command line says.
    let cov_filter = std::env::var("ASTERFUZZ_COV_FILTER")
        .ok()
        .filter(|s| !s.is_empty());
    let cov_baseline = std::env::var("ASTERFUZZ_COV_BASELINE")
        .ok()
        .filter(|s| !s.is_empty());
    // Measurement without steering. Blobs are still dumped and parsed and the
    // coverage numbers are still reported, but a boot that reaches new
    // functions is never marked interesting, so the corpus and the mutation
    // pool stay exactly the seed set -- the selection behaviour of the blind
    // arm. It exists so that "does the signal help?" can be asked of two arms
    // that both produce coverage data; without it the coverage-free arm has no
    // blobs to measure.
    // An empty value is not "set": the run scripts build the engine's
    // environment from `${VAR:-}`-style placeholders, so an unset option
    // arrives as `VAR=`, and `is_ok()` alone would turn every empty variable
    // into an enabled one.
    let cov_measure_only = std::env::var("ASTERFUZZ_COV_MEASURE_ONLY")
        .ok()
        .filter(|s| !s.is_empty())
        .is_some();
    // Finding-driven admission. The coverage signal says "code ran that had
    // not"; the oracle's says "the kernel answered differently than Linux
    // would" -- and every confirmed bug in the ledger arrived by the second
    // signal and none by the first (§1f: 15x the boots bought +2% coverage
    // while findings kept scaling). An input whose boot produced a finding
    // the run has not seen is therefore kept even when it added no feature,
    // so the shape that reached a divergence stays in the queue to be
    // mutated further. Rediscovery does not re-keep: the dedup key gates it,
    // which is the dual-axis rule the Python corpus's vitality decay
    // implements for the same reason.
    //
    // Scope is deliberate. It applies to the guided arm only (coverage on,
    // measure-only off): the blind and measure-only arms are controls whose
    // definition is "nothing is ever kept on novelty", and letting findings
    // keep inputs there would silently change what those arms measure. "0"
    // is the only disable; any other value, empty included, means on.
    let keep_on_finding = std::env::var("ASTERFUZZ_KEEP_ON_FINDING")
        .map(|s| s != "0")
        .unwrap_or(true);
    // Whether the mix between the two classes of mutation is settled from
    // the run's own yield, or pinned at the old hardcoded 0.5. "fixed"
    // pins it, and is what the measurement compares against; anything else
    // leaves it adaptive.
    let adaptive_mix = std::env::var("ASTERFUZZ_MUTATION_MIX")
        .map(|s| s != "fixed")
        .unwrap_or(true);
    // How often a worker takes an input another worker found interesting.
    // The old value was a hardcoded 5; the measurement needs to be able to
    // set it, and 0 means "never share".
    let shared_every: u64 = std::env::var("ASTERFUZZ_SHARED_EVERY")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(5);
    // Auto-minted baselines. §1b's denoised signal exists only when the
    // harness-shaped boot path is pre-spent, and the switch is an env var
    // that is easy to forget: an un-baselined guided run reports +35,666
    // functions on its first boot and the keep rule chases boot noise, which
    // is exactly the regime §2 measured steering losing in. When minicov is
    // on and no explicit ASTERFUZZ_COV_BASELINE is given, the engine boots
    // the empty program once per fixture itself and pre-spends that union --
    // the same blob the manual calibration names. "0" restores the old
    // behaviour.
    let no_auto_baseline = std::env::var("ASTERFUZZ_COV_AUTOBASELINE")
        .map(|s| s == "0")
        .unwrap_or(false);
    let mut auto_baselined = false;

    if coverage {
        eprintln!(
            "[afl] coverage mode: minicov (llvm-profdata={}, ld_path={})",
            profdata_bin.display(),
            profdata_ld.display()
        );
        if let Some(pat) = &cov_filter {
            eprintln!("[afl] coverage filter: names containing {pat:?}");
        }
        match &cov_baseline {
            Some(paths) => {
                // A colon-separated list: every blob's coverage is pre-spent.
                // The calibration phase passes one blob per pool image, which
                // is how image-attributable coverage stops being credited to
                // whichever program happens to run against that image first.
                let mut fn_union: HashSet<u64> = HashSet::new();
                let mut feat_union: HashSet<u64> = HashSet::new();
                let mut total = 0usize;
                let mut n_blobs = 0usize;
                for p in paths.split(':').filter(|s| !s.is_empty()) {
                    let (fns, feats, t, _) = parse_profraw_features(
                        &profdata_bin,
                        &profdata_ld,
                        std::path::Path::new(p),
                        cov_filter.as_deref(),
                    )
                    .unwrap_or_else(|e| {
                        eprintln!("[afl] FATAL: baseline {p} is unreadable: {e}");
                        std::process::exit(2);
                    });
                    total = total.max(t);
                    n_blobs += 1;
                    fn_union.extend(fns);
                    feat_union.extend(feats);
                }
                baseline_functions = fn_union.len();
                baseline_features = feat_union.len();
                fs_total = total;
                seen_functions = fn_union;
                seen_features = feat_union;
                eprintln!(
                    "[afl] coverage baseline: {baseline_functions} functions / \
                     {baseline_features} features from {n_blobs} blob(s) \
                     ({fs_total} match the filter)"
                );
            }
            // No explicit baseline: mint one instead of degrading to the
            // un-baselined regime. The empty program booted once per fixture
            // is exactly the blob `ASTERFUZZ_COV_BASELINE` names (§1c used
            // those boots to measure per-image coverage), coverage is
            // deterministic so the minted union is reproducible, and the cost
            // is one boot per fixture with no oracle and no keep. A pinned
            // fixture (ASTERFUZZ_FIXTURE) baselines only itself, so the
            // `-n 0` calibration runs still leave their pinned image's
            // empty-program blob at mc/1.raw where the scripts harvest it.
            None if !no_auto_baseline => {
                let targets: Vec<usize> = match force_fixture {
                    Some(i) => vec![i],
                    None => (0..fixtures.len()).collect(),
                };
                eprintln!(
                    "[afl] coverage auto-baseline: one empty-program boot per \
                     fixture ({} of {}); not judged, not kept",
                    targets.len(),
                    fixtures.len()
                );
                let mut fn_union: HashSet<u64> = HashSet::new();
                let mut feat_union: HashSet<u64> = HashSet::new();
                let mut n_blobs = 0usize;
                let mut fails = 0u32;
                // Rounds whose guest died during the baseline phase are
                // counted in `baseline_deaths` above, so that the report can
                // account for every recovery.
                for fx in &targets {
                    // The baseline phase is part of the run, so the budget
                    // covers it too.
                    if let Some(d) = deadline {
                        if Instant::now() >= d {
                            eprintln!(
                                "[afl] time budget {}s reached during the \
                                 baseline phase, stopping",
                                time_budget
                            );
                            break;
                        }
                    }
                    let empty = SysInput::new(prog::Prog::default());
                    let r = match run_round(&mut exec, &mut snap_pool, &mut oracle, &empty, *fx, None) {
                        Ok(r) => r,
                        Err(e) => {
                            fails += 1;
                            eprintln!("[afl] baseline boot failed ({fails} in a row): {e}");
                            if fails >= 3 {
                                eprintln!(
                                    "[afl] FATAL: {fails} consecutive launch failures, aborting"
                                );
                                std::process::exit(2);
                            }
                            continue;
                        }
                    };
                    fails = 0;
                    if r.dead {
                        // The guest died during the baseline boot. The next
                        // round recovers it, but the baseline is then missing
                        // this fixture's contribution, so it is said out loud.
                        baseline_deaths += 1;
                        eprintln!("[afl] baseline boot for fixture {fx}: the guest died");
                    }
                    if r.timed_out {
                        hangs += 1;
                        eprintln!("[afl] baseline boot for fixture {fx}: the guest hung");
                    }
                    if let Some(blob) = &r.minicov_blob {
                        let (fns, feats, t, _) = parse_profraw_features(
                            &profdata_bin,
                            &profdata_ld,
                            blob,
                            cov_filter.as_deref(),
                        )
                        .unwrap_or_default();
                        if t > 0 {
                            fs_total = t;
                        }
                        fn_union.extend(fns);
                        feat_union.extend(feats);
                        n_blobs += 1;
                    }
                }
                baseline_functions = fn_union.len();
                baseline_features = feat_union.len();
                seen_functions = fn_union;
                seen_features = feat_union;
                auto_baselined = true;
                eprintln!(
                    "[afl] coverage baseline: {baseline_functions} functions / \
                     {baseline_features} features from {n_blobs} auto-minted \
                     empty-program boot(s) ({fs_total} match the filter)"
                );
                if cov_filter.is_none() {
                    eprintln!(
                        "[afl] WARNING: baseline without a filter; allocator \
                         drift above the baseline can still admit near-duplicates"
                    );
                }
            }
            None if cov_filter.is_some() => eprintln!(
                "[afl] WARNING: coverage filter without a baseline; the harness \
                 path will count as new coverage on every boot"
            ),
            None => {}
        }
        if cov_measure_only {
            eprintln!(
                "[afl] coverage MEASURE-ONLY: blobs are collected and reported, \
                 but novelty never keeps an input"
            );
        }
        if keep_on_finding && !cov_measure_only {
            eprintln!(
                "[afl] keep rule: feature novelty OR a finding new to this run \
                 (ASTERFUZZ_KEEP_ON_FINDING=0 restores coverage-only admission)"
            );
        }
    }

    // Appended to every per-boot feedback line so the union is readable as
    // "fuzzer contribution + boot baseline" without re-deriving it from the
    // startup line.
    let base_note = if cov_baseline.is_some() || auto_baselined {
        format!(", baseline={baseline_functions}")
    } else {
        String::new()
    };


/// Run one round, in whichever mode is active.
///
/// In snapshot mode the round goes to the guest that holds the snapshot of
/// the image the round was drawn against; the filesystem is rewound by the
/// restore, so the round sees the image as it was at the snapshot. A
/// fixture whose guest could not be started falls back to a cold boot, so
/// the run degrades rather than stops.
///
/// `fixture` is the index of the image the round runs against.
fn run_round(
    exec: &mut QemuExec,
    pool: &mut Option<SnapshotPool>,
    oracle: &mut Oracle,
    input: &SysInput,
    fixture: usize,
    lkl_ctx: Option<(&str, &std::path::Path, &std::path::Path, &std::path::Path, &str)>,
) -> Result<executor::RunResult, String> {
    oracle.set_lkl_trace(None);
    let lkl_image = pool
        .as_ref()
        .and_then(|p| p.image(fixture))
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| exec.cfg.seed_image.clone());
    let lkl_job = lkl_ctx.and_then(|(py, script, lib, workdir, tag)| {
        match oracle::LklJob::spawn(py, script, lib, &lkl_image, input, workdir, tag) {
            Ok(j) => Some(j),
            Err(e) => {
                eprintln!("[afl] WARN: LKL spawn failed for {tag}: {e}");
                None
            }
        }
    });
    if let Some(p) = pool.as_mut() {
        if let Some(snap) = p.get(fixture) {
            let r = exec.run_snapshot(snap, input)?;
            // The oracle judges the round against the filesystem as it was
            // *after* the program ran, so the export has to be the one this
            // round produced. A round that timed out, whose guest died, or
            // whose export failed has none, and the post-state checks have
            // to stay silent rather than read an earlier round's bytes.
            oracle.set_post_image(snap.fresh_post_image().map(|p| p.to_path_buf()));
            if let Some(job) = lkl_job {
                match job.finish() {
                    Ok(p) => oracle.set_lkl_trace(Some(p)),
                    Err(e) => eprintln!("[afl] WARN: {e}"),
                }
            }
            return Ok(r);
        }
    }
    // No snapshot for this image: stage it and boot it.
    //
    // The cold boot writes the image the guest mounted back to the target
    // image, so the post-state checks read that file. It has to be named
    // here: the snapshot path above set the oracle's post-image to the
    // snapshot's export, and that pathname would otherwise survive into a
    // round that ran cold and produced no export at all.
    let stage_src = pool
        .as_ref()
        .and_then(|p| p.image(fixture))
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| exec.cfg.seed_image.clone());
    exec.stage_image(&stage_src)
        .map_err(|e| format!("cannot stage {}: {e}", stage_src.display()))?;
    oracle.set_post_image(Some(exec.cfg.target_image.clone()));
    let res = exec.run(input);
    if let Some(job) = lkl_job {
        match job.finish() {
            Ok(p) => oracle.set_lkl_trace(Some(p)),
            Err(e) => eprintln!("[afl] WARN: {e}"),
        }
    }
    res
}

    // Evaluate the seeds first: they are the inputs most likely to produce
    // coverage the fuzzer has never seen, and running them through the loop
    // means the feedback starts with a real novelty history instead of zeros.
    let mut pool: Vec<SysInput> = Vec::new();
    let mut launch_failures = 0u32;
    let mut oracle_failures = 0u32;
    // The background coverage parser. One blob is in flight at a time: the
    // parse of round N overlaps the guest of round N+1.
    let mut cov_parser = CoverageParser::new();
    // The seed whose coverage is still being parsed. The parse runs on a
    // background thread while the next seed's guest works, so the seed's
    // own verdict lands one seed later.
    let mut pending_seed: Option<(usize, usize, SysInput)> = None;
    // The mix of mutations, settled from what the run has measured. The
    // weight it starts from is the old hardcoded 0.5; from there it moves
    // towards whichever class of mutation is actually gaining coverage.
    let mut tuner = tuner::Tuner::default();
    // The corpus the workers share. `None` means this run is on its own,
    // which is the default: a single worker has nobody to share with.
    let mut shared: Option<shared::SharedCorpus> = if shared_dir.is_empty() {
        None
    } else {
        let tag = format!("{worker_id}-{}", std::process::id());
        match shared::SharedCorpus::open(std::path::Path::new(&shared_dir), true, &tag) {
            Ok(sc) => {
                eprintln!(
                    "[afl] worker {worker_id}: shared corpus at {}",
                    sc.dir().display()
                );
                Some(sc)
            }
            Err(e) => {
                eprintln!("[afl] FATAL: cannot open the shared corpus {shared_dir}: {e}");
                std::process::exit(2);
            }
        }
    };
    // The coverage map the workers share.
    //
    // The corpus above is one shared directory already, but the coverage
    // map was per worker: a feature another worker had reached was still
    // novel to this one, so this worker kept an input that reached it, and
    // the corpus grew to 43-47% more programs than the run needed for the
    // same feature set. The shared map is the union of what every worker
    // has seen, so an input that reached nothing new *to the campaign* is
    // not kept again.
    //
    // It is off by default and turned on with ASTERFUZZ_SHARED_MAP=1, so
    // the old behaviour stays the default and the two can be compared.
    let shared_map = std::env::var("ASTERFUZZ_SHARED_MAP")
        .map(|s| s != "0")
        .unwrap_or(false);
    let mut shared_features: Option<shared::SharedFeatures> = if shared_map && !shared_dir.is_empty() {
        let tag = format!("{worker_id}-{}", std::process::id());
        Some(shared::SharedFeatures::open(
            std::path::Path::new(&shared_dir),
            &tag,
        ))
    } else {
        None
    };
    // The baseline is pre-spent: every worker has it from the first
    // second, so it goes into the shared map too. Without this the first
    // round of every worker would be told it discovered the whole baseline
    // and the input carrying it would be kept once per worker.
    if let Some(sf) = shared_features.as_mut() {
        sf.seed(&seen_features);
    }
    let mut shared_published: u64 = 0;
    let mut shared_taken: u64 = 0;
    // The publication policy: what is worth handing to the other workers.
    //
    // This is a separate question from what the shared map knows. The map
    // answers "has this feature been covered"; the policy answers "is this
    // input worth another worker's boot". The default is the old rule --
    // publish what reached something nobody had reached -- and the other
    // two policies exist so the question can be measured instead of
    // argued about.
    let publish_policy = shared::PublishPolicy::from_env();
    let diversity_percent = shared::publish_diversity_percent();
    // Every round this worker has judged. The diversity policy uses it as
    // the denominator, so the share it publishes is a share of the rounds
    // and not a share of the corpus.
    let mut diversity_counter: u64 = 0;
    // What came of mutating the inputs the workers handed to each other.
    let mut yield_stats = YieldStats::default();
    // Rounds whose guest died, in the seed pass. The seed pass is counted
    // separately because it runs before the mutation loop's counter exists;
    // a campaign that lost a guest to a panic in the seed pass is not a
    // clean run and must say so.
    let mut seed_deaths = 0u64;
    for (si, s) in seeds.into_iter().enumerate() {
        // The budget covers the whole run, and the seed pass is part of it.
        // The deadline used to be checked only inside the mutation loop, so
        // a run with 33 seeds spent the whole seed pass before the clock was
        // consulted at all: `-t 5` ran for 217s and stopped "after 0 boots",
        // and `-t 600` overshot by the seed pass's 215s. The overshoot is
        // unbounded -- it grows with the number of seeds -- and a budget
        // that can be overrun by 43x is not a budget.
        if let Some(d) = deadline {
            if Instant::now() >= d {
                eprintln!(
                    "[afl] time budget {}s reached during the seed pass, after \
                     {} seed(s), stopping",
                    time_budget, si
                );
                break;
            }
        }
        // The seed pass runs against the pristine image unless the run
        // pins a fixture, so the fixture index is 0 or the pinned one.
        let seed_fixture = force_fixture.unwrap_or(0);
        let seed_tag = format!("seed{si}");
        let lkl_ctx = lkl_lib.as_deref().map(|lib| {
            (
                lkl_python.as_str(),
                lkl_replay_script.as_path(),
                lib,
                std::path::Path::new(&out_dir),
                seed_tag.as_str(),
            )
        });
        let r = match run_round(&mut exec, &mut snap_pool, &mut oracle, &s, seed_fixture, lkl_ctx) {
            Ok(r) => r,
            Err(e) => {
                // Consecutive launch failures mean the environment is broken
                // (an image still locked, say), not that the seeds are bad.
                // Bailing beats grinding the budget through boots that never
                // happened and reporting the result as a coverage plateau.
                launch_failures += 1;
                eprintln!("[afl] run failed ({launch_failures} in a row): {e}");
                if launch_failures >= 3 {
                    eprintln!("[afl] FATAL: {launch_failures} consecutive launch failures, aborting");
                    std::process::exit(2);
                }
                continue;
            }
        };
        launch_failures = 0;
        if r.dead {
            // The guest died during the seed round. The next round recovers
            // it; the count is reported so a campaign that died in the seed
            // pass is not silently reported as a clean run.
            seed_deaths += 1;
            eprintln!("[afl] seed{si}: the guest died during the round");
        }
        if r.timed_out {
            hangs += 1;
            eprintln!("[afl] seed{si}: the guest hung during the round");
        }
        // The previous seed's coverage was parsed on a background thread
        // while this seed's guest ran, so it is ready now.
        //
        // The seed's own verdict lands one seed later, which is the same
        // arrangement the mutation loop uses: the input is judged, then it
        // is kept, and the judging happens as soon as the parse is done.
        if let Some((psi, pops, pseed)) = pending_seed.take() {
            let (fns, feats, total, ids) = if coverage {
                cov_parser
                    .take()
                    .unwrap_or_else(|| (HashSet::new(), HashSet::new(), 0, HashSet::new()))
            } else {
                (HashSet::new(), HashSet::new(), 0, HashSet::new())
            };
            if total > 0 {
                fs_total = total;
            }
            // Novelty is counted in features (bucketed counters), not in
            // functions: a branch taken for the first time inside a function
            // the run already knew is a new feature and was invisible before.
            let mut gained = 0;
            for f in feats {
                if seen_features.insert(f) {
                    gained += 1;
                }
            }
            for h in fns {
                seen_functions.insert(h);
            }
            let is_int = gained > 0 && !cov_measure_only;
            let feedback_disp = if coverage {
                format!(
                    "+feat={gained} (fns={} feats={}{base_note})",
                    seen_functions.len(),
                    seen_features.len()
                )
            } else {
                String::from("+blind")
            };
            eprintln!("[afl] seed{psi} ops={pops} {feedback_disp} kept={is_int}");
            if is_int {
                corpus += 1;
                // A kept seed goes into the corpus queue with the feature
                // set it reached, so `tools/cmin.py` can distil it.
                write_queue_entry(&queue_dir, &format!("{queue_tag}-seed{psi}"), &pseed, &ids);
            }
        }
        // Per-seed tags rather than one shared "seed": a shared tag makes each
        // seed's console overwrite the previous one's, after which no claim
        // about an individual seed can be checked against what it printed.
        let tag = format!("seed{si}");
        // The seed's findings are recorded, not dropped. They used to be
        // thrown away here (`Ok(_) => ...`), and the seeds are never re-run
        // -- the mutation loop registers every seed's key up front, so an
        // input with that key is skipped -- so the loss was permanent. The
        // seeds are also the only inputs a human wrote, which makes them
        // the likeliest to trip a real bug.
        //
        // The image is passed too. It used to be `None`, which made the
        // bridge fall back to the pristine seed tree with `strict_image`
        // off: the errno matrix -- the layer that carries this run --
        // needs a model and a strict image, so the seed pass could not
        // report a single errno divergence.
        match oracle.check(
            &s,
            &r.console,
            &tag,
            r.timed_out,
            r.dur,
            Some(&fixtures[seed_fixture]),
            seed_fixture != 0,
        ) {
            Ok(fs) => {
                oracle_failures = 0;
                record_findings(&mut dedup, &mut all_findings, &mut known_findings,
                                &baseline, &out_dir, &fs, &s, &tag);
            }
            Err(e) => {
                oracle_failures += 1;
                eprintln!(
                    "[afl] oracle failed on seed{si} ({oracle_failures} in a row): {e}"
                );
                if oracle_failures >= 3 {
                    eprintln!(
                        "[afl] FATAL: {oracle_failures} consecutive oracle failures, aborting"
                    );
                    std::process::exit(2);
                }
            }
        }
        pending_seed = Some((si, s.prog.syscalls.len(), s.clone()));
        pool.push(s);
        // Hand this seed's coverage blob to the background parser. It is
        // parsed while the next seed's guest runs.
        if coverage {
            if let Some(blob) = &r.minicov_blob {
                cov_parser.start(&profdata_bin, &profdata_ld, blob, cov_filter.as_deref());
            }
        }
    }
    // The last seed's coverage was handed to the parser but no seed
    // follows to collect it, so it is collected here.
    if let Some((psi, pops, pseed)) = pending_seed.take() {
        let (fns, feats, total, ids) = if coverage {
            cov_parser
                .take()
                .unwrap_or_else(|| (HashSet::new(), HashSet::new(), 0, HashSet::new()))
        } else {
            (HashSet::new(), HashSet::new(), 0, HashSet::new())
        };
        if total > 0 {
            fs_total = total;
        }
        let mut gained = 0;
        for f in feats {
            if seen_features.insert(f) {
                gained += 1;
            }
        }
        for h in fns {
            seen_functions.insert(h);
        }
        let is_int = gained > 0 && !cov_measure_only;
        let feedback_disp = if coverage {
            format!(
                "+feat={gained} (fns={} feats={}{base_note})",
                seen_functions.len(),
                seen_features.len()
            )
        } else {
            String::from("+blind")
        };
        eprintln!("[afl] seed{psi} ops={pops} {feedback_disp} kept={is_int}");
        if is_int {
            corpus += 1;
            write_queue_entry(&queue_dir, &format!("{queue_tag}-seed{psi}"), &pseed, &ids);
        }
    }
    if pool.is_empty() {
        if deadline.map(|d| Instant::now() >= d).unwrap_or(false) {
            // The budget ran out before the first seed was booted. That is
            // not a broken corpus; it is a run that had no time to start.
            eprintln!(
                "[afl] time budget {}s reached before any seed was booted",
                time_budget
            );
            return;
        }
        eprintln!("[afl] FATAL: nothing to mutate");
        std::process::exit(2);
    }
    eprintln!(
        "[afl] seed pass done: corpus={corpus} {}",
        if coverage {
            format!("funcs={} feats={}", seen_functions.len(), seen_features.len())
        } else {
            String::from("blind")
        }
    );

    // Deaths in the mutation loop, counted separately from the baseline and
    // seed phases so that the three add up to the executor's total.
    let mut loop_deaths = 0u64;
    // Rounds whose guest died are counted by the executor, which sees every
    // phase of the run: the baseline phase, the seed pass and the mutation
    // loop. A death is not a hang: the guest is gone rather than stuck, and
    // the engine recovers it.
    let mut keys: HashSet<u64> = HashSet::new();
    // Every seed's key, not just the first: a mutation that rebuilds a byte
    // identical copy of seed #3 passes a one-element prelude and costs a full
    // boot to be told nothing. The seed pass already ran all of them, so all
    // of their keys belong here.
    for s in &pool {
        keys.insert(s.key());
    }
    // Round-robin cursor over the pool (AFL's queue walk). `ASTERFUZZ_SCHEDULE=random`
    // restores the old tail-biased draw, so the schedule itself can be A/B'd.
    let mut pool_cursor = 0usize;
    let schedule_random = std::env::var("ASTERFUZZ_SCHEDULE")
        .map(|s| s == "random")
        .unwrap_or(false);
    if schedule_random {
        eprintln!("[afl] schedule: random (pre-AFL tail-biased draw)");
    }
    // The round whose coverage is still being parsed. The parse is the only
    // expensive step that does not need the guest, so it runs on its own
    // thread while the next round's guest works.
    let mut pending: Option<PendingRound> = None;

    for i in 0..iters {
        if let Some(d) = deadline {
            if Instant::now() >= d {
                eprintln!(
                    "[afl] time budget {}s reached after {} boots, stopping",
                    time_budget, i
                );
                break;
            }
        }

        // Settle the previous round.
        //
        // The coverage parse of the previous round's blob has been running
        // on its own thread while this round's guest was busy, so by now it
        // is usually done. Waiting for it here is free.
        //
        // The bookkeeping is deliberately one round behind the guest: the
        // input is only kept once its own coverage has been parsed. That is
        // what the AFL queue does too -- an entry is mutated after it has
        // been judged, not before -- so nothing about the search changes,
        // only the order the two halves run in.
        settle_round(
            &mut cov_parser,
            &mut pending,
            coverage,
            &mut fs_total,
            &mut seen_features,
            &mut seen_functions,
            cov_measure_only,
            keep_on_finding,
            &base_note,
            &mut corpus,
            &mut pool,
            &mut shared,
            &mut shared_published,
            &mut tuner,
            &queue_dir,
            &queue_tag,
            &mut shared_features,
            publish_policy,
            diversity_percent,
            &mut diversity_counter,
            &mut yield_stats,
        );
        // The mix of mutations is settled from the run's own yield.  The
        // tuner only moves once its window is full, and then it moves a
        // little.  It is consulted here, once per round, because a weight
        // that is only settled at the end of the run settles nothing: the
        // rounds it would have changed have already been run.
        if adaptive_mix {
            if let Some(a) = tuner.adjust(mutator.structural_weight()) {
                mutator.set_structural_weight(a.weight);
                eprintln!(
                    "[afl] mutation mix: structural {:.2} (was {:.2}; structural {} rounds {} gains at {:.3}/round, argument {} rounds {} gains at {:.3}/round)",
                    a.weight,
                    a.from,
                    a.rounds[0],
                    a.gains[0],
                    a.rates[0],
                    a.rounds[1],
                    a.gains[1],
                    a.rates[1],
                );
            }
        }
        // Image first: which filesystem this input runs against is drawn
        // before the program is mutated, and it stays fixed while the
        // program's mutation steps run. Zero means the pristine seed; anything
        // else is one of the frozen fixtures. A pinned index skips the draw --
        // the image dimension is then held constant on purpose.
        let fx = force_fixture.unwrap_or_else(|| {
            if fixtures.len() > 1 && rng.random_bool(P_DIRTY) {
                1 + rng.random_range(0..(fixtures.len() - 1) as u64) as usize
            } else {
                0
            }
        });
        // Every so often, take an input another worker found interesting and
        // mutate *that* instead of this worker's own pool. Without this,
        // each worker explores its own neighbourhood and the run is N
        // fuzzers side by side rather than one campaign. The input joins
        // this worker's pool too, so it is not replayed once and forgotten.
        // A flag for whether the parent of this round came from the shared
        // corpus. It is what the mutation-yield metric is about: the
        // question is not how many inputs the workers handed over, but
        // what came of mutating them.
        let mut parent_from_shared = false;
        if let Some(sc) = shared.as_mut() {
            // A divisor of zero panics, so "never share" is a separate
            // case rather than a remainder against zero.
            let take_shared = shared_every > 0 && i % shared_every == 0;
            if take_shared {
                // The shared map is consulted here, for *scheduling*: the
                // candidates are scored by how rare the code they reached
                // is in the campaign, and the rarest is taken. This is the
                // map doing what it is good at -- telling the campaign
                // where the unexplored code is -- without being asked to
                // decide what is worth publishing.
                //
                // With no map the counts are absent and the oldest
                // candidate is taken, which is the queue walk the engine
                // has always done.
                let counts = shared_features.as_mut().map(|sf| sf.counts().clone());
                if let Some((si, _feats)) = sc.take_rarest(counts.as_ref()) {
                    shared_taken += 1;
                    parent_from_shared = true;
                    pool.push(si.clone());
                }
            }
        }
        // Image drawn and fixed; then the parent (AFL queue walk).
        let (parent_idx, base) = if schedule_random {
            pick_random(&pool, &mut rng)
        } else {
            pick_queue(&pool, &mut pool_cursor)
        };
        let mut inp = base.clone();
        let nsteps = 1 + rng.random_range(0..3);
        let mut changed = false;
        for _ in 0..nsteps {
            // AFL's splice, in the discrete program space: re-issue a call the
            // *donor* made, rebuilt from this program's own state so the result
            // stays executable (the donor's variable indices mean nothing
            // here). Shapes are what unlock code (§1b), and this is the only
            // operator that moves a shape between lineages instead of re-rolling
            // one -- the compound programs that gained the most came from
            // mutating diverse seeds, not from re-rolling a clone.
            let donor = if pool.len() >= 2 && rng.random_bool(0.3) {
                Some(rng.random_range(0..pool.len()))
            } else {
                None
            };
            // A splice moves a shape between lineages, so it counts as a
            // structural mutation for the tuner.
            let (res, class) = match donor {
                Some(j) => (
                    mutator.splice_from(&mut rng, &mut inp.prog, &pool[j].prog),
                    mutator::MutClass::Structural,
                ),
                None => mutator.mutate_once(&mut rng, &mut inp.prog),
            };
            if res == libafl::mutators::MutationResult::Mutated {
                changed = true;
                // The tuner learns which class of mutation is paying from
                // the coverage the round that used it produced.
                tuner.note_class(class);
            }
        }
        if adaptive_mix && i % 32 == 31 {
            // What the tuner has seen so far, so a run that never adjusts can
            // be told apart from a run whose tuner is not being fed.
            eprintln!(
                "[afl] tuner: {} rounds seen (structural {}, argument {}), {} gains (structural {}, argument {})",
                tuner.seen().0 + tuner.seen().1,
                tuner.seen().0,
                tuner.seen().1,
                tuner.gained().0 + tuner.gained().1,
                tuner.gained().0,
                tuner.gained().1,
            );
        }
        if !changed {
            continue;
        }
        // A program identical to one already in the pool costs a 25-second
        // boot and teaches the feedback nothing.
        if !keys.insert(inp.key()) {
            continue;
        }
        let iter_tag = format!("int{i}");
        let lkl_ctx = lkl_lib.as_deref().map(|lib| {
            (
                lkl_python.as_str(),
                lkl_replay_script.as_path(),
                lib,
                std::path::Path::new(&out_dir),
                iter_tag.as_str(),
            )
        });
        let r = match run_round(&mut exec, &mut snap_pool, &mut oracle, &inp, fx, lkl_ctx) {
            Ok(r) => r,
            Err(e) => {
                launch_failures += 1;
                eprintln!("[afl] run failed ({launch_failures} in a row): {e}");
                if launch_failures >= 3 {
                    eprintln!("[afl] FATAL: {launch_failures} consecutive launch failures, aborting");
                    break;
                }
                continue;
            }
        };
        launch_failures = 0;
        if r.timed_out {
            hangs += 1;
        }
        if r.dead {
            // The guest died during the round: a kernel panic, or QEMU
            // losing the machine. This is not a hang -- the guest is gone.
            // The next round recovers it by relaunching QEMU with
            // `-loadvm`, so the campaign goes on.
            eprintln!("[afl] it{i}: the guest died during the round");
            loop_deaths += 1;
        }
        // The coverage of this round is parsed on a background thread while
        // the next round's guest works; the bookkeeping that depends on it
        // happens at the top of the next round.

        // Forensics for every executed input, kept or not: the program and the
        // console so a behaviour claim can be checked against what the guest
        // actually printed. (Each boot's coverage profile is kept in the
        // minicov directory, so a coverage claim can be re-derived offline.)
        let tag = format!("int{i}");
        let _ = inp.to_file(std::path::Path::new(&out_dir).join(format!("{tag}.prog")));
        let _ = std::fs::write(
            std::path::Path::new(&out_dir).join(format!("{tag}.console")),
            &r.console,
        );

        // The oracle is not gated on coverage.  A bug that the coverage map has
        // already seen is still a bug, and gating here meant a divergence was
        // only ever reported if it happened to arrive on an input that also
        // set a new edge -- which is a property of the fuzzer's luck, not of
        // the kernel.  The seed pass has always run unconditionally.
        //
        // It also runs *before* the keep decision now, not after it: the
        // verdict it returns is half of what "interesting" means below, so
        // the order is load-bearing rather than cosmetic.
        let fs = match oracle.check(
            &inp,
            &r.console,
            &tag,
            r.timed_out,
            r.dur,
            Some(&fixtures[fx]),
            fx != 0,
        ) {
            Ok(fs) => {
                oracle_failures = 0;
                fs
            }
            Err(e) => {
                oracle_failures += 1;
                eprintln!("[afl] oracle failed ({oracle_failures} in a row): {e}");
                if oracle_failures >= 3 {
                    eprintln!(
                        "[afl] FATAL: {oracle_failures} consecutive oracle failures, aborting"
                    );
                    std::process::exit(2);
                }
                Vec::new()
            }
        };
        let novel = record_findings(&mut dedup, &mut all_findings, &mut known_findings,
                                   &baseline, &out_dir, &fs, &inp, &tag);

        // The keep rule is applied one round later, when this round's
        // coverage has been parsed. What is decided here is only the
        // finding half -- the oracle's verdict is not gated on coverage,
        // and it is already in hand.
        //
        // The keep rule has two halves: feature novelty is the coverage
        // signal's half; a finding new to this run is the oracle's half,
        // and it is the half every confirmed bug has actually arrived by
        // (the ledger's own A/Bs never measured the coverage half moving
        // an outcome). Blind and measure-only arms are excluded on
        // purpose: their definition is "nothing is ever kept on novelty",
        // and findings keeping inputs there would change what the control
        // arms measure.
        pending = Some(PendingRound {
            index: i,
            parent_idx,
            nsteps,
            fixture: fx,
            input: inp.clone(),
            novel,
            parent_from_shared,
        });

        // Hand this round's coverage blob to the background parser. It is
        // parsed while the next round's guest runs, and collected at the
        // top of that round.
        if coverage {
            if let Some(blob) = &r.minicov_blob {
                cov_parser.start(&profdata_bin, &profdata_ld, blob, cov_filter.as_deref());
            }
        }

        // Publish this worker's features to the shared map. Every round
        // would be a rewrite of a file that grows to thousands of ids, and
        // the other workers only need the map to be roughly current: they
        // use it to decide whether an input reached something *new*, and a
        // round or two of lag costs one duplicate keep at worst.
        if let Some(sf) = shared_features.as_ref() {
            if (i + 1) % 5 == 0 {
                sf.flush();
            }
        }

        if (i + 1) % 5 == 0 || i + 1 == iters {
            let secs = t0.elapsed().as_secs_f64();
            if coverage {
                // `dumps` is here because "funcs" is a number that looks
                // meaningful either way. Without it, a run whose dumps are all
                // failing reports a flat, plausible coverage curve; with it,
                // the same run reports funcs=N dumps=0, which is obviously
                // broken to anyone reading the line.
                eprintln!(
                    "[afl] [{:>4}/{}] t={:.0}s corpus={} findings={} funcs={} feats={} hangs={} deaths={} dumps={}/{} {:.1}s/exec",
                    i + 1,
                    total_disp,
                    secs,
                    corpus,
                    dedup.distinct(),
                    seen_functions.len(),
                    seen_features.len(),
                    hangs,
                    exec.guest_deaths,
                    exec.minicov_dumps,
                    exec.minicov_dumps + exec.minicov_misses,
                    secs / (i + 1) as f64
                );
            } else {
                eprintln!(
                    "[afl] [{:>4}/{}] t={:.0}s corpus={} findings={} blind hangs={} {:.1}s/exec",
                    i + 1,
                    total_disp,
                    secs,
                    corpus,
                    dedup.distinct(),
                    hangs,
                    secs / (i + 1) as f64
                );
            }
        }
    }

    // Settle the last round. Its coverage was handed to the background
    // parser but there is no next round to collect it, so it is collected
    // here. Without this the final round's coverage would never be counted
    // and the run would report one round less coverage than it measured.
    settle_round(
        &mut cov_parser,
        &mut pending,
        coverage,
        &mut fs_total,
        &mut seen_features,
        &mut seen_functions,
        cov_measure_only,
        keep_on_finding,
        &base_note,
        &mut corpus,
        &mut pool,
        &mut shared,
        &mut shared_published,
        &mut tuner,
        &queue_dir,
        &queue_tag,
        &mut shared_features,
        publish_policy,
        diversity_percent,
        &mut diversity_counter,
        &mut yield_stats,
    );
    // The last flush: the worker has to publish the features it found in
    // its final rounds, or the other workers never learn about them.
    if let Some(sf) = shared_features.as_ref() {
        sf.flush();
    }


    if coverage {
        // The wall clock and the rates that depend on it.
        //
        // Coverage per second is the metric that says whether a change
        // helped: a run that covers more in the same time is better, and a
        // run that covers the same in less time is better. The counts
        // alone cannot tell the two apart, because a slower host produces
        // the same counts from fewer executions.
        let wall_s = t0.elapsed().as_secs_f64();
        let exec_per_s = if wall_s > 0.0 {
            exec.boots as f64 / wall_s
        } else {
            0.0
        };
        let fuzzer_added_features_per_s = if wall_s > 0.0 {
            seen_features.len().saturating_sub(baseline_features) as f64 / wall_s
        } else {
            0.0
        };
        // `functions_covered` / `features_covered` are the unions the run saw,
        // baseline included when one was loaded; `fuzzer_added*` is each union
        // minus its baseline, i.e. what the testcases reached that the harness
        // and the image pool do not reach on their own. `filtered_total` is the
        // denominator the blob declares (`--all-functions` rows matching the
        // filter) so the fraction has a stated base instead of a remembered
        // constant. Features are the keep rule's unit (bucketed counters);
        // functions are reported because every earlier number is one.
        eprintln!(
            "\n[afl] done: boots={} corpus={} distinct_findings={} known_divergences={} functions_covered={} \
             fuzzer_added={} features_covered={} fuzzer_added_features={} filtered_total={} \
             baseline={} baseline_features={} coverage_dumps={}/{} hangs={} deaths={} seed_deaths={} baseline_deaths={} loop_deaths={} recoveries={} \
             wall_s={:.1} exec_per_s={:.2} fuzzer_added_features_per_s={:.1}",
            exec.boots,
            corpus,
            dedup.distinct(),
            known_findings.len(),
            seen_functions.len(),
            seen_functions.len().saturating_sub(baseline_functions),
            seen_features.len(),
            seen_features.len().saturating_sub(baseline_features),
            fs_total,
            baseline_functions,
            baseline_features,
            exec.minicov_dumps,
            exec.minicov_dumps + exec.minicov_misses,
            hangs,
            exec.guest_deaths,
            seed_deaths,
            baseline_deaths,
            loop_deaths,
            exec.guest_recoveries,
            wall_s,
            exec_per_s,
            fuzzer_added_features_per_s,
        );

        // A run that produced no coverage at all must not report a coverage
        // figure as if it meant something. Exiting non-zero makes it
        // impossible for a caller -- or a person reading a log -- to mistake
        // "the plumbing never worked" for "the code was already covered".
        if exec.minicov_dumps == 0 {
            eprintln!(
                "[afl] FATAL: minicov was requested but no boot produced a \
                 coverage blob; functions_covered={} is not a measurement.",
                seen_functions.len()
            );
            std::process::exit(3);
        }
    } else {
        eprintln!(
            "\n[afl] done: boots={} corpus={} distinct_findings={} known_divergences={} \
             (BLIND: no coverage collected)",
            exec.boots,
            corpus,
            dedup.distinct(),
            known_findings.len()
        );
    }

    // The per-oracle scoreboard: which oracles ran, which were gated off,
    // and which of them found something. Without it "no findings" is
    // ambiguous -- it does not say whether the oracles looked at all.
    //
    // Printed outside the coverage branch because it is about the oracle,
    // not about coverage: a blind run has oracles too.
    oracle::print_oracle_scoreboard(&oracle.status_tally);

    // What the shared corpus did for this worker. Reported per worker so
    // the exchange is visible: a worker that published nothing is not
    // taking part, and a worker that took nothing is not benefiting.
    //
    // The two rates answer the questions the corpus numbers cannot. The
    // retake rate is the share of the draws that were a re-run of an input
    // this worker had already executed -- a high rate means the shared
    // corpus is small and being drawn over, not explored. The contention
    // rate is the share of the draws that were inputs another worker was
    // running at the same time -- two workers spending the same boot on
    // the same program.
    if let Some(sc) = shared.as_ref() {
        let stats = sc.stats();
        eprintln!(
            "[afl] shared: worker {worker_id} published {shared_published}, took {shared_taken} \
             retakes={} ({:.1}%) contended={} ({:.1}%)",
            stats.retaken,
            stats.retake_rate() * 100.0,
            stats.contended,
            stats.contention_rate() * 100.0,
        );
    }
    // What came of mutating the shared inputs, against what came of
    // mutating the worker's own.
    //
    // The two yields are the answer to "was the shared corpus worth it". A
    // shared input that leads to new coverage as often as a local one is
    // pulling its weight; one that never leads anywhere is a boot spent on
    // a program the worker has already seen.
    if shared_taken > 0 || yield_stats.local_parent_rounds > 0 {
        eprintln!(
            "[afl] yield: shared_parent_rounds={} shared_parent_novel={} shared_parent_campaign_novel={} \
             shared_yield={:.1}% local_parent_rounds={} local_parent_novel={} local_yield={:.1}%",
            yield_stats.shared_parent_rounds,
            yield_stats.shared_parent_novel,
            yield_stats.shared_parent_campaign_novel,
            yield_stats.shared_yield() * 100.0,
            yield_stats.local_parent_rounds,
            yield_stats.local_parent_novel,
            yield_stats.local_yield() * 100.0,
        );
    }

    // The snapshot guests are still running; stop them before the process
    // goes away, so the next run does not find their disks locked.
    if let Some(p) = snap_pool.as_mut() {
        p.shutdown();
    }
    for (k, v) in dedup.counts() {
        eprintln!("      {k}  x{v}");
    }
}

/// Run N workers and wait for them.
///
/// The workers are the same binary with `-worker-id` and `-worker-count`
/// set, each with its own output directory. The scheduler's job is to
/// start them, keep them alive, and report what happened.
///
/// A worker that dies is *restarted*, up to a limit. That is the whole
/// point of running workers under a scheduler: a worker that hit a guest
/// panic and exited would otherwise take its share of the campaign with
/// it. The restarted worker picks the corpus back up from the shared
/// directory, so nothing it found is lost.
///
/// The scheduler does not merge the workers' coverage maps. Each worker
/// has its own, and the shared corpus is what carries the information
/// between them -- an input that found something new is in the shared
/// directory, and the other workers will replay it.
fn run_scheduler(args: &[String], workers: usize, out_dir: &str) -> i32 {
    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("[afl] FATAL: cannot find my own executable: {e}");
            return 2;
        }
    };
    // The shared corpus directory. It lives beside the workers' output so
    // that a run is self-contained: one directory to look at afterwards.
    let shared = std::path::PathBuf::from(out_dir).join("shared");
    if let Err(e) = std::fs::create_dir_all(&shared) {
        eprintln!("[afl] FATAL: cannot create {}: {e}", shared.display());
        return 2;
    }

    // How many times a worker may be restarted before the scheduler gives
    // up on it. A worker that dies every time is not going to recover, and
    // restarting it forever would spin.
    const MAX_RESTARTS: u32 = 8;

    let mut children: Vec<Option<std::process::Child>> = (0..workers).map(|_| None).collect();
    let mut restarts: Vec<u32> = vec![0; workers];
    let mut exits: Vec<Option<i32>> = vec![None; workers];
    let t0 = Instant::now();

    // The worker's command line is the scheduler's command line with the
    // scheduler's own flags replaced. `-out` and `-workers` are dropped and
    // re-added, because the scheduler's `-out` is the run root and each
    // worker needs its own directory under it: the round artifacts are
    // named by round number and would collide.
    let worker_args: Vec<String> = {
        let mut v: Vec<String> = Vec::new();
        let mut i = 0usize;
        while i < args.len() {
            let k = &args[i];
            if k == "-out" || k == "-workers" || k == "-worker-id" || k == "-worker-count"
                || k == "-shared"
            {
                i += 2;
                continue;
            }
            v.push(k.clone());
            i += 1;
        }
        v
    };

    let spawn = |id: usize, children: &mut Vec<Option<std::process::Child>>| -> std::io::Result<()> {
        let mut cmd = std::process::Command::new(&exe);
        cmd.args(&worker_args);
        // The scheduler's own flags are replaced by the worker's identity.
        cmd.arg("-worker-id");
        cmd.arg(id.to_string());
        cmd.arg("-worker-count");
        cmd.arg(workers.to_string());
        cmd.arg("-shared");
        cmd.arg(shared.to_string_lossy().to_string());
        // Each worker needs its own output directory: the round artifacts
        // are named by round number and would collide.
        cmd.arg("-out");
        cmd.arg(std::path::PathBuf::from(out_dir).join(format!("w{id}")));
        let child = cmd.spawn()?;
        children[id] = Some(child);
        Ok(())
    };

    for id in 0..workers {
        if let Err(e) = spawn(id, &mut children) {
            eprintln!("[afl] FATAL: cannot start worker {id}: {e}");
            return 2;
        }
    }
    eprintln!(
        "[afl] scheduler: {workers} workers, shared corpus at {}",
        shared.display()
    );

    // Wait for the workers, restarting the ones that die.
    loop {
        let mut alive = 0usize;
        for id in 0..workers {
            let Some(child) = children[id].as_mut() else {
                continue;
            };
            match child.try_wait() {
                Ok(Some(status)) => {
                    let code = status.code().unwrap_or(-1);
                    exits[id] = Some(code);
                    children[id] = None;
                    if code == 0 {
                        // The worker finished its budget. Restarting it would
                        // run the whole budget again, so the campaign would
                        // do N times the work it was asked for.
                        eprintln!("[afl] scheduler: worker {id} finished");
                        continue;
                    }
                    // The worker died. Restarting it is the point of the
                    // scheduler: a worker that hit a guest panic and exited
                    // would otherwise take its share of the campaign with
                    // it. The restarted worker picks the corpus back up
                    // from the shared directory.
                    if restarts[id] < MAX_RESTARTS {
                        restarts[id] += 1;
                        eprintln!(
                            "[afl] scheduler: worker {id} exited with {code}, restarting ({}/{})",
                            restarts[id], MAX_RESTARTS
                        );
                        match spawn(id, &mut children) {
                            Ok(()) => alive += 1,
                            Err(e) => {
                                eprintln!("[afl] scheduler: cannot restart worker {id}: {e}");
                            }
                        }
                    } else {
                        eprintln!(
                            "[afl] scheduler: worker {id} exited with {code}, not restarting ({} restarts already)",
                            restarts[id]
                        );
                    }
                }
                Ok(None) => alive += 1,
                Err(e) => {
                    eprintln!("[afl] scheduler: cannot wait for worker {id}: {e}");
                    children[id] = None;
                }
            }
        }
        if alive == 0 {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }

    let secs = t0.elapsed().as_secs_f64();
    let failed: Vec<usize> = (0..workers).filter(|&i| exits[i] != Some(0)).collect();
    eprintln!(
        "[afl] scheduler: {workers} workers done in {secs:.1}s, {} of them exited non-zero",
        failed.len()
    );
    for &id in &failed {
        eprintln!("[afl] scheduler: worker {id} last exit code {:?}", exits[id]);
    }
    if failed.is_empty() {
        0
    } else {
        1
    }
}

/// Pick a parent the way AFL walks its queue: every entry gets a turn, in
/// order, and new entries are appended.
///
/// The rule this replaced (kept for `ASTERFUZZ_SCHEDULE=random`) drew a parent
/// uniformly and, half the time, from the last four entries -- "recently
/// interesting" as a proxy for energy. Measured against the arms in §1b, that
/// proxy was backwards: every fs gain came from a *seed* parent, and the ten
/// iterations that ran on coverage-kept clones gained nothing at all, so pool
/// growth kept spending budget on diversity the search had stopped using.
/// Cycling the queue keeps the seeds in rotation forever while still giving
/// each kept input its turn.
fn pick_queue(pool: &[SysInput], cursor: &mut usize) -> (usize, SysInput) {
    let i = *cursor % pool.len();
    *cursor += 1;
    (i, pool[i].clone())
}

/// The pre-AFL rule: uniform over the pool, half the time from the tail.
fn pick_random(pool: &[SysInput], rng: &mut StdRng) -> (usize, SysInput) {
    let i = if pool.len() <= 4 || rng.random_bool(0.5) {
        rng.random_range(0..pool.len())
    } else {
        pool.len() - 4 + rng.random_range(0..4)
    };
    (i, pool[i].clone())
}

/// Extract the coverage features of one profraw blob.
///
/// Under KVM, QEMU TCG plugins never execute, so Asterinas' built-in minicov
/// instrumentation provides coverage. `llvm-profdata show --all-functions
/// --counts` produces, per function, an entry count and the block/region
/// counters it declares.
///
/// A feature is one *bucket* of one counter, AFL-style: the entry count and
/// every region counter. This replaces the boolean "was this function entered"
/// set the engine used to keep, which is the coarsest layer of the same dump —
/// and the reason the signal had no direction (§1b): a mutation that changes a
/// flag or an offset takes a different branch *inside* the same function and
/// produced no new feature at all. Regions are this target's equivalent of
/// AFL's edge counters, and the buckets are AFL's `count_class_lookup8`, which
/// is usable here because this coverage is deterministic — two boots of the
/// same program on the same image differ in zero features, buckets included
/// (`tools/blobfeatures.py`, measured before this was written).
///
/// `filter` keeps only functions whose name contains the string; `None` keeps
/// every function, which is the whole-kernel signal this had before the filter
/// existed. The third value returned is the count of functions the blob has
/// rows for at all -- the denominator of a coverage fraction. It is
/// `--all-functions` that makes the denominator visible: a function the boot
/// never entered still gets a row, with `Function count: 0`.
///
/// The denominator counts distinct *names*, not rows. One mangled name can
/// carry several rows -- the same function appears once per codegen unit that
/// instantiated it -- so counting rows gives 24,106 fs rows for a set of
/// 19,997 names, and a percentage divided by the row count would understate
/// coverage against every other tool that uses the name set (fsreplay.py
/// counts names).
///
/// Returned: (functions entered, features, distinct matching names).
fn parse_profraw_features(
    llvm_profdata: &std::path::Path,
    ld_path: &std::path::Path,
    blob: &std::path::Path,
    filter: Option<&str>,
) -> Result<(HashSet<u64>, HashSet<u64>, usize, HashSet<String>), String> {
    parse_profraw_features_cutoff(llvm_profdata, ld_path, blob, filter, 1)
}

/// The feature parser, with the counter cutoff as a parameter.
///
/// `--value-cutoff=N` drops every function whose maximum counter is below
/// N. A function the round never entered has a zero counter, so a cutoff of
/// 1 drops exactly those: the profile carries every function the kernel was
/// *built* with -- 147756 of them -- while a round enters about 900.
///
/// Without the cutoff `llvm-profdata` prints all 147756 with their
/// counters: 38 MB of text per round, which the parser then reads line by
/// line. With it, 49305 functions survive and the text drops to 12 MB.
///
/// The cutoff is on the *counter value*, so it cannot hide a function that
/// ran: a function with a nonzero counter is kept, and a function with a
/// zero counter contributes no feature either way. The feature set is
/// therefore unchanged -- only the text to read is smaller. That is checked
/// against the real blobs by `tools/check_cov_cutoff.sh`.
fn parse_profraw_features_cutoff(
    llvm_profdata: &std::path::Path,
    ld_path: &std::path::Path,
    blob: &std::path::Path,
    filter: Option<&str>,
    cutoff: u32,
) -> Result<(HashSet<u64>, HashSet<u64>, usize, HashSet<String>), String> {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};
    use std::io::BufRead;

    let t0 = std::time::Instant::now();
    let mut cmd = Command::new(llvm_profdata);
    cmd.args(["show", "--all-functions", "--counts"])
        .arg(format!("--value-cutoff={cutoff}"))
        .arg(blob)
        .env("LD_LIBRARY_PATH", ld_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::null());

    let mut child = cmd.spawn().map_err(|e| format!("spawn llvm-profdata: {e}"))?;
    let stdout = child.stdout.take().ok_or_else(|| "no stdout".to_string())?;
    let reader = std::io::BufReader::new(stdout);

    let mut functions: HashSet<u64> = HashSet::new();
    let mut features: HashSet<u64> = HashSet::new();
    let mut matching_names: HashSet<u64> = HashSet::new();
    // The same features in their pre-hash form, for the corpus files that
    // `tools/cmin.py` reads.
    let mut feature_ids: HashSet<String> = HashSet::new();
    let mut current_fn: Option<(u64, bool, String)> = None;

    for line in reader.lines() {
        let line = match line {
            Ok(l) => l,
            Err(_) => break,
        };
        if line.starts_with("  ")
            && line.ends_with(':')
            && !line.starts_with("  Counters:")
            && !line.starts_with("  Functions shown:")
        {
            let fn_name = line.trim().trim_end_matches(':');
            let kept = filter.map(|f| fn_name.contains(f)).unwrap_or(true);
            let mut hasher = DefaultHasher::new();
            fn_name.hash(&mut hasher);
            let hash = hasher.finish();
            if kept {
                matching_names.insert(hash);
            }
            current_fn = Some((hash, kept, fn_name.to_string()));
        } else if let Some((hash, true, ref fn_name)) = current_fn {
            // Both counter lines below belong to the function whose name was
            // read last; a function the filter dropped contributes nothing.
            if line.contains("Function count:") {
                if let Some((_, count_part)) = line.split_once("Function count:") {
                    if let Ok(cnt) = count_part.trim().parse::<u64>() {
                        if cnt > 0 {
                            functions.insert(hash);
                            features.insert(feature(hash, 0, count_class(cnt)));
                            // The same id `tools/blobfeatures.py` prints.
                            feature_ids.insert(format!(
                                "eb:{fn_name}:{}", count_class(cnt)));
                        }
                    }
                }
            } else if let Some(rest) = line.trim().strip_prefix("Block counts: [") {
                let Some(list) = rest.strip_suffix(']') else {
                    continue;
                };
                for (i, tok) in list.split(',').enumerate() {
                    let Ok(cnt) = tok.trim().parse::<u64>() else {
                        continue;
                    };
                    if cnt > 0 {
                        features.insert(feature(hash, i + 1, count_class(cnt)));
                        feature_ids.insert(format!(
                            "rb:{fn_name}#{i}:{}", count_class(cnt)));
                    }
                }
            }
        }
    }
    let _ = child.wait();
    if std::env::var("ASTERFUZZ_TRACE_ROUND").is_ok() {
        eprintln!(
            "[afl] cov: parse={:.3} fns={} feats={}",
            t0.elapsed().as_secs_f64(),
            functions.len(),
            features.len()
        );
    }
    Ok((functions, features, matching_names.len(), feature_ids))
}

/// The coverage parser, run on a background thread.
///
/// Parsing a blob is pure computation over a file that is already on disk,
/// and it does not touch the guest. The guest, on the other hand, is idle
/// for the whole ~0.3s the parse takes. Running the parse on its own
/// thread means the next round's guest work starts while the previous
/// round's blob is still being read, so the parse costs nothing in
/// wall-clock terms.
///
/// The thread is joined at the point where the result is needed, which is
/// exactly one round later -- so the overlap is a full round.
pub struct CoverageParser {
    handle: Option<std::thread::JoinHandle<(HashSet<u64>, HashSet<u64>, usize, HashSet<String>)>>,
}

impl CoverageParser {
    /// A parser with nothing in flight.
    pub fn new() -> Self {
        CoverageParser { handle: None }
    }

    /// Start parsing a blob in the background.
    ///
    /// The previous parse, if any, is dropped: it is already stale by the
    /// time a second blob is handed over, and waiting for it would
    /// serialize the pipeline back into one parse per round.
    pub fn start(
        &mut self,
        llvm_profdata: &std::path::Path,
        ld_path: &std::path::Path,
        blob: &std::path::Path,
        filter: Option<&str>,
    ) {
        // Drop the in-flight parse without joining it: the thread owns
        // its own copy of the blob path and finishes on its own.
        self.handle = None;
        let llvm_profdata = llvm_profdata.to_path_buf();
        let ld_path = ld_path.to_path_buf();
        let blob_path = blob.to_path_buf();
        let filter = filter.map(|s| s.to_string());
        self.handle = Some(std::thread::spawn(move || {
            parse_profraw_features(&llvm_profdata, &ld_path, &blob_path, filter.as_deref())
                .unwrap_or_default()
        }));
    }

    /// Wait for the parse and take its result.
    ///
    /// Returns `None` when there was nothing in flight.
    pub fn take(&mut self) -> Option<(HashSet<u64>, HashSet<u64>, usize, HashSet<String>)> {
        let h = self.handle.take()?;
        let r = h.join().unwrap_or_default();
        Some(r)
    }
}

/// The round whose coverage is still being parsed.
///
/// The parse is the only expensive step that does not need the guest, so it
/// runs on its own thread while the next round's guest works. The round it
/// belongs to is held here until the parse lands, and its bookkeeping --
/// novelty, the keep decision -- happens then.
struct PendingRound {
    /// The round number, for the log line.
    index: u64,
    /// The pool index the round's input came from.
    parent_idx: usize,
    /// How many mutation steps produced the input.
    nsteps: usize,
    /// Which image the round ran against.
    fixture: usize,
    /// The input itself, needed to keep it.
    input: SysInput,
    /// How many findings this round's input was the first to produce.
    novel: usize,
    /// Whether this round's parent came from the shared corpus.
    ///
    /// The mutation-yield metric: an input the workers handed over is only
    /// worth something if mutating it finds something. Without this the
    /// shared corpus's size says nothing about what came of it.
    parent_from_shared: bool,
}

/// Settle one round: apply its coverage and decide whether to keep it.
///
/// This is called once per round, one round after the round ran. The delay
/// is the point: the coverage blob of round N is parsed on a background
/// thread while round N+1's guest works, and this is where the parse is
/// collected.
///
/// The keep rule has two halves. Feature novelty is the coverage signal's
/// half; a finding new to this run is the oracle's half, and it is the
/// half every confirmed bug has actually arrived by (the ledger's own A/Bs
/// never measured the coverage half moving an outcome). Blind and
/// measure-only arms are excluded on purpose: their definition is
/// "nothing is ever kept on novelty", and findings keeping inputs there
/// would change what the control arms measure.
///
/// What came of mutating the inputs the workers handed to each other.
///
/// The shared corpus's size says nothing about what came of it. An input
/// another worker published can be worth running -- or it can be a program
/// that finds the same features for the fourth time. The only way to tell
/// the two apart is to count what the mutations of those inputs reached.
#[derive(Debug, Default, Clone, Copy)]
struct YieldStats {
    /// How many rounds mutated an input that came from the shared corpus.
    shared_parent_rounds: u64,
    /// How many of those rounds reached something this worker had not seen.
    shared_parent_novel: u64,
    /// How many of those rounds reached something nobody had seen.
    shared_parent_campaign_novel: u64,
    /// How many rounds mutated an input from this worker's own pool.
    local_parent_rounds: u64,
    /// How many of those rounds reached something this worker had not seen.
    local_parent_novel: u64,
}

impl YieldStats {
    /// The share of the shared-parent rounds that found something new.
    fn shared_yield(&self) -> f64 {
        if self.shared_parent_rounds == 0 {
            return 0.0;
        }
        self.shared_parent_novel as f64 / self.shared_parent_rounds as f64
    }

    /// The same, for the worker's own pool.
    fn local_yield(&self) -> f64 {
        if self.local_parent_rounds == 0 {
            return 0.0;
        }
        self.local_parent_novel as f64 / self.local_parent_rounds as f64
    }
}

#[allow(clippy::too_many_arguments)]
fn settle_round(
    cov_parser: &mut CoverageParser,
    pending: &mut Option<PendingRound>,
    coverage: bool,
    fs_total: &mut usize,
    seen_features: &mut HashSet<u64>,
    seen_functions: &mut HashSet<u64>,
    cov_measure_only: bool,
    keep_on_finding: bool,
    base_note: &str,
    corpus: &mut usize,
    pool: &mut Vec<SysInput>,
    shared: &mut Option<shared::SharedCorpus>,
    shared_published: &mut u64,
    tuner: &mut tuner::Tuner,
    queue_dir: &std::path::Path,
    tag: &str,
    shared_features: &mut Option<shared::SharedFeatures>,
    policy: shared::PublishPolicy,
    diversity_percent: u64,
    diversity_counter: &mut u64,
    yield_stats: &mut YieldStats,
) {
    let Some(p) = pending.take() else {
        return;
    };
    let (fns, feats, total, ids) = if coverage {
        cov_parser
            .take()
            .unwrap_or_else(|| (HashSet::new(), HashSet::new(), 0, HashSet::new()))
    } else {
        (HashSet::new(), HashSet::new(), 0, HashSet::new())
    };
    if total > 0 {
        *fs_total = total;
    }
    // Novelty is counted in features (bucketed counters), not in
    // functions: a branch taken for the first time inside a function the
    // run already knew is a new feature and was invisible before.
    //
    // With the shared map on, novelty is judged against what *everybody*
    // has seen: a feature another worker already reached is not new to this
    // one, so the input that reached it is not kept a second time. The
    // per-worker map still absorbs the features, so the run's own totals
    // stay the same -- what changes is which inputs are kept.
    // Two different questions, and the shared map answers only one of them.
    //
    // `worker_new` is what this worker had not seen: it decides whether the
    // input is worth keeping *locally* and publishing to the shared corpus.
    // It is the old rule, unchanged.
    //
    // `campaign_new` is what *nobody* had seen: it is what the shared map
    // was built for. It decides whether the input reached anything the
    // campaign has not reached yet.
    //
    // Both matter. If the keep rule used only the campaign-wide novelty,
    // then after the first worker found a feature the other workers would
    // keep nothing and publish nothing, and the shared corpus would starve
    // -- the workers would have nothing to exchange. If it used only the
    // worker's own novelty, the shared map would do nothing at all.
    let worker_new = feats.iter().filter(|f| !seen_features.contains(f)).count();
    let campaign_new = match shared_features.as_mut() {
        Some(sf) => sf.insert_all(&feats),
        None => 0,
    };
    // The per-worker map absorbs everything the worker saw, whether or not
    // the feature was new: a feature is never novel twice to the same
    // worker. This is what the run's own totals are counted from.
    seen_features.extend(feats.iter().copied());
    // What came of this round's parent. An input another worker published
    // is only worth the boot it cost if mutating it finds something; this
    // is what says whether it did.
    if p.parent_from_shared {
        yield_stats.shared_parent_rounds += 1;
        if worker_new > 0 {
            yield_stats.shared_parent_novel += 1;
        }
        if campaign_new > 0 {
            yield_stats.shared_parent_campaign_novel += 1;
        }
    } else {
        yield_stats.local_parent_rounds += 1;
        if worker_new > 0 {
            yield_stats.local_parent_novel += 1;
        }
    }
    for h in fns {
        seen_functions.insert(h);
    }
    // The tuner learns which class of mutation is paying: a round that
    // gained coverage is credited to the class that produced it.
    tuner.note_round(worker_new > 0);
    // The keep rule is the worker's own novelty, so a worker keeps what it
    // found even when another worker got there first -- otherwise it would
    // have nothing to mutate and nothing to publish, and the shared corpus
    // would starve.
    //
    // The shared map gates the *publish*: an input that reached nothing the
    // campaign had not reached yet is not worth handing to the other
    // workers, because they would find the same features again. That is
// where the 43-47% of duplicate programs go.
    let keep_for_finding = keep_on_finding && coverage && !cov_measure_only && p.novel > 0;
    // The diversity counter is every round the worker has judged, so the
    // share of withheld inputs that is published anyway is a share of the
    // rounds and not of the corpus.
    *diversity_counter += 1;
    let verdict = decide(
        worker_new,
        campaign_new,
        shared_features.is_some(),
        cov_measure_only,
        keep_for_finding,
        policy,
        diversity_percent,
        *diversity_counter,
    );
    let mut feedback_disp = if coverage {
        format!(
            "+feat={worker_new} (fns={} feats={}{base_note})",
            seen_functions.len(),
            seen_features.len()
        )
    } else {
        String::from("+blind")
    };
    // With the shared map on, the campaign-wide novelty is worth seeing: it
    // is how much of what this worker found the campaign had not reached
    // yet, which is the whole point of sharing the map.
    if shared_features.is_some() {
        feedback_disp.push_str(&format!(" +campaign={campaign_new}"));
    }
    if p.novel > 0 {
        feedback_disp.push_str(&format!(" +novel_findings={}", p.novel));
    }
    eprintln!(
        "[afl] it{} parent=pool[{}] steps={} img={} {} kept={}",
        p.index, p.parent_idx, p.nsteps, p.fixture, feedback_disp, verdict.keep
    );
    if verdict.keep {
        *corpus += 1;
        pool.push(p.input.clone());
        // A kept input goes into the corpus queue with the feature set it
        // reached, so `tools/cmin.py` can distil the queue.
        write_queue_entry(queue_dir, &format!("{tag}-{}", p.index), &p.input, &ids);
        // Publish it to the other workers. A mutation this worker found
        // interesting is only worth something if the others get to replay
        // it, and the shared directory is how they do.
        //
        // What is published is the policy's business, not the coverage
        // map's: `verdict.publish` was decided by the policy above, and
        // the features travel with the program so the workers can score
        // what they take.
        if verdict.publish {
            if let Some(sc) = shared.as_mut() {
                if sc.publish(&p.input, &feats) {
                    *shared_published += 1;
                }
            }
        }
    }
}

/// What a round's outcome means for the corpus.
#[derive(Debug, PartialEq, Eq)]
struct RoundVerdict {
    /// The worker keeps the input: it has something to mutate.
    keep: bool,
    /// The worker hands the input to the other workers.
    publish: bool,
    /// How many features this worker had not seen.
    worker_new: usize,
    /// How many features nobody had seen.
    campaign_new: usize,
}

/// Decide whether a round's input is kept and published.
///
/// The two decisions are different questions, and conflating them breaks
/// the campaign in one direction or the other.
///
/// *Keep* is the worker's own novelty. If it were the campaign-wide
/// novelty, then after the first worker found a feature the other workers
/// would keep nothing, have nothing to mutate, and publish nothing -- the
/// shared corpus would starve and the workers would have nothing to
/// exchange.
///
/// *Publish* is a policy question, and the policy is named rather than
/// implied. Under `CampaignNovelty` it is the campaign-wide novelty: an
/// input that reached nothing the campaign had not reached yet is not worth
/// handing over, because the other workers would find the same features
/// again. Under `Always` nothing is withheld on the strength of a coverage
/// judgement. Under `CampaignNoveltyPlusDiversity` a fixed share of the
/// withheld inputs is handed over anyway.
///
/// The reason the policy is a parameter and not a rule: the shared map
/// answers "has this feature been covered", and that is one input to the
/// value of an input, not the whole answer. An input that reached nothing
/// new can still be worth running -- a different sequence, a different
/// argument, a different filesystem state -- and whether it is worth
/// *sharing* is a different question from whether it is worth *keeping*.
fn decide(
    worker_new: usize,
    campaign_new: usize,
    shared_map: bool,
    cov_measure_only: bool,
    keep_for_finding: bool,
    policy: shared::PublishPolicy,
    diversity_percent: u64,
    diversity_counter: u64,
) -> RoundVerdict {
    let keep = (worker_new > 0 && !cov_measure_only) || keep_for_finding;
    // A finding is worth handing over whatever the coverage said: a bug the
    // coverage map has already seen is still a bug, and the other workers
    // should get the chance to reproduce it.
    let publish = keep
        && match policy {
            shared::PublishPolicy::Always => true,
            shared::PublishPolicy::CampaignNovelty => {
                keep_for_finding || !shared_map || campaign_new > 0
            }
            shared::PublishPolicy::CampaignNoveltyPlusDiversity => {
                keep_for_finding
                    || !shared_map
                    || campaign_new > 0
                    || diversity_due(diversity_percent, diversity_counter)
            }
        };
    RoundVerdict {
        keep,
        publish,
        worker_new,
        campaign_new,
    }
}

/// Whether this round is one of the ones the diversity policy publishes
/// anyway.
///
/// The share is a rate, not a remainder. A remainder against a hundred
/// would publish the first fifty rounds and then never again, which is not
/// what a share means. The accumulator is the standard one: the round is
/// published when the running share crosses a whole percent, so a share of
/// fifty publishes every other round and a share of thirty-three every
/// third.
fn diversity_due(percent: u64, counter: u64) -> bool {
    if percent == 0 {
        return false;
    }
    if percent >= 100 {
        return true;
    }
    let before = (counter.saturating_sub(1) * percent) / 100;
    let after = (counter * percent) / 100;
    after > before
}

/// Write one corpus entry: the program and the feature set it reached.
///
/// `tools/cmin.py` distils a corpus by reading the `<tag>.feats` files --
/// one feature id per line -- and picks the smallest subset that still
/// covers the union. The feature ids have to be the pre-hash strings
/// `tools/blobfeatures.py` prints (`eb:` / `rb:`): the engine hashes
/// features to u64 for its own novelty rule, but `DefaultHasher` is not
/// stable across Rust versions, so a hashed id written to disk would not
/// survive a rebuild.
///
/// The nightly pipeline reads this directory (`$WORKDIR/out/queue`), so
/// without it the distill/promote/inherit chain finds nothing and keeps
/// nothing while still looking green.
fn write_queue_entry(
    queue_dir: &std::path::Path,
    tag: &str,
    input: &SysInput,
    ids: &HashSet<String>,
) {
    let _ = input.to_file(queue_dir.join(format!("{tag}.prog")));
    if ids.is_empty() {
        return;
    }
    let mut lines: Vec<&String> = ids.iter().collect();
    lines.sort();
    let body: String = lines
        .iter()
        .map(|s| s.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    let _ = std::fs::write(queue_dir.join(format!("{tag}.feats")), format!("{body}\n"));
}

/// Record the findings of one round: log the ones that are new to this run,
/// keep them all in `findings.json`, and save the exact input that produced
/// them next to the report.
///
/// The seed pass and the mutation loop both go through here. They used to
/// have their own handling, and the seed pass's version threw the findings
/// away (`Ok(_) => ...`): the seeds are the only inputs the campaign runs
/// that a human wrote, so they are the likeliest to trip a real bug, and the
/// results went nowhere. The seeds are also never re-run -- the mutation
/// loop registers every seed's key up front, so an input with that key is
/// skipped -- which made the loss permanent rather than merely delayed.
///
/// The input file is named after the finding's dedup key, not after the
/// number of distinct findings so far. The old name was
/// `{distinct}_{ops}.prog`, so rediscovering the same finding overwrote the
/// input of its first sighting with the input of a later one: the file was
/// supposed to be "the exact input that produced this finding" and was
/// instead "the most recent input that produced it".
fn record_findings(
    dedup: &mut oracle::Dedup,
    all_findings: &mut Vec<oracle::Finding>,
    known_findings: &mut Vec<oracle::Finding>,
    baseline: &oracle::Baseline,
    out_dir: &str,
    fs: &[oracle::Finding],
    input: &SysInput,
    tag: &str,
) -> usize {
    let mut novel = 0usize;
    for f in fs {
        if baseline.is_known(f) {
            // Already on record: a real divergence from Linux, and also a
            // known one. It is kept, but it is not announced as a new
            // finding and it does not count towards the distinct total.
            //
            // One entry per signature, like the new findings: pushing every
            // occurrence made the file grow with rounds rather than with
            // distinct divergences, and made `known_divergences=` report how
            // many times a known divergence was seen rather than how many
            // there are.
            if !known_findings.iter().any(|k| k.dedup == f.dedup) {
                known_findings.push(f.clone());
            }
            continue;
        }
        if dedup.add(f) {
            novel += 1;
            eprintln!("[afl] FINDING {} :: {}", f.dedup, f.detail);
            // Only the findings this run has not recorded yet are kept.
            // Pushing every occurrence made `findings.json` grow with
            // rounds rather than with distinct bugs, and every rewrite
            // re-serialised the whole growing file.
            all_findings.push(f.clone());
        }
    }
    if fs.is_empty() {
        return novel;
    }
    // Keep the exact input next to the finding.  A Finding carries a
    // signature and a sentence, and neither says which bytes produced
    // it: without this file the only way back is to re-run the whole
    // run and hope.
    let findings_path = std::path::Path::new(out_dir).join("findings.json");
    if let Err(e) = oracle::write_json(&findings_path, all_findings) {
        eprintln!("[afl] WARNING: could not write {}: {e}", findings_path.display());
    }
    // One file per finding, named after its dedup key: the key is what
    // identifies the bug, so a rediscovery overwrites its own file rather
    // than another finding's.
    for f in fs {
        let path = std::path::Path::new(out_dir)
            .join(format!("{}_{}.prog", f.dedup, input.prog.syscalls.len()));
        if let Err(e) = input.to_file(&path) {
            eprintln!("[afl] WARNING: could not write {}: {e}", path.display());
        }
        let _ = tag;
    }

    // The known divergences go to their own file. They are kept, not
    // dropped: a divergence that is on record today can be fixed tomorrow,
    // and then it stops appearing. But they must not sit in the same list
    // as the new findings, or "the fuzzer found N things" keeps meaning the
    // same N no matter what the fuzzer did.
    if !known_findings.is_empty() {
        let known_path = std::path::Path::new(out_dir).join("known_divergences.json");
        if let Err(e) = oracle::write_json(&known_path, known_findings) {
            eprintln!(
                "[afl] WARNING: could not write {}: {e}",
                known_path.display()
            );
        }
    }
    novel
}

/// One coverage feature: which counter of which function, in which bucket.
fn feature(fn_hash: u64, slot: usize, bucket: u8) -> u64 {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};
    let mut h = DefaultHasher::new();
    fn_hash.hash(&mut h);
    slot.hash(&mut h);
    bucket.hash(&mut h);
    h.finish()
}

/// AFL's `count_class_lookup8` over a 64-bit counter: how many times a counter
/// fired, quantized. Coarse on purpose — 128+ is a single bucket, so a hot loop
/// cannot keep producing "new coverage" by running one more iteration.
fn count_class(c: u64) -> u8 {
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

#[cfg(test)]
mod tests {
    use super::*;

    /// A corpus queue entry has to carry the feature set it reached.
    ///
    /// `tools/cmin.py` distils a corpus by reading the `<tag>.feats` files.
    /// Without them the distill/promote/inherit chain finds nothing and
    /// keeps nothing while still looking green -- so the file has to be
    /// written, and it has to carry the ids `tools/blobfeatures.py` prints
    /// rather than the engine's own hashed ones.
    #[test]
    fn a_queue_entry_carries_the_feature_set_it_reached() {
        let dir = std::env::temp_dir()
            .join(format!("asterfuzz-queue-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let mut ids: HashSet<String> = HashSet::new();
        ids.insert("eb:some_fn:8".to_string());
        ids.insert("rb:some_fn#3:4".to_string());

        let input = SysInput::new(prog::Prog::default());
        write_queue_entry(&dir, "a", &input, &ids);

        let feats = std::fs::read_to_string(dir.join("a.feats")).unwrap();
        let mut lines: Vec<&str> = feats.lines().collect();
        lines.sort();
        assert_eq!(lines, vec!["eb:some_fn:8", "rb:some_fn#3:4"]);
        assert!(dir.join("a.prog").exists(), "the program was not written");

        // An entry with no features still carries its program: the queue is
        // what `cmin.py` reads, and a program with no feature set is still
        // a program the run kept.
        write_queue_entry(&dir, "b", &input, &HashSet::new());
        assert!(dir.join("b.prog").exists());
        assert!(!dir.join("b.feats").exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A worker keeps what it found, even when another worker got there first.
    ///
    /// This is the bug the shared map introduced when it was first written:
    /// the keep rule used the campaign-wide novelty, so after the first
    /// worker found a feature the other workers kept nothing, had nothing
    /// to mutate, and published nothing. The shared corpus starved and the
    /// workers had nothing to exchange.
    #[test]
    fn a_worker_keeps_what_it_found_even_if_another_worker_got_there_first() {
        let v = decide(5, 0, true, false, false, shared::PublishPolicy::CampaignNovelty, 0, 0);
        assert!(v.keep, "the worker must keep what it found");
        assert!(
            !v.publish,
            "but the campaign had already seen it, so it is not handed over"
        );
    }

    /// An input that reached something nobody had seen is published.
    #[test]
    fn an_input_that_reached_something_new_is_published() {
        let v = decide(5, 3, true, false, false, shared::PublishPolicy::CampaignNovelty, 0, 0);
        assert!(v.keep);
        assert!(v.publish, "the campaign had not seen it, so it is handed over");
    }

    /// Without the shared map, everything kept is published.
    ///
    /// This is the old behaviour, unchanged: the map is off by default.
    #[test]
    fn without_the_shared_map_everything_kept_is_published() {
        let v = decide(5, 0, false, false, false, shared::PublishPolicy::CampaignNovelty, 0, 0);
        assert!(v.keep);
        assert!(v.publish, "the old behaviour publishes everything it keeps");
    }

    /// A measure-only arm keeps nothing, whatever the map says.
    #[test]
    fn a_measure_only_arm_keeps_nothing() {
        let v = decide(5, 5, true, true, false, shared::PublishPolicy::CampaignNovelty, 0, 0);
        assert!(!v.keep);
        assert!(!v.publish);
    }

    /// An input that carried a new finding is kept and published.
    ///
    /// The finding half of the keep rule is not gated on coverage: a bug the
    /// coverage map has already seen is still a bug.
    #[test]
    fn an_input_with_a_new_finding_is_kept_and_published() {
        let v = decide(0, 0, true, false, true, shared::PublishPolicy::CampaignNovelty, 0, 0);
        assert!(v.keep, "a new finding is kept whatever the coverage said");
        assert!(v.publish, "and it is handed to the other workers");
    }

    /// The `always` policy hands over everything the worker kept.
    ///
    /// This is the arm that separates "the shared map is worth having" from
    /// "the rule that uses it to withhold inputs is worth having". The map
    /// is still on -- it still tells the workers what the campaign has
    /// reached -- but it no longer decides what is published.
    #[test]
    fn the_always_policy_publishes_what_the_campaign_has_already_seen() {
        let v = decide(5, 0, true, false, false, shared::PublishPolicy::Always, 0, 0);
        assert!(v.keep);
        assert!(
            v.publish,
            "the policy is what decides publication, not the coverage map"
        );
    }

    /// The diversity policy hands over a fixed share of what the campaign
    /// has already seen.
    ///
    /// With a share of zero it behaves like the novelty policy; with a
    /// share of a hundred it behaves like `always`. In between it is the
    /// middle ground: the shared corpus keeps most of its shape, and a
    /// fixed share of the inputs that reached nothing new is handed over
    /// anyway.
    #[test]
    fn the_diversity_policy_publishes_a_fixed_share() {
        // A share of zero: nothing extra is published.
        let v = decide(5, 0, true, false, false, shared::PublishPolicy::CampaignNoveltyPlusDiversity, 0, 1);
        assert!(!v.publish);
        // A share of a hundred: everything is published.
        let v = decide(5, 0, true, false, false, shared::PublishPolicy::CampaignNoveltyPlusDiversity, 100, 1);
        assert!(v.publish);
        // A share of fifty: the rounds alternate, and both halves are
        // published -- which is the point of the policy.
        let mut published = 0;
        for round in 1..=10 {
            let v = decide(5, 0, true, false, false, shared::PublishPolicy::CampaignNoveltyPlusDiversity, 50, round);
            if v.publish {
                published += 1;
            }
        }
        assert!(
            published > 0 && published < 10,
            "a share of fifty publishes some and withholds some, not {published}"
        );
    }

    /// `findings.json` holds one entry per *distinct* finding, not one per
    /// occurrence.
    ///
    /// A finding seen twelve times is one bug, and writing it twelve times
    /// made the file grow with rounds rather than with bugs -- and every
    /// rewrite re-serialised the whole growing file.
    #[test]
    fn the_findings_file_holds_one_entry_per_distinct_finding() {
        let dir = std::env::temp_dir()
            .join(format!("asterfuzz-findings-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let mut f = oracle::Finding::default();
        f.dedup = "unlinkat:1:13".to_string();
        f.detail = "the same bug".to_string();

        let mut dedup = oracle::Dedup::default();
        let mut all: Vec<oracle::Finding> = Vec::new();
        let mut known: Vec<oracle::Finding> = Vec::new();
        let baseline = oracle::Baseline::default();
        let input = SysInput::new(prog::Prog::default());

        // The same finding, three rounds running.
        let mut novel_total = 0usize;
        for _ in 0..3 {
            novel_total += record_findings(
                &mut dedup,
                &mut all,
                &mut known,
                &baseline,
                dir.to_str().unwrap(),
                std::slice::from_ref(&f),
                &input,
                "test",
            );
        }
        assert_eq!(novel_total, 1, "the same bug was announced more than once");


        assert_eq!(
            all.len(),
            1,
            "the same bug was written {} times",
            all.len()
        );

        let text = std::fs::read_to_string(dir.join("findings.json")).unwrap();
        let written = text.matches("unlinkat:1:13").count();
        assert_eq!(written, 1, "the file on disk grew with rounds: {text}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A known divergence is one entry too, not one per round.
    ///
    /// The known divergences were pushed on every occurrence, so the file
    /// grew with rounds and `known_divergences=` reported how many times a
    /// known divergence was seen rather than how many there are.
    #[test]
    fn the_known_divergences_file_holds_one_entry_per_distinct_divergence() {
        let dir = std::env::temp_dir()
            .join(format!("asterfuzz-known-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let mut f = oracle::Finding::default();
        f.dedup = "chown:0:1".to_string();
        f.detail = "a known divergence".to_string();

        let mut dedup = oracle::Dedup::default();
        let mut all: Vec<oracle::Finding> = Vec::new();
        let mut known: Vec<oracle::Finding> = Vec::new();
        // A baseline that knows this signature, so the finding is a known
        // divergence rather than a new one.
        let mut baseline = oracle::Baseline::default();
        baseline.insert_known("chown:0:1");
        let input = SysInput::new(prog::Prog::default());

        for _ in 0..3 {
            record_findings(
                &mut dedup,
                &mut all,
                &mut known,
                &baseline,
                dir.to_str().unwrap(),
                std::slice::from_ref(&f),
                &input,
                "test",
            );
        }

        assert!(
            all.is_empty(),
            "a known divergence was counted as a new finding"
        );
        assert_eq!(
            known.len(),
            1,
            "the known divergence was recorded {} times",
            known.len()
        );

        let text = std::fs::read_to_string(dir.join("known_divergences.json")).unwrap();
        let written = text.matches("chown:0:1").count();
        assert_eq!(written, 1, "the file on disk grew with rounds: {text}");

        let _ = std::fs::remove_dir_all(&dir);
    }
}


