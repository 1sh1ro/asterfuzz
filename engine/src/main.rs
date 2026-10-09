//! asterafl: coverage-guided syscall-sequence fuzzing for Asterinas.
//!
//! The test case is a syscall program, not a byte blob. The image is mounted
//! and the program is executed against it, which is a complete seed; LibAFL's
//! job is to decide what to run next from the coverage the guest reports, and
//! the Python oracle's job is to say whether the kernel's answers matched the
//! model.
//!
//! LibAFL owns the feedback here for real: `MaxMapFeedback` over an
//! `StdMapObserver` holding the plugin's bitmap decides what is interesting,
//! and `StdState` keeps the novelty history. The QEMU loop is written out
//! rather than going through libAFL's `Executor` trait because that trait's
//! signature wants an observer tuple, an event manager and an exit-kind
//! plumbing that a 25-second full-system boot does not actually use -- the
//! executor here does one thing, and does it directly.

mod executor;
mod image;
mod input;
mod mutator;
mod oracle;
mod prog;
mod syscalls;

use std::collections::HashSet;
use std::process::{Command, Stdio};
use std::time::Instant;

use libafl::corpus::{Corpus, InMemoryCorpus, Testcase};
use libafl::inputs::Input;
use libafl::events::NopEventManager;
use libafl::executors::ExitKind;
use libafl::feedbacks::{Feedback, MapFeedbackMetadata, MaxMapFeedback};
use libafl::observers::StdMapObserver;
use libafl::state::{HasCorpus, StdState};
use libafl_bolts::ownedref::OwnedMutSlice;
use libafl_bolts::tuples::tuple_list;
use libafl_bolts::rands::StdRand;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

use executor::{QemuCfg, QemuExec};
use input::SysInput;
use mutator::SysMutator;
use oracle::{Dedup, Finding, Oracle};
use syscalls::SysTable;

/// Coverage map width, in edges.
///
/// The plugin's shared map is `config.MAP_SIZE` u64 counters, one per edge,
/// `config.MAP_SIZE * 8` bytes in total; the Python run reads exactly that
/// (`shm.read_bytes()[:config.MAP_SIZE * 8]`). Reading only the first 65536
/// bytes sees one eighth of the map -- which is why an early run reported a
/// frozen 294 edges against the Python run's 2366, the ratio being almost
/// exactly 8. The whole map has to be observed or the feedback is blind to
/// seven eighths of what the guest executes.
///
/// The unit is the u64 slot, not the byte. Counting nonzero *bytes* -- as
/// `absorb` and the observer both used to -- treats one counter as up to
/// eight "edges": an edge hit 300 times in one boot contributes its low byte
/// and its next byte, and the 400-run's 3538 was really 3131 edges plus 407
/// hot-counter high bytes. Slot-granularity also gives the feedback one
/// entry per edge, so a counter crossing 256 stops looking like a brand-new
/// transition.
const EDGE_SLOTS: usize = 65536;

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
    // libAFL is built without `serdeany_autoreg`, so the feedback's history
    // type has to be registered by hand or every `is_interesting` call aborts
    // on an empty type registry. The returned token must outlive main.
    let _registry_token = unsafe { MapFeedbackMetadata::<u8>::register() };

    let a: Vec<String> = std::env::args().collect();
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
    let deadline = if time_budget > 0 {
        Some(Instant::now() + std::time::Duration::from_secs(time_budget))
    } else {
        None
    };
    let total_disp = if time_budget > 0 {
        format!("t{}s", time_budget)
    } else {
        iters.to_string()
    };
    let seed: u64 = arg("-seed", "0").parse().unwrap_or(0);
    let table_path = arg("-table", "/home/ubuntu/asterafl/syscalls.txt");
    let seed_dir = arg("-seeds", "/home/ubuntu/asterafl/seeds");
    let oracle_script = arg("-oracle", "/home/ubuntu/asterafl/_oracle_bridge.py");
    let out_dir = arg("-out", "/home/ubuntu/asterafl/out");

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
        eprintln!("[afl] seed image: {}", exec.cfg.seed_image.display());
    }
    let mut oracle = Oracle::new(&oracle_script, &out_dir);
    let mut dedup = Dedup::default();
    let mut all_findings: Vec<Finding> = Vec::new();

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
    let fixdir = std::path::PathBuf::from("/home/ubuntu/asterfuzz/fixtures");
    let built = Command::new("python3")
        .args([
            "-m", "asterfuzz.fixtures",
            exec.cfg.seed_image.display().to_string().as_str(),
            fixdir.display().to_string().as_str(),
            &N_FIXTURES.to_string(),
        ])
        .current_dir("/home/ubuntu")
        .stdin(Stdio::null())
        .status();
    let mut fixtures: Vec<std::path::PathBuf> = match std::fs::read_dir(&fixdir) {
        Ok(rd) => rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.to_string_lossy().contains("fix"))
            .collect(),
        Err(_) => Vec::new(),
    };
    fixtures.sort();
    if built.map(|s| s.success()).unwrap_or(false) && !fixtures.is_empty() {
        eprintln!("[afl] image fixtures: {} (fix0 pristine, frozen)", fixtures.len());
    } else {
        eprintln!("[afl] WARNING: fixture build failed, running pristine-only");
        fixtures = vec![exec.cfg.seed_image.clone()];
    }

    // The coverage bitmap.
    //
    // Two things here are deliberate. The map is *owned* by the observer rather
    // than borrowed from a local `Vec`, because `OwnedMutSlice: Clone` deep
    // copies -- so any scheme that clones the observer to get a second handle
    // silently gives the two handles different buffers and the feedback reads a
    // map nobody ever writes. And it is *not* wrapped in `track_indices()`:
    // that exists for `IndexesLenTimeMinimizerScheduler`, which this engine
    // does not use, and the wrapper hides the inner observer, leaving no way to
    // load a run's edges into it. The feedback is built from this same instance
    // so its handle resolves against this tuple.
    let mut obs_tuple = tuple_list!(StdMapObserver::from_ownedref(
        "edges",
        OwnedMutSlice::from(vec![0u8; EDGE_SLOTS]),
    ));
    let mut feedback = MaxMapFeedback::new(&obs_tuple.0);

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
    let mut mutator = SysMutator::new(table, 96, pool);

    let mut state: StdState<_, _, _, _> = StdState::new(
        StdRand::with_seed(seed ^ 0x5DEECE66D),
        InMemoryCorpus::<SysInput>::new(),
        InMemoryCorpus::new(),
        &mut feedback,
        &mut (),
    )
    .expect("state");
    feedback.init_state(&mut state).expect("feedback init");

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

    // Union of every edge seen so far, so the progress line reports the
    // run's coverage rather than whichever map happened to be loaded last.
    // A boot that dies before the guest touches the filesystem leaves an
    // all-zero map, and counting the observer alone makes that look like the
    // run lost all its coverage.
    let is_minicov = exec.cfg.minicov.is_some();
    let profdata_bin = std::env::var("ASTERFUZZ_LLVM_PROFDATA")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| std::path::PathBuf::from("/home/ubuntu/af14/llvm-profdata"));
    let profdata_ld = std::env::var("ASTERFUZZ_LD_LIBRARY_PATH")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| std::path::PathBuf::from("/home/ubuntu/af14"));
    let mut seen_functions: HashSet<u64> = HashSet::new();

    if is_minicov {
        eprintln!(
            "[afl] coverage mode: minicov (llvm-profdata={}, ld_path={})",
            profdata_bin.display(),
            profdata_ld.display()
        );
    }

    let mut seen_edges: HashSet<u32> = HashSet::new();
    let absorb = |edges: Option<&[u8]>, seen: &mut HashSet<u32>| {
        if let Some(e) = edges {
            for (i, w) in e.chunks_exact(8).enumerate().take(EDGE_SLOTS) {
                if w.iter().any(|&b| b != 0) {
                    seen.insert(i as u32);
                }
            }
        }
    };

    // Function-level coverage: one bit per range of the ranges file, i.e. per
    // symbol-sized chunk of FS code, accumulated across every boot.
    //
    // This is the number with a denominator. The edge bitmap counts hashed
    // slots, so its nonzero count is not a coverage fraction and cannot be
    // divided by anything; ranges are not hashed, so hit/total is a rate over
    // code the kernel actually contains. Ranges counted as executed means the
    // plugin saw a TB start inside them, so this is code coverage, not edge
    // coverage -- the same thing hydra's cov_functions.py reports.
    let mut seen_ranges: HashSet<u32> = HashSet::new();
    let mut ranges_total: usize = 0;
    let absorb_ranges = |ranges: Option<&[u8]>, seen: &mut HashSet<u32>, total: &mut usize| {
        if let Some(b) = ranges {
            let n = b.len() / 8;
            *total = (*total).max(n);
            for (i, w) in b.chunks_exact(8).enumerate() {
                if w.iter().any(|&c| c != 0) {
                    seen.insert(i as u32);
                }
            }
        }
    };

    // Evaluate the seeds first: they are the inputs most likely to produce
    // coverage the fuzzer has never seen, and running them through the loop
    // means the feedback starts with a real novelty history instead of zeros.
    let mut pool: Vec<SysInput> = Vec::new();
    let mut launch_failures = 0u32;
    for (si, s) in seeds.into_iter().enumerate() {
        if exec.reset_image().is_err() {
            eprintln!("[afl] FATAL: cannot stage {}", exec.cfg.seed_image.display());
            std::process::exit(2);
        }
        let r = match exec.run(&s) {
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
        let (interesting, feedback_disp) = if is_minicov {
            let hits = if let Some(blob) = &r.minicov_blob {
                parse_profraw_hits(&profdata_bin, &profdata_ld, blob).unwrap_or_default()
            } else {
                HashSet::new()
            };
            let mut gained = 0;
            for h in hits {
                if seen_functions.insert(h) {
                    gained += 1;
                }
            }
            let is_int = gained > 0;
            (is_int, format!("+funcs={gained} (total={})", seen_functions.len()))
        } else {
            load_edges(&mut obs_tuple.0, r.edges.as_deref());
            let before = seen_edges.len();
            absorb(r.edges.as_deref(), &mut seen_edges);
            absorb_ranges(r.ranges.as_deref(), &mut seen_ranges, &mut ranges_total);
            let is_int = feedback
                .is_interesting(
                    &mut state,
                    &mut NopEventManager::new(),
                    &s,
                    &obs_tuple,
                    &ExitKind::Ok,
                )
                .unwrap_or(false);
            (is_int, format!("+edges={}", seen_edges.len() - before))
        };
        // Per-seed tags rather than one shared "seed": a shared tag makes each
        // seed's console overwrite the previous one's, after which no claim
        // about an individual seed can be checked against what it printed.
        let tag = format!("seed{si}");
        let _ = oracle.check(&s, &r.console, &tag, r.timed_out, r.dur, None, false);
        if let Some(e) = &r.edges {
            let _ = std::fs::write(
                std::path::Path::new(&out_dir).join(format!("{tag}.edges")),
                e,
            );
        }
        eprintln!(
            "[afl] seed{si} ops={} {} kept={}",
            s.prog.syscalls.len(),
            feedback_disp,
            interesting
        );
        if interesting {
            let mut tc = Testcase::new(s.clone());
            if !is_minicov {
                let _ = feedback.append_metadata(
                    &mut state,
                    &mut NopEventManager::new(),
                    &obs_tuple,
                    &mut tc,
                );
            }
            let _ = state.corpus_mut().add(tc);
        }
        pool.push(s);
    }
    if pool.is_empty() {
        eprintln!("[afl] FATAL: nothing to mutate");
        std::process::exit(2);
    }
    eprintln!(
        "[afl] seed pass done: corpus={} {}",
        state.corpus().count(),
        if is_minicov {
            format!("funcs={}", seen_functions.len())
        } else {
            format!("edges={}", seen_edges.len())
        }
    );

    let t0 = Instant::now();
    let mut hangs = 0u64;
    let mut keys: HashSet<u64> = HashSet::new();
    keys.insert(pool[0].key());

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
        // Image first: which filesystem this input runs against is drawn
        // before the program is mutated, and it stays fixed while the
        // program's mutation steps run. Zero means the pristine seed; anything
        // else is one of the frozen fixtures.
        let fx = if fixtures.len() > 1 && rng.random_bool(P_DIRTY) {
            1 + rng.random_range(0..(fixtures.len() - 1) as u64) as usize
        } else {
            0
        };
        // Energy-directed selection: an input that produced a lot of new
        // coverage gets more attempts. Uniform selection over the corpus
        // spends most of its budget re-running whatever was added first.
        let (parent_idx, base) = pick(&pool, &mut rng);
        let mut inp = base.clone();
        let nsteps = 1 + rng.random_range(0..3);
        let mut changed = false;
        for _ in 0..nsteps {
            if mutator.mutate_once(&mut rng, &mut inp.prog) == libafl::mutators::MutationResult::Mutated {
                changed = true;
            }
        }
        if !changed {
            continue;
        }
        // A program identical to one already in the pool costs a 25-second
        // boot and teaches the feedback nothing.
        if !keys.insert(inp.key()) {
            continue;
        }
        if exec.stage_image(&fixtures[fx]).is_err() {
            eprintln!("[afl] FATAL: cannot stage image");
            break;
        }
        let r = match exec.run(&inp) {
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
        let (interesting, feedback_disp) = if is_minicov {
            let hits = if let Some(blob) = &r.minicov_blob {
                parse_profraw_hits(&profdata_bin, &profdata_ld, blob).unwrap_or_default()
            } else {
                HashSet::new()
            };
            let mut gained = 0;
            for h in hits {
                if seen_functions.insert(h) {
                    gained += 1;
                }
            }
            let is_int = gained > 0;
            (is_int, format!("+funcs={gained} (total={})", seen_functions.len()))
        } else {
            load_edges(&mut obs_tuple.0, r.edges.as_deref());
            let before = seen_edges.len();
            absorb(r.edges.as_deref(), &mut seen_edges);
            absorb_ranges(r.ranges.as_deref(), &mut seen_ranges, &mut ranges_total);
            let gained = seen_edges.len() - before;
            let is_int = feedback
                .is_interesting(
                    &mut state,
                    &mut NopEventManager::new(),
                    &inp,
                    &obs_tuple,
                    &ExitKind::Ok,
                )
                .unwrap_or(false);
            (is_int, format!("+edges={gained}"))
        };

        // Forensics for every executed input, kept or not: the program and the
        // console so a behaviour claim can be checked against what the guest
        // actually printed, and the raw edge map for kept ones so a coverage
        // claim can be checked against the bitmap rather than trusted.
        let tag = format!("int{i}");
        let _ = inp.to_file(std::path::Path::new(&out_dir).join(format!("{tag}.prog")));
        let _ = std::fs::write(
            std::path::Path::new(&out_dir).join(format!("{tag}.console")),
            &r.console,
        );
        if interesting {
            if let Some(e) = &r.edges {
                let _ = std::fs::write(
                    std::path::Path::new(&out_dir).join(format!("{tag}.edges")),
                    e,
                );
            }
        }
        eprintln!(
            "[afl] it{} parent=pool[{}] steps={} img={} {} kept={}",
            i, parent_idx, nsteps, fx, feedback_disp, interesting
        );

        if interesting {
            // Same as the seed pass: without append_metadata the history map
            // never learns what this input covered, and the next comparison is
            // against zeros again.
            let mut tc = Testcase::new(inp.clone());
            if !is_minicov {
                let _ = feedback.append_metadata(
                    &mut state,
                    &mut NopEventManager::new(),
                    &obs_tuple,
                    &mut tc,
                );
            }
            let _ = state.corpus_mut().add(tc);
            pool.push(inp.clone());
        }

        // The oracle is not gated on coverage.  A bug that the coverage map has
        // already seen is still a bug, and gating here meant a divergence was
        // only ever reported if it happened to arrive on an input that also
        // set a new edge -- which is a property of the fuzzer's luck, not of
        // the kernel.  The seed pass has always run unconditionally.
        let fs = oracle.check(
            &inp,
            &r.console,
            &format!("int{i}"),
            r.timed_out,
            r.dur,
            Some(&fixtures[fx]),
            fx != 0,
        );
        for f in &fs {
            if dedup.add(f) {
                eprintln!("[afl] FINDING {} :: {}", f.dedup, f.detail);
            }
            all_findings.push(f.clone());
        }
        if !fs.is_empty() {
            // Keep the exact input next to the finding.  A Finding carries a
            // signature and a sentence, and neither says which bytes produced
            // it: without this file the only way back is to re-run the whole
            // run and hope.
            let _ = oracle::write_json(&std::path::Path::new(&out_dir).join("findings.json"), &all_findings);
            let _ = inp.to_file(std::path::Path::new(&out_dir).join(format!(
                "{}_{}.prog",
                dedup.distinct(),
                inp.prog.syscalls.len()
            )));
        }

        if (i + 1) % 5 == 0 || i + 1 == iters {
            let secs = t0.elapsed().as_secs_f64();
            if is_minicov {
                // `dumps` is here because "funcs" is a number that looks
                // meaningful either way. Without it, a run whose dumps are all
                // failing reports a flat, plausible coverage curve; with it,
                // the same run reports funcs=N dumps=0, which is obviously
                // broken to anyone reading the line.
                eprintln!(
                    "[afl] [{:>4}/{}] t={:.0}s corpus={} findings={} funcs={} hangs={} dumps={}/{} {:.1}s/exec",
                    i + 1,
                    total_disp,
                    secs,
                    state.corpus().count(),
                    dedup.distinct(),
                    seen_functions.len(),
                    hangs,
                    exec.minicov_dumps,
                    exec.minicov_dumps + exec.minicov_misses,
                    secs / (i + 1) as f64
                );
            } else {
                eprintln!(
                    "[afl] [{:>4}/{}] t={:.0}s corpus={} findings={} edges={} hangs={} {:.1}s/exec",
                    i + 1,
                    total_disp,
                    secs,
                    state.corpus().count(),
                    dedup.distinct(),
                    seen_edges.len(),
                    hangs,
                    secs / (i + 1) as f64
                );
                if ranges_total > 0 {
                    eprintln!(
                        "[afl]           fncov {}/{} = {:.1}%",
                        seen_ranges.len(),
                        ranges_total,
                        100.0 * seen_ranges.len() as f64 / ranges_total as f64
                    );
                }
            }
        }
    }

    if is_minicov {
        eprintln!(
            "\n[afl] done: boots={} corpus={} distinct_findings={} functions_covered={} coverage_dumps={}/{}",
            exec.boots,
            state.corpus().count(),
            dedup.distinct(),
            seen_functions.len(),
            exec.minicov_dumps,
            exec.minicov_dumps + exec.minicov_misses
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
        eprintln!("\n[afl] done: boots={} corpus={} distinct_findings={}",
            exec.boots, state.corpus().count(), dedup.distinct());
        if ranges_total > 0 {
            eprintln!(
                "[afl] function coverage: {}/{} ranges executed = {:.2}%",
                seen_ranges.len(),
                ranges_total,
                100.0 * seen_ranges.len() as f64 / ranges_total as f64
            );
            // Per-range hits, so the misses can be attributed to symbols the way
            // hydra's cov_functions.py does: sort ascending and hand the file to
            // whatever reads it.
            let mut bytes = Vec::with_capacity(8 * seen_ranges.len());
            for i in 0..ranges_total as u32 {
                if seen_ranges.contains(&i) {
                    bytes.extend_from_slice(&1u64.to_le_bytes());
                } else {
                    bytes.extend_from_slice(&0u64.to_le_bytes());
                }
            }
            let _ = std::fs::write(
                std::path::Path::new(&out_dir).join("fncov.rng"),
                bytes,
            );
        }
    }
    for (k, v) in dedup.counts() {
        eprintln!("      {k}  x{v}");
    }
}

/// Pick a parent.
///
/// Half the draws are uniform over the whole pool, half favor the tail --
/// later entries are the ones that found coverage recently. Tail-only froze
/// everything outside the last four slots: the window slides as the pool
/// grows, so early entries were revisited only while they were still in it,
/// and once the pool passed ~20 the twelve seeds -- the most diverse inputs
/// in the pool, twenty-odd syscalls each across different syscall families
/// -- were never a parent again. The second half of a run then re-rolled a
/// dozen near-clones while coverage sat still.
fn pick(pool: &[SysInput], rng: &mut StdRng) -> (usize, SysInput) {
    let i = if pool.len() <= 4 || rng.random_bool(0.5) {
        rng.random_range(0..pool.len())
    } else {
        pool.len() - 4 + rng.random_range(0..4)
    };
    (i, pool[i].clone())
}

/// Copy a run's edges into the observer's map, zero-padding a short read.
///
/// A boot that died before the plugin wrote anything leaves the shm file
/// absent rather than short, but a plugin that was killed mid-flush can leave
/// it partial. Padding with zeros is the right answer in both cases: a zero slot
/// is exactly what `MaxMapFeedback` treats as "this edge was not hit".
fn load_edges(obs: &mut StdMapObserver<'_, u8, false>, edges: Option<&[u8]>) {
    let mut it = obs.iter_mut();
    match edges {
        None => for d in it.by_ref() { *d = 0; },
        Some(e) => {
            // One observer entry per u64 counter slot, binarized. The plugin's
            // counters reset every boot, so a raw count is a sample of "how
            // many times this boot", and MaxMapFeedback then calls an input
            // novel because a familiar edge was hit one more time than some
            // earlier boot happened to -- the demo run kept 8 of 8 inputs on
            // that noise, 6 of them with zero new slots, and the main run
            // grew its corpus to 358 on a coverage curve that barely moved.
            // Clamping to "hit or not" turns the feedback into AFL-stable
            // novelty: an input is kept exactly when it reached a transition
            // nothing had reached before. The raw counts still go to disk
            // with the per-input .edges dump for anyone who wants the
            // intensities back.
            for (d, w) in it.by_ref().zip(e.chunks_exact(8)).take(EDGE_SLOTS) {
                *d = w.iter().any(|&b| b != 0) as u8;
            }
            for d in it { *d = 0; }
        }
    }
}

/// Extract the set of hit function hashes from a profraw blob using `llvm-profdata`.
///
/// Under KVM, QEMU TCG plugins never execute, so Asterinas' built-in minicov
/// instrumentation provides coverage. `llvm-profdata show --all-functions --counts`
/// produces lines with mangled function names followed by `Function count: N`.
/// Hashing the function names to `u64` allows fast set union and bounded memory.
fn parse_profraw_hits(
    llvm_profdata: &std::path::Path,
    ld_path: &std::path::Path,
    blob: &std::path::Path,
) -> Result<HashSet<u64>, String> {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};
    use std::io::BufRead;

    let mut cmd = Command::new(llvm_profdata);
    cmd.args(["show", "--all-functions", "--counts"])
        .arg(blob)
        .env("LD_LIBRARY_PATH", ld_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::null());

    let mut child = cmd.spawn().map_err(|e| format!("spawn llvm-profdata: {e}"))?;
    let stdout = child.stdout.take().ok_or_else(|| "no stdout".to_string())?;
    let reader = std::io::BufReader::new(stdout);

    let mut hits = HashSet::new();
    let mut current_fn: Option<u64> = None;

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
            let mut hasher = DefaultHasher::new();
            fn_name.hash(&mut hasher);
            current_fn = Some(hasher.finish());
        } else if line.contains("Function count:") {
            if let Some(hash) = current_fn.take() {
                if let Some((_, count_part)) = line.split_once("Function count:") {
                    if let Ok(cnt) = count_part.trim().parse::<u64>() {
                        if cnt > 0 {
                            hits.insert(hash);
                        }
                    }
                }
            }
        }
    }
    let _ = child.wait();
    Ok(hits)
}


