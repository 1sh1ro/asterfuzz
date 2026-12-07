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

mod cli;
mod exfat;
mod ext2;
mod executor;
mod image;
mod input;
mod mutator;
mod operators;
mod oracle;
mod pool;
mod prog;
mod ramcov;
mod resident;
mod shared;
mod snapshot;
mod stop;
mod syscalls;
mod tuner;

use std::collections::{HashMap, HashSet};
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
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args == ["--help"] {
        println!("{}", cli::HELP);
        return;
    }
    let cwd = std::env::current_dir().unwrap_or_else(|e| startup_error(e));
    let options = cli::Options::parse(&args, &cwd).unwrap_or_else(|e| startup_error(e));
    // After option parsing, so a bad invocation still dies on the default
    // disposition, and before any guest starts.
    stop::install();
    // The clock starts here, at the very top of the run, before the
    // baseline phase and the seed pass. It used to start after the seed
    // pass, so `wall_s` measured only the mutation phase: a run that spent
    // all 217s in the seed pass reported `wall_s=0.0` and 42886 exec/s,
    // which reads like a spectacularly fast campaign that did nothing.
    // The budget is a promise about the whole run, so the clock has to
    // cover the whole run.
    let t0 = Instant::now();
    // The budget is wall-clock time and nothing else. There is no round
    // limit: a round's length depends on whether the guest hangs (up to
    // `BOOT_TIMEOUT_S`) and on the machine, so a round count was never a
    // budget anyone could plan around.
    //
    // Without `-t` there is no deadline either, and the run ends on Ctrl+C
    // (`stop::requested`). Both end the same way: the loop notices between
    // two guest executions and takes the ordinary exit, so the summary is
    // printed and the last round's coverage is collected either way.
    let time_budget = options.seconds;
    // The deadline is measured from the same instant as `wall_s`, so the
    // budget and the reported duration are the same quantity. Otherwise
    // the run stops at `budget` seconds from the deadline's own origin and
    // then reports a different (shorter) `wall_s`, and the two numbers
    // cannot be compared.
    let deadline = (time_budget > 0)
        .then(|| {
            t0.checked_add(std::time::Duration::from_secs(time_budget))
                .unwrap_or_else(|| startup_error("-t exceeds the supported clock range"))
        });
    let total_disp = deadline.map_or("unbounded".to_string(), |_| format!("t{time_budget}s"));
    let seed = options.seed;
    let repo_root = &options.repo;
    let manifest_dir = repo_root.join("engine");
    // The committed corpus was written against a populated ext2 image: it
    // opens paths that exist. ramfs mounts empty, so those seeds answer
    // ENOENT on their first call and reach nothing; its own corpus builds
    // the filesystem first (mkdir, open O_CREAT, write) and then exercises
    // what it built.
    let seed_dir = options.seeds.clone().unwrap_or_else(|| {
        if options.fs == "ramfs" {
            repo_root.join("engine/ramfs-seeds")
        } else {
            repo_root.join("canary/cases")
        }
    });
    let lkl_replay_script = repo_root.join("tools/lkl_replay.py");
    let lkl_lib = &options.lkl;
    let snapshot_mode = options.snapshot;
    let resident_mode = options.resident;
    let (profdata_bin, profdata_ld) =
        executor::profdata_tools(options.toolchain.as_deref(), options.kernel.as_deref());
    let cov_filter = options.coverage.as_deref().filter(|s| !s.is_empty());

    // `-checkcov <blob>`: check that the coverage channel's counter cutoff
    // does not change the feature set.
    //
    // The cutoff drops the functions a round never entered, so the text
    // `llvm-profdata` prints drops from 38 MB to 12 MB. The claim is that
    // the features come out the same, because a function with a zero
    // counter contributes no feature either way. This parses the same blob
    // both ways and compares, so the claim is checked on real data rather
    // than argued.
    if let Some(blob) = &options.checkcov {
        let t = Instant::now();
        let (fns_a, feats_a, _, _) =
            parse_profraw_features_cutoff(&profdata_bin, &profdata_ld, blob, cov_filter, 0)
                .unwrap_or_else(|e| {
                    eprintln!("[afl] FATAL {e}");
                    std::process::exit(2);
                });
        let t_uncut = t.elapsed().as_secs_f64();
        let t = Instant::now();
        let (fns_b, feats_b, _, _) =
            parse_profraw_features_cutoff(&profdata_bin, &profdata_ld, blob, cov_filter, 1)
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

    // `-lsseed <image>`: print what the exFAT reader sees in a seed image,
    // one path per line, and exit. The seed builder uses it as its own
    // check (one parser, one truth), and it is the quick way to see why a
    // `-fs exfat` run answers ENOENT on every path.
    if let Some(path) = &options.lsseed {
        let img = std::fs::read(path).unwrap_or_else(|e| {
            eprintln!("[afl] FATAL read {}: {e}", path.display());
            std::process::exit(2);
        });
        let Some(l) = exfat::Layout::parse(&img) else {
            eprintln!("[afl] FATAL {} is not an exFAT volume", path.display());
            std::process::exit(2);
        };
        println!(
            "exfat: bps={} spc={} cluster_bytes={} root={} checksum_ok={}",
            l.bps,
            l.spc,
            l.cluster_bytes,
            l.root_cluster,
            exfat::checksum_ok(&img, &l)
        );
        match exfat::walk(&img, &l, None) {
            Some(tree) => {
                for (path, node) in &tree[1..] {
                    println!("{}{}{}", path, if node.is_dir { "/" } else { "" }, if node.is_dir { String::new() } else { format!(" {}", node.size) });
                }
            }
            None => eprintln!("[afl] WARNING: root directory unreadable"),
        }
        std::process::exit(0);
    }

    let output_root = options.workdir.join("out");
    if options.workers > 1 && options.worker_id.is_none() {
        std::process::exit(run_scheduler(&args, options.workers, &output_root));
    }
    let worker_id = options.worker_id.unwrap_or(0);
    let worker_seed = worker_rng_seed(seed, worker_id);
    let queue_tag = format!("{worker_id}-{}", std::process::id());
    let shared_dir = options.worker_id.map(|_| output_root.join("shared").display().to_string()).unwrap_or_default();
    let out_dir = options.worker_dir(output_root).display().to_string();
    let queue_dir = std::path::Path::new(&out_dir).join("queue");
    let runtime_dir = options.worker_dir(options.workdir.clone());
    for dir in [&runtime_dir, &queue_dir] {
        std::fs::create_dir_all(dir).unwrap_or_else(|e| startup_error(format!("{}: {e}", dir.display())));
    }

    let table = match SysTable::load(&manifest_dir.join("syscalls.txt").to_string_lossy()) {
        Ok(mut t) => {
            // The entry mount's string arguments name the device, the mount
            // point and the filesystem type; only the type differs per -fs.
            // The line in syscalls.txt carries the ext2 default; a non-ext2
            // run rewrites it here rather than from a second table file,
            // because every other line of the vocabulary is filesystem-
            // neutral (paths come from the pool, flags from the gate).
            if let Some(mount) = t.tmpls.iter_mut().find(|tpl| tpl.is_entry) {
                let fstype = options.fs.as_str();
                if let Some(slot) = mount.strs.get_mut(2) {
                    *slot = vec![fstype.to_string()];
                }
            }
            eprintln!("[afl] syscall table: {} templates (fs {})", t.tmpls.len(), options.fs);
            t
        }
        Err(e) => {
            eprintln!("[afl] FATAL {e}");
            std::process::exit(2);
        }
    };
    let kb = match OpKb::load(&manifest_dir.join("operators.txt").to_string_lossy()) {
        Ok(k) => {
            eprintln!("[afl] operator knowledge base: {} entries", k.len());
            k
        }
        Err(e) => {
            eprintln!("[afl] operator knowledge base: none ({e})");
            OpKb::default()
        }
    };

    let minicov = options.coverage.as_ref().map(|_| options.worker_dir(options.workdir.join("mc")));
    // The option parser required the pair for a run, and `-checkcov` has
    // already returned above, so both are present here.
    let kernel = options.kernel.expect("options: -kernel");
    let kernel_orig = kernel.clone();
    let initrd = options.initrd.expect("options: -initrd");
    let cfg = QemuCfg::for_run(&options.workdir, &runtime_dir, kernel, initrd,
        options.seed_image.as_deref(), &options.fs, &options.accel, minicov);
    let mut exec = QemuExec::new(cfg, &profdata_bin, !resident_mode);
    eprintln!("[afl] seed image: {}", exec.cfg.seed_image.display());
    eprintln!(
        "[afl] kernel: {}  initrd: {}",
        exec.cfg.kernel.display(),
        exec.cfg.initrd.display()
    );
    // ramfs has no image dimension: the kernel ignores the source device
    // for a memory filesystem. The executor still stages one disk as vda
    // (the boot contract names it), so a ramfs run mints a blank placeholder
    // once, here, and every round stages the same zeros.
    if options.fs == "ramfs" && options.seed_image.is_none() {
        let blank = exec.cfg.seed_image.clone();
        if !blank.exists() {
            std::fs::write(&blank, vec![0u8; 1 << 20]).unwrap_or_else(|e| {
                startup_error(format!("write {}: {e}", blank.display()))
            });
        }
    }
    let mut oracle = Oracle::new(&manifest_dir.join("oracle_bridge.py").to_string_lossy(), &out_dir)
        .with_fs(&options.fs)
        .with_daemon(true);
    oracle.set_post_image(Some(exec.cfg.target_image.clone()));
    if let Some(lib) = lkl_lib {
        eprintln!("[afl] L2 reference: parallel LKL ({})", lib.display());
    }
    let mut dedup = Dedup::default();
    let mut saved_crashes: HashSet<String> = HashSet::new();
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
    // ramfs has no image dimension (it mounts empty), so it runs pristine.
    // ext2 builds its fixtures through `oracle.fixtures` -- the Python
    // mutator's pokes encode months of measured corrections and are the
    // one place the Python side still owns. exFAT builds them here, in
    // Rust (`exfat.rs`): the same shape of pool, one source of truth.
    let no_fixbuild = options.fixtures.is_some() || options.fs == "ramfs";
    let fixdir = options.fixtures.clone().unwrap_or_else(|| runtime_dir.join("fixtures"));
    // The builder is `oracle.fixtures`, resolved from the repository this
    // crate was built in, not from a hardcoded deployment path. It used to say
    // `asterfuzz.fixtures`, the pre-rename package name, which does not exist
    // here: every run silently continued pristine-only.
    let built: Option<Result<(), String>> = if no_fixbuild {
        None
    } else if options.fs == "exfat" {
        match exfat::build_fixtures(&exec.cfg.seed_image, &fixdir, N_FIXTURES, seed) {
            Ok((tries, wrecked, inert, dupes)) => {
                eprintln!(
                    "[afl] exfat fixtures built: fix0 pristine + {N_FIXTURES} perturbed \
                     ({tries} tries, {wrecked} rejected unmountable, {inert} rejected inert, {dupes} rejected duplicate)"
                );
                Some(Ok(()))
            }
            Err(e) => {
                eprintln!("[afl] WARNING: exfat fixture build failed: {e}");
                Some(Err(e.to_string()))
            }
        }
    } else {
        let st = Command::new("python3")
            .args([
                "-m", "oracle.fixtures",
                exec.cfg.seed_image.display().to_string().as_str(),
                fixdir.display().to_string().as_str(),
                &N_FIXTURES.to_string(),
            ])
            .current_dir(&repo_root)
            .stdin(Stdio::null())
            .status();
        Some(st.map(|st| if st.success() { Ok(()) } else { Err(format!("exit {st}")) }).unwrap_or_else(|e| Err(e.to_string())))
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
    let fix_build_ok = matches!(&built, Some(Ok(())));
    if no_fixbuild && !fixtures.is_empty() {
        eprintln!(
            "[afl] image fixtures: {} (pre-minted, builder disabled)",
            fixtures.len()
        );
    } else if no_fixbuild {
        eprintln!(
            "[afl] WARNING: -fixtures {} has no \
             fix* images; running pristine-only",
            fixdir.display()
        );
        fixtures = vec![exec.cfg.seed_image.clone()];
    } else if fix_build_ok && !fixtures.is_empty() {
        eprintln!("[afl] image fixtures: {} (fix0 pristine, frozen)", fixtures.len());
    } else {
        let why = match &built {
            Some(Err(e)) => e.clone(),
            Some(Ok(())) => "no fixtures written".to_string(),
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
    let mut resident_exec: Option<resident::ResidentExec> = None;
    if resident_mode {
        let cov_index = if options.coverage.is_some() {
            match ramcov::RamCovIndex::from_elf(&kernel_orig, cov_filter) {
                Ok(idx) => {
                    eprintln!(
                        "[afl] resident RAM coverage: {} entries / {} distinct functions at phys {:#x}",
                        idx.entry_count(),
                        idx.matching_names,
                        idx.cnts_paddr
                    );
                    Some(std::sync::Arc::new(idx))
                }
                Err(e) => {
                    eprintln!("[afl] FATAL: resident RAM coverage index: {e}");
                    std::process::exit(2);
                }
            }
        } else {
            None
        };
        let initial_disk_bytes = std::fs::metadata(&exec.cfg.seed_image)
            .map(|m| m.len())
            .unwrap_or(8 * 1024 * 1024);
        let rcfg = resident::ResidentCfg {
            dir: runtime_dir.join("resident"),
            kernel: exec.cfg.kernel.clone(),
            initrd: exec.cfg.initrd.clone(),
            accel: exec.cfg.accel.clone(),
            fs: exec.cfg.fs.clone(),
            initial_disk_bytes,
            round_timeout: std::time::Duration::from_secs(exec.cfg.boot_timeout_s.min(10)),
            boot_timeout: std::time::Duration::from_secs(exec.cfg.boot_timeout_s),
            fast_scan: options.fast_scan,
            reset_every: options.resident_reset,
            cov_index,
        };
        match resident::ResidentExec::start(rcfg) {
            Ok(r) => {
                eprintln!(
                    "[afl] resident mode: guest up (fast_scan={}, reset_every={})",
                    options.fast_scan, options.resident_reset
                );
                resident_exec = Some(r);
            }
            Err(e) => {
                eprintln!("[afl] FATAL: resident executor: {e}");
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
    let force_fixture = options.fixture;
    if let Some(i) = force_fixture {
        if i >= fixtures.len() {
            eprintln!(
                "[afl] FATAL: -fixture {i} but only {} fixtures exist",
                fixtures.len()
            );
            std::process::exit(2);
        }
        eprintln!(
            "[afl] image pinned: every boot runs against {}",
            fixtures[i].display()
        );
    }

    let mut rng = StdRng::seed_from_u64(worker_seed);
    // The path pool, built from the same frozen seed the fixtures derive from.
    //
    // Hydra's `istat` step, done once at startup. It is deliberately built from
    // `seed_image` and not from whichever fixture a given iteration will run
    // against: the pool is a *naming* aid, and a perturbed image still has the
    // same names far more often than it has different ones, while parsing five
    // images per round to keep the pool in sync with bytes that are about to be
    // thrown away would buy nothing.
    let pool = if options.fs == "ext2" {
        std::fs::read(&exec.cfg.seed_image)
            .ok()
            .and_then(|b| image::pool_from_image(&b))
    } else {
        if options.fs == "ramfs" {
            // ramfs mounts empty: the only truthful "existing" path is the
            // root, and every call names a fresh one under it.
            Some(image::pool_for_empty_fs())
        } else {
            // exFAT: the engine's ext2 reader cannot walk the image, so the
            // pool is the shared seed tree.
            Some(image::pool_from_seed_tree(true))
        }
    };
    match &pool {
        Some(p) if options.fs == "ext2" => eprintln!(
            "[afl] image path pool: {} objects ({} dir, {} non-dir) from {}",
            p.len(),
            p.dirs.len(),
            p.non_dirs.len(),
            exec.cfg.seed_image.display()
        ),
        Some(p) => eprintln!(
            "[afl] path pool: {} objects ({} dir, {} non-dir) from the shared seed tree (fs {})",
            p.len(),
            p.dirs.len(),
            p.non_dirs.len(),
            options.fs
        ),
        None => eprintln!(
            "[afl] WARNING: could not parse {} -- path arguments will be invented",
            exec.cfg.seed_image.display()
        ),
    }

    // The image dimension's working set for a run that derives images: the
    // directory derived images are written to, and the seed's bytes as the
    // splice donor (the same role `base` plays in `build_fixtures`).
    let imgdir = runtime_dir.join("images");
    std::fs::create_dir_all(&imgdir).unwrap_or_else(|e| startup_error(format!("{}: {e}", imgdir.display())));
    let seed_bytes = std::fs::read(&exec.cfg.seed_image).unwrap_or_default();
    if options.fs == "exfat" || options.fs == "ext2" {
        eprintln!(
            "[afl] image dimension: online {} derivation (crash_hunt={})",
            options.fs, options.crash_hunt
        );
    }
    let mut mutator = SysMutator::new(table, 48, pool, kb)
        // Relative-path resolution is broken on exFAT (measured: from /mnt,
        // `openat("D1/A_RW")` answers ENOENT and `openat("/mnt/D1/A_RW")`
        // opens the file), so a corpus written with relative paths reaches
        // nothing there. The mount point is what the engine's own entry call
        // uses.
        // The init does `cd /mnt` before the program runs, and the program
        // then mounts over /mnt -- so the cwd points at the layer that was
        // just covered, and a *relative* path resolves against it and
        // answers ENOENT (measured on ext2 and exFAT alike:
        // `openat("d1/a_rw")` -> ENOENT, `openat("/mnt/d1/a_rw")` -> 3).
        // Every filesystem gets the prefix for that reason, not just exFAT.
        .with_path_prefix("/mnt")
        .with_crash_hunt(options.crash_hunt);
    // The queue of inputs the run kept. This used to be libAFL's `StdState` +
    // `InMemoryCorpus`; with the plugin feedback gone there is nothing for the
    // state to hold that a `Vec` does not, and a `Vec` is what the AFL queue
    // discipline (round-robin over entries, append on keep) wants anyway.
    // How many inputs the run kept. A Vec used to live here, but nothing
    // ever read it back -- the pool below is what mutation draws from -- so
    // the count is the whole state.
    let mut corpus: usize = 0;

    let mut seeds = load_seeds(&seed_dir.to_string_lossy());
    // A program that does not open with the entry call has nothing for its
    // later calls to act on, so every seed gets one. Counted, because a
    // corpus that needed this on every entry is a corpus written against a
    // different contract.
    {
        let mut rng = StdRng::seed_from_u64(seed);
        let mut prefixed = 0usize;
        for s in seeds.iter_mut() {
            // The committed corpus was written against ext2 and names its
            // paths lowercase. On exFAT every path variable is uppercased
            // in place (the same rule the seed image and the pool follow):
            // a lowercase name fails Asterinas' exFAT name hash and the
            // call reaches nothing. Only STRING variables are touched;
            // `/dev/vda` and `/mnt` have no case to change, so the
            // uppercase is a no-op there.
            if options.fs == "exfat" {
                for v in s.prog.variables.iter_mut() {
                    if v.vtype == 0x02 && !v.value.is_empty() {
                        v.value = v.value.iter().map(|&b| b.to_ascii_uppercase()).collect();
                    }
                }
            }
            // Path arguments get the mount point, the way the mutator does
            // for the calls it builds. Every filesystem needs it: the init
            // does `cd /mnt` before the program runs and the program then
            // mounts over /mnt, so a relative path resolves against the
            // covered layer and answers ENOENT (measured on ext2 and exFAT
            // alike). Only variables a *path* position names are touched --
            // the same program carries xattr names and the filesystem type
            // as strings, and prefixing those was the first attempt's bug.
            s.prog = mutator.prefix_seed_paths(s.prog.clone());
            if mutator.ensure_entry(&mut rng, &mut s.prog) {
                prefixed += 1;
            }
        }
        if prefixed > 0 {
            eprintln!("[afl] {prefixed} of {} seeds lacked the entry call; added", seeds.len());
        }
    }
    eprintln!(
        "[afl] seeds={} budget={} boot_timeout={}s",
        seeds.len(),
        total_disp,
        exec.cfg.boot_timeout_s
    );
    if seeds.is_empty() {
        eprintln!("[afl] WARNING: no seeds in {}; starting from one built-in", seed_dir.display());
    }

    // Coverage is on iff a dump directory was given. Without it the run is
    // BLIND -- no profiles, nothing kept on novelty, and the faster boot that
    // comes with skipping the dump. A blind run is a legitimate control arm,
    // but it must say so.
    let coverage = exec.cfg.minicov.is_some();
    if !coverage {
        eprintln!(
            "[afl] WARNING: running BLIND without -coverage \
             (no coverage collected, nothing kept on novelty)"
        );
    }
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

    let cov_baseline: Option<String> = None;
    let cov_measure_only = false;
    let keep_on_finding = true;
    let adaptive_mix = true;
    let shared_every: u64 = 5;
    let no_auto_baseline = false;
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
                    if run_should_stop(deadline) {
                        eprintln!(
                            "[afl] {} during the baseline phase, stopping",
                            stop_reason(deadline, time_budget)
                        );
                        break;
                    }
                    let mut base_prog = prog::Prog::default();
                    if resident_exec.as_ref().is_some_and(|res| res.fast_scan()) {
                        let mut base_rng = StdRng::seed_from_u64(seed);
                        mutator.ensure_entry(&mut base_rng, &mut base_prog);
                    }
                    let empty = SysInput::new(base_prog);
                    let r = match run_round(&mut exec, &mut snap_pool, &mut resident_exec, &mut oracle, &empty, &fixtures, *fx, None) {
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
                    if r.dead {
                        // Do not absorb panic/crash coverage into the healthy baseline.
                        continue;
                    }
                    if let Some(delta) = r.ram_cov {
                        if delta.matching_names > 0 {
                            fs_total = delta.matching_names;
                        }
                        fn_union.extend(delta.functions);
                        feat_union.extend(delta.features);
                        n_blobs += 1;
                    } else if let Some(blob) = &r.minicov_blob {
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
                "[afl] keep rule: feature novelty OR a finding new to this run"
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
    resident: &mut Option<resident::ResidentExec>,
    oracle: &mut Oracle,
    input: &SysInput,
    fixtures: &[std::path::PathBuf],
    fixture: usize,
    lkl_ctx: Option<(&str, &std::path::Path, &std::path::Path, &std::path::Path, &str)>,
) -> Result<executor::RunResult, String> {
    // The one image this round runs against, resolved from the same list the
    // oracle will judge against. It used to be resolved twice -- here from
    // the snapshot pool, falling back to the pristine seed when there was no
    // pool (every cold-boot run), and in the oracle call from `fixtures[fx]`
    // -- so a cold run staged the pristine seed while the oracle was told it
    // was judging fix3. The image dimension never reached the guest.
    let fixture_image = fixtures
        .get(fixture)
        .cloned()
        .unwrap_or_else(|| exec.cfg.seed_image.clone());
    oracle.set_lkl_trace(None);
    let round_image = pool
        .as_ref()
        .and_then(|p| p.image(fixture))
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| fixture_image.clone());
    // The tree the model replays against, read from the image this round
    // actually runs against (snapshot or cold boot alike). Only exFAT asks
    // for it: ext2's bridge parses the image itself, and ramfs mounts nothing.
    // Setting this before branching guarantees snapshot rounds never miss the
    // tree or inherit a stale tree from a previous cold-boot round.
    if exec.cfg.fs == "exfat" {
        let tree_path = exec
            .cfg
            .target_image
            .parent()
            .map(|d| d.join("fs_tree.json"))
            .unwrap_or_else(|| std::path::PathBuf::from("fs_tree.json"));
        match exfat::dump_tree_json(&round_image, &tree_path) {
            Ok(()) => oracle.set_fs_tree(Some(tree_path)),
            Err(e) => {
                // No tree means no model for this round, which the bridge
                // already handles; the round is still judged by L1 and the
                // byte-fact oracles.
                eprintln!("[afl] WARN: exFAT tree for this round: {e}");
                oracle.set_fs_tree(None);
            }
        }
    } else {
        oracle.set_fs_tree(None);
    }
    let lkl_job = lkl_ctx.and_then(|(py, script, lib, workdir, tag)| {
        match oracle::LklJob::spawn(py, script, lib, &round_image, input, workdir, tag) {
            Ok(j) => Some(j),
            Err(e) => {
                eprintln!("[afl] WARN: LKL spawn failed for {tag}: {e}");
                None
            }
        }
    });
    if let Some(res) = resident.as_mut() {
        let r = res.run_round(&round_image, &input.prog.serialize())?;
        exec.boots += 1;
        if r.dead {
            exec.guest_deaths += 1;
        }
        exec.guest_recoveries = res.restarts;
        if exec.cfg.minicov.is_some() {
            if r.ram_cov.is_some() {
                exec.minicov_dumps += 1;
            } else {
                exec.minicov_misses += 1;
            }
        }
        let post = if !r.dead && !r.timed_out && !res.fast_scan() && exec.cfg.fs != "ramfs" {
            Some(res.fs_disk().to_path_buf())
        } else {
            None
        };
        oracle.set_post_image(post);
        if let Some(job) = lkl_job {
            match job.finish() {
                Ok(p) => oracle.set_lkl_trace(Some(p)),
                Err(e) => eprintln!("[afl] WARN: {e}"),
            }
        }
        return Ok(r);
    }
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
    // `fixture_image` is already the snapshot pool's image for this index
    // when there is a pool, else the fixture list's, else the seed: the
    // same resolution the oracle call below makes.
    exec.stage_image(&round_image)
        .map_err(|e| format!("cannot stage {}: {e}", round_image.display()))?;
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
    let mut pool_feats: Vec<HashSet<u64>> = Vec::new();
    let mut feature_hits: HashMap<u64, u32> = HashMap::new();
    let mut launch_failures = 0u32;
    let mut oracle_failures = 0u32;
    // The background coverage parser. One blob is in flight at a time: the
    // parse of round N overlaps the guest of round N+1.
    let mut cov_parser = CoverageParser::new();
    // The seed whose coverage is still being parsed. The parse runs on a
    // background thread while the next seed's guest works, so the seed's
    // own verdict lands one seed later.
    let mut pending_seed: Option<(usize, usize, usize, SysInput)> = None;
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
    let shared_map = coverage;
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
    let mut shared_crashes: Option<shared::SharedCrashes> = if !shared_dir.is_empty() {
        Some(shared::SharedCrashes::open(std::path::Path::new(&shared_dir)))
    } else {
        None
    };
    let mut region_bandit = ext2::RegionBandit::new();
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
    let publish_policy = shared::PublishPolicy::CampaignNovelty;
    let diversity_percent = 0;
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
        if run_should_stop(deadline) {
            eprintln!(
                "[afl] {} during the seed pass, after {} seed(s), stopping",
                stop_reason(deadline, time_budget),
                si
            );
            break;
        }
        // The seed pass runs against the pristine image unless the run
        // pins a fixture, so the fixture index is 0 or the pinned one.
        let seed_fixture = force_fixture.unwrap_or(0);
        let seed_tag = format!("seed{si}");
        let lkl_ctx = lkl_lib.as_deref().map(|lib| {
            (
                "python3",
                lkl_replay_script.as_path(),
                lib,
                std::path::Path::new(&out_dir),
                seed_tag.as_str(),
            )
        });
        let r = match run_round(&mut exec, &mut snap_pool, &mut resident_exec, &mut oracle, &s, &fixtures, seed_fixture, lkl_ctx) {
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
        if let Some((psi, pool_idx, pops, pseed)) = pending_seed.take() {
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
            for &f in &feats {
                if seen_features.insert(f) {
                    gained += 1;
                }
                *feature_hits.entry(f).or_insert(0) += 1;
            }
            if let Some(slot) = pool_feats.get_mut(pool_idx) {
                *slot = feats;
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
            Ok(mut fs) => {
                oracle_failures = 0;
                if r.dead && !fs.iter().any(|f| f.kind == "crash") {
                    let tail = r
                        .console
                        .lines()
                        .rev()
                        .find(|l| !l.trim().is_empty())
                        .unwrap_or("no console output")
                        .chars()
                        .take(160)
                        .collect::<String>();
                    let h = input::image_hash(&fixtures[seed_fixture]).unwrap_or(0);
                    fs.push(Finding {
                        kind: "crash".into(),
                        layer: "L1".into(),
                        dedup: format!("crash:guest-death:{:012x}", h & 0xffff_ffff_ffff),
                        detail: format!("guest died during seed round (tail: {tail})"),
                        fixture: fixtures[seed_fixture].display().to_string(),
                        image_id: format!("{h:016x}"),
                        input: format!("{tag}.prog"),
                        dirty: seed_fixture != 0,
                    });
                }
                record_findings(&mut dedup, &mut all_findings, &mut known_findings,
                                &baseline, &out_dir, &fs, &s, &tag);
                if r.dead || fs.iter().any(|f| f.kind == "crash") {
                    save_crash_reproducer(
                        std::path::Path::new(&out_dir),
                        &tag,
                        &fixtures[seed_fixture],
                        &s,
                        &r.console,
                        &fs,
                        &mut saved_crashes,
                        &mut shared_crashes,
                    );
                }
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
        let pool_idx = pool.len();
        pending_seed = Some((si, pool_idx, s.prog.syscalls.len(), s.clone()));
        pool.push(s);
        pool_feats.push(HashSet::new());
        // Hand this seed's coverage blob to the background parser. It is
        // parsed while the next seed's guest runs.
        if coverage {
            if let Some(delta) = r.ram_cov {
                cov_parser.submit_ready(delta);
            } else if let Some(blob) = &r.minicov_blob {
                cov_parser.start(&profdata_bin, &profdata_ld, blob, cov_filter.as_deref());
            }
        }
    }
    // The last seed's coverage was handed to the parser but no seed
    // follows to collect it, so it is collected here.
    if let Some((psi, pool_idx, pops, pseed)) = pending_seed.take() {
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
        for &f in &feats {
            if seen_features.insert(f) {
                gained += 1;
            }
            *feature_hits.entry(f).or_insert(0) += 1;
        }
        if let Some(slot) = pool_feats.get_mut(pool_idx) {
            *slot = feats;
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
    if let Some(sf) = shared_features.as_mut() {
        sf.seed(&seen_features);
        sf.flush();
    }
    if pool.is_empty() {
        if run_should_stop(deadline) {
            // The run ended before the first seed was booted. That is not a
            // broken corpus; it is a run that had no time to start.
            eprintln!("[afl] {} before any seed was booted", stop_reason(deadline, time_budget));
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
    // The frozen fixtures' content hashes, computed once: the key of a
    // (program, image) pair needs the image's identity, and re-hashing an
    // 8 MB volume on every round that draws fix3 is waste.
    let mut fixture_key_cache: HashMap<usize, u64> = HashMap::new();
    // Every seed's key, not just the first: a mutation that rebuilds a byte
    // identical copy of seed #3 passes a one-element prelude and costs a full
    // boot to be told nothing. The seed pass already ran all of them, so all
    // of their keys belong here.
    for s in &pool {
        keys.insert(s.key());
    }
    // Round-robin cursor over the pool (AFL's queue walk).
    let mut pool_cursor = 0usize;
    // The round whose coverage is still being parsed. The parse is the only
    // expensive step that does not need the guest, so it runs on its own
    // thread while the next round's guest works.
    let mut pending: Option<PendingRound> = None;

    // An endless range keeps `for`'s own increment, so the `continue`s
    // below still advance `i`; the deadline or Ctrl+C is the only way out.
    for i in 0u64.. {
        if run_should_stop(deadline) {
            eprintln!(
                "[afl] {} after {} boots, stopping",
                stop_reason(deadline, time_budget),
                exec.boots
            );
            break;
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
            &mut fixtures,
            &mut pool_feats,
            &mut feature_hits,
            &mut region_bandit,
        );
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
        // Every so often, take an input another worker found interesting and
        // mutate *that* instead of this worker's own pool. Without this,
        // each worker explores its own neighbourhood and the run is N
        // fuzzers side by side instead of one campaign. The input joins
        // this worker's pool too, so it is not replayed once and forgotten,
        // and it joins *before* the queue walk so the walk can pick it; the
        // image is then derived after the walk, from whichever parent won.
        //
        // `parent_from_shared` is what the mutation-yield metric is about:
        // the question is not how many inputs the workers handed over, but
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
                if let Some((si, taken_feats)) = sc.take_rarest(counts.as_ref()) {
                    shared_taken += 1;
                    parent_from_shared = true;
                    // An entry bound to an image the publisher derived has
                    // to find that image in *this* worker's pool, or the
                    // next round resolves it to the seed. The shared
                    // directory holds a copy under the content hash.
                    if let Some(img) = si.fixture.as_deref() {
                        if !fixtures.iter().any(|f| f == img) && img.exists() {
                            fixtures.push(img.to_path_buf());
                        }
                    }
                    for &f in &taken_feats {
                        *feature_hits.entry(f).or_insert(0) += 1;
                    }
                    pool.push(si.clone());
                    pool_feats.push(taken_feats);
                }
            }
        }
        // Parent first (AFL queue walk), then the image. The order used to
        // be the other way round, with the image drawn from the frozen pool
        // before the parent was known; a corpus entry now remembers the
        // image it reached new code on, and the image dimension derives
        // from that, so the parent has to be picked first.
        region_bandit.tick();
        let (parent_idx, base) = pick_parent(
            &pool,
            &pool_feats,
            &mut pool_cursor,
            &feature_hits,
            shared_features.as_mut().map(|sf| sf.counts()),
            &mut rng,
        );
        // The image this round runs against: the parent's, by default, so a
        // program kept from a dirty round is replayed and mutated against
        // the image it was found on. At P_DIRTY the image is *derived* one
        // step further from the parent's (the seed when the parent has
        // none): the image dimension mutates like the program does, and a
        // derived image that reaches new code joins the pool as a new
        // fixture its keeper is bound to. A pinned index skips all of this
        // -- the image dimension is then held constant on purpose.
        let mut derived: Option<std::path::PathBuf> = None;
        let mut derived_key: Option<u64> = None;
        let mut touched_regions: Vec<ext2::Ext2Region> = Vec::new();
        let fx = if let Some(pinned) = force_fixture {
            pinned
        } else if options.fs == "ramfs" {
            // ramfs has no image dimension: one entry, the blank disk.
            0
        } else if rng.random_bool(if options.crash_hunt { 0.65 } else { P_DIRTY })
            && (options.fs == "exfat" || options.fs == "ext2")
        {
            // Both exFAT and ext2 now evolve images online from the parent's
            // fixture (or seed when none); in `-crash-hunt` mode ext2 uses the
            // adaptive RegionBandit to avoid regions stuck on repeated crashes.
            let src = base
                .fixture
                .clone()
                .unwrap_or_else(|| exec.cfg.seed_image.clone());
            match derive_fixture(
                &options.fs,
                options.crash_hunt,
                &mut fixtures,
                &imgdir,
                &src,
                &seed_bytes,
                i,
                &region_bandit,
                &mut rng,
            ) {
                Some((ix, path, key, regions)) => {
                    derived = Some(path);
                    derived_key = Some(key);
                    touched_regions = regions;
                    ix
                }
                None => fixture_index_of(&fixtures, base.fixture.as_deref()),
            }
        } else {
            fixture_index_of(&fixtures, base.fixture.as_deref())
        };
        let mut inp = base.clone();
        // Bind this round's image to the program *before* the dedup check:
        // the key names the pair, so the same program on a different image
        // is a different test case, and a kept entry remembers which image
        // it reached new code on. The derived image's hash is already in
        // hand; the frozen fixtures' hashes are memoised.
        if fx != 0 {
            if let Some(path) = fixtures.get(fx).cloned() {
                let key = match (&derived, derived_key) {
                    (Some(d), Some(k)) if d == &path => k,
                    _ => match fixture_key_cache.get(&fx) {
                        Some(k) => *k,
                        None => {
                            let k = input::image_hash(&path).unwrap_or(0);
                            fixture_key_cache.insert(fx, k);
                            k
                        }
                    },
                };
                inp.fixture = Some(path);
                inp.image_key = Some(key);
            }
        } else {
            inp.fixture = None;
            inp.image_key = None;
        }
        let nsteps = 1 + rng.random_range(0..3);
        let mut changed = false;
        let mut last_class: Option<mutator::MutClass> = None;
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
                // Record only the last mutation class that changed the program;
                // it is attached to PendingRound once the round actually runs,
                // so multi-step edits and skipped duplicates cannot skew the tuner.
                last_class = Some(class);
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
        if !changed && derived.is_none() {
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
                "python3",
                lkl_replay_script.as_path(),
                lib,
                std::path::Path::new(&out_dir),
                iter_tag.as_str(),
            )
        });
        let r = match run_round(&mut exec, &mut snap_pool, &mut resident_exec, &mut oracle, &inp, &fixtures, fx, lkl_ctx) {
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
        let mut fs = match oracle.check(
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
        // If the guest died (QEMU exit, CPU fault, or kernel panic) and the
        // Python oracle did not emit an L1 crash finding (e.g. a triple fault
        // or silent reboot before a full panic header), synthesize one so
        // every Linux-crash-equivalent guest death is recorded and saved.
        if r.dead && !fs.iter().any(|f| f.kind == "crash") {
            let tail: String = r
                .console
                .lines()
                .rev()
                .find(|l| !l.trim().is_empty())
                .unwrap_or("guest died without console output")
                .chars()
                .take(160)
                .collect();
            let h = input::image_hash(&fixtures[fx]).unwrap_or(0);
            fs.push(Finding {
                kind: "crash".into(),
                layer: "L1".into(),
                dedup: format!("crash:guest-death:{:012x}", h & 0xffff_ffff_ffff),
                detail: format!("guest died during round (tail: {tail})"),
                fixture: fixtures[fx].display().to_string(),
                image_id: format!("{h:016x}"),
                input: format!("{tag}.prog"),
                dirty: fx != 0,
            });
        }
        // Which image this round ran against, so the image dimension is
        // auditable after the fact: a run that drew dirty fixtures but
        // staged the pristine seed every time (the old cold-boot bug) looks
        // identical to one that never drew them unless this line exists.
        if !fs.is_empty() || fx != 0 {
            eprintln!("[afl] it{i}: fix{fx} ({}) findings={}", fixtures[fx].file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(), fs.len());
        }
        let novel = record_findings(&mut dedup, &mut all_findings, &mut known_findings,
                                   &baseline, &out_dir, &fs, &inp, &tag);
        let is_crash = r.dead || fs.iter().any(|f| f.kind == "crash");
        let crash_novel = if is_crash {
            save_crash_reproducer(
                std::path::Path::new(&out_dir),
                &tag,
                &fixtures[fx],
                &inp,
                &r.console,
                &fs,
                &mut saved_crashes,
                &mut shared_crashes,
            )
        } else {
            false
        };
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
            derived: derived.clone(),
            derived_key,
            parent_image: base
                .fixture
                .as_ref()
                .and_then(|p| p.file_name())
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "-".into()),
            input: inp.clone(),
            novel,
            parent_from_shared,
            mut_class: last_class,
            crashed: is_crash,
            crash_novel,
            touched_regions,
        });

        // Hand this round's coverage blob to the background parser. It is
        // parsed while the next round's guest runs, and collected at the
        // top of that round.
        if coverage {
            if let Some(delta) = r.ram_cov {
                cov_parser.submit_ready(delta);
            } else if let Some(blob) = &r.minicov_blob {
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

        if (i + 1) % 5 == 0 {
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
        &mut fixtures,
        &mut pool_feats,
        &mut feature_hits,
        &mut region_bandit,
    );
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
        //
        // An interrupted run is not that: Ctrl+C before the first round
        // finished leaves no blob to judge, and that is the user's doing.
        if exec.minicov_dumps == 0 && !stop::requested() {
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
    if options.fs == "ext2" {
        eprintln!("[afl] ext2 region bandit: {}", region_bandit.summary());
    }

    // The snapshot guests are still running; stop them before the process
    // goes away, so the next run does not find their disks locked.
    if let Some(p) = snap_pool.as_mut() {
        p.shutdown();
    }
    if let Some(r) = resident_exec.as_mut() {
        r.shutdown();
    }
    for (k, v) in dedup.counts() {
        eprintln!("      {k}  x{v}");
    }
}

fn startup_error(message: impl std::fmt::Display) -> ! {
    eprintln!("[afl] {message}. Use --help for startup options.");
    std::process::exit(2);
}

/// Whether the run should end now: its budget ran out, or Ctrl+C asked.
///
/// `deadline` is `None` for an unbounded run, where only Ctrl+C ends it.
fn run_should_stop(deadline: Option<Instant>) -> bool {
    deadline.is_some_and(|d| Instant::now() >= d) || stop::requested()
}

/// The phrase the stop messages share: which of the two reasons applies.
fn stop_reason(deadline: Option<Instant>, time_budget: u64) -> String {
    if deadline.is_some_and(|d| Instant::now() >= d) {
        format!("time budget {time_budget}s reached")
    } else {
        "interrupted".to_string()
    }
}

/// Run N workers and wait for them.
///
/// Each worker receives the same run options and its own index.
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
fn run_scheduler(args: &[String], workers: usize, out_dir: &std::path::Path) -> i32 {
    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("[afl] FATAL: cannot find my own executable: {e}");
            return 2;
        }
    };
    // The shared corpus directory. It lives beside the workers' output so
    // that a run is self-contained: one directory to look at afterwards.
    let shared = out_dir.join("shared");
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

    let spawn = |id: usize, children: &mut Vec<Option<std::process::Child>>| -> std::io::Result<()> {
        let mut cmd = std::process::Command::new(&exe);
        cmd.arg("__worker").arg(id.to_string()).args(args);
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
    //
    // A stop reaches the scheduler through its own SIGINT handler. The
    // workers are separate processes with the same handler, and a Ctrl+C
    // from a terminal reaches all of them at once, but `kill -INT <pid>`
    // reaches only the scheduler. So the stop is forwarded: each live
    // worker gets the signal, and each takes the ordinary exit path --
    // status 0, which the loop below already treats as "finished".
    let mut forwarded = false;
    loop {
        if stop::requested() && !forwarded {
            for child in children.iter_mut().flatten() {
                // `Child::kill_with` is not stable; the pid is.
                unsafe {
                    libc::kill(child.id() as libc::pid_t, libc::SIGINT);
                }
            }
            eprintln!("[afl] scheduler: interrupted, stopping the workers");
            forwarded = true;
        }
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
                    // Not after a stop: a worker that died in the race
                    // between the signal and its exit must stay down.
                    if restarts[id] < MAX_RESTARTS && !stop::requested() {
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
/// Derive a worker-specific RNG seed so parallel workers explore distinct
/// mutation streams instead of replaying the exact same sequence. Worker 0
/// keeps `base` unchanged to preserve single-worker reproducibility.
fn worker_rng_seed(base: u64, worker_id: usize) -> u64 {
    if worker_id == 0 {
        return base;
    }
    // SplitMix64 finalizer over worker_id mixed into base.
    let mut z = (worker_id as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    base ^ (z ^ (z >> 31))
}

fn pick_queue(pool: &[SysInput], cursor: &mut usize) -> (usize, SysInput) {
    let i = *cursor % pool.len();
    *cursor += 1;
    (i, pool[i].clone())
}

/// Coverage-guided parent selection: half of rounds walk the queue in order
/// (preventing starvation of seeds and newly kept entries), and half run a
/// lightweight 6-way tournament favoring entries that cover rare features.
fn pick_parent(
    pool: &[SysInput],
    pool_feats: &[HashSet<u64>],
    cursor: &mut usize,
    local_hits: &HashMap<u64, u32>,
    shared_counts: Option<&HashMap<u64, u32>>,
    rng: &mut impl rand::Rng,
) -> (usize, SysInput) {
    if pool.len() <= 1 || rng.random_bool(0.5) {
        return pick_queue(pool, cursor);
    }
    let k = pool.len().min(6);
    let mut best_idx = rng.random_range(0..pool.len());
    let mut best_score = parent_rarity_score(
        pool_feats.get(best_idx),
        pool[best_idx].prog.syscalls.len(),
        local_hits,
        shared_counts,
    );
    for _ in 1..k {
        let idx = rng.random_range(0..pool.len());
        let sc = parent_rarity_score(
            pool_feats.get(idx),
            pool[idx].prog.syscalls.len(),
            local_hits,
            shared_counts,
        );
        if sc > best_score {
            best_score = sc;
            best_idx = idx;
        }
    }
    (best_idx, pool[best_idx].clone())
}

fn parent_rarity_score(
    feats: Option<&HashSet<u64>>,
    n_syscalls: usize,
    local_hits: &HashMap<u64, u32>,
    shared_counts: Option<&HashMap<u64, u32>>,
) -> f64 {
    let Some(fs) = feats else {
        return 0.0;
    };
    if fs.is_empty() {
        return 0.0;
    }
    let mut score = 0.0f64;
    for &f in fs {
        let local = local_hits.get(&f).copied().unwrap_or(1).max(1) as f64;
        let shared = shared_counts
            .and_then(|c| c.get(&f).copied())
            .unwrap_or(1)
            .max(1) as f64;
        score += 1.0 / (local * shared);
    }
    // Mild preference for compact programs that achieve high rarity.
    score / (1.0 + 0.04 * n_syscalls as f64)
}

/// The pool index of `image`, or 0 when it is none or not in the pool. A
/// corpus entry's image is always one the pool holds (it was added when the
/// image was derived, or it is the seed), so the fallback is for an entry
/// loaded from a queue whose image file has since gone.
fn fixture_index_of(fixtures: &[std::path::PathBuf], image: Option<&std::path::Path>) -> usize {
    image
        .and_then(|p| fixtures.iter().position(|f| f == p))
        .unwrap_or(0)
}

/// Derive one image from `src` and, when the guest can mount it, add it to
/// the pool. Returns the new index and its path. The derived image is
/// written under `imgdir` as `it{round}.img`, so a kept corpus entry's
/// `fixture` names a file that outlives the run; the pool only grows at its
/// tail, so the snapshot pool's indices (built at startup for the frozen
/// fixtures) stay aligned with it.
fn derive_fixture(
    fs: &str,
    crash_hunt: bool,
    fixtures: &mut Vec<std::path::PathBuf>,
    imgdir: &std::path::Path,
    src: &std::path::Path,
    donor: &[u8],
    round: u64,
    bandit: &ext2::RegionBandit,
    rng: &mut impl rand::Rng,
) -> Option<(usize, std::path::PathBuf, u64, Vec<ext2::Ext2Region>)> {
    let base = std::fs::read(src).ok()?;
    let (cand, regions) = if fs == "exfat" {
        let c = exfat::mutate(&base, donor, rng);
        if !crash_hunt && !exfat::usable(&c) {
            return None;
        }
        (c, Vec::new())
    } else if fs == "ext2" {
        let (c, regs) = ext2::mutate_with_bandit(&base, donor, rng, crash_hunt, bandit);
        if !crash_hunt && !ext2::usable(&c) {
            return None;
        }
        (c, regs)
    } else {
        return None;
    };
    let path = imgdir.join(format!("it{round}.img"));
    std::fs::write(&path, &cand).ok()?;
    // The content hash is taken here, where the bytes are already in hand:
    // it is what makes a kept entry's key name the *pair* (program, image)
    // without re-reading 8 MB on every dedup check.
    let key = input::image_hash(&path)?;
    fixtures.push(path.clone());
    Some((fixtures.len() - 1, path, key, regions))
}

/// Persist a self-contained crash reproducer (disk image + program + console)
/// under `<out_dir>/crashes/` so every kernel panic / fault / guest death can
/// be replayed standalone.
fn save_crash_reproducer(
    out_dir: &std::path::Path,
    tag: &str,
    image: &std::path::Path,
    input: &SysInput,
    console: &str,
    findings: &[Finding],
    saved_crashes: &mut HashSet<String>,
    shared_crashes: &mut Option<shared::SharedCrashes>,
) -> bool {
    let sig = findings
        .iter()
        .find(|f| f.kind == "crash")
        .map(|f| f.dedup.as_str())
        .unwrap_or("crash:guest-death");
    let novel = match shared_crashes.as_mut() {
        Some(sc) => sc.record_and_check_novel(sig),
        None => !saved_crashes.contains(sig),
    };
    saved_crashes.insert(sig.to_string());
    if !novel {
        return false;
    }
    let crash_dir = out_dir.join("crashes");
    let _ = std::fs::create_dir_all(&crash_dir);
    let safe_sig: String = sig
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
        .take(64)
        .collect();
    let stem = format!("{tag}_{safe_sig}");
    let img_dst = crash_dir.join(format!("{stem}.img"));
    let prog_dst = crash_dir.join(format!("{stem}.prog"));
    let cons_dst = crash_dir.join(format!("{stem}.console"));
    let _ = std::fs::copy(image, &img_dst);
    let _ = input.to_file(&prog_dst);
    let _ = std::fs::write(&cons_dst, console);
    eprintln!(
        "[afl] CRASH saved: {} (img={}, prog={}, console={})",
        sig,
        img_dst.display(),
        prog_dst.display(),
        cons_dst.display()
    );
    true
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
    let status = child.wait().map_err(|e| format!("wait for llvm-profdata: {e}"))?;
    if !status.success() {
        return Err(format!("llvm-profdata could not read {} ({status})", blob.display()));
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
    ready: Option<(HashSet<u64>, HashSet<u64>, usize, HashSet<String>)>,
}

impl CoverageParser {
    /// A parser with nothing in flight.
    pub fn new() -> Self {
        CoverageParser {
            handle: None,
            ready: None,
        }
    }

    /// Hand over a coverage delta already extracted in host RAM (zero-copy
    /// resident mode), bypassing background `llvm-profdata` parsing.
    pub fn submit_ready(&mut self, delta: ramcov::RamCovDelta) {
        self.handle = None;
        self.ready = Some((
            delta.functions,
            delta.features,
            delta.matching_names,
            delta.feature_ids,
        ));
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
        self.ready = None;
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
        if let Some(r) = self.ready.take() {
            return Some(r);
        }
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
    /// The image this round derived, when it did: on keep, the corpus entry
    /// is bound to it so later mutations replay against the same bytes.
    derived: Option<std::path::PathBuf>,
    /// Its content hash, from `derive_fixture`, for the entry's key.
    derived_key: Option<u64>,
    /// The parent's bound image, by file name, for the log line: it is what
    /// makes the inheritance auditable (`parent=pool[k] on it2.img img=7`
    /// says the round ran on the parent's image or derived from it; `on -
    /// img=0` says the parent had none).
    parent_image: String,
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
    /// The last mutation class that changed this round's program, for the tuner.
    mut_class: Option<mutator::MutClass>,
    /// Whether the guest died or the oracle emitted an L1 crash on this round.
    crashed: bool,
    /// Whether that crash signature was brand-new across the whole campaign.
    crash_novel: bool,
    /// On-disk ext2 metadata regions touched when deriving this round's image.
    touched_regions: Vec<ext2::Ext2Region>,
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
    fixtures: &mut Vec<std::path::PathBuf>,
    pool_feats: &mut Vec<HashSet<u64>>,
    feature_hits: &mut HashMap<u64, u32>,
    region_bandit: &mut ext2::RegionBandit,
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
    // Never feed crashing inputs back into the mutation queue or shared
    // corpus: an image that crashes immediately on mount would otherwise be
    // re-selected as a parent and burn future boots on the exact same panic.
    // Instead, update the ext2 region bandit so repeated-crash regions decay
    // and enter cooldown while novel-crash regions are rewarded.
    if p.crashed {
        for &reg in &p.touched_regions {
            if p.crash_novel {
                region_bandit.reward_novel_crash(reg);
            } else {
                region_bandit.penalize_repeated_crash(reg);
            }
        }
        eprintln!(
            "[afl] it{} parent=pool[{}] on {} steps={} img={} CRASH({}) kept=false",
            p.index,
            p.parent_idx,
            p.parent_image,
            p.nsteps,
            p.fixture,
            if p.crash_novel { "novel" } else { "repeat" },
        );
        if let Some(path) = p.derived {
            let _ = std::fs::remove_file(&path);
            if fixtures.last() == Some(&path) {
                fixtures.pop();
            }
        }
        return;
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
    if let Some(class) = p.mut_class {
        tuner.note_result(class, worker_new > 0);
    }
    if worker_new > 0 {
        for &reg in &p.touched_regions {
            region_bandit.reward_coverage(reg);
        }
    }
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
        "[afl] it{} parent=pool[{}] on {} steps={} img={} {} kept={}",
        p.index, p.parent_idx, p.parent_image, p.nsteps, p.fixture, feedback_disp, verdict.keep
    );
    if verdict.keep {
        *corpus += 1;
        // `p.input` carries this round's image binding (set right after the
        // draw, before the dedup check), so the pool entry, the queue file
        // and the shared-corpus publish all name the same pair.
        pool.push(p.input.clone());
        for &f in &feats {
            *feature_hits.entry(f).or_insert(0) += 1;
        }
        pool_feats.push(feats.clone());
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
    } else if p.novel == 0 {
        // Drop unkept derived images immediately so high-throughput online
        // image mutation does not accumulate gigabytes of dead 8 MiB files.
        if let Some(path) = p.derived {
            let _ = std::fs::remove_file(&path);
            if fixtures.last() == Some(&path) {
                fixtures.pop();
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

/// A dedup key turned into something a filesystem accepts as a name.
///
/// L1 keys are prose (`init process terminates with code 0`), and L2 keys
/// carry the syscall and errno (`openat:13:2`). Neither is a file name on
/// every filesystem, and a finding that cannot be written is a finding lost.
fn safe_file_stem(key: &str) -> String {
    let cleaned: String = key
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') { c } else { '_' })
        .collect();
    let trimmed = cleaned.trim_matches('_');
    if trimmed.is_empty() { "finding".to_string() } else { trimmed.to_string() }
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
            .join(format!("{}_{}.prog", safe_file_stem(&f.dedup), input.prog.syscalls.len()));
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

    /// A corpus entry bound to a derived image resolves back to that image's
    /// pool index, and an entry with no image (or one whose file has gone)
    /// resolves to the seed. This is the link that makes the image
    /// dimension heritable: without it a round whose parent was kept on
    /// fix7 would run on the seed and the code the parent reached would
    /// not be there.
    #[test]
    fn a_bound_image_resolves_to_its_pool_index() {
        let dir = std::env::temp_dir().join(format!("af-bind-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let seed = dir.join("seed.img");
        let fix7 = dir.join("fix7.img");
        std::fs::write(&seed, b"seed").unwrap();
        std::fs::write(&fix7, b"seven").unwrap();
        let fixtures = vec![seed.clone(), dir.join("fix1.img"), fix7.clone()];
        assert_eq!(fixture_index_of(&fixtures, Some(&fix7)), 2);
        assert_eq!(fixture_index_of(&fixtures, None), 0);
        assert_eq!(fixture_index_of(&fixtures, Some(&dir.join("gone.img"))), 0);
        std::fs::remove_dir_all(&dir).unwrap();
    }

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

    #[test]
    fn worker_rng_seed_preserves_worker0_and_diversifies_peers() {
        assert_eq!(worker_rng_seed(42, 0), 42);
        let mut seen = HashSet::new();
        for id in 0..16 {
            assert!(seen.insert(worker_rng_seed(0, id)));
        }
    }

    #[test]
    fn pick_parent_prefers_rare_feature_entries() {
        let mut pool = Vec::new();
        let mut pool_feats = Vec::new();
        let mut hits = HashMap::new();
        hits.insert(1, 500);
        hits.insert(2, 500);
        hits.insert(3, 500);
        hits.insert(99, 1);
        for _ in 0..7 {
            pool.push(SysInput::new(prog::Prog::default()));
            pool_feats.push([1u64, 2, 3].into_iter().collect::<HashSet<_>>());
        }
        pool.push(SysInput::new(prog::Prog::default()));
        pool_feats.push([99u64].into_iter().collect::<HashSet<_>>());
        let rare_idx = 7;
        assert!(
            parent_rarity_score(Some(&pool_feats[rare_idx]), 1, &hits, None)
                > parent_rarity_score(Some(&pool_feats[0]), 1, &hits, None)
        );
        let mut cursor = 0;
        let mut rng = StdRng::seed_from_u64(7);
        let mut picked_rare = 0usize;
        for _ in 0..200 {
            let (idx, _) = pick_parent(&pool, &pool_feats, &mut cursor, &hits, None, &mut rng);
            if idx == rare_idx {
                picked_rare += 1;
            }
        }
        // Uniform/round-robin over 8 entries would pick rare_idx ~25/200 times.
        assert!(
            picked_rare > 55,
            "expected rare parent to be favored over uniform 25/200 (got {picked_rare}/200)"
        );
    }
}


