use std::path::{Path, PathBuf};

pub(crate) const HELP: &str = "Usage: asterafl -kernel FILE -initrd FILE [-t SECONDS] [-workdir DIR] [options]
       asterafl -checkcov FILE [-toolchain DIR] [-coverage=SUBSTRING]
       asterafl -lsseed FILE

Run options:
  -t SECONDS              Wall-clock budget for the whole run, including setup.
                          Optional: without it the run goes until Ctrl+C.
  -workdir DIR            Run directory (default: current directory); results in DIR/out
  -seed N                 Random seed (default: 0)
  -kernel FILE            Asterinas kernel ELF (tools/build-kernel.sh builds one).
                          Required for a run.
  -initrd FILE            Initramfs whose init leaves the mount to the program
                          (tools/build-initramfs.sh). Required for a run.
  -seedimg FILE           Seed image (default: WORKDIR/seed_<fs>.img; none needed for ramfs)
  -seeds DIR              Program seeds (default: REPO/canary/cases)
  -fs NAME                Filesystem under test: ext2 (default), exfat or ramfs. Sets the
                          mount type, seed name, path pool and judging surface
  -accel kvm|tcg          QEMU acceleration (default: kvm)
  -repo DIR               AsterFuzz checkout for bundled assets and tools
  -snapshot               Restore fixture snapshots between executions
  -resident               Keep one persistent guest alive across rounds (requires resident initrd)
  -vm-mode MODE           Execution mode: cold (default), snapshot, or persistent
  -fast-scan              In -resident mode, skip post-remount ls/md5 walk for max throughput
  -resident-reset N       In -resident mode, reboot the guest every N rounds (0 = on crash only)
  -crash-hunt             Enable aggressive raw ext2 image corruption + I/O stress chains for kernel crash hunting
  -workers N              Number of workers (default: 1)
  -fixtures DIR           Reuse a prebuilt fixture pool (default: build one)
  -fixture INDEX          Pin a fixture (0 is pristine)
  -coverage[=SUBSTRING]   Collect profiles under WORKDIR/mc; optionally filter names
  -toolchain DIR          Rust toolchain root containing matching LLVM tools
  -lkl FILE               Use this LKL shared library for L2 comparison
  -checkcov FILE          Check an existing coverage profile offline: no VM, no -kernel
  -lsseed FILE            Print what the exFAT reader sees in a seed image and exit: no VM

  --help                  Show this help";

#[derive(Debug, Default)]
pub(crate) struct Options {
    pub workdir: PathBuf,
    pub repo: PathBuf,
    pub kernel: Option<PathBuf>,
    pub initrd: Option<PathBuf>,
    pub seed_image: Option<PathBuf>,
    pub seeds: Option<PathBuf>,
    pub lkl: Option<PathBuf>,
    pub fixtures: Option<PathBuf>,
    pub fixture: Option<usize>,
    pub toolchain: Option<PathBuf>,
    pub checkcov: Option<PathBuf>,
    // `-lsseed`: print an exFAT seed's path tree and exit. Offline, like -checkcov.
    pub lsseed: Option<PathBuf>,
    // Filesystem under test. Default `ext2`; ramfs runs without an image.
    pub fs: String,
    // An empty string enables coverage without filtering function names.
    pub coverage: Option<String>,
    pub accel: String,
    pub seed: u64,
    pub seconds: u64,
    pub snapshot: bool,
    pub resident: bool,
    pub fast_scan: bool,
    pub resident_reset: u64,
    pub crash_hunt: bool,
    pub workers: usize,
    pub worker_id: Option<usize>,
}

impl Options {
    pub fn parse(args: &[String], cwd: &Path) -> Result<Self, String> {
        let mut options = Self {
            workdir: cwd.to_owned(),
            repo: Path::new(env!("CARGO_MANIFEST_DIR"))
                .parent().unwrap().to_owned(),
            workers: 1,
            accel: "kvm".into(),
            fs: "ext2".into(),
            ..Self::default()
        };
        let mut words = args.iter().map(String::as_str).peekable();
        if words.next_if_eq(&"__worker").is_some() {
            let id = words.next().and_then(|s| s.parse().ok()).ok_or("invalid worker index")?;
            options.worker_id = Some(id);
        }
        while let Some(key) = words.next() {
            let mut value = || {
                words.next()
                    .filter(|s| !s.is_empty() && !s.starts_with('-'))
                    .ok_or_else(|| format!("{key} needs a value"))
            };
            let bad_number = |_| format!("{key} needs a non-negative integer");
            match key {
                "-workdir" => options.workdir = cwd.join(value()?),
                "-fs" => {
                    let fs = value()?;
                    if !matches!(fs, "ext2" | "exfat" | "ramfs") {
                        return Err("-fs expects ext2, exfat or ramfs".into());
                    }
                    options.fs = fs.to_string();
                }
                "-repo" => options.repo = cwd.join(value()?),
                "-kernel" => options.kernel = Some(cwd.join(value()?)),
                "-initrd" => options.initrd = Some(cwd.join(value()?)),
                "-seedimg" => options.seed_image = Some(cwd.join(value()?)),
                "-seeds" => options.seeds = Some(cwd.join(value()?)),
                "-fixtures" => options.fixtures = Some(cwd.join(value()?)),
                "-lkl" => options.lkl = Some(cwd.join(value()?)),
                "-toolchain" => options.toolchain = Some(cwd.join(value()?)),
                "-checkcov" => options.checkcov = Some(cwd.join(value()?)),
                "-lsseed" => options.lsseed = Some(cwd.join(value()?)),
                "-fixture" => options.fixture = Some(value()?.parse().map_err(bad_number)?),
                "-t" => options.seconds = value()?.parse().map_err(bad_number)?,
                "-seed" => options.seed = value()?.parse().map_err(bad_number)?,
                "-workers" => {
                    options.workers = value()?.parse().map_err(bad_number)?;
                    if options.workers == 0 {
                        return Err("-workers must be at least 1".into());
                    }
                }
                "-accel" => {
                    let mode = value()?;
                    if !matches!(mode, "kvm" | "tcg") {
                        return Err("-accel expects kvm or tcg".into());
                    }
                    options.accel = mode.to_string();
                }
                "-snapshot" => options.snapshot = true,
                "-resident" => options.resident = true,
                "-fast-scan" => options.fast_scan = true,
                "-crash-hunt" => options.crash_hunt = true,
                "-resident-reset" => {
                    options.resident_reset = value()?.parse().map_err(bad_number)?;
                }
                "-vm-mode" => {
                    match value()? {
                        "cold" => {
                            options.snapshot = false;
                            options.resident = false;
                        }
                        "snapshot" => {
                            options.snapshot = true;
                            options.resident = false;
                        }
                        "persistent" | "resident" => {
                            options.resident = true;
                            options.snapshot = false;
                        }
                        other => {
                            return Err(format!(
                                "-vm-mode expects cold, snapshot, or persistent (got {other})"
                            ));
                        }
                    }
                }
                "-coverage" => options.coverage = Some(String::new()),
                key if key.starts_with("-coverage=") => {
                    let filter = &key["-coverage=".len()..];
                    if filter.is_empty() {
                        return Err("use -coverage to collect without a filter".into());
                    }
                    options.coverage = Some(filter.to_string());
                }
                _ => return Err(format!("unknown option {key}")),
            }
        }
        if options.crash_hunt && options.resident {
            options.fast_scan = true;
        }
        if let Some(id) = options.worker_id {
            if options.workers <= 1 || id >= options.workers {
                return Err("worker index outside the configured worker count".into());
            }
        }
        if options.snapshot && options.resident {
            return Err("-snapshot and -resident cannot be combined; choose one -vm-mode".into());
        }
        // A run boots a kernel; the pair has to be complete. The offline
        // `-checkcov` and `-lsseed` diagnostics boot nothing.
        if options.checkcov.is_none() && options.lsseed.is_none() {
            match (options.kernel.is_some(), options.initrd.is_some()) {
                (true, true) => {}
                (false, _) => return Err("a run needs -kernel FILE (and -initrd FILE)".into()),
                (_, false) => return Err("-kernel needs -initrd FILE".into()),
            }
        }
        Ok(options)
    }


    pub fn worker_dir(&self, root: PathBuf) -> PathBuf {
        match self.worker_id {
            Some(id) => root.join(format!("w{id}")),
            None => root,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(words: &[&str]) -> Result<Options, String> {
        let args: Vec<_> = words.iter().map(|s| s.to_string()).collect();
        Options::parse(&args, Path::new("/launch"))
    }

    /// The boot pair every valid run now carries.
    const BOOT: [&str; 4] = ["-kernel", "k.elf", "-initrd", "i.gz"];

    #[test]
    fn a_run_needs_the_boot_pair_and_the_offline_diagnostic_does_not() {
        for args in [&[][..], &["-t", "5"][..], &["-kernel", "k.elf"][..], &["-initrd", "i.gz"][..]] {
            let err = parse(args).unwrap_err();
            assert!(err.contains("-kernel") || err.contains("-initrd"), "{args:?}: {err}");
        }
        assert!(parse(&["-checkcov", "blob"]).is_ok(), "no boot for an offline check");
        assert!(parse(&["-iso", "x"]).is_err(), "the ISO path is gone");
    }

    #[test]
    fn the_wall_clock_budget_is_optional_and_zero_means_unbounded() {
        for extra in [&[][..], &["-t", "0"][..], &["-workdir", "run"][..]] {
            let mut all = BOOT.to_vec();
            all.extend_from_slice(extra);
            let o = parse(&all).unwrap();
            assert_eq!(o.seconds, 0, "{extra:?}: 0 is the unbounded run");
            assert!(o.worker_id.is_none() && o.checkcov.is_none());
        }
        assert_eq!(parse(&["-kernel", "k.elf", "-initrd", "i.gz", "-t", "4"]).unwrap().seconds, 4);
    }

    #[test]
    fn workers_share_inputs_but_write_to_separate_directories() {
        let o = parse(&[
            "__worker", "1", "-workers", "2", "-t", "5", "-workdir", "my run",
            "-kernel", "k.elf", "-initrd", "i.gz",
        ]).unwrap();
        assert_eq!(o.workdir, Path::new("/launch/my run"));
        assert_eq!(o.kernel.as_deref(), Some(Path::new("/launch/k.elf")));
        assert_eq!(o.worker_dir(o.workdir.join("out")), Path::new("/launch/my run/out/w1"));
    }

    #[test]
    fn coverage_distinguishes_disabled_unfiltered_and_filtered() {
        // The boot pair is irrelevant here; every parse carries it because a
        // run requires it, so the coverage switch decides the outcome.
        let cov = |args: &[&str]| {
            let mut all = BOOT.to_vec();
            all.extend_from_slice(args);
            parse(&all).unwrap().coverage
        };
        assert_eq!(cov(&[]), None);
        assert_eq!(cov(&["-coverage"]).as_deref(), Some(""));
        assert_eq!(cov(&["-coverage=ext2"]).as_deref(), Some("ext2"));
    }

    #[test]
    fn malformed_options_fail_before_startup() {
        for args in [
            &["-workdir"][..], &["-iso", "-snapshot"], &["-coverage="], &["-workers", "0"],
            &["-n", "5"], &["-accel", "fake"], &["-out", "out"], &["__worker", "2", "-workers", "2"],
        ] {
            assert!(parse(args).is_err(), "{args:?}");
        }
    }

    #[test]
    fn resident_and_vm_mode_flags_parse_and_reject_conflicts() {
        let r = parse(&["-kernel", "k.elf", "-initrd", "i.gz", "-resident", "-fast-scan", "-resident-reset", "500"]).unwrap();
        assert!(r.resident && !r.snapshot && r.fast_scan && r.resident_reset == 500);

        let p = parse(&["-kernel", "k.elf", "-initrd", "i.gz", "-vm-mode", "persistent"]).unwrap();
        assert!(p.resident && !p.snapshot);

        let s = parse(&["-kernel", "k.elf", "-initrd", "i.gz", "-vm-mode", "snapshot"]).unwrap();
        assert!(s.snapshot && !s.resident);

        assert!(parse(&["-kernel", "k.elf", "-initrd", "i.gz", "-snapshot", "-resident"]).is_err());
        assert!(parse(&["-kernel", "k.elf", "-initrd", "i.gz", "-vm-mode", "bogus"]).is_err());
    }
}
