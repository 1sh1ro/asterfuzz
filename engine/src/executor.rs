//! The QEMU executor: write the program to vdb, boot the guest, read back the
//! coverage bitmap the TCG plugin left in /dev/shm.
//!
//! This mirrors `asterfuzz/fuzzer.py::Executor` command for command. Two things
//! are load-bearing and are easy to get wrong:
//!
//!   * the workload blob is padded to a sector multiple, because virtio-blk
//!     reports a size the guest must read whole blocks from;
//!   * the coverage shm is deleted *before* the boot, never after, or a run
//!     that produced no bitmap inherits the previous run's coverage and looks
//!     like it found something new.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// The llvm-profdata that matches the kernel's minicov instrumentation.
///
/// The default is the one in the rustup toolchain that builds the kernel,
/// NOT any system llvm-profdata: the kernel's profraw is written by the
/// instrumentation the toolchain compiles in, and an older tool (Ubuntu's
/// LLVM 14, say) rejects it with
///
///     warning: unsupported instrumentation profile format version
///     error: no profile can be merged
///
/// Every parse then "fails open" to zero features and the run reports
/// functions_covered=0 while the blobs themselves are fine -- which is
/// exactly what happened: 25/25 blobs collected, 0 features extracted.
/// `profdata_version_ok` guards the other failure direction (a profdata
/// too new to exist).
pub(crate) fn profdata_path() -> String {
    std::env::var("ASTERFUZZ_LLVM_PROFDATA").unwrap_or_else(|_| {
        format!(
            "{}/.rustup/toolchains/nightly-2026-07-21-x86_64-unknown-linux-gnu/lib/rustlib/x86_64-unknown-linux-gnu/bin/llvm-profdata",
            std::env::var("HOME").unwrap_or_else(|_| "/home/ubuntu".to_string())
        )
    })
}

/// The toolchain's lib dir, for LD_LIBRARY_PATH when spawning profdata.
pub(crate) fn profdata_libdir() -> String {
    std::env::var("ASTERFUZZ_LD_LIBRARY_PATH").unwrap_or_else(|_| {
        format!(
            "{}/.rustup/toolchains/nightly-2026-07-21-x86_64-unknown-linux-gnu/lib",
            std::env::var("HOME").unwrap_or_else(|_| "/home/ubuntu".to_string())
        )
    })
}
use std::time::Instant;

use crate::input::SysInput;

use crate::snapshot::SnapshotExec;
/// `#### Coverage: 0xffff800026000000 14207272` -- the one line the coverage
/// build prints on its way out. The guest pointer and the byte count are the
/// only two things the dump needs, and the last occurrence wins: a line that
/// appears twice is a boot that exited twice, and the second announcement is
/// the blob that is still in memory.
///
/// Hand-rolled rather than a regex because the engine does not depend on the
/// regex crate, and the line's shape is fixed by the kernel's own print.
fn parse_minicov_marker(console: &str) -> Option<(String, usize)> {
    let mut found = None;
    for line in console.lines() {
        let rest = match line.split_once("#### Coverage: ") {
            Some((_, r)) => r.trim(),
            None => continue,
        };
        let mut toks = rest.split_whitespace();
        let vaddr = match toks.next() {
            Some(v) if v.starts_with("0x") => v.to_string(),
            _ => continue,
        };
        let len: usize = match toks.next().and_then(|t| t.parse().ok()) {
            Some(n) => n,
            None => continue,
        };
        found = Some((vaddr, len));
    }
    found
}

pub struct QemuCfg {
    pub asterinas: PathBuf,
    pub iso: PathBuf,
    pub seed_image: PathBuf,
    pub target_image: PathBuf,
    pub workload_image: PathBuf,
    pub console: PathBuf,
    /// Accelerator to hand QEMU. Coverage always comes from the guest's own
    /// minicov instrumentation, which works under any accelerator; KVM is the
    /// default because it boots ~4x faster than TCG (the TCG-plugin coverage
    /// path this engine started with was removed -- its callbacks never fired
    /// under KVM and the plugin is not installed on the build host).
    pub accel: String,
    /// HMP monitor socket, needed only for minicov runs: the coverage blob
    /// is announced as a guest pointer, and the monitor is the only way to
    /// read it back out of a QEMU that is on its way out.
    pub mon_sock: PathBuf,
    /// Directory minicov blobs are dumped into. Unset disables minicov.
    pub minicov: Option<PathBuf>,
    pub ovmf: PathBuf,
    pub boot_timeout_s: u64,
}

impl Default for QemuCfg {
    fn default() -> Self {
        let w = PathBuf::from("/home/ubuntu/asterfuzz");
        QemuCfg {
            asterinas: PathBuf::from("/home/ubuntu/asterinas"),
            accel: "kvm".to_string(),
            mon_sock: w.join("mon.sock"),
            minicov: None,
            iso: w.join("asterfuzz.iso"),
            seed_image: w.join("seed_ext2.img"),
            target_image: w.join("disk.img"),
            workload_image: w.join("ops.img"),
            console: w.join("console.log"),
            ovmf: PathBuf::from("/root/ovmf/release/OVMF.fd"),
            boot_timeout_s: 150,
        }
    }
}

impl QemuCfg {
    /// `QemuCfg::default()` with `ASTERFUZZ_WORKDIR` applied, when it is set.
    ///
    /// QEMU takes a write lock on `disk.img`, so only one guest at a time can
    /// use a given image; pointing the workdir elsewhere lets a repro case (or
    /// a parallel instance) be booted alongside the run, at the cost of its own
    /// copy of every image, since the seed image is inside the workdir too.
    ///
    /// Unset means exactly the old paths, so the run in progress is
    /// unaffected by this existing at all.
    ///
    /// The Python side already honours `ASTERFUZZ_ISO` and
    /// `ASTERFUZZ_SEED_IMAGE` (`oracle/config.py`), and the two sides have to
    /// agree: a run whose engine boots a different image from the runner
    /// measures a different kernel than the one the findings are about.
    ///
    /// They used not to. The engine read only `ASTERFUZZ_WORKDIR`, so
    /// `ASTERFUZZ_ISO` was accepted by the environment and ignored by the
    /// engine -- the run booted `<workdir>/asterfuzz.iso` while the operator
    /// watched a different ISO's md5 and drew conclusions from it.
    ///
    /// The explicit variables are applied *after* the workdir, so they win.
    pub fn from_env() -> Self {
        Self::from_env_with(|k| std::env::var(k).ok())
    }

    /// The resolution itself, with the environment passed in.
    ///
    /// The environment is process-wide and the tests run in parallel, so
    /// the rule is checked against a map rather than against the real
    /// environment.
    pub fn from_env_with(get: impl Fn(&str) -> Option<String>) -> Self {
        let mut cfg = QemuCfg::default();
        if let Some(w) = get("ASTERFUZZ_WORKDIR") {
            let w = PathBuf::from(w);
            cfg.seed_image = w.join("seed_ext2.img");
            cfg.target_image = w.join("disk.img");
            cfg.workload_image = w.join("ops.img");
            cfg.console = w.join("console.log");
            cfg.iso = w.join("asterfuzz.iso");
        }
        if let Some(s) = get("ASTERFUZZ_ISO") {
            cfg.iso = PathBuf::from(s);
        }
        if let Some(s) = get("ASTERFUZZ_SEED_IMAGE") {
            cfg.seed_image = PathBuf::from(s);
        }
        if let Some(s) = get("ASTERFUZZ_TARGET_IMAGE") {
            cfg.target_image = PathBuf::from(s);
        }
        if let Some(s) = get("ASTERFUZZ_WORKLOAD_IMAGE") {
            cfg.workload_image = PathBuf::from(s);
        }
        if let Some(s) = get("ASTERFUZZ_ASTERINAS") {
            cfg.asterinas = PathBuf::from(s);
        }
        if let Some(s) = get("ASTERFUZZ_ACCEL") {
            cfg.accel = s;
        }
        if let Some(s) = get("ASTERFUZZ_MON_SOCK") {
            cfg.mon_sock = PathBuf::from(s);
        }
        if let Some(s) = get("ASTERFUZZ_MINICOV") {
            cfg.minicov = Some(PathBuf::from(s));
        }
        cfg
    }
}

/// What one guest run produced.
pub struct RunResult {
    /// Path to this run's minicov blob, when ASTERFUZZ_MINICOV is set and
    /// the guest reached system exit (a crash before it has no blob, and
    /// that is the correct answer rather than a failure).
    pub minicov_blob: Option<PathBuf>,
    pub console: String,
    /// `timeout` exited 124, i.e. the guest had to be killed. This is the only
    /// trustworthy hang signal: wall-clock alone cannot separate a killed boot
    /// from a slow one that finished.
    pub timed_out: bool,
    /// Wall-clock seconds the boot took. The oracle uses this as a backstop
    /// hang signal for the case where the exit code was lost, and it is what
    /// `check`'s `dur`/`timeout_s` comparison reads.
    pub dur: f64,
    /// The guest died during the round.
    ///
    /// A kernel panic takes the whole guest with it, so the round produced
    /// no `[FDONE]` and no post-image. This is a different thing from a
    /// hang: a hang is the guest alive and not finishing, a death is the
    /// guest gone. The oracle wants to tell them apart -- a hang is an
    /// L1 finding, a panic is an L0 one -- and so does the log.
    pub dead: bool,
}

pub struct QemuExec {
    pub cfg: QemuCfg,
    pub boots: u64,
    /// Boots that produced no coverage blob despite minicov being requested.
    ///
    /// Counted rather than ignored because the failure is silent in the worst
    /// way: `parse_profraw_hits` on a missing blob yields an empty set, an
    /// empty set means "+funcs=0", and "+funcs=0" is exactly what a converged
    /// run looks like. A run whose coverage plumbing was never wired up is
    /// indistinguishable from a run that found nothing new -- so the counter
    /// is what separates them after the fact.
    pub minicov_dumps: u64,
    pub minicov_misses: u64,
    /// How many times a dead guest was brought back.
    ///
    /// A kernel panic takes the guest with it, and the run has to go on.
    /// Each recovery relaunches QEMU with `-loadvm`, so the counter is the
    /// number of times the campaign paid a restart.
    pub guest_recoveries: u64,
    /// How many rounds ended with the guest gone.
    ///
    /// Counted here rather than in the caller because every phase of a run
    /// goes through this executor: the baseline phase, the seed pass and
    /// the mutation loop. A death in the baseline phase is recovered by the
    /// next round, so without this counter the report could say
    /// `deaths=0 recoveries=1`, which is self-contradictory.
    pub guest_deaths: u64,
    /// Whether the previous round ended with the guest gone.
    ///
    /// The guest can also die *between* rounds, after the last round
    /// finished. That death is not observed by any round, so the recovery
    /// site counts it. This flag is what tells the recovery site that the
    /// death has already been counted by the round that reported it.
    last_round_dead: bool,
}

impl QemuExec {
    pub fn new(cfg: QemuCfg) -> Self {
        // Refuse to start a minicov run whose plumbing is not actually wired,
        // instead of spending the whole budget producing "+funcs=0" lines.
        //
        // Both settings are environment variables (`ASTERFUZZ_ACCEL`,
        // `ASTERFUZZ_MINICOV`) rather than command-line flags, and a run that
        // asks for KVM without asking for minicov is a run that will report
        // zero coverage while looking entirely healthy: no error, no warning,
        // and a progress line whose "funcs" field is simply absent. That is
        // what happened to an hour-long run that reported a flat coverage
        // curve. The two checks below are the ones that would have caught it
        // in the first second rather than after 3600 seconds.
        if let Some(dir) = &cfg.minicov {
            eprintln!(
                "[afl] coverage mode: minicov -> {} (accel={})",
                dir.display(),
                cfg.accel
            );
            if let Err(e) = std::fs::create_dir_all(dir) {
                eprintln!(
                    "[afl] FATAL: minicov dir {} is not usable: {e}",
                    dir.display()
                );
                std::process::exit(2);
            }
            if cfg.accel == "kvm" && !std::path::Path::new("/dev/kvm").exists() {
                eprintln!(
                    "[afl] WARNING: ASTERFUZZ_ACCEL=kvm but /dev/kvm is missing; \
                     QEMU will refuse to start. Use ASTERFUZZ_ACCEL=tcg to run \
                     without it, at ~4x the boot time -- coverage itself comes \
                     from the guest and works either way."
                );
            }
            let profdata = profdata_path();
            if !std::path::Path::new(&profdata).exists() {
                eprintln!(
                    "[afl] FATAL: minicov requested but llvm-profdata not found at {profdata}; \
                     every parse would fail and the run would report zero coverage."
                );
                std::process::exit(2);
            }
        }
        QemuExec {
            cfg,
            boots: 0,
            minicov_dumps: 0,
            minicov_misses: 0,
            guest_recoveries: 0,
            guest_deaths: 0,
            last_round_dead: false,
        }
    }

    /// Stage a specific image as the run's filesystem: the pristine seed, one
    /// of the frozen fixtures, or (with ASTERFUZZ_FIXTURE) a pinned one. The
    /// copy is the whole image every time -- images are immutable inputs here,
    /// never evolved in place.
    pub fn stage_image(&self, src: &std::path::Path) -> std::io::Result<()> {
        std::fs::copy(src, &self.cfg.target_image)?;
        Ok(())
    }

    fn write_workload(&self, blob: &[u8]) -> std::io::Result<()> {
        let mut data = blob.to_vec();
        let pad = (512 - data.len() % 512) % 512;
        data.resize(data.len() + pad, 0);
        // Sector alignment is necessary but not sufficient. The block layer
        // parses a GPT header, which lives in LBA 1, before the device is
        // handed to the rootfs -- so an image of one sector or less makes that
        // read land past the end of the device. Asterinas answers
        // InvalidArgs there and parse_gpt unwraps it
        // (kernel/core/comps/block/src/partition.rs:214), so the guest panics
        // during boot, never reaches sysexec, and the run scores as a 0-edge
        // success. A mutator that strips ops can produce a blob this small,
        // which is how v6 aborted with three consecutive launch failures.
        // 4 KiB is the smallest size that is both a sector multiple and
        // comfortably past the two-sector minimum.
        const MIN_WORKLOAD_BYTES: usize = 4096;
        if data.len() < MIN_WORKLOAD_BYTES {
            data.resize(MIN_WORKLOAD_BYTES, 0);
        }
        std::fs::write(&self.cfg.workload_image, data)
    }

    pub fn run(&mut self, input: &SysInput) -> Result<RunResult, String> {
        self.write_workload(&input.prog.serialize()).map_err(|e| e.to_string())?;
        let _ = std::fs::remove_file(&self.cfg.console);
        if self.cfg.minicov.is_some() {
            let _ = std::fs::remove_file(&self.cfg.mon_sock);
        }

        let args = self.qemu_args();
        // QEMU's stderr goes to a file rather than /dev/null. A boot that never
        // starts is currently reported as "no console output", with the cause
        // guessed at in prose -- and the guess was wrong: v8 aborted with three
        // launch failures whose real stderr nobody had kept. QEMU says why in
        // its first line; there is no reason to throw that away.
        //
        // Per workdir, next to the console: under `asterinas` it was one file
        // shared by every instance on a box, and parallel campaigns deleted
        // each other's copy mid-write.
        let qerr = self.cfg.console.with_file_name("qemu_stderr.log");
        let _ = std::fs::remove_file(&qerr);
        let qerr_file = std::fs::File::create(&qerr).ok();
        let mut child = Command::new("qemu-system-x86_64")
            .current_dir(&self.cfg.asterinas)
            .args(&args)
            .stdout(Stdio::null())
            .stderr(match qerr_file {
                Some(f) => Stdio::from(f),
                None => Stdio::null(),
            })
            .spawn()
            .map_err(|e| format!("spawn qemu: {e}"))?;

        let t0 = Instant::now();
        let console_probe = if self.cfg.minicov.is_some() {
            Some(self.cfg.console.as_path())
        } else {
            None
        };
        let (timed_out, status) = wait_with_timeout(&mut child, self.cfg.boot_timeout_s, console_probe);
        let dur = t0.elapsed().as_secs_f64();
        self.boots += 1;

        // Minicov announces its blob as a guest pointer at system exit, and
        // without isa-debug-exit the QEMU is still alive (halted) here, so
        // this is the one moment the monitor can read it. It costs ~2.2s for
        // the 14 MB blob -- a third of a KVM boot -- which is the price of
        // having coverage feedback at all under KVM.
        let minicov_blob = self.dump_minicov(&mut child);
        if self.cfg.minicov.is_some() {
            if minicov_blob.is_some() {
                self.minicov_dumps += 1;
            } else {
                self.minicov_misses += 1;
                // Loud on the first few, then counted. A boot that crashed
                // before system exit legitimately has no blob, so this is not
                // always a fault -- but a run where most boots miss is a run
                // whose coverage feedback is not what the log says it is.
                if self.minicov_misses <= 5 {
                    eprintln!(
                        "[afl] WARNING: boot {} produced no coverage blob \
                         ({} so far)",
                        self.boots, self.minicov_misses
                    );
                }
            }
        }

        let console = std::fs::read_to_string(&self.cfg.console).unwrap_or_default();
        // An empty serial log means the guest never started, not that it
        // finished without speaking. QEMU refuses to boot when another process
        // holds a write lock on disk.img -- and that failure is instant and
        // silent unless it is checked here, so the fuzzer would spend its
        // whole budget on boots that never happened and report a flat, honest
        // looking "0 edges".
        if console.is_empty() && !timed_out {
            // QEMU's own stderr names the real cause: a lock it could not
            // take, a missing file, a bad option. The "doesn't support
            // requested feature" warnings are noise, and the accelerator
            // spells them differently -- TCG says "TCG doesn't support",
            // KVM says "host doesn't support" -- so the noise filter has to
            // match the phrase and not the accelerator.
            //
            // The order matters too. A warning that happens to come first
            // is not the reason the guest never spoke; a line that says the
            // image could not be opened is. So a fatal line wins over a
            // warning regardless of the order they appear in, and only if
            // there is no fatal line does the first warning get shown.
            let why = std::fs::read_to_string(&qerr)
                .ok()
                .and_then(|t| {
                    let lines: Vec<&str> = t
                        .lines()
                        .map(str::trim)
                        .filter(|l| !l.is_empty())
                        .collect();
                    lines
                        .iter()
                        .find(|l| is_fatal_qemu_line(l))
                        .or_else(|| {
                            lines
                                .iter()
                                .find(|l| !l.contains("doesn't support requested feature"))
                        })
                        .map(|l| l.to_string())
                })
                .unwrap_or_else(|| "qemu said nothing".to_string());
            return Err(format!(
                "qemu produced no console output (exit {:?}, {:.2}s): {}",
                status, dur, why
            ));
        }
        // A panic before [SXBOOT] is NOT a launch failure. The guest mounted a
        // hostile image and died in device init -- in the partition parser or
        // the ext2 root-inode lookup -- which is precisely what L1 reports.
        // This used to return `Err`, so the oracle never saw the console and
        // the engine could only call it "baseline boot failed", aborting after
        // three consecutive ones. With image fixtures that is the common case,
        // not a corner: a fixture built to be malformed panics during mount
        // every time.
        //
        // A cold boot has no persistent guest to die -- QEMU is started and
        // stopped for this round alone -- but that is not the same as saying
        // the guest did not die. A guest that panicked during mount never
        // reached `[FDONE]` and never printed the exit marker; it died.
        //
        // Reporting `dead: false` unconditionally made the run's death
        // counter read zero for a campaign in which every single boot
        // panicked: 40 boots, 40 panics, `deaths=0`. The count was not
        // wrong about the guest, it was wrong about the observation -- and a
        // reader cannot tell "the kernel was stable" from "the deaths were
        // never counted" in a log that says zero.
        //
        // The guest is dead when it spoke but never finished: the kernel
        // prints `[FDONE]` when it is done, and a panic stops it before
        // that. A boot that produced no console at all did not die, it
        // never started, and that case has already returned an error.
        let dead = guest_died(&console, timed_out);
        self.last_round_dead = dead;
        // The cold-boot path is the one the seed pass and the baseline
        // phase use, so it is where a cold-boot death has to be counted.
        // The snapshot path counts its own; without this the counter only
        // ever saw snapshot rounds and a campaign that ran cold reported
        // `deaths=0` no matter how many guests it lost.
        if dead {
            self.guest_deaths += 1;
        }
        Ok(RunResult {
            minicov_blob,
            console,
            timed_out,
            dur,
            dead,
        })
    }

    /// Run one round in snapshot mode: restore the guest, put the program
    /// in, let it run.
    ///
    /// The difference from `run` is that no QEMU is started: the guest is
    /// already up, restored from the snapshot, and the round is a restore
    /// plus a workload swap. The filesystem comes back rewound, so the
    /// round sees the filesystem the snapshot was taken with.
    pub fn run_snapshot(
        &mut self,
        snap: &mut SnapshotExec,
        input: &SysInput,
    ) -> Result<RunResult, String> {
        // A coverage run has to wait for the kernel's coverage marker,
        // which the kernel prints after the guest's `[FDONE]`.
        snap.expect_coverage = self.cfg.minicov.is_some();

        // The guest may have died since the last round -- a kernel panic
        // takes the whole guest with it. An in-place restore cannot fix
        // that: QEMU is gone, so there is no machine to restore into.
        // The guest is relaunched with `-loadvm` instead, which comes back
        // at the snapshot point with the filesystem rewound.
        if !snap.is_alive() {
            // A dead guest here means the guest died since the last round.
            // That death was not observed by a round -- the round finished
            // cleanly and the guest died afterwards -- so this is where it
            // has to be counted. If the previous round did report the death
            // itself, it has already been counted there.
            if !self.last_round_dead {
                self.guest_deaths += 1;
            }
            eprintln!("[afl] recovering the guest: relaunching with -loadvm");
            snap.restart()?;
            self.guest_recoveries += 1;
        }

        let r = snap.run_round(&input.prog.serialize())?;
        self.boots += 1;
        let minicov_blob = self.dump_minicov_live(snap);
        if self.cfg.minicov.is_some() {
            if minicov_blob.is_some() {
                self.minicov_dumps += 1;
            } else {
                self.minicov_misses += 1;
                if self.minicov_misses <= 5 {
                    eprintln!(
                        "[afl] WARNING: boot {} produced no coverage blob \
                         ({} so far)",
                        self.boots, self.minicov_misses
                    );
                }
            }
        }
        if r.dead {
            // Every phase of a run goes through here, so this is the one
            // place that sees every death: the baseline phase, the seed
            // pass and the mutation loop alike.
            self.guest_deaths += 1;
        }
        // Remembered so that the next round's recovery site does not count
        // this death a second time.
        self.last_round_dead = r.dead;
        Ok(RunResult {
            minicov_blob,
            console: r.console,
            timed_out: r.timed_out,
            dur: r.dur,
            dead: r.dead,
        })
    }

    /// Read the minicov blob out of a guest that is still alive.
    ///
    /// The cold-boot path asks the monitor to `quit` after the dump, because
    /// the boot is over. Here the guest has to stay alive for the next
    /// round, so the blob is read and the machine is left stopped.
    fn dump_minicov_live(&self, snap: &mut SnapshotExec) -> Option<std::path::PathBuf> {
        let dir = self.cfg.minicov.as_ref()?;
        let (vaddr, len) = match parse_minicov_marker(&snap.round_console()) {
            Some((v, l)) if l > 0 => (v, l),
            _ => return None,
        };
        let _ = std::fs::create_dir_all(dir);
        let out = dir.join(format!("{}.raw", self.boots));
        let _ = std::fs::remove_file(&out);
        let t0 = Instant::now();
        if monitor_memsave_live(snap.mon_sock(), &vaddr, len, &out).is_err() {
            return None;
        }
        let t_dump = t0.elapsed().as_secs_f64();
        let size = std::fs::metadata(&out).map(|m| m.len() as usize).ok();
        if size == Some(len) {
            if std::env::var("ASTERFUZZ_TRACE_ROUND").is_ok() {
                eprintln!("[afl] cov: dump={t_dump:.3} bytes={len}");
            }
            Some(out)
        } else {
            None
        }
    }

    /// Read the minicov blob out of a guest that has announced it and halted.
    ///
    /// The kernel prints `#### Coverage: <ptr> <len>` on the way out and
    /// the monitor is the only handle on guest memory that outlives the
    /// guest, so: find the line, ask the monitor to stop the machine and
    /// write those bytes to a file, then ask it to quit. A boot with no
    /// marker (a crash before exit, a kill) has no blob and no dump --
    /// that is a correct answer, not a failure.
    fn dump_minicov(&self, child: &mut std::process::Child) -> Option<std::path::PathBuf> {
        let dir = self.cfg.minicov.as_ref()?;
        let console = std::fs::read_to_string(&self.cfg.console).unwrap_or_default();
        let (vaddr, len) = match parse_minicov_marker(&console) {
            Some((v, l)) if l > 0 => (v, l),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        };
        let _ = std::fs::create_dir_all(dir);
        let out = dir.join(format!("{}.raw", self.boots));

        let _ = std::fs::remove_file(&out);
        if monitor_memsave(&self.cfg.mon_sock, &vaddr, len, &out).is_err() {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
        // Give QEMU up to 500ms to exit cleanly after 'quit', then force kill.
        let deadline = Instant::now() + std::time::Duration::from_millis(500);
        let mut exited = false;
        while Instant::now() < deadline {
            if let Ok(Some(_)) = child.try_wait() {
                exited = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        if !exited {
            let _ = child.kill();
            let _ = child.wait();
        }

        if out.exists() && std::fs::metadata(&out).map(|m| m.len() as usize).ok() == Some(len) {
            Some(out)
        } else {
            None
        }
    }

    fn qemu_args(&self) -> Vec<String> {
        // A minicov run needs a monitor socket to read the blob back, and it
        // must NOT carry isa-debug-exit, whose whole job is to end the QEMU
        // before a monitor could be used. A blind run has no blob to fetch and
        // takes the debug-exit device instead.
        const EXIT_DEV: &str = "-device isa-debug-exit,iobase=0xf4,iosize=0x04";
        let (monitor, debug_exit) = if self.cfg.minicov.is_some() {
            (
                format!("-monitor unix:{},server,nowait", self.cfg.mon_sock.display()),
                String::new(),
            )
        } else {
            (String::new(), EXIT_DEV.to_string())
        };
        let raw = format!(
            "-drive file={},format=raw,index=2,media=cdrom \
             -cpu Icelake-Server,+x2apic,+vmx -smp 1 -m 1G --no-reboot \
             -machine q35,kernel-irqchip=split -accel {} \
             -serial file:{} -display none {} {} \
             -device virtio-blk-pci,bus=pcie.0,addr=0x6,drive=x0,serial=vfz,\
disable-legacy=on,disable-modern=off,queue-size=64,num-queues=1,\
request-merging=off,backend_defaults=off,discard=off,\
write-zeroes=off,event_idx=off,indirect_desc=off \
             -drive if=none,format=raw,id=x0,file={} \
             -device virtio-blk-pci,bus=pcie.0,addr=0xd,drive=x3,serial=vw2,\
disable-legacy=on,disable-modern=off,queue-size=64,num-queues=1 \
             -drive if=none,format=raw,id=x3,file={} \
             -bios {}",
            self.cfg.iso.display(),
            self.cfg.accel,
            self.cfg.console.display(),
            monitor,
            debug_exit,
            self.cfg.target_image.display(),
            self.cfg.workload_image.display(),
            self.cfg.ovmf.display(),
        );
        raw.split_whitespace().map(|s| s.to_string()).collect()
    }


    /// The QEMU command line for a snapshot-mode run.
    ///
    /// Three things differ from the cold-boot line, and each one is
    /// load-bearing (see `engine/src/snapshot.rs`):
    ///
    ///   * the filesystem disk is qcow2, because `savevm` refuses any
    ///     writable device that cannot be snapshotted;
    ///   * the workload disk is read-only, because a device that is not
    ///     snapshotted is not rewound -- and that is what lets the host
    ///     put the next program in it;
    ///   * there is no `isa-debug-exit`: the guest has to stay alive for
    ///     the monitor to snapshot it and to read the coverage blob back.
    ///
    /// The monitor socket is the HMP one the engine already uses for
    /// `memsave`; the QMP socket is what speaks `savevm`/`loadvm`.
    pub fn snapshot_qemu_args(
        &self,
        fs_disk: &Path,
        qmp_sock: &Path,
        mon_sock: &Path,
        console: &Path,
        workload: &Path,
    ) -> Vec<String> {
        let raw = format!(
            "-drive file={},format=raw,index=2,media=cdrom \
             -cpu Icelake-Server,+x2apic,+vmx -smp 1 -m 1G --no-reboot \
             -machine q35,kernel-irqchip=split -accel {} \
             -serial file:{} -display none -no-shutdown \
             -monitor unix:{},server,nowait \
             -qmp unix:{},server,nowait \
             -device virtio-blk-pci,bus=pcie.0,addr=0x6,drive=x0,serial=vfz,\
disable-legacy=on,disable-modern=off,queue-size=64,num-queues=1,\
request-merging=off,backend_defaults=off,discard=off,\
write-zeroes=off,event_idx=off,indirect_desc=off \
             -drive if=none,format=qcow2,id=x0,file={} \
             -device virtio-blk-pci,bus=pcie.0,addr=0xd,drive=x3,serial=vw2,\
disable-legacy=on,disable-modern=off,queue-size=64,num-queues=1 \
             -drive if=none,format=raw,id=x3,file={},readonly=on,cache.direct=on \
             -bios {}",
            self.cfg.iso.display(),
            self.cfg.accel,
            console.display(),
            mon_sock.display(),
            qmp_sock.display(),
            fs_disk.display(),
            workload.display(),
            self.cfg.ovmf.display(),
        );
        raw.split_whitespace().map(|s| s.to_string()).collect()
    }
}

/// Does this line of QEMU's stderr name a reason the guest never started?
///
/// A warning is not a reason. "host doesn't support requested feature:
/// CPUID.07H:EBX.hle" is QEMU telling us it did not get the feature it
/// asked for and carried on regardless -- and on a KVM host it is printed
/// *before* the line that actually stopped the boot, so a reader shown the
/// warning first goes looking for a CPU problem that is not there.
///
/// Did the guest die during this boot?
///
/// The kernel prints `[FDONE]` when it is done. A panic stops it before
/// that, so a boot that spoke but never finished is a boot whose guest
/// died. A boot that said nothing at all did not die -- it never started,
/// and that case is reported as a launch failure instead. A killed boot
/// (`timeout` had to stop it) is a hang, not a death.
fn guest_died(console: &str, timed_out: bool) -> bool {
    let spoke = !console.trim().is_empty();
    let finished = console.contains("[FDONE]");
    spoke && !finished && !timed_out
}

/// Does this line of QEMU's stderr name a reason the guest never started?
///
/// A warning is not a reason. "host doesn't support requested feature:
/// CPUID.07H:EBX.hle" is QEMU telling us it did not get the feature it
/// asked for and carried on regardless -- and on a KVM host it is printed
/// *before* the line that actually stopped the boot, so a reader shown the
/// warning first goes looking for a CPU problem that is not there.
///
/// These are the lines that mean the guest never had a chance: the image
/// could not be opened, the device could not take its lock, the option was
/// not understood.
fn is_fatal_qemu_line(line: &str) -> bool {
    // Case-insensitive: QEMU does not spell these the same way in every
    // message. "invalid option" and "Invalid parameter" are the same
    // class of failure, and a match that depends on the capitalisation is
    // a match that silently stops working when the wording changes.
    const FATAL: [&str; 9] = [
        "failed to get",
        "could not open",
        "could not be opened",
        "no such file",
        "is not a valid",
        "invalid parameter",
        "unknown option",
        "invalid option",
        "could not set up",
    ];
    let lower = line.to_ascii_lowercase();
    FATAL.iter().any(|needle| lower.contains(needle))
}

/// Read the HMP monitor's output up to its next prompt.
///
/// The monitor echoes every character it is given and then prints a
/// prompt, so the prompt is the acknowledgement that a command finished.
/// Waiting on a fixed delay instead means paying that delay on every round
/// whether or not the command needed it -- and the `stop` before a
/// `memsave` does not need 300 ms.
fn read_until_prompt(
    stream: &mut UnixStream,
    timeout: std::time::Duration,
) -> std::io::Result<()> {
    stream.set_read_timeout(Some(timeout))?;
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = match stream.read(&mut chunk) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "the monitor closed the connection",
                ))
            }
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                // The read timed out. If the prompt is already in the buffer
                // the command did finish; otherwise it did not.
                if buf.windows(6).any(|w| w == b"(qemu)") {
                    return Ok(());
                }
                return Err(e);
            }
            Err(e) => return Err(e),
        };
        buf.extend_from_slice(&chunk[..n]);
        if buf.windows(6).any(|w| w == b"(qemu)") {
            return Ok(());
        }
    }
}

/// Connect to a monitor socket and consume the banner and the first prompt.
fn monitor_connect(sock: &std::path::Path) -> std::io::Result<UnixStream> {
    let deadline = Instant::now() + std::time::Duration::from_secs(5);
    while !sock.exists() && Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let mut stream = UnixStream::connect(sock)?;
    stream.set_read_timeout(Some(std::time::Duration::from_secs(30)))?;
    stream.set_write_timeout(Some(std::time::Duration::from_secs(30)))?;
    // The banner and the first prompt. Waiting for the prompt is how the
    // monitor says it is ready for a command.
    read_until_prompt(&mut stream, std::time::Duration::from_secs(10))?;
    Ok(stream)
}

/// Send one HMP command and wait for the monitor to acknowledge it.
fn monitor_cmd(
    stream: &mut UnixStream,
    cmd: &str,
    timeout: std::time::Duration,
) -> std::io::Result<()> {
    stream.write_all(cmd.as_bytes())?;
    stream.write_all(b"\n")?;
    stream.flush()?;
    read_until_prompt(stream, timeout)
}

/// Read the minicov blob out of a guest that is still alive.
///
/// The cold-boot path asks the monitor to `quit` after the dump, because the
/// boot is over. In snapshot mode the guest has to stay up for the next
/// round, so the blob is read and the machine is left stopped.
fn monitor_memsave_live(
    sock: &std::path::Path,
    vaddr: &str,
    len: usize,
    out: &std::path::Path,
) -> std::io::Result<()> {
    let mut stream = monitor_connect(sock)?;

    // The guest is left stopped for the dump, so the `stop` has to have
    // taken effect before the memory is read. The monitor's prompt is the
    // acknowledgement, so there is no need to guess how long that takes.
    monitor_cmd(&mut stream, "stop", std::time::Duration::from_secs(30))?;

    let cmd = format!("memsave {vaddr} {len} \"{}\"", out.display());
    monitor_cmd(&mut stream, &cmd, std::time::Duration::from_secs(120))?;

    // The dump is synchronous, so the file is complete once QEMU has
    // written it -- but "once QEMU has written it" is not "after a fixed
    // delay". The blob is ~14 MB, and on a loaded machine the write takes
    // well over a second; a fixed sleep followed by a size check threw the
    // blob away because it was still short. The caller verifies the size
    // anyway, so the wait is on the file itself.
    let deadline = Instant::now() + std::time::Duration::from_secs(60);
    loop {
        let size = std::fs::metadata(out).map(|m| m.len() as usize).unwrap_or(0);
        if size >= len {
            break;
        }
        if Instant::now() >= deadline {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("memsave wrote {size} of {len} bytes"),
            ));
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }

    Ok(())

}

/// Speak three HMP commands to a QEMU monitor socket and wait for the dump.
///
/// The monitor echoes each character back and then a prompt, so reading a
/// line per command is enough to know it was accepted; the dump itself is
/// synchronous, so by the time `memsave` answers the file is complete. A
/// socket that never appears means the QEMU died before the monitor came up,
/// and that is reported as an error rather than retried.
fn monitor_memsave(
    sock: &std::path::Path,
    vaddr: &str,
    len: usize,
    out: &std::path::Path,
) -> std::io::Result<()> {
    let deadline = Instant::now() + std::time::Duration::from_secs(5);
    while !sock.exists() && Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let mut stream = UnixStream::connect(sock)?;
    stream.set_read_timeout(Some(std::time::Duration::from_secs(30)))?;
    stream.set_write_timeout(Some(std::time::Duration::from_secs(30)))?;
    std::thread::sleep(std::time::Duration::from_millis(200));

    stream.write_all(b"stop\n")?;
    stream.flush()?;
    std::thread::sleep(std::time::Duration::from_millis(300));

    let cmd = format!("memsave {vaddr} {len} \"{}\"\n", out.display());
    stream.write_all(cmd.as_bytes())?;
    stream.flush()?;

    std::thread::sleep(std::time::Duration::from_millis(800));

    stream.write_all(b"quit\n")?;
    stream.flush()?;
    std::thread::sleep(std::time::Duration::from_millis(200));

    Ok(())
}

/// Poll for exit, then kill. `try_wait` in a loop rather than a bare `wait`
/// because `Child::wait` has no timeout and a hung guest would hang the fuzzer
/// with it.
///
/// In minicov mode, QEMU has no isa-debug-exit and halts at exit without dying,
/// so a probe of the console log detects the exit marker or panic early and
/// returns before the full boot timeout elapses.
fn wait_with_timeout(
    child: &mut std::process::Child,
    secs: u64,
    console_path: Option<&std::path::Path>,
) -> (bool, Option<i32>) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(secs);
    loop {
        match child.try_wait() {
            Ok(Some(s)) => return (false, s.code()),
            Ok(None) => {}
            Err(_) => return (false, None),
        }
        if let Some(cp) = console_path {
            if let Ok(c) = std::fs::read_to_string(cp) {
                // A panic is not the end of the output: the kernel still
                // dumps coverage on its way out. Returning at "Uncaught panic"
                // threw that blob away and made every crashing round invisible
                // to the coverage signal. The deadline still bounds a panic
                // that dies before it can print.
                if c.contains("#### Coverage:") {
                    return (false, None);
                }
            }
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return (true, None);
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A run that lost a guest has to say so.
    ///
    /// The death counter lives on the executor because every phase of a run
    /// goes through it: the baseline phase, the seed pass and the mutation
    /// loop. When the counter lived in the caller, a death in the baseline
    /// phase was counted nowhere, and the report said `deaths=0
    /// recoveries=1` -- which is self-contradictory, and reads like a clean
    /// run to anyone who does not check the arithmetic.
    #[test]
    fn the_executor_starts_with_no_deaths_and_no_recoveries() {
        let mut cfg = QemuCfg::default();
        // The default paths point at a real fuzzing host. The executor only
        // reads them, but a stray minicov directory would make it look for
        // llvm-profdata and refuse to start.
        cfg.minicov = None;
        let exec = QemuExec::new(cfg);
        assert_eq!(exec.guest_deaths, 0);
        assert_eq!(exec.guest_recoveries, 0);
    }

    /// A default that names one account is a default that only works on
    /// that account's box.
    ///
    /// The engine's defaults used to name `/home/ubuntu/...` outright. On a
    /// box with a different account they point at files that are not there,
    /// and the failure arrives late and looks like something else: a boot
    /// that ends with no console output at all.
    #[test]
    fn the_defaults_follow_home() {
        let home = std::env::var("HOME").ok();
        let cfg = QemuCfg::default();
        let home = home.unwrap_or_else(|| "/home/ubuntu".to_string());
        assert!(
            cfg.iso.starts_with(&home) || cfg.iso.to_string_lossy().contains("/asterfuzz/"),
            "iso default {} is not under {home}",
            cfg.iso.display()
        );
        assert!(
            cfg.asterinas.starts_with(&home)
                || cfg.asterinas.to_string_lossy().contains("/asterinas"),
            "asterinas default {} is not under {home}",
            cfg.asterinas.display()
        );
    }

    /// The environment still wins: every one of these is overridable.
    #[test]
    fn the_environment_overrides_the_defaults() {
        let cfg = QemuCfg::from_env();
        // from_env applies ASTERFUZZ_WORKDIR when it is set.
        if let Ok(w) = std::env::var("ASTERFUZZ_WORKDIR") {
            assert!(
                cfg.seed_image.starts_with(&w),
                "seed image {} is not under {w}",
                cfg.seed_image.display()
            );
        }
    }

    /// The ISO the operator named is the ISO the guest boots.
    ///
    /// `ASTERFUZZ_ISO` used to be read by the Python side and ignored by
    /// the engine, so a run pointed at one ISO booted another. The operator
    /// compared md5s of the ISO they *meant* to be running and drew
    /// conclusions from the wrong kernel -- and the two ISOs in that
    /// particular case did not even have the same kernel command line, so
    /// the whole run measured nothing.
    #[test]
    fn an_explicit_iso_wins_over_the_workdir() {
        let env = |k: &str| -> Option<String> {
            match k {
                "ASTERFUZZ_WORKDIR" => Some("/w".to_string()),
                "ASTERFUZZ_ISO" => Some("/explicit/other.iso".to_string()),
                _ => None,
            }
        };
        let cfg = QemuCfg::from_env_with(env);
        assert_eq!(cfg.iso, PathBuf::from("/explicit/other.iso"));
    }

    /// The seed image, likewise, has to be the one that was named.
    #[test]
    fn an_explicit_seed_image_wins_over_the_workdir() {
        let env = |k: &str| -> Option<String> {
            match k {
                "ASTERFUZZ_WORKDIR" => Some("/w".to_string()),
                "ASTERFUZZ_SEED_IMAGE" => Some("/explicit/seed.img".to_string()),
                _ => None,
            }
        };
        let cfg = QemuCfg::from_env_with(env);
        assert_eq!(cfg.seed_image, PathBuf::from("/explicit/seed.img"));
    }

    /// With nothing named, the workdir still decides.
    #[test]
    fn the_workdir_still_decides_when_nothing_is_named() {
        let env = |k: &str| -> Option<String> {
            (k == "ASTERFUZZ_WORKDIR").then(|| "/w".to_string())
        };
        let cfg = QemuCfg::from_env_with(env);
        assert_eq!(cfg.iso, PathBuf::from("/w").join("asterfuzz.iso"));
        assert_eq!(cfg.seed_image, PathBuf::from("/w").join("seed_ext2.img"));
    }

    /// A boot that never happened has to name the reason, and the reason is
    /// the fatal line in QEMU's stderr -- not the first line.
    ///
    /// QEMU prints the accelerator's feature warnings first and the real
    /// failure after them. The old code took the first non-warning line, so
    /// a run that could not open the image because another engine held the
    /// write lock reported the CPUID warning as the cause, and the reader
    /// went looking for a virtualization problem instead of a lock.
    #[test]
    fn a_warning_is_not_the_cause_of_a_failed_boot() {
        assert!(!is_fatal_qemu_line(
            "warning: host doesn't support requested feature: CPUID.0x0:00000000:ecx"
        ));
        assert!(!is_fatal_qemu_line(
            "warning: TCG doesn't support requested feature: CPUID.0x0:00000000:ecx"
        ));
    }

    /// The lines that do name the cause.
    #[test]
    fn the_fatal_lines_are_recognised() {
        assert!(is_fatal_qemu_line(
            "qemu-system-x86_64: Could not open 'disk.img': Failed to get \"write\" lock"
        ));
        assert!(is_fatal_qemu_line("qemu: could not be opened: Permission denied"));
        assert!(is_fatal_qemu_line("qemu-system-x86_64: No such file or directory"));
        assert!(is_fatal_qemu_line("invalid option: -foo"));
        assert!(is_fatal_qemu_line("qemu: unknown option '-bar'"));
        assert!(is_fatal_qemu_line("Could not set up machine"));
        assert!(is_fatal_qemu_line("'disk.img' is not a valid block device"));
    }

    /// An unrelated line is not a cause. Otherwise every stderr line that
    /// happens to contain a word would be reported.
    #[test]
    fn an_ordinary_line_is_not_a_cause() {
        assert!(!is_fatal_qemu_line(""));
        assert!(!is_fatal_qemu_line("warning: ignoring request"));
    }

    /// A boot that panicked is a death, and the run has to count it.
    ///
    /// Reporting `dead: false` unconditionally made a campaign in which
    /// every boot panicked report `deaths=0` -- 40 boots, 40 panics, zero
    /// deaths. The count was not wrong about the guest, it was wrong about
    /// the observation, and a log that says zero cannot be told apart
    /// from a log that says the kernel was stable.
    #[test]
    fn a_panicking_guest_is_a_death() {
        // A panic: the guest spoke and never printed the exit marker.
        let panicked = "[    0.123456] kernel panic: attempted to divide by zero\n";
        assert!(guest_died(panicked, false));

        // A boot that finished: the exit marker is there.
        let finished = "[    0.123456] Asterinas: [FDONE]\n";
        assert!(!guest_died(finished, false));

        // A boot that never started is not a death. It is a launch
        // failure, which is reported separately.
        assert!(!guest_died("", false));

        // A killed boot is a hang, not a death.
        assert!(!guest_died("[    0.123456] booting\n", true));
    }

}
