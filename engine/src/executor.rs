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
use std::time::Instant;

use crate::input::SysInput;
use crate::snapshot::SnapshotExec;

/// Use llvm-profdata and its libraries from the toolchain that wrote the profiles.
///
/// The profraw header names the LLVM version, and llvm-profdata refuses any
/// other. `-toolchain` says which to use; failing that, `tools/build-kernel.sh`
/// records the toolchain beside the kernel it built, and that is read here.
/// The last resort is a pinned nightly, kept only so a `-checkcov` on an old
/// blob still has something to try.
pub(crate) fn profdata_tools(toolchain: Option<&Path>, kernel: Option<&Path>) -> (PathBuf, PathBuf) {
    let recorded = kernel.and_then(|k| {
        let sidecar = k.with_extension("elf.toolchain");
        std::fs::read_to_string(&sidecar)
            .ok()
            .map(|s| PathBuf::from(s.trim()))
            .filter(|p| !p.as_os_str().is_empty())
    });
    let libdir = match toolchain.or(recorded.as_deref()) {
        Some(root) => root.join("lib"),
        None => {
            let rustup = std::env::var_os("RUSTUP_HOME")
                .map(PathBuf::from)
                .unwrap_or_else(|| std::env::home_dir().unwrap_or_default().join(".rustup"));
            rustup.join("toolchains/nightly-2026-07-21-x86_64-unknown-linux-gnu/lib")
        }
    };
    let profdata = libdir.join("rustlib/x86_64-unknown-linux-gnu/bin/llvm-profdata");
    (profdata, libdir)
}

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
    runtime_dir: PathBuf,
    /// The kernel ELF, handed to QEMU with `-kernel`. See
    /// `prepare_direct_kernel` for the one header field that is rewritten.
    pub kernel: PathBuf,
    /// The initramfs, handed to QEMU with `-initrd`. Its init mounts nothing
    /// before the program: the program's first call is the mount.
    pub initrd: PathBuf,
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
    /// The filesystem under test (`-fs`), carried here because the executor
    /// is what knows which image a round staged and what to tell the oracle
    /// about it.
    pub fs: String,
    /// HMP monitor socket, needed only for minicov runs: the coverage blob
    /// is announced as a guest pointer, and the monitor is the only way to
    /// read it back out of a QEMU that is on its way out.
    pub mon_sock: PathBuf,
    /// Directory minicov blobs are dumped into. Unset disables minicov.
    pub minicov: Option<PathBuf>,
    pub boot_timeout_s: u64,
}

impl QemuCfg {
    /// Inputs are shared across workers. Each worker owns its runtime files.
    pub(crate) fn for_run(
        workdir: &Path,
        runtime_dir: &Path,
        kernel: PathBuf,
        initrd: PathBuf,
        seed_image: Option<&Path>,
        fs: &str,
        accel: &str,
        minicov: Option<PathBuf>,
    ) -> Self {
        Self {
            runtime_dir: runtime_dir.to_owned(),
            kernel,
            initrd,
            // The default seed name follows the filesystem: a run mounts
            // the image it is told to, and `seed_ext2.img` in a `-fs exfat`
            // run would be an ext2 image the exFAT mount rejects.
            seed_image: seed_image.map_or_else(
                || workdir.join(format!("seed_{fs}.img")),
                Path::to_owned,
            ),
            target_image: runtime_dir.join("disk.img"),
            workload_image: runtime_dir.join("ops.img"),
            console: runtime_dir.join("console.log"),
            mon_sock: runtime_dir.join("mon.sock"),
            accel: accel.to_owned(),
            fs: fs.to_string(),
            minicov,
            boot_timeout_s: 150,
        }
    }
}

/// What one guest run produced.
pub struct RunResult {
    /// Path to this run's minicov blob, when coverage is enabled and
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
    /// Zero-copy direct-RAM coverage delta captured by `ResidentExec` when
    /// running in `-resident` mode with `-coverage` enabled.
    pub ram_cov: Option<crate::ramcov::RamCovDelta>,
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
    pub(crate) fn new(mut cfg: QemuCfg, profdata: &Path, require_profdata: bool) -> Self {
        // QEMU's `-kernel` refuses an ELF64 on x86: its multiboot loader
        // checks `e_machine` and stops at EM_X86_64. The Asterinas kernel is
        // built as ELF64. osdk's own direct-boot path rewrites that one field
        // to EM_386, and QEMU then loads the 64-bit segments correctly. The
        // rewrite is made on a copy, so the kernel the user pointed at is
        // never touched.
        match prepare_direct_kernel(&cfg.kernel, &cfg.runtime_dir) {
            Ok(patched) => cfg.kernel = patched,
            Err(e) => {
                eprintln!("[afl] FATAL: cannot prepare kernel {}: {e}", cfg.kernel.display());
                std::process::exit(2);
            }
        }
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
                    "[afl] WARNING: -accel kvm requires /dev/kvm. Use -accel tcg on this host."
                );
            }
            if require_profdata && !profdata.is_file() {
                eprintln!(
                    "[afl] FATAL: -coverage requires llvm-profdata at {}. Use -toolchain DIR to select its toolchain.",
                    profdata.display()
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
}

/// Copy `kernel` next to the run's files with `e_machine` set to EM_386.
///
/// Returns the copy's path. A kernel that is already EM_386 is copied as is,
/// so an osdk-patched ELF works too.
fn prepare_direct_kernel(kernel: &Path, runtime_dir: &Path) -> std::io::Result<PathBuf> {
    use std::io::{Read, Seek, SeekFrom, Write};
    let mut header = [0u8; 20];
    std::fs::File::open(kernel)?.read_exact(&mut header)?;
    if &header[..4] != b"\x7fELF" || header[4] != 2 || header[5] != 1 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "not a little-endian 64-bit ELF",
        ));
    }
    let out = runtime_dir.join("boot.elf");
    std::fs::copy(kernel, &out)?;
    // e_machine sits at offset 18, little endian, two bytes.
    let mut f = std::fs::OpenOptions::new().write(true).open(&out)?;
    f.seek(SeekFrom::Start(18))?;
    f.write_all(&[0x03, 0x00])?;
    Ok(out)
}

impl QemuExec {

    /// Stage a specific image as the run's filesystem: the pristine seed, one
    /// of the frozen fixtures, or (with -fixture) a pinned one. The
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
            .current_dir(&self.cfg.runtime_dir)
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
            ram_cov: None,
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
            ram_cov: None,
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
        let size = std::fs::metadata(&out).map(|m| m.len() as usize).ok();
        if size == Some(len) {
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
        self.qemu_args_for(
            &self.cfg.target_image,
            &self.cfg.workload_image,
            &self.cfg.console,
            None,
        )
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
        self.qemu_args_for(fs_disk, workload, console, Some((qmp_sock, mon_sock)))
    }

    fn qemu_args_for(
        &self,
        fs_disk: &Path,
        workload: &Path,
        console: &Path,
        snapshot_sockets: Option<(&Path, &Path)>,
    ) -> Vec<String> {
        // QEMU parses commas within -drive values. Spaces are ordinary filename
        // characters because each option value is passed as a single argv item.
        fn drive_path(path: &Path) -> std::borrow::Cow<'_, str> {
            let path = path.to_string_lossy();
            if path.contains(',') {
                path.replace(',', ",,").into()
            } else {
                path
            }
        }
        // QEMU is handed the kernel and the initramfs and nothing else: no
        // firmware, no ISO. What runs at boot is exactly these two files.
        let mut args: Vec<String> = vec![
            "-kernel".into(), drive_path(&self.cfg.kernel).into_owned(),
            "-initrd".into(), drive_path(&self.cfg.initrd).into_owned(),
            // loglevel and the console are what the kernel prints and where.
            "-append".into(), "loglevel=error earlycon console=ttyS0".into(),
            "-cpu".into(), "max".into(),
            "-machine".into(), "q35".into(),
            // A coverage dump reads guest memory after the kernel has
            // halted; the VM must still exist for that.
            "-no-shutdown".into(),
        ];
        args.extend([
            "-smp".into(), "1".into(),
            // 1G wedged ext2's baseline phase intermittently: the guest's
            // `ls -laR` over the full tree plus the minicov dump exhausted
            // the heap and the boot hung with no console progress (measured
            // twice on the same seed; the identical boot with 2G completes
            // in 48 s). ext2 with a populated tree is the largest tenant.
            "-m".into(), "2G".into(),
            "--no-reboot".into(),
            "-accel".into(), self.cfg.accel.clone(),
            "-serial".into(), format!("file:{}", console.display()),
            "-display".into(), "none".into(),
        ]);
        let (fs_format, workload_options) = if let Some((qmp, monitor)) = snapshot_sockets {
            args.extend([
                "-no-shutdown".into(),
                "-monitor".into(), format!("unix:{},server,nowait", monitor.display()),
                "-qmp".into(), format!("unix:{},server,nowait", qmp.display()),
            ]);
            ("qcow2", ",readonly=on,cache.direct=on")
        } else {
            if self.cfg.minicov.is_some() {
                args.extend([
                    "-monitor".into(), format!("unix:{},server,nowait", self.cfg.mon_sock.display()),
                ]);
            } else {
                args.extend(["-device", "isa-debug-exit,iobase=0xf4,iosize=0x04"].map(str::to_owned));
            }
            ("raw", "")
        };
        args.extend([
            "-device".into(),
            "virtio-blk-pci,bus=pcie.0,addr=0x6,drive=x0,serial=vfz,\
             disable-legacy=on,disable-modern=off,queue-size=64,num-queues=1,\
             request-merging=off,backend_defaults=off,discard=off,\
             write-zeroes=off,event_idx=off,indirect_desc=off".into(),
            "-drive".into(), format!("if=none,format={fs_format},id=x0,file={}", drive_path(fs_disk)),
            "-device".into(),
            "virtio-blk-pci,bus=pcie.0,addr=0xd,drive=x3,serial=vw2,\
             disable-legacy=on,disable-modern=off,queue-size=64,num-queues=1".into(),
            "-drive".into(), format!("if=none,format=raw,id=x3,file={}{workload_options}", drive_path(workload)),
        ]);
        args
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
        // Ctrl+C: the run is ending, so the guest goes with it. Checked
        // here because this poll is where the engine spends nearly all of
        // its time, and a guest mid-execution would otherwise run on for
        // the rest of the boot timeout.
        if crate::stop::requested() {
            let _ = child.kill();
            let _ = child.wait();
            return (true, None);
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
        let dir = std::env::temp_dir();
        let (kernel, initrd) = fake_boot_files(&dir);
        let cfg = QemuCfg::for_run(&dir, &dir, kernel, initrd, None, "ext2", "kvm", None);
        let exec = QemuExec::new(cfg, Path::new("unused"), true);
        assert_eq!(exec.guest_deaths, 0);
        assert_eq!(exec.guest_recoveries, 0);
    }

    #[test]
    fn workers_share_inputs_and_own_runtime_files() {
        let workdir = Path::new("/work dir");
        let runtime = workdir.join("w1");
        let coverage = workdir.join("mc/w1");
        let (kernel, initrd) = fake_boot_files(&std::env::temp_dir());
        let cfg = QemuCfg::for_run(workdir, &runtime, kernel.clone(), initrd.clone(), None, "ext2", "tcg", Some(coverage.clone()));
        assert_eq!(cfg.kernel, kernel);
        assert_eq!(cfg.initrd, initrd);
        assert_eq!(cfg.seed_image, workdir.join("seed_ext2.img"));
        assert_eq!(cfg.target_image, runtime.join("disk.img"));
        assert_eq!(cfg.workload_image, runtime.join("ops.img"));
        assert_eq!(cfg.console, runtime.join("console.log"));
        assert_eq!(cfg.mon_sock, runtime.join("mon.sock"));
        assert_eq!(cfg.minicov, Some(coverage));
        assert_eq!(cfg.accel, "tcg");
    }

    /// A kernel ELF and an initramfs that exist but are never booted: the
    /// header is a valid little-endian ELF64, which is all the executor reads.
    fn fake_boot_files(dir: &Path) -> (PathBuf, PathBuf) {
        let dir = dir.join(format!("af-exec-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut elf = vec![0u8; 64];
        elf[..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2; // 64-bit
        elf[5] = 1; // little endian
        let kernel = dir.join("kernel.elf");
        std::fs::write(&kernel, &elf).unwrap();
        let initrd = dir.join("initrd.gz");
        std::fs::write(&initrd, b"initramfs").unwrap();
        (kernel, initrd)
    }

    #[test]
    fn the_kernel_reaches_qemu_patched_and_the_initrd_verbatim() {
        let workdir = std::env::temp_dir().join(format!("af-exec-qemu-{}", std::process::id()));
        std::fs::create_dir_all(&workdir).unwrap();
        let seed = Path::new("/image dir/custom.img");
        let (kernel, initrd) = fake_boot_files(&workdir);
        let cfg = QemuCfg::for_run(&workdir, &workdir, kernel, initrd, Some(seed), "ext2", "kvm", None);
        assert_eq!(cfg.seed_image, seed);
        let exec = QemuExec::new(cfg, Path::new("unused"), true);
        let args = exec.qemu_args();
        // The kernel is served from a patched copy in the runtime directory,
        // never from the path the user named.
        let k = args.iter().position(|a| a == "-kernel").unwrap() + 1;
        assert_eq!(args[k], workdir.join("boot.elf").display().to_string());
        let patched = std::fs::read(&args[k]).unwrap();
        assert_eq!(&patched[18..20], &[3, 0], "e_machine is EM_386 in the copy");
        let i = args.iter().position(|a| a == "-initrd").unwrap() + 1;
        assert!(args[i].ends_with("initrd.gz"));
        assert!(args.iter().any(|a| a == "-no-shutdown"));
        assert!(args.iter().any(|a| *a == format!("file:{}", workdir.join("console.log").display())));
        assert!(!args.iter().any(|a| a == "-bios"), "no firmware");

        let args = exec.snapshot_qemu_args(
            &workdir.join("fs.qcow2"), &workdir.join("qmp.sock"), &workdir.join("mon.sock"),
            &workdir.join("snap.log"), &workdir.join("ops.img"),
        );
        let w = workdir.display().to_string();
        assert!(args.iter().any(|a| *a == format!("unix:{w}/qmp.sock,server,nowait")));
        assert!(args.iter().any(|a| *a == format!("if=none,format=qcow2,id=x0,file={w}/fs.qcow2")));
    }

    #[test]
    fn an_explicit_toolchain_supplies_both_profdata_paths() {
        let root = Path::new("/tool chains/nightly");
        let (profdata, libdir) = profdata_tools(Some(root), None);
        assert_eq!(libdir, root.join("lib"));
        assert_eq!(profdata, root.join("lib/rustlib/x86_64-unknown-linux-gnu/bin/llvm-profdata"));
    }

    #[test]
    fn the_toolchain_recorded_beside_the_kernel_is_used_when_none_is_named() {
        let dir = std::env::temp_dir().join(format!("af-tc-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let kernel = dir.join("k.elf");
        std::fs::write(&kernel, b"\x7fELF").unwrap();
        std::fs::write(dir.join("k.elf.toolchain"), "/recorded/nightly\n").unwrap();
        let (_, libdir) = profdata_tools(None, Some(&kernel));
        assert_eq!(libdir, Path::new("/recorded/nightly/lib"));
        // An explicit -toolchain wins over the recording.
        let (_, libdir) = profdata_tools(Some(Path::new("/explicit")), Some(&kernel));
        assert_eq!(libdir, Path::new("/explicit/lib"));
        // No recording and no flag: the pinned nightly, unchanged.
        let (_, libdir) = profdata_tools(None, Some(&dir.join("absent.elf")));
        assert!(libdir.ends_with("nightly-2026-07-21-x86_64-unknown-linux-gnu/lib"));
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
