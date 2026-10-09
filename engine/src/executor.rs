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

use std::io::Write;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Instant;

use crate::input::SysInput;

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
    pub cov_plugin: PathBuf,
    pub cov_ranges: PathBuf,
    pub cov_shm: PathBuf,
    /// Accelerator to hand QEMU. KVM boots ~4x faster than TCG, but the
    /// coverage plugin's TB callbacks never fire under it (measured on
    /// QEMU 8.2: tb_trans=0, tb_exec=0, insn_exec=0), so a KVM run takes
    /// coverage from the guest's own minicov instrumentation instead.
    pub accel: String,
    /// HMP monitor socket, needed only for minicov runs: the coverage blob
    /// is announced as a guest pointer, and the monitor is the only way to
    /// read it back out of a QEMU that is on its way out.
    pub mon_sock: PathBuf,
    /// Directory minicov blobs are dumped into. Unset disables minicov.
    pub minicov: Option<PathBuf>,
    pub ovmf: PathBuf,
    pub boot_timeout_s: u64,
    pub map_size: usize,
}

impl Default for QemuCfg {
    fn default() -> Self {
        let w = PathBuf::from("/home/ubuntu/asterfuzz");
        QemuCfg {
            asterinas: PathBuf::from("/home/ubuntu/asterinas"),
            accel: "tcg".to_string(),
            mon_sock: w.join("mon.sock"),
            minicov: None,
            iso: w.join("asterfuzz.iso"),
            seed_image: w.join("seed_ext2.img"),
            target_image: w.join("disk.img"),
            workload_image: w.join("ops.img"),
            console: w.join("console.log"),
            cov_plugin: PathBuf::from("/home/ubuntu/qemu-plugin-cov/libcov_edge_nogate.so"),
            cov_ranges: PathBuf::from("/home/ubuntu/hydra-asterinas/fs_ranges.txt"),
            cov_shm: PathBuf::from("/dev/shm/asterfuzz_cov"),
            ovmf: PathBuf::from("/root/ovmf/release/OVMF.fd"),
            boot_timeout_s: 150,
            map_size: 65536 * 8,
        }
    }
}

impl QemuCfg {
    /// `QemuCfg::default()` with `ASTERFUZZ_WORKDIR` and `ASTERFUZZ_COV_SHM`
    /// applied, when they are set.
    ///
    /// Two things make a second engine unusable alongside a run in progress:
    /// QEMU takes a write lock on `disk.img`, so only one guest at a time can
    /// use a given image, and the coverage plugin writes to a single
    /// `/dev/shm` path, where a second QEMU truncating the segment corrupts
    /// the first one's edge bitmap. Pointing the workdir and the shm elsewhere
    /// lets a repro case be booted alongside the run -- at the cost of
    /// its own copy of every image, since the seed image is inside the
    /// workdir too.
    ///
    /// Unset means exactly the old paths, so the run in progress is
    /// unaffected by this existing at all.
    pub fn from_env() -> Self {
        let mut cfg = QemuCfg::default();
        if let Ok(w) = std::env::var("ASTERFUZZ_WORKDIR") {
            let w = PathBuf::from(w);
            cfg.seed_image = w.join("seed_ext2.img");
            cfg.target_image = w.join("disk.img");
            cfg.workload_image = w.join("ops.img");
            cfg.console = w.join("console.log");
            cfg.iso = w.join("asterfuzz.iso");
        }
        if let Ok(s) = std::env::var("ASTERFUZZ_COV_SHM") {
            cfg.cov_shm = PathBuf::from(s);
        }
        // The ranges file must match the kernel build it filters: symbol
        // addresses move on every rebuild, and a stale file silently filters
        // whatever code now lives at the old addresses (the Sep 22 file was
        // doing exactly that against the Sep 27 kernel).
        if let Ok(s) = std::env::var("ASTERFUZZ_COV_RANGES") {
            cfg.cov_ranges = PathBuf::from(s);
        }
        if let Ok(s) = std::env::var("ASTERFUZZ_ASTERINAS") {
            cfg.asterinas = PathBuf::from(s);
        }
        if let Ok(s) = std::env::var("ASTERFUZZ_ACCEL") {
            cfg.accel = s;
        }
        if let Ok(s) = std::env::var("ASTERFUZZ_MON_SOCK") {
            cfg.mon_sock = PathBuf::from(s);
        }
        if let Ok(s) = std::env::var("ASTERFUZZ_MINICOV") {
            cfg.minicov = Some(PathBuf::from(s));
        }
        cfg
    }
}

/// What one guest run produced.
pub struct RunResult {
    pub edges: Option<Vec<u8>>,
    /// One u64 counter per entry of the plugin's ranges file, in file order.
    /// Not hashed, so a nonzero entry means "this range executed" with no
    /// aliasing -- the only coverage signal in the run that has a denominator.
    pub ranges: Option<Vec<u8>>,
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
}

pub struct QemuExec {
    pub cfg: QemuCfg,
    pub use_cov: bool,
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
}

impl QemuExec {
    pub fn new(cfg: QemuCfg) -> Self {
        let use_cov = cfg.cov_plugin.exists();
        if !use_cov {
            eprintln!("[afl] WARNING: {} not found, running blind", cfg.cov_plugin.display());
        }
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
            if !std::path::Path::new("/dev/kvm").exists() {
                eprintln!(
                    "[afl] FATAL: ASTERFUZZ_ACCEL={} but /dev/kvm is not present; \
                     QEMU would fall back to TCG, where the coverage plugin \
                     cannot run. Set ASTERFUZZ_ACCEL=tcg to run without it.",
                    cfg.accel
                );
                std::process::exit(2);
            }
            let profdata = std::env::var("ASTERFUZZ_LLVM_PROFDATA")
                .unwrap_or_else(|_| "/home/ubuntu/af14/llvm-profdata".to_string());
            if !std::path::Path::new(&profdata).exists() {
                eprintln!(
                    "[afl] FATAL: minicov requested but llvm-profdata not found at {profdata}; \
                     every parse would fail and the run would report zero coverage."
                );
                std::process::exit(2);
            }
        }
        QemuExec { cfg, use_cov, boots: 0, minicov_dumps: 0, minicov_misses: 0 }
    }

    /// Install a fresh image for this run. Copied rather than mutated in place
    /// so a run that dies mid-write cannot poison the next one.
    pub fn reset_image(&self) -> std::io::Result<()> {
        self.stage_image(&self.cfg.seed_image)
    }

    /// Stage a specific image as the run's filesystem. `reset_image` is the
    /// pristine case; the run's dirty rounds stage one of the frozen
    /// fixtures instead. The copy is the whole image every time: fixtures are
    /// immutable inputs, never evolved in place.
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
        if self.use_cov {
            let _ = std::fs::remove_file(&self.cfg.cov_shm);
            let mut r = self.cfg.cov_shm.clone();
            r.set_extension("rng");
            let _ = std::fs::remove_file(&r);
        }
        if self.cfg.minicov.is_some() {
            let _ = std::fs::remove_file(&self.cfg.mon_sock);
        }

        let args = self.qemu_args();
        // QEMU's stderr goes to a file rather than /dev/null. A boot that never
        // starts is currently reported as "no console output", with the cause
        // guessed at in prose -- and the guess was wrong: v8 aborted with three
        // launch failures whose real stderr nobody had kept. QEMU says why in
        // its first line; there is no reason to throw that away.
        let qerr = self.cfg.asterinas.join("qemu_stderr.log");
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
            // QEMU's own first line of stderr names the real cause: a lock it
            // could not take, a missing file, a bad option. The TCG
            // "doesn't support requested feature" warnings are noise, so the
            // first line that is not one of those is the one worth showing.
            let why = std::fs::read_to_string(&qerr)
                .ok()
                .and_then(|t| {
                    t.lines()
                        .map(str::trim)
                        .find(|l| !l.is_empty() && !l.contains("TCG doesn't support"))
                        .map(|l| l.to_string())
                })
                .unwrap_or_else(|| "qemu said nothing".to_string());
            return Err(format!(
                "qemu produced no console output (exit {:?}, {:.2}s): {}",
                status, dur, why
            ));
        }
        // A panic before [SXBOOT] is a boot that never ran, not a syscall
        // finding: the guest died in device init, so there is no workload to
        // attribute it to. Left alone it scores as a 0-edge success and
        // quietly dilutes the corpus -- and the same check would also hide a
        // genuine L1 crash the moment one happened after [SXBOOT] instead.
        if !timed_out && console.contains("Uncaught panic") && !console.contains("[SXBOOT]") {
            let line = console
                .lines()
                .find(|l| l.contains("Uncaught panic"))
                .unwrap_or("panic");
            return Err(format!(
                "guest panicked before [SXBOOT] (exit {:?}, {:.2}s): {}",
                status,
                dur,
                line.trim()
            ));
        }
        let edges = if self.use_cov && self.cfg.cov_shm.exists() {
            let b = std::fs::read(&self.cfg.cov_shm).map_err(|e| e.to_string())?;
            // Slice to the configured map width rather than trusting the file:
            // the plugin's shm is larger than the bitmap (it carries its own
            // header/trailer), and handing the feedback a longer buffer than
            // the history map was sized for panics on the resize path.
            let n = self.cfg.map_size.min(b.len());
            Some(b[..n].to_vec())
        } else {
            None
        };
        // The same plugin writes a second file next to the bitmap: one u64
        // counter per entry of the ranges file, i.e. per symbol-sized chunk
        // of FS code. That is what makes a coverage percentage possible --
        // the edge bitmap is a hash, so its nonzero count has no denominator
        // to divide by (see the EDGE_SLOTS note in main.rs). Ranges are not
        // hashed, so `hit / ranges_total` is a real fraction, and hydra's
        // cov_functions.py attributes the misses back to symbols the same way.
        let rng_path = {
            let p = self.cfg.cov_shm.as_os_str().to_os_string();
            let mut q = std::path::PathBuf::from(&p);
            q.set_extension("rng");
            q
        };
        let ranges = if self.use_cov && rng_path.exists() {
            std::fs::read(&rng_path).ok()
        } else {
            None
        };
        Ok(RunResult { edges, ranges, minicov_blob, console, timed_out, dur })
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
        // Exactly one coverage source, and minicov changes two more things:
        // it needs a monitor socket to read the blob back, and it must NOT
        // carry isa-debug-exit, whose whole job is to end the QEMU before a
        // monitor could be used.
        const EXIT_DEV: &str = "-device isa-debug-exit,iobase=0xf4,iosize=0x04";
        let (plugin, monitor, debug_exit) = if self.cfg.minicov.is_some() {
            (
                String::new(),
                format!("-monitor unix:{},server,nowait", self.cfg.mon_sock.display()),
                String::new(),
            )
        } else if self.use_cov {
            (
                format!(
                    "-plugin {},out={},ranges={},gate=0",
                    self.cfg.cov_plugin.display(),
                    self.cfg.cov_shm.display(),
                    self.cfg.cov_ranges.display()
                ),
                String::new(),
                EXIT_DEV.to_string(),
            )
        } else {
            (String::new(), String::new(), EXIT_DEV.to_string())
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
             -bios {} {}",
            self.cfg.iso.display(),
            self.cfg.accel,
            self.cfg.console.display(),
            monitor,
            debug_exit,
            self.cfg.target_image.display(),
            self.cfg.workload_image.display(),
            self.cfg.ovmf.display(),
            plugin,
        );
        raw.split_whitespace().map(|s| s.to_string()).collect()
    }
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
                if c.contains("#### Coverage:") || c.contains("Uncaught panic") {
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
