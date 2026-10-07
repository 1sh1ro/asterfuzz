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

use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Instant;

use crate::input::SysInput;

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
    pub ovmf: PathBuf,
    pub boot_timeout_s: u64,
    pub map_size: usize,
}

impl Default for QemuCfg {
    fn default() -> Self {
        let w = PathBuf::from("/home/ubuntu/asterfuzz");
        QemuCfg {
            asterinas: PathBuf::from("/home/ubuntu/asterinas"),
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
}

impl QemuExec {
    pub fn new(cfg: QemuCfg) -> Self {
        let use_cov = cfg.cov_plugin.exists();
        if !use_cov {
            eprintln!("[afl] WARNING: {} not found, running blind", cfg.cov_plugin.display());
        }
        QemuExec { cfg, use_cov, boots: 0 }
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
        let (timed_out, status) = wait_with_timeout(&mut child, self.cfg.boot_timeout_s);
        let dur = t0.elapsed().as_secs_f64();
        self.boots += 1;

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
        Ok(RunResult { edges, ranges, console, timed_out, dur })
    }

    fn qemu_args(&self) -> Vec<String> {
        let plugin = if self.use_cov {
            format!(
                "-plugin {},out={},ranges={},gate=0",
                self.cfg.cov_plugin.display(),
                self.cfg.cov_shm.display(),
                self.cfg.cov_ranges.display()
            )
        } else {
            String::new()
        };
        let raw = format!(
            "-drive file={},format=raw,index=2,media=cdrom \
             -cpu Icelake-Server,+x2apic,+vmx -smp 1 -m 1G --no-reboot \
             -machine q35,kernel-irqchip=split -accel tcg \
             -serial file:{} -display none \
             -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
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
            self.cfg.console.display(),
            self.cfg.target_image.display(),
            self.cfg.workload_image.display(),
            self.cfg.ovmf.display(),
            plugin,
        );
        raw.split_whitespace().map(|s| s.to_string()).collect()
    }
}

/// Poll for exit, then kill. `try_wait` in a loop rather than a bare `wait`
/// because `Child::wait` has no timeout and a hung guest would hang the fuzzer
/// with it.
///
/// Returns the hang flag plus the exit status, because a boot that failed to
/// *start* and a boot that ran cleanly both look like "QEMU exited" from the
/// fuzzer's side, and only the status separates them.
fn wait_with_timeout(child: &mut std::process::Child, secs: u64) -> (bool, Option<i32>) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(secs);
    loop {
        match child.try_wait() {
            Ok(Some(s)) => return (false, s.code()),
            Ok(None) => {}
            Err(_) => return (false, None),
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return (true, None);
        }
        std::thread::sleep(std::time::Duration::from_millis(120));
    }
}
