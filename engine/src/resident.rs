//! Persistent (resident) guest executor for high-throughput fuzzing.
//!
//! Instead of cold-booting QEMU (~4.7 s/round) or restoring a full-RAM qcow2
//! snapshot (`loadvm`, ~250 ms/round) plus HMP `memsave` + `llvm-profdata`
//! (~1.1 s/round), `ResidentExec` boots one Asterinas guest once per worker
//! and reuses it across rounds:
//!
//! 1. Guest runs `/bin/sysexec --resident <fs> /dev/hvc0` (virtio-console),
//!    executing each test program inside a fresh `fork()`ed child so leaked
//!    descriptors, cwd/umask/credential changes, or child signals never
//!    contaminate the supervisor.
//! 2. Between rounds the host overwrites raw `vda.img` (from an in-memory
//!    fixture cache) and `vdb.img` in place via `pwrite` (`cache=writeback`,
//!    coherent through the Linux page cache with zero `fsync` stalls), then
//!    sends `RUN <id> <flags> <prog_len>\n` over the `hvc0` Unix socket.
//! 3. Pre-state `[LS0_START]..[CT0_END]` is scanned once per fixture and
//!    cached on the host; post-state `[LS_START]..[CT_END]` is scanned
//!    in-process in C (`getdents64`/`newfstatat`/MD5, zero busybox forks),
//!    or optionally skipped with `-fast-scan`.
//! 4. When `-coverage` is active, guest RAM is backed by a shared file
//!    (`memory-backend-file,share=on`) and `RamCovView` snapshots/diffs
//!    `__llvm_prf_cnts` directly in host memory (< 1 ms/round, read-only).
//! 5. If the guest panics, hangs, or closes the control channel (or hits the
//!    optional `-resident-reset N` cadence), QEMU is cleanly killed and
//!    rebooted before the next round.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{FileExt, MetadataExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::executor::RunResult;
use crate::ramcov::{RamCovIndex, RamCovView};

const WORKLOAD_BYTES: usize = 256 * 1024;
const RES_FLAG_PRE_SCAN: u64 = 1;
const RES_FLAG_POST_SCAN: u64 = 2;
const MAX_FIXTURE_CACHE: usize = 32;
const MAX_PRESCAN_CACHE: usize = 64;

/// Configuration for a single persistent guest instance.
pub struct ResidentCfg {
    pub dir: PathBuf,
    pub kernel: PathBuf,
    pub initrd: PathBuf,
    pub accel: String,
    pub fs: String,
    pub initial_disk_bytes: u64,
    pub round_timeout: Duration,
    pub boot_timeout: Duration,
    pub fast_scan: bool,
    pub reset_every: u64,
    pub cov_index: Option<Arc<RamCovIndex>>,
}

/// Persistent QEMU worker reusing one booted Asterinas guest across rounds.
pub struct ResidentExec {
    cfg: ResidentCfg,
    ram_path: PathBuf,
    fs_disk: PathBuf,
    workload_disk: PathBuf,
    hvc_sock: PathBuf,
    console_log: PathBuf,
    console_offset: u64,
    fs_file: Option<File>,
    vdb_file: Option<File>,
    child: Option<Child>,
    hvc: Option<UnixStream>,
    hvc_buf: Vec<u8>,
    cov_view: Option<RamCovView>,
    fixture_cache: HashMap<(PathBuf, i64, i64, u64), Vec<u8>>,
    pre_scan_cache: HashMap<(PathBuf, i64, i64, u64), String>,
    round_seq: u64,
    rounds_since_boot: u64,
    pub rounds: u64,
    pub deaths: u64,
    pub restarts: u64,
}

impl Drop for ResidentExec {
    fn drop(&mut self) {
        self.shutdown();
        // Release the 2 GiB sparse backing file when the worker exits.
        let _ = std::fs::remove_file(&self.ram_path);
        let _ = std::fs::remove_file(&self.hvc_sock);
    }
}

impl ResidentExec {
    /// Start a persistent QEMU guest and wait for `[RES_READY]` over `/dev/hvc0`.
    pub fn start(cfg: ResidentCfg) -> Result<Self, String> {
        std::fs::create_dir_all(&cfg.dir)
            .map_err(|e| format!("mkdir {}: {e}", cfg.dir.display()))?;
        let ram_path = cfg.dir.join("ram.bin");
        let fs_disk = cfg.dir.join("vda.img");
        let workload_disk = cfg.dir.join("vdb.img");
        let hvc_sock = cfg.dir.join("hvc.sock");
        let console_log = cfg.dir.join("console.log");

        let mut exec = ResidentExec {
            cfg,
            ram_path,
            fs_disk,
            workload_disk,
            hvc_sock,
            console_log,
            console_offset: 0,
            fs_file: None,
            vdb_file: None,
            child: None,
            hvc: None,
            hvc_buf: Vec::with_capacity(64 * 1024),
            cov_view: None,
            fixture_cache: HashMap::new(),
            pre_scan_cache: HashMap::new(),
            round_seq: 0,
            rounds_since_boot: 0,
            rounds: 0,
            deaths: 0,
            restarts: 0,
        };
        exec.boot_vm()?;
        Ok(exec)
    }

    /// Host path to the writable raw filesystem disk (`vda.img`), which holds
    /// the post-program image right after a clean round completes.
    pub fn fs_disk(&self) -> &Path {
        &self.fs_disk
    }

    pub fn fast_scan(&self) -> bool {
        self.cfg.fast_scan
    }

    fn is_alive(&mut self) -> bool {
        match self.child.as_mut() {
            Some(c) => matches!(c.try_wait(), Ok(None)),
            None => false,
        }
    }

    pub fn shutdown(&mut self) {
        self.cov_view = None;
        if let Some(mut s) = self.hvc.take() {
            let _ = s.write_all(b"QUIT\n");
            let _ = s.flush();
        }
        self.hvc_buf.clear();
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }

    fn prepare_backing_files(&mut self) -> Result<(), String> {
        let _ = std::fs::remove_file(&self.hvc_sock);
        let _ = std::fs::remove_file(&self.console_log);
        self.console_offset = 0;

        // 2 GiB sparse backing file for QEMU `-object memory-backend-file`.
        let ram = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(true)
            .open(&self.ram_path)
            .map_err(|e| format!("create {}: {e}", self.ram_path.display()))?;
        ram.set_len(2 * 1024 * 1024 * 1024)
            .map_err(|e| format!("size {}: {e}", self.ram_path.display()))?;

        // Ensure vda.img exists with at least initial_disk_bytes so QEMU exposes
        // the full capacity to the guest.
        let disk_len = self.cfg.initial_disk_bytes.max(8 * 1024 * 1024);
        let fs_f = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .open(&self.fs_disk)
            .map_err(|e| format!("open {}: {e}", self.fs_disk.display()))?;
        if fs_f.metadata().map(|m| m.len()).unwrap_or(0) < disk_len {
            fs_f.set_len(disk_len)
                .map_err(|e| format!("size {}: {e}", self.fs_disk.display()))?;
        }
        self.fs_file = Some(fs_f);

        let vdb_f = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .open(&self.workload_disk)
            .map_err(|e| format!("open {}: {e}", self.workload_disk.display()))?;
        if vdb_f.metadata().map(|m| m.len()).unwrap_or(0) < WORKLOAD_BYTES as u64 {
            vdb_f
                .set_len(WORKLOAD_BYTES as u64)
                .map_err(|e| format!("size {}: {e}", self.workload_disk.display()))?;
        }
        self.vdb_file = Some(vdb_f);
        Ok(())
    }

    fn qemu_args(&self) -> Vec<String> {
        let mut args = vec![
            "-kernel".into(),
            self.cfg.kernel.display().to_string(),
            "-initrd".into(),
            self.cfg.initrd.display().to_string(),
            "-append".into(),
            "loglevel=error earlycon console=ttyS0".into(),
            "-cpu".into(),
            "max".into(),
            "-machine".into(),
            "q35,memory-backend=mem".into(),
            "-object".into(),
            format!(
                "memory-backend-file,id=mem,size=2G,mem-path={},share=on",
                self.ram_path.display()
            ),
            "-smp".into(),
            "1".into(),
            "-m".into(),
            "2G".into(),
            "--no-reboot".into(),
            "-accel".into(),
            self.cfg.accel.clone(),
            "-serial".into(),
            format!("file:{}", self.console_log.display()),
            "-display".into(),
            "none".into(),
            "-chardev".into(),
            format!(
                "socket,id=hvc,path={},server=on,wait=off",
                self.hvc_sock.display()
            ),
            "-device".into(),
            "virtio-serial-pci,bus=pcie.0,addr=0x8".into(),
            "-device".into(),
            "virtconsole,chardev=hvc".into(),
            "-device".into(),
            "virtio-blk-pci,bus=pcie.0,addr=0x6,drive=x0,serial=vfz,\
             disable-legacy=on,disable-modern=off,queue-size=64,num-queues=1,\
             request-merging=off,backend_defaults=off,discard=off,\
             write-zeroes=off,event_idx=off,indirect_desc=off"
                .into(),
            // `cache=unsafe` keeps guest reads/writes coherent through the host
            // Linux page cache (so host `pwrite` before each round and post-round
            // L4 reads are immediately visible) while ignoring guest
            // `VIRTIO_BLK_T_FLUSH` requests that otherwise trigger host
            // `fdatasync` stalls on every `umount`/`sync`.
            "-drive".into(),
            format!(
                "if=none,format=raw,id=x0,file={},cache=unsafe",
                self.fs_disk.display()
            ),
            "-device".into(),
            "virtio-blk-pci,bus=pcie.0,addr=0xd,drive=x3,serial=vw2,\
             disable-legacy=on,disable-modern=off,queue-size=64,num-queues=1"
                .into(),
            "-drive".into(),
            format!(
                "if=none,format=raw,id=x3,file={},cache=unsafe",
                self.workload_disk.display()
            ),
        ];
        if self.cfg.fs == "ramfs" {
            // Even under ramfs we keep vda/vdb attached so the resident init
            // script's `/dev/vdb` readiness loop succeeds uniformly.
            let _ = &mut args;
        }
        args
    }

    fn boot_vm(&mut self) -> Result<(), String> {
        self.shutdown();
        self.prepare_backing_files()?;
        let args = self.qemu_args();
        let child = Command::new("qemu-system-x86_64")
            .args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("spawn resident qemu: {e}"))?;
        self.child = Some(child);
        self.rounds_since_boot = 0;

        let deadline = Instant::now() + self.cfg.boot_timeout;
        let stream = loop {
            match UnixStream::connect(&self.hvc_sock) {
                Ok(s) => break s,
                Err(_) => {
                    if !self.is_alive() {
                        let detail = self.read_stderr_summary();
                        return Err(format!("resident qemu exited before hvc socket: {detail}"));
                    }
                    if crate::stop::requested() {
                        self.shutdown();
                        return Err("interrupted during resident boot".into());
                    }
                    if Instant::now() >= deadline {
                        self.shutdown();
                        return Err("timed out waiting for resident hvc socket".into());
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
        };
        let _ = stream.set_read_timeout(Some(Duration::from_millis(250)));
        self.hvc = Some(stream);
        self.hvc_buf.clear();

        // Wait for `[RES_READY]\n` from guest `/bin/sysexec --resident`.
        let ready = self.read_until_marker("[RES_READY]", deadline)?;
        if !ready.1 {
            let serial = self.read_serial_delta();
            self.shutdown();
            let hint = if serial.contains("[SXBOOT]") || serial.contains("awaiting program mount") {
                " (initramfs looks like oneshot mode; rebuild with: bash tools/build-initramfs.sh <out> <fs> resident)"
            } else {
                ""
            };
            return Err(format!(
                "resident guest did not print [RES_READY] before timeout/exit{hint}"
            ));
        }
        // Advance serial offset past boot messages so round 1 only sees new kernel logs.
        let _ = self.read_serial_delta();

        // Attach zero-copy RAM coverage view if requested.
        if let Some(idx) = self.cfg.cov_index.clone() {
            match RamCovView::attach(idx, &self.ram_path) {
                Ok(view) => self.cov_view = Some(view),
                Err(e) => {
                    eprintln!("[afl] WARN: resident RAM coverage attach failed: {e}");
                    self.cov_view = None;
                }
            }
        }
        Ok(())
    }

    fn read_stderr_summary(&mut self) -> String {
        let Some(child) = self.child.as_mut() else {
            return String::new();
        };
        let Some(mut err) = child.stderr.take() else {
            return String::new();
        };
        let mut s = String::new();
        let _ = err.read_to_string(&mut s);
        s.lines()
            .rev()
            .find(|l| !l.trim().is_empty())
            .unwrap_or("")
            .to_string()
    }

    /// Read incrementally appended bytes from `console.log` (serial `ttyS0`).
    fn read_serial_delta(&mut self) -> String {
        let Ok(mut f) = File::open(&self.console_log) else {
            return String::new();
        };
        let Ok(meta) = f.metadata() else {
            return String::new();
        };
        let len = meta.len();
        let start = if len < self.console_offset {
            0
        } else {
            self.console_offset
        };
        if start > 0 && f.seek(SeekFrom::Start(start)).is_err() {
            return String::new();
        }
        let mut buf = Vec::with_capacity(len.saturating_sub(start) as usize);
        if f.read_to_end(&mut buf).is_err() {
            return String::new();
        }
        self.console_offset = start + buf.len() as u64;
        String::from_utf8_lossy(&buf).into_owned()
    }

    /// Read from `hvc.sock` until a line containing `marker` arrives.
    /// Returns `(text_up_to_marker, matched)`.
    fn read_until_marker(
        &mut self,
        marker: &str,
        deadline: Instant,
    ) -> Result<(String, bool), String> {
        let mut out = Vec::with_capacity(16 * 1024);
        let mut tmp = [0u8; 16 * 1024];
        loop {
            if !self.hvc_buf.is_empty() {
                if let Some(pos) = find_marker_line(&self.hvc_buf, marker.as_bytes()) {
                    out.extend_from_slice(&self.hvc_buf[..pos]);
                    self.hvc_buf.drain(..pos);
                    return Ok((String::from_utf8_lossy(&out).into_owned(), true));
                }
                // Keep a small tail in hvc_buf in case the marker straddles a read boundary.
                let keep = marker.len() + 4;
                if self.hvc_buf.len() > keep {
                    let flush_len = self.hvc_buf.len() - keep;
                    out.extend_from_slice(&self.hvc_buf[..flush_len]);
                    self.hvc_buf.drain(..flush_len);
                }
            }
            if crate::stop::requested() || Instant::now() >= deadline {
                out.extend_from_slice(&self.hvc_buf);
                self.hvc_buf.clear();
                return Ok((String::from_utf8_lossy(&out).into_owned(), false));
            }
            let read_res = match self.hvc.as_mut() {
                Some(s) => s.read(&mut tmp),
                None => return Ok((String::from_utf8_lossy(&out).into_owned(), false)),
            };
            match &read_res {
                Ok(0) => {
                    // EOF: guest closed hvc0 or QEMU died.
                    out.extend_from_slice(&self.hvc_buf);
                    self.hvc_buf.clear();
                    return Ok((String::from_utf8_lossy(&out).into_owned(), false));
                }
                Ok(n) => {
                    self.hvc_buf.extend_from_slice(&tmp[..*n]);
                }
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut
                        || e.kind() == std::io::ErrorKind::Interrupted =>
                {
                    if !self.is_alive() {
                        out.extend_from_slice(&self.hvc_buf);
                        self.hvc_buf.clear();
                        return Ok((String::from_utf8_lossy(&out).into_owned(), false));
                    }
                    // Also check serial log for a kernel panic/fault even if QEMU stays up.
                    let serial = self.peek_serial_tail();
                    if contains_kernel_crash(&serial) {
                        out.extend_from_slice(&self.hvc_buf);
                        self.hvc_buf.clear();
                        return Ok((String::from_utf8_lossy(&out).into_owned(), false));
                    }
                }
                Err(e) => return Err(format!("hvc read: {e}")),
            }
        }
    }

    fn peek_serial_tail(&self) -> String {
        let Ok(mut f) = File::open(&self.console_log) else {
            return String::new();
        };
        let Ok(meta) = f.metadata() else {
            return String::new();
        };
        let len = meta.len();
        if len <= self.console_offset {
            return String::new();
        }
        if f.seek(SeekFrom::Start(self.console_offset)).is_err() {
            return String::new();
        }
        let mut buf = Vec::with_capacity((len - self.console_offset).min(65536) as usize);
        let _ = f.read_to_end(&mut buf);
        String::from_utf8_lossy(&buf).into_owned()
    }

    fn fixture_key(path: &Path) -> Result<(PathBuf, i64, i64, u64), String> {
        let meta = std::fs::metadata(path)
            .map_err(|e| format!("stat fixture {}: {e}", path.display()))?;
        Ok((path.to_path_buf(), meta.mtime(), meta.mtime_nsec(), meta.len()))
    }

    fn stage_fixture_in_place(&mut self, fixture: &Path) -> Result<(PathBuf, i64, i64, u64), String> {
        let key = Self::fixture_key(fixture)?;
        if !self.fixture_cache.contains_key(&key) {
            if self.fixture_cache.len() >= MAX_FIXTURE_CACHE {
                self.fixture_cache.clear();
            }
            let bytes = std::fs::read(fixture)
                .map_err(|e| format!("read fixture {}: {e}", fixture.display()))?;
            self.fixture_cache.insert(key.clone(), bytes);
        }
        let bytes = &self.fixture_cache[&key];
        let fs_f = self
            .fs_file
            .as_ref()
            .ok_or_else(|| "resident fs_file not open".to_string())?;
        fs_f.write_all_at(bytes, 0)
            .map_err(|e| format!("pwrite {}: {e}", self.fs_disk.display()))?;
        Ok(key)
    }

    fn stage_workload_in_place(&self, workload: &[u8]) -> Result<(), String> {
        if workload.len() > WORKLOAD_BYTES {
            return Err(format!(
                "workload {} bytes exceeds resident vdb capacity {WORKLOAD_BYTES}",
                workload.len()
            ));
        }
        let vdb_f = self
            .vdb_file
            .as_ref()
            .ok_or_else(|| "resident vdb_file not open".to_string())?;
        vdb_f
            .write_all_at(workload, 0)
            .map_err(|e| format!("pwrite {}: {e}", self.workload_disk.display()))?;
        Ok(())
    }

    /// Execute one AFS1 program against `fixture_image` inside the resident VM.
    pub fn run_round(
        &mut self,
        fixture_image: &Path,
        workload: &[u8],
    ) -> Result<RunResult, String> {
        // Periodic reset if configured, or automatic recovery after a crash/hang.
        let need_reset = !self.is_alive()
            || self.hvc.is_none()
            || (self.cfg.reset_every > 0 && self.rounds_since_boot >= self.cfg.reset_every);
        if need_reset {
            self.boot_vm()?;
            self.restarts += 1;
        }

        let t0 = Instant::now();
        let is_ramfs = self.cfg.fs == "ramfs";
        let fkey = if !is_ramfs {
            Some(self.stage_fixture_in_place(fixture_image)?)
        } else {
            None
        };
        self.stage_workload_in_place(workload)?;

        let cached_pre = fkey
            .as_ref()
            .and_then(|k| self.pre_scan_cache.get(k))
            .cloned();
        let mut flags = 0u64;
        if !is_ramfs && !self.cfg.fast_scan && cached_pre.is_none() {
            flags |= RES_FLAG_PRE_SCAN;
        }
        if !is_ramfs && !self.cfg.fast_scan {
            flags |= RES_FLAG_POST_SCAN;
        }

        self.round_seq += 1;
        let round_id = self.round_seq;
        let done_marker = format!("[RES_DONE {round_id}]");

        // Snapshot live RAM coverage counters immediately before triggering the guest.
        if let Some(view) = self.cov_view.as_mut() {
            view.snapshot_before();
        }

        let cmd = format!("RUN {round_id} {flags} {}\n", workload.len());
        let write_ok = match self.hvc.as_mut() {
            Some(s) => s.write_all(cmd.as_bytes()).and_then(|_| s.flush()).is_ok(),
            None => false,
        };
        if !write_ok {
            self.deaths += 1;
            let serial = self.read_serial_delta();
            self.shutdown();
            return Ok(RunResult {
                console: serial,
                dur: t0.elapsed().as_secs_f64(),
                timed_out: false,
                dead: true,
                minicov_blob: None,
                ram_cov: None,
            });
        }

        let deadline = Instant::now() + self.cfg.round_timeout;
        let (hvc_text, completed) = self.read_until_marker(&done_marker, deadline)?;
        let serial_delta = self.read_serial_delta();
        let dur = t0.elapsed().as_secs_f64();

        // Capture live RAM coverage delta immediately after the round ends.
        let ram_cov = self.cov_view.as_mut().map(|v| v.diff_after());

        // Assemble full console text in the exact format the oracle expects:
        //   [cached LS0/CT0 if skipped] + hvc round output + serial kernel log.
        let mut console = String::with_capacity(
            cached_pre.as_ref().map_or(0, String::len) + hvc_text.len() + serial_delta.len() + 8,
        );
        if let Some(pre) = &cached_pre {
            console.push_str(pre);
            if !pre.ends_with('\n') {
                console.push('\n');
            }
        }
        console.push_str(&hvc_text);
        if !serial_delta.is_empty() {
            if !console.ends_with('\n') && !console.is_empty() {
                console.push('\n');
            }
            console.push_str(&serial_delta);
        }

        // Cache pre-state [LS0_START]..[CT0_END] on first clean scan of a fixture.
        if completed && (flags & RES_FLAG_PRE_SCAN) != 0 {
            if let (Some(k), Some(pre_block)) = (fkey, extract_pre_scan_block(&hvc_text)) {
                if self.pre_scan_cache.len() >= MAX_PRESCAN_CACHE {
                    self.pre_scan_cache.clear();
                }
                self.pre_scan_cache.insert(k, pre_block);
            }
        }

        self.rounds += 1;
        self.rounds_since_boot += 1;

        let panicked = contains_kernel_crash(&serial_delta) || contains_kernel_crash(&hvc_text);
        if !completed || panicked {
            let alive = self.is_alive();
            let guest_died = !alive || panicked;
            if guest_died {
                self.deaths += 1;
            }
            // Force a fresh VM reboot on the next round because the hung/dead
            // guest may be stuck mid-syscall or holding kernel locks.
            self.shutdown();
            return Ok(RunResult {
                console,
                dur,
                timed_out: !guest_died,
                dead: guest_died,
                minicov_blob: None,
                ram_cov,
            });
        }

        if hvc_text.contains("[RES_DIRTY]") {
            // Unmount failed and left an active filesystem instance cached in
            // the kernel's FsCache; tear down the VM so the next round boots
            // cleanly rather than reusing stale ext2 state across rounds.
            self.shutdown();
        }

        Ok(RunResult {
            console,
            dur,
            timed_out: false,
            dead: false,
            minicov_blob: None,
            ram_cov,
        })
    }
}

/// Detect any Asterinas / x86_64 kernel crash equivalent to a Linux oops/panic:
/// Rust/OSTD panics, CPU exceptions (PF/DF/GPF/UD/TF), assertion/overflow
/// failures, and fatal allocator aborts.
pub(crate) fn contains_kernel_crash(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    const NEEDLES: &[&str] = &[
        "Uncaught panic",
        "Non-resettable panic!",
        "The panic handler panicked",
        "PANIC",
        "Kernel panic",
        "panicked at",
        "EXCEPTION:",
        "Double Fault",
        "Double fault",
        "Page Fault",
        "Page fault",
        "General Protection Fault",
        "General protection fault",
        "Triple fault",
        "Triple Fault",
        "invalid opcode",
        "Invalid Opcode",
        "Heap allocation error",
        "assertion failed",
        "attempt to divide by zero",
        "attempt to subtract with overflow",
        "attempt to add with overflow",
        "attempt to multiply with overflow",
        "index out of bounds",
    ];
    NEEDLES.iter().any(|n| s.contains(n))
}

/// Find the byte offset right after the newline terminating a line containing `marker`.
fn find_marker_line(buf: &[u8], marker: &[u8]) -> Option<usize> {
    if marker.is_empty() || buf.len() < marker.len() {
        return None;
    }
    let pos = buf.windows(marker.len()).position(|w| w == marker)?;
    let after = pos + marker.len();
    let nl = buf[after..].iter().position(|&b| b == b'\n')?;
    Some(after + nl + 1)
}

/// Extract `[LS0_START]...[CT0_END]\n` from a guest's first-time pre-scan output.
fn extract_pre_scan_block(text: &str) -> Option<String> {
    let start = text.find("[LS0_START]")?;
    let ct_end = text[start..].find("[CT0_END]")?;
    let end_after = start + ct_end + "[CT0_END]".len();
    let tail = text[end_after..]
        .find('\n')
        .map(|n| end_after + n + 1)
        .unwrap_or(end_after);
    Some(text[start..tail].to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn find_marker_line_splits_after_newline() {
        let buf = b"[SX 0] openat r=3 e=0\n[RES_DONE 7]\nextra";
        let end = find_marker_line(buf, b"[RES_DONE 7]").unwrap();
        assert_eq!(&buf[..end], b"[SX 0] openat r=3 e=0\n[RES_DONE 7]\n");
        assert_eq!(&buf[end..], b"extra");
        // Without trailing newline, marker line is incomplete.
        assert!(find_marker_line(b"[RES_DONE 7]", b"[RES_DONE 7]").is_none());
    }

    #[test]
    fn extract_pre_scan_block_captures_ls0_through_ct0() {
        let sample = "[LS0_START]\n/mnt:\n-rw-r--r-- 1 0 0 5 Jan 1 1970 a\n[LS0_END]\n\
                      [CT0_START]\nd41d8cd98f00b204e9800998ecf8427e  /mnt/a\n[CT0_END]\n\
                      [X0] awaiting program mount\n";
        let pre = extract_pre_scan_block(sample).unwrap();
        assert!(pre.starts_with("[LS0_START]\n"));
        assert!(pre.ends_with("[CT0_END]\n"));
        assert!(!pre.contains("awaiting program mount"));
    }

    #[test]
    fn contains_kernel_crash_detects_panics_faults_and_ignores_normal_logs() {
        assert!(contains_kernel_crash("ERROR: Uncaught panic:\n\tcalled Option::unwrap()"));
        assert!(contains_kernel_crash("EXCEPTION: Page Fault at 0xdeadbeef"));
        assert!(contains_kernel_crash("Double fault on CPU 0"));
        assert!(contains_kernel_crash("attempt to subtract with overflow"));
        assert!(contains_kernel_crash("Heap allocation error, layout = ..."));
        assert!(!contains_kernel_crash("[SX 0] openat r=-2 e=2\n[FDONE]\n[RES_DONE 1]\n"));
        assert!(!contains_kernel_crash(""));
    }
}
