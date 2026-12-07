//! The snapshot executor: one boot, many rounds.
//!
//! A cold boot costs ~7.3s under TCG, and the fuzzer spends almost all
//! of its time there: the guest itself is done in well under a second.
//! This module removes the boot from the per-round cost by snapshotting
//! the guest once and restoring it before every round.
//!
//! # The mechanism
//!
//! QEMU's `savevm` writes a snapshot of the whole machine -- the guest's
//! RAM *and* the disks -- into the qcow2 image, and `loadvm` puts it
//! back. Restoring therefore rewinds the filesystem too, which is exactly
//! the isolation a fuzzing round needs: the next round sees the same
//! filesystem the first one did, whatever the previous round did to it.
//!
//! Three facts about QEMU constrain the layout, and all three were
//! measured rather than guessed:
//!
//!   * every *writable* device must support snapshots, or `savevm` refuses
//!     with "Device 'x3' is writable but does not support snapshots". So
//!     the filesystem disk is qcow2.
//!   * a device that is *not* snapshotted is not rewound either. The
//!     workload disk therefore has to be read-only, which is also what
//!     lets the host replace the program between rounds.
//!   * the snapshot has to be taken before the guest reads the workload
//!     off that disk, or the restored guest would run the old program.
//!
//! # Where the snapshot is taken, and why it matters
//!
//! The guest's init script runs:
//!
//! ```text
//! [X0] up                      <- the snapshot is taken HERE
//! [X0] AFASTYPE=ext2
//! [X1] MOUNT_OK
//! [LS0_START] ... [LS0_END]    the pre-program listing
//! [CT0_START] ... [CT0_END]    the pre-program checksums
//! dd if=/dev/vdb of=/tmp/prog.bin
//! /bin/sysexec 0
//! [LS_START] ... [LS_END]      the post-program listing
//! [CT_START] ... [CT_END]      the post-program checksums
//! [FDONE]
//! ```
//!
//! The snapshot point is *before the mount*, and that is the whole
//! design. A snapshot taken after the mount would resume the guest
//! past the pre-program scan, so the restored round would have no
//! "[X1] MOUNT_OK" and no "[LS0_START]" -- and the oracle's "before"
//! state would be gone.
//!
//! Taken at "[X0] up", every restored round re-runs the mount, the
//! pre-scan and the program, so the round's console carries exactly the
//! markers a cold boot's console carries. That was verified by dumping
//! both and comparing: the marker sequences are identical, and the only
//! marker the restored round lacks is the "[X0] up" printed before the
//! snapshot itself -- and nothing reads that one.
//!
//! # What each round costs
//!
//! Measured on the TCG box (QEMU 6.2, no KVM):
//!
//! ```text
//! cold boot                7.26 s
//! savevm                   0.30 - 0.44 s
//! loadvm                   0.18 - 0.27 s
//! 30 programs in one boot  25.11 s   (0.84 s per program)
//! ```
//!
//! # What this does not do
//!
//! The snapshot restores the guest's RAM, and the kernel's coverage
//! counters live in RAM. So a restored round starts with the coverage
//! counters of the snapshot rather than of the previous round -- which is
//! what a coverage-guided fuzzer wants, since each round then measures
//! its own program, but it means the coverage blob has to be collected per
//! round from the restored guest.
//!
//! The filesystem *image* on the host is rewound by the restore, so the
//! host-side copy of the post-program filesystem is gone by the time the
//! round ends. The guest's own post-program listing is the substitute, and
//! it is what the oracle's L3 checks read anyway.

use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// How the snapshot executor talks to QEMU.
///
/// QEMU's monitor speaks a line protocol on a socket. The engine already
/// talks to it for `memsave`, but through a fire-and-forget helper that
/// sleeps between commands; that is fine for a one-shot dump and useless
/// for a request/response cycle like `savevm`, where the answer decides
/// whether the round can proceed. So this speaks QMP instead: one JSON
/// object per line, one reply per request, no sleeping.
struct Monitor {
    stream: UnixStream,
    buf: Vec<u8>,
}

impl Monitor {
    /// Connect to a QMP socket and complete the handshake.
    ///
    /// QEMU sends a greeting and then waits for `qmp_capabilities` before
    /// it accepts any other command.
    fn connect(path: &Path) -> std::io::Result<Self> {
        let deadline = Instant::now() + Duration::from_secs(30);
        let stream = loop {
            match UnixStream::connect(path) {
                Ok(s) => break s,
                Err(e) => {
                    if Instant::now() >= deadline {
                        return Err(e);
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
        };
        stream.set_read_timeout(Some(Duration::from_secs(120)))?;
        stream.set_write_timeout(Some(Duration::from_secs(120)))?;
        let mut m = Monitor {
            stream,
            buf: Vec::new(),
        };
        // The greeting, then the capability handshake.
        m.read_line()?;
        m.command("qmp_capabilities")?;
        Ok(m)
    }

    /// Read one newline-terminated line from the socket.
    fn read_line(&mut self) -> std::io::Result<String> {
        loop {
            if let Some(pos) = self.buf.iter().position(|b| *b == b'\n') {
                let line: Vec<u8> = self.buf.drain(..=pos).collect();
                return Ok(String::from_utf8_lossy(&line).trim_end().to_string());
            }
            let mut chunk = [0u8; 65536];
            let n = self.stream.read(&mut chunk)?;
            if n == 0 {
                return Err(std::io::Error::other(
                    "qmp socket closed while waiting for a line",
                ));
            }
            self.buf.extend_from_slice(&chunk[..n]);
        }
    }

    /// Send one request and wait for its reply.
    ///
    /// Events arrive on the same stream, so the reply is the first message
    /// that is not an event.
    fn request(&mut self, body: &str) -> std::io::Result<serde_json::Value> {
        self.stream.write_all(body.as_bytes())?;
        self.stream.flush()?;
        loop {
            let line = self.read_line()?;
            let v: serde_json::Value = match serde_json::from_str(&line) {
                Ok(v) => v,
                Err(_) => continue,
            };
            if v.get("event").is_some() {
                continue;
            }
            return Ok(v);
        }
    }

    /// Send one QMP command and wait for its reply.
    fn command(&mut self, cmd: &str) -> std::io::Result<serde_json::Value> {
        let body = format!("{{\"execute\":\"{cmd}\"}}\n");
        self.request(&body)
    }

    /// Run a monitor (HMP) command, which is what `savevm` and `loadvm`
    /// are.
    ///
    /// The reply's `return` is the command's output; an `error` member
    /// means QEMU refused it.
    fn hmp(&mut self, cmd: &str) -> std::io::Result<String> {
        let arg =
            serde_json::to_string(cmd).map_err(|e| std::io::Error::other(e.to_string()))?;
        let body = format!(
            "{{\"execute\":\"human-monitor-command\",\"arguments\":{{\"command-line\":{arg}}}}}\n"
        );
        let reply = self.request(&body)?;
        if let Some(err) = reply.get("error") {
            return Err(std::io::Error::other(format!("hmp {cmd}: {err}")));
        }
        Ok(reply
            .get("return")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string())
    }
}

/// The marker the guest prints when its init script is up.
///
/// The snapshot is taken right after this. It is the first thing the
/// init script prints, so the snapshot lands before the mount, before
/// the pre-program scan, and before the guest reads the workload -- and
/// before it reaches the `poweroff -f` at the end of the script.
const SNAPSHOT_MARKER: &str = "[X0] up";

/// The size of the guest's workload disk.
///
/// The init script reads it with `dd if=/dev/vdb of=/tmp/prog.bin bs=512
/// count=128`, so 128 sectors is all the guest ever looks at. The disk is
/// this size for its whole life: QEMU opens it once, and a read-only raw
/// disk's size is fixed at that moment, so a program that does not fit
/// would be truncated by the guest rather than by the host.
const WORKLOAD_DISK_BYTES: usize = 128 * 512;

/// What one snapshot round produced.
pub struct SnapRun {
    /// The console text this round produced.
    ///
    /// Only this round's bytes: the shared console file accumulates every
    /// round, and the oracle's parsers take the *first* occurrence of their
    /// markers, so handing it the whole file would give it round one for
    /// ever.
    pub console: String,
    /// The guest had to be killed, so the round hung.
    pub timed_out: bool,
    /// Wall-clock seconds the round took.
    pub dur: f64,
    /// The round produced no output at all, so the guest never ran.
    pub dead: bool,
}

/// The snapshot executor: one QEMU, many rounds.
pub struct SnapshotExec {
    /// The filesystem disk (qcow2 overlay) -- rewound by every restore.
    fs_disk: PathBuf,
    /// The workload disk (raw, read-only to the guest) -- replaced between
    /// rounds.
    workload_disk: PathBuf,
    /// The base image the overlay's backing file points at.
    base_image: PathBuf,
    /// Where QEMU's serial output goes.
    console: PathBuf,
    /// The snapshot tag. It is not a file: `savevm <path>` stores the
    /// snapshot *inside* the qcow2 image and uses the path as a label.
    snap_tag: String,
    /// The QMP socket, used for `savevm`/`loadvm`.
    qmp_sock: PathBuf,
    /// The HMP monitor socket, used to read the coverage blob back.
    mon_sock: PathBuf,
    /// The raw export of the filesystem disk, refreshed after every round.
    post_image: PathBuf,
    /// Whether the last round actually produced the export.
    ///
    /// The export is what the post-state checks read. A round that timed
    /// out, or whose guest died, or whose `qemu-img convert` failed, leaves
    /// the file on disk holding an earlier round's bytes -- and the file is
    /// removed before the export is attempted, so a failed export leaves
    /// nothing there at all. Either way the path must not be handed to the
    /// oracle as "the state after this program".
    post_image_fresh: bool,
    /// The running QEMU, once it is up.
    child: Option<Child>,
    /// The snapshot has been taken and the guest is ready for rounds.
    ready: bool,
    /// How far into the console file the current round starts.
    round_offset: u64,
    /// Whether the round has to wait for the kernel's coverage marker.
    ///
    /// The kernel prints `#### Coverage: <ptr> <len>` *after* the guest's
    /// `[FDONE]`, on its way out. A round that stopped at `[FDONE]` and
    /// read the console there would never see the marker, so the blob
    /// could never be read back and every round would be a miss.
    pub expect_coverage: bool,
    /// The command line the guest was started with.
    ///
    /// Recovery needs it: a guest that died is replaced by a *new* QEMU
    /// launched with `-loadvm`, and that QEMU has to be started with the
    /// same devices, the same sockets and the same disks as the old one.
    qemu_args: Vec<String>,
}

impl SnapshotExec {
    /// Build the executor. Nothing is started yet.
    pub fn new(
        base_image: &Path,
        workload_disk: &Path,
        console: &Path,
        qmp_sock: &Path,
        mon_sock: &Path,
        fs_disk: &Path,
    ) -> Self {
        SnapshotExec {
            fs_disk: fs_disk.to_path_buf(),
            workload_disk: workload_disk.to_path_buf(),
            base_image: base_image.to_path_buf(),
            console: console.to_path_buf(),
            snap_tag: console
                .with_file_name("snapshot_state")
                .display()
                .to_string(),
            qmp_sock: qmp_sock.to_path_buf(),
            mon_sock: mon_sock.to_path_buf(),
            post_image: console.with_file_name("snapshot_post.img").to_path_buf(),
            post_image_fresh: false,
            child: None,
            ready: false,
            expect_coverage: false,
            round_offset: 0,
            qemu_args: Vec::new(),
        }
    }

    /// The filesystem disk, for callers that need to hand it to the oracle
    /// as the "before" image.
    pub fn fs_disk(&self) -> &Path {
        &self.fs_disk
    }

    /// The workload disk: the host writes the next program into it.
    pub fn workload_disk(&self) -> &Path {
        &self.workload_disk
    }

    /// The raw export of the filesystem disk, refreshed after every round.
    ///
    /// The oracle's L3/L4/L5 checks read the filesystem *after* the program
    /// ran, and they read it as raw ext2 bytes. The disk itself is qcow2 --
    /// it has to be, because `savevm` refuses any writable device that is
    /// not -- so the export is what the checks get. It has to be taken
    /// between the end of a round and the next round's restore, because the
    /// restore rewinds the disk.
    pub fn post_image(&self) -> &Path {
        self.post_image.as_path()
    }

    /// The post image, but only if the last round actually produced one.
    ///
    /// `None` means this round has no post-state evidence: the guest died,
    /// the round timed out, or the export failed. The checks that read the
    /// state after the program have to stay silent rather than read a file
    /// that holds an earlier round's bytes.
    pub fn fresh_post_image(&self) -> Option<&Path> {
        if self.post_image_fresh {
            Some(self.post_image.as_path())
        } else {
            None
        }
    }

    /// The HMP monitor socket, for the coverage blob.
    pub fn mon_sock(&self) -> &Path {
        &self.mon_sock
    }

    /// Export the filesystem disk as raw bytes, for the oracle.
    ///
    /// `-U` is what lets this read a disk QEMU still has open.
    fn export_post_image(&self) -> Result<(), String> {
        let _ = std::fs::remove_file(&self.post_image);
        let mut convert = Command::new("qemu-img");
        convert
            .args(["convert", "-U", "-f", "qcow2", "-O", "raw"])
            .arg(&self.fs_disk)
            .arg(&self.post_image);
        let out = crate::stop::wait_output(&mut convert, crate::stop::HELPER_TIMEOUT)
            .map_err(|e| format!("qemu-img convert: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "qemu-img export failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        Ok(())
    }

    /// Build the qcow2 overlay the snapshot will live in.
    ///
    /// The overlay rather than the raw image, because `savevm` refuses any
    /// writable device that is not qcow2. The raw seed stays the backing
    /// file, so the pristine bytes are never rewritten.
    fn build_overlay(&self) -> Result<(), String> {
        let _ = std::fs::remove_file(&self.fs_disk);
        let mut convert = Command::new("qemu-img");
        convert
            .args(["convert", "-f", "raw", "-O", "qcow2"])
            .arg(&self.base_image)
            .arg(&self.fs_disk);
        let out = crate::stop::wait_output(&mut convert, crate::stop::HELPER_TIMEOUT)
            .map_err(|e| format!("qemu-img convert: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "qemu-img convert failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        Ok(())
    }

    /// Boot the guest and snapshot it at the init script's first marker.
    ///
    /// The guest's poweroff at the end of the init script halts the
    /// machine, and QEMU exits with it -- so the guest has to be stopped
    /// by the monitor before it gets there. The snapshot marker is
    /// printed well before that, so stopping on it is both early enough
    /// and late enough.
    pub fn start(&mut self, qemu_args: &[String]) -> Result<(), String> {
        self.qemu_args = qemu_args.to_vec();
        self.build_overlay()?;
        let _ = std::fs::remove_file(&self.qmp_sock);
        let _ = std::fs::remove_file(&self.console);

        // The workload disk has to exist before QEMU opens it, and it has
        // to exist at its *final* size.
        //
        // QEMU opens the disk once and keeps that open file for the life
        // of the guest. A read-only raw disk's size is the file's size at
        // that moment, and it does not grow when the host writes a longer
        // program into the file afterwards. So a placeholder smaller than
        // the programs would leave the guest reading only the
        // placeholder's bytes -- and the symptom is a guest that reports
        // "parse magic" or "parse var-value" errors on a program that is
        // perfectly well formed.
        //
        // The size is the guest's own limit: the init script reads the
        // workload with `dd if=/dev/vdb of=/tmp/prog.bin bs=512 count=128`,
        // so 128 sectors is all the guest ever looks at. Making the disk
        // exactly that size means the program is always fully visible and
        // the device size never has to change.
        if !self.workload_disk.exists() {
            std::fs::write(&self.workload_disk, vec![0u8; WORKLOAD_DISK_BYTES])
                .map_err(|e| format!("create workload: {e}"))?;
        }

        // QEMU's stderr goes to a file, not to /dev/null. A guest that
        // never reaches the snapshot marker is otherwise reported with an
        // empty console and no cause -- and the cause is always in QEMU's
        // first line ("could not load PC BIOS", "Could not open ...").
        let qerr = self.console.with_file_name(format!(
            "{}.qemu_stderr.log",
            self.console
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| "snapshot".to_string())
        ));
        let _ = std::fs::remove_file(&qerr);
        let qerr_file = std::fs::File::create(&qerr).ok();

        let child = Command::new("qemu-system-x86_64")
            .args(qemu_args)
            .stdout(Stdio::null())
            .stderr(match qerr_file {
                Some(f) => Stdio::from(f),
                None => Stdio::null(),
            })
            .spawn()
            .map_err(|e| format!("spawn qemu: {e}"))?;
        self.child = Some(child);

        // Wait for the init script's first marker.
        let deadline = Instant::now() + Duration::from_secs(180);
        while Instant::now() < deadline {
            if self.console_text().contains(SNAPSHOT_MARKER) {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        if !self.console_text().contains(SNAPSHOT_MARKER) {
            let text = self.console_text();
            let tail: String = text
                .chars()
                .rev()
                .take(400)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect();
            return Err(format!("guest never reached {SNAPSHOT_MARKER}: {tail}"));
        }

        let mut mon =
            Monitor::connect(&self.qmp_sock).map_err(|e| format!("connect qmp: {e}"))?;
        mon.hmp("stop")
            .map_err(|e| format!("monitor stop: {e}"))?;
        mon.hmp(&format!("savevm {}", self.snap_tag))
            .map_err(|e| format!("monitor savevm: {e}"))?;
        self.round_offset = self.console_size();
        self.ready = true;
        Ok(())
    }

    /// The console file's size.
    fn console_size(&self) -> u64 {
        std::fs::metadata(&self.console).map(|m| m.len()).unwrap_or(0)
    }

    /// The whole console file, as text.
    pub fn console_text(&self) -> String {
        std::fs::read(&self.console)
            .map(|b| String::from_utf8_lossy(&b).to_string())
            .unwrap_or_default()
    }

    /// Read bytes written to the console starting at `offset`.
    ///
    /// Returns `(bytes, next_offset, shrank)`. If the file shrank below
    /// `offset` (QEMU restarted and truncated the serial log), reads from
    /// byte 0 and reports `shrank = true`.
    fn read_console_from(&self, offset: u64) -> (Vec<u8>, u64, bool) {
        let Ok(mut f) = std::fs::File::open(&self.console) else {
            return (Vec::new(), offset, false);
        };
        let len = f.metadata().map(|m| m.len()).unwrap_or(0);
        let (start, shrank) = if len < offset {
            (0, true)
        } else {
            (offset, false)
        };
        if start > 0 && f.seek(SeekFrom::Start(start)).is_err() {
            return (Vec::new(), offset, false);
        }
        let mut buf = Vec::with_capacity(len.saturating_sub(start) as usize);
        if f.read_to_end(&mut buf).is_err() {
            return (Vec::new(), offset, false);
        }
        let next_pos = start + buf.len() as u64;
        (buf, next_pos, shrank)
    }

    /// The bytes written to the console since the current round started.
    fn round_bytes(&self) -> Vec<u8> {
        self.read_console_from(self.round_offset).0
    }

    /// Run one round: restore, install the program, let the guest run.
    ///
    /// The program bytes are written to the workload disk here, after the
    /// restore, which is what makes the next program the one the restored
    /// guest runs.
    pub fn run_round(&mut self, workload: &[u8]) -> Result<SnapRun, String> {
        if !self.ready {
            return Err("snapshot executor not started".to_string());
        }
        let mut mon =
            Monitor::connect(&self.qmp_sock).map_err(|e| format!("connect qmp: {e}"))?;

        // Restore. The guest may have powered off (the init script ends
        // with `poweroff -f`), and `loadvm` brings it back from that state
        // just as well as from a running one.
        mon.hmp("stop")
            .map_err(|e| format!("monitor stop: {e}"))?;
        mon.hmp(&format!("loadvm {}", self.snap_tag))
            .map_err(|e| format!("monitor loadvm: {e}"))?;
        // The workload disk is read-only to the guest, so the host owns its
        // contents.
        //
        // The write has to be truncated as well as written: a program that
        // is shorter than the previous one would otherwise be followed by
        // the previous program's bytes, and the guest would run a program
        // that is neither.
        //
        // And it has to be synced. The disk is opened by QEMU with
        // `cache.direct=on`, which is O_DIRECT: QEMU's reads bypass the
        // page cache, so a buffered write that was never flushed leaves
        // QEMU reading the *previous* contents. The symptom is a guest
        // that reports "parse var-value" errors on a program that is
        // perfectly well formed -- it is reading the placeholder.
        write_workload(&self.workload_disk, workload)?;
        // The round's console starts where the last one ended.
        self.round_offset = self.console_size();

        let t0 = Instant::now();
        mon.hmp("cont")
            .map_err(|e| format!("monitor cont: {e}"))?;

        let deadline = t0 + Duration::from_secs(150);
        let mut timed_out = false;
        let mut died = false;
        let mut raw = Vec::new();
        let mut read_pos = self.round_offset;
        loop {
            let (chunk, next_pos, shrank) = self.read_console_from(read_pos);
            if shrank {
                raw.clear();
                self.round_offset = 0;
                read_pos = next_pos;
            }
            if !chunk.is_empty() {
                raw.extend_from_slice(&chunk);
                read_pos = next_pos;
            }
            if shrank || !chunk.is_empty() {
                let text = String::from_utf8_lossy(&raw);
                if text.contains("[FDONE]") {
                    // The kernel prints the coverage marker *after* `[FDONE]`,
                    // on its way out. A coverage run has to wait for it, or
                    // the blob is never announced and never read back.
                    if !self.expect_coverage || text.contains("#### Coverage:") {
                        break;
                    }
                }
            }
            // A guest that died mid-round -- a kernel panic -- will never
            // reach `[FDONE]`. Waiting out the 150s timeout would report
            // the crash as a hang, which is a different bug class and a
            // different finding, so the death is noticed at once.
            if !self.is_alive() {
                died = true;
                break;
            }
            // Ctrl+C: exit the poll loop promptly instead of waiting out the
            // 150s round timeout.
            if crate::stop::requested() {
                timed_out = true;
                break;
            }
            if Instant::now() >= deadline {
                timed_out = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let dur = t0.elapsed().as_secs_f64();
        let (tail, _, shrank) = self.read_console_from(read_pos);
        if shrank {
            raw = tail;
        } else if !tail.is_empty() {
            raw.extend_from_slice(&tail);
        }
        let text = String::from_utf8_lossy(&raw).into_owned();
        // The post-program filesystem, before the next round rewinds it.
        // A round that crashed the guest has no post state worth reading,
        // and the export of a broken disk is no better.
        //
        // The export is published only when it succeeded. A round that timed
        // out, or whose guest died, or whose `qemu-img convert` failed, has
        // no post-state evidence, and the path must not reach the oracle:
        // the file on disk is either an earlier round's bytes or nothing at
        // all, and either way it is not "the state after this program".
        self.post_image_fresh = false;
        if !timed_out && !died && !text.trim().is_empty() {
            self.post_image_fresh = self.export_post_image().is_ok();
        }

        Ok(SnapRun {
            dead: died || text.trim().is_empty(),
            console: text,
            timed_out,
            dur,
        })
    }

    /// Is the guest still alive?
    ///
    /// A guest that panicked, or that QEMU lost, leaves a process that has
    /// already exited. `try_wait` reaps it without blocking, so this is
    /// cheap enough to ask before every round.
    ///
    /// The answer matters because a dead guest cannot be restored *in
    /// place*: an in-place `loadvm` after the guest died leaves a QEMU that
    /// answers the monitor but has no machine to restore into. Recovery
    /// means launching a *new* QEMU with `-loadvm`, which is what
    /// `restart` does.
    pub fn is_alive(&mut self) -> bool {
        let Some(child) = self.child.as_mut() else {
            return false;
        };
        match child.try_wait() {
            Ok(Some(status)) => {
                eprintln!(
                    "[afl] guest died: qemu exited with {}",
                    status.code().unwrap_or(-1)
                );
                self.child = None;
                self.ready = false;
                false
            }
            Ok(None) => true,
            Err(e) => {
                eprintln!("[afl] cannot check the guest: {e}");
                false
            }
        }
    }

    /// The command line the replacement guest is launched with.
    ///
    /// It is the original command line with `-loadvm <tag>` appended.
    ///
    /// `-no-shutdown` stays. The restored guest runs the same init script
    /// as the original, and that script ends with `poweroff -f`; without
    /// the flag QEMU would exit when the guest powers off, and the guest
    /// would look dead at the end of every round. The flag is also what
    /// lets the monitor stop the guest before it gets there.
    ///
    /// `-loadvm` is the whole point: the snapshot lives inside the qcow2
    /// image, and a QEMU started with `-loadvm` comes up at the snapshot
    /// point with the filesystem rewound. Without it the replacement would
    /// boot from the ISO -- a cold boot that also throws the snapshot away.
    pub fn restart_args(&self) -> Vec<String> {
        let mut args: Vec<String> = self.qemu_args.clone();
        args.push("-loadvm".to_string());
        args.push(self.snap_tag.clone());
        args
    }
    /// Bring the guest back after it died.
    ///
    /// The snapshot lives inside the qcow2 image, so a fresh QEMU started
    /// with `-loadvm <tag>` comes up at the snapshot point with the
    /// filesystem rewound. The guest does not have to boot from the ISO
    /// again, which is the whole point: a cold boot is ~7s under TCG and
    /// ~1.2s under KVM, while the restore is ~0.25s.
    ///
    /// The overlay is *not* rebuilt: it still holds the snapshot, and
    /// rebuilding it would throw the snapshot away.
    pub fn restart(&mut self) -> Result<(), String> {
        // The old QEMU is gone (or wedged); make sure its sockets do not
        // block the new one from binding them.
        if let Some(child) = self.child.as_mut() {
            let _ = child.kill();
            let _ = child.wait();
        }
        self.child = None;
        self.ready = false;
        let _ = std::fs::remove_file(&self.qmp_sock);
        let _ = std::fs::remove_file(&self.mon_sock);

        // `-loadvm` restores the machine; the snapshot point is before the
        // init script's mount, so the guest is at the same place a fresh
        // boot would be at when the snapshot was taken.
        let args = self.restart_args();

        let qerr = self.console.with_file_name(format!(
            "{}.qemu_stderr.log",
            self.console
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| "snapshot".to_string())
        ));
        let qerr_file = std::fs::File::create(&qerr).ok();
        let child = Command::new("qemu-system-x86_64")
            .args(&args)
            .stdout(Stdio::null())
            .stderr(match qerr_file {
                Some(f) => Stdio::from(f),
                None => Stdio::null(),
            })
            .spawn()
            .map_err(|e| format!("respawn qemu: {e}"))?;
        self.child = Some(child);

        // The restored guest is at the snapshot point, but it does not
        // reprint the marker: the marker was printed by the *original*
        // boot and the console file still holds it. So readiness is the
        // QMP socket answering, not the console.
        let deadline = Instant::now() + Duration::from_secs(120);
        loop {
            if Monitor::connect(&self.qmp_sock).is_ok() {
                break;
            }
            if Instant::now() >= deadline {
                return Err("the restarted guest did not come up".to_string());
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        self.round_offset = self.console_size();
        self.ready = true;
        Ok(())
    }

    /// The console text of the round that just ran.
    pub fn round_console(&self) -> String {
        String::from_utf8_lossy(&self.round_bytes()).to_string()
    }

    /// Stop the guest and QEMU.
    pub fn shutdown(&mut self) {
        if let Some(child) = self.child.as_mut() {
            let _ = child.kill();
            let _ = child.wait();
        }
        self.child = None;
        self.ready = false;
    }
}

/// Write the program into the guest's workload disk.
///
/// The disk is read-only to the guest, so the host owns its bytes.
///
/// The write is always the disk's full size. Two things follow from that.
///
/// The disk's size never changes, and it has not to: QEMU opened the disk
/// once, and a read-only raw disk's size is the file's size at that
/// moment. A program that was longer than the file would simply not be
/// fully visible to the guest.
///
/// And a program that is shorter than the previous one cannot leave the
/// previous one's bytes behind, because the tail is zeroed rather than
/// kept. The guest reads the workload until the end of the device, so a
/// leftover tail would be part of the program it runs.
///
/// The write is synced too. The disk is opened by QEMU with
/// `cache.direct=on`, which is O_DIRECT: QEMU's reads bypass the page
/// cache, so a buffered write that was never flushed leaves QEMU reading
/// the *previous* contents.
fn write_workload(path: &Path, workload: &[u8]) -> Result<(), String> {
    let mut data = workload.to_vec();
    if data.len() > WORKLOAD_DISK_BYTES {
        return Err(format!(
            "program is {} bytes, the workload disk holds {}",
            data.len(),
            WORKLOAD_DISK_BYTES
        ));
    }
    data.resize(WORKLOAD_DISK_BYTES, 0);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)
        .map_err(|e| format!("open workload: {e}"))?;
    use std::io::Write;
    f.write_all(&data)
        .map_err(|e| format!("write workload: {e}"))?;
    f.sync_all()
        .map_err(|e| format!("sync workload: {e}"))?;
    Ok(())
}

impl Drop for SnapshotExec {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The round's console must be this round's bytes only.
    ///
    /// The oracle's parsers take the *first* occurrence of their markers,
    /// so a round that handed back the accumulated console would give the
    /// oracle round one for ever -- and the fuzzer would judge every
    /// program against the first one's result.
    #[test]
    fn a_round_sees_only_its_own_console() {
        let dir = std::env::temp_dir()
            .join(format!("asterfuzz-snap-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let console = dir.join("console");
        let mut e = SnapshotExec::new(
            &dir.join("seed.img"),
            &dir.join("workload"),
            &console,
            &dir.join("qmp.sock"),
            &dir.join("mon.sock"),
            &dir.join("fs.qcow2"),
        );

        // Round 1 wrote some output.
        std::fs::write(
            &console,
            b"[X0] up\n[X1] MOUNT_OK\n[SX 0] mkdirat r=0 e=0\n",
        )
        .unwrap();
        // The executor starts the round's window at the file's end, which
        // is what `start` does after the snapshot.
        e.round_offset = std::fs::metadata(&console).unwrap().len();
        assert!(e.round_console().is_empty());

        // Round 2 wrote more.
        std::fs::write(
            &console,
            b"[X0] up\n[X1] MOUNT_OK\n[SX 0] mkdirat r=0 e=0\n\
             [X1] MOUNT_OK\n[SX 0] openat r=-2 e=2\n",
        )
        .unwrap();
        let text = e.round_console();
        assert!(
            text.contains("openat"),
            "the round must see the bytes that arrived after it started"
        );
        assert!(
            !text.contains("mkdirat"),
            "the round must not see the previous round's output: {text}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Incremental console reading seeks past previous rounds and resets if
    /// the console file shrinks (e.g. after a QEMU restart).
    #[test]
    fn incremental_console_read_seeks_and_handles_truncation() {
        let dir = std::env::temp_dir()
            .join(format!("asterfuzz-snap-inc-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let console = dir.join("console");
        let mut e = SnapshotExec::new(
            &dir.join("seed.img"),
            &dir.join("workload"),
            &console,
            &dir.join("qmp.sock"),
            &dir.join("mon.sock"),
            &dir.join("fs.qcow2"),
        );

        let prefix = vec![b'A'; 64 * 1024];
        std::fs::write(&console, &prefix).unwrap();
        e.round_offset = prefix.len() as u64;

        let (chunk, pos, shrank) = e.read_console_from(e.round_offset);
        assert!(chunk.is_empty());
        assert_eq!(pos, e.round_offset);
        assert!(!shrank);

        // Append two chunks and verify each read returns only the newly arrived bytes.
        {
            let mut f = std::fs::OpenOptions::new().append(true).open(&console).unwrap();
            f.write_all(b"[X1] MOUNT_OK\n").unwrap();
        }
        let (c1, pos1, shrank1) = e.read_console_from(pos);
        assert_eq!(c1, b"[X1] MOUNT_OK\n");
        assert!(!shrank1);

        {
            let mut f = std::fs::OpenOptions::new().append(true).open(&console).unwrap();
            f.write_all(b"[FDONE]\n").unwrap();
        }
        let (c2, pos2, shrank2) = e.read_console_from(pos1);
        assert_eq!(c2, b"[FDONE]\n");
        assert!(pos2 > pos1);
        assert!(!shrank2);

        // Truncate/restart console: must detect shrink and read from byte 0.
        std::fs::write(&console, b"fresh boot\n").unwrap();
        let (c3, pos3, shrank3) = e.read_console_from(pos2);
        assert!(shrank3);
        assert_eq!(c3, b"fresh boot\n");
        assert_eq!(pos3, 11);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The workload the guest reads has to be a whole number of sectors.
    ///
    /// The guest's init script reads it with
    /// `dd if=/dev/vdb of=/tmp/prog.bin bs=512 count=128`, so a program
    /// that is not a multiple of 512 bytes long would be truncated or
    /// refused -- and the round would silently run the wrong program.
    #[test]
    fn the_workload_disk_keeps_its_size() {
        let dir = std::env::temp_dir()
            .join(format!("asterfuzz-snap-size-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let workload = dir.join("workload");

        // A short program and a long one: the disk is the same size for
        // both, because QEMU opened it once and a read-only raw disk's
        // size is the file's size at that moment.
        write_workload(&workload, b"AFS1").unwrap();
        let short = std::fs::metadata(&workload).unwrap().len();
        write_workload(&workload, &[1u8; 5000]).unwrap();
        let long = std::fs::metadata(&workload).unwrap().len();

        assert_eq!(short, WORKLOAD_DISK_BYTES as u64);
        assert_eq!(long, short);

        // A program that does not fit is refused rather than truncated:
        // the guest would run a program that is not the one the fuzzer
        // wrote, and the oracle would judge the wrong thing.
        assert!(write_workload(&workload, &vec![0u8; WORKLOAD_DISK_BYTES + 1]).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A shorter program must not leave the previous one's bytes behind.
    ///
    /// The guest reads the workload until the end of the device, so if the
    /// tail were not zeroed, a short program would be followed by the
    /// tail of the previous, longer one -- and the guest would run a
    /// program that is neither of them.
    #[test]
    fn a_shorter_program_replaces_the_longer_one() {
        let dir = std::env::temp_dir()
            .join(format!("asterfuzz-snap-trunc-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let workload = dir.join("workload");

        write_workload(&workload, &[7u8; 9000]).unwrap();
        write_workload(&workload, &[9u8; 100]).unwrap();
        let bytes = std::fs::read(&workload).unwrap();

        assert_eq!(bytes.len(), WORKLOAD_DISK_BYTES);
        // The tail of the long program is gone: the bytes past the new
        // program are zeros, not the old program's 7s.
        assert!(
            !bytes[100..].contains(&7u8),
            "the previous program's bytes survived the replacement"
        );
        assert!(bytes[..100].iter().all(|b| *b == 9u8));

        let _ = std::fs::remove_dir_all(&dir);
    }


    /// A guest that died must be noticed.
    ///
    /// This is the detection half of crash recovery. The recovery half --
    /// relaunching QEMU with `-loadvm` -- needs a real snapshot, so it is
    /// measured on the KVM host; but the detection has to be right or the
    /// recovery never runs, and that is checkable here.
    ///
    /// The test is not vacuous: it asks about a guest that is *alive* and
    /// about one that has exited, and the two answers have to differ.
    #[test]
    fn a_dead_guest_is_noticed() {
        let dir = std::env::temp_dir()
            .join(format!("asterfuzz-snap-dead-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let mut snap = SnapshotExec::new(
            &dir.join("base.img"),
            &dir.join("workload"),
            &dir.join("console"),
            &dir.join("qmp.sock"),
            &dir.join("mon.sock"),
            &dir.join("fs.qcow2"),
        );

        // A guest that has not been started is not alive.
        assert!(!snap.is_alive(), "a guest with no process is not alive");

        // A guest that is running is alive.
        let child = Command::new("sleep")
            .arg("30")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        snap.child = Some(child);
        assert!(snap.is_alive(), "a running guest must be reported alive");

        // A guest that has exited is not alive.
        let mut child = snap.child.take().unwrap();
        let _ = child.kill();
        let _ = child.wait();
        snap.child = Some(child);
        assert!(
            !snap.is_alive(),
            "an exited guest must not be reported alive"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The recovery command line has to carry `-loadvm`.
    ///
    /// A guest that died cannot be restored in place: there is no QEMU
    /// left to restore into. The recovery is a *new* QEMU launched with
    /// `-loadvm`, and if that flag were missing the new QEMU would boot
    /// from the ISO instead -- a cold boot that also throws away the
    /// snapshot, so the run would silently lose the fast path.
    #[test]
    fn the_restart_command_line_restores_the_snapshot() {
        let dir = std::env::temp_dir()
            .join(format!("asterfuzz-snap-loadvm-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let mut snap = SnapshotExec::new(
            &dir.join("base.img"),
            &dir.join("workload"),
            &dir.join("console"),
            &dir.join("qmp.sock"),
            &dir.join("mon.sock"),
            &dir.join("fs.qcow2"),
        );
        let tag = snap.snap_tag.clone();
        snap.qemu_args = vec![
            "-no-shutdown".to_string(),
            "-serial".to_string(),
            "file:console".to_string(),
        ];
        let args = snap.restart_args();
        assert!(
            args.windows(2).any(|w| w[0] == "-loadvm" && w[1] == tag),
            "the restart must restore the snapshot: {args:?}"
        );
        // The flag stays: the restored guest runs the same init script, and
        // that script ends with `poweroff -f`. Without `-no-shutdown` QEMU
        // would exit when the guest powers off and the guest would look
        // dead at the end of every round.
        assert!(
            args.iter().any(|a| a == "-no-shutdown"),
            "the restored guest needs -no-shutdown: {args:?}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}

