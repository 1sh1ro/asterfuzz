//! Bridge to the Python oracle.
//!
//! The Rust side owns exploration -- it decides what to run next, from the
//! coverage bitmap. The Python side owns judgement: the symbolic model, the
//! errno comparison and the finding dedup are all there, and duplicating them
//! in Rust would mean two implementations of the same specification drifting
//! apart. So every input that reaches new coverage is written out and handed to
//! `engine/oracle_bridge.py`, which returns the findings as JSON on stdout.

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use crate::input::SysInput;

#[derive(Clone, Debug, Default)]
pub struct Finding {
    pub kind: String,
    pub layer: String,
    pub dedup: String,
    pub detail: String,
    // What produced it.  The four fields above come from the Python bridge and
    // describe the divergence; these four say which bytes produced it, which
    // is the half that was missing.  A finding with no image behind it cannot
    // be re-checked, and two findings with the same signature on two different
    // images are not necessarily the same bug.
    pub fixture: String,   // which image was mounted
    pub image_id: String,  // short content hash of that image
    pub input: String,     // the .prog the guest ran
    pub dirty: bool,       // the image was a mutated fixture, not the seed
}

/// One oracle's status for one round: did it run, was it skipped, and why.
///
/// The engine used to receive findings only, so "no findings" was all it
/// could report -- and that reads the same whether the oracle looked and
/// found nothing or the oracle was gated off and never looked at all. The
/// Python driver prints a scoreboard that says which; the engine had no way
/// to, because the bridge dropped the field on the floor.
#[derive(Clone, Debug, Default)]
pub struct OracleStatus {
    pub name: String,
    pub layer: String,
    pub kind: String,
    pub gate: String,
    pub active: bool,
    pub applied: bool,
    pub findings: u64,
    /// How many calls an oracle that walks the trace by index lined up this
    /// round (`None` for oracles that do not). `applied` is the gate;
    /// `compared` is the work -- an L2 whose reference trace is empty passes
    /// the gate and compares nothing, which used to read as "applied, clean".
    pub compared: Option<u64>,
}

/// FNV-1a over the image bytes.  Not a cryptographic hash and does not need to
/// be: it only has to tell two fixtures apart in a findings file.
fn image_id(path: &std::path::Path) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    if let Ok(bytes) = std::fs::read(path) {
        for b in bytes {
            h ^= b as u64;
            h = h.wrapping_mul(0x100_0000_01b3);
        }
    }
    format!("{h:016x}")
}

pub struct Oracle {
    script: PathBuf,
    workdir: PathBuf,
    /// The filesystem under test (`-fs`). Forwarded to the bridge, which
    /// picks the image parser and the strict-image gate by it: ext2 gets the
    /// symbolic model, exFAT the L1-plus-byte-facts surface, ramfs runs
    /// without any image to be strict about.
    fs: String,
    /// The guest's post-round disk image (the file QEMU wrote back to),
    /// passed to the bridge as the L4 leak check's post side. The fixture
    /// argument is the pre side. `None` until main.rs resolves the executor
    /// config, so a call made before that skips L4 rather than guessing a
    /// path.
    post_image: Option<PathBuf>,
    /// Optional path to LKL trace JSON for the current round.
    lkl_trace: Option<PathBuf>,
    /// Path to the exFAT tree JSON for the image this round ran against.
    ///
    /// The engine owns the exFAT reader (`exfat.rs`), and the Python model
    /// needs the tree the guest mounted to replay against. Rather than keep
    /// a second exFAT parser on the Python side -- two readers that could
    /// disagree about where a field lives -- the engine dumps what it read
    /// and the bridge builds its Tree from that.
    fs_tree: Option<PathBuf>,
    /// The last round's per-oracle gate status, as the bridge reported it.
    /// Empty until the first round completes.
    pub last_status: Vec<OracleStatus>,
    /// The per-oracle tally over the whole run: how many rounds each oracle
    /// was offered, how many findings it produced, whether it is active,
    /// whether its gate ever opened, and what the gate is.
    ///
    /// The tally lives here rather than in main.rs because the engine has
    /// three phases that all consult the oracle -- the baseline boot, the
    /// seed pass and the mutation loop -- and only the last one was
    /// counted. A campaign whose entire budget went to the seed pass
    /// reported no oracle status at all.
    pub status_tally: std::collections::BTreeMap<String, OracleTally>,
    /// Whether `python3` has already been verified as 3.10+ for this instance.
    /// Whether to keep a persistent `oracle_bridge.py --daemon` child across rounds.
    use_daemon: bool,
    /// Lazily spawned persistent bridge process when `use_daemon` is enabled.
    daemon: Option<OracleDaemon>,
    /// Cached FNV-1a short IDs for fixture images keyed by (path, mtime, nsec, len).
    image_id_cache: std::collections::HashMap<(PathBuf, i64, i64, u64), String>,
    python_checked: bool,
}

/// The run-long tally for one oracle.
#[derive(Clone, Debug)]
pub struct OracleTally {
    pub layer: String,
    pub kind: String,
    pub gate: String,
    pub active: bool,
    pub applied: bool,
    pub rounds: u64,
    pub findings: u64,
    /// Sum of `compared` over the applied rounds, for the oracles that report it.
    pub compared: u64,
}

/// Persistent `oracle_bridge.py --daemon` worker avoiding per-round Python
/// startup, imports, and base ext2 image re-parsing.
struct OracleDaemon {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl Drop for OracleDaemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl OracleDaemon {
    fn spawn(python: &str, script: &Path) -> Result<Self, String> {
        let mut child = Command::new(python)
            .arg(script)
            .arg("--daemon")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("spawn oracle daemon: {e}"))?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| "oracle daemon stdin unavailable".to_string())?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| "oracle daemon stdout unavailable".to_string())?;
        Ok(OracleDaemon {
            child,
            stdin,
            stdout: BufReader::new(stdout),
        })
    }

    fn query(&mut self, req_json_line: &str) -> Result<String, String> {
        self.stdin
            .write_all(req_json_line.as_bytes())
            .and_then(|_| self.stdin.write_all(b"\n"))
            .and_then(|_| self.stdin.flush())
            .map_err(|e| format!("write oracle daemon: {e}"))?;
        let mut line = String::new();
        let n = self
            .stdout
            .read_line(&mut line)
            .map_err(|e| format!("read oracle daemon: {e}"))?;
        if n == 0 {
            return Err("oracle daemon closed stdout".into());
        }
        Ok(line)
    }
}


/// Must match `BRIDGE_SCHEMA` in `engine/oracle_bridge.py`.
const BRIDGE_SCHEMA: u32 = 1;

/// Read `"version": N` from the bridge envelope without pulling in a JSON
/// crate. Missing or non-numeric means an old/foreign bridge.
fn bridge_version(out: &str) -> Option<u32> {
    let i = out.find("\"version\"")?;
    let rest = &out[i + "\"version\"".len()..];
    let colon = rest.find(':')?;
    let mut n: u32 = 0;
    let mut seen = false;
    for c in rest[colon + 1..].chars() {
        if c.is_ascii_digit() {
            n = n.checked_mul(10)?.checked_add(c.to_digit(10)?)?;
            seen = true;
        } else if seen {
            break;
        } else if !c.is_whitespace() {
            return None;
        }
    }
    if seen { Some(n) } else { None }
}

/// Minimal JSON string-array reader. The bridge's output is an envelope
/// `{"version": 1, "findings": [...]}`; each finding has four known string
/// fields, so pulling it apart by hand avoids adding serde_json for the sake
/// of forty lines.
/// Parse the `findings` array inside the bridge's versioned envelope.
///
/// Hand-rolled rather than pulled from `serde_json`: this crate deliberately
/// carries no JSON dependency, and the shape is fixed by `engine/oracle_bridge.py` --
/// `{"version": 1, "findings": [...]}`, flat objects with string values only.
///
/// Two things this has to get right, both of which a first cut got wrong:
/// the object ends at `}`, and every field must be *assigned* when its closing
/// quote arrives. Keying object termination off "dedup was the last field"
/// looked attractive because the field order is stable, but `dedup` is written
/// third of four -- `detail` follows it -- so that both dropped `detail` and
/// cut the object short. Termination is now structural.
fn parse_findings(out: &str) -> Vec<Finding> {
    // Only the `findings` array is read. The envelope also carries an
    // `oracles` array whose rows have `kind` and `layer` too, and the old
    // scanner walked the whole output -- so every oracle row came back as
    // a finding, and the run reported twelve "findings" that were really
    // the gate status of twelve oracles.
    let start = match out.find("\"findings\"") {
        Some(i) => i,
        None => return Vec::new(),
    };
    let rest = &out[start..];
    let open = match rest.find('[') {
        Some(i) => i,
        None => return Vec::new(),
    };
    let mut fs = Vec::new();
    let mut cur: Option<Finding> = None;
    let mut key: Option<String> = None;
    let mut chars = rest[open..].chars().peekable();
    let mut buf = String::new();
    let mut in_str = false;
    let mut escaped = false;
    let mut depth = 0usize;
    while let Some(c) = chars.next() {
        if in_str {
            if escaped {
                // Only \" and \\ reach the output; the detail text carries no
                // other escapes, and passing them through verbatim would put
                // the backslash into the finding.
                if c != '"' && c != '\\' {
                    buf.push('\\');
                }
                buf.push(c);
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_str = false;
                if let (Some(k), Some(f)) = (key.take(), cur.as_mut()) {
                    match k.as_str() {
                        "kind" => f.kind = std::mem::take(&mut buf),
                        "layer" => f.layer = std::mem::take(&mut buf),
                        "dedup" => f.dedup = std::mem::take(&mut buf),
                        "detail" => f.detail = std::mem::take(&mut buf),
                        _ => {}
                    }
                }
            } else {
                buf.push(c);
            }
            continue;
        }
        match c {
            '"' => {
                in_str = true;
                buf.clear();
            }
            ':' => {
                key = if buf.is_empty() { None } else { Some(std::mem::take(&mut buf)) };
                buf.clear();
            }
            '{' => {
                if cur.is_none() {
                    cur = Some(Finding::default());
                }
                buf.clear();
            }
            '[' => {
                // The opening bracket of the `findings` array. A second
                // one means the array has ended and the scan has run into
                // the `oracles` array, whose rows also carry `kind` and
                // `layer` -- so the scan stops there.
                depth += 1;
                buf.clear();
            }
            ']' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    break;
                }
                buf.clear();
            }
            '}' => {
                // Structural end of the current object. An object with no
                // kind and no dedup is not a finding.
                if let Some(f) = cur.take() {
                    if !f.kind.is_empty() || !f.dedup.is_empty() {
                        fs.push(f);
                    }
                }
                buf.clear();
            }
            ',' => {
                buf.clear();
            }
            _ => buf.push(c),
        }
    }
    // A trailing object with no closing brace (truncated bridge output) still
    // carries real information; keeping it beats discarding the round.
    if let Some(f) = cur.take() {
        if !f.kind.is_empty() || !f.dedup.is_empty() {
            fs.push(f);
        }
    }
    fs
}

/// Parse the `oracles` array of the bridge envelope.
///
/// The same hand-rolled JSON approach as `parse_findings`, for the same
/// reason: the crate carries no JSON dependency and the shape is fixed by
/// the bridge. The values here are strings, booleans and integers, and a
/// field the reader does not know about is ignored rather than fatal.
fn parse_oracle_status(out: &str) -> Vec<OracleStatus> {
    let mut stats = Vec::new();
    // Only the `oracles` array is read, so the findings array is skipped
    // over rather than parsed: it is already read by `parse_findings`.
    let start = match out.find("\"oracles\"") {
        Some(i) => i,
        None => return stats,
    };
    let rest = &out[start..];
    let open = match rest.find('[') {
        Some(i) => i,
        None => return stats,
    };
    let body = &rest[open..];

    let mut cur: Option<OracleStatus> = None;
    let mut key: Option<String> = None;
    let mut chars = body.chars().peekable();
    let mut buf = String::new();
    let mut in_str = false;
    let mut escaped = false;
    let mut depth = 0usize;
    while let Some(c) = chars.next() {
        if in_str {
            if escaped {
                if c != '"' && c != '\\' {
                    buf.push('\\');
                }
                buf.push(c);
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_str = false;
                if let (Some(k), Some(s)) = (key.take(), cur.as_mut()) {
                    match k.as_str() {
                        "name" => s.name = std::mem::take(&mut buf),
                        "layer" => s.layer = std::mem::take(&mut buf),
                        "kind" => s.kind = std::mem::take(&mut buf),
                        "gate" => s.gate = std::mem::take(&mut buf),
                        _ => {}
                    }
                }
            } else {
                buf.push(c);
            }
            continue;
        }
        match c {
            '"' => {
                in_str = true;
                buf.clear();
            }
            ':' => {
                key = if buf.is_empty() { None } else { Some(std::mem::take(&mut buf)) };
                buf.clear();
            }
            '{' => {
                if depth == 0 {
                    cur = Some(OracleStatus::default());
                }
                depth += 1;
                buf.clear();
            }
            '}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    if let Some(s) = cur.take() {
                        if !s.name.is_empty() {
                            stats.push(s);
                        }
                    }
                }
                buf.clear();
            }
            ',' | '[' | ']' => {
                buf.clear();
            }
            _ => {
                // A bare value: a boolean or a number. The key says which.
                if let Some(k) = key.as_deref() {
                    if let Some(s) = cur.as_mut() {
                        match k {
                            "active" => {
                                if c == 't' {
                                    s.active = true;
                                }
                            }
                            "applied" => {
                                if c == 't' {
                                    s.applied = true;
                                }
                            }
                            "findings" | "compared" => {
                                if c.is_ascii_digit() {
                                    let mut n: u64 = 0;
                                    n = n * 10 + c.to_digit(10).unwrap() as u64;
                                    while let Some(d) = chars.peek() {
                                        if d.is_ascii_digit() {
                                            n = n * 10 + d.to_digit(10).unwrap() as u64;
                                            chars.next();
                                        } else {
                                            break;
                                        }
                                    }
                                    if k == "findings" {
                                        s.findings = n;
                                    } else {
                                        s.compared = Some(n);
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
                buf.clear();
            }
        }
    }
    stats
}

impl Oracle {
    pub fn new(script: &str, workdir: &str) -> Self {
        let wd = PathBuf::from(workdir);

        let _ = std::fs::create_dir_all(&wd);
        // The bridge inherits the engine's cwd, so relative `-out` and
        // `-oracle` values resolve the same way for both processes. The old
        // fixed `/home/ubuntu` cwd made a relative fixture image resolve
        // somewhere else and made the engine unusable on any host without
        // that directory.
        let wd = std::fs::canonicalize(&wd).unwrap_or(wd);
        // Canonicalize the script against the engine's cwd: that is what a
        // relative `-oracle` on the command line means.
        let script = std::fs::canonicalize(script)
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| script.to_string());
        Oracle {
            script: PathBuf::from(script),
            workdir: wd,
            fs: "ext2".to_string(),
            post_image: None,
            lkl_trace: None,
            fs_tree: None,
            last_status: Vec::new(),
            status_tally: std::collections::BTreeMap::new(),
            python_checked: false,
            use_daemon: false,
            daemon: None,
            image_id_cache: std::collections::HashMap::new(),
        }
    }

    /// Name the filesystem under test. Called once from main.rs, next to the
    /// other per-run oracle configuration.
    pub fn with_fs(mut self, fs: &str) -> Self {
        self.fs = fs.to_string();
        self
    }

    /// Keep a persistent `oracle_bridge.py --daemon` process alive across
    /// rounds so Python imports and parsed base ext2 trees are reused.
    pub fn with_daemon(mut self, on: bool) -> Self {
        self.use_daemon = on;
        self
    }

    /// The image the guest syncs back to. Called once, after the executor
    /// config is resolved: the path doubles as the L4 post side for every
    /// later round, because the executor re-stages it from the fixture at
    /// the start of each boot and the oracle runs before the next staging.
    pub fn set_post_image(&mut self, p: Option<std::path::PathBuf>) {
        self.post_image = p;
    }

    /// Set the LKL replay JSON path produced in parallel with QEMU for this round.
    /// The exFAT tree JSON for this round's image. Called next to
    /// `set_post_image`, from the same place that knows which image ran.
    pub fn set_fs_tree(&mut self, p: Option<std::path::PathBuf>) {
        self.fs_tree = p;
    }

    pub fn set_lkl_trace(&mut self, p: Option<std::path::PathBuf>) {
        self.lkl_trace = p;
    }

    /// Verify that `python` is Python 3.10 or newer once per `Oracle` instance.
    ///
    /// The oracle uses `X | None` annotations and builtin generics, so a 3.9
    /// interpreter fails on import with a misleading `TypeError`. Caching the
    /// result avoids spawning an extra Python interpreter on every round.
    fn ensure_python(&mut self, python: &str) -> Result<(), String> {
        if self.python_checked {
            return Ok(());
        }
        let mut version_check = Command::new(python);
        version_check
            .arg("-c")
            .arg("import sys; print('%d.%d' % sys.version_info[:2])")
            .stdin(Stdio::null());
        let ver = crate::stop::wait_output(&mut version_check, crate::stop::HELPER_TIMEOUT);
        match ver {
            Ok(v) if v.status.success() => {
                let text = String::from_utf8_lossy(&v.stdout);
                let mut parts = text.trim().split('.');
                let major: u32 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
                let minor: u32 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
                if major < 3 || (major == 3 && minor < 10) {
                    return Err(format!(
                        "{python} is {}.{}, but the oracle needs 3.10 or newer \
                         (it uses X | None annotations). Select a newer python3 on PATH.",
                        major, minor
                    ));
                }
                self.python_checked = true;
                Ok(())
            }
            Ok(v) => Err(format!(
                "{python} --version failed: {}",
                String::from_utf8_lossy(&v.stderr).lines().next().unwrap_or("")
            )),
            Err(e) => Err(format!("spawn {python}: {e}")),
        }
    }

    /// Run the bridge over one program + console.
    ///
    /// `timed_out` and `dur` are not optional extras. A boot that had to be
    /// killed never reached `umount`/`sync`, so its serial log stops mid-op-list
    /// and its remount dump describes a filesystem that was never unmounted.
    /// Handing that to the oracle without the hang flag makes every path look
    /// missing -- a flood of phantom integrity findings for what is really one
    /// L1 hang. The `dur`/`timeout_s` pair is the backstop for when the exit
    /// code alone would miss it.
    pub fn check(
        &mut self,
        input: &SysInput,
        console: &str,
        tag: &str,
        timed_out: bool,
        dur: f64,
        image: Option<&std::path::Path>,
        dirty: bool,
    ) -> Result<Vec<Finding>, String> {
        let stem = format!("{tag}");
        let prog_path = self.workdir.join(format!("{stem}.prog"));
        let con_path = self.workdir.join(format!("{stem}.console"));
        if let Err(e) = std::fs::write(&prog_path, input.prog.serialize()) {
            return Err(format!("write {}: {e}", prog_path.display()));
        }
        let mut cf = std::fs::File::create(&con_path)
            .map_err(|e| format!("create {}: {e}", con_path.display()))?;
        let _ = cf.write_all(console.as_bytes());
        drop(cf);

        let python = "python3";
        self.ensure_python(python)?;

        if self.use_daemon {
            let req = serde_json::json!({
                "prog": prog_path.display().to_string(),
                "console": con_path.display().to_string(),
                "timed_out": timed_out,
                "dur": (dur * 1000.0).round() / 1000.0,
                "image": image.map(|p| p.display().to_string()),
                "dirty": dirty,
                "post_image": self.post_image.as_ref().map(|p| p.display().to_string()),
                "lkl_trace": self.lkl_trace.as_ref().map(|p| p.display().to_string()),
                "fs": self.fs,
                "fs_tree": self.fs_tree.as_ref().map(|p| p.display().to_string()),
            });
            let req_line = req.to_string();
            let mut last_err = String::new();
            for _attempt in 0..2 {
                if self.daemon.is_none() {
                    match OracleDaemon::spawn(python, &self.script) {
                        Ok(d) => self.daemon = Some(d),
                        Err(e) => {
                            last_err = e;
                            break;
                        }
                    }
                }
                let res = self.daemon.as_mut().unwrap().query(&req_line);
                match res {
                    Ok(text) => {
                        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) {
                            if let Some(err) = v.get("error").and_then(|e| e.as_str()) {
                                return Err(format!("oracle daemon error: {err}"));
                            }
                        }
                        return self.apply_envelope(&text, &stem, image, dirty);
                    }
                    Err(e) => {
                        last_err = e;
                        self.daemon = None;
                    }
                }
            }
            return Err(last_err);
        }

        let mut bridge = Command::new(python);
        bridge
            .arg(&self.script)
            .arg(&prog_path)
            .arg(&con_path)
            .arg(if timed_out { "1" } else { "0" })
            .arg(format!("{dur:.3}"))
            .arg(image.map(|p| p.display().to_string()).unwrap_or_default())
            .arg(if dirty { "1" } else { "0" })
            .arg(self
                .post_image
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_default())
            .arg(self
                .lkl_trace
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_default())
            .arg(&self.fs)
            .arg(self
                .fs_tree
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_default())
            .stdin(Stdio::null());
        let out = crate::stop::wait_output(&mut bridge, crate::stop::HELPER_TIMEOUT);
        match out {
            Ok(o) if o.status.success() => {
                let text = String::from_utf8_lossy(&o.stdout);
                self.apply_envelope(&text, &stem, image, dirty)
            }
            Ok(o) => {
                let err = String::from_utf8_lossy(&o.stderr);
                let mut lines: Vec<&str> = err.lines().collect();
                if lines.len() > 4 {
                    lines = lines.split_off(lines.len() - 4);
                }
                Err(format!("oracle failed rc={}: {}", o.status, lines.join(" | ")))
            }
            Err(e) => Err(format!("oracle spawn failed: {e}")),
        }
    }

    fn cached_image_id(&mut self, path: &std::path::Path) -> String {
        use std::os::unix::fs::MetadataExt;
        if let Ok(meta) = std::fs::metadata(path) {
            let key = (path.to_path_buf(), meta.mtime(), meta.mtime_nsec(), meta.len());
            if let Some(hit) = self.image_id_cache.get(&key) {
                return hit.clone();
            }
            if self.image_id_cache.len() >= 64 {
                self.image_id_cache.clear();
            }
            let id = image_id(path);
            self.image_id_cache.insert(key, id.clone());
            return id;
        }
        image_id(path)
    }

    fn apply_envelope(
        &mut self,
        text: &str,
        stem: &str,
        image: Option<&std::path::Path>,
        dirty: bool,
    ) -> Result<Vec<Finding>, String> {
        match bridge_version(text) {
            Some(BRIDGE_SCHEMA) => {
                let mut found = parse_findings(text);
                if !found.is_empty() {
                    let fixture = image.map(|p| p.display().to_string()).unwrap_or_default();
                    let id = image.map(|p| self.cached_image_id(p)).unwrap_or_default();
                    for f in found.iter_mut() {
                        f.fixture = fixture.clone();
                        f.image_id = id.clone();
                        f.input = format!("{stem}.prog");
                        f.dirty = dirty;
                    }
                }
                self.last_status = parse_oracle_status(text);
                for s in &self.last_status {
                    let e = self.status_tally.entry(s.name.clone()).or_insert(
                        OracleTally {
                            layer: s.layer.clone(),
                            kind: s.kind.clone(),
                            gate: s.gate.clone(),
                            active: s.active,
                            applied: s.applied,
                            rounds: 0,
                            findings: 0,
                            compared: 0,
                        },
                    );
                    e.rounds += 1;
                    e.findings += s.findings;
                    e.compared += s.compared.unwrap_or(0);
                    e.active = e.active && s.active;
                    e.applied = e.applied || s.applied;
                }
                Ok(found)
            }
            Some(v) => Err(format!(
                "oracle bridge schema {v}, engine expects {BRIDGE_SCHEMA}"
            )),
            None => Err("oracle bridge output has no schema version".to_string()),
        }
    }
}

/// Background LKL replay child spawned before QEMU starts so both kernels run in parallel.
pub struct LklJob {
    child: Option<Child>,
    trace_path: PathBuf,
}

impl Drop for LklJob {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl LklJob {
    /// Spawn `tools/lkl_replay.py` on a serialized program and image.
    pub fn spawn(
        python: &str,
        script: &Path,
        lkl_lib: &Path,
        image: &Path,
        input: &SysInput,
        workdir: &Path,
        tag: &str,
    ) -> Result<Self, String> {
        let prog_path = workdir.join(format!("{tag}.lkl.prog"));
        let trace_path = workdir.join(format!("{tag}.lkl.json"));
        let _ = std::fs::remove_file(&trace_path);
        std::fs::write(&prog_path, input.prog.serialize())
            .map_err(|e| format!("write {}: {e}", prog_path.display()))?;
        let child = Command::new(python)
            .arg(script)
            .arg("--lkl-lib")
            .arg(lkl_lib)
            .arg("--image")
            .arg(image)
            .arg("--prog")
            .arg(&prog_path)
            .arg("--out")
            .arg(&trace_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("spawn lkl_replay: {e}"))?;
        Ok(LklJob {
            child: Some(child),
            trace_path,
        })
    }

    /// Wait for the LKL replay process and return the trace JSON path on success.
    pub fn finish(mut self) -> Result<PathBuf, String> {
        let mut child = self
            .child
            .take()
            .ok_or_else(|| "lkl_replay already finished".to_string())?;
        let Some(out) = crate::stop::wait_child(&mut child, crate::stop::HELPER_TIMEOUT) else {
            return Err("lkl_replay was interrupted or timed out".to_string());
        };
        if out.status.success() && self.trace_path.is_file() {
            Ok(self.trace_path.clone())
        } else {
            let err = String::from_utf8_lossy(&out.stderr);
            let msg = err.lines().last().unwrap_or("");
            Err(format!(
                "lkl_replay failed ({}): {msg}",
                out.status.code().unwrap_or(-1)
            ))
        }
    }
}

/// Print the per-oracle scoreboard for a run.
///
/// The Python driver prints one of these, and it is the only thing that
/// tells "the oracle looked and found nothing" apart from "the oracle was
/// gated off and never looked". The engine had no equivalent, so an engine
/// campaign could not say which of its oracles had actually run -- and a
/// campaign that reports no findings looks identical whether the oracles
/// were quiet or the gate never opened.
pub fn print_oracle_scoreboard(tally: &std::collections::BTreeMap<String, OracleTally>) {
    if tally.is_empty() {
        return;
    }
    let rounds = tally.values().map(|t| t.rounds).max().unwrap_or(0);
    println!("[afl] oracle status over {rounds} round(s):");
    for (name, t) in tally {
        let state = if !t.active {
            "INACTIVE"
        } else if t.applied {
            "applied"
        } else {
            "skipped"
        };
        // `compared` is printed only for the oracles that report it, and
        // only when some round did line up calls: an L2 with zero aligned
        // calls across the run says so, because "applied" alone would read
        // as a clean matrix.
        let compared = if t.compared > 0 {
            format!(" compared {}", t.compared)
        } else if name.starts_with("l2.") {
            String::from(" compared 0 (no aligned calls)")
        } else {
            String::new()
        };
        println!(
            "[afl]   {:<20} {:<3} {:<8} rounds {:<4} findings {:<4}{} gate: {}",
            name, t.layer, state, t.rounds, t.findings, compared, t.gate
        );
    }
}

/// Deduplicates findings across the whole run by their `dedup` key, so the
/// report counts distinct kernel behaviours rather than how many times the
/// fuzzer rediscovered the same one.
#[derive(Default)]
pub struct Dedup {
    seen: std::collections::HashMap<String, usize>,
}

impl Dedup {
    pub fn add(&mut self, f: &Finding) -> bool {
        let e = self.seen.entry(f.dedup.clone()).or_insert(0);
        *e += 1;
        *e == 1
    }
    pub fn distinct(&self) -> usize {
        self.seen.len()
    }
    pub fn counts(&self) -> &std::collections::HashMap<String, usize> {
        &self.seen
    }
}

/// The signatures already recorded as known kernel divergences.
///
/// `canary/known-divergences.json` is the repository's record of where
/// Asterinas answers differently from Linux: `chown:0:1` is a chown the
/// guest accepts where Linux says EPERM, `setxattr:95:2` is an xattr call
/// that judges the name before the path. Those are real divergences and
/// they are worth knowing about -- but they are not *new*, and a fuzzer
/// that reports them as fresh findings every run has nothing to say about
/// what changed since last time.
///
/// The signatures in that file are written the way the canary writes them:
/// `name:kernel_got:model_wants`. The engine's L2 dedup key is the other
/// way round, `name:model_wants:kernel_got` (see
/// `oracle/checks/l2_errno.py`). So an L2 baseline entry has to be
/// reversed before it can be compared with what the bridge produced.
#[derive(Default, Debug, Clone)]
pub struct Baseline {
    /// Engine-order signatures: `name:model_wants:kernel_got`.
    l2: std::collections::HashSet<String>,
    /// Canary-order signatures, for the shapes the engine does not produce
    /// itself (an L1 panic's `L1:panic:<file>:<kind>`).
    raw: std::collections::HashSet<String>,
    /// How many entries the file carried, for the report line.
    pub entries: usize,
}

impl Baseline {
    /// Reads `canary/known-divergences.json`.
    ///
    /// A missing file is not an error: an older deployment without one must
    /// still run, and reporting every known divergence as new is better
    /// than refusing to run at all. The count is reported so the run says
    /// out loud that it had no baseline.
    pub fn load(path: &Path) -> Baseline {
        let mut b = Baseline::default();
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(_) => return b,
        };
        let doc: serde_json::Value = match serde_json::from_str(&text) {
            Ok(v) => v,
            Err(_) => return b,
        };
        let entries = match doc.get("entries").and_then(|e| e.as_array()) {
            Some(e) => e,
            None => return b,
        };
        for e in entries {
            let sig = match e.get("sig").and_then(|s| s.as_str()) {
                Some(s) => s,
                None => continue,
            };
            b.entries += 1;
            b.raw.insert(sig.to_string());
            // `name:kernel_got:model_wants` -> `name:model_wants:kernel_got`.
            // The L1 panic signatures carry a colon inside the file name, so
            // only the two-number shapes are reversed.
            let parts: Vec<&str> = sig.split(':').collect();
            if parts.len() == 3
                && parts[1].parse::<i32>().is_ok()
                && parts[2].parse::<i32>().is_ok()
            {
                b.l2.insert(format!("{}:{}:{}", parts[0], parts[2], parts[1]));
            }
        }
        b
    }

    /// True when this finding's signature is already on record.
    pub fn is_known(&self, f: &Finding) -> bool {
        self.l2.contains(&f.dedup) || self.raw.contains(&f.dedup)
    }

    /// Records one signature as known.
    ///
    /// The signature is stored in both orders, so a finding matches it
    /// whichever way it was written -- the same thing `load` does for the
    /// file's entries.
    pub fn insert_known(&mut self, sig: &str) {
        self.raw.insert(sig.to_string());
        let parts: Vec<&str> = sig.split(':').collect();
        if parts.len() == 3
            && parts[1].parse::<i32>().is_ok()
            && parts[2].parse::<i32>().is_ok()
        {
            self.l2.insert(format!("{}:{}:{}", parts[0], parts[2], parts[1]));
        }
    }
}


pub fn write_json(path: &Path, findings: &[Finding]) -> std::io::Result<()> {
    let mut s = String::from("[");
    for (i, f) in findings.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        s.push_str(&format!(
            "{{\"kind\":\"{}\",\"layer\":\"{}\",\"dedup\":\"{}\",\"detail\":\"{}\",\
              \"fixture\":\"{}\",\"image_id\":\"{}\",\"input\":\"{}\",\"dirty\":{}}}",
            f.kind.replace('"', "'"),
            f.layer.replace('"', "'"),
            f.dedup.replace('"', "'"),
            f.detail.replace('"', "'"),
            f.fixture.replace('"', "'"),
            f.image_id.replace('"', "'"),
            f.input.replace('"', "'"),
            f.dirty
        ));
    }
    s.push(']');
    std::fs::write(path, s)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The field order the Python bridge actually emits. `dedup` is third of
    /// four, so anything keying object termination off it loses `detail`.
    #[test]
    fn parses_all_four_fields() {
        let out = r#"{"version": 1, "findings": [{"kind": "errno", "layer": "L2", "dedup": "openat:2:21", "detail": "want 21 got 13"}]}"#;
        let fs = parse_findings(out);
        assert_eq!(fs.len(), 1);
        assert_eq!(fs[0].kind, "errno");
        assert_eq!(fs[0].layer, "L2");
        assert_eq!(fs[0].dedup, "openat:2:21");
        assert_eq!(fs[0].detail, "want 21 got 13");
    }

    #[test]
    fn parses_multiple_and_empty() {
        let out = r#"{"version": 1, "findings": [{"kind":"a","layer":"L1","dedup":"d1","detail":"x"},{"kind":"b","layer":"L2","dedup":"d2","detail":"y"}]}"#;
        let fs = parse_findings(out);
        assert_eq!(fs.len(), 2);
        assert_eq!(fs[1].dedup, "d2");
        assert_eq!(fs[1].detail, "y");
        assert!(parse_findings(r#"{"version": 1, "findings": []}"#).is_empty());
    }

    /// The bridge reports each oracle's gate status, and the engine has to
    /// read it: without this the run could only say "no findings", which
    /// reads the same whether the oracle looked and found nothing or the
    /// oracle never ran at all.
    #[test]
    fn parses_the_oracle_gate_status() {
        let out = r#"{"version": 1, "findings": [], "oracles": [
            {"name": "l1.crash", "layer": "L1", "kind": "crash",
             "gate": "always", "active": true, "applied": true, "findings": 0},
            {"name": "l4.leak", "layer": "L4", "kind": "leak",
             "gate": "boot finished + strict image + both images",
             "active": true, "applied": false, "findings": 0},
            {"name": "l5.crash-consistency", "layer": "L5", "kind": "crash",
             "gate": "power cut + strict image + model",
             "active": false, "applied": false, "findings": 0}
        ]}"#;
        let st = parse_oracle_status(out);
        assert_eq!(st.len(), 3);
        assert_eq!(st[0].name, "l1.crash");
        assert_eq!(st[0].layer, "L1");
        assert_eq!(st[0].gate, "always");
        assert!(st[0].active);
        assert!(st[0].applied);

        // A gated oracle: registered, but its gate did not hold. This is
        // the case that must not be reported as "looked and found nothing".
        assert_eq!(st[1].name, "l4.leak");
        assert!(st[1].active);
        assert!(!st[1].applied);

        // An inactive oracle: registered, but no live driver can hold its
        // gate at all. Distinct from "gated off for this round".
        assert_eq!(st[2].name, "l5.crash-consistency");
        assert!(!st[2].active);
        assert!(!st[2].applied);
    }

    /// A bridge that reports no `oracles` array -- an old one, or one that
    /// failed partway -- must not be read as "every oracle was skipped".
    #[test]
    fn an_absent_oracle_array_yields_no_status() {
        assert!(parse_oracle_status(r#"{"version": 1, "findings": []}"#).is_empty());
    }

    /// A findings count is a number, not a boolean.
    #[test]
    fn parses_the_findings_count() {
        let out = r#"{"version": 1, "findings": [], "oracles": [
            {"name": "l1.crash", "layer": "L1", "kind": "crash",
             "gate": "always", "active": true, "applied": true, "findings": 7}
        ]}"#;
        let st = parse_oracle_status(out);
        assert_eq!(st.len(), 1);
        assert_eq!(st[0].findings, 7);
    }

    /// The oracle rows are not findings.
    ///
    /// Both arrays carry a `kind` and a `layer`. The scanner that reads the
    /// findings used to walk the whole envelope, so every oracle row came
    /// back as a finding and the run reported thirteen "findings" that were
    /// really the gate status of thirteen oracles.
    #[test]
    fn the_oracle_rows_are_not_findings() {
        let out = r#"{"version": 1, "findings": [], "oracles": [
            {"name": "l1.crash", "layer": "L1", "kind": "crash",
             "gate": "always", "active": true, "applied": true, "findings": 0}
        ]}"#;
        assert!(parse_findings(out).is_empty());
    }

    /// A real finding next to the oracle rows is still found.
    #[test]
    fn a_finding_beside_the_oracle_rows_is_found() {
        let out = r#"{"version": 1, "findings": [
            {"kind": "errno", "layer": "L2", "dedup": "openat:2:21", "detail": "x"}
        ], "oracles": [
            {"name": "l1.crash", "layer": "L1", "kind": "crash",
             "gate": "always", "active": true, "applied": true, "findings": 0}
        ]}"#;
        let fs = parse_findings(out);
        assert_eq!(fs.len(), 1);
        assert_eq!(fs[0].dedup, "openat:2:21");
    }


    /// A detail containing an escaped quote and braces must not end the object.
    #[test]
    fn handles_escapes_and_braces() {
        let out = r#"{"version": 1, "findings": [{"kind":"integrity","layer":"L3","dedup":"integrity:x","detail":"say \"hi\" {ok}"}]}"#;
        let fs = parse_findings(out);
        assert_eq!(fs.len(), 1);
        assert_eq!(fs[0].detail, "say \"hi\" {ok}");
    }

    #[test]
    fn reads_the_bridge_schema_version() {
        assert_eq!(bridge_version(r#"{"version": 1, "findings": []}"#), Some(1));
        assert_eq!(bridge_version(r#"{"findings": []}"#), None);
        assert_eq!(bridge_version(r#"{"version": "1"}"#), None);
    }

    /// The envelope opens an object too; it must not become a finding.
    #[test]
    fn empty_envelope_has_no_phantom_finding() {
        assert!(parse_findings(r#"{"version": 1, "findings": []}"#).is_empty());
    }

    /// The canary writes `name:kernel_got:model_wants`; the bridge writes
    /// `name:model_wants:kernel_got`. The baseline has to be reversed
    /// before it can be compared with what the engine sees, or every known
    /// divergence is reported as a new finding forever.
    #[test]
    fn baseline_reverses_the_l2_signature_order() {
        let dir = std::env::temp_dir().join(format!("afbase-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("known-divergences.json");
        std::fs::write(
            &path,
            r#"{"entries": [{"sig": "chown:0:1", "status": "open"},
                            {"sig": "setxattr:95:2", "status": "open"}]}"#,
        )
        .unwrap();
        let b = Baseline::load(&path);
        assert_eq!(b.entries, 2);
        assert!(b.is_known(&finding("chown", "chown:1:0")));
        assert!(b.is_known(&finding("setxattr", "setxattr:2:95")));
        assert!(!b.is_known(&finding("fchmodat", "fchmodat:1:0")));
        std::fs::remove_dir_all(&dir).ok();
    }

    /// An L1 panic signature carries a colon inside the file name, so it
    /// must be matched as written and not reversed.
    #[test]
    fn baseline_keeps_the_l1_panic_signature_verbatim() {
        let dir = std::env::temp_dir().join(format!("afbase1-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("known-divergences.json");
        std::fs::write(
            &path,
            r#"{"entries": [{"sig": "L1:panic:partition.rs:divide-by-zero"}]}"#,
        )
        .unwrap();
        let b = Baseline::load(&path);
        assert!(b.is_known(&finding("panic", "L1:panic:partition.rs:divide-by-zero")));
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A deployment without the file must still run. Reporting every known
    /// divergence as new is worse than not reporting the baseline at all.
    #[test]
    fn a_missing_baseline_is_not_an_error() {
        let b = Baseline::load(Path::new("/nonexistent/known-divergences.json"));
        assert_eq!(b.entries, 0);
        assert!(!b.is_known(&finding("chown", "chown:1:0")));
    }

    fn finding(kind: &str, dedup: &str) -> Finding {
        Finding {
            kind: kind.to_string(),
            layer: "L2".to_string(),
            dedup: dedup.to_string(),
            ..Default::default()
        }
    }

    #[test]
    fn ensure_python_checks_version_once_and_rejects_old_versions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("afpyver-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let count_file = dir.join("count");
        let fake_ok = dir.join("fake_py_ok.sh");
        std::fs::write(
            &fake_ok,
            format!("#!/bin/sh\necho x >> {}\necho 3.11\n", count_file.display()),
        )
        .unwrap();
        std::fs::set_permissions(&fake_ok, std::fs::Permissions::from_mode(0o755)).unwrap();

        let fake_old = dir.join("fake_py_old.sh");
        std::fs::write(&fake_old, "#!/bin/sh\necho 3.9\n").unwrap();
        std::fs::set_permissions(&fake_old, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mut oracle = Oracle::new("engine/oracle_bridge.py", &dir.to_string_lossy());
        let err = oracle
            .ensure_python(&fake_old.to_string_lossy())
            .unwrap_err();
        assert!(err.contains("3.10"), "unexpected error: {err}");
        assert!(!oracle.python_checked);

        oracle.ensure_python(&fake_ok.to_string_lossy()).unwrap();
        oracle.ensure_python(&fake_ok.to_string_lossy()).unwrap();
        let calls = std::fs::read_to_string(&count_file).unwrap();
        assert_eq!(calls.lines().count(), 1, "version check should only spawn once");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn daemon_mode_reuses_one_python_process_across_rounds() {
        let dir = std::env::temp_dir().join(format!("af-odaemon-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("fake_bridge.py");
        let boot_log = dir.join("boots");
        std::fs::write(
            &script,
            format!(
                concat!(
                    "import json, sys\n",
                    "open({:?}, 'a').write('boot\\n')\n",
                    "assert sys.argv[1] == '--daemon'\n",
                    "for line in sys.stdin:\n",
                    "    req = json.loads(line)\n",
                    "    print(json.dumps({{'version': 1, 'findings': [], 'oracles': [{{'name': 'l1.crash', 'layer': 'L1', 'kind': 'crash', 'gate': 'always', 'active': True, 'applied': True, 'findings': 0}}]}}), flush=True)\n",
                ),
                boot_log.display().to_string()
            ),
        )
        .unwrap();

        let mut oracle = Oracle::new(&script.to_string_lossy(), &dir.to_string_lossy())
            .with_daemon(true);
        let inp = SysInput::new(crate::prog::Prog {
            variables: Vec::new(),
            syscalls: Vec::new(),
            file_objects: Vec::new(),
        });
        for i in 0..3 {
            let found = oracle
                .check(&inp, "[FDONE]\n", &format!("r{i}"), false, 0.01, None, false)
                .unwrap();
            assert!(found.is_empty());
        }
        let boots = std::fs::read_to_string(&boot_log).unwrap();
        assert_eq!(boots.lines().count(), 1, "daemon should start only once");
        assert_eq!(oracle.status_tally["l1.crash"].rounds, 3);
        drop(oracle);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
