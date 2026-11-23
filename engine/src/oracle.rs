//! Bridge to the Python oracle.
//!
//! The Rust side owns exploration -- it decides what to run next, from the
//! coverage bitmap. The Python side owns judgement: the symbolic model, the
//! errno comparison and the finding dedup are all there, and duplicating them
//! in Rust would mean two implementations of the same specification drifting
//! apart. So every input that reaches new coverage is written out and handed to
//! `engine/oracle_bridge.py`, which returns the findings as JSON on stdout.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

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
    /// The guest's post-round disk image (the file QEMU wrote back to),
    /// passed to the bridge as the L4 leak check's post side. The fixture
    /// argument is the pre side. `None` until main.rs resolves the executor
    /// config, so a call made before that skips L4 rather than guessing a
    /// path.
    post_image: Option<PathBuf>,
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
    let mut fs = Vec::new();
    let mut cur: Option<Finding> = None;
    let mut key: Option<String> = None;
    let mut chars = out.chars().peekable();
    let mut buf = String::new();
    let mut in_str = false;
    let mut escaped = false;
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
            '}' => {
                // Structural end of the current object. The envelope itself
                // opens one too; an object with no kind and no dedup is not a
                // finding.
                if let Some(f) = cur.take() {
                    if !f.kind.is_empty() || !f.dedup.is_empty() {
                        fs.push(f);
                    }
                }
                buf.clear();
            }
            ',' | '[' | ']' => {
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

impl Oracle {
    pub fn new(script: &str, workdir: &str) -> Self {
        let wd = PathBuf::from(workdir);
        let _ = std::fs::create_dir_all(&wd);
        // The bridge is spawned with a fixed cwd (/home/ubuntu), so a relative
        // -out would hand it paths that resolve somewhere else: the engine
        // writes wd2out/int5.prog relative to its own cwd, and the bridge then
        // looks for /home/ubuntu/wd2out/int5.prog, which does not exist. An
        // absolute workdir makes the engine's own cwd irrelevant to the oracle.
        let wd = std::fs::canonicalize(&wd).unwrap_or(wd);
        // The script needs the same treatment for the same reason: the bridge
        // is spawned with cwd /home/ubuntu, so a relative `-oracle` resolves
        // there instead of here and every round fails to start the oracle.
        // Canonicalize against the engine's own cwd, which is what the user
        // meant by a relative path.
        let script = std::fs::canonicalize(script)
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| script.to_string());
        Oracle { script: PathBuf::from(script), workdir: wd, post_image: None }
    }

    /// The image the guest syncs back to. Called once, after the executor
    /// config is resolved: the path doubles as the L4 post side for every
    /// later round, because the executor re-stages it from the fixture at
    /// the start of each boot and the oracle runs before the next staging.
    pub fn set_post_image(&mut self, p: std::path::PathBuf) {
        self.post_image = Some(p);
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

        let out = Command::new("python3")
            .arg(&self.script)
            .arg(&prog_path)
            .arg(&con_path)
            .arg(if timed_out { "1" } else { "0" })
            .arg(format!("{dur:.3}"))
            // The image this boot actually ran against, and whether it was a
            // dirty fixture. The bridge reads the same bytes the guest did --
            // on a dirty image the model's parse is partial, and the oracle
            // must then skip the errno matrix the same way the Python
            // run does (strict_image = not dirty).
            .arg(image.map(|p| p.display().to_string()).unwrap_or_default())
            .arg(if dirty { "1" } else { "0" })
            .arg(self
                .post_image
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_default())
            .current_dir("/home/ubuntu")
            .stdin(Stdio::null())
            .output();
        match out {
            Ok(o) if o.status.success() => {
                let text = String::from_utf8_lossy(&o.stdout);
                match bridge_version(&text) {
                    Some(BRIDGE_SCHEMA) => {
                        let mut found = parse_findings(&text);
                        // Stamp the identity on every finding. The bridge does
                        // not know which image it was handed -- it was told, but
                        // only to decide whether the image was parseable -- so
                        // this is the one place that actually has it.
                        let fixture =
                            image.map(|p| p.display().to_string()).unwrap_or_default();
                        let id = image.map(image_id).unwrap_or_default();
                        for f in found.iter_mut() {
                            f.fixture = fixture.clone();
                            f.image_id = id.clone();
                            f.input = format!("{stem}.prog");
                            f.dirty = dirty;
                        }
                        Ok(found)
                    }
                    Some(v) => Err(format!(
                        "oracle bridge schema {v}, engine expects {BRIDGE_SCHEMA}"
                    )),
                    None => Err("oracle bridge output has no schema version".to_string()),
                }
            }
            Ok(o) => Err(format!(
                "oracle failed rc={}: {}",
                o.status,
                String::from_utf8_lossy(&o.stderr).lines().next().unwrap_or("")
            )),
            Err(e) => Err(format!("oracle spawn failed: {e}")),
        }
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
}
