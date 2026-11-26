//! The test case, as data.
//!
//! A test case here is not a byte blob that a decoder happens to accept. It is
//! literally a list of syscalls with parenthesised arguments, and it has to
//! survive a round trip through the guest unchanged. `program.py` on the host
//! owns the authoritative definition; this is a mirror of it, and the
//! Python-side roundtrip test (`tests/test_model_semantics.py::
//! test_serialization_roundtrip_is_stable`) is what keeps the two honest.
//!
//! Wire format (little-endian throughout), matching `program.py::serialize`:
//!
//! ```text
//!   "AFS1"
//!   u32 n_vars
//!     per var:  u8 name_len, name, u8 type, u32 size, u8 has_value, value
//!   u32 n_syscalls
//!     per sc:   i32 nr, u8 n_args, n_args * (u8 is_var, u64 payload), i64 ret
//!   u32 n_fileobjs
//!     per fo:   u32 path_var, u8 type, u8 n_xattr,
//!               per xattr: u8 name_len, name, u8 val_len, value
//! ```
//!
//! The guest skips the file-object section -- the image carries that
//! information -- but the field is still written so the two ends agree on
//! where the blob ends.

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Var {
    pub name: String,
    pub vtype: u8,
    pub size: u32,
    /// Initial contents. Empty means "no value", which is *not* the same as an
    /// empty buffer: the wire format carries a `has_value` flag, and the guest
    /// reads exactly `size` bytes for it when set.
    pub value: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Arg {
    /// 1 = the argument is a variable index, 0 = a literal.
    pub is_variable: u8,
    /// Variable index, or the literal value reinterpreted as u64.
    ///
    /// Stored unsigned on purpose. The Python side packs this field with
    /// `struct.pack("<BQ", ...)`, not `"<q"`, because a signed pack rejects
    /// everything in `[2^63, 2^64)` -- which is precisely where a masked
    /// literal such as -1 lands. Keeping it a raw 64-bit word in Rust means
    /// the two ends cannot drift on that.
    pub payload: u64,
}

impl Arg {
    pub fn lit(v: i64) -> Self {
        Arg { is_variable: 0, payload: v as u64 }
    }
    pub fn var(i: u32) -> Self {
        Arg { is_variable: 1, payload: i as u64 }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sc {
    pub nr: i32,
    pub args: Vec<Arg>,
    /// Variable index the return value lands in, or -1 to discard.
    pub ret_index: i64,
}

impl Sc {
    pub fn new(nr: i32, args: Vec<Arg>) -> Self {
        Sc { nr, args, ret_index: -1 }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Prog {
    pub variables: Vec<Var>,
    pub syscalls: Vec<Sc>,
    /// Host-only. Written as a zero-length section when the guest is the
    /// reader, exactly as `serialize(..., for_execution=True)` does.
    pub file_objects: Vec<FileObj>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileObj {
    pub path_var: u32,
    pub ftype: u8,
    pub xattrs: Vec<(String, Vec<u8>)>,
}

impl Prog {
    pub fn serialize(&self) -> Vec<u8> {
        let mut o: Vec<u8> = Vec::with_capacity(256 + 17 * self.syscalls.len());
        o.extend_from_slice(b"AFS1");
        o.extend_from_slice(&(self.variables.len() as u32).to_le_bytes());
        for v in &self.variables {
            let nm = v.name.as_bytes();
            o.push(nm.len() as u8);
            o.extend_from_slice(nm);
            o.push(v.vtype);
            o.extend_from_slice(&v.size.to_le_bytes());
            o.push(if v.value.is_empty() { 0 } else { 1 });
            o.extend_from_slice(&v.value);
        }
        o.extend_from_slice(&(self.syscalls.len() as u32).to_le_bytes());
        for sc in &self.syscalls {
            o.extend_from_slice(&sc.nr.to_le_bytes());
            o.push(sc.args.len() as u8);
            for a in &sc.args {
                o.push(a.is_variable);
                o.extend_from_slice(&a.payload.to_le_bytes());
            }
            o.extend_from_slice(&sc.ret_index.to_le_bytes());
        }
        o.extend_from_slice(&(self.file_objects.len() as u32).to_le_bytes());
        for fo in &self.file_objects {
            o.extend_from_slice(&fo.path_var.to_le_bytes());
            o.push(fo.ftype);
            o.push(fo.xattrs.len() as u8);
            for (n, v) in &fo.xattrs {
                let nb = n.as_bytes();
                o.push(nb.len() as u8);
                o.extend_from_slice(nb);
                o.push(v.len() as u8);
                o.extend_from_slice(v);
            }
        }
        o
    }

    pub fn deserialize(b: &[u8]) -> Result<Prog, String> {
        let mut p = Cursor::new(b);
        if p.take(4)? != b"AFS1" {
            return Err("not an asterfuzz program".into());
        }
        let mut pr = Prog::default();
        let nv = p.u32()? as usize;
        for _ in 0..nv {
            let name = p.str()?;
            let vtype = p.u8()?;
            let size = p.u32()?;
            let has = p.u8()? != 0;
            let value = if has { p.take(size as usize)?.to_vec() } else { Vec::new() };
            pr.variables.push(Var { name, vtype, size, value });
        }
        let ns = p.u32()? as usize;
        for _ in 0..ns {
            let nr = p.u32()? as i32;
            let na = p.u8()? as usize;
            let mut args = Vec::with_capacity(na);
            for _ in 0..na {
                let is_variable = p.u8()?;
                let payload = p.u64()?;
                args.push(Arg { is_variable, payload });
            }
            let ret_index = p.i64()?;
            pr.syscalls.push(Sc { nr, args, ret_index });
        }
        let nf = p.u32()? as usize;
        for _ in 0..nf {
            let path_var = p.u32()?;
            let ftype = p.u8()?;
            let nx = p.u8()? as usize;
            let mut xattrs = Vec::with_capacity(nx);
            for _ in 0..nx {
                let n = p.str()?;
                let vl = p.u8()? as usize;
                xattrs.push((n, p.take(vl)?.to_vec()));
            }
            pr.file_objects.push(FileObj { path_var, ftype, xattrs });
        }
        Ok(pr)
    }

}

struct Cursor<'a> {
    b: &'a [u8],
    p: usize,
}

impl<'a> Cursor<'a> {
    fn new(b: &'a [u8]) -> Self {
        Cursor { b, p: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        if self.p + n > self.b.len() {
            return Err(format!("truncated at {} (want {n})", self.p));
        }
        let s = &self.b[self.p..self.p + n];
        self.p += n;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> Result<u32, String> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> Result<u64, String> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn i64(&mut self) -> Result<i64, String> {
        Ok(i64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn str(&mut self) -> Result<String, String> {
        let n = self.u8()? as usize;
        Ok(String::from_utf8_lossy(self.take(n)?).into_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    /// The canary cases are produced by `oracle/program.py` and read here by
    /// the Rust engine. That makes them the only end-to-end check of the
    /// `AFS1` contract between the two implementations: if either serializer
    /// grows or shifts a field, the bytes stop matching.
    #[test]
    fn python_serialized_canary_programs_round_trip() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../canary/cases");
        let mut checked = 0;
        let mut entries: Vec<_> = std::fs::read_dir(&dir)
            .unwrap_or_else(|e| panic!("read {}: {e}", dir.display()))
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("prog"))
            .collect();
        entries.sort();
        for path in entries {
            let bytes = std::fs::read(&path).unwrap();
            let prog = Prog::deserialize(&bytes)
                .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
            let out = prog.serialize();
            assert_eq!(
                out,
                bytes[..out.len()],
                "{} does not reserialize to the bytes Python wrote",
                path.display()
            );
            assert!(
                bytes[out.len()..].iter().all(|b| *b == 0),
                "{} carries non-zero padding after the program",
                path.display()
            );
            checked += 1;
        }
        assert!(checked >= 30, "only {checked} canary programs checked");
    }
}
