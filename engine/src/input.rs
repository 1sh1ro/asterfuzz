//! The LibAFL input: a syscall program.
//!
//! LibAFL wants an `Input`, and this fuzzer's test case is not bytes. Making
//! the input a `Prog` is the whole point of the design -- the mutator can add,
//! delete, split and retarget syscalls, which a byte-level mutator over the
//! wire format could only do by accident.

use std::path::Path;

use libafl::corpus::CorpusId;
use libafl::inputs::Input;
use libafl::Error;
use serde::{Deserialize, Serialize};

use crate::prog::Prog;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SysInput {
    pub prog: Prog,
    /// The image this program reached new code on, when that was not the
    /// pristine seed. A program kept from a dirty round is the *pair*
    /// (program, image): replaying it on the seed does not reach the same
    /// code, and mutating it should derive from the same image rather than
    /// start over from the seed. `None` means "the pristine seed".
    #[serde(default)]
    pub fixture: Option<std::path::PathBuf>,
}

impl SysInput {
    pub fn new(prog: Prog) -> Self {
        SysInput { prog, fixture: None }
    }

    /// A program as kept from a round that ran on `fixture`.
    pub fn on_image(prog: Prog, fixture: Option<std::path::PathBuf>) -> Self {
        SysInput { prog, fixture }
    }

    /// The image-independent identity of a program, for corpus bookkeeping.
    pub fn key(&self) -> u64 {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        let bytes = self.prog.serialize();
        for b in bytes {
            h ^= b as u64;
            h = h.wrapping_mul(0x1000_0000_01b3);
        }
        h
    }
}

impl Input for SysInput {
    fn to_file<P>(&self, path: P) -> Result<(), Error>
    where
        P: AsRef<Path>,
    {
        std::fs::write(path, self.prog.serialize())?;
        Ok(())
    }

    fn from_file<P>(path: P) -> Result<Self, Error>
    where
        P: AsRef<Path>,
    {
        let blob = std::fs::read(path)?;
        Ok(SysInput::new(Prog::deserialize(&blob).map_err(Error::illegal_state)?))
    }

    fn generate_name(&self, id: Option<CorpusId>) -> String {
        let n = self.prog.syscalls.len();
        match id {
            Some(i) => format!("id_{:04}_ops{}.prog", i.to_string().parse::<u32>().unwrap_or(0), n),
            None => format!("ops{}.prog", n),
        }
    }

    fn wrapped_as_testcase(&mut self) {}
}
