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
    /// The image's content hash, taken once when the image was derived, so
    /// `key()` does not re-read 8 MB per round. Two workers that derive
    /// byte-identical images under different paths get the same key.
    #[serde(default)]
    pub image_key: Option<u64>,
}

impl SysInput {
    pub fn new(prog: Prog) -> Self {
        SysInput { prog, fixture: None, image_key: None }
    }

    /// A program as kept from a round that ran on `fixture`.
    pub fn on_image(prog: Prog, fixture: Option<std::path::PathBuf>) -> Self {
        let image_key = fixture.as_deref().and_then(image_hash);
        SysInput { prog, fixture, image_key }
    }

    /// A program as kept from a round that ran on `fixture`, whose content
    /// hash the caller already knows (it wrote the image).
    pub fn on_image_with_key(
        prog: Prog,
        fixture: Option<std::path::PathBuf>,
        image_key: Option<u64>,
    ) -> Self {
        SysInput { prog, fixture, image_key }
    }

    /// The identity of a test case: the program *and* the image it runs
    /// against. The image used to be left out, so a program that had run on
    /// the seed was skipped when drawn again on a perturbed fixture -- the
    /// one combination the image dimension exists to reach. `None` (the
    /// seed) contributes nothing, so a seed-run program keeps the key it
    /// always had.
    pub fn key(&self) -> u64 {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        let bytes = self.prog.serialize();
        for b in bytes {
            h ^= b as u64;
            h = h.wrapping_mul(0x1000_0000_01b3);
        }
        if let Some(k) = self.image_key {
            h ^= k;
            h = h.wrapping_mul(0x1000_0000_01b3);
        }
        h
    }
}

/// FNV-1a over an image's bytes, the same hash `oracle::image_id` prints in
/// a finding record.
pub fn image_hash(path: &Path) -> Option<u64> {
    let bytes = std::fs::read(path).ok()?;
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x100_0000_01b3);
    }
    Some(h)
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

#[cfg(test)]
mod tests {
    use super::*;

    /// A test case is (program, image). The key used to name only the
    /// program, so a program that had already run on the seed was dropped
    /// by the dedup check when drawn again on a perturbed fixture -- the
    /// combination the image dimension exists to reach, never booted.
    #[test]
    fn the_key_names_the_pair_not_just_the_program() {
        let dir = std::env::temp_dir().join(format!("af-pairkey-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let a = dir.join("a.img");
        let b = dir.join("b.img");
        std::fs::write(&a, b"image a").unwrap();
        std::fs::write(&b, b"image b").unwrap();

        let prog = Prog::default();
        let on_seed = SysInput::new(prog.clone());
        let on_a = SysInput::on_image(prog.clone(), Some(a.clone()));
        let on_a_again = SysInput::on_image(prog.clone(), Some(a.clone()));
        let on_b = SysInput::on_image(prog, Some(b.clone()));

        assert_eq!(on_a.key(), on_a_again.key(), "same image, same key");
        assert_ne!(on_seed.key(), on_a.key(), "seed and image a differ");
        assert_ne!(on_a.key(), on_b.key(), "image a and image b differ");

        // The same bytes under another path are the same image: workers
        // derive into their own directories and share entries.
        let a_copy = dir.join("a-elsewhere.img");
        std::fs::copy(&a, &a_copy).unwrap();
        assert_eq!(
            SysInput::on_image(Prog::default(), Some(a_copy)).key(),
            on_a.key(),
            "byte-identical images under different paths share a key"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
