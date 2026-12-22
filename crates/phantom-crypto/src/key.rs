//! Secret keys that leave no copies behind.

use std::ops::Deref;

use rand::rngs::SysRng;
use rand::TryRng;
use zeroize::{Zeroize, Zeroizing};

/// 32 secret bytes that never change place.
///
/// Moving an array makes a copy, and the old one stays where it was: on the
/// stack, or in the state of a task for as long as the task lasts. Moving this
/// copies only an address; the bytes are wiped when it is dropped.
pub struct Key(Box<Zeroizing<[u8; 32]>>);

impl Key {
    /// Copies `bytes`: whoever has them must wipe them.
    #[must_use]
    pub fn new(bytes: &[u8; 32]) -> Self {
        let mut key = Self::empty();
        key.0.copy_from_slice(bytes);
        key
    }

    /// A new random key, straight from the system: a generator inside the
    /// program would remember what it gave.
    ///
    /// # Panics
    ///
    /// If the system has no random numbers: there is no safe way to go on.
    #[must_use]
    pub fn random() -> Self {
        let mut key = Self::empty();
        SysRng
            .try_fill_bytes(&mut key.0[..])
            .expect("the system gives random numbers");
        key
    }

    /// BLAKE3's key derivation, from `parts` one after the other. Each of them
    /// must have a fixed length, or be preceded by its length.
    #[must_use]
    pub fn derive(context: &str, parts: &[&[u8]]) -> Self {
        let mut hasher = blake3::Hasher::new_derive_key(context);
        for part in parts {
            hasher.update(part);
        }
        let mut reader = hasher.finalize_xof();
        let mut key = Self::empty();
        reader.fill(&mut key.0[..]);
        reader.zeroize();
        hasher.zeroize();
        key
    }

    fn empty() -> Self {
        Self(Box::new(Zeroizing::new([0; 32])))
    }
}

/// Written here because the derived one goes through the stack.
impl Clone for Key {
    fn clone(&self) -> Self {
        Self::new(self)
    }
}

impl Deref for Key {
    type Target = [u8; 32];

    fn deref(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Never the bytes.
impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Key(<redacted>)")
    }
}

/// Runs `work`, then wipes the part of the stack that it used: ciphers and key
/// exchanges leave there what they were computing.
pub(crate) fn without_traces<T>(work: impl FnOnce() -> T) -> T {
    /// More than a key exchange needs, also without optimisations.
    const DEPTH: usize = 128 * 1024;

    // Never inlined: the two calls start from the same place of the stack.
    #[inline(never)]
    fn run<T>(work: impl FnOnce() -> T) -> T {
        work()
    }
    #[inline(never)]
    fn wipe() {
        let mut stack = [0u8; DEPTH];
        zeroize::optimization_barrier(&stack);
        stack.fill(0);
        zeroize::optimization_barrier(&stack);
    }

    let result = run(work);
    wipe();
    result
}
