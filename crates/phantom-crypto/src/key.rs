//! Secret keys that leave no copies behind.

use std::ops::Deref;

use argon2::{Algorithm, Argon2, Params, Version};
use rand::rngs::SysRng;
use rand::TryRng;
use zeroize::{Zeroize, Zeroizing};

/// Argon2id memory cost in KiB (64 MiB).
pub const STRETCH_MEMORY_KIB: u32 = 64 * 1024;

/// Argon2id passes.
pub const STRETCH_ITERATIONS: u32 = 3;

/// Argon2id lanes.
pub const STRETCH_PARALLELISM: u32 = 1;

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

    /// Argon2id: whoever wants to try many secrets pays, for each, 64 MiB of
    /// memory and a fraction of a second. So does whoever calls this.
    #[must_use]
    pub fn stretch(secret: &[u8], salt: &[u8]) -> Self {
        let params = Params::new(
            STRETCH_MEMORY_KIB,
            STRETCH_ITERATIONS,
            STRETCH_PARALLELISM,
            Some(32),
        );
        let argon = Argon2::new(
            Algorithm::Argon2id,
            Version::V0x13,
            params.expect("valid parameters"),
        );
        let mut key = Self::empty();
        argon
            .hash_password_into(secret, salt, &mut key.0[..])
            .expect("valid lengths");
        key
    }

    fn empty() -> Self {
        Self(Box::new(Zeroizing::new([0; 32])))
    }
}

impl Clone for Key {
    fn clone(&self) -> Self {
        without_traces(|| Self(self.0.clone()))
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

#[cfg(all(test, target_os = "linux"))]
pub(crate) mod tests {
    use std::fs::File;
    use std::os::unix::fs::FileExt;

    use super::*;

    /// Whether `work` leaves any 8 bytes of `secret` on the stack.
    pub(crate) fn leaves_on_the_stack<T>(secret: &[u8], work: impl FnOnce() -> T) -> bool {
        // Below the functions that look for it, which would write over it.
        #[inline(never)]
        fn deeper<T>(work: impl FnOnce() -> T) -> T {
            let room = [0u8; 8192];
            zeroize::optimization_barrier(&room);
            let result = work();
            zeroize::optimization_barrier(&room);
            result
        }
        let _result = deeper(work);
        let mut parts = secret.as_chunks::<8>().0.iter();
        let stack = stack_below();
        parts.any(|part| stack.windows(8).any(|bytes| bytes == part))
    }

    #[inline(never)]
    fn stack_below() -> Vec<u8> {
        let here = 0u8;
        let mut bytes = vec![0; 100 * 1024];
        let start = std::ptr::from_ref(&here) as usize - bytes.len();
        File::open("/proc/self/mem")
            .expect("memory")
            .read_exact_at(&mut bytes, start as u64)
            .expect("the stack of a test is larger");
        bytes
    }

    #[inline(never)]
    fn use_by_value(secret: [u8; 32]) {
        zeroize::optimization_barrier(&secret);
    }

    #[test]
    fn copying_a_key_does_not_leave_it_on_the_stack() {
        let key = Key::random();
        assert!(!leaves_on_the_stack(&key[..], || key.clone()));
        assert!(leaves_on_the_stack(&key[..], || use_by_value(*key)));
    }

    #[test]
    fn what_was_computed_does_not_stay_on_the_stack() {
        let key = Key::random();
        let work = || without_traces(|| use_by_value(*key));
        assert!(!leaves_on_the_stack(&key[..], work));
    }
}
