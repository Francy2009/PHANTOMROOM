//! At-rest-in-RAM encrypted vault.
//!
//! Blobs are stored only as `XChaCha20Poly1305` ciphertext inside
//! [`crate::secret_alloc`] allocations. Each blob has its own random 256-bit
//! Data Encryption Key (DEK); the DEK is wrapped by the vault master key.
//! Plaintext exists exclusively in a short-lived checkout view returned to the
//! UI for the duration of a render or a CDR sanitisation pass.
//!
//! [`RamVault::rotate_master_key`] re-wraps every DEK under a fresh master key
//! and zeroizes the previous one. The UI calls it every 30 seconds.

use std::collections::HashMap;
use std::time::Duration;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::RngExt;
use zeroize::Zeroize;

use crate::secret_alloc::{SecretAllocError, SecretVec};

/// Default quota for plaintext-equivalent vault payloads (64 MiB).
pub const DEFAULT_VAULT_QUOTA_BYTES: usize = 64 * 1024 * 1024;

/// Master-key rotation period mandated by the UI timer (30 seconds).
pub const MASTER_KEY_ROTATION_INTERVAL: Duration = Duration::from_secs(30);

/// Master key length.
pub const MASTER_KEY_LEN: usize = 32;

/// Per-blob Data Encryption Key length.
pub const DEK_LEN: usize = 32;

/// XChaCha20-Poly1305 nonce length.
pub const NONCE_LEN: usize = 24;

/// Poly1305 tag length.
pub const TAG_LEN: usize = 16;

/// Wrapped DEK length: nonce + key + tag.
pub const WRAPPED_DEK_LEN: usize = NONCE_LEN + DEK_LEN + TAG_LEN;

/// Per-entry bookkeeping overhead charged against the quota.
pub const ENTRY_METADATA_COST: usize = 64;

const AAD_DEK: &[u8] = b"dek\0";
const AAD_BLOB: &[u8] = b"blob";

/// Vault failures. Every variant is fail-closed: no partial plaintext escapes.
#[derive(Debug, thiserror::Error)]
pub enum VaultError {
    #[error("vault quota exceeded: requested {requested} bytes, limit {limit} bytes")]
    QuotaExceeded { requested: usize, limit: usize },
    #[error("vault blob not found: {0}")]
    NotFound(u64),
    #[error("vault blob authentication failed")]
    AuthenticationFailed,
    #[error("vault is sealed")]
    Sealed,
    #[error("vault blob already exists: {0}")]
    AlreadyExists(u64),
    #[error("vault crypto failure")]
    Crypto,
    #[error("vault secret allocation failed: {0}")]
    Allocation(#[from] SecretAllocError),
}

/// Result alias used throughout the vault API.
pub type VaultResult<T> = Result<T, VaultError>;

struct VaultEntry {
    wrapped_dek: SecretVec,
    blob: SecretVec,
    plaintext_len: usize,
    cost: usize,
}

/// RAM-only authenticated vault.
pub struct RamVault {
    master_key: SecretVec,
    entries: HashMap<u64, VaultEntry>,
    quota: usize,
    used: usize,
    sealed: bool,
    generation: u64,
}

impl RamVault {
    /// Creates an empty vault with a fresh random master key.
    pub fn new(quota: usize) -> VaultResult<Self> {
        let master_key = SecretVec::random(MASTER_KEY_LEN)?;
        Ok(Self {
            master_key,
            entries: HashMap::new(),
            quota,
            used: 0,
            sealed: false,
            generation: 0,
        })
    }

    /// Encrypts and stores a blob under `id`.
    ///
    /// The quota is charged for the plaintext, the ciphertext, the wrapped DEK
    /// and a fixed per-entry overhead, so the accounting reflects actual RAM.
    pub fn insert(&mut self, id: u64, plaintext: &[u8]) -> VaultResult<()> {
        if self.sealed {
            return Err(VaultError::Sealed);
        }
        if self.entries.contains_key(&id) {
            return Err(VaultError::AlreadyExists(id));
        }

        let cost = self.cost_for(plaintext.len()).ok_or(VaultError::Crypto)?;
        let new_used = self
            .used
            .checked_add(cost)
            .ok_or(VaultError::QuotaExceeded {
                requested: cost,
                limit: self.quota,
            })?;
        if new_used > self.quota {
            return Err(VaultError::QuotaExceeded {
                requested: cost,
                limit: self.quota,
            });
        }

        let dek = SecretVec::random(DEK_LEN)?;
        let aad_dek = aad_for(id, AAD_DEK);
        let aad_blob = aad_for(id, AAD_BLOB);
        let wrapped_dek = seal(&self.master_key, &dek, &aad_dek)?;
        let blob = seal(&dek, plaintext, &aad_blob)?;

        self.entries.insert(
            id,
            VaultEntry {
                wrapped_dek,
                blob,
                plaintext_len: plaintext.len(),
                cost,
            },
        );
        self.used = new_used;
        Ok(())
    }

    /// Re-wraps every DEK under a fresh master key and zeroizes the old one.
    ///
    /// The operation is transactional: if any entry fails to unwrap or wrap,
    /// the old master key and all existing entries remain untouched.
    pub fn rotate_master_key(&mut self) -> VaultResult<()> {
        if self.sealed {
            return Err(VaultError::Sealed);
        }

        let new_master = SecretVec::random(MASTER_KEY_LEN)?;
        let mut rewrapped = Vec::with_capacity(self.entries.len());
        for (&id, entry) in &self.entries {
            let aad_dek = aad_for(id, AAD_DEK);
            let dek = open(&self.master_key, &entry.wrapped_dek, &aad_dek)?;
            let wrapped = seal(&new_master, &dek, &aad_dek)?;
            rewrapped.push((id, wrapped));
        }

        // Commit point: the old master key is dropped (and zeroized) here.
        self.master_key = new_master;
        for (id, wrapped) in rewrapped {
            if let Some(entry) = self.entries.get_mut(&id) {
                entry.wrapped_dek = wrapped;
            }
        }
        self.generation = self.generation.wrapping_add(1);
        Ok(())
    }

    /// Decrypts a blob just-in-time into a fresh secret buffer.
    pub fn checkout_ephemeral_view(&self, id: u64) -> VaultResult<SecretVec> {
        if self.sealed {
            return Err(VaultError::Sealed);
        }
        let entry = self.entries.get(&id).ok_or(VaultError::NotFound(id))?;
        let aad_dek = aad_for(id, AAD_DEK);
        let dek = open(&self.master_key, &entry.wrapped_dek, &aad_dek)?;
        let aad_blob = aad_for(id, AAD_BLOB);
        let view = open(&dek, &entry.blob, &aad_blob)?;
        if view.len() != entry.plaintext_len {
            return Err(VaultError::AuthenticationFailed);
        }
        Ok(view)
    }

    /// Returns `true` when a blob of `plaintext_len` bytes fits the quota.
    #[must_use]
    pub fn can_fit(&self, plaintext_len: usize) -> bool {
        self.cost_for(plaintext_len).is_some_and(|cost| {
            self.used
                .checked_add(cost)
                .is_some_and(|total| total <= self.quota)
        })
    }

    /// Deletes a blob and immediately zeroizes its ciphertext and wrapped DEK.
    pub fn delete(&mut self, id: u64) -> VaultResult<()> {
        let entry = self.entries.remove(&id).ok_or(VaultError::NotFound(id))?;
        self.used = self.used.saturating_sub(entry.cost);
        Ok(())
    }

    /// Deletes every blob and replaces the master key without sealing the vault.
    ///
    /// A sealed vault stays sealed. Key generation is transactional: on failure
    /// the existing entries and master key remain unchanged.
    pub fn clear(&mut self) -> VaultResult<()> {
        if self.sealed {
            return Err(VaultError::Sealed);
        }
        let new_master = SecretVec::random(MASTER_KEY_LEN)?;
        self.entries.clear();
        self.master_key.zeroize();
        self.master_key = new_master;
        self.used = 0;
        self.generation = self.generation.wrapping_add(1);
        Ok(())
    }

    /// Emergency wipe: drops every entry, zeroizes the master key and seals the
    /// vault. Subsequent operations fail with [`VaultError::Sealed`].
    pub fn wipe(&mut self) {
        self.entries.clear();
        self.master_key.zeroize();
        self.used = 0;
        self.sealed = true;
    }

    fn cost_for(&self, plaintext_len: usize) -> Option<usize> {
        let blob_len = NONCE_LEN
            .checked_add(plaintext_len)
            .and_then(|value| value.checked_add(TAG_LEN))?;
        plaintext_len
            .checked_add(blob_len)
            .and_then(|value| value.checked_add(WRAPPED_DEK_LEN))
            .and_then(|value| value.checked_add(ENTRY_METADATA_COST))
    }

    /// Configured quota in bytes.
    #[must_use]
    pub const fn quota(&self) -> usize {
        self.quota
    }

    /// Currently charged bytes.
    #[must_use]
    pub const fn used_bytes(&self) -> usize {
        self.used
    }

    /// Number of stored blobs.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when no blob is stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns `true` after an emergency wipe.
    #[must_use]
    pub const fn is_sealed(&self) -> bool {
        self.sealed
    }

    /// Number of completed master-key rotations.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }
}

fn aad_for(id: u64, kind: &[u8]) -> [u8; 12] {
    let mut aad = [0u8; 12];
    aad[..8].copy_from_slice(&id.to_le_bytes());
    aad[8..].copy_from_slice(kind);
    aad
}

fn seal(key: &[u8], plaintext: &[u8], aad: &[u8]) -> VaultResult<SecretVec> {
    let cipher = XChaCha20Poly1305::new_from_slice(key).map_err(|_| VaultError::Crypto)?;
    let mut nonce = [0u8; NONCE_LEN];
    rand::rng().fill(&mut nonce);
    let nonce = XNonce::try_from(&nonce[..]).map_err(|_| VaultError::Crypto)?;
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| VaultError::Crypto)?;

    let total = NONCE_LEN
        .checked_add(ciphertext.len())
        .ok_or(VaultError::Crypto)?;
    let mut out = SecretVec::new_ciphertext(total)?;
    out[..NONCE_LEN].copy_from_slice(&nonce);
    out[NONCE_LEN..].copy_from_slice(&ciphertext);
    Ok(out)
}

fn open(key: &[u8], blob: &[u8], aad: &[u8]) -> VaultResult<SecretVec> {
    if blob.len() < NONCE_LEN + TAG_LEN {
        return Err(VaultError::AuthenticationFailed);
    }
    let cipher = XChaCha20Poly1305::new_from_slice(key).map_err(|_| VaultError::Crypto)?;
    let (nonce, ciphertext) = blob.split_at(NONCE_LEN);
    let nonce = XNonce::try_from(nonce).map_err(|_| VaultError::AuthenticationFailed)?;
    let mut plaintext = cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| VaultError::AuthenticationFailed)?;

    let out = SecretVec::from_slice(&plaintext);
    plaintext.zeroize();
    Ok(out?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ram_vault_full_cycle() {
        let mut vault = RamVault::new(1024 * 1024).expect("vault");
        let id = 42u64;
        let payload = b"host-joiner ephemeral message";

        vault.insert(id, payload).expect("insert");
        assert_eq!(vault.len(), 1);
        assert!(!vault.is_empty());
        assert!(vault.used_bytes() > payload.len());
        assert!(matches!(
            vault.insert(id, payload),
            Err(VaultError::AlreadyExists(42))
        ));

        for expected_generation in 1..=3 {
            vault.rotate_master_key().expect("rotation");
            assert_eq!(vault.generation(), expected_generation);
        }

        let view = vault
            .checkout_ephemeral_view(id)
            .expect("checkout after rotation");
        assert_eq!(view.as_slice(), payload);
        drop(view);

        vault.delete(id).expect("delete");
        assert_eq!(vault.used_bytes(), 0);
        assert!(vault.is_empty());
        assert!(matches!(
            vault.checkout_ephemeral_view(id),
            Err(VaultError::NotFound(42))
        ));
        assert!(matches!(vault.delete(id), Err(VaultError::NotFound(42))));

        vault.insert(id, payload).expect("insert after delete");
        assert_eq!(vault.generation(), 3);
        vault.clear().expect("clear reusable vault");
        assert!(vault.is_empty());
        assert!(!vault.is_sealed());
        assert_eq!(vault.used_bytes(), 0);
        assert_eq!(vault.generation(), 4);
        assert!(matches!(
            vault.checkout_ephemeral_view(id),
            Err(VaultError::NotFound(_))
        ));

        vault.insert(id, payload).expect("insert after clear");
        vault.wipe();
        assert!(vault.is_sealed());
        assert!(vault.is_empty());
        assert!(matches!(
            vault.checkout_ephemeral_view(id),
            Err(VaultError::Sealed)
        ));
        assert!(matches!(vault.insert(7, b"x"), Err(VaultError::Sealed)));
        assert!(matches!(vault.rotate_master_key(), Err(VaultError::Sealed)));
        assert!(matches!(vault.clear(), Err(VaultError::Sealed)));
    }

    #[test]
    fn ram_vault_quota_exhaustion_is_clean() {
        let mut vault = RamVault::new(256).expect("vault");
        let oversized = vec![0xA5u8; 1024];

        let err = vault.insert(1, &oversized).unwrap_err();
        assert!(matches!(
            err,
            VaultError::QuotaExceeded {
                requested: _,
                limit: 256
            }
        ));
        assert!(vault.is_empty());
        assert_eq!(vault.used_bytes(), 0);

        vault.insert(2, &[1u8]).expect("one small blob fits");
        assert_eq!(vault.len(), 1);
        let err = vault.insert(3, &[2u8]).unwrap_err();
        assert!(matches!(err, VaultError::QuotaExceeded { .. }));
        assert_eq!(vault.len(), 1);

        let mut zero_quota = RamVault::new(0).expect("vault");
        assert!(matches!(
            zero_quota.insert(1, b"x"),
            Err(VaultError::QuotaExceeded { .. })
        ));
    }

    #[test]
    fn ram_vault_rejects_tampered_ciphertext() {
        let mut vault = RamVault::new(1024 * 1024).expect("vault");
        vault.insert(9, b"authenticated payload").expect("insert");

        // Tamper with the stored ciphertext through the crate-private field.
        let entry = vault.entries.get_mut(&9).expect("entry");
        let last = entry.blob.len() - 1;
        entry.blob[last] ^= 0x01;

        assert!(matches!(
            vault.checkout_ephemeral_view(9),
            Err(VaultError::AuthenticationFailed)
        ));
    }
}
