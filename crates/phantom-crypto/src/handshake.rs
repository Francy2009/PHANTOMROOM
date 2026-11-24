//! Hybrid post-quantum handshake and SAS derivation.
//!
//! Flow:
//!
//! 1. SPAKE2 over `Ed25519Group` derives `K_pake` from the room code;
//! 2. `K_pake` deterministically derives the X25519 key used for Tor v3
//!    `KS_tor_client_auth`;
//! 3. the tunnel performs an ephemeral X25519 + ML-KEM-768 exchange
//!    authenticated by a BLAKE3 MAC over the full transcript;
//! 4. both peers derive six distinct emoji and a six-digit SAS from the
//!    transcript, which the humans compare out of band.

use ml_kem::{DecapsulationKey, MlKem768};
use serde::{Deserialize, Serialize};
use spake2::{Ed25519Group, Identity, Password, Spake2};
use subtle::ConstantTimeEq;
use x25519_dalek::{EphemeralSecret, PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::pq;

/// Number of emoji displayed in the SAS.
pub const SAS_EMOJI_COUNT: usize = 6;

/// Number of decimal digits displayed in the SAS.
pub const SAS_DIGITS: usize = 6;

/// Size of an X25519 public key in bytes.
pub const X25519_PUBLIC_KEY_LEN: usize = 32;

/// Size of an ML-KEM-768 encapsulation key in bytes.
pub const MLKEM768_ENCAPS_KEY_LEN: usize = 1184;

/// Size of an ML-KEM-768 ciphertext in bytes.
pub const MLKEM768_CIPHERTEXT_LEN: usize = 1088;

/// Size of a BLAKE3 MAC.
pub const MAC_LEN: usize = 32;

/// Domain separation context for the Tor client-auth key.
pub const KDF_CONTEXT_TOR_CLIENT_AUTH: &str = "phantomroom 2026 tor onion client auth v1";

/// Domain separation context for the transcript MAC.
pub const KDF_CONTEXT_TRANSCRIPT_MAC: &str = "phantomroom 2026 pq transcript mac v1";

/// Domain separation context for the SAS derivation.
pub const KDF_CONTEXT_SAS: &str = "phantomroom 2026 sas v1";

/// Domain separation context for the SPAKE2 output key.
pub const KDF_CONTEXT_PAKE_KEY: &str = "phantomroom 2026 spake2 key v1";

/// Domain separation context for the hybrid root key.
pub const KDF_CONTEXT_ROOT_KEY: &str = "phantomroom 2026 handshake root v1";

/// Sixteen distinct emoji used for the SAS.
pub const SAS_EMOJI: [&str; 16] = [
    "🦊", "🐼", "🦉", "🐙", "🦁", "🐸", "🦄", "🐝", "🦋", "🐢", "🦕", "🐳", "🦔", "🐧", "🦎", "🐬",
];

/// Opaque SPAKE2 state; single-use.
pub struct PakeState(Spake2<Ed25519Group>);

/// Starts the SPAKE2 `A` role (Host).
pub fn pake_start_a(pake_secret: &[u8; 32], id_a: &[u8], id_b: &[u8]) -> (PakeState, Vec<u8>) {
    let (state, message) = Spake2::<Ed25519Group>::start_a(
        &Password::new(pake_secret),
        &Identity::new(id_a),
        &Identity::new(id_b),
    );
    (PakeState(state), message)
}

/// Starts the SPAKE2 `B` role (Joiner).
pub fn pake_start_b(pake_secret: &[u8; 32], id_a: &[u8], id_b: &[u8]) -> (PakeState, Vec<u8>) {
    let (state, message) = Spake2::<Ed25519Group>::start_b(
        &Password::new(pake_secret),
        &Identity::new(id_a),
        &Identity::new(id_b),
    );
    (PakeState(state), message)
}

/// Completes SPAKE2 and derives the 256-bit `K_pake`.
pub fn pake_finish(
    state: PakeState,
    peer_message: &[u8],
) -> Result<Zeroizing<[u8; 32]>, HandshakeError> {
    let mut raw = state
        .0
        .finish(peer_message)
        .map_err(|_| HandshakeError::PakeFailed)?;
    let key = blake3::derive_key(KDF_CONTEXT_PAKE_KEY, &raw);
    raw.zeroize();
    Ok(Zeroizing::new(key))
}

/// Deterministic Tor v3 client-auth X25519 keypair derived from `K_pake`.
pub struct TorClientAuth {
    /// Secret X25519 key; zeroized on drop.
    pub secret: Zeroizing<[u8; 32]>,
    /// Public X25519 key.
    pub public: [u8; 32],
}

/// Derives the deterministic Tor v3 client-auth keypair from `K_pake`.
#[must_use]
pub fn derive_tor_client_auth(k_pake: &[u8; 32]) -> TorClientAuth {
    let mut derived = blake3::derive_key(KDF_CONTEXT_TOR_CLIENT_AUTH, k_pake);
    let secret = StaticSecret::from(derived);
    let public = PublicKey::from(&secret);
    derived.zeroize();
    TorClientAuth {
        secret: Zeroizing::new(secret.to_bytes()),
        public: public.to_bytes(),
    }
}

/// First handshake message (initiator -> responder).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandshakeInit {
    /// Ephemeral X25519 public key.
    pub x25519_public: [u8; X25519_PUBLIC_KEY_LEN],
    /// ML-KEM-768 encapsulation key (1184 bytes).
    pub mlkem_ek: Vec<u8>,
    /// BLAKE3 MAC keyed by `K_pake`.
    pub mac: [u8; MAC_LEN],
}

/// Second handshake message (responder -> initiator).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandshakeResp {
    /// Ephemeral X25519 public key.
    pub x25519_public: [u8; X25519_PUBLIC_KEY_LEN],
    /// ML-KEM-768 ciphertext (1088 bytes).
    pub mlkem_ct: Vec<u8>,
    /// BLAKE3 MAC keyed by `K_pake`.
    pub mac: [u8; MAC_LEN],
}

/// Initiator state kept between the two handshake messages.
pub struct InitiatorState {
    x_secret: EphemeralSecret,
    mlkem_dk: DecapsulationKey<MlKem768>,
    init: HandshakeInit,
    k_pake: Zeroizing<[u8; 32]>,
}

/// Shared handshake output.
pub struct HandshakeSecrets {
    /// Hybrid root key for the double ratchet.
    pub root_key: Zeroizing<[u8; 32]>,
    /// Human-verifiable SAS.
    pub sas: SasCode,
    /// Tor v3 client-auth keypair.
    pub tor_client_auth: TorClientAuth,
}

/// Six distinct emoji plus six digits derived from the handshake transcript.
#[derive(Clone, PartialEq, Eq)]
pub struct SasCode {
    emoji_indices: [u8; SAS_EMOJI_COUNT],
    digits: [u8; SAS_DIGITS],
}

impl std::fmt::Debug for SasCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SasCode").finish_non_exhaustive()
    }
}

impl SasCode {
    /// Validates externally supplied SAS components.
    #[must_use]
    pub fn new(emoji_indices: [u8; SAS_EMOJI_COUNT], digits: [u8; SAS_DIGITS]) -> Option<Self> {
        if !emoji_indices
            .iter()
            .all(|index| usize::from(*index) < SAS_EMOJI.len())
            || !digits.iter().all(|digit| *digit < 10)
        {
            return None;
        }
        for first in 0..emoji_indices.len() {
            for second in (first + 1)..emoji_indices.len() {
                if emoji_indices[first] == emoji_indices[second] {
                    return None;
                }
            }
        }
        Some(Self {
            emoji_indices,
            digits,
        })
    }

    /// Resolves the six emoji strings.
    #[must_use]
    pub fn emoji(&self) -> [&'static str; SAS_EMOJI_COUNT] {
        std::array::from_fn(|index| SAS_EMOJI[usize::from(self.emoji_indices[index])])
    }

    /// Formats the numeric SAS as exactly six digits.
    #[must_use]
    pub fn digits_string(&self) -> String {
        let mut out = String::with_capacity(SAS_DIGITS);
        for digit in self.digits {
            out.push(char::from(b'0' + digit));
        }
        out
    }

    /// Constant-time comparison of two SAS codes.
    #[must_use]
    pub fn ct_eq(&self, other: &Self) -> bool {
        let emoji = self
            .emoji_indices
            .as_slice()
            .ct_eq(other.emoji_indices.as_slice());
        let digits = self.digits.as_slice().ct_eq(other.digits.as_slice());
        bool::from(emoji & digits)
    }
}

/// Starts the initiator side of the hybrid tunnel handshake.
#[must_use]
pub fn handshake_initiator_start(k_pake: &[u8; 32]) -> (InitiatorState, HandshakeInit) {
    let x_secret = EphemeralSecret::random();
    let x_public = PublicKey::from(&x_secret);
    let (mlkem_dk, ek_bytes) = pq::generate_keypair();
    let mac = compute_init_mac(k_pake, &x_public.to_bytes(), &ek_bytes);
    let init = HandshakeInit {
        x25519_public: x_public.to_bytes(),
        mlkem_ek: ek_bytes,
        mac,
    };
    (
        InitiatorState {
            x_secret,
            mlkem_dk,
            init: init.clone(),
            k_pake: Zeroizing::new(*k_pake),
        },
        init,
    )
}

/// Responder side: verifies the init MAC, encapsulates ML-KEM and returns the
/// response plus its own root key/SAS.
pub fn handshake_responder_respond(
    k_pake: &[u8; 32],
    init: &HandshakeInit,
) -> Result<(HandshakeSecrets, HandshakeResp), HandshakeError> {
    verify_init_mac(k_pake, init)?;

    let x_secret = EphemeralSecret::random();
    let x_public = PublicKey::from(&x_secret);

    let ek = pq::parse_encapsulation_key(&init.mlkem_ek).ok_or(HandshakeError::InvalidKemKey)?;
    let (ct_bytes, mlkem_shared_bytes) = pq::encapsulate(&ek);
    let mlkem_shared = Zeroizing::new(mlkem_shared_bytes);

    let mac = compute_resp_mac(k_pake, init, &x_public.to_bytes(), &ct_bytes);
    let resp = HandshakeResp {
        x25519_public: x_public.to_bytes(),
        mlkem_ct: ct_bytes,
        mac,
    };

    let x_shared = Zeroizing::new(
        pq::x25519_shared(x_secret, init.x25519_public)
            .ok_or(HandshakeError::InvalidX25519Key)?,
    );

    let root_key = derive_root_key(k_pake, &x_shared, &mlkem_shared, init, &resp);

    let sas = derive_sas(&root_key);
    let tor_client_auth = derive_tor_client_auth(k_pake);
    Ok((
        HandshakeSecrets {
            root_key,
            sas,
            tor_client_auth,
        },
        resp,
    ))
}

/// Initiator side: verifies the response MAC and derives the same root key/SAS.
pub fn handshake_initiator_finish(
    state: InitiatorState,
    resp: &HandshakeResp,
) -> Result<HandshakeSecrets, HandshakeError> {
    verify_resp_mac(&state.k_pake, &state.init, resp)?;

    let InitiatorState {
        x_secret,
        mlkem_dk,
        init,
        k_pake,
    } = state;

    let mlkem_shared = Zeroizing::new(
        pq::decapsulate(&mlkem_dk, &resp.mlkem_ct).ok_or(HandshakeError::InvalidKemKey)?,
    );
    let x_shared = Zeroizing::new(
        pq::x25519_shared(x_secret, resp.x25519_public)
            .ok_or(HandshakeError::InvalidX25519Key)?,
    );

    let root_key = derive_root_key(&k_pake, &x_shared, &mlkem_shared, &init, resp);

    let sas = derive_sas(&root_key);
    let tor_client_auth = derive_tor_client_auth(&k_pake);
    Ok(HandshakeSecrets {
        root_key,
        sas,
        tor_client_auth,
    })
}

fn compute_init_mac(k_pake: &[u8; 32], x_public: &[u8; 32], ek: &[u8]) -> [u8; MAC_LEN] {
    let mut key = blake3::derive_key(KDF_CONTEXT_TRANSCRIPT_MAC, k_pake);
    let mut hasher = blake3::Hasher::new_keyed(&key);
    hasher.update(b"phantomroom-init-v1");
    hasher.update(x_public);
    hasher.update(&(ek.len() as u64).to_le_bytes());
    hasher.update(ek);
    key.zeroize();
    *hasher.finalize().as_bytes()
}

fn compute_resp_mac(
    k_pake: &[u8; 32],
    init: &HandshakeInit,
    x_public: &[u8; 32],
    ct: &[u8],
) -> [u8; MAC_LEN] {
    let mut key = blake3::derive_key(KDF_CONTEXT_TRANSCRIPT_MAC, k_pake);
    let mut hasher = blake3::Hasher::new_keyed(&key);
    hasher.update(b"phantomroom-resp-v1");
    hasher.update(&init.x25519_public);
    hasher.update(&(init.mlkem_ek.len() as u64).to_le_bytes());
    hasher.update(&init.mlkem_ek);
    hasher.update(&init.mac);
    hasher.update(x_public);
    hasher.update(&(ct.len() as u64).to_le_bytes());
    hasher.update(ct);
    key.zeroize();
    *hasher.finalize().as_bytes()
}

fn verify_init_mac(k_pake: &[u8; 32], init: &HandshakeInit) -> Result<(), HandshakeError> {
    let expected = compute_init_mac(k_pake, &init.x25519_public, &init.mlkem_ek);
    if bool::from(expected.as_slice().ct_eq(init.mac.as_slice())) {
        Ok(())
    } else {
        Err(HandshakeError::MacMismatch)
    }
}

fn verify_resp_mac(
    k_pake: &[u8; 32],
    init: &HandshakeInit,
    resp: &HandshakeResp,
) -> Result<(), HandshakeError> {
    let expected = compute_resp_mac(k_pake, init, &resp.x25519_public, &resp.mlkem_ct);
    if bool::from(expected.as_slice().ct_eq(resp.mac.as_slice())) {
        Ok(())
    } else {
        Err(HandshakeError::MacMismatch)
    }
}

fn transcript_hash(init: &HandshakeInit, resp: &HandshakeResp) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"phantomroom-handshake-transcript-v1");
    hasher.update(&init.x25519_public);
    hasher.update(&(init.mlkem_ek.len() as u64).to_le_bytes());
    hasher.update(&init.mlkem_ek);
    hasher.update(&init.mac);
    hasher.update(&resp.x25519_public);
    hasher.update(&(resp.mlkem_ct.len() as u64).to_le_bytes());
    hasher.update(&resp.mlkem_ct);
    hasher.update(&resp.mac);
    *hasher.finalize().as_bytes()
}

fn derive_root_key(
    k_pake: &[u8; 32],
    x_shared: &[u8; 32],
    mlkem_shared: &[u8; 32],
    init: &HandshakeInit,
    resp: &HandshakeResp,
) -> Zeroizing<[u8; 32]> {
    let transcript = transcript_hash(init, resp);
    let mut material = Vec::with_capacity(32 * 4);
    material.extend_from_slice(k_pake);
    material.extend_from_slice(x_shared);
    material.extend_from_slice(mlkem_shared);
    material.extend_from_slice(&transcript);
    let root = blake3::derive_key(KDF_CONTEXT_ROOT_KEY, &material);
    material.zeroize();
    Zeroizing::new(root)
}

fn derive_sas(root_key: &[u8; 32]) -> SasCode {
    let mut hasher = blake3::Hasher::new();
    hasher.update(KDF_CONTEXT_SAS.as_bytes());
    hasher.update(root_key);
    let mut reader = hasher.finalize_xof();

    let mut pool: [u8; SAS_EMOJI.len()] = std::array::from_fn(|index| index as u8);
    for index in 0..SAS_EMOJI_COUNT {
        let remaining = SAS_EMOJI.len() - index;
        let pick = index + uniform_index(&mut reader, remaining as u8);
        pool.swap(index, pick);
    }
    let emoji_indices = std::array::from_fn(|index| pool[index]);
    let digits = std::array::from_fn(|_| uniform_index(&mut reader, 10) as u8);

    SasCode {
        emoji_indices,
        digits,
    }
}

fn uniform_index(reader: &mut blake3::OutputReader, bound: u8) -> usize {
    let limit = 256 - (256 % usize::from(bound));
    loop {
        let mut byte = [0u8; 1];
        std::io::Read::read_exact(reader, &mut byte).expect("BLAKE3 XOF is exhaustive");
        let value = usize::from(byte[0]);
        if value < limit {
            return value % usize::from(bound);
        }
    }
}

/// Handshake failures.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum HandshakeError {
    #[error("SPAKE2 exchange failed")]
    PakeFailed,
    #[error("transcript MAC verification failed")]
    MacMismatch,
    #[error("invalid ML-KEM-768 key material")]
    InvalidKemKey,
    #[error("invalid X25519 public key")]
    InvalidX25519Key,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sas_has_six_distinct_emoji_and_six_digits() {
        let sas = derive_sas(&[0x77u8; 32]);
        assert_eq!(sas.emoji().len(), SAS_EMOJI_COUNT);
        assert_eq!(sas.digits_string().len(), SAS_DIGITS);
        assert!(sas.digits.iter().all(|digit| *digit < 10));
        let mut seen = std::collections::HashSet::new();
        for index in sas.emoji_indices {
            assert!(seen.insert(index), "emoji indices must be distinct");
        }
        assert!(sas.ct_eq(&sas));
        assert!(SasCode::new(sas.emoji_indices, sas.digits).is_some());
        assert!(SasCode::new([0, 0, 2, 3, 4, 5], [0; 6]).is_none());
        assert!(SasCode::new([0, 1, 2, 3, 4, 16], [0; 6]).is_none());
        assert!(SasCode::new([0, 1, 2, 3, 4, 5], [10; 6]).is_none());
    }

    #[test]
    fn tor_client_auth_is_deterministic() {
        let key = [0x21u8; 32];
        let first = derive_tor_client_auth(&key);
        let second = derive_tor_client_auth(&key);
        assert_eq!(first.public, second.public);
        assert_eq!(&*first.secret, &*second.secret);
        assert_ne!(first.public, [0u8; 32]);
    }
}
