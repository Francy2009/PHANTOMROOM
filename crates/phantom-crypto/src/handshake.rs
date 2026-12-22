//! Hybrid post-quantum handshake and SAS derivation.
//!
//! Flow:
//!
//! 1. SPAKE2 over `Ed25519Group` derives `K_pake` from the room code;
//! 2. `K_pake` deterministically derives the X25519 key used for Tor v3
//!    `KS_tor_client_auth`;
//! 3. the tunnel performs an ephemeral X25519 + ML-KEM-768 exchange
//!    authenticated by a BLAKE3 MAC over the full transcript;
//! 4. the initiator commits to a random nonce in its first message and opens
//!    it only after receiving the responder's nonce;
//! 5. both peers derive six distinct emoji and a six-digit SAS from the root
//!    key and both nonces, which the humans compare out of band.
//!
//! # Why the commitment
//!
//! The SAS carries about 42 bits, far too few to resist an offline search.
//! Without step 4, a man in the middle who knows the room code could complete
//! one side, then try responses for the other side offline until both SAS
//! collide. With the commitment each side of the attack is fixed before the
//! last honest nonce is known, so an attempt succeeds with probability
//! about 2^-42 whatever the computing power. A Tamarin model of this handshake
//! is in `formal/`; its lemmas are **not proven yet** (see its header).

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
pub const KDF_CONTEXT_SAS: &str = "phantomroom 2026 sas v2";

/// Domain separation context for the commitment to the initiator's nonce.
pub const KDF_CONTEXT_SAS_COMMITMENT: &str = "phantomroom 2026 sas commitment v1";

/// Size of the SAS nonces in bytes.
pub const SAS_NONCE_LEN: usize = 32;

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
    /// Commitment to the initiator's SAS nonce.
    pub sas_commitment: [u8; 32],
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
    /// Responder's SAS nonce.
    pub sas_nonce: [u8; SAS_NONCE_LEN],
    /// BLAKE3 MAC keyed by `K_pake`.
    pub mac: [u8; MAC_LEN],
}

/// Third handshake message (initiator -> responder): opens the commitment.
///
/// It needs no MAC: only the committed nonce is accepted, and the commitment
/// is covered by the MACs of both previous messages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandshakeReveal {
    /// Initiator's SAS nonce.
    pub sas_nonce: [u8; SAS_NONCE_LEN],
}

/// Initiator state kept between the two handshake messages.
pub struct InitiatorState {
    x_secret: EphemeralSecret,
    mlkem_dk: DecapsulationKey<MlKem768>,
    init: HandshakeInit,
    sas_nonce: Zeroizing<[u8; SAS_NONCE_LEN]>,
    k_pake: Zeroizing<[u8; 32]>,
}

/// Responder state kept until the initiator opens its commitment.
pub struct ResponderState {
    root_key: Zeroizing<[u8; 32]>,
    sas_commitment: [u8; 32],
    sas_nonce: [u8; SAS_NONCE_LEN],
    tor_client_auth: TorClientAuth,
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
    let sas_nonce = Zeroizing::new(rand::random::<[u8; SAS_NONCE_LEN]>());
    let sas_commitment = commit_sas_nonce(&sas_nonce);
    let mac = compute_init_mac(k_pake, &x_public.to_bytes(), &ek_bytes, &sas_commitment);
    let init = HandshakeInit {
        x25519_public: x_public.to_bytes(),
        mlkem_ek: ek_bytes,
        sas_commitment,
        mac,
    };
    (
        InitiatorState {
            x_secret,
            mlkem_dk,
            init: init.clone(),
            sas_nonce,
            k_pake: Zeroizing::new(*k_pake),
        },
        init,
    )
}

/// Responder side: verifies the init MAC, encapsulates ML-KEM and returns the
/// response plus the state awaiting the initiator's nonce.
///
/// No SAS exists yet: call [`handshake_responder_finish`] with the third
/// message.
pub fn handshake_responder_respond(
    k_pake: &[u8; 32],
    init: &HandshakeInit,
) -> Result<(ResponderState, HandshakeResp), HandshakeError> {
    verify_init_mac(k_pake, init)?;

    let x_secret = EphemeralSecret::random();
    let x_public = PublicKey::from(&x_secret);

    let ek = pq::parse_encapsulation_key(&init.mlkem_ek).ok_or(HandshakeError::InvalidKemKey)?;
    let (ct_bytes, mlkem_shared_bytes) = pq::encapsulate(&ek);
    let mlkem_shared = Zeroizing::new(mlkem_shared_bytes);

    let sas_nonce = rand::random::<[u8; SAS_NONCE_LEN]>();
    let mac = compute_resp_mac(k_pake, init, &x_public.to_bytes(), &ct_bytes, &sas_nonce);
    let resp = HandshakeResp {
        x25519_public: x_public.to_bytes(),
        mlkem_ct: ct_bytes,
        sas_nonce,
        mac,
    };

    let x_shared = Zeroizing::new(
        pq::x25519_shared(x_secret, init.x25519_public).ok_or(HandshakeError::InvalidX25519Key)?,
    );

    let root_key = derive_root_key(k_pake, &x_shared, &mlkem_shared, init, &resp);

    Ok((
        ResponderState {
            root_key,
            sas_commitment: init.sas_commitment,
            sas_nonce,
            tor_client_auth: derive_tor_client_auth(k_pake),
        },
        resp,
    ))
}

/// Responder side: checks the opened commitment and derives the SAS.
pub fn handshake_responder_finish(
    state: ResponderState,
    reveal: &HandshakeReveal,
) -> Result<HandshakeSecrets, HandshakeError> {
    let expected = commit_sas_nonce(&reveal.sas_nonce);
    if !bool::from(expected.as_slice().ct_eq(state.sas_commitment.as_slice())) {
        return Err(HandshakeError::CommitmentMismatch);
    }
    let sas = derive_sas(&state.root_key, &reveal.sas_nonce, &state.sas_nonce);
    Ok(HandshakeSecrets {
        root_key: state.root_key,
        sas,
        tor_client_auth: state.tor_client_auth,
    })
}

/// Initiator side: verifies the response MAC, derives the same root key/SAS
/// and opens the commitment.
///
/// The returned [`HandshakeReveal`] must be sent to the responder. It may only
/// be produced here, once the responder's nonce is fixed.
pub fn handshake_initiator_finish(
    state: InitiatorState,
    resp: &HandshakeResp,
) -> Result<(HandshakeSecrets, HandshakeReveal), HandshakeError> {
    verify_resp_mac(&state.k_pake, &state.init, resp)?;

    let InitiatorState {
        x_secret,
        mlkem_dk,
        init,
        sas_nonce,
        k_pake,
    } = state;

    let mlkem_shared = Zeroizing::new(
        pq::decapsulate(&mlkem_dk, &resp.mlkem_ct).ok_or(HandshakeError::InvalidKemKey)?,
    );
    let x_shared = Zeroizing::new(
        pq::x25519_shared(x_secret, resp.x25519_public).ok_or(HandshakeError::InvalidX25519Key)?,
    );

    let root_key = derive_root_key(&k_pake, &x_shared, &mlkem_shared, &init, resp);

    let sas = derive_sas(&root_key, &sas_nonce, &resp.sas_nonce);
    let tor_client_auth = derive_tor_client_auth(&k_pake);
    Ok((
        HandshakeSecrets {
            root_key,
            sas,
            tor_client_auth,
        },
        HandshakeReveal {
            sas_nonce: *sas_nonce,
        },
    ))
}

fn commit_sas_nonce(nonce: &[u8; SAS_NONCE_LEN]) -> [u8; 32] {
    blake3::derive_key(KDF_CONTEXT_SAS_COMMITMENT, nonce)
}

fn compute_init_mac(
    k_pake: &[u8; 32],
    x_public: &[u8; 32],
    ek: &[u8],
    sas_commitment: &[u8; 32],
) -> [u8; MAC_LEN] {
    let mut key = blake3::derive_key(KDF_CONTEXT_TRANSCRIPT_MAC, k_pake);
    let mut hasher = blake3::Hasher::new_keyed(&key);
    hasher.update(b"phantomroom-init-v2");
    hasher.update(x_public);
    hasher.update(&(ek.len() as u64).to_le_bytes());
    hasher.update(ek);
    hasher.update(sas_commitment);
    key.zeroize();
    *hasher.finalize().as_bytes()
}

fn compute_resp_mac(
    k_pake: &[u8; 32],
    init: &HandshakeInit,
    x_public: &[u8; 32],
    ct: &[u8],
    sas_nonce: &[u8; SAS_NONCE_LEN],
) -> [u8; MAC_LEN] {
    let mut key = blake3::derive_key(KDF_CONTEXT_TRANSCRIPT_MAC, k_pake);
    let mut hasher = blake3::Hasher::new_keyed(&key);
    hasher.update(b"phantomroom-resp-v2");
    hasher.update(&init.x25519_public);
    hasher.update(&(init.mlkem_ek.len() as u64).to_le_bytes());
    hasher.update(&init.mlkem_ek);
    hasher.update(&init.sas_commitment);
    hasher.update(&init.mac);
    hasher.update(x_public);
    hasher.update(&(ct.len() as u64).to_le_bytes());
    hasher.update(ct);
    hasher.update(sas_nonce);
    key.zeroize();
    *hasher.finalize().as_bytes()
}

fn verify_init_mac(k_pake: &[u8; 32], init: &HandshakeInit) -> Result<(), HandshakeError> {
    let expected = compute_init_mac(
        k_pake,
        &init.x25519_public,
        &init.mlkem_ek,
        &init.sas_commitment,
    );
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
    let expected = compute_resp_mac(
        k_pake,
        init,
        &resp.x25519_public,
        &resp.mlkem_ct,
        &resp.sas_nonce,
    );
    if bool::from(expected.as_slice().ct_eq(resp.mac.as_slice())) {
        Ok(())
    } else {
        Err(HandshakeError::MacMismatch)
    }
}

fn transcript_hash(init: &HandshakeInit, resp: &HandshakeResp) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"phantomroom-handshake-transcript-v2");
    hasher.update(&init.x25519_public);
    hasher.update(&(init.mlkem_ek.len() as u64).to_le_bytes());
    hasher.update(&init.mlkem_ek);
    hasher.update(&init.sas_commitment);
    hasher.update(&init.mac);
    hasher.update(&resp.x25519_public);
    hasher.update(&(resp.mlkem_ct.len() as u64).to_le_bytes());
    hasher.update(&resp.mlkem_ct);
    hasher.update(&resp.sas_nonce);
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

fn derive_sas(
    root_key: &[u8; 32],
    initiator_nonce: &[u8; SAS_NONCE_LEN],
    responder_nonce: &[u8; SAS_NONCE_LEN],
) -> SasCode {
    let mut hasher = blake3::Hasher::new();
    hasher.update(KDF_CONTEXT_SAS.as_bytes());
    hasher.update(root_key);
    hasher.update(initiator_nonce);
    hasher.update(responder_nonce);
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
    #[error("SAS nonce does not match its commitment")]
    CommitmentMismatch,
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
        let sas = derive_sas(&[0x77u8; 32], &[1u8; 32], &[2u8; 32]);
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
    fn sas_depends_on_the_root_and_on_both_nonces() {
        let base = derive_sas(&[1u8; 32], &[2u8; 32], &[3u8; 32]);
        assert!(!base.ct_eq(&derive_sas(&[9u8; 32], &[2u8; 32], &[3u8; 32])));
        assert!(!base.ct_eq(&derive_sas(&[1u8; 32], &[9u8; 32], &[3u8; 32])));
        assert!(!base.ct_eq(&derive_sas(&[1u8; 32], &[2u8; 32], &[9u8; 32])));
        // Roles are not interchangeable.
        assert!(!base.ct_eq(&derive_sas(&[1u8; 32], &[3u8; 32], &[2u8; 32])));
    }

    #[test]
    fn only_the_committed_nonce_opens_the_handshake() {
        let key = [5u8; 32];
        let (initiator, init) = handshake_initiator_start(&key);
        let (responder, resp) = handshake_responder_respond(&key, &init).expect("respond");
        let (secrets, reveal) = handshake_initiator_finish(initiator, &resp).expect("finish");
        // The nonce is not visible before the third message.
        assert_ne!(init.sas_commitment, reveal.sas_nonce);
        let done = handshake_responder_finish(responder, &reveal).expect("open");
        assert!(done.sas.ct_eq(&secrets.sas));
        assert_eq!(*done.root_key, *secrets.root_key);

        let (_, init) = handshake_initiator_start(&key);
        let (responder, _) = handshake_responder_respond(&key, &init).expect("respond");
        assert!(matches!(
            handshake_responder_finish(responder, &reveal),
            Err(HandshakeError::CommitmentMismatch)
        ));
    }

    #[test]
    fn commitment_and_nonce_are_covered_by_the_macs() {
        let key = [5u8; 32];
        let (initiator, mut init) = handshake_initiator_start(&key);
        let (_, mut resp) = handshake_responder_respond(&key, &init).expect("respond");
        init.sas_commitment[0] ^= 1;
        assert!(matches!(
            handshake_responder_respond(&key, &init),
            Err(HandshakeError::MacMismatch)
        ));
        resp.sas_nonce[0] ^= 1;
        assert!(matches!(
            handshake_initiator_finish(initiator, &resp),
            Err(HandshakeError::MacMismatch)
        ));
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

    /// Gives SPAKE2 the bytes of a vector instead of random ones.
    struct FixedRng(std::vec::IntoIter<u8>);

    impl rand_core::RngCore for FixedRng {
        fn next_u32(&mut self) -> u32 {
            unimplemented!("SPAKE2 only fills buffers")
        }

        fn next_u64(&mut self) -> u64 {
            unimplemented!("SPAKE2 only fills buffers")
        }

        fn fill_bytes(&mut self, buffer: &mut [u8]) {
            for byte in buffer {
                *byte = self.0.next().expect("enough bytes in the vector");
            }
        }

        fn try_fill_bytes(&mut self, buffer: &mut [u8]) -> Result<(), rand_core::Error> {
            self.fill_bytes(buffer);
            Ok(())
        }
    }

    impl rand_core::CryptoRng for FixedRng {}

    #[test]
    fn spake2_matches_the_independent_reference() {
        use crate::vectors;

        let password = Password::new(vectors::array::<32>("code.pake_secret"));
        let host = Identity::new(b"phantomroom-host");
        let joiner = Identity::new(b"phantomroom-joiner");
        let rng = |name| FixedRng(vectors::bytes(name).into_iter());
        let (a, message_a) =
            Spake2::start_a_with_rng(&password, &host, &joiner, rng("pake.entropy_a"));
        let (b, message_b) =
            Spake2::start_b_with_rng(&password, &host, &joiner, rng("pake.entropy_b"));
        assert_eq!(message_a, vectors::bytes("pake.message_a"));
        assert_eq!(message_b, vectors::bytes("pake.message_b"));
        for (state, message) in [(a, message_b), (b, message_a)] {
            let key = pake_finish(PakeState(state), &message).expect("key");
            assert_eq!(*key, vectors::array("pake.key"));
        }
    }

    #[test]
    fn handshake_matches_the_independent_reference() {
        use crate::vectors;

        let k_pake: [u8; 32] = vectors::array("pake.key");
        let init_wire = vectors::bytes("handshake.init");
        let resp_wire = vectors::bytes("handshake.resp");
        let init: HandshakeInit = postcard::from_bytes(&init_wire).expect("init");
        let resp: HandshakeResp = postcard::from_bytes(&resp_wire).expect("resp");
        assert_eq!(postcard::to_allocvec(&init), Ok(init_wire));
        assert_eq!(postcard::to_allocvec(&resp), Ok(resp_wire));

        assert_eq!(verify_init_mac(&k_pake, &init), Ok(()));
        assert_eq!(verify_resp_mac(&k_pake, &init, &resp), Ok(()));
        let nonce_i = vectors::array("handshake.reveal");
        assert_eq!(commit_sas_nonce(&nonce_i), init.sas_commitment);

        let seed: [u8; 64] = vectors::array("handshake.mlkem_seed");
        let dk = DecapsulationKey::<MlKem768>::from_seed(seed.into());
        let kem_shared = pq::decapsulate(&dk, &resp.mlkem_ct).expect("decapsulate");
        assert_eq!(kem_shared, vectors::array("handshake.mlkem_shared"));
        let secret_i = vectors::array("handshake.x25519_secret_i");
        let secret_r = vectors::array("handshake.x25519_secret_r");
        let x_shared = pq::x25519_shared_bytes(&secret_i, resp.x25519_public).expect("X25519");
        assert_eq!(
            pq::x25519_shared_bytes(&secret_r, init.x25519_public),
            Some(x_shared)
        );

        let root = derive_root_key(&k_pake, &x_shared, &kem_shared, &init, &resp);
        assert_eq!(*root, vectors::array("handshake.root_key"));
        // What the two people read to each other.
        let sas = derive_sas(&root, &nonce_i, &resp.sas_nonce);
        assert_eq!(sas.emoji().concat(), vectors::text("handshake.sas_emoji"));
        assert_eq!(sas.digits_string(), vectors::text("handshake.sas_digits"));
        assert_eq!(
            derive_tor_client_auth(&k_pake).public,
            vectors::array("handshake.tor_auth_public")
        );
    }
}
