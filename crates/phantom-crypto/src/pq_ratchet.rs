//! Continuous post-quantum double ratchet for 4096-byte cells.
//!
//! The symmetric chain key advances with BLAKE3 for every single cell and the
//! used message key is zeroized immediately (immediate forward secrecy). Every
//! [`REKEY_INTERVAL_CELLS`] cells, or after [`REKEY_INTERVAL_SECS`] seconds, the
//! initiator emits a `0x03 RATCHET_KEM_INIT` cell and the responder answers
//! with `0x04 RATCHET_KEM_RESP`. A fresh X25519 + ML-KEM-768 shared secret is
//! mixed into the root key of both flows without pausing traffic.
//!
//! During a re-key both peers keep the previous receive chain as a fallback, so
//! cells already in flight under the old chain are still accepted. The old
//! chain is dropped as soon as a cell under the new chain authenticates.

use std::time::{Duration, Instant};

use ml_kem::{DecapsulationKey, MlKem768};
use x25519_dalek::{EphemeralSecret, PublicKey};
use zeroize::{Zeroize, Zeroizing};

use crate::aead;
use crate::handshake::{MLKEM768_CIPHERTEXT_LEN, MLKEM768_ENCAPS_KEY_LEN, X25519_PUBLIC_KEY_LEN};
use crate::pq;

/// Exact on-wire size of a PHANTOMROOM cell.
pub const CELL_WIRE_LEN: usize = 4096;

/// XChaCha20-Poly1305 nonce length.
pub const CELL_NONCE_LEN: usize = 24;

/// Poly1305 tag length.
pub const CELL_TAG_LEN: usize = 16;

/// Encrypted payload length (header included).
pub const CELL_CIPHERTEXT_LEN: usize = CELL_WIRE_LEN - CELL_NONCE_LEN - CELL_TAG_LEN;

/// Plaintext header length: `cell_type(1) + payload_len(2) + stream_id(4)`.
pub const CELL_HEADER_LEN: usize = 7;

/// Maximum data bytes carried by one cell.
pub const CELL_DATA_LEN: usize = CELL_CIPHERTEXT_LEN - CELL_HEADER_LEN;

/// Cell type: cryptographic noise.
pub const CELL_CHAFF: u8 = 0x00;
/// Cell type: SAS confirmation.
pub const CELL_SAS_CONFIRM: u8 = 0x01;
/// Cell type: ephemeral chat message.
pub const CELL_CHAT_MSG: u8 = 0x02;
/// Cell type: X25519 pk + ML-KEM-768 ek (1216 bytes).
pub const CELL_RATCHET_KEM_INIT: u8 = 0x03;
/// Cell type: X25519 pk + ML-KEM-768 ct (1120 bytes).
pub const CELL_RATCHET_KEM_RESP: u8 = 0x04;
/// Cell type: sanitised file metadata + total BLAKE3 hash.
pub const CELL_FILE_OFFER: u8 = 0x10;
/// Cell type: file transfer accepted.
pub const CELL_FILE_ACCEPT: u8 = 0x11;
/// Cell type: file transfer rejected.
pub const CELL_FILE_REJECT: u8 = 0x12;
/// Cell type: up to 4049 bytes of file payload.
pub const CELL_FILE_CHUNK: u8 = 0x13;
/// Cell type: file transfer complete.
pub const CELL_FILE_COMPLETE: u8 = 0x14;
/// Cell type: panic wipe.
pub const CELL_PANIC_WIPE: u8 = 0xFF;

/// Number of cells between automatic ML-KEM re-encapsulations.
pub const REKEY_INTERVAL_CELLS: u64 = 256;

/// Maximum time between automatic ML-KEM re-encapsulations.
pub const REKEY_INTERVAL_SECS: u64 = 60;

/// Domain separation context for chain-key advancement.
pub const KDF_CONTEXT_CHAIN: &str = "phantomroom 2026 ratchet chain v1";

/// Domain separation context for per-cell message keys.
pub const KDF_CONTEXT_MESSAGE: &str = "phantomroom 2026 ratchet message key v1";

/// Domain separation context for the initiator -> responder chain.
pub const KDF_CONTEXT_CHAIN_I2R: &str = "phantomroom 2026 ratchet chain i2r v1";

/// Domain separation context for the responder -> initiator chain.
pub const KDF_CONTEXT_CHAIN_R2I: &str = "phantomroom 2026 ratchet chain r2i v1";

/// Domain separation context for root-key mixing.
pub const KDF_CONTEXT_ROOT: &str = "phantomroom 2026 ratchet root v1";

/// Domain separation context for the re-key transcript.
pub const KDF_CONTEXT_REKEY_TRANSCRIPT: &str = "phantomroom 2026 ratchet rekey transcript v1";

const CELL_AAD: &[u8] = b"phantomroom-ratchet-cell-v1";
const INIT_PAYLOAD_LEN: usize = X25519_PUBLIC_KEY_LEN + MLKEM768_ENCAPS_KEY_LEN;
const RESP_PAYLOAD_LEN: usize = X25519_PUBLIC_KEY_LEN + MLKEM768_CIPHERTEXT_LEN;

/// A decoded cell body (before AEAD protection).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RatchetCell {
    /// Cell discriminator.
    pub cell_type: u8,
    /// Logical stream identifier.
    pub stream_id: u32,
    /// Payload bytes; never longer than [`CELL_DATA_LEN`].
    pub payload: Vec<u8>,
}

impl RatchetCell {
    /// Builds a cell, validating the payload capacity.
    pub fn new(cell_type: u8, stream_id: u32, payload: Vec<u8>) -> Result<Self, RatchetError> {
        if payload.len() > CELL_DATA_LEN {
            return Err(RatchetError::PayloadTooLarge(payload.len()));
        }
        Ok(Self {
            cell_type,
            stream_id,
            payload,
        })
    }

    /// Serialises the fixed-size plaintext body (4056 bytes, zero padded).
    pub fn encode_plaintext(&self) -> Result<[u8; CELL_CIPHERTEXT_LEN], RatchetError> {
        if self.payload.len() > CELL_DATA_LEN {
            return Err(RatchetError::PayloadTooLarge(self.payload.len()));
        }
        let mut out = [0u8; CELL_CIPHERTEXT_LEN];
        out[0] = self.cell_type;
        let payload_len = u16::try_from(self.payload.len())
            .map_err(|_| RatchetError::PayloadTooLarge(self.payload.len()))?;
        out[1..3].copy_from_slice(&payload_len.to_le_bytes());
        out[3..7].copy_from_slice(&self.stream_id.to_le_bytes());
        out[CELL_HEADER_LEN..CELL_HEADER_LEN + self.payload.len()].copy_from_slice(&self.payload);
        Ok(out)
    }

    /// Parses a fixed-size plaintext body.
    pub fn decode_plaintext(bytes: &[u8]) -> Result<Self, RatchetError> {
        if bytes.len() != CELL_CIPHERTEXT_LEN {
            return Err(RatchetError::InvalidCellLength {
                expected: CELL_CIPHERTEXT_LEN,
                got: bytes.len(),
            });
        }
        let cell_type = bytes[0];
        let payload_len = usize::from(u16::from_le_bytes([bytes[1], bytes[2]]));
        if payload_len > CELL_DATA_LEN {
            return Err(RatchetError::InvalidPayloadLength(payload_len));
        }
        let stream_id = u32::from_le_bytes([bytes[3], bytes[4], bytes[5], bytes[6]]);
        let payload = bytes[CELL_HEADER_LEN..CELL_HEADER_LEN + payload_len].to_vec();
        Ok(Self {
            cell_type,
            stream_id,
            payload,
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    Initiator,
    Responder,
}

struct ChainState {
    chain_key: Zeroizing<[u8; 32]>,
}

impl ChainState {
    fn new(chain_key: Zeroizing<[u8; 32]>) -> Self {
        Self { chain_key }
    }

    fn derive_message(&self) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
        let message = blake3::derive_key(KDF_CONTEXT_MESSAGE, &self.chain_key[..]);
        let next = blake3::derive_key(KDF_CONTEXT_CHAIN, &self.chain_key[..]);
        (Zeroizing::new(message), Zeroizing::new(next))
    }

    fn commit(&mut self, next: Zeroizing<[u8; 32]>) {
        self.chain_key = next;
    }
}

struct RecvState {
    primary: ChainState,
    previous: Option<ChainState>,
}

impl RecvState {
    fn new(primary: ChainState) -> Self {
        Self {
            primary,
            previous: None,
        }
    }

    fn try_decrypt(&mut self, wire: &[u8]) -> Result<[u8; CELL_CIPHERTEXT_LEN], RatchetError> {
        if let Some((plaintext, next)) = decrypt_with_chain(&self.primary, wire) {
            self.primary.commit(next);
            self.previous = None;
            return Ok(plaintext);
        }
        if let Some(previous) = self.previous.as_mut() {
            if let Some((plaintext, next)) = decrypt_with_chain(previous, wire) {
                previous.commit(next);
                return Ok(plaintext);
            }
        }
        Err(RatchetError::AuthenticationFailed)
    }

    fn switch_to(&mut self, new_primary: ChainState) {
        let old = std::mem::replace(&mut self.primary, new_primary);
        self.previous = Some(old);
    }
}

struct InitiatorRekey {
    x_secret: EphemeralSecret,
    mlkem_dk: DecapsulationKey<MlKem768>,
    init_wire: Vec<u8>,
}

/// Outcome of decrypting one wire cell.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecryptOutcome {
    /// Decrypted cell (control or data).
    pub cell: RatchetCell,
    /// Control cells the caller must send to the peer (re-key response).
    pub outgoing: Vec<Vec<u8>>,
}

/// Continuous PQ double ratchet.
pub struct PqDoubleRatchet {
    role: Role,
    root_key: Zeroizing<[u8; 32]>,
    send: ChainState,
    recv: RecvState,
    generation: u64,
    cells_since_rekey: u64,
    last_rekey: Instant,
    pending_rekey: Option<InitiatorRekey>,
}

impl PqDoubleRatchet {
    /// Creates the Host/initiator side from the hybrid handshake root key.
    #[must_use]
    pub fn new_initiator(root_key: [u8; 32]) -> Self {
        Self::new_with_role(root_key, Role::Initiator)
    }

    /// Creates the Joiner/responder side from the hybrid handshake root key.
    #[must_use]
    pub fn new_responder(root_key: [u8; 32]) -> Self {
        Self::new_with_role(root_key, Role::Responder)
    }

    fn new_with_role(root_key: [u8; 32], role: Role) -> Self {
        let (send_key, recv_key) = initial_chain_keys(&root_key, role);
        Self {
            role,
            root_key: Zeroizing::new(root_key),
            send: ChainState::new(send_key),
            recv: RecvState::new(ChainState::new(recv_key)),
            generation: 0,
            cells_since_rekey: 0,
            last_rekey: Instant::now(),
            pending_rekey: None,
        }
    }

    /// Number of completed re-key cycles.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Encrypts a cell. The returned vector may contain a re-key init cell
    /// followed by the data cell; the caller must send them in order.
    pub fn encrypt(&mut self, cell: &RatchetCell) -> Result<Vec<Vec<u8>>, RatchetError> {
        let mut outgoing = Vec::new();
        if self.should_rekey() {
            if let Some(init_wire) = self.start_rekey()? {
                outgoing.push(init_wire);
            }
        }

        let mut plaintext = cell.encode_plaintext()?;
        let wire = encrypt_with_chain(&mut self.send, &plaintext)?;
        plaintext[..].zeroize();
        outgoing.push(wire);
        self.cells_since_rekey = self.cells_since_rekey.saturating_add(1);
        Ok(outgoing)
    }

    /// Decrypts a cell and processes re-key control cells automatically.
    pub fn decrypt(&mut self, wire: &[u8]) -> Result<DecryptOutcome, RatchetError> {
        if wire.len() != CELL_WIRE_LEN {
            return Err(RatchetError::InvalidCellLength {
                expected: CELL_WIRE_LEN,
                got: wire.len(),
            });
        }
        let mut plaintext = self.recv.try_decrypt(wire)?;
        let cell = RatchetCell::decode_plaintext(&plaintext)?;
        plaintext[..].zeroize();

        let mut outgoing = Vec::new();
        match cell.cell_type {
            CELL_RATCHET_KEM_INIT => {
                if self.role != Role::Responder {
                    return Err(RatchetError::UnexpectedRekeyInit);
                }
                outgoing.push(self.respond_to_rekey(&cell.payload, wire)?);
            }
            CELL_RATCHET_KEM_RESP => {
                if self.role != Role::Initiator {
                    return Err(RatchetError::UnexpectedRekeyResponse);
                }
                self.complete_rekey(&cell.payload, wire)?;
            }
            _ => {}
        }
        Ok(DecryptOutcome { cell, outgoing })
    }

    fn should_rekey(&self) -> bool {
        self.role == Role::Initiator
            && self.pending_rekey.is_none()
            && (self.cells_since_rekey >= REKEY_INTERVAL_CELLS
                || self.last_rekey.elapsed() >= Duration::from_secs(REKEY_INTERVAL_SECS))
    }

    fn start_rekey(&mut self) -> Result<Option<Vec<u8>>, RatchetError> {
        if self.pending_rekey.is_some() {
            return Ok(None);
        }
        let x_secret = EphemeralSecret::random();
        let x_public = PublicKey::from(&x_secret);
        let (mlkem_dk, ek_bytes) = pq::generate_keypair();

        let mut payload = Vec::with_capacity(INIT_PAYLOAD_LEN);
        payload.extend_from_slice(x_public.as_bytes());
        payload.extend_from_slice(&ek_bytes);
        let init_cell = RatchetCell::new(CELL_RATCHET_KEM_INIT, 0, payload)?;
        let mut plaintext = init_cell.encode_plaintext()?;
        let init_wire = encrypt_with_chain(&mut self.send, &plaintext)?;
        plaintext[..].zeroize();

        self.pending_rekey = Some(InitiatorRekey {
            x_secret,
            mlkem_dk,
            init_wire: init_wire.clone(),
        });
        self.cells_since_rekey = 0;
        Ok(Some(init_wire))
    }

    fn respond_to_rekey(
        &mut self,
        payload: &[u8],
        init_wire: &[u8],
    ) -> Result<Vec<u8>, RatchetError> {
        let (init_x_public, ek_bytes) = split_rekey_init_payload(payload)?;
        let ek = pq::parse_encapsulation_key(ek_bytes).ok_or(RatchetError::InvalidKemKey)?;
        let (ct_bytes, mut mlkem_shared_bytes) = pq::encapsulate(&ek);

        let x_secret = EphemeralSecret::random();
        let x_public = PublicKey::from(&x_secret);
        let mut resp_payload = Vec::with_capacity(RESP_PAYLOAD_LEN);
        resp_payload.extend_from_slice(x_public.as_bytes());
        resp_payload.extend_from_slice(&ct_bytes);
        let resp_cell = RatchetCell::new(CELL_RATCHET_KEM_RESP, 0, resp_payload)?;
        let mut plaintext = resp_cell.encode_plaintext()?;
        let resp_wire = encrypt_with_chain(&mut self.send, &plaintext)?;
        plaintext[..].zeroize();

        let mut x_shared_bytes =
            pq::x25519_shared(x_secret, init_x_public).ok_or(RatchetError::InvalidX25519Key)?;

        let transcript = rekey_transcript(init_wire, &resp_wire);
        let new_root = mix_root(
            &self.root_key,
            &x_shared_bytes,
            &mlkem_shared_bytes,
            &transcript,
        );
        x_shared_bytes.zeroize();
        mlkem_shared_bytes.zeroize();

        let (send_key, recv_key) = initial_chain_keys(&new_root, self.role);
        self.send = ChainState::new(send_key);
        self.recv.switch_to(ChainState::new(recv_key));
        self.root_key = new_root;
        self.generation = self.generation.wrapping_add(1);
        self.last_rekey = Instant::now();
        Ok(resp_wire)
    }

    fn complete_rekey(&mut self, payload: &[u8], resp_wire: &[u8]) -> Result<(), RatchetError> {
        let (resp_x_public, ct_bytes) = split_rekey_resp_payload(payload)?;
        let pending = self
            .pending_rekey
            .take()
            .ok_or(RatchetError::UnexpectedRekeyResponse)?;
        let InitiatorRekey {
            x_secret,
            mlkem_dk,
            init_wire,
        } = pending;

        let mut mlkem_shared_bytes =
            pq::decapsulate(&mlkem_dk, ct_bytes).ok_or(RatchetError::InvalidKemKey)?;
        let mut x_shared_bytes =
            pq::x25519_shared(x_secret, resp_x_public).ok_or(RatchetError::InvalidX25519Key)?;

        let transcript = rekey_transcript(&init_wire, resp_wire);
        let new_root = mix_root(
            &self.root_key,
            &x_shared_bytes,
            &mlkem_shared_bytes,
            &transcript,
        );
        x_shared_bytes.zeroize();
        mlkem_shared_bytes.zeroize();

        let (send_key, recv_key) = initial_chain_keys(&new_root, self.role);
        self.send = ChainState::new(send_key);
        self.recv.switch_to(ChainState::new(recv_key));
        self.root_key = new_root;
        self.generation = self.generation.wrapping_add(1);
        self.last_rekey = Instant::now();
        Ok(())
    }
}

fn initial_chain_keys(
    root_key: &[u8; 32],
    role: Role,
) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let i2r = Zeroizing::new(blake3::derive_key(KDF_CONTEXT_CHAIN_I2R, root_key));
    let r2i = Zeroizing::new(blake3::derive_key(KDF_CONTEXT_CHAIN_R2I, root_key));
    match role {
        Role::Initiator => (i2r, r2i),
        Role::Responder => (r2i, i2r),
    }
}

fn encrypt_with_chain(
    chain: &mut ChainState,
    plaintext: &[u8; CELL_CIPHERTEXT_LEN],
) -> Result<Vec<u8>, RatchetError> {
    let (message_key, next) = chain.derive_message();
    let wire = encrypt_wire(&message_key, plaintext)?;
    chain.commit(next);
    Ok(wire)
}

fn decrypt_with_chain(
    chain: &ChainState,
    wire: &[u8],
) -> Option<([u8; CELL_CIPHERTEXT_LEN], Zeroizing<[u8; 32]>)> {
    let (message_key, next) = chain.derive_message();
    let plaintext = decrypt_wire(&message_key, wire).ok()?;
    Some((plaintext, next))
}

fn encrypt_wire(key: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>, RatchetError> {
    let wire = aead::seal(key, plaintext, CELL_AAD).ok_or(RatchetError::Crypto)?;
    if wire.len() != CELL_WIRE_LEN {
        return Err(RatchetError::InvalidCellLength {
            expected: CELL_WIRE_LEN,
            got: wire.len(),
        });
    }
    Ok(wire)
}

fn decrypt_wire(key: &[u8; 32], wire: &[u8]) -> Result<[u8; CELL_CIPHERTEXT_LEN], RatchetError> {
    if wire.len() != CELL_WIRE_LEN {
        return Err(RatchetError::InvalidCellLength {
            expected: CELL_WIRE_LEN,
            got: wire.len(),
        });
    }
    let mut plaintext =
        aead::open(key, wire, CELL_AAD).ok_or(RatchetError::AuthenticationFailed)?;
    if plaintext.len() != CELL_CIPHERTEXT_LEN {
        plaintext.zeroize();
        return Err(RatchetError::AuthenticationFailed);
    }
    let mut out = [0u8; CELL_CIPHERTEXT_LEN];
    out.copy_from_slice(&plaintext);
    plaintext.zeroize();
    Ok(out)
}

fn split_rekey_init_payload(payload: &[u8]) -> Result<([u8; 32], &[u8]), RatchetError> {
    if payload.len() != INIT_PAYLOAD_LEN {
        return Err(RatchetError::InvalidRekeyPayload);
    }
    let mut x_public = [0u8; 32];
    x_public.copy_from_slice(&payload[..32]);
    Ok((x_public, &payload[32..]))
}

fn split_rekey_resp_payload(payload: &[u8]) -> Result<([u8; 32], &[u8]), RatchetError> {
    if payload.len() != RESP_PAYLOAD_LEN {
        return Err(RatchetError::InvalidRekeyPayload);
    }
    let mut x_public = [0u8; 32];
    x_public.copy_from_slice(&payload[..32]);
    Ok((x_public, &payload[32..]))
}

fn rekey_transcript(init_wire: &[u8], resp_wire: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(KDF_CONTEXT_REKEY_TRANSCRIPT.as_bytes());
    hasher.update(&(init_wire.len() as u64).to_le_bytes());
    hasher.update(init_wire);
    hasher.update(&(resp_wire.len() as u64).to_le_bytes());
    hasher.update(resp_wire);
    *hasher.finalize().as_bytes()
}

fn mix_root(
    old_root: &[u8; 32],
    x_shared: &[u8; 32],
    mlkem_shared: &[u8; 32],
    transcript: &[u8; 32],
) -> Zeroizing<[u8; 32]> {
    let mut material = Vec::with_capacity(32 * 4);
    material.extend_from_slice(old_root);
    material.extend_from_slice(x_shared);
    material.extend_from_slice(mlkem_shared);
    material.extend_from_slice(transcript);
    let new_root = blake3::derive_key(KDF_CONTEXT_ROOT, &material);
    material.zeroize();
    Zeroizing::new(new_root)
}

/// Ratchet failures.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum RatchetError {
    #[error("cell authentication failed")]
    AuthenticationFailed,
    #[error("invalid cell length: expected {expected}, got {got}")]
    InvalidCellLength { expected: usize, got: usize },
    #[error("payload length {0} exceeds cell capacity")]
    PayloadTooLarge(usize),
    #[error("invalid payload length {0}")]
    InvalidPayloadLength(usize),
    #[error("ratchet crypto failure")]
    Crypto,
    #[error("invalid ML-KEM-768 key material")]
    InvalidKemKey,
    #[error("invalid X25519 public key")]
    InvalidX25519Key,
    #[error("unexpected re-key init")]
    UnexpectedRekeyInit,
    #[error("unexpected re-key response")]
    UnexpectedRekeyResponse,
    #[error("invalid re-key payload")]
    InvalidRekeyPayload,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cell_encoding_roundtrip_and_capacity() {
        let cell = RatchetCell::new(CELL_CHAT_MSG, 7, b"hello".to_vec()).expect("cell");
        let plaintext = cell.encode_plaintext().expect("encode");
        assert_eq!(plaintext.len(), CELL_CIPHERTEXT_LEN);
        let decoded = RatchetCell::decode_plaintext(&plaintext).expect("decode");
        assert_eq!(decoded, cell);

        assert!(matches!(
            RatchetCell::new(CELL_CHAT_MSG, 0, vec![0u8; CELL_DATA_LEN + 1]),
            Err(RatchetError::PayloadTooLarge(_))
        ));
        assert!(matches!(
            RatchetCell::decode_plaintext(&[0u8; 10]),
            Err(RatchetError::InvalidCellLength { .. })
        ));
    }

    #[test]
    fn wire_encryption_is_exactly_4096_bytes_and_rejects_tampering() {
        let key = [0x19u8; 32];
        let plaintext = [0x42u8; CELL_CIPHERTEXT_LEN];
        let wire = encrypt_wire(&key, &plaintext).expect("encrypt");
        assert_eq!(wire.len(), CELL_WIRE_LEN);
        assert_eq!(decrypt_wire(&key, &wire).expect("decrypt"), plaintext);

        let mut tampered = wire.clone();
        tampered[100] ^= 0x01;
        assert_eq!(
            decrypt_wire(&key, &tampered),
            Err(RatchetError::AuthenticationFailed)
        );
        assert_eq!(
            decrypt_wire(&key, &wire[..CELL_WIRE_LEN - 1]),
            Err(RatchetError::InvalidCellLength {
                expected: CELL_WIRE_LEN,
                got: CELL_WIRE_LEN - 1,
            })
        );
    }
}
