//! Continuous post-quantum double ratchet for 4096-byte cells.
//!
//! The symmetric chain key advances with BLAKE3 for every single cell and the
//! used message key is zeroized immediately (immediate forward secrecy). Every
//! [`REKEY_INTERVAL_CELLS`] cells, or after [`REKEY_INTERVAL_SECS`] seconds, the
//! initiator emits a `0x03 RATCHET_KEM_INIT` cell and the responder answers
//! with `0x04 RATCHET_KEM_RESP`. A fresh X25519 + ML-KEM-768 shared secret is
//! mixed into the root key of both flows without pausing traffic.
//!
//! During a re-key both peers keep the previous receive chain and a bounded
//! skipped-key window, so cells already in flight under the old chain are still
//! accepted without permitting unbounded reordering or replay.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use ml_kem::{DecapsulationKey, MlKem768};
use x25519_dalek::{PublicKey, StaticSecret};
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

/// Domain separation context for the retained re-key root.
pub const KDF_CONTEXT_REKEY_ROOT: &str = "phantomroom 2026 ratchet rekey root v1";

/// Domain separation context for fresh chain seeds.
pub const KDF_CONTEXT_CHAIN_SEED: &str = "phantomroom 2026 ratchet chain seed v1";

/// Domain separation context for the re-key transcript.
pub const KDF_CONTEXT_REKEY_TRANSCRIPT: &str = "phantomroom 2026 ratchet rekey transcript v1";

/// Maximum out-of-order message keys retained per receive chain.
pub const MAX_SKIPPED_MESSAGE_KEYS: usize = 32;

/// Number of later cells a skipped message key may wait for its cell.
///
/// The transports (TCP, Tor streams) are reliable and ordered, so the only
/// legitimate reordering comes from the local scheduler (a re-key response or
/// an urgent cell overtaking an already encrypted cell) and spans one or two
/// positions. A skipped key that is still unused after this many newer cells
/// on the same chain means a cell was removed from the stream: an active
/// network attacker silently deleting traffic. The ratchet then fails with
/// [`RatchetError::CellLossDetected`] instead of hiding the gap.
///
/// The same bound limits how long the previous receive chain survives a
/// re-key, so its keys do not linger in memory (forward secrecy).
pub const REORDER_GRACE_CELLS: u64 = 8;

/// Maximum time allowed for a re-key response.
pub const REKEY_TIMEOUT_SECS: u64 = 30;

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
    index: u64,
}

impl ChainState {
    fn new(chain_key: Zeroizing<[u8; 32]>) -> Self {
        Self {
            chain_key,
            index: 0,
        }
    }

    fn message_key(&self) -> Zeroizing<[u8; 32]> {
        let mut material = Zeroizing::new([0u8; 40]);
        material[..32].copy_from_slice(&self.chain_key[..]);
        material[32..].copy_from_slice(&self.index.to_le_bytes());
        Zeroizing::new(blake3::derive_key(KDF_CONTEXT_MESSAGE, &material[..]))
    }

    fn advance(&self) -> Self {
        Self {
            chain_key: Zeroizing::new(blake3::derive_key(KDF_CONTEXT_CHAIN, &self.chain_key[..])),
            index: self.index.wrapping_add(1),
        }
    }
}

struct RecvChain {
    state: ChainState,
    /// `(chain index, message key)` of cells not yet received.
    skipped: VecDeque<(u64, Zeroizing<[u8; 32]>)>,
}

impl RecvChain {
    fn new(state: ChainState) -> Self {
        Self {
            state,
            skipped: VecDeque::new(),
        }
    }

    /// `true` when a skipped key has waited longer than the reorder grace.
    fn has_stale_skipped(&self) -> bool {
        self.skipped
            .iter()
            .any(|(index, _)| index.saturating_add(REORDER_GRACE_CELLS) < self.state.index)
    }
}

#[derive(Clone, Copy)]
enum ChainSelection {
    Primary,
    Previous,
}

struct RecvCandidate {
    plaintext: Zeroizing<[u8; CELL_CIPHERTEXT_LEN]>,
    selection: ChainSelection,
    next: Option<ChainState>,
    skipped: Vec<(u64, Zeroizing<[u8; 32]>)>,
    existing_skipped: Option<usize>,
}

struct RecvState {
    primary: RecvChain,
    previous: Option<RecvChain>,
    /// Sticky flag: a cell was provably removed from the stream.
    loss_detected: bool,
}

impl RecvState {
    fn new(primary: ChainState) -> Self {
        Self {
            primary: RecvChain::new(primary),
            previous: None,
            loss_detected: false,
        }
    }

    fn try_decrypt_candidate(&self, wire: &[u8]) -> Result<RecvCandidate, RatchetError> {
        if let Some(candidate) = try_chain_candidate(&self.primary, ChainSelection::Primary, wire) {
            return Ok(candidate);
        }
        if let Some(previous) = &self.previous {
            if let Some(candidate) = try_chain_candidate(previous, ChainSelection::Previous, wire) {
                return Ok(candidate);
            }
        }
        Err(RatchetError::AuthenticationFailed)
    }

    fn commit(&mut self, candidate: RecvCandidate) {
        let chain = match candidate.selection {
            ChainSelection::Primary => &mut self.primary,
            ChainSelection::Previous => self.previous.as_mut().expect("previous chain exists"),
        };
        if let Some(index) = candidate.existing_skipped {
            chain.skipped.remove(index);
        } else {
            if let Some(next) = candidate.next {
                chain.state = next;
            }
            chain.skipped.extend(candidate.skipped);
        }
        self.enforce_ordering();
    }

    /// Detects deleted cells and retires the previous chain.
    fn enforce_ordering(&mut self) {
        if self.primary.has_stale_skipped() {
            self.loss_detected = true;
        }
        if let Some(previous) = &self.previous {
            if previous.has_stale_skipped() {
                self.loss_detected = true;
            }
            // Once the peer has clearly moved to the new chain, every old-chain
            // cell must already have arrived on an ordered transport. Drop the
            // old keys; any still missing cell was deleted in transit.
            if self.primary.state.index >= REORDER_GRACE_CELLS {
                if !previous.skipped.is_empty() {
                    self.loss_detected = true;
                }
                self.previous = None;
            }
        }
    }

    fn switch_to(&mut self, new_primary: ChainState) {
        let old = std::mem::replace(&mut self.primary, RecvChain::new(new_primary));
        if let Some(previous) = self.previous.take() {
            if !previous.skipped.is_empty() {
                self.loss_detected = true;
            }
        }
        self.previous = Some(old);
    }
}

fn try_chain_candidate(
    chain: &RecvChain,
    selection: ChainSelection,
    wire: &[u8],
) -> Option<RecvCandidate> {
    for (index, (_, key)) in chain.skipped.iter().enumerate() {
        if let Ok(plaintext) = decrypt_wire(key, wire) {
            return Some(RecvCandidate {
                plaintext: Zeroizing::new(plaintext),
                selection,
                next: None,
                skipped: Vec::new(),
                existing_skipped: Some(index),
            });
        }
    }

    // Look ahead only as far as there is room to remember every skipped key:
    // a gap that cannot be tracked would hide deleted cells.
    let capacity = MAX_SKIPPED_MESSAGE_KEYS.saturating_sub(chain.skipped.len());
    let mut current = ChainState {
        chain_key: Zeroizing::new(*chain.state.chain_key),
        index: chain.state.index,
    };
    let mut skipped = Vec::new();
    for _ in 0..=capacity {
        let message_key = current.message_key();
        let next = current.advance();
        if let Ok(plaintext) = decrypt_wire(&message_key, wire) {
            return Some(RecvCandidate {
                plaintext: Zeroizing::new(plaintext),
                selection,
                next: Some(next),
                skipped,
                existing_skipped: None,
            });
        }
        skipped.push((current.index, message_key));
        current = next;
    }
    None
}

struct InitiatorRekey {
    x_secret: Zeroizing<[u8; 32]>,
    mlkem_dk: DecapsulationKey<MlKem768>,
    init_wire: Vec<u8>,
    started_at: Instant,
}

struct RekeyActivation {
    root_key: Zeroizing<[u8; 32]>,
    chain_seed: Zeroizing<[u8; 32]>,
}

struct PendingActivation {
    response_wire: Vec<u8>,
    activation: RekeyActivation,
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
    pending_activation: Option<PendingActivation>,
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
        let handshake_root = Zeroizing::new(root_key);
        let rekey_root = Zeroizing::new(blake3::derive_key(
            KDF_CONTEXT_REKEY_ROOT,
            &handshake_root[..],
        ));
        let chain_seed = Zeroizing::new(blake3::derive_key(
            KDF_CONTEXT_CHAIN_SEED,
            &handshake_root[..],
        ));
        let (send_key, recv_key) = initial_chain_keys(&chain_seed, role);
        Self {
            role,
            root_key: rekey_root,
            send: ChainState::new(send_key),
            recv: RecvState::new(ChainState::new(recv_key)),
            generation: 0,
            cells_since_rekey: 0,
            last_rekey: Instant::now(),
            pending_rekey: None,
            pending_activation: None,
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
        self.ensure_rekey_not_timed_out()?;
        let plaintext = Zeroizing::new(cell.encode_plaintext()?);
        let mut outgoing = Vec::new();
        if self.should_rekey() {
            if let Some(init_wire) = self.start_rekey()? {
                outgoing.push(init_wire);
            }
        }

        let wire = encrypt_with_chain(&mut self.send, &plaintext)?;
        outgoing.push(wire);
        self.cells_since_rekey = self.cells_since_rekey.saturating_add(1);
        Ok(outgoing)
    }

    /// Decrypts a cell and processes re-key control cells automatically.
    ///
    /// Receive state is committed only after every fallible validation and
    /// re-key operation succeeds. A responder keeps its old chains until the
    /// caller transmits the response and invokes [`Self::control_sent`].
    pub fn decrypt(&mut self, wire: &[u8]) -> Result<DecryptOutcome, RatchetError> {
        self.ensure_rekey_not_timed_out()?;
        if self.recv.loss_detected {
            return Err(RatchetError::CellLossDetected);
        }
        if wire.len() != CELL_WIRE_LEN {
            return Err(RatchetError::InvalidCellLength {
                expected: CELL_WIRE_LEN,
                got: wire.len(),
            });
        }
        let candidate = self.recv.try_decrypt_candidate(wire)?;
        let cell = RatchetCell::decode_plaintext(&candidate.plaintext[..])?;

        let mut outgoing = Vec::new();
        let mut activation = None;
        let mut pending_activation = None;
        match cell.cell_type {
            CELL_RATCHET_KEM_INIT => {
                if self.role != Role::Responder {
                    return Err(RatchetError::UnexpectedRekeyInit);
                }
                if self.pending_activation.is_some() {
                    return Err(RatchetError::RekeyInProgress);
                }
                let pending = self.respond_to_rekey(&cell.payload, wire)?;
                outgoing.push(pending.response_wire.clone());
                pending_activation = Some(pending);
            }
            CELL_RATCHET_KEM_RESP => {
                if self.role != Role::Initiator {
                    return Err(RatchetError::UnexpectedRekeyResponse);
                }
                activation = Some(self.complete_rekey(&cell.payload, wire)?);
            }
            _ => {}
        }

        self.recv.commit(candidate);
        if self.recv.loss_detected {
            return Err(RatchetError::CellLossDetected);
        }
        if let Some(pending) = pending_activation {
            self.pending_activation = Some(pending);
        }
        if let Some(activation) = activation {
            self.pending_rekey.take();
            self.apply_activation(activation);
        }
        Ok(DecryptOutcome { cell, outgoing })
    }

    /// Commits a responder re-key after its response has been written.
    #[must_use]
    pub fn control_sent(&mut self, wire: &[u8]) -> bool {
        let Some(pending) = self.pending_activation.as_ref() else {
            return false;
        };
        if pending.response_wire != wire {
            return false;
        }
        let pending = self
            .pending_activation
            .take()
            .expect("pending re-key exists");
        self.apply_activation(pending.activation);
        true
    }

    fn apply_activation(&mut self, activation: RekeyActivation) {
        let (send_key, recv_key) = initial_chain_keys(&activation.chain_seed, self.role);
        self.send = ChainState::new(send_key);
        self.recv.switch_to(ChainState::new(recv_key));
        self.root_key = activation.root_key;
        self.generation = self.generation.wrapping_add(1);
        self.cells_since_rekey = 0;
        self.last_rekey = Instant::now();
    }

    fn ensure_rekey_not_timed_out(&self) -> Result<(), RatchetError> {
        if self.pending_rekey.as_ref().is_some_and(|pending| {
            pending.started_at.elapsed() >= Duration::from_secs(REKEY_TIMEOUT_SECS)
        }) {
            return Err(RatchetError::RekeyTimeout);
        }
        Ok(())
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
        let x_secret = StaticSecret::random_from_rng(&mut rand::rng());
        let x_public = PublicKey::from(&x_secret);
        let x_secret_bytes = Zeroizing::new(x_secret.to_bytes());
        let (mlkem_dk, ek_bytes) = pq::generate_keypair();

        let mut payload = Vec::with_capacity(INIT_PAYLOAD_LEN);
        payload.extend_from_slice(x_public.as_bytes());
        payload.extend_from_slice(&ek_bytes);
        let init_cell = RatchetCell::new(CELL_RATCHET_KEM_INIT, 0, payload)?;
        let plaintext = Zeroizing::new(init_cell.encode_plaintext()?);
        let init_wire = encrypt_with_chain(&mut self.send, &plaintext)?;

        self.pending_rekey = Some(InitiatorRekey {
            x_secret: x_secret_bytes,
            mlkem_dk,
            init_wire: init_wire.clone(),
            started_at: Instant::now(),
        });
        Ok(Some(init_wire))
    }

    fn respond_to_rekey(
        &mut self,
        payload: &[u8],
        init_wire: &[u8],
    ) -> Result<PendingActivation, RatchetError> {
        let (init_x_public, ek_bytes) = split_rekey_init_payload(payload)?;
        let ek = pq::parse_encapsulation_key(ek_bytes).ok_or(RatchetError::InvalidKemKey)?;
        let (ct_bytes, mlkem_shared_bytes) = pq::encapsulate(&ek);
        let mlkem_shared = Zeroizing::new(mlkem_shared_bytes);

        let x_secret = StaticSecret::random_from_rng(&mut rand::rng());
        let x_public = PublicKey::from(&x_secret);
        let x_secret_bytes = Zeroizing::new(x_secret.to_bytes());
        let x_shared = Zeroizing::new(
            pq::x25519_shared_bytes(&x_secret_bytes, init_x_public)
                .ok_or(RatchetError::InvalidX25519Key)?,
        );

        let mut resp_payload = Vec::with_capacity(RESP_PAYLOAD_LEN);
        resp_payload.extend_from_slice(x_public.as_bytes());
        resp_payload.extend_from_slice(&ct_bytes);
        let resp_cell = RatchetCell::new(CELL_RATCHET_KEM_RESP, 0, resp_payload)?;
        let plaintext = Zeroizing::new(resp_cell.encode_plaintext()?);
        let resp_wire = encrypt_with_chain(&mut self.send, &plaintext)?;

        let transcript = rekey_transcript(init_wire, &resp_wire);
        let activation = derive_activation(&self.root_key, &x_shared, &mlkem_shared, &transcript);
        Ok(PendingActivation {
            response_wire: resp_wire,
            activation,
        })
    }

    fn complete_rekey(
        &self,
        payload: &[u8],
        resp_wire: &[u8],
    ) -> Result<RekeyActivation, RatchetError> {
        let (resp_x_public, ct_bytes) = split_rekey_resp_payload(payload)?;
        let pending = self
            .pending_rekey
            .as_ref()
            .ok_or(RatchetError::UnexpectedRekeyResponse)?;

        let mlkem_shared = Zeroizing::new(
            pq::decapsulate(&pending.mlkem_dk, ct_bytes).ok_or(RatchetError::InvalidKemKey)?,
        );
        let x_shared = Zeroizing::new(
            pq::x25519_shared_bytes(&pending.x_secret, resp_x_public)
                .ok_or(RatchetError::InvalidX25519Key)?,
        );
        let transcript = rekey_transcript(&pending.init_wire, resp_wire);
        Ok(derive_activation(
            &self.root_key,
            &x_shared,
            &mlkem_shared,
            &transcript,
        ))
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
    let message_key = chain.message_key();
    let wire = encrypt_wire(&message_key, plaintext)?;
    *chain = chain.advance();
    Ok(wire)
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

fn derive_activation(
    old_root: &[u8; 32],
    x_shared: &[u8; 32],
    mlkem_shared: &[u8; 32],
    transcript: &[u8; 32],
) -> RekeyActivation {
    let root_key = mix_root(old_root, x_shared, mlkem_shared, transcript);
    let mut material = Vec::with_capacity(32 * 3);
    material.extend_from_slice(x_shared);
    material.extend_from_slice(mlkem_shared);
    material.extend_from_slice(transcript);
    let chain_seed = blake3::derive_key(KDF_CONTEXT_CHAIN_SEED, &material);
    material.zeroize();
    RekeyActivation {
        root_key,
        chain_seed: Zeroizing::new(chain_seed),
    }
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
    #[error("re-key response timed out")]
    RekeyTimeout,
    #[error("re-key response is awaiting transmission")]
    RekeyInProgress,
    #[error("a cell was removed from the stream (active attack or corruption)")]
    CellLossDetected,
}

impl RatchetError {
    /// `true` for failures after which the session must be torn down.
    ///
    /// A single unauthenticated cell is dropped and tolerated; a proven gap in
    /// the authenticated stream, or a broken re-key, is not recoverable.
    #[must_use]
    pub const fn is_fatal(&self) -> bool {
        matches!(self, Self::CellLossDetected | Self::RekeyTimeout)
    }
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
    fn bounded_reordering_recovers_missing_cells_once() {
        let root = [0x31u8; 32];
        let mut host = PqDoubleRatchet::new_initiator(root);
        let mut joiner = PqDoubleRatchet::new_responder(root);
        let wires: Vec<Vec<u8>> = (0..3)
            .map(|index| {
                let cell = RatchetCell::new(CELL_CHAT_MSG, 0, vec![index]).expect("cell");
                host.encrypt(&cell).expect("encrypt").remove(0)
            })
            .collect();

        assert_eq!(joiner.decrypt(&wires[2]).expect("third").cell.payload, [2]);
        assert_eq!(joiner.decrypt(&wires[0]).expect("first").cell.payload, [0]);
        assert_eq!(joiner.decrypt(&wires[1]).expect("second").cell.payload, [1]);
        assert_eq!(
            joiner.decrypt(&wires[1]),
            Err(RatchetError::AuthenticationFailed)
        );
    }

    #[test]
    fn reorder_window_is_bounded() {
        let root = [0x32u8; 32];
        let mut host = PqDoubleRatchet::new_initiator(root);
        let mut joiner = PqDoubleRatchet::new_responder(root);
        let cell = RatchetCell::new(CELL_CHAT_MSG, 0, b"outside-window".to_vec()).expect("cell");
        let mut wires = Vec::new();
        for _ in 0..=(MAX_SKIPPED_MESSAGE_KEYS + 1) {
            wires.extend(host.encrypt(&cell).expect("encrypt"));
        }
        assert_eq!(
            joiner.decrypt(wires.last().expect("last wire")),
            Err(RatchetError::AuthenticationFailed)
        );
        assert_eq!(joiner.recv.primary.state.index, 0);
        assert!(joiner.recv.primary.skipped.is_empty());
    }

    #[test]
    fn responder_cannot_use_new_chains_before_response_is_sent() {
        let root = [0x33u8; 32];
        let mut host = PqDoubleRatchet::new_initiator(root);
        let mut joiner = PqDoubleRatchet::new_responder(root);
        host.cells_since_rekey = REKEY_INTERVAL_CELLS;
        let cell = RatchetCell::new(CELL_CHAT_MSG, 0, b"rekey".to_vec()).expect("cell");
        let wires = host.encrypt(&cell).expect("encrypt");
        assert_eq!(wires.len(), 2);

        let init = joiner.decrypt(&wires[0]).expect("rekey init");
        let response = init.outgoing[0].clone();
        joiner.decrypt(&wires[1]).expect("old-chain data");

        let early = RatchetCell::new(CELL_CHAT_MSG, 0, b"early".to_vec()).expect("cell");
        let early_wire = joiner.encrypt(&early).expect("early encrypt").remove(0);
        assert_eq!(
            host.decrypt(&early_wire)
                .expect("old-chain early")
                .cell
                .payload,
            b"early"
        );
        assert_eq!(
            host.decrypt(&response).expect("response").cell.cell_type,
            CELL_RATCHET_KEM_RESP
        );
        assert!(joiner.control_sent(&response));

        let later = RatchetCell::new(CELL_CHAT_MSG, 0, b"later".to_vec()).expect("cell");
        let later_wire = joiner.encrypt(&later).expect("later encrypt").remove(0);
        assert_eq!(
            host.decrypt(&later_wire)
                .expect("new-chain later")
                .cell
                .payload,
            b"later"
        );
    }

    #[test]
    fn retained_rekey_root_does_not_reconstruct_chain_seeds() {
        let root = [0x34u8; 32];
        let mut host = PqDoubleRatchet::new_initiator(root);
        let mut joiner = PqDoubleRatchet::new_responder(root);
        host.cells_since_rekey = REKEY_INTERVAL_CELLS;
        let cell = RatchetCell::new(CELL_CHAT_MSG, 0, b"rekey".to_vec()).expect("cell");
        let wires = host.encrypt(&cell).expect("encrypt");
        let init = joiner.decrypt(&wires[0]).expect("init");
        joiner.decrypt(&wires[1]).expect("data");
        let response = init.outgoing[0].clone();
        host.decrypt(&response).expect("response");
        assert!(joiner.control_sent(&response));

        let current = RatchetCell::new(CELL_CHAT_MSG, 0, b"current".to_vec()).expect("cell");
        let current_wire = host.encrypt(&current).expect("encrypt").remove(0);
        let mut attacker = PqDoubleRatchet::new_responder(*host.root_key);
        assert_eq!(
            attacker.decrypt(&current_wire),
            Err(RatchetError::AuthenticationFailed)
        );
    }

    #[test]
    fn a_deleted_cell_is_detected_after_the_reorder_grace() {
        let root = [0x36u8; 32];
        let mut host = PqDoubleRatchet::new_initiator(root);
        let mut joiner = PqDoubleRatchet::new_responder(root);
        let cell = RatchetCell::new(CELL_CHAT_MSG, 0, b"x".to_vec()).expect("cell");
        let wires: Vec<Vec<u8>> = (0..(REORDER_GRACE_CELLS + 4))
            .map(|_| host.encrypt(&cell).expect("encrypt").remove(0))
            .collect();
        // The attacker deletes cell 1 from the ordered stream.
        joiner.decrypt(&wires[0]).expect("cell 0");
        let mut detected = false;
        for wire in &wires[2..] {
            match joiner.decrypt(wire) {
                Ok(_) => {}
                Err(RatchetError::CellLossDetected) => {
                    detected = true;
                    break;
                }
                Err(other) => panic!("unexpected error {other:?}"),
            }
        }
        assert!(detected, "silent deletion must be detected");
        // The failure is sticky.
        assert_eq!(
            joiner.decrypt(wires.last().expect("wire")),
            Err(RatchetError::CellLossDetected)
        );
    }

    #[test]
    fn previous_chain_is_retired_after_the_reorder_grace() {
        let root = [0x37u8; 32];
        let mut host = PqDoubleRatchet::new_initiator(root);
        let mut joiner = PqDoubleRatchet::new_responder(root);
        host.cells_since_rekey = REKEY_INTERVAL_CELLS;
        let cell = RatchetCell::new(CELL_CHAT_MSG, 0, b"rekey".to_vec()).expect("cell");
        let wires = host.encrypt(&cell).expect("encrypt");
        let init = joiner.decrypt(&wires[0]).expect("init");
        joiner.decrypt(&wires[1]).expect("data");
        let response = init.outgoing[0].clone();
        host.decrypt(&response).expect("response");
        assert!(joiner.control_sent(&response));
        assert!(joiner.recv.previous.is_some());
        for _ in 0..REORDER_GRACE_CELLS {
            let wire = host.encrypt(&cell).expect("encrypt").remove(0);
            joiner.decrypt(&wire).expect("new-chain cell");
        }
        assert!(joiner.recv.previous.is_none(), "old keys must not linger");
    }

    #[test]
    fn invalid_rekey_does_not_commit_receive_state() {
        let root = [0x35u8; 32];
        let mut host = PqDoubleRatchet::new_initiator(root);
        let mut joiner = PqDoubleRatchet::new_responder(root);
        let invalid = RatchetCell::new(CELL_RATCHET_KEM_INIT, 0, vec![0u8; 8]).expect("cell");
        let wire = host.encrypt(&invalid).expect("encrypt").remove(0);
        assert_eq!(
            joiner.decrypt(&wire),
            Err(RatchetError::InvalidRekeyPayload)
        );
        assert_eq!(joiner.recv.primary.state.index, 0);
        assert!(joiner.recv.primary.skipped.is_empty());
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
