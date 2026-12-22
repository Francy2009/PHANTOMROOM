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
/// Cell type: ephemeral chat message. Its `stream_id` is its number, from 1.
pub const CELL_CHAT_MSG: u8 = 0x02;
/// Cell type: X25519 pk + ML-KEM-768 ek (1216 bytes).
pub const CELL_RATCHET_KEM_INIT: u8 = 0x03;
/// Cell type: X25519 pk + ML-KEM-768 ct (1120 bytes).
pub const CELL_RATCHET_KEM_RESP: u8 = 0x04;
/// Cell type: every chat message up to this number (u64 LE) has been shown.
pub const CELL_CHAT_RECEIPT: u8 = 0x05;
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

/// Domain separation context for the rotating human verification code.
pub const KDF_CONTEXT_CHECKPOINT: &str = "phantomroom 2026 rotating verification v1";

/// A rotating-verification checkpoint is published every this many re-keys.
///
/// Both peers advance `generation` through the same deterministic sequence of
/// root keys, so checkpoint `g` is identical on both sides unless the root
/// keys diverged (e.g. a man-in-the-middle of a re-key after a state
/// compromise, or of the initial handshake when the SAS check was skipped).
pub const CHECKPOINT_EVERY_GENERATIONS: u64 = 8;

/// Maximum out-of-order message keys retained per receive chain.
pub const MAX_SKIPPED_MESSAGE_KEYS: usize = 32;

/// Maximum time allowed for a re-key response, counted only while cells go
/// both ways: see [`LIVE_GAP`].
pub const REKEY_TIMEOUT_SECS: u64 = 30;

/// Longest wait between two cells that still counts as a working connection
/// (the slowest metronome sends four a second).
///
/// Limits on what the other person must do are measured in the time the
/// connection works. When the network stops they stop with it, instead of
/// closing the conversation; a person who goes on sending cells but never
/// does what is expected still runs out of time.
pub const LIVE_GAP: Duration = Duration::from_secs(1);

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
    skipped: VecDeque<Zeroizing<[u8; 32]>>,
}

impl RecvChain {
    fn new(state: ChainState) -> Self {
        Self {
            state,
            skipped: VecDeque::new(),
        }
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
    skipped: Vec<Zeroizing<[u8; 32]>>,
    existing_skipped: Option<usize>,
}

struct RecvState {
    primary: RecvChain,
    previous: Option<RecvChain>,
}

impl RecvState {
    fn new(primary: ChainState) -> Self {
        Self {
            primary: RecvChain::new(primary),
            previous: None,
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
    }

    fn switch_to(&mut self, new_primary: ChainState) {
        let old = std::mem::replace(&mut self.primary, RecvChain::new(new_primary));
        self.previous = Some(old);
    }
}

fn try_chain_candidate(
    chain: &RecvChain,
    selection: ChainSelection,
    wire: &[u8],
) -> Option<RecvCandidate> {
    for (index, key) in chain.skipped.iter().enumerate() {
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

    let mut message_key = chain.state.message_key();
    let mut next = chain.state.advance();
    let mut skipped = Vec::new();
    for offset in 0..=MAX_SKIPPED_MESSAGE_KEYS {
        if let Ok(plaintext) = decrypt_wire(&message_key, wire) {
            return Some(RecvCandidate {
                plaintext: Zeroizing::new(plaintext),
                selection,
                next: Some(next),
                skipped,
                existing_skipped: None,
            });
        }
        if offset == MAX_SKIPPED_MESSAGE_KEYS {
            break;
        }
        if chain.skipped.len() + skipped.len() < MAX_SKIPPED_MESSAGE_KEYS {
            skipped.push(Zeroizing::new(*message_key));
        }
        let following = next.advance();
        message_key = next.message_key();
        next = following;
    }
    None
}

/// Time during which cells were flowing in one direction.
struct LiveClock {
    last: Instant,
    total: Duration,
}

impl LiveClock {
    const fn starting(now: Instant) -> Self {
        Self {
            last: now,
            total: Duration::ZERO,
        }
    }

    fn cell(&mut self, now: Instant) {
        self.total += now.saturating_duration_since(self.last).min(LIVE_GAP);
        self.last = now;
    }
}

struct InitiatorRekey {
    x_secret: Zeroizing<[u8; 32]>,
    mlkem_dk: DecapsulationKey<MlKem768>,
    init_wire: Vec<u8>,
    sent: LiveClock,
    received: LiveClock,
}

impl InitiatorRekey {
    /// The response had all the time it needs, in both directions.
    fn overdue(&self) -> bool {
        self.sent.total.min(self.received.total) >= Duration::from_secs(REKEY_TIMEOUT_SECS)
    }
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

/// Fingerprint of the ratchet root at a checkpoint generation.
///
/// Only a one-way digest of the root key leaves the ratchet: it is safe to
/// render a few words of it on screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RatchetCheckpoint {
    /// Generation (number of completed re-keys) of this checkpoint.
    pub generation: u64,
    /// `BLAKE3-KDF(KDF_CONTEXT_CHECKPOINT, root_key || generation_le)`.
    pub fingerprint: [u8; 32],
}

impl RatchetCheckpoint {
    fn derive(root_key: &[u8; 32], generation: u64) -> Self {
        let mut material = Zeroizing::new([0u8; 40]);
        material[..32].copy_from_slice(root_key);
        material[32..].copy_from_slice(&generation.to_le_bytes());
        Self {
            generation,
            fingerprint: blake3::derive_key(KDF_CONTEXT_CHECKPOINT, &material[..]),
        }
    }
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
    checkpoint: RatchetCheckpoint,
    checkpoint_fresh: bool,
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
        let checkpoint = RatchetCheckpoint::derive(&rekey_root, 0);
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
            checkpoint,
            checkpoint_fresh: true,
        }
    }

    /// Latest rotating-verification checkpoint.
    #[must_use]
    pub const fn checkpoint(&self) -> RatchetCheckpoint {
        self.checkpoint
    }

    /// Returns the checkpoint once each time a new one is reached.
    pub fn take_new_checkpoint(&mut self) -> Option<RatchetCheckpoint> {
        if self.checkpoint_fresh {
            self.checkpoint_fresh = false;
            Some(self.checkpoint)
        } else {
            None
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
        self.encrypt_at(cell, Instant::now())
    }

    fn encrypt_at(
        &mut self,
        cell: &RatchetCell,
        now: Instant,
    ) -> Result<Vec<Vec<u8>>, RatchetError> {
        self.ensure_rekey_not_timed_out()?;
        if let Some(pending) = &mut self.pending_rekey {
            pending.sent.cell(now);
        }
        let plaintext = Zeroizing::new(cell.encode_plaintext()?);
        let mut outgoing = Vec::new();
        if self.should_rekey(now) {
            if let Some(init_wire) = self.start_rekey(now)? {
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
        self.decrypt_at(wire, Instant::now())
    }

    fn decrypt_at(&mut self, wire: &[u8], now: Instant) -> Result<DecryptOutcome, RatchetError> {
        self.ensure_rekey_not_timed_out()?;
        if wire.len() != CELL_WIRE_LEN {
            return Err(RatchetError::InvalidCellLength {
                expected: CELL_WIRE_LEN,
                got: wire.len(),
            });
        }
        let candidate = self.recv.try_decrypt_candidate(wire)?;
        if let Some(pending) = &mut self.pending_rekey {
            pending.received.cell(now);
        }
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
        if let Some(pending) = pending_activation {
            self.pending_activation = Some(pending);
        }
        if let Some(activation) = activation {
            self.pending_rekey.take();
            self.apply_activation(activation, now);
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
        self.apply_activation(pending.activation, Instant::now());
        true
    }

    fn apply_activation(&mut self, activation: RekeyActivation, now: Instant) {
        let (send_key, recv_key) = initial_chain_keys(&activation.chain_seed, self.role);
        self.send = ChainState::new(send_key);
        self.recv.switch_to(ChainState::new(recv_key));
        self.root_key = activation.root_key;
        self.generation = self.generation.wrapping_add(1);
        if self.generation.is_multiple_of(CHECKPOINT_EVERY_GENERATIONS) {
            self.checkpoint = RatchetCheckpoint::derive(&self.root_key, self.generation);
            self.checkpoint_fresh = true;
        }
        self.cells_since_rekey = 0;
        self.last_rekey = now;
    }

    fn ensure_rekey_not_timed_out(&self) -> Result<(), RatchetError> {
        if self
            .pending_rekey
            .as_ref()
            .is_some_and(InitiatorRekey::overdue)
        {
            return Err(RatchetError::RekeyTimeout);
        }
        Ok(())
    }

    fn should_rekey(&self, now: Instant) -> bool {
        self.role == Role::Initiator
            && self.pending_rekey.is_none()
            && (self.cells_since_rekey >= REKEY_INTERVAL_CELLS
                || now.saturating_duration_since(self.last_rekey)
                    >= Duration::from_secs(REKEY_INTERVAL_SECS))
    }

    fn start_rekey(&mut self, now: Instant) -> Result<Option<Vec<u8>>, RatchetError> {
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
            sent: LiveClock::starting(now),
            received: LiveClock::starting(now),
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

    /// Runs one complete re-key cycle between `host` and `joiner`.
    fn rekey_once(host: &mut PqDoubleRatchet, joiner: &mut PqDoubleRatchet) {
        host.cells_since_rekey = REKEY_INTERVAL_CELLS;
        let cell = RatchetCell::new(CELL_CHAT_MSG, 0, b"tick".to_vec()).expect("cell");
        let wires = host.encrypt(&cell).expect("encrypt");
        assert_eq!(wires.len(), 2, "re-key init + data");
        let init = joiner.decrypt(&wires[0]).expect("rekey init");
        let response = init.outgoing[0].clone();
        joiner.decrypt(&wires[1]).expect("data");
        host.decrypt(&response).expect("rekey response");
        assert!(joiner.control_sent(&response));
    }

    #[test]
    fn rotating_checkpoints_match_between_honest_peers() {
        let root = [0x5au8; 32];
        let mut host = PqDoubleRatchet::new_initiator(root);
        let mut joiner = PqDoubleRatchet::new_responder(root);
        let first = host.take_new_checkpoint().expect("generation 0");
        assert_eq!(first.generation, 0);
        assert_eq!(Some(first), joiner.take_new_checkpoint());
        assert_eq!(host.take_new_checkpoint(), None, "returned once");

        let mut seen = vec![first];
        for _ in 0..(2 * CHECKPOINT_EVERY_GENERATIONS) {
            rekey_once(&mut host, &mut joiner);
            assert_eq!(host.generation(), joiner.generation());
            let from_host = host.take_new_checkpoint();
            let from_joiner = joiner.take_new_checkpoint();
            assert_eq!(from_host, from_joiner);
            if host
                .generation()
                .is_multiple_of(CHECKPOINT_EVERY_GENERATIONS)
            {
                seen.push(from_host.expect("checkpoint generation"));
            } else {
                assert!(from_host.is_none());
            }
        }
        assert_eq!(
            seen.iter().map(|c| c.generation).collect::<Vec<_>>(),
            vec![
                0,
                CHECKPOINT_EVERY_GENERATIONS,
                2 * CHECKPOINT_EVERY_GENERATIONS
            ]
        );
        assert_ne!(seen[0].fingerprint, seen[1].fingerprint);
        assert_ne!(seen[1].fingerprint, seen[2].fingerprint);
    }

    #[test]
    fn diverged_roots_give_different_checkpoints() {
        let host = PqDoubleRatchet::new_initiator([1u8; 32]);
        let joiner = PqDoubleRatchet::new_responder([2u8; 32]);
        assert_eq!(host.checkpoint().generation, joiner.checkpoint().generation);
        assert_ne!(
            host.checkpoint().fingerprint,
            joiner.checkpoint().fingerprint
        );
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

    /// Both ends with a re-key proposed at `start` whose answer has not left
    /// yet, and the answer.
    fn waiting_for_the_answer(start: Instant) -> (PqDoubleRatchet, PqDoubleRatchet, Vec<u8>) {
        let root = [0x36u8; 32];
        let mut host = PqDoubleRatchet::new_initiator(root);
        let mut joiner = PqDoubleRatchet::new_responder(root);
        host.cells_since_rekey = REKEY_INTERVAL_CELLS;
        let wires = host.encrypt_at(&noise(), start).expect("encrypt");
        assert_eq!(wires.len(), 2, "re-key init + data");
        let init = joiner.decrypt_at(&wires[0], start).expect("rekey init");
        joiner.decrypt_at(&wires[1], start).expect("data");
        (host, joiner, init.outgoing[0].clone())
    }

    fn noise() -> RatchetCell {
        RatchetCell::new(CELL_CHAFF, 0, Vec::new()).expect("cell")
    }

    /// Whatever the moment in which the network stops, and for however long,
    /// the answer is still good when it arrives.
    #[test]
    fn a_stop_of_the_network_does_not_expire_a_rekey() {
        for stop in [40, 24 * 3600] {
            let start = Instant::now();
            let (mut host, mut joiner, answer) = waiting_for_the_answer(start);
            let back = start + Duration::from_secs(stop);
            // What was on its way arrives at once, before the answer.
            for _ in 0..20 {
                let wire = joiner.encrypt_at(&noise(), start).expect("noise").remove(0);
                host.decrypt_at(&wire, back).expect("late cell");
                let sent = host.encrypt_at(&noise(), back).expect("still open");
                assert_eq!(sent.len(), 1, "one re-key at a time");
            }
            host.decrypt_at(&answer, back).expect("late answer");
            assert!(joiner.control_sent(&answer));
            assert_eq!((host.generation(), joiner.generation()), (1, 1));
        }
    }

    /// Who goes on talking without ever answering would keep the old keys in
    /// use: the conversation ends. One direction alone proves nothing, because
    /// the proposal, or the answer, may be waiting in the other.
    #[test]
    fn a_rekey_never_answered_expires_while_cells_flow() {
        let limit = Duration::from_secs(REKEY_TIMEOUT_SECS);
        for (sending, receiving) in [(true, true), (true, false), (false, true)] {
            // The slowest metronome, and cells too rare to count in full.
            for (gap, live) in [(250, 250), (10_000, 1_000)] {
                let start = Instant::now();
                let (mut host, mut joiner, answer) = waiting_for_the_answer(start);
                let steps = u32::try_from(limit.as_millis() / live).expect("steps");
                let mut now = start;
                for step in 1..=2 * steps {
                    now += Duration::from_millis(gap);
                    let expired = sending && receiving && step > steps;
                    if receiving {
                        let wire = joiner.encrypt_at(&noise(), now).expect("noise").remove(0);
                        assert_eq!(host.decrypt_at(&wire, now).is_err(), expired, "{step}");
                    }
                    if sending {
                        let sent = host.encrypt_at(&noise(), now);
                        assert_eq!(sent.is_err(), expired, "{step}");
                    }
                }
                let late = host.decrypt_at(&answer, now);
                if sending && receiving {
                    assert_eq!(late, Err(RatchetError::RekeyTimeout));
                } else {
                    assert_eq!(late.expect("answer").cell.cell_type, CELL_RATCHET_KEM_RESP);
                }
            }
        }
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

    /// Cells written by the independent reference open here, and a re-key it
    /// answers leads both to the same keys.
    #[test]
    fn matches_the_independent_reference() {
        use crate::vectors;

        let root = vectors::array("handshake.root_key");
        let mut joiner = PqDoubleRatchet::new_responder(root);
        assert_eq!(
            joiner.checkpoint().fingerprint,
            vectors::array("ratchet.checkpoint_0")
        );
        let first = joiner.decrypt(&vectors::bytes("ratchet.host_cell_0"));
        assert_eq!(
            first.expect("cell 0").cell,
            RatchetCell {
                cell_type: CELL_CHAT_MSG,
                stream_id: 7,
                payload: "ciao, è una prova".as_bytes().to_vec(),
            }
        );
        // Cell 1 was lost; cell 2 is as full as a cell can be.
        let third = joiner.decrypt(&vectors::bytes("ratchet.host_cell_2"));
        let third = third.expect("cell 2").cell;
        assert_eq!(third.stream_id, u32::MAX);
        assert_eq!(third.payload.len(), CELL_DATA_LEN);
        let rekey = vectors::bytes("ratchet.rekey_init");
        let answer = joiner.decrypt(&rekey).expect("re-key");
        assert_eq!(answer.cell.cell_type, CELL_RATCHET_KEM_INIT);
        assert_eq!(answer.outgoing.len(), 1);

        let mut host = PqDoubleRatchet::new_initiator(root);
        let seed: [u8; 64] = vectors::array("ratchet.rekey_mlkem_seed");
        host.pending_rekey = Some(InitiatorRekey {
            x_secret: Zeroizing::new(vectors::array("ratchet.rekey_x25519_secret")),
            mlkem_dk: DecapsulationKey::from_seed(seed.into()),
            init_wire: rekey,
            sent: LiveClock::starting(Instant::now()),
            received: LiveClock::starting(Instant::now()),
        });
        let answer = host.decrypt(&vectors::bytes("ratchet.rekey_resp"));
        assert_eq!(
            answer.expect("answer").cell.cell_type,
            CELL_RATCHET_KEM_RESP
        );
        assert_eq!(host.generation(), 1);
        assert_eq!(*host.root_key, vectors::array("ratchet.root_after_rekey"));
        let next = host.decrypt(&vectors::bytes("ratchet.joiner_cell_after_rekey"));
        assert_eq!(next.expect("new keys").cell.payload, b"new keys");

        let checkpoint = RatchetCheckpoint::derive(&host.root_key, 8);
        assert_eq!(
            checkpoint.fingerprint,
            vectors::array("ratchet.checkpoint_8")
        );
        assert_eq!(
            crate::transcript::digest_words(&checkpoint.fingerprint, 3).join(" "),
            vectors::text("ratchet.checkpoint_8_words")
        );
    }
}
