//! # phantom-mailboxd
//!
//! Stateless blind rendezvous mailbox. The relay keeps at most
//! [`MAX_SLOTS`] slots of [`MAX_SLOT_BYTES`] in RAM, evicts them after
//! [`SLOT_TTL`] and accepts a write only when the BLAKE3 proof-of-work bound to
//! the slot tag and current minute verifies.
//!
//! The daemon never touches disk, never logs IP addresses or payloads and
//! never stores plaintext metadata.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use phantom_crypto::pow::{self, PowProof, DEFAULT_DIFFICULTY_BITS};

/// Maximum number of concurrently active slots.
pub const MAX_SLOTS: usize = 10_000;

/// Maximum payload stored in one slot (2 KiB).
pub const MAX_SLOT_BYTES: usize = 2048;

/// Slot time-to-live.
pub const SLOT_TTL: Duration = Duration::from_secs(120);

/// Interval of the background TTL sweeper.
pub const SWEEP_INTERVAL: Duration = Duration::from_secs(5);

/// Wire protocol version.
pub const WIRE_VERSION: u8 = 2;
/// Write operation.
pub const OP_PUT: u8 = 0;
/// Read operation.
pub const OP_GET: u8 = 1;

/// Maximum requests accepted globally in one minute.
pub const MAX_REQUESTS_PER_MINUTE: u64 = 4096;

/// Success status.
pub const STATUS_OK: u8 = 0;
/// Missing/expired slot.
pub const STATUS_NOT_FOUND: u8 = 1;
/// Invalid proof-of-work.
pub const STATUS_INVALID_POW: u8 = 2;
/// Payload too large.
pub const STATUS_TOO_LARGE: u8 = 3;
/// Mailbox at capacity.
pub const STATUS_CAPACITY: u8 = 4;
/// Malformed request.
pub const STATUS_MALFORMED: u8 = 5;

/// The slot already holds a payload; `put` never overwrites.
pub const STATUS_OCCUPIED: u8 = 6;
/// Request budget exhausted.
pub const STATUS_RATE_LIMITED: u8 = 7;

/// Request header length.
pub const REQUEST_HEADER_LEN: usize = 1 + 1 + 32 + 8 + 8 + 2;
/// Response header length.
pub const RESPONSE_HEADER_LEN: usize = 1 + 2;

/// Relay failures.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum RelayError {
    #[error("invalid proof-of-work")]
    InvalidPow,
    #[error("payload exceeds the 2 KiB slot limit")]
    PayloadTooLarge,
    #[error("slot not found")]
    NotFound,
    #[error("slot already occupied")]
    SlotOccupied,
    #[error("relay capacity exhausted")]
    CapacityExhausted,
    #[error("malformed wire request")]
    Malformed,
    #[error("request budget exhausted")]
    RateLimited,
}

/// Mailbox configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailboxConfig {
    /// Maximum active slots.
    pub capacity: usize,
    /// Slot time-to-live.
    pub ttl: Duration,
    /// Maximum payload bytes.
    pub max_payload: usize,
    /// PoW difficulty in leading zero bits.
    pub difficulty_bits: u32,
    /// Accepted minute skew.
    pub max_minute_skew: u64,
    /// Canonical public endpoint committed to by every write proof.
    pub pow_endpoint: String,
}

/// Returns the canonical endpoint representation used by the PoW context.
#[must_use]
pub fn canonical_endpoint(host: &str, port: u16) -> String {
    format!("{host}:{port}")
}

impl Default for MailboxConfig {
    fn default() -> Self {
        Self {
            capacity: MAX_SLOTS,
            ttl: SLOT_TTL,
            max_payload: MAX_SLOT_BYTES,
            difficulty_bits: DEFAULT_DIFFICULTY_BITS,
            max_minute_skew: 2,
            pow_endpoint: String::new(),
        }
    }
}

#[derive(Debug)]
struct BudgetWindow {
    started_at: Instant,
    requests: u64,
}

/// Fixed-window request budget shared by all daemon connections.
#[derive(Debug)]
pub struct RequestBudget {
    window: Mutex<BudgetWindow>,
}

impl Default for RequestBudget {
    fn default() -> Self {
        Self {
            window: Mutex::new(BudgetWindow {
                started_at: Instant::now(),
                requests: 0,
            }),
        }
    }
}

impl RequestBudget {
    /// Records a request, returning `false` when the current window is full.
    pub fn accept(&self) -> bool {
        let mut window = match self.window.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if window.started_at.elapsed() >= Duration::from_secs(60) {
            window.started_at = Instant::now();
            window.requests = 0;
        }
        if window.requests >= MAX_REQUESTS_PER_MINUTE {
            return false;
        }
        window.requests += 1;
        true
    }
}

struct Slot {
    payload: Vec<u8>,
    expires_at: Instant,
}

/// RAM-only mailbox store.
pub struct Mailbox {
    slots: Mutex<HashMap<[u8; 32], Slot>>,
    config: MailboxConfig,
}

impl Default for Mailbox {
    fn default() -> Self {
        Self::new(MailboxConfig::default())
    }
}

impl Mailbox {
    /// Creates an empty mailbox.
    #[must_use]
    pub fn new(config: MailboxConfig) -> Self {
        Self {
            slots: Mutex::new(HashMap::new()),
            config: MailboxConfig {
                max_payload: config.max_payload.min(MAX_SLOT_BYTES),
                ..config
            },
        }
    }

    /// Stores `payload` after validating PoW and capacity.
    pub fn put(
        &self,
        tag: [u8; 32],
        payload: Vec<u8>,
        proof: PowProof,
        now_minute: u64,
    ) -> Result<(), RelayError> {
        if payload.len() > self.config.max_payload {
            return Err(RelayError::PayloadTooLarge);
        }
        if self.config.pow_endpoint.is_empty() {
            return Err(RelayError::InvalidPow);
        }
        let context = pow::context(OP_PUT, &tag, &self.config.pow_endpoint, payload.as_slice());
        pow::verify_fresh(
            &context,
            proof.minute,
            now_minute,
            self.config.max_minute_skew,
            self.config.difficulty_bits,
            proof.nonce,
        )
        .map_err(|_| RelayError::InvalidPow)?;

        let now = Instant::now();
        let mut slots = self.lock();
        slots.retain(|_, slot| slot.expires_at > now);
        // Shares are published once. Refusing an overwrite stops anyone who
        // learned the slot tag from replacing a share with a corrupted one and
        // breaking the rendezvous for both peers.
        if slots.contains_key(&tag) {
            return Err(RelayError::SlotOccupied);
        }
        if slots.len() >= self.config.capacity {
            return Err(RelayError::CapacityExhausted);
        }
        let expires_at = now.checked_add(self.config.ttl).unwrap_or(now);
        slots.insert(
            tag,
            Slot {
                payload,
                expires_at,
            },
        );
        Ok(())
    }

    /// Fetches a payload.
    pub fn get(&self, tag: &[u8; 32]) -> Result<Vec<u8>, RelayError> {
        let now = Instant::now();
        let mut slots = self.lock();
        let expired = slots.get(tag).is_none_or(|slot| slot.expires_at <= now);
        if expired {
            slots.remove(tag);
            return Err(RelayError::NotFound);
        }
        slots
            .get(tag)
            .map(|slot| slot.payload.clone())
            .ok_or(RelayError::NotFound)
    }

    /// Evicts every expired slot.
    pub fn sweep(&self, now: Instant) {
        self.lock().retain(|_, slot| slot.expires_at > now);
    }

    /// Number of active slots.
    #[must_use]
    pub fn len(&self) -> usize {
        self.lock().len()
    }

    /// Returns `true` when no slot is active.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Configured capacity.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.config.capacity
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<[u8; 32], Slot>> {
        match self.slots.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }
}

/// Wire request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireRequest {
    /// Operation code.
    pub op: u8,
    /// Slot tag.
    pub tag: [u8; 32],
    /// Proof-of-work.
    pub proof: PowProof,
    /// Payload (empty for reads/deletes).
    pub payload: Vec<u8>,
}

impl WireRequest {
    /// Builds a write request.
    #[must_use]
    pub fn put(tag: [u8; 32], payload: Vec<u8>, proof: PowProof) -> Self {
        Self {
            op: OP_PUT,
            tag,
            proof,
            payload,
        }
    }

    /// Builds a read request.
    #[must_use]
    pub fn get(tag: [u8; 32]) -> Self {
        Self {
            op: OP_GET,
            tag,
            proof: PowProof {
                minute: 0,
                nonce: 0,
            },
            payload: Vec::new(),
        }
    }

    /// Encodes the request.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(REQUEST_HEADER_LEN + self.payload.len());
        out.push(WIRE_VERSION);
        out.push(self.op);
        out.extend_from_slice(&self.tag);
        out.extend_from_slice(&self.proof.minute.to_le_bytes());
        out.extend_from_slice(&self.proof.nonce.to_le_bytes());
        let len = u16::try_from(self.payload.len()).unwrap_or(u16::MAX);
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&self.payload);
        out
    }

    /// Decodes a complete request.
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < REQUEST_HEADER_LEN || bytes[0] != WIRE_VERSION {
            return None;
        }
        let op = bytes[1];
        let tag = bytes[2..34].try_into().ok()?;
        let minute = u64::from_le_bytes(bytes[34..42].try_into().ok()?);
        let nonce = u64::from_le_bytes(bytes[42..50].try_into().ok()?);
        let len = usize::from(u16::from_le_bytes(bytes[50..52].try_into().ok()?));
        if bytes.len() != REQUEST_HEADER_LEN + len {
            return None;
        }
        Some(Self {
            op,
            tag,
            proof: PowProof { minute, nonce },
            payload: bytes[REQUEST_HEADER_LEN..].to_vec(),
        })
    }

    /// Returns the payload length announced by a fixed-size header.
    #[must_use]
    pub fn header_payload_len(header: &[u8]) -> Option<usize> {
        if header.len() != REQUEST_HEADER_LEN || header[0] != WIRE_VERSION {
            return None;
        }
        Some(usize::from(u16::from_le_bytes(
            header[50..52].try_into().ok()?,
        )))
    }
}

/// Wire response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireResponse {
    /// Status code.
    pub status: u8,
    /// Payload.
    pub payload: Vec<u8>,
}

impl WireResponse {
    /// Builds a response.
    #[must_use]
    pub fn new(status: u8, payload: Vec<u8>) -> Self {
        Self { status, payload }
    }

    /// Builds a response from a relay error.
    #[must_use]
    pub fn from_error(error: &RelayError) -> Self {
        let status = match error {
            RelayError::InvalidPow => STATUS_INVALID_POW,
            RelayError::PayloadTooLarge => STATUS_TOO_LARGE,
            RelayError::NotFound => STATUS_NOT_FOUND,
            RelayError::CapacityExhausted => STATUS_CAPACITY,
            RelayError::SlotOccupied => STATUS_OCCUPIED,
            RelayError::Malformed => STATUS_MALFORMED,
            RelayError::RateLimited => STATUS_RATE_LIMITED,
        };
        Self::new(status, Vec::new())
    }

    /// Encodes the response.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(RESPONSE_HEADER_LEN + self.payload.len());
        out.push(self.status);
        let len = u16::try_from(self.payload.len()).unwrap_or(u16::MAX);
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&self.payload);
        out
    }

    /// Decodes a complete response.
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < RESPONSE_HEADER_LEN {
            return None;
        }
        let status = bytes[0];
        let len = usize::from(u16::from_le_bytes(bytes[1..3].try_into().ok()?));
        if bytes.len() != RESPONSE_HEADER_LEN + len {
            return None;
        }
        Some(Self {
            status,
            payload: bytes[RESPONSE_HEADER_LEN..].to_vec(),
        })
    }

    /// Returns the payload length announced by a fixed-size header.
    #[must_use]
    pub fn header_payload_len(header: &[u8]) -> Option<usize> {
        if header.len() != RESPONSE_HEADER_LEN {
            return None;
        }
        Some(usize::from(u16::from_le_bytes(
            header[1..3].try_into().ok()?,
        )))
    }
}

/// Applies a request to a mailbox.
pub fn apply(mailbox: &Mailbox, request: &WireRequest, now_minute: u64) -> WireResponse {
    let result = match request.op {
        OP_PUT => mailbox
            .put(
                request.tag,
                request.payload.clone(),
                request.proof,
                now_minute,
            )
            .map(|()| Vec::new()),
        OP_GET if request.payload.is_empty() => mailbox.get(&request.tag),
        _ => Err(RelayError::Malformed),
    };
    match result {
        Ok(payload) => WireResponse::new(STATUS_OK, payload),
        Err(error) => WireResponse::from_error(&error),
    }
}

/// Crate version as compiled into the binary.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
#[path = "../../../crates/phantom-crypto/testdata/vectors.rs"]
mod vectors;

#[cfg(test)]
mod tests {
    use super::*;

    const ENDPOINT: &str = "127.0.0.1:7001";

    fn config() -> MailboxConfig {
        MailboxConfig {
            capacity: 8,
            ttl: Duration::from_secs(120),
            max_payload: MAX_SLOT_BYTES,
            difficulty_bits: 8,
            max_minute_skew: 2,
            pow_endpoint: ENDPOINT.to_owned(),
        }
    }

    fn proof(tag: &[u8; 32], payload: &[u8], minute: u64) -> PowProof {
        let context = pow::context(OP_PUT, tag, ENDPOINT, payload);
        let nonce = pow::solve(&context, minute, 8).expect("pow");
        PowProof { minute, nonce }
    }

    #[test]
    fn a_published_slot_can_never_be_overwritten() {
        let mailbox = Mailbox::new(config());
        let tag = [0x5Au8; 32];
        let minute = pow::current_unix_minute();
        let valid = proof(&tag, b"genuine-share", minute);

        mailbox
            .put(tag, b"genuine-share".to_vec(), valid, minute)
            .expect("first put");
        assert_eq!(
            mailbox.put(tag, b"genuine-share".to_vec(), valid, minute),
            Err(RelayError::SlotOccupied)
        );
        assert_eq!(
            mailbox.put(tag, b"forged-share".to_vec(), valid, minute),
            Err(RelayError::InvalidPow)
        );
        let forged = proof(&tag, b"forged-share", minute);
        assert_eq!(
            mailbox.put(tag, b"forged-share".to_vec(), forged, minute),
            Err(RelayError::SlotOccupied)
        );
        assert_eq!(mailbox.get(&tag).expect("get"), b"genuine-share");
    }

    #[test]
    fn rejects_missing_pow_and_oversized_payload() {
        let mailbox = Mailbox::new(config());
        let tag = [0x11u8; 32];
        let minute = pow::current_unix_minute();
        let valid = proof(&tag, b"hello", minute);

        mailbox
            .put(tag, b"hello".to_vec(), valid, minute)
            .expect("valid put");
        assert_eq!(mailbox.get(&tag).expect("get"), b"hello");

        let mut bad = valid;
        bad.nonce ^= 1;
        assert_eq!(
            mailbox.put(tag, b"hello".to_vec(), bad, minute),
            Err(RelayError::InvalidPow)
        );

        let oversized = vec![0u8; MAX_SLOT_BYTES + 1];
        assert_eq!(
            mailbox.put(tag, oversized, valid, minute),
            Err(RelayError::PayloadTooLarge)
        );
    }

    #[test]
    fn ttl_expiry_never_evicts_an_active_slot() {
        let mailbox = Mailbox::new(MailboxConfig {
            capacity: 2,
            ttl: Duration::from_millis(50),
            ..config()
        });
        let minute = pow::current_unix_minute();
        let tag_a = [0xAAu8; 32];
        let tag_b = [0xBBu8; 32];
        let tag_c = [0xCCu8; 32];

        mailbox
            .put(tag_a, b"a".to_vec(), proof(&tag_a, b"a", minute), minute)
            .expect("put a");
        mailbox
            .put(tag_b, b"b".to_vec(), proof(&tag_b, b"b", minute), minute)
            .expect("put b");
        assert_eq!(mailbox.get(&tag_a).expect("get a"), b"a");

        assert_eq!(
            mailbox.put(tag_c, b"c".to_vec(), proof(&tag_c, b"c", minute), minute),
            Err(RelayError::CapacityExhausted)
        );
        assert_eq!(mailbox.get(&tag_a).expect("a survives"), b"a");
        assert_eq!(mailbox.get(&tag_b).expect("b survives"), b"b");

        std::thread::sleep(Duration::from_millis(70));
        mailbox
            .put(tag_c, b"c".to_vec(), proof(&tag_c, b"c", minute), minute)
            .expect("expired slots free capacity");
        mailbox.sweep(Instant::now() + Duration::from_secs(1));
        assert_eq!(mailbox.get(&tag_a), Err(RelayError::NotFound));
    }

    #[test]
    fn remote_removal_and_malformed_reads_are_rejected() {
        let mailbox = Mailbox::new(config());
        let tag = [0x33u8; 32];
        let minute = pow::current_unix_minute();
        mailbox
            .put(tag, b"keep".to_vec(), proof(&tag, b"keep", minute), minute)
            .expect("put");

        let remove = WireRequest {
            op: 2,
            tag,
            proof: PowProof { minute, nonce: 0 },
            payload: Vec::new(),
        };
        assert_eq!(apply(&mailbox, &remove, minute).status, STATUS_MALFORMED);
        let mut malformed_get = WireRequest::get(tag);
        malformed_get.payload = b"unexpected".to_vec();
        assert_eq!(
            apply(&mailbox, &malformed_get, minute).status,
            STATUS_MALFORMED
        );
        assert_eq!(mailbox.get(&tag).expect("slot survives"), b"keep");
    }

    #[test]
    fn missing_endpoint_configuration_fails_closed() {
        let mailbox = Mailbox::default();
        let tag = [0x55u8; 32];
        let minute = pow::current_unix_minute();
        let context = pow::context(OP_PUT, &tag, "", b"payload");
        let proof = PowProof {
            minute,
            nonce: pow::solve(&context, minute, 8).expect("pow"),
        };
        assert_eq!(
            mailbox.put(tag, b"payload".to_vec(), proof, minute),
            Err(RelayError::InvalidPow)
        );
    }

    #[test]
    fn proof_is_bound_to_the_configured_endpoint() {
        let mut other_config = config();
        other_config.pow_endpoint = "127.0.0.1:7002".to_owned();
        let mailbox = Mailbox::new(other_config);
        let tag = [0x44u8; 32];
        let minute = pow::current_unix_minute();
        assert_eq!(
            mailbox.put(
                tag,
                b"payload".to_vec(),
                proof(&tag, b"payload", minute),
                minute
            ),
            Err(RelayError::InvalidPow)
        );
    }

    #[test]
    fn request_budget_is_bounded() {
        let budget = RequestBudget::default();
        for _ in 0..MAX_REQUESTS_PER_MINUTE {
            assert!(budget.accept());
        }
        assert!(!budget.accept());
    }

    #[test]
    fn wire_roundtrip() {
        let tag = [0x42u8; 32];
        let request = WireRequest::put(
            tag,
            b"payload".to_vec(),
            PowProof {
                minute: 7,
                nonce: 9,
            },
        );
        let encoded = request.encode();
        assert_eq!(WireRequest::decode(&encoded), Some(request));
        assert_eq!(
            WireRequest::header_payload_len(&encoded[..REQUEST_HEADER_LEN]),
            Some(7)
        );

        let response = WireResponse::new(STATUS_OK, b"payload".to_vec());
        let encoded = response.encode();
        assert_eq!(WireResponse::decode(&encoded), Some(response));
        assert_eq!(
            WireResponse::header_payload_len(&encoded[..RESPONSE_HEADER_LEN]),
            Some(7)
        );
    }

    #[test]
    fn matches_the_independent_reference() {
        let tag = vectors::array("code.slot_tag");
        let request = WireRequest::put(
            tag,
            vectors::bytes("shamir.share_1"),
            PowProof {
                minute: 29_000_000,
                nonce: vectors::text("mailbox.pow_nonce").parse().expect("nonce"),
            },
        );
        let wire = vectors::bytes("mailbox.put");
        assert_eq!(request.encode(), wire);
        assert_eq!(WireRequest::decode(&wire), Some(request));
        assert_eq!(
            WireRequest::get(tag).encode(),
            vectors::bytes("mailbox.get")
        );
    }
}
