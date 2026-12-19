//! Quorum rendezvous over three blind mailboxes.
//!
//! Both peers broadcast a SPAKE2 message, wait for at least two coherent
//! replies, publish/fetch the three Shamir shares and reconstruct the
//! `.onion` descriptor plus Tor client-auth credentials. A single dead or
//! Byzantine mailbox must not prevent the rendezvous.

use std::sync::Arc;
use std::time::Duration;

use phantom_crypto::handshake::{
    derive_tor_client_auth, pake_finish, pake_start_a, pake_start_b, TorClientAuth,
};
use phantom_crypto::pow::{self, PowProof, DEFAULT_DIFFICULTY_BITS};
use phantom_crypto::shamir::{self, ShamirError};
use phantom_crypto::RoomCode;
use phantom_mailboxd::{canonical_endpoint, OP_PUT};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::tor_engine::{MailboxEndpoint, TransportProvider, QUORUM_SIZE, QUORUM_THRESHOLD};
use crate::NetError;

const HOST_ID: &[u8] = b"phantomroom-host";
const JOINER_ID: &[u8] = b"phantomroom-joiner";

/// Rejects quorum configurations that do not name three distinct mailboxes.
pub fn validate_mailbox_endpoints(
    endpoints: &[MailboxEndpoint; QUORUM_SIZE],
) -> Result<(), NetError> {
    for first in 0..endpoints.len() {
        for second in (first + 1)..endpoints.len() {
            if endpoints[first] == endpoints[second] {
                return Err(NetError::MalformedFrame);
            }
        }
    }
    Ok(())
}

/// Quorum retry policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuorumConfig {
    /// PoW difficulty in leading zero bits.
    pub difficulty_bits: u32,
    /// Number of retry rounds.
    pub retries: usize,
    /// Delay between retry rounds.
    pub retry_delay: Duration,
}

impl QuorumConfig {
    /// Policy for real sessions where the two people act minutes apart.
    ///
    /// The host publishes its PAKE message and then waits for the joiner, who
    /// only receives the join bundle out of band at that moment. Polling for
    /// about 100 seconds keeps the wait inside the mailbox slot TTL (120 s)
    /// while still giving a human time to paste the bundle. The joiner uses the
    /// same window to wait for the shares the host publishes after its PoW.
    #[must_use]
    pub const fn live_session() -> Self {
        Self {
            difficulty_bits: DEFAULT_DIFFICULTY_BITS,
            retries: 50,
            retry_delay: Duration::from_secs(2),
        }
    }
}

impl Default for QuorumConfig {
    fn default() -> Self {
        Self {
            difficulty_bits: DEFAULT_DIFFICULTY_BITS,
            retries: 8,
            retry_delay: Duration::from_millis(10),
        }
    }
}

/// Successful rendezvous output.
pub struct RendezvousResult {
    /// Reconstructed `.onion` descriptor.
    pub descriptor: Zeroizing<String>,
    /// SPAKE2-derived tunnel authentication key.
    pub k_pake: Zeroizing<[u8; 32]>,
    /// Deterministic Tor v3 client-auth keypair.
    ///
    /// Derived from the room code's PAKE secret, exactly like the key the host
    /// installs when it launches its restricted-discovery onion service. The
    /// host launches the service *before* the rendezvous, so it cannot use the
    /// SPAKE2 output here: deriving the joiner key from `k_pake` produced a key
    /// the service never authorised and the joiner could not discover it.
    pub client_auth: TorClientAuth,
}

/// Quorum rendezvous client.
pub struct QuorumRendezvous {
    endpoints: [MailboxEndpoint; QUORUM_SIZE],
    transport: Arc<dyn TransportProvider>,
    slot_tag: [u8; 32],
    pake_secret: Zeroizing<[u8; 32]>,
    config: QuorumConfig,
}

impl QuorumRendezvous {
    /// Creates a rendezvous client for a room code.
    #[must_use]
    pub fn new(
        endpoints: [MailboxEndpoint; QUORUM_SIZE],
        transport: Arc<dyn TransportProvider>,
        code: &RoomCode,
        config: QuorumConfig,
    ) -> Self {
        Self {
            endpoints,
            transport,
            slot_tag: code.slot_tag(),
            pake_secret: code.pake_secret(),
            config,
        }
    }

    /// Host side: publishes the descriptor shares and returns the local result.
    pub async fn host(&self, descriptor: &str) -> Result<RendezvousResult, NetError> {
        self.validate_endpoints()?;
        let (state, message_a) = pake_start_a(&self.pake_secret, HOST_ID, JOINER_ID);
        self.put_broadcast(message_tag(&self.slot_tag, b"a"), message_a)
            .await?;
        let message_b = self.get_quorum(message_tag(&self.slot_tag, b"b")).await?;
        let k_pake = pake_finish(state, &message_b).map_err(|_| NetError::PakeFailed)?;

        let shares = shamir::split(descriptor.as_bytes(), &k_pake)
            .map_err(|_| NetError::ReconstructionFailed)?;
        let mut published = 0usize;
        for (index, share) in shares.into_iter().enumerate() {
            let tag = share_tag(&k_pake, index);
            if self
                .put_to(&self.endpoints[index], tag, share)
                .await
                .is_ok()
            {
                published += 1;
            }
        }
        if published < QUORUM_THRESHOLD {
            return Err(NetError::QuorumNotReached(published));
        }

        let client_auth = derive_tor_client_auth(&self.pake_secret);
        Ok(RendezvousResult {
            descriptor: Zeroizing::new(descriptor.to_owned()),
            k_pake,
            client_auth,
        })
    }

    /// Joiner side: reconstructs the descriptor from at least two shares.
    pub async fn joiner(&self) -> Result<RendezvousResult, NetError> {
        self.validate_endpoints()?;
        let (state, message_b) = pake_start_b(&self.pake_secret, HOST_ID, JOINER_ID);
        self.put_broadcast(message_tag(&self.slot_tag, b"b"), message_b)
            .await?;
        let message_a = self.get_quorum(message_tag(&self.slot_tag, b"a")).await?;
        let k_pake = pake_finish(state, &message_a).map_err(|_| NetError::PakeFailed)?;

        let mut last_error = NetError::ReconstructionFailed;
        for _ in 0..self.config.retries {
            let mut shares = Vec::with_capacity(QUORUM_SIZE);
            for index in 0..QUORUM_SIZE {
                let tag = share_tag(&k_pake, index);
                if let Ok(Some(share)) = self.transport.get(&self.endpoints[index], tag).await {
                    shares.push(share);
                }
            }
            match shamir::recover_descriptor(&shares, &k_pake) {
                Ok(descriptor) => {
                    let client_auth = derive_tor_client_auth(&self.pake_secret);
                    return Ok(RendezvousResult {
                        descriptor,
                        k_pake,
                        client_auth,
                    });
                }
                Err(error) => last_error = map_shamir(error),
            }
            tokio::time::sleep(self.config.retry_delay).await;
        }
        Err(last_error)
    }

    fn validate_endpoints(&self) -> Result<(), NetError> {
        validate_mailbox_endpoints(&self.endpoints)
    }

    async fn put_broadcast(&self, tag: [u8; 32], payload: Vec<u8>) -> Result<(), NetError> {
        let futures = self
            .endpoints
            .iter()
            .map(|endpoint| self.put_to(endpoint, tag, payload.clone()));
        let results = futures::future::join_all(futures).await;
        let successes = results.iter().filter(|result| result.is_ok()).count();
        if successes >= QUORUM_THRESHOLD {
            Ok(())
        } else {
            Err(NetError::QuorumNotReached(successes))
        }
    }

    async fn get_quorum(&self, tag: [u8; 32]) -> Result<Vec<u8>, NetError> {
        let deadline = Duration::from_secs(crate::tor_engine::RENDEZVOUS_TIMEOUT_SECS);
        let mut best = 0usize;
        for _ in 0..self.config.retries {
            // Per-request deadlines keep `join_all` bounded even if one mailbox
            // silently blackholes the connection.
            let futures = self.endpoints.iter().map(|endpoint| async move {
                tokio::time::timeout(deadline, self.transport.get(endpoint, tag))
                    .await
                    .ok()
                    .and_then(Result::ok)
                    .flatten()
            });
            let results = futures::future::join_all(futures).await;
            let payloads: Vec<Vec<u8>> = results.into_iter().flatten().collect();
            for payload in &payloads {
                // Constant-time equality: an early-exit `==` leaks how many
                // leading bytes two payloads share to anyone who can time the
                // client, which is free side-channel information about the
                // quorum replies.
                let count = payloads
                    .iter()
                    .filter(|other| {
                        other.len() == payload.len()
                            && bool::from(other.as_slice().ct_eq(payload.as_slice()))
                    })
                    .count();
                best = best.max(count);
                if count >= QUORUM_THRESHOLD {
                    return Ok(payload.clone());
                }
            }
            tokio::time::sleep(self.config.retry_delay).await;
        }
        Err(NetError::QuorumNotReached(best))
    }

    async fn put_to(
        &self,
        endpoint: &MailboxEndpoint,
        tag: [u8; 32],
        payload: Vec<u8>,
    ) -> Result<(), NetError> {
        let minute = pow::current_unix_minute();
        let difficulty = self.config.difficulty_bits;
        let context = pow::context(
            OP_PUT,
            &tag,
            &canonical_endpoint(&endpoint.onion, endpoint.port),
            &payload,
        );
        let deadline = Duration::from_secs(crate::tor_engine::RENDEZVOUS_TIMEOUT_SECS);
        let nonce = tokio::time::timeout(
            deadline,
            tokio::task::spawn_blocking(move || pow::solve(&context, minute, difficulty)),
        )
        .await
        .map_err(|_| NetError::Timeout)?
        .map_err(|_| NetError::Timeout)?
        .map_err(|_| NetError::PowFailed)?;
        self.transport
            .put(endpoint, tag, payload, PowProof { minute, nonce })
            .await
    }
}

fn message_tag(slot_tag: &[u8; 32], role: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"phantomroom-rendezvous-message-v1");
    hasher.update(role);
    hasher.update(slot_tag);
    *hasher.finalize().as_bytes()
}

fn share_tag(k_pake: &[u8; 32], index: usize) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"phantomroom-rendezvous-share-v1");
    hasher.update(&(index as u64).to_le_bytes());
    hasher.update(k_pake);
    *hasher.finalize().as_bytes()
}

fn map_shamir(error: ShamirError) -> NetError {
    match error {
        ShamirError::InvalidDescriptor => NetError::InvalidDescriptor,
        _ => NetError::ReconstructionFailed,
    }
}
