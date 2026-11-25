//! Plain-TCP transport for local blind mailboxes.
//!
//! This is used by the Tor tunnel demo so that the quorum rendezvous can run
//! against three local `phantom-mailboxd` instances while the actual peer
//! tunnel still goes through an Arti onion service. Endpoints ending in
//! `.onion` are routed through Arti by [`RoutingTransportProvider`].

use std::net::IpAddr;
use std::sync::Arc;

use async_trait::async_trait;
use phantom_crypto::pow::PowProof;
use phantom_mailboxd::{
    WireRequest, WireResponse, RESPONSE_HEADER_LEN, STATUS_CAPACITY, STATUS_INVALID_POW,
    STATUS_NOT_FOUND, STATUS_OCCUPIED, STATUS_OK, STATUS_RATE_LIMITED, STATUS_TOO_LARGE,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::tor_engine::{payloads_match, ArtiTorProvider, MailboxEndpoint, MAX_MAILBOX_PAYLOAD};
use crate::{NetError, TransportProvider};

/// TCP transport for a local or remote `phantom-mailboxd`.
#[derive(Debug, Default, Clone, Copy)]
pub struct TcpTransportProvider;

impl TcpTransportProvider {
    /// Creates a TCP transport.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    async fn request(
        &self,
        endpoint: &MailboxEndpoint,
        request: &WireRequest,
    ) -> Result<WireResponse, NetError> {
        // Fail closed on anything that is not explicit loopback. `connect` on a
        // string host goes through the system resolver and speaks cleartext, so
        // a single caller mistake would leak the user's IP and the mailbox name
        // to the local resolver. `.onion` endpoints must go through Arti, and
        // arbitrary hostnames are never legitimate here.
        if !is_loopback_host(&endpoint.onion) {
            return Err(NetError::Unreachable);
        }
        let ip = endpoint
            .onion
            .parse::<IpAddr>()
            .map_err(|_| NetError::Unreachable)?;
        let deadline = std::time::Duration::from_secs(crate::tor_engine::RENDEZVOUS_TIMEOUT_SECS);
        tokio::time::timeout(deadline, async {
            let mut stream = TcpStream::connect((ip, endpoint.port))
                .await
                .map_err(|_| NetError::Unreachable)?;
            stream
                .write_all(&request.encode())
                .await
                .map_err(|_| NetError::Unreachable)?;
            stream.flush().await.map_err(|_| NetError::Unreachable)?;

            let mut header = [0u8; RESPONSE_HEADER_LEN];
            stream
                .read_exact(&mut header)
                .await
                .map_err(|_| NetError::MalformedFrame)?;
            let length =
                WireResponse::header_payload_len(&header).ok_or(NetError::MalformedFrame)?;
            if length > MAX_MAILBOX_PAYLOAD {
                return Err(NetError::MailboxPayloadTooLarge);
            }
            let mut full = Vec::with_capacity(RESPONSE_HEADER_LEN + length);
            full.extend_from_slice(&header);
            if length > 0 {
                let mut payload = vec![0u8; length];
                stream
                    .read_exact(&mut payload)
                    .await
                    .map_err(|_| NetError::MalformedFrame)?;
                full.extend_from_slice(&payload);
            }
            WireResponse::decode(&full).ok_or(NetError::MalformedFrame)
        })
        .await
        .map_err(|_| NetError::Timeout)?
    }
}

#[async_trait]
impl TransportProvider for TcpTransportProvider {
    async fn put(
        &self,
        endpoint: &MailboxEndpoint,
        tag: [u8; 32],
        payload: Vec<u8>,
        proof: PowProof,
    ) -> Result<(), NetError> {
        let request = WireRequest::put(tag, payload, proof);
        let response = self.request(endpoint, &request).await?;
        match response.status {
            STATUS_OK => Ok(()),
            STATUS_OCCUPIED => {
                let stored = self
                    .get(endpoint, tag)
                    .await?
                    .ok_or(NetError::MalformedFrame)?;
                if payloads_match(&request.payload, &stored) {
                    Ok(())
                } else {
                    Err(NetError::MailboxRejected("occupied payload mismatch"))
                }
            }
            STATUS_INVALID_POW => Err(NetError::MailboxRejected("invalid proof-of-work")),
            STATUS_TOO_LARGE => Err(NetError::MailboxPayloadTooLarge),
            STATUS_CAPACITY | STATUS_RATE_LIMITED => {
                Err(NetError::MailboxRejected("mailbox unavailable"))
            }
            _ => Err(NetError::MalformedFrame),
        }
    }

    async fn get(
        &self,
        endpoint: &MailboxEndpoint,
        tag: [u8; 32],
    ) -> Result<Option<Vec<u8>>, NetError> {
        let response = self.request(endpoint, &WireRequest::get(tag)).await?;
        match response.status {
            STATUS_OK => Ok(Some(response.payload)),
            STATUS_NOT_FOUND => Ok(None),
            _ => Err(NetError::MalformedFrame),
        }
    }
}

/// Routes `.onion` endpoints through Arti and everything else through TCP.
pub struct RoutingTransportProvider {
    arti: Arc<ArtiTorProvider>,
    tcp: TcpTransportProvider,
}

impl RoutingTransportProvider {
    /// Creates a routing transport with an already-bootstrapped Arti client.
    #[must_use]
    pub fn new(arti: Arc<ArtiTorProvider>) -> Self {
        Self {
            arti,
            tcp: TcpTransportProvider::new(),
        }
    }
}

#[async_trait]
impl TransportProvider for RoutingTransportProvider {
    async fn put(
        &self,
        endpoint: &MailboxEndpoint,
        tag: [u8; 32],
        payload: Vec<u8>,
        proof: PowProof,
    ) -> Result<(), NetError> {
        if is_onion(endpoint) {
            self.arti.put(endpoint, tag, payload, proof).await
        } else {
            self.tcp.put(endpoint, tag, payload, proof).await
        }
    }

    async fn get(
        &self,
        endpoint: &MailboxEndpoint,
        tag: [u8; 32],
    ) -> Result<Option<Vec<u8>>, NetError> {
        if is_onion(endpoint) {
            self.arti.get(endpoint, tag).await
        } else {
            self.tcp.get(endpoint, tag).await
        }
    }
}

fn is_onion(endpoint: &MailboxEndpoint) -> bool {
    endpoint.onion.ends_with(".onion")
}

/// `true` for an explicit loopback host only.
///
/// Deliberately narrower than [`crate::tor_engine::is_valid_mailbox_host`]:
/// that helper also accepts `.onion` addresses, which must never reach a plain
/// TCP socket.
#[must_use]
pub fn is_loopback_host(host: &str) -> bool {
    host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

#[cfg(test)]
mod tests {
    use phantom_crypto::pow::PowProof;

    use super::*;

    #[tokio::test]
    async fn non_loopback_endpoints_are_rejected_without_connecting() {
        let transport = TcpTransportProvider::new();
        for host in [
            "example.com",
            "localhost",
            "mailbox.onion",
            "10.0.0.1",
            "0.0.0.0",
        ] {
            let endpoint = MailboxEndpoint::new(host, 7001);
            let result = transport
                .get(&endpoint, [0u8; 32])
                .await
                .expect_err("must refuse non-loopback hosts");
            assert!(
                matches!(result, NetError::Unreachable),
                "host {host} returned {result:?}"
            );
            assert!(
                transport
                    .put(
                        &endpoint,
                        [0u8; 32],
                        Vec::new(),
                        PowProof {
                            minute: 0,
                            nonce: 0
                        }
                    )
                    .await
                    .is_err(),
                "host {host}"
            );
        }
    }

    #[test]
    fn loopback_hosts_are_accepted() {
        for host in ["127.0.0.1", "127.0.0.2", "::1"] {
            assert!(is_loopback_host(host), "host {host}");
        }
    }

    #[tokio::test]
    async fn oversized_mailbox_responses_are_rejected() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let address = listener.local_addr().expect("address");
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut header = [0u8; RESPONSE_HEADER_LEN];
            header[1..].copy_from_slice(&((MAX_MAILBOX_PAYLOAD + 1) as u16).to_le_bytes());
            stream.write_all(&header).await.expect("write header");
        });

        let endpoint = MailboxEndpoint::new(address.ip().to_string(), address.port());
        let result = TcpTransportProvider::new().get(&endpoint, [0u8; 32]).await;
        assert!(matches!(result, Err(NetError::MailboxPayloadTooLarge)));
        server.abort();
    }
}
