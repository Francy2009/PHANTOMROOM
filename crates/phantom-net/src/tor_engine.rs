//! Ephemeral in-RAM Arti transport and deterministic in-memory mock.
//!
//! The real provider boots Arti with an ephemeral keystore and RAM-backed
//! state/cache directories, then speaks the blind-mailbox wire protocol over
//! onion streams. The mock provider gives the test-suite a deterministic,
//! offline, millisecond-scale transport with injectable faults.

use std::collections::HashMap;
use std::net::IpAddr;
#[cfg(target_os = "linux")]
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use futures::io::{AsyncReadExt, AsyncWriteExt};
use futures::stream::BoxStream;
use futures::StreamExt;
use phantom_crypto::handshake::TorClientAuth;
use phantom_crypto::pow::PowProof;
use phantom_mailboxd::{
    apply, Mailbox, RelayError, WireRequest, WireResponse, RESPONSE_HEADER_LEN, STATUS_CAPACITY,
    STATUS_INVALID_POW, STATUS_NOT_FOUND, STATUS_OCCUPIED, STATUS_OK, STATUS_RATE_LIMITED,
    STATUS_TOO_LARGE,
};
use safelog::DisplayRedacted;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_util::compat::FuturesAsyncReadCompatExt;
use tor_cell::relaycell::msg::Connected;
use tor_hscrypto::pk::HsClientDescEncKey;
use tor_hsservice::config::restricted_discovery::HsClientNickname;
use tor_hsservice::config::OnionServiceConfigBuilder;
use tor_hsservice::{handle_rend_requests, HsNickname, RunningOnionService, StreamRequest};

use crate::NetError;

/// Default timeout for a single rendezvous request.
pub const RENDEZVOUS_TIMEOUT_SECS: u64 = 45;

/// Number of blind mailboxes contacted by the rendezvous quorum.
pub const QUORUM_SIZE: usize = 3;

/// Number of coherent replies required to proceed.
pub const QUORUM_THRESHOLD: usize = 2;

/// Maximum mailbox payload accepted by the transport (2 KiB).
pub const MAX_MAILBOX_PAYLOAD: usize = phantom_mailboxd::MAX_SLOT_BYTES;

/// Blind mailbox endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct MailboxEndpoint {
    /// Onion address, including `.onion` for the real provider.
    pub onion: String,
    /// TCP port.
    pub port: u16,
}

impl MailboxEndpoint {
    /// Creates an endpoint.
    #[must_use]
    pub fn new(onion: impl Into<String>, port: u16) -> Self {
        Self {
            onion: onion.into(),
            port,
        }
    }
}

/// Returns `true` for an explicit loopback host or a syntactically valid Tor
/// v3 onion address.
///
/// Join strings are attacker-influenced input. Rejecting arbitrary hostnames
/// prevents a malicious bundle from routing the joiner through cleartext TCP
/// and leaking its IP via DNS resolution.
#[must_use]
pub fn is_valid_mailbox_host(host: &str) -> bool {
    if host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback()) {
        return true;
    }
    let Some(prefix) = host.strip_suffix(".onion") else {
        return false;
    };
    prefix.len() == 56
        && prefix
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || (b'2'..=b'7').contains(&byte))
}

/// Transport abstraction used by the rendezvous quorum.
#[async_trait]
pub trait TransportProvider: Send + Sync {
    /// Writes a slot.
    async fn put(
        &self,
        endpoint: &MailboxEndpoint,
        tag: [u8; 32],
        payload: Vec<u8>,
        proof: PowProof,
    ) -> Result<(), NetError>;

    /// Reads a slot, returning `None` when it is missing.
    async fn get(
        &self,
        endpoint: &MailboxEndpoint,
        tag: [u8; 32],
    ) -> Result<Option<Vec<u8>>, NetError>;
}

/// Injectable mock faults.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MockFault {
    /// Honest endpoint.
    None,
    /// Every request fails as unreachable.
    Offline,
    /// Every other read returns a garbage payload.
    GarbageHalf,
    /// Writes store a one-bit-corrupted payload.
    CorruptPayload,
}

struct MockEndpoint {
    mailbox: Arc<Mailbox>,
    fault: MockFault,
    gets: AtomicUsize,
}

/// Deterministic in-memory transport with fault injection.
#[derive(Default)]
pub struct MockMemoryTorProvider {
    endpoints: Mutex<HashMap<MailboxEndpoint, MockEndpoint>>,
}

impl MockMemoryTorProvider {
    /// Creates an empty mock transport.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a mailbox endpoint.
    pub fn register(&self, endpoint: MailboxEndpoint, mailbox: Arc<Mailbox>) {
        self.endpoints
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(
                endpoint,
                MockEndpoint {
                    mailbox,
                    fault: MockFault::None,
                    gets: AtomicUsize::new(0),
                },
            );
    }

    /// Sets the fault for an endpoint.
    pub fn set_fault(&self, endpoint: &MailboxEndpoint, fault: MockFault) {
        if let Some(entry) = self
            .endpoints
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get_mut(endpoint)
        {
            entry.fault = fault;
        }
    }
}

#[async_trait]
impl TransportProvider for MockMemoryTorProvider {
    async fn put(
        &self,
        endpoint: &MailboxEndpoint,
        tag: [u8; 32],
        payload: Vec<u8>,
        proof: PowProof,
    ) -> Result<(), NetError> {
        let mut endpoints = self
            .endpoints
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let entry = endpoints.get_mut(endpoint).ok_or(NetError::Unreachable)?;
        if entry.fault == MockFault::Offline {
            return Err(NetError::Unreachable);
        }
        let payload = if entry.fault == MockFault::CorruptPayload && !payload.is_empty() {
            let mut corrupted = payload;
            corrupted[0] ^= 0x01;
            corrupted
        } else {
            payload
        };
        let request = WireRequest::put(tag, payload, proof);
        let response = apply(
            &entry.mailbox,
            &request,
            phantom_crypto::pow::current_unix_minute(),
        );
        match response.status {
            STATUS_OK => Ok(()),
            STATUS_OCCUPIED => {
                let stored = entry.mailbox.get(&tag).map_err(map_relay)?;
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
        let mut endpoints = self
            .endpoints
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let entry = endpoints.get_mut(endpoint).ok_or(NetError::Unreachable)?;
        match entry.fault {
            MockFault::Offline => Err(NetError::Unreachable),
            MockFault::GarbageHalf if entry.gets.fetch_add(1, Ordering::Relaxed) % 2 == 0 => {
                Ok(Some(vec![0xA5; 64]))
            }
            _ => match entry.mailbox.get(&tag) {
                Ok(payload) => Ok(Some(payload)),
                Err(RelayError::NotFound) => Ok(None),
                Err(error) => Err(map_relay(error)),
            },
        }
    }
}

pub(crate) fn payloads_match(expected: &[u8], actual: &[u8]) -> bool {
    expected.len() == actual.len() && bool::from(expected.ct_eq(actual))
}

fn map_relay(error: RelayError) -> NetError {
    match error {
        RelayError::InvalidPow => NetError::MailboxRejected("invalid proof-of-work"),
        RelayError::PayloadTooLarge => NetError::MailboxPayloadTooLarge,
        RelayError::NotFound => NetError::MailboxRejected("not found"),
        RelayError::CapacityExhausted => NetError::MailboxRejected("capacity exhausted"),
        // Mock transport only: the real providers map this to success.
        RelayError::SlotOccupied => NetError::MailboxRejected("slot already occupied"),
        RelayError::Malformed => NetError::MalformedFrame,
        RelayError::RateLimited => NetError::MailboxRejected("request budget exhausted"),
    }
}

/// Hosted Arti onion service used for the peer tunnel.
pub struct OnionService {
    running: Arc<RunningOnionService>,
    requests: BoxStream<'static, StreamRequest>,
}

impl OnionService {
    /// Onion address, if the identity key is already available.
    #[must_use]
    pub fn onion_address(&self) -> Option<String> {
        self.running
            .onion_address()
            .map(|id| id.display_unredacted().to_string())
    }

    /// Waits until the onion address is available.
    pub async fn wait_for_address(&mut self) -> Result<String, NetError> {
        for _ in 0..100 {
            if let Some(address) = self.onion_address() {
                return Ok(address);
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        Err(NetError::TransportInit("onion address unavailable"))
    }

    /// Accepts the next onion stream request.
    pub async fn accept(&mut self) -> Option<impl AsyncRead + AsyncWrite + Send + Unpin + 'static> {
        while let Some(request) = self.requests.next().await {
            if let Ok(stream) = request.accept(Connected::new_empty()).await {
                return Some(stream.compat());
            }
        }
        None
    }
}

/// Real Arti transport with an ephemeral keystore and RAM-backed state.
pub struct ArtiTorProvider {
    client: Arc<arti_client::TorClient<tor_rtcompat::PreferredRuntime>>,
    /// One `IsolationToken` per destination.
    ///
    /// Without it every stream of a `TorClient` may share circuits, so the
    /// three rendezvous mailboxes and the peer tunnel would be linkable by a
    /// colluding guard or relay set. One token per endpoint keeps them on
    /// separate circuits while still reusing a circuit for repeated requests to
    /// the same mailbox.
    isolation: Mutex<HashMap<MailboxEndpoint, arti_client::IsolationToken>>,
    /// Per-instance `/dev/shm` directory, removed on drop.
    ///
    /// Keeping the guard here (instead of deleting a PID-derived path at every
    /// start) is what makes two providers in one process safe: neither can
    /// wipe the other's state.
    #[cfg(target_os = "linux")]
    _ram_dir: phantom_mem::RamDir,
}

fn install_rustls_provider() {
    use std::sync::Once;
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

impl ArtiTorProvider {
    /// Boots Arti with `/dev/shm` state/cache and an in-memory keystore.
    #[cfg(target_os = "linux")]
    pub async fn new() -> Result<Self, NetError> {
        install_rustls_provider();
        // A fresh, randomly named 0700 directory on tmpfs. `RamDir::create`
        // fails closed when the path already exists, when `chmod` fails, or
        // when `/dev/shm` is not really RAM-backed, so Arti never writes its
        // state into a directory owned by somebody else or onto a disk.
        let ram_dir = phantom_mem::RamDir::create(Path::new("/dev/shm"), "phantomroom-arti")
            .map_err(|_| NetError::TransportInit("state directory"))?;
        let state = ram_dir.join("state");
        let cache = ram_dir.join("cache");
        std::fs::create_dir(&state).map_err(|_| NetError::TransportInit("state directory"))?;
        std::fs::create_dir(&cache).map_err(|_| NetError::TransportInit("cache directory"))?;

        let mut builder =
            arti_client::config::TorClientConfigBuilder::from_directories(&state, &cache);
        builder
            .storage()
            .keystore()
            .enabled(tor_config::BoolOrAuto::Explicit(true))
            .primary()
            .kind(tor_config::ExplicitOrAuto::Explicit(
                tor_keymgr::config::ArtiKeystoreKind::Ephemeral,
            ));
        #[cfg(feature = "test-network")]
        test_network::apply(&mut builder)?;
        let config = builder
            .build()
            .map_err(|_| NetError::TransportInit("arti configuration"))?;
        let client = arti_client::TorClient::create_bootstrapped(config)
            .await
            .map_err(|_| NetError::TransportInit("arti bootstrap"))?;
        Ok(Self {
            client,
            isolation: Mutex::new(HashMap::new()),
            _ram_dir: ram_dir,
        })
    }

    /// Non-Linux hosts have no guaranteed RAM-backed filesystem, so the real
    /// provider fails closed instead of writing Arti state to disk.
    #[cfg(not(target_os = "linux"))]
    pub async fn new() -> Result<Self, NetError> {
        install_rustls_provider();
        Err(NetError::TransportInit(
            "Arti RAM-backed state requires Linux /dev/shm",
        ))
    }

    /// Launches an onion service for the peer tunnel.
    ///
    /// When `client_auth` is supplied the service runs in Tor *restricted
    /// discovery* mode: only clients holding the deterministic
    /// `KS_hsc_desc_enc` key derived from the room code can even discover the
    /// service. Unauthorized clients cannot reach the introduction points, so
    /// they cannot occupy the single accept slot or exhaust the handshake
    /// path.
    pub async fn launch_onion_service(
        &self,
        nickname: &str,
        client_auth: Option<&TorClientAuth>,
    ) -> Result<OnionService, NetError> {
        let nickname = HsNickname::new(nickname.to_owned())
            .map_err(|_| NetError::TransportInit("invalid onion nickname"))?;
        let mut builder = OnionServiceConfigBuilder::default();
        builder.nickname(nickname);
        if let Some(client_auth) = client_auth {
            let client_nickname: HsClientNickname = "phantomroom"
                .parse()
                .map_err(|_| NetError::TransportInit("invalid client auth nickname"))?;
            let secret: tor_llcrypto::pk::curve25519::StaticSecret = (*client_auth.secret).into();
            let secret: tor_hscrypto::pk::HsClientDescEncSecretKey = secret.into();
            let keypair = tor_hscrypto::pk::HsClientDescEncKeypair::from_secret_key(secret);
            let restricted = builder.restricted_discovery();
            restricted.enabled(true);
            restricted
                .static_keys()
                .access()
                .push((client_nickname, HsClientDescEncKey::from(&keypair)));
        }
        let config = builder
            .build()
            .map_err(|_| NetError::TransportInit("onion service config"))?;
        let Some((running, requests)) = self
            .client
            .launch_onion_service(config)
            .map_err(|_| NetError::TransportInit("launch onion service"))?
        else {
            return Err(NetError::TransportInit("onion service disabled"));
        };
        let requests = Box::pin(handle_rend_requests(requests));
        Ok(OnionService { running, requests })
    }

    /// Returns the isolation token for `endpoint`, creating it on first use.
    fn isolation_for(&self, endpoint: &MailboxEndpoint) -> arti_client::IsolationToken {
        let mut map = self
            .isolation
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *map.entry(endpoint.clone())
            .or_insert_with(arti_client::IsolationToken::new)
    }

    fn stream_prefs(&self, endpoint: &MailboxEndpoint) -> arti_client::StreamPrefs {
        let mut prefs = arti_client::StreamPrefs::new();
        prefs.set_isolation(self.isolation_for(endpoint));
        prefs
    }

    /// Opens a stream to an onion service.
    pub async fn connect_stream(
        &self,
        onion: &str,
        port: u16,
    ) -> Result<impl AsyncRead + AsyncWrite + Send + Unpin + 'static, NetError> {
        let endpoint = MailboxEndpoint::new(onion, port);
        let prefs = self.stream_prefs(&endpoint);
        tokio::time::timeout(
            Duration::from_secs(RENDEZVOUS_TIMEOUT_SECS),
            self.client
                .connect_with_prefs((endpoint.onion.as_str(), endpoint.port), &prefs),
        )
        .await
        .map_err(|_| NetError::Timeout)?
        .map(|stream| stream.compat())
        .map_err(|_| NetError::Unreachable)
    }

    /// Installs a deterministic `KS_tor_client_auth` key for an onion service.
    pub fn install_client_auth(
        &self,
        endpoint: &MailboxEndpoint,
        secret: &[u8; 32],
    ) -> Result<(), NetError> {
        let hs_id: tor_hscrypto::pk::HsId = endpoint
            .onion
            .parse()
            .map_err(|_| NetError::TransportInit("invalid onion id"))?;
        let secret: tor_llcrypto::pk::curve25519::StaticSecret = (*secret).into();
        let secret: tor_hscrypto::pk::HsClientDescEncSecretKey = secret.into();
        let keypair = tor_hscrypto::pk::HsClientDescEncKeypair::from_secret_key(secret);
        let specifier = tor_hsclient::HsClientDescEncKeypairSpecifier::new(hs_id);
        self.client
            .keymgr()
            .map_err(|_| NetError::TransportInit("keymgr unavailable"))?
            .insert(
                keypair,
                &specifier,
                tor_keymgr::KeystoreSelector::Primary,
                true,
            )
            .map_err(|_| NetError::TransportInit("client auth insertion"))?;
        Ok(())
    }

    async fn request(
        &self,
        endpoint: &MailboxEndpoint,
        request: &WireRequest,
    ) -> Result<WireResponse, NetError> {
        let prefs = self.stream_prefs(endpoint);
        tokio::time::timeout(Duration::from_secs(RENDEZVOUS_TIMEOUT_SECS), async {
            let mut stream = self
                .client
                .connect_with_prefs((endpoint.onion.as_str(), endpoint.port), &prefs)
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
impl TransportProvider for ArtiTorProvider {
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

/// Private Tor test networks (Chutney), compiled only with the
/// `test-network` feature.
#[cfg(feature = "test-network")]
mod test_network {
    use arti_client::config::TorClientConfigBuilder;

    use crate::NetError;

    /// Environment variable naming the `arti.toml` Chutney writes into its
    /// `net/nodes` directory.
    pub const ENV: &str = "PHANTOMROOM_TEST_TOR_NETWORK";

    /// Copies the test network's authorities, fallbacks, path rules and
    /// address filter into `builder`. Storage and keystore settings from the
    /// file are ignored: state stays in `/dev/shm` and keys stay in memory.
    pub fn apply(builder: &mut TorClientConfigBuilder) -> Result<(), NetError> {
        let Some(path) = std::env::var_os(ENV) else {
            return Ok(());
        };
        let text = std::fs::read_to_string(&path)
            .map_err(|_| NetError::TransportInit("test network config unreadable"))?;
        apply_toml(builder, &text)?;
        eprintln!(
            "WARNING: test build — Tor directory replaced by {} (NOT anonymous)",
            std::path::Path::new(&path).display()
        );
        Ok(())
    }

    fn apply_toml(builder: &mut TorClientConfigBuilder, text: &str) -> Result<(), NetError> {
        let invalid = |_| NetError::TransportInit("test network config invalid");
        let mut table: toml::Table = toml::from_str(text).map_err(invalid)?;
        normalise_authorities(&mut table);
        let mut parsed: TorClientConfigBuilder =
            toml::Value::Table(table).try_into().map_err(invalid)?;
        *builder.tor_network() = parsed.tor_network().clone();
        *builder.path_rules() = parsed.path_rules().clone();
        *builder.address_filter() = parsed.address_filter().clone();
        Ok(())
    }

    /// Chutney releases older than Arti's proposal-330 authority format
    /// write `authorities = [{name = "..", v3ident = ".."}, ..]`; current
    /// Arti reads `[tor_network.authorities] v3idents = [..]`. Accept both.
    fn normalise_authorities(table: &mut toml::Table) {
        let Some(toml::Value::Table(network)) = table.get_mut("tor_network") else {
            return;
        };
        let Some(toml::Value::Array(entries)) = network.get("authorities") else {
            return;
        };
        let v3idents: Vec<toml::Value> = entries
            .iter()
            .filter_map(|entry| entry.get("v3ident").cloned())
            .collect();
        let mut contacts = toml::Table::new();
        contacts.insert("v3idents".to_owned(), toml::Value::Array(v3idents));
        network.insert("authorities".to_owned(), toml::Value::Table(contacts));
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// The exact shape `chutney configure` writes to `net/nodes/arti.toml`.
        const CHUTNEY_ARTI_TOML: &str = r#"[storage]
cache_dir = "/somewhere/else/arti/cache"
state_dir = "/somewhere/else/arti/state"

[path_rules]
ipv4_subnet_family_prefix = 33
ipv6_subnet_family_prefix = 129

[address_filter]
allow_local_addrs = true

[tor_network]
fallback_caches = [
    {rsa_identity = "6E1B5E6C3A3F0C2E7D46E2E5DB1C3C9C2A1F0B11", ed_identity = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8", orports = ["127.0.0.1:5000"]},
    {rsa_identity = "7F2C6F7D4B401D3F8E57F3F6EC2D4DAD3B201C22", ed_identity = "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8", orports = ["127.0.0.1:5001"]},
]
authorities = [
    {name = "test000a", v3ident = "1A2B3C4D5E6F708192A3B4C5D6E7F80912A3B4C5"},
    {name = "test001a", v3ident = "2B3C4D5E6F708192A3B4C5D6E7F80912A3B4C5D6"},
]"#;

        fn base_builder() -> TorClientConfigBuilder {
            TorClientConfigBuilder::from_directories("/dev/shm/x/state", "/dev/shm/x/cache")
        }

        #[test]
        fn chutney_config_replaces_network_but_not_storage() {
            let mut builder = base_builder();
            apply_toml(&mut builder, CHUTNEY_ARTI_TOML).expect("chutney arti.toml parses");
            let config = builder.build().expect("config builds");
            let default = base_builder().build().expect("default builds");
            assert_ne!(config, default, "network settings must change");

            // Storage stays where PhantomRoom put it.
            let mut storage_only = base_builder();
            *storage_only.tor_network() = builder.tor_network().clone();
            *storage_only.path_rules() = builder.path_rules().clone();
            *storage_only.address_filter() = builder.address_filter().clone();
            assert_eq!(storage_only.build().expect("builds"), config);
        }

        #[test]
        fn current_authority_format_is_accepted() {
            let text = CHUTNEY_ARTI_TOML.replace(
                r#"authorities = [
    {name = "test000a", v3ident = "1A2B3C4D5E6F708192A3B4C5D6E7F80912A3B4C5"},
    {name = "test001a", v3ident = "2B3C4D5E6F708192A3B4C5D6E7F80912A3B4C5D6"},
]"#,
                r#"[tor_network.authorities]
v3idents = ["1A2B3C4D5E6F708192A3B4C5D6E7F80912A3B4C5", "2B3C4D5E6F708192A3B4C5D6E7F80912A3B4C5D6"]"#,
            );
            assert_ne!(text, CHUTNEY_ARTI_TOML);
            let mut legacy = base_builder();
            apply_toml(&mut legacy, CHUTNEY_ARTI_TOML).expect("legacy format");
            let mut current = base_builder();
            apply_toml(&mut current, &text).expect("current format");
            assert_eq!(
                legacy.build().expect("builds"),
                current.build().expect("builds")
            );
        }

        #[test]
        fn garbage_is_rejected() {
            let mut builder = base_builder();
            assert!(apply_toml(&mut builder, "[tor_network]\nfallback_caches = 7").is_err());
        }
    }
}
