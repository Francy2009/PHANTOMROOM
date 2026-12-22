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
use futures::future::BoxFuture;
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

use crate::multipath::{BoxedPath, PathAcceptor, PathDialer};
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

/// Builds the onion identity keypair deterministically derived from a seed.
fn identity_keypair_from_seed(seed: &[u8; 32]) -> tor_hscrypto::pk::HsIdKeypair {
    let keypair = tor_llcrypto::pk::ed25519::Keypair::from_bytes(seed);
    let expanded = tor_llcrypto::pk::ed25519::ExpandedKeypair::from(&keypair);
    tor_hscrypto::pk::HsIdKeypair::from(expanded)
}

/// `.onion` address of the identity derived from `seed`.
///
/// The host passes the same seed to
/// [`ArtiTorProvider::launch_onion_service_with_identity`]; the joiner only
/// needs this address, so peers meet on Tor with nothing but the room code.
#[must_use]
pub fn onion_address_from_seed(seed: &[u8; 32]) -> String {
    let keypair = identity_keypair_from_seed(seed);
    let public = tor_hscrypto::pk::HsIdKey::from(&keypair);
    public.id().display_unredacted().to_string()
}

/// Hosted Arti onion service used for the peer tunnel.
pub struct OnionService {
    running: Arc<RunningOnionService>,
    requests: BoxStream<'static, StreamRequest>,
    /// Stream being accepted, kept here so that `accept` can be cancelled
    /// without losing it.
    accepting: Option<BoxFuture<'static, Option<BoxedPath>>>,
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

    /// Whether the service has published a descriptor and is reachable.
    #[must_use]
    pub fn is_reachable(&self) -> bool {
        use tor_hsservice::status::State;
        matches!(
            self.running.status().state(),
            State::Running | State::DegradedReachable
        )
    }

    /// Accepts the next onion stream request. Cancel-safe.
    pub async fn accept(&mut self) -> Option<BoxedPath> {
        loop {
            if let Some(accepting) = &mut self.accepting {
                let stream = accepting.await;
                self.accepting = None;
                if stream.is_some() {
                    return stream;
                }
            }
            let request = self.requests.next().await?;
            self.accepting = Some(Box::pin(async move {
                let stream = request.accept(Connected::new_empty()).await.ok()?;
                Some(Box::new(stream.compat()) as BoxedPath)
            }));
        }
    }
}

#[async_trait]
impl PathAcceptor for OnionService {
    async fn accept_path(&mut self) -> Option<BoxedPath> {
        self.accept().await
    }
}

/// Opens additional paths to one onion service.
///
/// Every call uses a new isolation token: Arti then fetches the descriptor
/// and builds the introduction and rendezvous circuits again, sharing none of
/// them with the other paths.
pub struct OnionDialer<'a> {
    provider: &'a ArtiTorProvider,
    endpoint: MailboxEndpoint,
}

#[async_trait]
impl PathDialer for OnionDialer<'_> {
    async fn dial_path(&self) -> Result<BoxedPath, NetError> {
        let mut prefs = arti_client::StreamPrefs::new();
        prefs.set_isolation(arti_client::IsolationToken::new());
        self.provider
            .connect_with(&self.endpoint, &prefs)
            .await
            .map(|stream| Box::new(stream) as BoxedPath)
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
    /// Relays of every circuit opened towards an onion service.
    #[cfg(feature = "test-network")]
    circuits: Mutex<Vec<Vec<String>>>,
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
        let (builder, ram_dir) = Self::ram_config(crate::pluggable::installed_bridges())?;
        Self::bootstrap(builder, ram_dir).await
    }

    /// Boots on a private Tor network instead of the public one.
    ///
    /// `description` is the `network.txt` written by
    /// `scripts/tor-testnet.sh`. Only exists with the `test-network` cargo
    /// feature, which no released binary enables: the end-to-end tests use it
    /// to exercise real circuits and onion services offline.
    #[cfg(all(feature = "test-network", target_os = "linux"))]
    pub async fn new_on_test_network(description: &str) -> Result<Self, NetError> {
        let (mut builder, ram_dir) = Self::ram_config(None)?;
        crate::test_network::apply(&mut builder, description)
            .ok_or(NetError::TransportInit("test network description"))?;
        Self::bootstrap(builder, ram_dir).await
    }

    #[cfg(target_os = "linux")]
    async fn bootstrap(
        builder: arti_client::config::TorClientConfigBuilder,
        ram_dir: phantom_mem::RamDir,
    ) -> Result<Self, NetError> {
        let config = builder
            .build()
            .map_err(|_| NetError::TransportInit("arti configuration"))?;
        let client = arti_client::TorClient::create_bootstrapped(config)
            .await
            .map_err(|_| NetError::TransportInit("arti bootstrap"))?;
        Ok(Self {
            client,
            isolation: Mutex::new(HashMap::new()),
            #[cfg(feature = "test-network")]
            circuits: Mutex::new(Vec::new()),
            _ram_dir: ram_dir,
        })
    }

    /// Same RAM-only configuration as [`ArtiTorProvider::new`] without
    /// waiting for a bootstrap (key-management tests only). Launching a
    /// service starts a background bootstrap whose outcome is irrelevant.
    #[cfg(all(test, target_os = "linux"))]
    async fn new_unbootstrapped(
        bridges: Option<&crate::pluggable::BridgeSetup>,
    ) -> Result<Self, NetError> {
        let (builder, ram_dir) = Self::ram_config(bridges)?;
        let config = builder
            .build()
            .map_err(|_| NetError::TransportInit("arti configuration"))?;
        let client = arti_client::TorClient::builder()
            .config(config)
            .bootstrap_behavior(arti_client::BootstrapBehavior::OnDemand)
            .create_unbootstrapped_async()
            .await
            .map_err(|_| NetError::TransportInit("arti client"))?;
        Ok(Self {
            client,
            isolation: Mutex::new(HashMap::new()),
            #[cfg(feature = "test-network")]
            circuits: Mutex::new(Vec::new()),
            _ram_dir: ram_dir,
        })
    }

    /// Arti configuration with `/dev/shm` state/cache, an ephemeral
    /// keystore and, when given, mandatory bridges.
    #[cfg(target_os = "linux")]
    fn ram_config(
        bridges: Option<&crate::pluggable::BridgeSetup>,
    ) -> Result<
        (
            arti_client::config::TorClientConfigBuilder,
            phantom_mem::RamDir,
        ),
        NetError,
    > {
        install_rustls_provider();
        // A fresh, randomly named 0700 directory on tmpfs. `RamDir::create`
        // fails closed when the path already exists, when `chmod` fails, or
        // when `/dev/shm` is not really RAM-backed, so Arti never writes its
        // state into a directory owned by somebody else or onto a disk.
        let ram_dir = phantom_mem::RamDir::create(Path::new("/dev/shm"), "phantomroom-arti")
            .map_err(|_| NetError::TransportInit("state directory"))?;
        let state = ram_dir.join("state");
        let cache = ram_dir.join("cache");
        // 0700 explicitly: with the common umask 022 a plain `create_dir`
        // yields 0755, which Arti's permission checks (fs-mistrust) reject.
        let private_dir = |path: &Path, what: &'static str| {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(path)
                .map_err(|_| NetError::TransportInit(what))
        };
        private_dir(&state, "state directory")?;
        private_dir(&cache, "cache directory")?;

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
        if let Some(bridges) = bridges {
            // Fail closed: never fall back to a direct connection.
            bridges
                .apply(&mut builder)
                .map_err(|_| NetError::TransportInit("bridge configuration"))?;
        }
        Ok((builder, ram_dir))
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
        self.launch_onion_service_inner(nickname, client_auth, None)
            .await
    }

    /// Launches the tunnel onion service with an identity derived from
    /// `identity_seed` (see [`onion_address_from_seed`]).
    ///
    /// The identity key lives only in the ephemeral (RAM) keystore.
    pub async fn launch_onion_service_with_identity(
        &self,
        nickname: &str,
        client_auth: Option<&TorClientAuth>,
        identity_seed: &[u8; 32],
    ) -> Result<OnionService, NetError> {
        self.launch_onion_service_inner(nickname, client_auth, Some(identity_seed))
            .await
    }

    async fn launch_onion_service_inner(
        &self,
        nickname: &str,
        client_auth: Option<&TorClientAuth>,
        identity_seed: Option<&[u8; 32]>,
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
        let launch_error = |_| NetError::TransportInit("launch onion service");
        let (running, requests): (Arc<RunningOnionService>, BoxStream<'static, StreamRequest>) =
            match identity_seed {
                Some(seed) => {
                    let Some((running, requests)) = self
                        .client
                        .launch_onion_service_with_hsid(config, identity_keypair_from_seed(seed))
                        .map_err(launch_error)?
                    else {
                        return Err(NetError::TransportInit("onion service disabled"));
                    };
                    (running, Box::pin(handle_rend_requests(requests)))
                }
                None => {
                    let Some((running, requests)) = self
                        .client
                        .launch_onion_service(config)
                        .map_err(launch_error)?
                    else {
                        return Err(NetError::TransportInit("onion service disabled"));
                    };
                    (running, Box::pin(handle_rend_requests(requests)))
                }
            };
        Ok(OnionService {
            running,
            requests,
            accepting: None,
        })
    }

    /// Removes every key the onion service `nickname` left in the in-RAM
    /// keystore (identity, blinded identities, descriptor signing keys).
    ///
    /// Call it after the service handle has been dropped, so a code-derived
    /// identity does not outlive its one-shot use. Returns how many entries
    /// were removed.
    pub fn forget_onion_service(&self, nickname: &str) -> Result<usize, NetError> {
        let keymgr = self
            .client
            .keymgr()
            .map_err(|_| NetError::TransportInit("keymgr unavailable"))?;
        let needle = format!("hss/{nickname}/");
        let entries = keymgr
            .list()
            .map_err(|_| NetError::TransportInit("keystore listing"))?;
        let mut removed = 0usize;
        for entry in entries.into_iter().flatten() {
            let matches = entry
                .key_path()
                .arti()
                .is_some_and(|path| path.to_string().starts_with(&needle));
            if matches
                && keymgr
                    .remove_entry(&entry)
                    .map_err(|_| NetError::TransportInit("keystore removal"))?
                    .is_some()
            {
                removed += 1;
            }
        }
        Ok(removed)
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
        self.connect_with(&endpoint, &prefs).await
    }

    /// Opens further paths to the same service, each on its own circuits.
    #[must_use]
    pub fn dialer(&self, onion: &str, port: u16) -> OnionDialer<'_> {
        OnionDialer {
            provider: self,
            endpoint: MailboxEndpoint::new(onion, port),
        }
    }

    async fn connect_with(
        &self,
        endpoint: &MailboxEndpoint,
        prefs: &arti_client::StreamPrefs,
    ) -> Result<impl AsyncRead + AsyncWrite + Send + Unpin + 'static, NetError> {
        let stream = tokio::time::timeout(
            Duration::from_secs(RENDEZVOUS_TIMEOUT_SECS),
            self.client
                .connect_with_prefs((endpoint.onion.as_str(), endpoint.port), prefs),
        )
        .await
        .map_err(|_| NetError::Timeout)?
        .map_err(|_| NetError::Unreachable)?;
        #[cfg(all(feature = "test-network", target_os = "linux"))]
        self.circuits
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(crate::test_network::relays(&stream));
        Ok(stream.compat())
    }

    /// Relays (guard first, rendezvous point last) of every circuit opened
    /// towards an onion service, in order.
    #[cfg(feature = "test-network")]
    #[must_use]
    pub fn circuits(&self) -> Vec<Vec<String>> {
        self.circuits
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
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

#[cfg(test)]
mod identity_tests {
    use super::*;
    use crate::vectors;

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn launched_identity_matches_derived_address_and_is_forgotten() {
        if !Path::new("/dev/shm").is_dir() {
            return;
        }
        let provider = ArtiTorProvider::new_unbootstrapped(None)
            .await
            .expect("offline arti client");
        let seed = [42u8; 32];
        let auth = phantom_crypto::handshake::derive_tor_client_auth(&[9u8; 32]);
        let nickname = "phantom-test-identity";
        let mut service = provider
            .launch_onion_service_with_identity(nickname, Some(&auth), &seed)
            .await
            .expect("launch");
        let address = service.wait_for_address().await.expect("address");
        assert_eq!(address, onion_address_from_seed(&seed));
        drop(service);

        let removed = provider.forget_onion_service(nickname).expect("forget");
        assert!(removed >= 1, "the identity key must be removed");
        assert_eq!(provider.forget_onion_service(nickname).expect("forget"), 0);
    }

    /// Arti accepts mandatory bridges behind an unmanaged transport (the
    /// only kind usable inside the kernel cage) and creates the client.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn client_with_bridges_is_created_offline() {
        if !Path::new("/dev/shm").is_dir() {
            return;
        }
        let lines = crate::pluggable::parse_bridge_lines(
            "obfs4 192.0.2.55:38114 316E643333645F6D79216558614D3931657A5F5F \
             cert=YXJlIGZyZXF1ZW50bHkgZnVsbCBvZiBsaXR0bGUgbWVzc2FnZXMgeW91IGNhbiBmaW5kLg iat-mode=0",
        )
        .expect("bridge line");
        let transports = std::collections::BTreeMap::from([(
            "obfs4".to_owned(),
            "127.0.0.1:9".parse().expect("addr"),
        )]);
        let setup = crate::pluggable::BridgeSetup::new(lines, transports).expect("setup");
        let provider = ArtiTorProvider::new_unbootstrapped(Some(&setup))
            .await
            .expect("arti client with bridges");
        drop(provider);
    }

    #[test]
    fn onion_address_is_deterministic_v3() {
        let seed = [7u8; 32];
        let address = onion_address_from_seed(&seed);
        assert_eq!(address, onion_address_from_seed(&seed));
        assert!(address.ends_with(".onion"));
        assert_eq!(address.len(), 56 + ".onion".len());
        assert_ne!(address, onion_address_from_seed(&[8u8; 32]));
        assert!(is_valid_mailbox_host(&address));
    }

    /// The address both ends compute from the code, and RFC 8032's first key.
    #[test]
    fn onion_address_matches_the_independent_reference() {
        let seed = vectors::array("code.onion_seed");
        assert_eq!(
            onion_address_from_seed(&seed),
            vectors::text("code.onion_address")
        );
        let seed = [
            0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec,
            0x2c, 0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03,
            0x1c, 0xae, 0x7f, 0x60,
        ];
        let public = tor_hscrypto::pk::HsIdKey::from(&identity_keypair_from_seed(&seed));
        assert_eq!(
            public.id().as_ref()[..8],
            [0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7]
        );
    }
}
