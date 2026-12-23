//! Ephemeral in-RAM Arti transport.
//!
//! Boots Arti with an ephemeral keystore and RAM-backed state/cache
//! directories, launches the onion service of the host and opens the circuits
//! of the joiner.

use std::sync::Arc;
#[cfg(feature = "test-network")]
use std::sync::Mutex;
use std::time::Duration;

use async_trait::async_trait;
use futures::future::BoxFuture;
use futures::stream::BoxStream;
use futures::StreamExt;
use phantom_crypto::key::without_traces;
use safelog::DisplayRedacted;
use tokio_util::compat::FuturesAsyncReadCompatExt;
use tor_cell::relaycell::msg::Connected;
use tor_hsclient::HsClientDescEncKeypairSpecifier;
use tor_hscrypto::pk::{HsClientDescEncKey, HsClientDescEncKeypair};
use tor_hsservice::config::restricted_discovery::HsClientNickname;
use tor_hsservice::config::OnionServiceConfigBuilder;
use tor_hsservice::{handle_rend_requests, HsNickname, RunningOnionService, StreamRequest};

use crate::multipath::{BoxedPath, PathAcceptor, PathDialer};
use crate::NetError;

/// Time allowed to open a stream to an onion service.
pub const RENDEZVOUS_TIMEOUT_SECS: u64 = 45;

/// Port of the services. It never leaves the encrypted circuits.
const SERVICE_PORT: u16 = 80;

type TorClient = arti_client::TorClient<tor_rtcompat::PreferredRuntime>;

/// Builds the onion identity keypair deterministically derived from a seed.
fn identity_keypair_from_seed(seed: &[u8; 32]) -> tor_hscrypto::pk::HsIdKeypair {
    without_traces(|| {
        let keypair = tor_llcrypto::pk::ed25519::Keypair::from_bytes(seed);
        let expanded = tor_llcrypto::pk::ed25519::ExpandedKeypair::from(&keypair);
        tor_hscrypto::pk::HsIdKeypair::from(expanded)
    })
}

/// The key pair of whoever may find a service, from its secret half.
fn client_keypair(secret: &[u8; 32]) -> HsClientDescEncKeypair {
    without_traces(|| {
        let secret = tor_llcrypto::pk::curve25519::StaticSecret::from(*secret);
        HsClientDescEncKeypair::from_secret_key(secret.into())
    })
}

/// `.onion` address of the identity derived from `seed`.
///
/// The host passes the same seed to [`ArtiTorProvider::launch_onion_service`];
/// the joiner only needs this address, so peers meet on Tor with nothing but
/// the room code.
#[must_use]
pub fn onion_address_from_seed(seed: &[u8; 32]) -> String {
    let keypair = identity_keypair_from_seed(seed);
    let public = tor_hscrypto::pk::HsIdKey::from(&keypair);
    public.id().display_unredacted().to_string()
}

/// Hosted Arti onion service used for the peer tunnel.
///
/// Dropping it stops the service and removes its keys, so an identity derived
/// from a code does not outlive its one-shot use. The streams accepted before
/// stay open.
pub struct OnionService {
    running: Arc<RunningOnionService>,
    requests: BoxStream<'static, StreamRequest>,
    /// Stream being accepted, kept here so that `accept` can be cancelled
    /// without losing it.
    accepting: Option<BoxFuture<'static, Option<BoxedPath>>>,
    /// Last: the service stops before its keys go.
    _keys: ServiceKeys,
}

/// What the service `nickname` has in the keystore of Arti, in RAM: identity,
/// blinded identities, keys that sign the descriptors. Removed on drop.
struct ServiceKeys {
    client: Arc<TorClient>,
    nickname: String,
}

impl Drop for ServiceKeys {
    fn drop(&mut self) {
        let Ok(keymgr) = self.client.keymgr() else {
            return;
        };
        let of_this_service = format!("hss/{}/", self.nickname);
        for entry in keymgr.list().into_iter().flatten().flatten() {
            let path = entry.key_path().arti().map(ToString::to_string);
            if path.is_some_and(|path| path.starts_with(&of_this_service)) {
                let _ = keymgr.remove_entry(&entry);
            }
        }
    }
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
        Err(NetError::TransportInit("indirizzo del servizio mancante"))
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

/// The way to an onion service that only admits whoever has its key.
///
/// Arti takes the key from its keystore, in RAM: dropping this removes it. The
/// streams already open are not affected.
pub struct OnionClient<'a> {
    provider: &'a ArtiTorProvider,
    onion: String,
    key: HsClientDescEncKeypairSpecifier,
    /// Of the first path. Without it every stream of a `TorClient` may share
    /// circuits, so a conversation and the background noise would be linkable
    /// by the relays they have in common.
    isolation: arti_client::IsolationToken,
}

impl OnionClient<'_> {
    /// Opens a stream to the service. The next attempts use what the previous
    /// ones found out.
    pub async fn connect(&self) -> Result<BoxedPath, NetError> {
        self.connect_isolated(self.isolation).await
    }

    async fn connect_isolated(
        &self,
        isolation: arti_client::IsolationToken,
    ) -> Result<BoxedPath, NetError> {
        let mut prefs = arti_client::StreamPrefs::new();
        prefs.set_isolation(isolation);
        let address = (self.onion.as_str(), SERVICE_PORT);
        let stream = tokio::time::timeout(
            Duration::from_secs(RENDEZVOUS_TIMEOUT_SECS),
            self.provider.client.connect_with_prefs(address, &prefs),
        )
        .await
        .map_err(|_| NetError::Timeout)?
        .map_err(|_| NetError::Unreachable)?;
        #[cfg(all(feature = "test-network", target_os = "linux"))]
        self.provider
            .circuits
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(crate::test_network::circuit(&stream));
        Ok(Box::new(stream.compat()))
    }
}

/// Every further path uses a new isolation token: Arti then fetches the
/// descriptor and builds the introduction and rendezvous circuits again,
/// sharing none of them with the other paths.
#[async_trait]
impl PathDialer for OnionClient<'_> {
    async fn dial_path(&self) -> Result<BoxedPath, NetError> {
        self.connect_isolated(arti_client::IsolationToken::new())
            .await
    }
}

impl Drop for OnionClient<'_> {
    fn drop(&mut self) {
        if let Ok(keymgr) = self.provider.client.keymgr() {
            let place = tor_keymgr::KeystoreSelector::Primary;
            let _ = keymgr.remove::<HsClientDescEncKeypair>(&self.key, place);
        }
    }
}

/// Real Arti transport with an ephemeral keystore and RAM-backed state.
pub struct ArtiTorProvider {
    client: Arc<TorClient>,
    /// Every circuit opened towards an onion service.
    #[cfg(feature = "test-network")]
    circuits: Mutex<Vec<(String, Vec<String>)>>,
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
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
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
        let (mut builder, ram_dir) = Self::ram_config(crate::pluggable::installed_bridges())?;
        crate::test_network::apply(&mut builder, description)
            .ok_or(NetError::TransportInit("descrizione della rete di prova"))?;
        Self::bootstrap(builder, ram_dir).await
    }

    #[cfg(target_os = "linux")]
    async fn bootstrap(
        builder: arti_client::config::TorClientConfigBuilder,
        ram_dir: phantom_mem::RamDir,
    ) -> Result<Self, NetError> {
        let config = builder
            .build()
            .map_err(|_| NetError::TransportInit("configurazione"))?;
        let client = arti_client::TorClient::create_bootstrapped(config)
            .await
            .map_err(|_| NetError::TransportInit("la rete non si raggiunge"))?;
        Ok(Self {
            client,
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
            .map_err(|_| NetError::TransportInit("configurazione"))?;
        let client = arti_client::TorClient::builder()
            .config(config)
            .bootstrap_behavior(arti_client::BootstrapBehavior::OnDemand)
            .create_unbootstrapped_async()
            .await
            .map_err(|_| NetError::TransportInit("avvio"))?;
        Ok(Self {
            client,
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
        // fails closed when the path already exists, when others could read it,
        // or when `/dev/shm` is not really RAM-backed, so Arti never writes its
        // state into a directory owned by somebody else or onto a disk.
        let ram_dir = phantom_mem::RamDir::create(phantom_mem::scratch(), "phantomroom-arti")
            .map_err(|_| NetError::TransportInit("cartella in RAM"))?;
        let state = ram_dir.join("state");
        let cache = ram_dir.join("cache");
        // 0700 explicitly: with the common umask 022 a plain `create_dir`
        // yields 0755, which Arti's permission checks (fs-mistrust) reject.
        for path in [&state, &cache] {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(path)
                .map_err(|_| NetError::TransportInit("cartella in RAM"))?;
        }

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
                .map_err(|_| NetError::TransportInit("configurazione dei ponti"))?;
        }
        Ok((builder, ram_dir))
    }

    /// Non-Linux hosts have no guaranteed RAM-backed filesystem, so the real
    /// provider fails closed instead of writing Arti state to disk.
    #[cfg(not(target_os = "linux"))]
    pub async fn new() -> Result<Self, NetError> {
        install_rustls_provider();
        Err(NetError::TransportInit("serve Linux, con /dev/shm"))
    }

    /// Launches an onion service with the identity derived from
    /// `identity_seed` (see [`onion_address_from_seed`]).
    ///
    /// It runs in Tor's *restricted discovery* mode: only clients holding
    /// `client_key`, derived from the room code too, can even discover the
    /// service. The others cannot reach the introduction points, so they cannot
    /// occupy the single accept slot or exhaust the handshake path.
    pub fn launch_onion_service(
        &self,
        identity_seed: &[u8; 32],
        client_key: &[u8; 32],
    ) -> Result<OnionService, NetError> {
        // A name in the state directory, which nobody else sees.
        let name = format!("phantom-{:016x}", rand::random::<u64>());
        let nickname = HsNickname::new(name.clone())
            .map_err(|_| NetError::TransportInit("nome del servizio"))?;
        let client_nickname: HsClientNickname = "phantomroom"
            .parse()
            .map_err(|_| NetError::TransportInit("nome del servizio"))?;
        let mut builder = OnionServiceConfigBuilder::default();
        builder.nickname(nickname);
        let restricted = builder.restricted_discovery();
        restricted.enabled(true);
        restricted.static_keys().access().push((
            client_nickname,
            HsClientDescEncKey::from(&client_keypair(client_key)),
        ));
        let config = builder
            .build()
            .map_err(|_| NetError::TransportInit("configurazione del servizio"))?;
        // Before the launch, which may fail after storing the identity.
        let keys = ServiceKeys {
            client: Arc::clone(&self.client),
            nickname: name,
        };
        let (running, requests) = self
            .client
            .launch_onion_service_with_hsid(config, identity_keypair_from_seed(identity_seed))
            .map_err(|_| NetError::TransportInit("avvio del servizio"))?
            .ok_or(NetError::TransportInit("avvio del servizio"))?;
        Ok(OnionService {
            running,
            requests: Box::pin(handle_rend_requests(requests)),
            accepting: None,
            _keys: keys,
        })
    }

    /// Prepares to reach the service at `onion`, which admits whoever has
    /// `client_key`.
    pub fn visit(&self, onion: &str, client_key: &[u8; 32]) -> Result<OnionClient<'_>, NetError> {
        let id: tor_hscrypto::pk::HsId = onion
            .parse()
            .map_err(|_| NetError::TransportInit("indirizzo del servizio"))?;
        let key = HsClientDescEncKeypairSpecifier::new(id);
        let place = tor_keymgr::KeystoreSelector::Primary;
        self.client
            .keymgr()
            .map_err(|_| NetError::TransportInit("archivio delle chiavi"))?
            .insert(client_keypair(client_key), &key, place, true)
            .map_err(|_| NetError::TransportInit("archivio delle chiavi"))?;
        Ok(OnionClient {
            provider: self,
            onion: onion.to_owned(),
            key,
            isolation: arti_client::IsolationToken::new(),
        })
    }

    /// Name and relays (guard first, rendezvous point last) of every circuit
    /// opened towards an onion service, in order.
    #[cfg(feature = "test-network")]
    #[must_use]
    pub fn circuits(&self) -> Vec<(String, Vec<String>)> {
        self.circuits
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }
}

#[cfg(test)]
mod identity_tests {
    use super::*;
    use crate::vectors;

    /// The keys of one room, on both sides, do not outlive their use.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn launched_identity_matches_derived_address_and_is_forgotten() {
        if !std::path::Path::new("/dev/shm").is_dir() {
            return;
        }
        let provider = ArtiTorProvider::new_unbootstrapped(None)
            .await
            .expect("offline arti client");
        let stored = |what: &str| {
            let entries = provider.client.keymgr().expect("keystore").list();
            let entries = entries.expect("keys").into_iter().flatten();
            entries
                .filter_map(|entry| entry.key_path().arti().map(ToString::to_string))
                .any(|path| path.contains(what))
        };
        let (seed, key) = ([42u8; 32], [9u8; 32]);

        let mut service = provider.launch_onion_service(&seed, &key).expect("launch");
        let address = service.wait_for_address().await.expect("address");
        assert_eq!(address, onion_address_from_seed(&seed));
        assert!(stored("ks_hs_id"));
        drop(service);
        assert!(!stored("ks_hs_id"), "identity of the host");

        let visit = provider.visit(&address, &key).expect("way in");
        assert!(stored("ks_hsc_desc_enc"));
        drop(visit);
        assert!(!stored("ks_hsc_desc_enc"), "key of the joiner");
    }

    /// Arti accepts mandatory bridges behind an unmanaged transport (the
    /// only kind usable inside the kernel cage) and creates the client.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn client_with_bridges_is_created_offline() {
        if !std::path::Path::new("/dev/shm").is_dir() {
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

    /// Who records the traffic with the first relay must not be able to open it
    /// with the computers of the future.
    #[tokio::test]
    async fn the_first_relay_is_offered_post_quantum_keys() {
        use tokio::io::AsyncReadExt;
        use tor_rtcompat::tls::TlsConnector;
        use tor_rtcompat::{NetStreamProvider, TlsProvider};

        install_rustls_provider();
        let runtime = tor_rtcompat::PreferredRuntime::current().expect("runtime");
        let relay = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener");
        let address = relay.local_addr().expect("address");
        let client = async {
            let stream = runtime
                .connect(&address, &Default::default())
                .await
                .expect("connected");
            let tls = runtime.tls_connector();
            let answer = tls.negotiate_unvalidated(stream, "example.com").await;
            assert!(answer.is_err(), "nobody answers");
        };
        let relay = async {
            let (mut stream, _) = relay.accept().await.expect("accepted");
            let mut header = [0u8; 5];
            stream.read_exact(&mut header).await.expect("header");
            let mut hello = vec![0; usize::from(u16::from_be_bytes([header[3], header[4]]))];
            stream.read_exact(&mut hello).await.expect("hello");
            hello
        };
        let ((), hello) = tokio::join!(client, relay);
        // The key of X25519MLKEM768 (0x11EC), 1216 bytes long.
        let share = [0x11, 0xEC, 0x04, 0xC0];
        assert!(hello.windows(share.len()).any(|bytes| bytes == share));
    }

    #[test]
    fn onion_address_is_deterministic_v3() {
        let seed = [7u8; 32];
        let address = onion_address_from_seed(&seed);
        assert_eq!(address, onion_address_from_seed(&seed));
        assert!(address.ends_with(".onion"));
        assert_eq!(address.len(), 56 + ".onion".len());
        assert_ne!(address, onion_address_from_seed(&[8u8; 32]));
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
