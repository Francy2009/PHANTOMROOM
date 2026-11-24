//! Step 4 acceptance tests: quorum rendezvous under mailbox faults.

use std::sync::Arc;
use std::time::Duration;

use phantom_crypto::RoomCode;
use phantom_mailboxd::{Mailbox, MailboxConfig};
use phantom_net::tor_engine::{
    MailboxEndpoint, MockFault, MockMemoryTorProvider, TransportProvider, MAX_MAILBOX_PAYLOAD,
    QUORUM_SIZE,
};
use phantom_net::{NetError, QuorumConfig, QuorumRendezvous};

const DIFFICULTY: u32 = 8;
const DESCRIPTOR: &str = "phantomroomtestroomtestroomtestroomtestroom.onion";

fn endpoints() -> [MailboxEndpoint; QUORUM_SIZE] {
    [
        MailboxEndpoint::new("mock-0", 0),
        MailboxEndpoint::new("mock-1", 0),
        MailboxEndpoint::new("mock-2", 0),
    ]
}

fn mailboxes(endpoints: &[MailboxEndpoint; QUORUM_SIZE]) -> [Arc<Mailbox>; QUORUM_SIZE] {
    std::array::from_fn(|index| {
        let endpoint = &endpoints[index];
        Arc::new(Mailbox::new(MailboxConfig {
            capacity: 16,
            ttl: Duration::from_secs(120),
            max_payload: MAX_MAILBOX_PAYLOAD,
            difficulty_bits: DIFFICULTY,
            max_minute_skew: 2,
            pow_endpoint: phantom_mailboxd::canonical_endpoint(
                &endpoint.onion,
                endpoint.port,
            ),
        }))
    })
}

fn provider(
    endpoints: &[MailboxEndpoint; QUORUM_SIZE],
    mailboxes: [Arc<Mailbox>; QUORUM_SIZE],
) -> Arc<MockMemoryTorProvider> {
    let provider = Arc::new(MockMemoryTorProvider::new());
    for (endpoint, mailbox) in endpoints.iter().zip(mailboxes) {
        provider.register(endpoint.clone(), mailbox);
    }
    provider
}

async fn run_rendezvous(
    provider: Arc<MockMemoryTorProvider>,
    endpoints: [MailboxEndpoint; QUORUM_SIZE],
) {
    let code = RoomCode::generate();
    let config = QuorumConfig {
        difficulty_bits: DIFFICULTY,
        retries: 24,
        retry_delay: Duration::from_millis(5),
    };
    let transport: Arc<dyn TransportProvider> = provider;
    let host = QuorumRendezvous::new(endpoints.clone(), transport.clone(), &code, config);
    let joiner = QuorumRendezvous::new(endpoints, transport, &code, config);

    let (host_result, joiner_result) = tokio::time::timeout(Duration::from_secs(15), async {
        tokio::join!(host.host(DESCRIPTOR), joiner.joiner())
    })
    .await
    .expect("rendezvous timeout");

    let host_result = host_result.expect("host rendezvous");
    let joiner_result = joiner_result.expect("joiner rendezvous");
    assert_eq!(host_result.descriptor.as_str(), DESCRIPTOR);
    assert_eq!(joiner_result.descriptor.as_str(), DESCRIPTOR);
    assert_eq!(&*host_result.k_pake, &*joiner_result.k_pake);
    assert_eq!(
        host_result.client_auth.public,
        joiner_result.client_auth.public
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quorum_survives_offline_and_flaky_mailbox() {
    let endpoints = endpoints();
    let provider = provider(&endpoints, mailboxes(&endpoints));
    provider.set_fault(&endpoints[0], MockFault::Offline);
    provider.set_fault(&endpoints[1], MockFault::GarbageHalf);
    run_rendezvous(provider, endpoints).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quorum_survives_byzantine_share_corruption() {
    let endpoints = endpoints();
    let provider = provider(&endpoints, mailboxes(&endpoints));
    provider.set_fault(&endpoints[1], MockFault::CorruptPayload);
    run_rendezvous(provider, endpoints).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quorum_rejects_duplicate_mailbox_endpoints() {
    let mut duplicate = endpoints();
    duplicate[1] = duplicate[0].clone();
    let provider = provider(&duplicate, mailboxes(&duplicate));
    let transport: Arc<dyn TransportProvider> = provider;
    let rendezvous = QuorumRendezvous::new(
        duplicate,
        transport,
        &RoomCode::generate(),
        QuorumConfig::default(),
    );
    assert!(matches!(
        rendezvous.host(DESCRIPTOR).await,
        Err(NetError::MalformedFrame)
    ));
}
