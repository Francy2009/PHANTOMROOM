//! Phase B transport tests: local TCP mailbox relay and Tor join bundles.

use std::sync::Arc;

use phantom_crypto::pow::{self, PowProof, DEFAULT_DIFFICULTY_BITS};
use phantom_mailboxd::{
    apply, canonical_endpoint, Mailbox, MailboxConfig, WireRequest, WireResponse, MAX_SLOT_BYTES,
    OP_PUT, REQUEST_HEADER_LEN, STATUS_MALFORMED, STATUS_TOO_LARGE,
};
use phantom_net::{MailboxEndpoint, TcpTransportProvider, TransportProvider};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn spawn_mailboxd() -> (MailboxEndpoint, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mailboxd");
    let address = listener.local_addr().expect("mailboxd address");
    let mailbox = Arc::new(Mailbox::new(MailboxConfig {
        pow_endpoint: canonical_endpoint(&address.ip().to_string(), address.port()),
        ..MailboxConfig::default()
    }));
    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                continue;
            };
            let mailbox = Arc::clone(&mailbox);
            tokio::spawn(async move {
                let _ = handle_client(stream, mailbox).await;
            });
        }
    });
    (
        MailboxEndpoint {
            onion: address.ip().to_string(),
            port: address.port(),
        },
        handle,
    )
}

async fn handle_client(mut stream: TcpStream, mailbox: Arc<Mailbox>) -> std::io::Result<()> {
    loop {
        let mut header = [0u8; REQUEST_HEADER_LEN];
        match stream.read_exact(&mut header).await {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(error) => return Err(error),
        }
        let Some(payload_len) = WireRequest::header_payload_len(&header) else {
            let response = WireResponse::new(STATUS_MALFORMED, Vec::new());
            stream.write_all(&response.encode()).await?;
            return Ok(());
        };
        if payload_len > MAX_SLOT_BYTES {
            let response = WireResponse::new(STATUS_TOO_LARGE, Vec::new());
            stream.write_all(&response.encode()).await?;
            return Ok(());
        }
        let mut full = Vec::with_capacity(REQUEST_HEADER_LEN + payload_len);
        full.extend_from_slice(&header);
        if payload_len > 0 {
            let mut payload = vec![0u8; payload_len];
            stream.read_exact(&mut payload).await?;
            full.extend_from_slice(&payload);
        }
        let Some(request) = WireRequest::decode(&full) else {
            let response = WireResponse::new(STATUS_MALFORMED, Vec::new());
            stream.write_all(&response.encode()).await?;
            return Ok(());
        };
        let response = apply(
            &mailbox,
            &request,
            phantom_crypto::pow::current_unix_minute(),
        );
        stream.write_all(&response.encode()).await?;
        stream.flush().await?;
    }
}

#[tokio::test]
async fn tcp_transport_roundtrip_against_mailboxd() {
    let (endpoint, server) = spawn_mailboxd().await;
    let provider = TcpTransportProvider::new();
    let tag = [0x42u8; 32];
    let minute = pow::current_unix_minute();
    let payload = b"phase-b".to_vec();
    let context = pow::context(
        OP_PUT,
        &tag,
        &canonical_endpoint(&endpoint.onion, endpoint.port),
        &payload,
    );
    let nonce = pow::solve(&context, minute, DEFAULT_DIFFICULTY_BITS).expect("solve");
    let proof = PowProof { minute, nonce };

    provider
        .put(&endpoint, tag, payload.clone(), proof)
        .await
        .expect("put");
    provider
        .put(&endpoint, tag, payload.clone(), proof)
        .await
        .expect("identical retry");
    let other = b"phase-c".to_vec();
    let other_context = pow::context(
        OP_PUT,
        &tag,
        &canonical_endpoint(&endpoint.onion, endpoint.port),
        &other,
    );
    let other_proof = PowProof {
        minute,
        nonce: pow::solve(&other_context, minute, DEFAULT_DIFFICULTY_BITS).expect("solve"),
    };
    assert!(provider
        .put(&endpoint, tag, other, other_proof)
        .await
        .is_err());
    assert_eq!(
        provider.get(&endpoint, tag).await.expect("get"),
        Some(payload)
    );

    server.abort();
}

#[tokio::test]
#[ignore = "requires live Tor network and Linux /dev/shm"]
async fn tor_onion_service_roundtrip() {
    let provider = phantom_net::ArtiTorProvider::new()
        .await
        .expect("arti bootstrap");
    let mut service = provider
        .launch_onion_service("phantom-test", None)
        .await
        .expect("launch onion service");
    let address = service.wait_for_address().await.expect("onion address");

    let server = tokio::spawn(async move {
        let mut stream = service.accept().await.expect("accept stream");
        let mut request = [0u8; 5];
        stream.read_exact(&mut request).await.expect("read request");
        assert_eq!(&request, b"hello");
        stream.write_all(b"world").await.expect("write response");
        stream.flush().await.expect("flush");
    });

    let mut stream = provider
        .connect_stream(&address, 80)
        .await
        .expect("connect onion");
    stream.write_all(b"hello").await.expect("write hello");
    stream.flush().await.expect("flush hello");
    let mut response = [0u8; 5];
    stream
        .read_exact(&mut response)
        .await
        .expect("read response");
    assert_eq!(&response, b"world");
    server.await.expect("server task");
}
