//! An onion service on the public Tor network, by hand.

use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
#[ignore = "requires live Tor network and Linux /dev/shm"]
async fn tor_onion_service_roundtrip() {
    let provider = phantom_net::ArtiTorProvider::new()
        .await
        .expect("arti bootstrap");
    let (seed, key) = (rand::random(), rand::random());
    let mut service = provider
        .launch_onion_service(&seed, &key)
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

    let visit = provider.visit(&address, &key).expect("way in");
    let mut stream = visit.connect().await.expect("connect onion");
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
