//! Step 5 acceptance tests: isochronous CBR tunnel, file CDR/vault pipeline and
//! decoy session.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use phantom_crypto::pq_ratchet::{RatchetCell, CELL_CHAT_MSG, CELL_FILE_CHUNK, CELL_SAS_CONFIRM};
use phantom_mem::RamVault;
use phantom_net::{
    DecoyPeerActor, FileTransfer, IsochronousTunnel, MetronomeGear, TunnelConfig, TunnelRole,
    CELL_WIRE_LEN, FILE_CHUNK_BYTES,
};
use phantom_wasm_cdr::CdrKind;
use tokio::sync::mpsc;

fn drain(rx: &mut mpsc::UnboundedReceiver<(Instant, usize)>) -> Vec<(Instant, usize)> {
    let mut frames = Vec::new();
    while let Ok(frame) = rx.try_recv() {
        frames.push(frame);
    }
    frames
}

fn max_gap(frames: &[(Instant, usize)]) -> Duration {
    frames
        .windows(2)
        .map(|window| window[1].0.duration_since(window[0].0))
        .max()
        .unwrap_or_default()
}

fn push_chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(
        &u32::try_from(data.len())
            .expect("chunk length")
            .to_be_bytes(),
    );
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    let mut hasher = crc32fast::Hasher::new();
    hasher.update(kind);
    hasher.update(data);
    out.extend_from_slice(&hasher.finalize().to_be_bytes());
}

fn png_with_exif() -> Vec<u8> {
    let rgba = [
        255, 0, 0, 255, 0, 255, 0, 255, 0, 0, 255, 255, 255, 255, 0, 255,
    ];
    let mut png = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut png, 2, 2);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        let mut writer = encoder.write_header().expect("png header");
        writer.write_image_data(&rgba).expect("png pixels");
    }
    let mut chunk = Vec::new();
    push_chunk(&mut chunk, b"eXIf", b"GPS_SECRET_LOCATION");
    // 8-byte signature + 25-byte IHDR.
    png.splice(33..33, chunk);
    png
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn traffic_is_always_4096_and_never_stops() {
    let (host_stream, joiner_stream) = tokio::io::duplex(1 << 20);
    let (host_observer_tx, mut host_observer_rx) = mpsc::unbounded_channel();
    let (joiner_observer_tx, mut joiner_observer_rx) = mpsc::unbounded_channel();
    let root = [0x42u8; 32];

    let (host_connection, host_tasks) = IsochronousTunnel::spawn(
        host_stream,
        root,
        TunnelRole::Initiator,
        TunnelConfig {
            gear: MetronomeGear::Burst,
            frame_observer: Some(host_observer_tx),
        },
    );
    let (joiner_connection, joiner_tasks) = IsochronousTunnel::spawn(
        joiner_stream,
        root,
        TunnelRole::Responder,
        TunnelConfig {
            gear: MetronomeGear::Burst,
            frame_observer: Some(joiner_observer_tx),
        },
    );
    let (host_sender, _host_receiver) = host_connection.split();
    let (_joiner_sender, mut joiner_receiver) = joiner_connection.split();

    // Two seconds of pure silence: only CHAFF must flow.
    tokio::time::sleep(Duration::from_secs(2)).await;

    host_sender
        .send(RatchetCell::new(CELL_CHAT_MSG, 1, b"hello".to_vec()).expect("chat"))
        .await
        .expect("send chat");
    let chat = tokio::time::timeout(Duration::from_secs(2), joiner_receiver.recv())
        .await
        .expect("chat timeout")
        .expect("chat cell");
    assert_eq!(chat.cell_type, CELL_CHAT_MSG);
    assert_eq!(chat.payload, b"hello");

    let file = vec![0xA5u8; 150 * 1024];
    let expected = file.len();
    let receiver_task = tokio::spawn(async move {
        let mut received = 0usize;
        while received < expected {
            let cell = joiner_receiver.recv().await.expect("file cell");
            if cell.cell_type == CELL_FILE_CHUNK {
                received += cell.payload.len();
            }
        }
        received
    });
    for chunk in file.chunks(FILE_CHUNK_BYTES) {
        host_sender
            .send(RatchetCell::new(CELL_FILE_CHUNK, 2, chunk.to_vec()).expect("chunk"))
            .await
            .expect("send chunk");
    }
    let received = tokio::time::timeout(Duration::from_secs(10), receiver_task)
        .await
        .expect("file timeout")
        .expect("file task");
    assert_eq!(received, expected);

    let host_frames = drain(&mut host_observer_rx);
    let joiner_frames = drain(&mut joiner_observer_rx);
    for (_, length) in host_frames.iter().chain(joiner_frames.iter()) {
        assert_eq!(*length, CELL_WIRE_LEN);
    }
    assert!(
        host_frames.len() > 100,
        "too few frames during silence: {}",
        host_frames.len()
    );
    let gap = max_gap(&host_frames);
    assert!(gap < Duration::from_millis(100), "max frame gap {gap:?}");

    host_tasks.abort();
    joiner_tasks.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn file_transfer_cdr_and_vault() {
    let png = png_with_exif();
    let (host_stream, joiner_stream) = tokio::io::duplex(1 << 20);
    let root = [0x77u8; 32];
    let (host_connection, host_tasks) = IsochronousTunnel::spawn(
        host_stream,
        root,
        TunnelRole::Initiator,
        TunnelConfig {
            gear: MetronomeGear::Burst,
            frame_observer: None,
        },
    );
    let (joiner_connection, joiner_tasks) = IsochronousTunnel::spawn(
        joiner_stream,
        root,
        TunnelRole::Responder,
        TunnelConfig {
            gear: MetronomeGear::Burst,
            frame_observer: None,
        },
    );
    let (host_sender, mut host_receiver) = host_connection.split();
    let (joiner_sender, mut joiner_receiver) = joiner_connection.split();
    let vault = Arc::new(Mutex::new(RamVault::new(1 << 20).expect("vault")));

    let (send_result, receive_result) = tokio::time::timeout(Duration::from_secs(15), async {
        tokio::join!(
            FileTransfer::send(
                &host_sender,
                &mut host_receiver,
                TunnelRole::Initiator,
                "image.png",
                CdrKind::Png,
                &png,
            ),
            FileTransfer::receive(
                &joiner_sender,
                &mut joiner_receiver,
                TunnelRole::Responder,
                &vault,
                42,
            ),
        )
    })
    .await
    .expect("transfer timeout");

    let hash = send_result.expect("send");
    let received = receive_result.expect("receive");
    assert_eq!(received.hash, hash);
    assert_eq!(received.id, 42);
    assert_eq!(received.kind, CdrKind::Png);
    assert_eq!(received.width, 2);
    assert_eq!(received.height, 2);

    let vault = vault.lock().expect("vault lock");
    let view = vault.checkout_ephemeral_view(42).expect("vault view");
    assert_eq!(view.len(), 2 * 2 * 4);
    assert!(
        !view
            .windows(b"GPS_SECRET_LOCATION".len())
            .any(|window| window == b"GPS_SECRET_LOCATION"),
        "EXIF metadata leaked through the tunnel"
    );

    host_tasks.abort();
    joiner_tasks.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn decoy_session_is_protocol_indistinguishable() {
    let (client_stream, decoy_stream) = tokio::io::duplex(1 << 20);
    let (observer_tx, mut observer_rx) = mpsc::unbounded_channel();
    let root = [0x55u8; 32];

    let decoy = DecoyPeerActor::spawn(decoy_stream, root, MetronomeGear::Burst);
    let (client_connection, client_tasks) = IsochronousTunnel::spawn(
        client_stream,
        root,
        TunnelRole::Initiator,
        TunnelConfig {
            gear: MetronomeGear::Burst,
            frame_observer: Some(observer_tx),
        },
    );
    let (client_sender, mut client_receiver) = client_connection.split();

    let sas = tokio::time::timeout(Duration::from_secs(3), client_receiver.recv())
        .await
        .expect("sas timeout")
        .expect("sas cell");
    assert_eq!(sas.cell_type, CELL_SAS_CONFIRM);
    tokio::time::timeout(Duration::from_millis(100), client_receiver.recv())
        .await
        .expect_err("nothing is said before both have confirmed");
    client_sender
        .send(RatchetCell::new(CELL_SAS_CONFIRM, 0, vec![0]).expect("confirmation"))
        .await
        .expect("send confirmation");

    let chat = tokio::time::timeout(Duration::from_secs(3), client_receiver.recv())
        .await
        .expect("chat timeout")
        .expect("chat cell");
    assert_eq!(chat.cell_type, CELL_CHAT_MSG);

    let vault = Arc::new(Mutex::new(RamVault::new(1 << 20).expect("vault")));
    let first = tokio::time::timeout(
        Duration::from_secs(5),
        FileTransfer::receive(
            &client_sender,
            &mut client_receiver,
            TunnelRole::Initiator,
            &vault,
            1,
        ),
    )
    .await
    .expect("doc1 timeout")
    .expect("doc1");
    let second = tokio::time::timeout(
        Duration::from_secs(5),
        FileTransfer::receive(
            &client_sender,
            &mut client_receiver,
            TunnelRole::Initiator,
            &vault,
            2,
        ),
    )
    .await
    .expect("doc2 timeout")
    .expect("doc2");
    assert_eq!(first.kind, CdrKind::Text);
    assert_eq!(second.kind, CdrKind::Text);
    assert_eq!(vault.lock().expect("vault lock").len(), 2);

    client_sender
        .send(RatchetCell::new(CELL_CHAT_MSG, 0, b"hello".to_vec()).expect("chat"))
        .await
        .expect("send chat");
    let ack = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let cell = client_receiver.recv().await?;
            if cell.cell_type == CELL_CHAT_MSG && cell.payload == b"ack" {
                break Ok::<_, phantom_net::NetError>(cell);
            }
        }
    })
    .await
    .expect("ack timeout")
    .expect("ack");
    assert_eq!(ack.payload, b"ack");

    for (_, length) in drain(&mut observer_rx) {
        assert_eq!(length, CELL_WIRE_LEN);
    }

    decoy.abort();
    client_tasks.abort();
}
