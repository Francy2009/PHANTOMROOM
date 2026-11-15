//! Stateless, RAM-only blind mailbox daemon.

use std::sync::Arc;
use std::time::{Duration, Instant};

use phantom_mailboxd::{
    apply, Mailbox, WireRequest, WireResponse, MAX_SLOT_BYTES, REQUEST_HEADER_LEN,
    STATUS_MALFORMED, STATUS_TOO_LARGE, SWEEP_INTERVAL,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Idle deadline for a single read or write on a client connection.
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(15);

/// Maximum lifetime of a single client connection.
const MAX_CONNECTION_LIFETIME: Duration = Duration::from_secs(300);

/// Maximum number of concurrently served connections.
const MAX_CONNECTIONS: usize = 1024;

async fn read_exact_deadline(stream: &mut TcpStream, buffer: &mut [u8]) -> std::io::Result<()> {
    match tokio::time::timeout(CONNECTION_TIMEOUT, stream.read_exact(buffer)).await {
        Ok(result) => result.map(|_| ()),
        Err(_) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "mailbox read timeout",
        )),
    }
}

async fn write_all_deadline(stream: &mut TcpStream, bytes: &[u8]) -> std::io::Result<()> {
    match tokio::time::timeout(CONNECTION_TIMEOUT, stream.write_all(bytes)).await {
        Ok(result) => result,
        Err(_) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "mailbox write timeout",
        )),
    }
}

#[tokio::main]
async fn main() {
    let address =
        std::env::var("PHANTOM_MAILBOX_LISTEN").unwrap_or_else(|_| "127.0.0.1:0".to_owned());
    let listener = match TcpListener::bind(&address).await {
        Ok(listener) => listener,
        Err(error) => {
            eprintln!("phantom-mailboxd: bind failed: {error}");
            std::process::exit(1);
        }
    };

    let mailbox = Arc::new(Mailbox::default());
    let connections = Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS));
    let sweeper = Arc::clone(&mailbox);
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(SWEEP_INTERVAL);
        loop {
            interval.tick().await;
            sweeper.sweep(Instant::now());
        }
    });

    if let Ok(local) = listener.local_addr() {
        eprintln!("phantom-mailboxd listening on {local}");
    }

    loop {
        match listener.accept().await {
            Ok((stream, _peer)) => {
                let Ok(permit) = Arc::clone(&connections).try_acquire_owned() else {
                    // At capacity: close immediately instead of spawning an
                    // unbounded task that would only add memory pressure.
                    drop(stream);
                    continue;
                };
                let mailbox = Arc::clone(&mailbox);
                tokio::spawn(async move {
                    let _permit = permit;
                    let _ = handle(stream, mailbox).await;
                });
            }
            Err(_) => continue,
        }
    }
}

async fn handle(mut stream: TcpStream, mailbox: Arc<Mailbox>) -> std::io::Result<()> {
    let started = Instant::now();
    loop {
        if started.elapsed() > MAX_CONNECTION_LIFETIME {
            return Ok(());
        }
        let mut header = [0u8; REQUEST_HEADER_LEN];
        match read_exact_deadline(&mut stream, &mut header).await {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(error) => return Err(error),
        }

        let Some(payload_len) = WireRequest::header_payload_len(&header) else {
            let response = WireResponse::new(STATUS_MALFORMED, Vec::new());
            write_all_deadline(&mut stream, &response.encode()).await?;
            return Ok(());
        };
        if payload_len > MAX_SLOT_BYTES {
            let response = WireResponse::new(STATUS_TOO_LARGE, Vec::new());
            write_all_deadline(&mut stream, &response.encode()).await?;
            return Ok(());
        }

        let mut full = Vec::with_capacity(REQUEST_HEADER_LEN + payload_len);
        full.extend_from_slice(&header);
        if payload_len > 0 {
            let mut payload = vec![0u8; payload_len];
            read_exact_deadline(&mut stream, &mut payload).await?;
            full.extend_from_slice(&payload);
        }

        let Some(request) = WireRequest::decode(&full) else {
            let response = WireResponse::new(STATUS_MALFORMED, Vec::new());
            write_all_deadline(&mut stream, &response.encode()).await?;
            return Ok(());
        };

        let response = apply(
            &mailbox,
            &request,
            phantom_crypto::pow::current_unix_minute(),
        );
        write_all_deadline(&mut stream, &response.encode()).await?;
        stream.flush().await?;
    }
}
