//! Stateless, RAM-only blind mailbox daemon.

use std::sync::Arc;
use std::time::Instant;

use phantom_mailboxd::{
    apply, Mailbox, WireRequest, WireResponse, MAX_SLOT_BYTES, REQUEST_HEADER_LEN,
    STATUS_MALFORMED, STATUS_TOO_LARGE, SWEEP_INTERVAL,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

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
                let mailbox = Arc::clone(&mailbox);
                tokio::spawn(async move {
                    let _ = handle(stream, mailbox).await;
                });
            }
            Err(_) => continue,
        }
    }
}

async fn handle(mut stream: TcpStream, mailbox: Arc<Mailbox>) -> std::io::Result<()> {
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
