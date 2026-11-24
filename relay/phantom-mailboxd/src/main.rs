//! Stateless, RAM-only blind mailbox daemon.

use std::sync::Arc;
use std::time::{Duration, Instant};

use phantom_mailboxd::{
    apply, canonical_endpoint, Mailbox, RequestBudget, WireRequest, WireResponse, MAX_SLOT_BYTES,
    REQUEST_HEADER_LEN, STATUS_MALFORMED, STATUS_RATE_LIMITED, STATUS_TOO_LARGE, SWEEP_INTERVAL,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Idle deadline for a single read or write on a client connection.
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(15);

/// Maximum lifetime of a single client connection.
const MAX_CONNECTION_LIFETIME: Duration = Duration::from_secs(300);

/// Maximum number of concurrently served connections.
const MAX_CONNECTIONS: usize = 1024;

/// Maximum number of requests served on one connection.
const MAX_REQUESTS_PER_CONNECTION: usize = 64;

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

fn configured_endpoint(input: &str) -> Option<String> {
    let (host, port) = input.rsplit_once(':')?;
    let host = host
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .unwrap_or(host);
    if host.is_empty() {
        return None;
    }
    Some(canonical_endpoint(host, port.parse().ok()?))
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

    let local = match listener.local_addr() {
        Ok(address) => address,
        Err(error) => {
            eprintln!("phantom-mailboxd: local address unavailable: {error}");
            std::process::exit(1);
        }
    };
    let pow_endpoint = match std::env::var("PHANTOM_MAILBOX_POW_ENDPOINT") {
        Ok(value) => match configured_endpoint(&value) {
            Some(endpoint) => endpoint,
            None => {
                eprintln!("phantom-mailboxd: invalid PHANTOM_MAILBOX_POW_ENDPOINT");
                std::process::exit(1);
            }
        },
        Err(_) if local.ip().is_loopback() => {
            canonical_endpoint(&local.ip().to_string(), local.port())
        }
        Err(_) => {
            eprintln!(
                "phantom-mailboxd: set PHANTOM_MAILBOX_POW_ENDPOINT to the advertised HOST:PORT"
            );
            std::process::exit(1);
        }
    };
    let mailbox = Arc::new(Mailbox::new(phantom_mailboxd::MailboxConfig {
        pow_endpoint,
        ..phantom_mailboxd::MailboxConfig::default()
    }));
    let requests = Arc::new(RequestBudget::default());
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
                let requests = Arc::clone(&requests);
                tokio::spawn(async move {
                    let _permit = permit;
                    let _ = handle(stream, mailbox, requests).await;
                });
            }
            Err(_) => continue,
        }
    }
}

async fn handle(
    mut stream: TcpStream,
    mailbox: Arc<Mailbox>,
    requests: Arc<RequestBudget>,
) -> std::io::Result<()> {
    let started = Instant::now();
    let mut request_count = 0usize;
    loop {
        if started.elapsed() > MAX_CONNECTION_LIFETIME
            || request_count >= MAX_REQUESTS_PER_CONNECTION
        {
            return Ok(());
        }
        let mut header = [0u8; REQUEST_HEADER_LEN];
        match read_exact_deadline(&mut stream, &mut header).await {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(error) => return Err(error),
        }
        request_count += 1;
        if !requests.accept() {
            let response = WireResponse::new(STATUS_RATE_LIMITED, Vec::new());
            write_all_deadline(&mut stream, &response.encode()).await?;
            return Ok(());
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configured_endpoints_are_canonical() {
        assert_eq!(
            configured_endpoint("127.0.0.1:7001").as_deref(),
            Some("127.0.0.1:7001")
        );
        assert_eq!(
            configured_endpoint("[::1]:7001").as_deref(),
            Some("::1:7001")
        );
        assert_eq!(
            configured_endpoint("mailbox.onion:443").as_deref(),
            Some("mailbox.onion:443")
        );
    }

    #[test]
    fn malformed_endpoints_fail_closed() {
        for value in ["", "localhost", ":7001", "127.0.0.1:", "host:65536"] {
            assert!(configured_endpoint(value).is_none(), "endpoint {value}");
        }
    }
}
