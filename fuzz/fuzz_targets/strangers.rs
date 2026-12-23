//! Unknown programs that reach the onion service while the paths are being
//! opened, and a host or a joiner that answers with anything at all.
//!
//! Strangers never become a path, and do not keep the real ones out.
#![no_main]

use std::collections::VecDeque;
use std::time::Duration;

use async_trait::async_trait;
use libfuzzer_sys::arbitrary::{self, Arbitrary};
use libfuzzer_sys::fuzz_target;
use phantom_crypto::multipath::{LinkKeys, PathPolicy, Side, ACCEPT_LEN, PATHS};
use phantom_net::multipath::{
    negotiate, open_as_host, open_as_joiner, Agreement, BoxedPath, PathAcceptor, PathDialer,
};
use phantom_net::NetError;
use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt, DuplexStream};

const LIMIT: Duration = Duration::from_secs(120);
const ROOT: [u8; 32] = [0x77; 32];

#[derive(Debug, Arbitrary)]
struct Script<'a> {
    offer: &'a [u8],
    start: &'a [u8],
    visitors: Vec<Visitor<'a>>,
}

#[derive(Debug, Arbitrary)]
enum Visitor<'a> {
    Stranger(&'a [u8]),
    /// Records the first message of the joiner and sends it again.
    Replay(&'a [u8]),
    Joiner {
        second: bool,
    },
}

struct Visitors(VecDeque<BoxedPath>);

#[async_trait]
impl PathAcceptor for Visitors {
    async fn accept_path(&mut self) -> Option<BoxedPath> {
        self.0.pop_front()
    }
}

struct Deaf<'a>(&'a [u8]);

#[async_trait]
impl PathDialer for Deaf<'_> {
    async fn dial_path(&self) -> Result<BoxedPath, NetError> {
        Ok(Box::new(says(self.0).await))
    }
}

/// A stream whose other end says `bytes` and leaves.
async fn says(bytes: &[u8]) -> DuplexStream {
    let (near, mut far) = duplex(bytes.len().max(1024));
    far.write_all(bytes).await.expect("write");
    near
}

fn joiner_keys() -> LinkKeys {
    LinkKeys::new(&ROOT, Side::Responder)
}

async fn attach(mut stream: DuplexStream, path: u8) -> Option<DuplexStream> {
    let link = joiner_keys();
    let nonce = [path; 32];
    stream.write_all(&link.attach(path, &nonce)).await.ok()?;
    let mut accept = [0; ACCEPT_LEN];
    stream.read_exact(&mut accept).await.ok()?;
    let nonces = link.open_accept(path, &nonce, &accept)?;
    stream.write_all(&link.confirm(path, &nonces)).await.ok()?;
    Some(stream)
}

async fn agree(host: &mut DuplexStream, joiner: &mut DuplexStream) -> (Agreement, Agreement) {
    let (host_link, joiner_link) = (LinkKeys::new(&ROOT, Side::Initiator), joiner_keys());
    let (host, joiner) = tokio::join!(
        negotiate(host, &host_link, PathPolicy::Request),
        negotiate(joiner, &joiner_link, PathPolicy::Allow),
    );
    (host.expect("host"), joiner.expect("joiner"))
}

async fn run(script: Script<'_>) {
    let link = LinkKeys::new(&ROOT, Side::Initiator);
    for link in [&link, &joiner_keys()] {
        let outcome = negotiate(&mut says(script.offer).await, link, PathPolicy::Request).await;
        assert!(outcome.is_err(), "a stranger agreed on the paths");
    }

    // A host that sends rubbish on the first path or on the new ones.
    let (mut host, mut joiner) = duplex(1024);
    let (agreement, joiner_agreement) = agree(&mut host, &mut joiner).await;
    host.write_all(&script.start[..script.start.len().min(512)])
        .await
        .expect("write");
    let outcome = open_as_joiner(
        Box::new(joiner),
        &joiner_keys(),
        &joiner_agreement,
        &Deaf(script.start),
        LIMIT,
        |_| {},
    )
    .await;
    assert!(outcome.is_err(), "the joiner started without its host");
    let _ = agreement;

    // Visitors of the host's onion service, some of them the real joiner.
    let (mut host, mut joiner) = duplex(1024);
    let (agreement, _) = agree(&mut host, &mut joiner).await;
    let mut visitors = VecDeque::<BoxedPath>::new();
    let mut real = Vec::new();
    let mut strangers = 0;
    for visitor in script.visitors.iter().take(16) {
        match *visitor {
            Visitor::Stranger(bytes) => {
                strangers += 1;
                visitors.push_back(Box::new(says(bytes).await));
            }
            Visitor::Replay(rest) => {
                strangers += 1;
                let mut bytes = joiner_keys().attach(1, &[1; 32]).to_vec();
                bytes.extend_from_slice(rest);
                visitors.push_back(Box::new(says(&bytes).await));
            }
            Visitor::Joiner { second } => {
                let path = 1 + u8::from(second);
                let (near, far) = duplex(1024);
                visitors.push_back(Box::new(near));
                real.push((path, tokio::spawn(attach(far, path))));
            }
        }
    }
    let first = |wanted| real.iter().any(|(path, _)| *path == wanted);
    let expected = 1 + usize::from(first(1)) + usize::from(first(2));
    let outcome = open_as_host(
        Box::new(host),
        &link,
        &agreement,
        &mut Visitors(visitors),
        LIMIT,
        |_| {},
    )
    .await;
    let opened = outcome.map_or(1, |paths| paths.len());
    assert!(
        opened <= expected && opened <= PATHS,
        "a stranger became a path"
    );
    // A repeated path is refused like a stranger; eight refusals close the door.
    if strangers + real.len() < 8 {
        assert_eq!(opened, expected, "strangers kept the joiner out");
    }
    for (_, task) in real {
        task.abort();
    }
}

fuzz_target!(|script: Script| {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .expect("runtime")
        .block_on(run(script));
});
