//! The other person, authenticated but malicious, sends a file: the offer,
//! its name, the pieces and everything around them can be anything.
#![no_main]

use std::collections::VecDeque;

use libfuzzer_sys::arbitrary::{self, Arbitrary};
use libfuzzer_sys::fuzz_target;
use phantom_crypto::pq_ratchet::{
    PqDoubleRatchet, RatchetCell, CELL_DATA_LEN, CELL_FILE_CHUNK, CELL_FILE_COMPLETE,
    CELL_FILE_OFFER, CELL_PANIC_WIPE,
};
use phantom_net::file_transfer::MAX_DEFERRED_CELLS;
use phantom_net::{
    FileTransfer, IsochronousTunnel, TunnelConfig, TunnelRole, INITIATOR_FILE_STREAM,
    MAX_FILE_BYTES,
};
use phantom_wasm_cdr::CdrKind;
use serde::Serialize;
use tokio::io::AsyncWriteExt;

const ROOT: [u8; 32] = [0x46; 32];

#[derive(Debug, Arbitrary)]
struct Script<'a> {
    name: &'a str,
    kind: u8,
    lie_about_size: i8,
    lie_about_hash: bool,
    chunk: u16,
    before: Vec<Cell<'a>>,
    between: Vec<Cell<'a>>,
    can_fit: bool,
    content: &'a [u8],
}

#[derive(Debug, Arbitrary)]
struct Cell<'a> {
    kind: u8,
    stream: u8,
    payload: &'a [u8],
}

impl Cell<'_> {
    fn build(&self) -> RatchetCell {
        // Mostly the types and the streams a file uses.
        let cell_type = match self.kind {
            kind @ 0..=0x1F => kind,
            kind => 0x10 + kind % 5,
        };
        let payload = self.payload[..self.payload.len().min(CELL_DATA_LEN)].to_vec();
        RatchetCell::new(cell_type, u32::from(self.stream % 4), payload).expect("cell")
    }

    /// The ratchet's own cells would need real keys: see the `ratchet` target.
    fn is_control(&self) -> bool {
        matches!(self.kind, 0x03 | 0x04)
    }
}

#[derive(Serialize)]
struct FileOffer<'a> {
    name: &'a str,
    size: u64,
    hash: [u8; 32],
    kind: u32,
}

fn cells(script: &Script) -> Vec<RatchetCell> {
    let file = |cell_type, payload| {
        RatchetCell::new(cell_type, INITIATOR_FILE_STREAM, payload).expect("cell")
    };
    let mut hash = *blake3::hash(script.content).as_bytes();
    hash[0] ^= u8::from(script.lie_about_hash);
    let offer = FileOffer {
        name: script.name,
        size: (script.content.len() as u64).wrapping_add_signed(script.lie_about_size.into()),
        hash,
        kind: u32::from(script.kind % 5),
    };
    let honest = |cell: &&Cell| !cell.is_control();
    let mut cells: Vec<_> = script
        .before
        .iter()
        .filter(honest)
        .map(Cell::build)
        .collect();
    let offer = postcard::to_allocvec(&offer).expect("encode");
    if offer.len() <= CELL_DATA_LEN {
        cells.push(file(CELL_FILE_OFFER, offer));
    }
    let mut between = script.between.iter().filter(honest).map(Cell::build);
    let chunk = 1 + usize::from(script.chunk) % CELL_DATA_LEN;
    for piece in script.content.chunks(chunk).take(256) {
        cells.push(file(CELL_FILE_CHUNK, piece.to_vec()));
        cells.extend(between.next());
    }
    cells.extend(between);
    cells.push(file(CELL_FILE_COMPLETE, Vec::new()));
    cells
}

async fn run(script: Script<'_>) {
    let cells = cells(&script);
    let mut peer = PqDoubleRatchet::new_initiator(ROOT);
    let mut wire = Vec::new();
    // Fewer than a re-key: this end never answers one.
    for cell in cells.iter().take(250) {
        wire.extend(peer.encrypt(cell).expect("encrypt").concat());
    }
    let (local, mut remote) = tokio::io::duplex(wire.len() + (1 << 20));
    remote.write_all(&wire).await.expect("write");
    remote.shutdown().await.expect("shutdown");

    let role = TunnelRole::Responder;
    let (connection, tasks) = IsochronousTunnel::spawn(local, ROOT, role, TunnelConfig::default());
    let (sender, mut receiver) = connection.split();
    let mut deferred = VecDeque::new();
    let mut asked = None;
    let outcome = FileTransfer::receive_with(
        &sender,
        &mut receiver,
        role,
        None,
        |size| {
            asked = Some(size);
            script.can_fit
        },
        &mut deferred,
    )
    .await;
    tasks.abort();

    // One more than the limit only for an emergency wipe.
    assert!(deferred.len() <= MAX_DEFERRED_CELLS + 1);
    if deferred.len() > MAX_DEFERRED_CELLS {
        assert_eq!(deferred[0].cell_type, CELL_PANIC_WIPE);
    }
    let Ok((file, payload)) = outcome else {
        return;
    };
    assert!(script.can_fit && asked.is_some_and(|size| size <= MAX_FILE_BYTES));
    assert!(!file.name.is_empty() && file.name.chars().count() <= 128);
    assert!(
        !file.name.contains(|c: char| c.is_control()
            || matches!(c, '/' | '\\' | '\u{61C}' | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}')),
        "{:?}",
        file.name
    );
    let pixels = file.width as usize * file.height as usize;
    match file.kind {
        CdrKind::Text => assert!(std::str::from_utf8(payload.as_slice()).is_ok()),
        _ => assert_eq!(payload.len(), pixels * 4),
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
