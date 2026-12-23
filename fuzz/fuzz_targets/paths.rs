//! The messages that open the additional paths and the shares that travel on
//! them, altered, swapped between paths and directions, dropped or repeated.
//!
//! A message is good only where, when and to whom it was written.
#![no_main]

use libfuzzer_sys::arbitrary::{self, Arbitrary};
use libfuzzer_sys::fuzz_target;
use phantom_crypto::multipath::{
    join_cell, split_cell, LinkKeys, LinkNonces, PathPolicy, Side, PATHS,
};
use phantom_crypto::pq_ratchet::CELL_WIRE_LEN;

const NONCES: LinkNonces = LinkNonces {
    initiator: [0x11; 32],
    responder: [0x22; 32],
};

#[derive(Debug, Arbitrary)]
struct Script<'a> {
    messages: [Edit; 5],
    raw: &'a [u8],
    shares: Vec<Share>,
    cell: u8,
}

/// `bits == 0`: untouched.
#[derive(Debug, Arbitrary, Clone, Copy)]
struct Edit {
    at: u16,
    bits: u8,
}

#[derive(Debug, Arbitrary)]
struct Share {
    from_host: bool,
    path: u8,
    /// Which one arrives when the receiver expects the next: 0 is that one.
    ahead: i8,
    /// Taken from another path or from the other direction.
    other_path: bool,
    other_direction: bool,
    edit: Edit,
}

fn alter<const N: usize>(mut bytes: [u8; N], edit: Edit) -> [u8; N] {
    bytes[usize::from(edit.at) % N] ^= edit.bits;
    bytes
}

fn raw<const N: usize>(bytes: &[u8]) -> [u8; N] {
    std::array::from_fn(|index| bytes.get(index).copied().unwrap_or(0))
}

fn messages(script: &Script, host: &LinkKeys, joiner: &LinkKeys) {
    let [offer, attach, accept, confirm, start] = script.messages;
    let policy = PathPolicy::Request;
    let good = host.offer(policy, &NONCES.initiator);
    let seen = joiner.open_offer(&alter(good, offer));
    assert_eq!(
        seen,
        (offer.bits == 0).then_some((policy, NONCES.initiator))
    );
    assert_eq!(host.open_offer(&good), None, "reflected");

    for path in 1..PATHS as u8 {
        let good = joiner.attach(path, &NONCES.responder);
        let seen = host.open_attach(&alter(good, attach));
        assert_eq!(seen, (attach.bits == 0).then_some((path, NONCES.responder)));
        assert_eq!(joiner.open_attach(&good), None, "reflected");

        let good = host.accept(path, &NONCES);
        let seen = joiner.open_accept(path, &NONCES.responder, &alter(good, accept));
        assert_eq!(seen, (accept.bits == 0).then_some(NONCES));
        assert_eq!(joiner.open_accept(3 - path, &NONCES.responder, &good), None);

        let good = joiner.confirm(path, &NONCES);
        let seen = host.open_confirm(path, &NONCES, &alter(good, confirm));
        assert_eq!(seen, confirm.bits == 0);
        assert!(!host.open_confirm(3 - path, &NONCES, &good));
    }
    let good = host.start(0b111);
    let seen = joiner.open_start(&alter(good, start));
    assert_eq!(seen, (start.bits == 0).then_some(0b111));

    // Strangers do not have the key.
    for end in [host, joiner] {
        assert_eq!(end.open_offer(&raw(script.raw)), None);
        assert_eq!(end.open_attach(&raw(script.raw)), None);
        assert_eq!(
            end.open_accept(1, &NONCES.responder, &raw(script.raw)),
            None
        );
        assert!(!end.open_confirm(1, &NONCES, &raw(script.raw)));
        assert_eq!(end.open_start(&raw(script.raw)), None);
    }
}

fn shares(script: &Script, host: &LinkKeys, joiner: &LinkKeys) {
    const FRAMES: usize = 8;
    let cells: Vec<Vec<u8>> = (0..FRAMES)
        .map(|index| vec![script.cell ^ index as u8; CELL_WIRE_LEN])
        .collect();
    // [direction][path][frame]
    let frames: Vec<Vec<Vec<Vec<u8>>>> = [host, joiner]
        .iter()
        .map(|end| {
            let mut paths = vec![Vec::new(); PATHS];
            let mut sealers: Vec<_> = (0..PATHS)
                .map(|path| end.path_keys(path as u8, &NONCES).0)
                .collect();
            for cell in &cells {
                for (path, share) in split_cell(cell).into_iter().enumerate() {
                    paths[path].push(sealers[path].seal(share));
                }
            }
            paths
        })
        .collect();
    let mut openers: Vec<Vec<_>> = [joiner, host]
        .iter()
        .map(|end| {
            (0..PATHS)
                .map(|path| Some((end.path_keys(path as u8, &NONCES).1, 0usize)))
                .collect()
        })
        .collect();
    let mut received = vec![vec![vec![None; FRAMES]; PATHS]; 2];

    for share in script.shares.iter().take(48) {
        let direction = usize::from(!share.from_host);
        let path = usize::from(share.path) % PATHS;
        let Some((opener, position)) = &mut openers[direction][path] else {
            continue;
        };
        if *position == FRAMES {
            continue;
        }
        let index = position.wrapping_add_signed(isize::from(share.ahead)) % FRAMES;
        let mut frame = frames[direction ^ usize::from(share.other_direction)]
            [(path + usize::from(share.other_path)) % PATHS][index]
            .clone();
        let at = usize::from(share.edit.at) % frame.len();
        frame[at] ^= share.edit.bits;
        let good = index == *position
            && !share.other_path
            && !share.other_direction
            && share.edit.bits == 0;
        let opened = opener.open(&frame);
        assert_eq!(opened.is_some(), good, "{share:?}");
        match opened {
            Some(opened) => {
                received[direction][path][index] = Some(opened);
                *position += 1;
            }
            // The path is closed for good.
            None => openers[direction][path] = None,
        }
    }
    for direction in &received {
        for (index, cell) in cells.iter().enumerate() {
            for a in 0..PATHS {
                for b in (0..PATHS).filter(|b| *b != a) {
                    if let (Some(first), Some(second)) =
                        (&direction[a][index], &direction[b][index])
                    {
                        assert_eq!(join_cell(a, first, b, second).as_ref(), Some(cell));
                    }
                }
            }
        }
    }
}

fuzz_target!(|script: Script| {
    let root = [0x33; 32];
    let host = LinkKeys::new(&root, Side::Initiator);
    let joiner = LinkKeys::new(&root, Side::Responder);
    messages(&script, &host, &joiner);
    shares(&script, &host, &joiner);
});
