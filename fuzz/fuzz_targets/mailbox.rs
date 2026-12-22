//! Both sides of a mailbox: a server that receives any request, and a client
//! that receives any answer and any set of shares.
#![no_main]

use std::collections::HashMap;

use libfuzzer_sys::arbitrary::{self, Arbitrary};
use libfuzzer_sys::fuzz_target;
use phantom_crypto::pow::{self, PowProof};
use phantom_crypto::shamir::{recover, split};
use phantom_mailboxd::{
    apply, Mailbox, MailboxConfig, WireRequest, WireResponse, MAX_SLOT_BYTES, OP_PUT,
    REQUEST_HEADER_LEN, RESPONSE_HEADER_LEN, STATUS_CAPACITY, STATUS_INVALID_POW, STATUS_NOT_FOUND,
    STATUS_OCCUPIED, STATUS_OK, STATUS_TOO_LARGE,
};

const ENDPOINT: &str = "mailbox.onion:7001";
const MINUTE: u64 = 29_000_000;
const CAPACITY: usize = 3;

#[derive(Debug, Arbitrary)]
struct Script<'a> {
    wire: &'a [u8],
    requests: Vec<Request<'a>>,
    shares: Vec<&'a [u8]>,
    damage: (u8, u16, u8),
}

#[derive(Debug, Arbitrary)]
struct Request<'a> {
    put: bool,
    slot: u8,
    pay: bool,
    late: i8,
    payload: &'a [u8],
}

fn wire(bytes: &[u8]) {
    if let Some(request) = WireRequest::decode(bytes) {
        assert_eq!(request.encode(), bytes);
        let header = &bytes[..REQUEST_HEADER_LEN];
        let length = WireRequest::header_payload_len(header);
        assert_eq!(length, Some(request.payload.len()));
        // Nobody can write without the work, whatever the request says.
        let mailbox = mailbox();
        apply(&mailbox, &request, request.proof.minute);
        assert!(mailbox.is_empty() || request.op == OP_PUT);
    }
    if let Some(response) = WireResponse::decode(bytes) {
        assert_eq!(response.encode(), bytes);
        let header = &bytes[..RESPONSE_HEADER_LEN];
        let length = WireResponse::header_payload_len(header);
        assert_eq!(length, Some(response.payload.len()));
    }
}

fn mailbox() -> Mailbox {
    Mailbox::new(MailboxConfig {
        capacity: CAPACITY,
        difficulty_bits: pow::MIN_DIFFICULTY_BITS,
        pow_endpoint: ENDPOINT.to_owned(),
        ..MailboxConfig::default()
    })
}

fn server(requests: &[Request]) {
    let mailbox = mailbox();
    let mut model: HashMap<[u8; 32], Vec<u8>> = HashMap::new();
    for request in requests.iter().take(16) {
        let tag = [request.slot % 5; 32];
        if !request.put {
            let answer = apply(&mailbox, &WireRequest::get(tag), MINUTE);
            match model.get(&tag) {
                Some(payload) => assert_eq!(answer, WireResponse::new(STATUS_OK, payload.clone())),
                None => assert_eq!(answer.status, STATUS_NOT_FOUND),
            }
            continue;
        }
        let payload = request.payload.to_vec();
        let minute = MINUTE.wrapping_add_signed(request.late.into());
        let context = pow::context(OP_PUT, &tag, ENDPOINT, &payload);
        let nonce = pow::solve(&context, minute, pow::MIN_DIFFICULTY_BITS).expect("work");
        // Without the work: the last nonce that is certainly wrong.
        let nonce = if request.pay {
            Some(nonce)
        } else {
            nonce.checked_sub(1)
        };
        let Some(nonce) = nonce else {
            continue;
        };
        let too_large = payload.len() > MAX_SLOT_BYTES;
        let put = WireRequest::put(tag, payload.clone(), PowProof { minute, nonce });
        let status = apply(&mailbox, &put, MINUTE).status;
        let expected = if too_large {
            STATUS_TOO_LARGE
        } else if !request.pay || request.late.unsigned_abs() > 2 {
            STATUS_INVALID_POW
        } else if model.contains_key(&tag) {
            STATUS_OCCUPIED
        } else if model.len() == CAPACITY {
            STATUS_CAPACITY
        } else {
            model.insert(tag, payload);
            STATUS_OK
        };
        assert_eq!(status, expected);
    }
    assert_eq!(mailbox.len(), model.len());
}

/// One mailbox of three lies, others add shares of their own.
fn client(foreign: &[&[u8]], (which, at, bits): (u8, u16, u8)) {
    let secret = [0x5E; 32];
    let descriptor = b"an-address.onion:80";
    let mut shares = split(descriptor, &secret).expect("split");
    let share = &mut shares[usize::from(which) % 3];
    let at = usize::from(at) % share.len();
    share[at] ^= bits;
    let foreign: Vec<Vec<u8>> = foreign.iter().take(4).map(|share| share.to_vec()).collect();
    assert!(recover(&foreign, &secret).is_err(), "shares out of nothing");
    let all = [foreign, shares].concat();
    let recovered = recover(&all, &secret).expect("two honest mailboxes are enough");
    assert_eq!(recovered.as_slice(), descriptor);
}

fuzz_target!(|script: Script| {
    wire(script.wire);
    server(&script.requests);
    client(&script.shares, script.damage);
});
