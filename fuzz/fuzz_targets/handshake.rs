//! Someone in the middle of the handshake, with or without the room code.
//!
//! The messages are honest ones with bytes changed on the way. Whoever knows
//! the code can also recompute the MACs: then the two ends may both finish,
//! but never with the same keys, so the words they compare differ.
#![no_main]

use libfuzzer_sys::arbitrary::{self, Arbitrary};
use libfuzzer_sys::fuzz_target;
use phantom_crypto::handshake::{
    handshake_initiator_finish, handshake_initiator_start, handshake_responder_finish,
    handshake_responder_respond, pake_finish, pake_start_a, pake_start_b, HandshakeInit,
    HandshakeResp, HandshakeReveal, KDF_CONTEXT_TRANSCRIPT_MAC,
};
use serde::{de::DeserializeOwned, Serialize};

const K_PAKE: [u8; 32] = [0x4B; 32];

#[derive(Debug, Arbitrary)]
struct Script<'a> {
    knows_the_code: bool,
    init: Vec<Edit>,
    resp: Vec<Edit>,
    reveal: Vec<Edit>,
    pake: &'a [u8],
}

#[derive(Debug, Arbitrary)]
enum Edit {
    Flip { at: u16, bits: u8 },
    Cut { to: u16 },
    Append { byte: u8 },
}

/// The message as it arrives, if it can still be read.
fn deliver<T: Serialize + DeserializeOwned>(message: &T, edits: &[Edit]) -> Option<T> {
    let mut wire = postcard::to_allocvec(message).expect("encode");
    for edit in edits {
        match *edit {
            Edit::Flip { at, bits } if !wire.is_empty() => {
                let at = usize::from(at) % wire.len();
                wire[at] ^= bits;
            }
            Edit::Cut { to } => wire.truncate(usize::from(to)),
            Edit::Append { byte } => wire.push(byte),
            Edit::Flip { .. } => {}
        }
    }
    postcard::from_bytes(&wire).ok()
}

fn mac(label: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let key = blake3::derive_key(KDF_CONTEXT_TRANSCRIPT_MAC, &K_PAKE);
    let mut hasher = blake3::Hasher::new_keyed(&key);
    hasher.update(label);
    for part in parts {
        hasher.update(part);
    }
    *hasher.finalize().as_bytes()
}

fn forge_init(init: &mut HandshakeInit) {
    init.mac = mac(
        b"phantomroom-init-v2",
        &[
            &init.x25519_public,
            &(init.mlkem_ek.len() as u64).to_le_bytes(),
            &init.mlkem_ek,
            &init.sas_commitment,
        ],
    );
}

fn forge_resp(init: &HandshakeInit, resp: &mut HandshakeResp) {
    resp.mac = mac(
        b"phantomroom-resp-v2",
        &[
            &init.x25519_public,
            &(init.mlkem_ek.len() as u64).to_le_bytes(),
            &init.mlkem_ek,
            &init.sas_commitment,
            &init.mac,
            &resp.x25519_public,
            &(resp.mlkem_ct.len() as u64).to_le_bytes(),
            &resp.mlkem_ct,
            &resp.sas_nonce,
        ],
    );
}

fn run(script: &Script) -> Option<()> {
    let (initiator, init) = handshake_initiator_start(&K_PAKE);
    let mut received: HandshakeInit = deliver(&init, &script.init)?;
    if script.knows_the_code {
        forge_init(&mut received);
    }
    let init_intact = received == init;
    let commitment_intact = received.sas_commitment == init.sas_commitment;
    let answer = handshake_responder_respond(&K_PAKE, &received);
    assert!(
        answer.is_ok() || !init_intact,
        "an honest message is refused"
    );
    assert!(answer.is_err() || init_intact || script.knows_the_code);
    let (responder, resp) = answer.ok()?;

    let mut received: HandshakeResp = deliver(&resp, &script.resp)?;
    if script.knows_the_code {
        forge_resp(&init, &mut received);
    }
    let intact = init_intact && received == resp;
    let finished = handshake_initiator_finish(initiator, &received);
    assert!(finished.is_ok() || !intact, "an honest answer is refused");
    assert!(finished.is_err() || intact || script.knows_the_code);
    let (host, reveal) = finished.ok()?;

    let received: HandshakeReveal = deliver(&reveal, &script.reveal)?;
    let joiner = handshake_responder_finish(responder, &received);
    // The commitment admits one nonce only, whoever knows what.
    assert_eq!(joiner.is_ok(), received == reveal && commitment_intact);
    let joiner = joiner.ok()?;
    assert_eq!(*host.root_key == *joiner.root_key, intact);
    if intact {
        assert!(host.sas.ct_eq(&joiner.sas));
    }
    Some(())
}

/// The first exchange, on the mailboxes, with a message of the attacker.
fn pake(message: &[u8]) {
    let secret = [7; 32];
    let (host, _) = pake_start_a(&secret, b"host", b"joiner");
    let (joiner, _) = pake_start_b(&secret, b"host", b"joiner");
    let host = pake_finish(host, message);
    let joiner = pake_finish(joiner, message);
    // The first byte says who wrote it: it cannot be good for both.
    assert!(host.is_err() || joiner.is_err());
}

fuzz_target!(|script: Script| {
    pake(script.pake);
    run(&script);
});
