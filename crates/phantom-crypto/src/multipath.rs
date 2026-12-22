//! Cryptography of the multi-path tunnel.
//!
//! Every encrypted 4096-byte ratchet cell is shared 2-of-3 over GF(256) and
//! each share travels on its own Tor circuit:
//!
//! * one share is a uniformly random string, independent of the cell: whoever
//!   sees a single path does not even get the ciphertext;
//! * any two shares give the cell back, so one path may fail.
//!
//! Sharing alone does not notice an altered share (it would just recover a
//! wrong cell, without telling which path lied), so each one carries a MAC
//! under a key that belongs to one path, one direction and one opening of
//! that path. The sequence number is authenticated but never sent: each path
//! is an ordered stream that carries every cell, so the receiver knows it. A
//! dropped, repeated, reordered or reflected share therefore fails like an
//! altered one.
//!
//! Opening a path is authenticated too ([`LinkKeys`]): both ends prove that
//! they hold the root key of the handshake on the first path, so the words
//! the two people compare protect every path.

use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::pq_ratchet::CELL_WIRE_LEN;
use crate::shamir::{self, SHARE_COUNT, THRESHOLD};

/// Number of paths.
pub const PATHS: usize = SHARE_COUNT;

/// Paths needed to recover a cell.
pub const PATH_THRESHOLD: usize = THRESHOLD;

/// Length of the MAC of a share.
pub const SHARE_TAG_LEN: usize = 16;

/// Bytes of one share on the wire: the share itself and its MAC.
pub const SHARE_WIRE_LEN: usize = CELL_WIRE_LEN + SHARE_TAG_LEN;

/// Version of the path-opening protocol.
pub const LINK_VERSION: u8 = 1;

/// Length of the nonces exchanged when a path is opened.
pub const LINK_NONCE_LEN: usize = 32;

/// Length of the MAC of a path-opening message.
pub const LINK_TAG_LEN: usize = 32;

/// KDF context of the MAC keys of the shares.
pub const KDF_CONTEXT_SHARE: &str = "phantomroom 2026 multipath share mac v1";

/// KDF context of the MAC keys of the path-opening messages.
pub const KDF_CONTEXT_LINK: &str = "phantomroom 2026 multipath link mac v1";

/// One end of the tunnel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    /// The host.
    Initiator,
    /// The joiner.
    Responder,
}

impl Side {
    /// The other end.
    #[must_use]
    pub const fn peer(self) -> Self {
        match self {
            Self::Initiator => Self::Responder,
            Self::Responder => Self::Initiator,
        }
    }

    const fn label(self) -> u8 {
        match self {
            Self::Initiator => 1,
            Self::Responder => 2,
        }
    }
}

/// Shares one encrypted cell among the three paths.
#[must_use]
pub fn split_cell(cell: &[u8]) -> [Vec<u8>; PATHS] {
    shamir::deal(cell)
}

/// Recovers a cell from the shares of two different paths.
#[must_use]
pub fn join_cell(path_a: usize, a: &[u8], path_b: usize, b: &[u8]) -> Option<Vec<u8>> {
    if path_a >= PATHS || path_b >= PATHS {
        return None;
    }
    shamir::interpolate(
        shamir::share_point(path_a),
        a,
        shamir::share_point(path_b),
        b,
    )
}

/// MAC key of one direction of one path.
struct ShareKey(Zeroizing<[u8; 32]>);

impl ShareKey {
    fn derive(root_key: &[u8; 32], sender: Side, path: u8, nonces: &LinkNonces) -> Self {
        let mut hasher = blake3::Hasher::new_derive_key(KDF_CONTEXT_SHARE);
        hasher.update(root_key);
        hasher.update(&[sender.label(), path]);
        hasher.update(&nonces.initiator);
        hasher.update(&nonces.responder);
        Self(Zeroizing::new(*hasher.finalize().as_bytes()))
    }

    fn tag(&self, sequence: u64, share: &[u8]) -> [u8; SHARE_TAG_LEN] {
        let mut hasher = blake3::Hasher::new_keyed(&self.0);
        hasher.update(&sequence.to_le_bytes());
        hasher.update(share);
        let mut tag = [0u8; SHARE_TAG_LEN];
        tag.copy_from_slice(&hasher.finalize().as_bytes()[..SHARE_TAG_LEN]);
        tag
    }
}

/// Nonces both ends contributed when a path was opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkNonces {
    /// Chosen by the host.
    pub initiator: [u8; LINK_NONCE_LEN],
    /// Chosen by the joiner.
    pub responder: [u8; LINK_NONCE_LEN],
}

/// Outgoing half of a path: authenticates shares.
pub struct ShareSealer {
    key: ShareKey,
    sequence: u64,
}

impl ShareSealer {
    /// Appends the MAC of the next sequence number to `share`.
    #[must_use]
    pub fn seal(&mut self, mut share: Vec<u8>) -> Vec<u8> {
        let tag = self.key.tag(self.sequence, &share);
        self.sequence += 1;
        share.extend_from_slice(&tag);
        share
    }
}

/// Incoming half of a path: verifies shares.
pub struct ShareOpener {
    key: ShareKey,
    sequence: u64,
}

impl ShareOpener {
    /// Verifies the next frame and returns the share in it.
    ///
    /// `None` means the path did not deliver what the peer sent. The path
    /// cannot be used any more.
    #[must_use]
    pub fn open(&mut self, frame: &[u8]) -> Option<Vec<u8>> {
        if frame.len() != SHARE_WIRE_LEN {
            return None;
        }
        let (share, tag) = frame.split_at(CELL_WIRE_LEN);
        let expected = self.key.tag(self.sequence, share);
        if !bool::from(expected.ct_eq(tag)) {
            return None;
        }
        self.sequence += 1;
        Some(share.to_vec())
    }
}

/// What this end wants about multiple paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathPolicy {
    /// One path only, even if the peer asks for more.
    Decline,
    /// Several paths if the peer asks for them.
    Allow,
    /// Ask for several paths.
    Request,
}

impl PathPolicy {
    /// Both ends reach the same conclusion from the two policies.
    #[must_use]
    pub fn agree(self, peer: Self) -> bool {
        self != Self::Decline
            && peer != Self::Decline
            && (self == Self::Request || peer == Self::Request)
    }

    const fn to_byte(self) -> u8 {
        match self {
            Self::Decline => 0,
            Self::Allow => 1,
            Self::Request => 2,
        }
    }

    const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0 => Some(Self::Decline),
            1 => Some(Self::Allow),
            2 => Some(Self::Request),
            _ => None,
        }
    }
}

/// Length of [`LinkKeys::offer`].
pub const OFFER_LEN: usize = 2 + LINK_NONCE_LEN + LINK_TAG_LEN;

/// Length of [`LinkKeys::attach`].
pub const ATTACH_LEN: usize = 1 + LINK_NONCE_LEN + LINK_TAG_LEN;

/// Length of [`LinkKeys::accept`].
pub const ACCEPT_LEN: usize = LINK_NONCE_LEN + LINK_TAG_LEN;

/// Length of [`LinkKeys::confirm`].
pub const CONFIRM_LEN: usize = LINK_TAG_LEN;

/// Length of [`LinkKeys::start`].
pub const START_LEN: usize = 1 + LINK_TAG_LEN;

/// Domain separation of the path-opening messages.
#[derive(Clone, Copy)]
enum Message {
    Offer = 1,
    Attach = 2,
    Accept = 3,
    Confirm = 4,
    Start = 5,
}

/// Authenticates the messages that open the paths.
///
/// ```text
/// first path   both    -> both     OFFER   version, policy, nonce
/// new path     joiner  -> host     ATTACH  path, nonce
/// new path     host    -> joiner   ACCEPT  nonce        (covers ATTACH)
/// new path     joiner  -> host     CONFIRM              (covers both)
/// first path   host    -> joiner   START   opened paths
/// ```
///
/// The keys come from the root key, which only the two ends of the
/// authenticated handshake know and which is different in every session.
/// Each end has its own key, so no message can be reflected.
pub struct LinkKeys {
    side: Side,
    root_key: Zeroizing<[u8; 32]>,
    own: Zeroizing<[u8; 32]>,
    peer: Zeroizing<[u8; 32]>,
}

impl LinkKeys {
    /// Keys of one end of the session with this root key.
    #[must_use]
    pub fn new(root_key: &[u8; 32], side: Side) -> Self {
        let key = |side: Side| {
            let mut hasher = blake3::Hasher::new_derive_key(KDF_CONTEXT_LINK);
            hasher.update(root_key);
            hasher.update(&[side.label()]);
            Zeroizing::new(*hasher.finalize().as_bytes())
        };
        Self {
            side,
            root_key: Zeroizing::new(*root_key),
            own: key(side),
            peer: key(side.peer()),
        }
    }

    /// This end.
    #[must_use]
    pub const fn side(&self) -> Side {
        self.side
    }

    fn tag(key: &[u8; 32], message: Message, parts: &[&[u8]]) -> [u8; LINK_TAG_LEN] {
        let mut hasher = blake3::Hasher::new_keyed(key);
        hasher.update(&[message as u8]);
        for part in parts {
            // Every part has a fixed length: no ambiguity between them.
            hasher.update(part);
        }
        *hasher.finalize().as_bytes()
    }

    fn verify(&self, message: Message, parts: &[&[u8]], tag: &[u8]) -> bool {
        bool::from(Self::tag(&self.peer, message, parts).ct_eq(tag))
    }

    /// First message on the first path, sent by both ends.
    #[must_use]
    pub fn offer(&self, policy: PathPolicy, nonce: &[u8; LINK_NONCE_LEN]) -> [u8; OFFER_LEN] {
        let mut out = [0u8; OFFER_LEN];
        out[0] = LINK_VERSION;
        out[1] = policy.to_byte();
        out[2..2 + LINK_NONCE_LEN].copy_from_slice(nonce);
        let tag = Self::tag(&self.own, Message::Offer, &[&out[..2 + LINK_NONCE_LEN]]);
        out[2 + LINK_NONCE_LEN..].copy_from_slice(&tag);
        out
    }

    /// Verifies the peer's offer.
    #[must_use]
    pub fn open_offer(
        &self,
        bytes: &[u8; OFFER_LEN],
    ) -> Option<(PathPolicy, [u8; LINK_NONCE_LEN])> {
        let (body, tag) = bytes.split_at(2 + LINK_NONCE_LEN);
        if !self.verify(Message::Offer, &[body], tag) || body[0] != LINK_VERSION {
            return None;
        }
        Some((PathPolicy::from_byte(body[1])?, body[2..].try_into().ok()?))
    }

    /// The joiner asks to open path `path`.
    #[must_use]
    pub fn attach(&self, path: u8, nonce: &[u8; LINK_NONCE_LEN]) -> [u8; ATTACH_LEN] {
        let mut out = [0u8; ATTACH_LEN];
        out[0] = path;
        out[1..=LINK_NONCE_LEN].copy_from_slice(nonce);
        let tag = Self::tag(&self.own, Message::Attach, &[&out[..=LINK_NONCE_LEN]]);
        out[1 + LINK_NONCE_LEN..].copy_from_slice(&tag);
        out
    }

    /// Verifies a request to open a path; returns its number and nonce.
    ///
    /// Path 0 is the one the handshake ran on: it cannot be opened again.
    #[must_use]
    pub fn open_attach(&self, bytes: &[u8; ATTACH_LEN]) -> Option<(u8, [u8; LINK_NONCE_LEN])> {
        let (body, tag) = bytes.split_at(1 + LINK_NONCE_LEN);
        if !self.verify(Message::Attach, &[body], tag)
            || body[0] == 0
            || usize::from(body[0]) >= PATHS
        {
            return None;
        }
        Some((body[0], body[1..].try_into().ok()?))
    }

    /// The host accepts path `path`.
    #[must_use]
    pub fn accept(&self, path: u8, nonces: &LinkNonces) -> [u8; ACCEPT_LEN] {
        let mut out = [0u8; ACCEPT_LEN];
        out[..LINK_NONCE_LEN].copy_from_slice(&nonces.initiator);
        let tag = Self::tag(
            &self.own,
            Message::Accept,
            &[&[path], &nonces.initiator, &nonces.responder],
        );
        out[LINK_NONCE_LEN..].copy_from_slice(&tag);
        out
    }

    /// Verifies the answer to [`Self::attach`]; returns the host's nonce.
    #[must_use]
    pub fn open_accept(
        &self,
        path: u8,
        nonce: &[u8; LINK_NONCE_LEN],
        bytes: &[u8; ACCEPT_LEN],
    ) -> Option<LinkNonces> {
        let (initiator, tag) = bytes.split_at(LINK_NONCE_LEN);
        self.verify(Message::Accept, &[&[path], initiator, nonce], tag)
            .then_some(LinkNonces {
                initiator: initiator.try_into().ok()?,
                responder: *nonce,
            })
    }

    /// The joiner proves that it is live: covers the host's fresh nonce.
    #[must_use]
    pub fn confirm(&self, path: u8, nonces: &LinkNonces) -> [u8; CONFIRM_LEN] {
        Self::tag(
            &self.own,
            Message::Confirm,
            &[&[path], &nonces.initiator, &nonces.responder],
        )
    }

    /// Verifies [`Self::confirm`].
    #[must_use]
    pub fn open_confirm(&self, path: u8, nonces: &LinkNonces, bytes: &[u8; CONFIRM_LEN]) -> bool {
        self.verify(
            Message::Confirm,
            &[&[path], &nonces.initiator, &nonces.responder],
            bytes,
        )
    }

    /// The host announces which paths are open (bit `n` is path `n`).
    #[must_use]
    pub fn start(&self, opened: u8) -> [u8; START_LEN] {
        let mut out = [0u8; START_LEN];
        out[0] = opened;
        out[1..].copy_from_slice(&Self::tag(&self.own, Message::Start, &[&[opened]]));
        out
    }

    /// Verifies [`Self::start`].
    #[must_use]
    pub fn open_start(&self, bytes: &[u8; START_LEN]) -> Option<u8> {
        self.verify(Message::Start, &[&bytes[..1]], &bytes[1..])
            .then_some(bytes[0])
    }

    /// MAC state of an open path, for this end.
    #[must_use]
    pub fn path_keys(&self, path: u8, nonces: &LinkNonces) -> (ShareSealer, ShareOpener) {
        let key = |sender| ShareKey::derive(&self.root_key, sender, path, nonces);
        (
            ShareSealer {
                key: key(self.side),
                sequence: 0,
            },
            ShareOpener {
                key: key(self.side.peer()),
                sequence: 0,
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use rand::RngExt;

    use super::*;

    fn random_cell() -> Vec<u8> {
        let mut cell = vec![0u8; CELL_WIRE_LEN];
        rand::rng().fill(&mut cell[..]);
        cell
    }

    fn ends() -> (LinkKeys, LinkKeys) {
        let root = [0x51u8; 32];
        (
            LinkKeys::new(&root, Side::Initiator),
            LinkKeys::new(&root, Side::Responder),
        )
    }

    const NONCES: LinkNonces = LinkNonces {
        initiator: [1; LINK_NONCE_LEN],
        responder: [2; LINK_NONCE_LEN],
    };

    #[test]
    fn any_two_of_three_paths_give_the_cell_back() {
        for _ in 0..16 {
            let cell = random_cell();
            let shares = split_cell(&cell);
            assert!(shares.iter().all(|share| share.len() == CELL_WIRE_LEN));
            for a in 0..PATHS {
                for b in 0..PATHS {
                    let joined = join_cell(a, &shares[a], b, &shares[b]);
                    if a == b {
                        assert_eq!(joined, None);
                    } else {
                        assert_eq!(joined.as_deref(), Some(&cell[..]), "paths {a} and {b}");
                    }
                }
            }
        }
        assert_eq!(join_cell(0, &[0; 4], PATHS, &[0; 4]), None);
    }

    /// A single share must not depend on the cell. For a fixed cell every
    /// value of every share is equally likely: checked with a chi-squared
    /// test on extreme cells, on all paths.
    #[test]
    fn one_share_is_uniform_whatever_the_cell_is() {
        for fill in [0x00u8, 0xFF, 0x5A] {
            let cell = vec![fill; CELL_WIRE_LEN];
            let mut counts = [[0u32; 256]; PATHS];
            let rounds = 64;
            for _ in 0..rounds {
                for (path, share) in split_cell(&cell).iter().enumerate() {
                    for byte in share {
                        counts[path][usize::from(*byte)] += 1;
                    }
                }
            }
            let expected = f64::from(rounds) * CELL_WIRE_LEN as f64 / 256.0;
            for (path, counts) in counts.iter().enumerate() {
                let chi: f64 = counts
                    .iter()
                    .map(|count| (f64::from(*count) - expected).powi(2) / expected)
                    .sum();
                // 255 degrees of freedom: mean 255, sigma 22.6. The bounds
                // are more than 6 sigma away.
                assert!((110.0..420.0).contains(&chi), "path {path}: chi2 {chi}");
            }
        }
    }

    #[test]
    fn a_share_passes_only_on_its_path_direction_and_position() {
        let (host, joiner) = ends();
        let share = random_cell();
        let (mut sealer, _) = host.path_keys(1, &NONCES);
        let first = sealer.seal(share.clone());
        let second = sealer.seal(share.clone());
        assert_eq!(first.len(), SHARE_WIRE_LEN);
        assert_ne!(first, second, "the sequence number is authenticated");

        let opener = || joiner.path_keys(1, &NONCES).1;
        let mut good = opener();
        assert_eq!(good.open(&first).as_deref(), Some(&share[..]));
        assert_eq!(good.open(&first), None, "replay");
        assert_eq!(good.open(&second).as_deref(), Some(&share[..]));

        assert_eq!(opener().open(&second), None, "a share was dropped");
        assert_eq!(joiner.path_keys(2, &NONCES).1.open(&first), None, "path");
        assert_eq!(host.path_keys(1, &NONCES).1.open(&first), None, "reflected");
        let other = LinkNonces {
            initiator: [9; LINK_NONCE_LEN],
            ..NONCES
        };
        assert_eq!(joiner.path_keys(1, &other).1.open(&first), None, "opening");
        for position in [0, CELL_WIRE_LEN - 1, CELL_WIRE_LEN, SHARE_WIRE_LEN - 1] {
            let mut altered = first.clone();
            altered[position] ^= 1;
            assert_eq!(opener().open(&altered), None, "byte {position}");
        }
        assert_eq!(opener().open(&first[..SHARE_WIRE_LEN - 1]), None);
    }

    #[test]
    fn opening_messages_are_authenticated_and_cannot_be_reflected() {
        let (host, joiner) = ends();
        let stranger = LinkKeys::new(&[0x52; 32], Side::Responder);

        let offer = joiner.offer(PathPolicy::Request, &[7; LINK_NONCE_LEN]);
        assert_eq!(
            host.open_offer(&offer),
            Some((PathPolicy::Request, [7; LINK_NONCE_LEN]))
        );
        assert_eq!(joiner.open_offer(&offer), None, "reflected");
        assert_eq!(stranger.open_offer(&offer), None);
        for position in 0..OFFER_LEN {
            let mut altered = offer;
            altered[position] ^= 1;
            assert_eq!(host.open_offer(&altered), None, "byte {position}");
        }

        let attach = joiner.attach(2, &NONCES.responder);
        assert_eq!(host.open_attach(&attach), Some((2, NONCES.responder)));
        assert_eq!(joiner.open_attach(&attach), None, "reflected");
        let foreign = stranger.attach(2, &NONCES.responder);
        assert_eq!(host.open_attach(&foreign), None);
        for path in [0, PATHS as u8, 255] {
            let bad = joiner.attach(path, &NONCES.responder);
            assert_eq!(host.open_attach(&bad), None, "path {path}");
        }

        let accept = host.accept(2, &NONCES);
        assert_eq!(
            joiner.open_accept(2, &NONCES.responder, &accept),
            Some(NONCES)
        );
        assert_eq!(joiner.open_accept(1, &NONCES.responder, &accept), None);
        assert_eq!(joiner.open_accept(2, &[3; LINK_NONCE_LEN], &accept), None);
        assert_eq!(host.open_accept(2, &NONCES.responder, &accept), None);

        let confirm = joiner.confirm(2, &NONCES);
        assert!(host.open_confirm(2, &NONCES, &confirm));
        assert!(!host.open_confirm(1, &NONCES, &confirm));
        assert!(!joiner.open_confirm(2, &NONCES, &confirm), "reflected");
        let replay = LinkNonces {
            initiator: [8; LINK_NONCE_LEN],
            ..NONCES
        };
        assert!(!host.open_confirm(2, &replay, &confirm), "old session");

        let start = host.start(0b111);
        assert_eq!(joiner.open_start(&start), Some(0b111));
        assert_eq!(host.open_start(&start), None, "reflected");
        let mut downgraded = start;
        downgraded[0] = 0b011;
        assert_eq!(joiner.open_start(&downgraded), None);
    }

    #[test]
    fn both_ends_reach_the_same_decision() {
        use PathPolicy::{Allow, Decline, Request};
        for (a, b, expected) in [
            (Request, Request, true),
            (Request, Allow, true),
            (Request, Decline, false),
            (Allow, Allow, false),
            (Allow, Decline, false),
            (Decline, Decline, false),
        ] {
            assert_eq!(a.agree(b), expected, "{a:?} {b:?}");
            assert_eq!(b.agree(a), expected, "{b:?} {a:?}");
        }
        for policy in [Decline, Allow, Request] {
            assert_eq!(PathPolicy::from_byte(policy.to_byte()), Some(policy));
        }
        assert_eq!(PathPolicy::from_byte(3), None);
    }

    #[test]
    fn matches_the_independent_reference() {
        use crate::vectors;

        let cell = vectors::bytes("paths.cell");
        let shares: Vec<Vec<u8>> = (0..PATHS)
            .map(|path| vectors::bytes(&format!("paths.share_{path}")))
            .collect();
        for (a, b) in [(0, 1), (0, 2), (1, 2), (2, 0)] {
            let joined = join_cell(a, &shares[a], b, &shares[b]);
            assert_eq!(joined.as_ref(), Some(&cell), "paths {a} and {b}");
        }

        let root = vectors::array("handshake.root_key");
        let host = LinkKeys::new(&root, Side::Initiator);
        let joiner = LinkKeys::new(&root, Side::Responder);
        let nonces = LinkNonces {
            initiator: vectors::array("paths.nonce_i"),
            responder: vectors::array("paths.nonce_r"),
        };
        assert_eq!(
            host.offer(PathPolicy::Request, &nonces.initiator),
            vectors::array("paths.offer_host")
        );
        assert_eq!(
            joiner.offer(PathPolicy::Allow, &nonces.responder),
            vectors::array("paths.offer_joiner")
        );
        assert_eq!(
            joiner.attach(2, &nonces.responder),
            vectors::array("paths.attach")
        );
        assert_eq!(host.accept(2, &nonces), vectors::array("paths.accept"));
        assert_eq!(joiner.confirm(2, &nonces), vectors::array("paths.confirm"));
        assert_eq!(host.start(0b101), vectors::array("paths.start"));

        let share = vectors::bytes("paths.whole_share");
        for (name, end) in [("host", &host), ("joiner", &joiner)] {
            let (mut sealer, _) = end.path_keys(2, &nonces);
            for sequence in 0..2 {
                let frame = sealer.seal(share.clone());
                assert_eq!(
                    frame[CELL_WIRE_LEN..],
                    vectors::array::<SHARE_TAG_LEN>(&format!("paths.tag_{name}_{sequence}"))
                );
            }
        }
    }
}
