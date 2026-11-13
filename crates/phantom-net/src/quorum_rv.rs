//! Quorum rendezvous over three blind mailboxes.
//!
//! Both peers broadcast a SPAKE2 message, wait for at least two coherent
//! replies, publish/fetch the three Shamir shares and reconstruct the
//! `.onion` descriptor plus Tor client-auth credentials. A single dead or
//! Byzantine mailbox must not prevent the rendezvous.
