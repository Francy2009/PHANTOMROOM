//! phantom-mailboxd entry point.
//!
//! The asynchronous daemon is implemented in Step 4. Until then the binary
//! exits immediately without binding a socket or touching the filesystem.

fn main() {
    let _ = phantom_mailboxd::MAX_SLOTS;
}
