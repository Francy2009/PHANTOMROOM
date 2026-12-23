//! Delivery ticks: which messages the other person's app has shown.
//!
//! Every message carries its number, encrypted with it. The receiving app
//! answers with one number too: it has shown every message up to that one. Many
//! messages need only one answer, which takes the place of a noise cell: from
//! outside nothing changes. If a message is missing, from there on nothing is
//! confirmed ([`Inbox::received`]).
//!
//! It is the other app that declares it. One modified on purpose can claim to
//! have shown what it has not, but never something that was not sent
//! ([`Outbox::confirm`]).

use std::collections::VecDeque;
use std::sync::Arc;

use tokio::sync::watch;

/// Payload of a receipt: every message up to number `shown` is on screen.
#[must_use]
pub fn encode_receipt(shown: u64) -> Vec<u8> {
    shown.to_le_bytes().to_vec()
}

/// Reads a receipt; `None` if it is not exactly one number.
#[must_use]
pub fn decode_receipt(payload: &[u8]) -> Option<u64> {
    payload.try_into().ok().map(u64::from_le_bytes)
}

/// Messages sent and not yet confirmed, oldest first.
#[derive(Debug, Default)]
pub struct Outbox {
    confirmed: u64,
    waiting: VecDeque<u64>,
}

impl Outbox {
    /// Records a message about to leave, in the order of sending, and returns
    /// the number that travels with it: the first one is 1.
    pub fn sent(&mut self, id: u64) -> u32 {
        self.waiting.push_back(id);
        let number = self.confirmed.saturating_add(self.waiting.len() as u64);
        // Nobody writes four billion messages; if so, they are not confirmed.
        u32::try_from(number).unwrap_or(0)
    }

    /// The other app has shown every message up to number `shown`. Returns the
    /// last one that this confirms, the previous ones included; `None` if it
    /// says nothing new, or claims messages that were not sent.
    pub fn confirm(&mut self, shown: u64) -> Option<u64> {
        let fresh = usize::try_from(shown.checked_sub(self.confirmed)?).ok()?;
        if fresh > self.waiting.len() {
            return None;
        }
        let last = self.waiting.drain(..fresh).next_back()?;
        self.confirmed = shown;
        Some(last)
    }
}

/// Comes with every message received: to be confirmed once it is on screen.
/// Dropped without confirming, the other person never sees the second tick.
#[must_use = "the other person waits for the confirmation"]
pub struct Shown {
    number: u64,
    shown: Arc<watch::Sender<u64>>,
}

impl Shown {
    /// The message is on screen, and so are all the previous ones.
    pub fn confirm(self) {
        self.shown.send_if_modified(|shown| {
            let newer = self.number > *shown;
            if newer {
                *shown = self.number;
            }
            newer
        });
    }
}

/// Checks the numbers of the messages received and collects the confirmations.
pub struct Inbox {
    received: u64,
    complete: bool,
    shown: Arc<watch::Sender<u64>>,
}

impl Inbox {
    /// An empty conversation, and where to read how many messages were shown.
    #[must_use]
    pub fn new() -> (Self, watch::Receiver<u64>) {
        let (shown, watcher) = watch::channel(0);
        let inbox = Self {
            received: 0,
            complete: true,
            shown: Arc::new(shown),
        };
        (inbox, watcher)
    }

    /// The ticket of the message that has just arrived with this number.
    ///
    /// If one is missing, neither this message nor the next ones are confirmed:
    /// "every message up to this one" would be false.
    pub fn received(&mut self, number: u32) -> Shown {
        self.complete &= u64::from(number) == self.received + 1;
        if self.complete {
            self.received += 1;
        }
        Shown {
            number: if self.complete { self.received } else { 0 },
            shown: Arc::clone(&self.shown),
        }
    }

    /// `false` once a message is missing.
    #[must_use]
    pub const fn is_complete(&self) -> bool {
        self.complete
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_receipt_confirms_what_was_sent_and_nothing_else() {
        let mut outbox = Outbox::default();
        assert_eq!(outbox.confirm(0), None);
        assert_eq!(outbox.confirm(1), None, "nothing was sent");
        assert_eq!([10, 11, 15].map(|id| outbox.sent(id)), [1, 2, 3]);
        for forged in [4, 5, u64::from(u32::MAX) + 2, u64::MAX] {
            assert_eq!(outbox.confirm(forged), None, "{forged}");
        }
        assert_eq!(outbox.confirm(2), Some(11), "two at once");
        assert_eq!(outbox.confirm(2), None, "repeated");
        assert_eq!(outbox.confirm(1), None, "going back");
        assert_eq!(outbox.confirm(3), Some(15));
        assert_eq!(outbox.sent(16), 4, "confirmed ones count too");
        assert_eq!(outbox.confirm(5), None);
        assert_eq!(outbox.confirm(4), Some(16));
    }

    #[test]
    fn a_receipt_is_exactly_one_number() {
        for number in [0, 1, 258, u64::MAX] {
            assert_eq!(decode_receipt(&encode_receipt(number)), Some(number));
        }
        assert_eq!(encode_receipt(258), [2, 1, 0, 0, 0, 0, 0, 0]);
        for length in [0, 1, 7, 9, 4049] {
            assert_eq!(decode_receipt(&vec![1; length]), None, "{length}");
        }
    }

    #[test]
    fn only_what_was_shown_is_counted() {
        let (mut inbox, mut watcher) = Inbox::new();
        let [first, second, third] = [1, 2, 3].map(|number| inbox.received(number));
        assert!(
            !watcher.has_changed().expect("open"),
            "arriving is not enough"
        );
        second.confirm();
        assert_eq!(*watcher.borrow_and_update(), 2);
        first.confirm();
        assert!(!watcher.has_changed().expect("open"), "never goes back");
        drop(third);
        assert!(!watcher.has_changed().expect("open"), "never shown");
        assert_eq!(*watcher.borrow_and_update(), 2);
    }

    /// Whatever is wrong with the numbers, no confirmation goes past it.
    #[test]
    fn nothing_is_confirmed_after_a_missing_message() {
        for wrong in [
            &[1, 2, 4, 5, 3][..],
            &[1, 2, 2, 3],
            &[1, 2, 0, 3],
            &[1, 2, u32::MAX],
        ] {
            let (mut inbox, watcher) = Inbox::new();
            for (index, number) in wrong.iter().enumerate() {
                inbox.received(*number).confirm();
                assert_eq!(inbox.is_complete(), index < 2, "{wrong:?}");
            }
            assert_eq!(*watcher.borrow(), 2, "{wrong:?}");
        }
        let (mut inbox, watcher) = Inbox::new();
        inbox.received(2).confirm();
        assert!(!inbox.is_complete());
        assert_eq!(*watcher.borrow(), 0);
    }
}
