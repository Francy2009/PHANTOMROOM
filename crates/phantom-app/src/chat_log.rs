//! Where the text of the conversation is: in secret memory, and only there.
//!
//! [`phantom_mem::secret_alloc`] gives, where the system has it, memory that
//! nobody finds in a copy of the RAM made with the usual tools, that never goes
//! to the disk, and that the kernel wipes even if the program is stopped at
//! once. The system grants little of it, in whole pages: the conversation has
//! one area, taken at the beginning, and the oldest lines make room for the new
//! ones.
//!
//! The text is not encrypted there. The key would be in the same memory, and
//! each reading would leave a copy to wipe somewhere else.
//!
//! What is on the screen is copied out of here to be drawn, and what arrives or
//! leaves passes through the ordinary memory: this holds the text for the time
//! in between.

use std::collections::VecDeque;
use std::ops::Range;

use phantom_mem::{MemorySecurityTier, SecretAllocError, SecretVec};
use zeroize::Zeroize;

use crate::app_state::{ChatParty, FileCard, Outgoing};

/// Maximum number of retained chat lines.
pub const MAX_CHAT_LINES: usize = 512;

/// Room for the text of all of them: more than 250 of the longest messages.
pub const CHAT_AREA_BYTES: usize = 1024 * 1024;

/// The strongest memory there is.
fn is_strongest(memory: &SecretVec) -> bool {
    memory.tier() == MemorySecurityTier::SecretMemfd
}

/// Text being typed. It has its place in secret memory from the beginning, and
/// never moves.
pub struct Typed {
    bytes: SecretVec,
    length: usize,
}

impl Typed {
    /// Room for `limit` bytes.
    ///
    /// # Errors
    /// When the system has no memory left.
    pub fn new(limit: usize) -> Result<Self, SecretAllocError> {
        Ok(Self {
            bytes: SecretVec::new(limit)?,
            length: 0,
        })
    }

    /// What was typed so far.
    #[must_use]
    pub fn text(&self) -> &str {
        // Only whole characters come in and go out.
        std::str::from_utf8(&self.bytes[..self.length]).unwrap_or_default()
    }

    /// Adds `text` at the end, if all of it fits. Returns whether it did.
    pub fn push(&mut self, text: &str) -> bool {
        let Some(place) = self.bytes[self.length..].get_mut(..text.len()) else {
            return false;
        };
        place.copy_from_slice(text.as_bytes());
        self.length += text.len();
        true
    }

    /// Removes the last character.
    pub fn pop(&mut self) {
        let last = self.text().chars().next_back().map_or(0, char::len_utf8);
        let start = self.length - last;
        self.bytes[start..self.length].zeroize();
        self.length = start;
    }

    /// Puts `text` in place of what was there, if it fits. Returns whether it
    /// did.
    pub fn replace(&mut self, text: &str) -> bool {
        let fits = text.len() <= self.bytes.len();
        if fits {
            self.clear();
            self.push(text);
        }
        fits
    }

    /// Wipes it.
    pub fn clear(&mut self) {
        self.bytes[..self.length].zeroize();
        self.length = 0;
    }

    /// It is in the strongest memory there is.
    #[must_use]
    pub fn is_protected(&self) -> bool {
        is_strongest(&self.bytes)
    }
}

/// A line of the conversation, to be read.
#[derive(Clone, Copy)]
pub struct ChatLine<'a> {
    /// Author.
    pub from: ChatParty,
    text: &'a str,
    /// Present on what this side sent.
    pub outgoing: Option<Outgoing>,
    /// Present on a file of the other person.
    pub file: Option<FileCard>,
}

impl<'a> ChatLine<'a> {
    /// The text. For a file of the other person, its name.
    #[must_use]
    pub const fn text(&self) -> &'a str {
        self.text
    }
}

/// What is known of a line, besides its text.
struct Entry {
    from: ChatParty,
    /// Where its text is in the area.
    place: Range<usize>,
    outgoing: Option<Outgoing>,
    file: Option<FileCard>,
}

/// The conversation.
pub struct ChatLog {
    /// The texts one after the other. After the end it starts again from the
    /// beginning, over the oldest ones.
    area: SecretVec,
    entries: VecDeque<Entry>,
    /// Where the last text ends.
    end: usize,
}

impl ChatLog {
    /// An empty conversation, with all the memory it will ever use.
    ///
    /// # Errors
    /// When the system has no memory left.
    pub fn new() -> Result<Self, SecretAllocError> {
        Self::with_area(CHAT_AREA_BYTES)
    }

    fn with_area(bytes: usize) -> Result<Self, SecretAllocError> {
        Ok(Self {
            area: SecretVec::new(bytes)?,
            entries: VecDeque::with_capacity(MAX_CHAT_LINES),
            end: 0,
        })
    }

    /// Adds a line at the end. The oldest ones leave if there is no room.
    pub fn push(
        &mut self,
        from: ChatParty,
        text: &str,
        outgoing: Option<Outgoing>,
        file: Option<FileCard>,
    ) {
        // Nothing is as long as the whole area.
        let text = &text[..text.floor_char_boundary(self.area.len())];
        let start = if text.len() <= self.area.len() - self.end {
            self.end
        } else {
            0
        };
        let place = start..start + text.len();
        let in_the_way =
            |entry: &Entry| entry.place.start < place.end && place.start < entry.place.end;
        while self.entries.len() >= MAX_CHAT_LINES || self.entries.iter().any(in_the_way) {
            self.forget_oldest();
        }
        self.area[place.clone()].copy_from_slice(text.as_bytes());
        self.end = place.end;
        self.entries.push_back(Entry {
            from,
            place,
            outgoing,
            file,
        });
    }

    fn forget_oldest(&mut self) {
        if let Some(oldest) = self.entries.pop_front() {
            self.area[oldest.place].zeroize();
        }
    }

    /// Wipes everything.
    pub fn clear(&mut self) {
        self.entries.clear();
        self.area.zeroize();
        self.end = 0;
    }

    fn line(&self, entry: &Entry) -> ChatLine<'_> {
        ChatLine {
            from: entry.from,
            // A place always holds a whole text.
            text: std::str::from_utf8(&self.area[entry.place.clone()]).unwrap_or_default(),
            outgoing: entry.outgoing,
            file: entry.file,
        }
    }

    /// The lines, from the oldest.
    pub fn iter(&self) -> impl DoubleEndedIterator<Item = ChatLine<'_>> {
        self.entries.iter().map(|entry| self.line(entry))
    }

    /// The newest line.
    #[must_use]
    pub fn last(&self) -> Option<ChatLine<'_>> {
        self.iter().next_back()
    }

    /// Number of lines.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// There are no lines.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// What is known of each thing that this side sent, from the oldest.
    pub fn outgoing(&self) -> impl Iterator<Item = &Outgoing> {
        self.entries.iter().filter_map(|e| e.outgoing.as_ref())
    }

    /// The same, to be changed.
    pub fn outgoing_mut(&mut self) -> impl Iterator<Item = &mut Outgoing> {
        self.entries.iter_mut().filter_map(|e| e.outgoing.as_mut())
    }

    /// It is in the strongest memory there is.
    #[must_use]
    pub fn is_protected(&self) -> bool {
        is_strongest(&self.area)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn texts(log: &ChatLog) -> Vec<&str> {
        log.iter().map(|line| line.text()).collect()
    }

    fn say(log: &mut ChatLog, text: &str) {
        log.push(ChatParty::Peer, text, None, None);
    }

    /// What is typed never moves in memory, and nothing of it stays behind.
    #[test]
    fn typed_text_keeps_its_place_and_is_wiped() {
        let mut typed = Typed::new(16).expect("memory");
        let place = typed.bytes.as_ptr();
        assert!(typed.push("volpe panda "));
        assert!(!typed.push("gufo!"), "one byte too many");
        assert!(typed.push("gufo"));
        typed.pop();
        assert_eq!(typed.text(), "volpe panda guf");
        assert!(!typed.replace(&"a".repeat(17)));
        assert!(typed.replace("rana"));
        assert_eq!(typed.text(), "rana");
        assert_eq!(&typed.bytes[..], b"rana\0\0\0\0\0\0\0\0\0\0\0\0");
        typed.clear();
        assert_eq!(&typed.bytes[..], [0; 16]);
        assert!(typed.push("sedici caratteri"), "the same room as before");
        assert_eq!(typed.bytes.as_ptr(), place);
    }

    #[test]
    fn whole_characters_are_removed() {
        let mut typed = Typed::new(16).expect("memory");
        assert!(typed.push("aè🧅"));
        for left in ["aè", "a", "", ""] {
            typed.pop();
            assert_eq!(typed.text(), left);
            assert!(typed.bytes[left.len()..].iter().all(|byte| *byte == 0));
        }
    }

    /// The oldest lines make room, in order, and nothing of them stays behind.
    #[test]
    fn a_full_area_forgets_the_oldest_lines() {
        let mut log = ChatLog::with_area(16).expect("memory");
        for text in ["aaaaaa", "", "bbbbbb"] {
            say(&mut log, text);
        }
        assert_eq!(texts(&log), ["aaaaaa", "", "bbbbbb"]);
        say(&mut log, "èè");
        assert_eq!(texts(&log), ["aaaaaa", "", "bbbbbb", "èè"], "just fits");
        say(&mut log, "ccc");
        assert_eq!(texts(&log), ["", "bbbbbb", "èè", "ccc"]);
        assert_eq!(&log.area[..], "ccc\0\0\0bbbbbbèè".as_bytes());
        say(&mut log, "ddddddddddd");
        assert_eq!(texts(&log), ["ccc", "ddddddddddd"]);
        // Longer than all of it, and cut between two letters.
        say(&mut log, &format!("x{}", "è".repeat(20)));
        assert_eq!(texts(&log), [format!("x{}", "è".repeat(7))]);
        log.clear();
        assert!(log.is_empty());
        assert_eq!(&log.area[..], [0; 16]);
        say(&mut log, "again");
        assert_eq!(texts(&log), ["again"]);
    }

    /// Compared with a list that never reuses anything.
    #[test]
    fn any_mix_of_lengths_keeps_the_newest_lines() {
        let mut log = ChatLog::with_area(1000).expect("memory");
        let mut all: Vec<String> = Vec::new();
        for number in 0..5000_usize {
            let text = format!("{number}:{}", "è".repeat(number * 7919 % 150));
            say(&mut log, &text);
            all.push(text);
            let kept = texts(&log);
            assert_eq!(kept, all[all.len() - kept.len()..], "after {number}");
            let used: usize = kept.iter().map(|text| text.len()).sum();
            let written = log.area.iter().filter(|byte| **byte != 0).count();
            assert_eq!(written, used, "what left was wiped");
        }
    }

    #[test]
    fn there_is_room_for_250_of_the_longest_messages() {
        let mut log = ChatLog::new().expect("memory");
        let longest = "a".repeat(crate::session::MAX_CHAT_BYTES);
        for _ in 0..2000 {
            say(&mut log, &longest);
        }
        assert!(log.len() >= 250, "{}", log.len());
        for _ in 0..2 * MAX_CHAT_LINES {
            say(&mut log, "short");
        }
        assert_eq!(log.len(), MAX_CHAT_LINES);
    }
}
