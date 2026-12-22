//! Two ratchets and whoever carries the cells between them, following a
//! script of deliveries, losses, changes and repetitions.
//!
//! Whatever happens: an altered cell never opens, what opens is exactly what
//! the other end sent, and nothing opens twice. If cells arrive in order,
//! they all open, re-keys included, and both ends show the same words.
#![no_main]

use libfuzzer_sys::arbitrary::{self, Arbitrary};
use libfuzzer_sys::fuzz_target;
use phantom_crypto::pq_ratchet::{
    PqDoubleRatchet, RatchetCell, CELL_CHAT_MSG, CELL_DATA_LEN, CELL_WIRE_LEN,
};

#[derive(Debug, Arbitrary)]
enum Step {
    Send {
        host: bool,
        length: u16,
    },
    /// Enough cells, delivered at once, to go through a re-key.
    Burst {
        host: bool,
        cells: u8,
    },
    /// The next cell, after losing `lost` of them.
    Deliver {
        to_host: bool,
        lost: u8,
    },
    Late {
        to_host: bool,
        which: u8,
    },
    Alter {
        to_host: bool,
        which: u8,
        at: u16,
        bits: u8,
    },
    Forge {
        to_host: bool,
        byte: u8,
        length: u16,
    },
}

struct Sent {
    wire: Vec<u8>,
    /// `None` for the cells the ratchet sends on its own.
    cell: Option<RatchetCell>,
    opened: bool,
}

struct End {
    ratchet: PqDoubleRatchet,
    /// Cells sent to this end.
    inbox: Vec<Sent>,
    next: usize,
    /// Everything so far arrived in order.
    orderly: bool,
}

impl End {
    fn new(ratchet: PqDoubleRatchet) -> Self {
        Self {
            ratchet,
            inbox: Vec::new(),
            next: 0,
            orderly: true,
        }
    }
}

struct World {
    /// Host, joiner.
    ends: [End; 2],
    sent: u32,
}

impl World {
    fn send(&mut self, from: usize, length: usize) {
        self.sent += 1;
        // Every cell is different, so a repetition cannot pass for another.
        let payload = self.sent.to_le_bytes().repeat(length / 4);
        let cell = RatchetCell::new(CELL_CHAT_MSG, self.sent, payload).expect("cell");
        // A re-key that never got its answer stops the sender after 30 s.
        let Ok(wires) = self.ends[from].ratchet.encrypt(&cell) else {
            return;
        };
        let last = wires.len() - 1;
        for (index, wire) in wires.into_iter().enumerate() {
            assert_eq!(wire.len(), CELL_WIRE_LEN);
            self.ends[1 - from].inbox.push(Sent {
                wire,
                cell: (index == last).then(|| cell.clone()),
                opened: false,
            });
        }
    }

    /// Delivers a cell the peer sent; says whether it opened.
    fn deliver(&mut self, to: usize, index: usize) -> bool {
        let end = &mut self.ends[to];
        let sent = &mut end.inbox[index];
        let Ok(outcome) = end.ratchet.decrypt(&sent.wire) else {
            return false;
        };
        assert!(!sent.opened, "the same cell opened twice");
        sent.opened = true;
        if let Some(cell) = &sent.cell {
            assert_eq!(&outcome.cell, cell);
        }
        for wire in outcome.outgoing {
            assert!(self.ends[to].ratchet.control_sent(&wire));
            self.ends[1 - to].inbox.push(Sent {
                wire,
                cell: None,
                opened: false,
            });
        }
        true
    }

    fn deliver_next(&mut self, to: usize, lost: usize) {
        let end = &mut self.ends[to];
        if end.next + lost >= end.inbox.len() {
            return;
        }
        end.orderly &= lost == 0;
        let index = end.next + lost;
        end.next = index + 1;
        let orderly = end.orderly;
        assert!(
            self.deliver(to, index) || !orderly,
            "a cell in order is refused"
        );
    }

    fn flush(&mut self) {
        while self.ends.iter().any(|end| end.next < end.inbox.len()) {
            self.deliver_next(0, 0);
            self.deliver_next(1, 0);
        }
    }

    fn pick(&self, to: usize, which: u8) -> Option<usize> {
        let count = self.ends[to].inbox.len();
        // Counted from the newest: old cells matter less.
        (count > 0).then(|| count - 1 - usize::from(which) % count)
    }
}

fuzz_target!(|steps: Vec<Step>| {
    let root = [0x52; 32];
    let mut world = World {
        ends: [
            End::new(PqDoubleRatchet::new_initiator(&root)),
            End::new(PqDoubleRatchet::new_responder(&root)),
        ],
        sent: 0,
    };
    let mut bursts = 0;
    for step in steps.iter().take(64) {
        match *step {
            Step::Send { host, length } => {
                world.send(usize::from(!host), usize::from(length) % CELL_DATA_LEN);
            }
            Step::Burst { host, cells } if bursts < 6 => {
                bursts += 1;
                for _ in 0..cells {
                    world.send(usize::from(!host), 4);
                    world.deliver_next(usize::from(host), 0);
                }
            }
            Step::Burst { .. } => {}
            Step::Deliver { to_host, lost } => {
                world.deliver_next(usize::from(!to_host), usize::from(lost) % 40);
            }
            Step::Late { to_host, which } => {
                let to = usize::from(!to_host);
                if let Some(index) = world.pick(to, which) {
                    let end = &mut world.ends[to];
                    // A repetition changes nothing; a cell before its turn does.
                    if index >= end.next {
                        end.orderly = false;
                    }
                    world.deliver(to, index);
                }
            }
            Step::Alter {
                to_host,
                which,
                at,
                bits,
            } => {
                let to = usize::from(!to_host);
                if let Some(index) = world.pick(to, which) {
                    let mut wire = world.ends[to].inbox[index].wire.clone();
                    wire[usize::from(at) % CELL_WIRE_LEN] ^= bits.max(1);
                    let outcome = world.ends[to].ratchet.decrypt(&wire);
                    assert!(outcome.is_err(), "an altered cell opened");
                }
            }
            Step::Forge {
                to_host,
                byte,
                length,
            } => {
                let end = &mut world.ends[usize::from(!to_host)];
                let length = if length % 2 == 0 {
                    CELL_WIRE_LEN
                } else {
                    usize::from(length) % (2 * CELL_WIRE_LEN)
                };
                assert!(end.ratchet.decrypt(&vec![byte; length]).is_err());
            }
        }
    }
    world.flush();
    let [host, joiner] = &world.ends;
    if host.orderly && joiner.orderly {
        assert_eq!(host.ratchet.generation(), joiner.ratchet.generation());
        assert_eq!(host.ratchet.checkpoint(), joiner.ratchet.checkpoint());
    }
});
