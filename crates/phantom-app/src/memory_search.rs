//! Reads the whole memory of this process, freed blocks and stacks included, to
//! see what is left there. Only for the tests.

use std::fs::File;
use std::io::{BufRead, BufReader};
use std::os::unix::fs::FileExt;

use zeroize::Zeroize;

/// A secret to look for. Only the complement of its bytes is kept, or the
/// search would find this copy.
pub struct Wanted {
    what: &'static str,
    complement: Vec<u8>,
}

impl Wanted {
    /// A long secret is searched without its first 16 bytes: a block that is
    /// freed loses them, but only them.
    pub fn new(what: &'static str, secret: &[u8]) -> Self {
        assert!(secret.len() >= 16);
        let searched = if secret.len() >= 32 {
            &secret[16..]
        } else {
            secret
        };
        Self {
            what,
            complement: searched.iter().map(|byte| !byte).collect(),
        }
    }

    fn is_at(&self, bytes: &[u8]) -> bool {
        bytes.len() >= self.complement.len()
            && bytes[0] == !self.complement[0]
            && bytes[1] == !self.complement[1]
            && std::iter::zip(bytes, &self.complement).all(|(byte, other)| *byte == !*other)
    }
}

/// How many times each secret is in the memory that this process can write.
pub fn copies(wanted: &[Wanted]) -> Vec<(&'static str, usize)> {
    const PIECE: usize = 1 << 20;
    let longest = wanted.iter().map(|one| one.complement.len()).max();
    let overlap = longest.expect("something to look for");
    let mut buffer = vec![0u8; PIECE + overlap];
    let own = buffer.as_ptr() as usize..buffer.as_ptr() as usize + buffer.len();
    let memory = File::open("/proc/self/mem").expect("memory");
    let maps = BufReader::new(File::open("/proc/self/maps").expect("maps"));
    let mut found = vec![0; wanted.len()];
    for line in maps.lines() {
        let line = line.expect("map");
        let mut fields = line.split(' ');
        let (range, rights) = (
            fields.next().expect("range"),
            fields.next().expect("rights"),
        );
        if !rights.starts_with("rw") {
            continue;
        }
        let (start, end) = range.split_once('-').expect("range");
        let [start, end] = [start, end].map(|at| usize::from_str_radix(at, 16).expect("address"));
        for start in (start..end).step_by(PIECE) {
            let length = (end - start).min(PIECE + overlap);
            // Some special pages cannot be read.
            let Ok(length) = memory.read_at(&mut buffer[..length], start as u64) else {
                continue;
            };
            for at in 0..length.min(PIECE) {
                if own.contains(&(start + at)) {
                    continue;
                }
                for (one, found) in wanted.iter().zip(&mut found) {
                    if one.is_at(&buffer[at..length]) {
                        *found += 1;
                    }
                }
            }
        }
    }
    buffer.zeroize();
    wanted.iter().map(|one| one.what).zip(found).collect()
}

/// The bytes at `address`, whatever is there now.
pub fn bytes_at(address: *const u8, length: usize) -> Vec<u8> {
    let mut bytes = vec![0; length];
    File::open("/proc/self/mem")
        .expect("memory")
        .read_exact_at(&mut bytes, address as u64)
        .expect("this address exists");
    bytes
}
