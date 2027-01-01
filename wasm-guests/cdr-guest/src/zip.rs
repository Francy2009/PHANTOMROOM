//! Reads one member of a ZIP archive: all that a DOCX needs.
//!
//! The list at the end of the archive decides what is in it, as for the
//! programs that open documents. Encrypted, split and ZIP64 archives are
//! refused: no document of a few megabytes needs them.

use zeroize::Zeroizing;

const END_OF_LIST: &[u8] = b"PK\x05\x06";
const LISTED: &[u8] = b"PK\x01\x02";
const MEMBER: &[u8] = b"PK\x03\x04";
const END_LEN: usize = 22;
const MAX_COMMENT: usize = 0xFFFF;
const ENCRYPTED: usize = 1;
const STORED: usize = 0;
const DEFLATED: usize = 8;

fn u16_at(bytes: &[u8], at: usize) -> Option<usize> {
    let field = bytes.get(at..at.checked_add(2)?)?;
    Some(usize::from(u16::from_le_bytes(field.try_into().ok()?)))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<usize> {
    let field = bytes.get(at..at.checked_add(4)?)?;
    usize::try_from(u32::from_le_bytes(field.try_into().ok()?)).ok()
}

/// The contents of `name`, if it is there and is not longer than `limit`: what
/// the archive says of its own sizes is not believed.
pub fn member(archive: &[u8], name: &str, limit: usize) -> Option<Zeroizing<Vec<u8>>> {
    contents(archive, find(archive, name)?, limit)
}

/// Whether the archive lists `name`.
pub fn has(archive: &[u8], name: &str) -> bool {
    find(archive, name).is_some()
}

/// The line of the list about `name`, and what follows it.
fn find<'a>(archive: &'a [u8], name: &str) -> Option<&'a [u8]> {
    let last = archive.len().checked_sub(END_LEN)?;
    let first = last.saturating_sub(MAX_COMMENT);
    let end = (first..=last)
        .rev()
        .find(|&at| archive[at..].starts_with(END_OF_LIST))?;
    let count = u16_at(archive, end.checked_add(10)?)?;
    let mut at = u32_at(archive, end.checked_add(16)?)?;
    for _ in 0..count {
        let entry = archive.get(at..)?;
        if !entry.starts_with(LISTED) {
            return None;
        }
        let name_len = u16_at(entry, 28)?;
        let after_name = name_len.checked_add(46)?;
        if entry.get(46..after_name)? == name.as_bytes() {
            return Some(entry);
        }
        at = at
            .checked_add(after_name)?
            .checked_add(u16_at(entry, 30)?)?
            .checked_add(u16_at(entry, 32)?)?;
    }
    None
}

fn contents(archive: &[u8], entry: &[u8], limit: usize) -> Option<Zeroizing<Vec<u8>>> {
    let (flags, method) = (u16_at(entry, 8)?, u16_at(entry, 10)?);
    let size = u32_at(entry, 20)?;
    let local = archive.get(u32_at(entry, 42)?..)?;
    if flags & ENCRYPTED != 0 || !local.starts_with(MEMBER) {
        return None;
    }
    let start = u16_at(local, 26)?
        .checked_add(u16_at(local, 28)?)?
        .checked_add(30)?;
    let packed = local.get(start..start.checked_add(size)?)?;
    match method {
        STORED if size <= limit => Some(Zeroizing::new(packed.to_vec())),
        DEFLATED => miniz_oxide::inflate::decompress_to_vec_with_limit(packed, limit)
            .ok()
            .map(Zeroizing::new),
        _ => None,
    }
}
