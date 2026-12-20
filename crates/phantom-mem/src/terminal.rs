//! Terminal echo control for secret prompts.
//!
//! Room codes and `PHANTOM1` bundles are secrets: passing them as command-line
//! arguments exposes them in `/proc/<pid>/cmdline` (readable by every local
//! user through `ps`) and in the shell history. The CLI therefore reads them
//! from standard input, and [`EchoGuard`] turns terminal echo off while it does
//! so, restoring the previous mode on drop. `phantom-mem` is the only crate
//! allowed to issue the underlying `tcgetattr`/`tcsetattr` calls.
//!
//! [`SecretLineReader`] reads standard input with raw `read(2)` calls into a
//! locked, guarded [`SecretVec`] instead of the standard library's (or
//! Tokio's) 8 KiB stdin buffer, which is ordinary heap memory that is never
//! wiped. The room code, the join bundle and every chat line therefore only
//! ever exist in locked memory or in zeroize-on-drop strings sized exactly
//! once (no reallocation leaves stale copies behind).

use std::io;

use zeroize::{Zeroize, Zeroizing};

use crate::secret_alloc::{SecretAllocError, SecretVec};

/// Longest line [`SecretLineReader`] accepts; longer lines are discarded.
pub const MAX_SECRET_LINE_BYTES: usize = 16 * 1024;

/// Line reader over a file descriptor that keeps its buffer in locked memory.
pub struct SecretLineReader {
    buffer: SecretVec,
    filled: usize,
    eof: bool,
    #[cfg(unix)]
    fd: libc::c_int,
}

impl SecretLineReader {
    /// Reader over standard input.
    pub fn stdin() -> Result<Self, SecretAllocError> {
        Self::with_fd(
            #[cfg(unix)]
            libc::STDIN_FILENO,
        )
    }

    /// Reader over an arbitrary descriptor (used by tests with a pipe).
    #[cfg(unix)]
    pub fn from_raw_fd(fd: libc::c_int) -> Result<Self, SecretAllocError> {
        Self::with_fd(fd)
    }

    fn with_fd(#[cfg(unix)] fd: libc::c_int) -> Result<Self, SecretAllocError> {
        Ok(Self {
            buffer: SecretVec::new(MAX_SECRET_LINE_BYTES)?,
            filled: 0,
            eof: false,
            #[cfg(unix)]
            fd,
        })
    }

    /// Reads one line, without its `\n` / `\r\n` terminator.
    ///
    /// Returns `Ok(None)` at end of input. A line longer than
    /// [`MAX_SECRET_LINE_BYTES`] is discarded up to its newline and reported as
    /// [`io::ErrorKind::InvalidData`]; so is a line that is not UTF-8. The
    /// reader stays usable after either error.
    pub fn read_line(&mut self) -> io::Result<Option<Zeroizing<String>>> {
        let mut discarding = false;
        loop {
            if let Some(newline) = self.buffer[..self.filled].iter().position(|&b| b == b'\n') {
                if discarding {
                    self.consume(newline + 1);
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "line too long"));
                }
                let line = self.take_line(newline);
                self.consume(newline + 1);
                return line.map(Some);
            }
            if self.eof {
                if self.filled == 0 || discarding {
                    self.consume(self.filled);
                    return Ok(None);
                }
                let line = self.take_line(self.filled);
                self.consume(self.filled);
                return line.map(Some);
            }
            if self.filled == self.buffer.len() {
                // No newline in a full buffer: drop it and skip to the next line.
                self.consume(self.filled);
                discarding = true;
            }
            let read = self.fill()?;
            if read == 0 {
                self.eof = true;
            }
        }
    }

    /// Copies `buffer[..end]` (minus a trailing `\r`) into an exactly sized
    /// zeroizing string.
    fn take_line(&self, end: usize) -> io::Result<Zeroizing<String>> {
        let mut bytes = &self.buffer[..end];
        if let Some(stripped) = bytes.strip_suffix(b"\r") {
            bytes = stripped;
        }
        let text = std::str::from_utf8(bytes)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "input is not UTF-8"))?;
        let mut line = Zeroizing::new(String::with_capacity(text.len()));
        line.push_str(text);
        Ok(line)
    }

    /// Drops the first `count` buffered bytes and wipes the vacated tail.
    fn consume(&mut self, count: usize) {
        let filled = self.filled;
        let buffer = self.buffer.as_mut_slice();
        buffer.copy_within(count..filled, 0);
        buffer[filled - count..filled].zeroize();
        self.filled = filled - count;
    }

    #[cfg(unix)]
    fn fill(&mut self) -> io::Result<usize> {
        loop {
            let free = &mut self.buffer.as_mut_slice()[self.filled..];
            // SAFETY: `free` is a valid, writable region of `free.len()` bytes
            // owned by `self.buffer`; read(2) writes at most that many bytes.
            let read = unsafe { libc::read(self.fd, free.as_mut_ptr().cast(), free.len()) };
            if read >= 0 {
                let read = read.unsigned_abs();
                self.filled += read;
                return Ok(read);
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
    }

    #[cfg(not(unix))]
    fn fill(&mut self) -> io::Result<usize> {
        use std::io::Read;
        // Non-Unix fallback: std's stdin keeps its own (unwiped) buffer.
        let free = &mut self.buffer.as_mut_slice()[self.filled..];
        let read = io::stdin().read(free)?;
        self.filled += read;
        Ok(read)
    }
}

/// Disables echo on standard input while alive; restores it on drop.
///
/// When standard input is not a terminal (a pipe, a file) nothing is changed
/// and [`EchoGuard::is_active`] returns `false`.
pub struct EchoGuard {
    #[cfg(unix)]
    original: Option<libc::termios>,
}

impl EchoGuard {
    /// Turns echo off on standard input, best effort.
    #[must_use]
    pub fn disable_stdin_echo() -> Self {
        #[cfg(unix)]
        {
            let mut original = std::mem::MaybeUninit::<libc::termios>::uninit();
            // SAFETY: `tcgetattr` only writes into the provided struct and fails
            // with ENOTTY when stdin is not a terminal.
            if unsafe { libc::tcgetattr(libc::STDIN_FILENO, original.as_mut_ptr()) } != 0 {
                return Self { original: None };
            }
            // SAFETY: `tcgetattr` succeeded, so the struct is initialised.
            let original = unsafe { original.assume_init() };
            let mut silent = original;
            silent.c_lflag &= !(libc::ECHO | libc::ECHONL);
            silent.c_lflag |= libc::ICANON;
            // SAFETY: `silent` is a valid termios copy of the current settings.
            if unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSAFLUSH, &silent) } != 0 {
                return Self { original: None };
            }
            Self {
                original: Some(original),
            }
        }
        #[cfg(not(unix))]
        {
            Self {}
        }
    }

    /// `true` when echo was actually disabled (stdin is a terminal).
    #[must_use]
    pub const fn is_active(&self) -> bool {
        #[cfg(unix)]
        {
            self.original.is_some()
        }
        #[cfg(not(unix))]
        {
            false
        }
    }
}

impl Drop for EchoGuard {
    fn drop(&mut self) {
        #[cfg(unix)]
        if let Some(original) = self.original.take() {
            // SAFETY: restores the settings captured by `tcgetattr`.
            unsafe {
                libc::tcsetattr(libc::STDIN_FILENO, libc::TCSAFLUSH, &original);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Feeds `input` through a pipe and collects the reader's results.
    #[cfg(unix)]
    fn read_all(input: &[u8]) -> Vec<Result<String, io::ErrorKind>> {
        let mut fds = [0; 2];
        // SAFETY: `fds` has room for the two descriptors pipe(2) returns.
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        let writer_input = input.to_vec();
        let writer = std::thread::spawn(move || {
            let mut offset = 0;
            while offset < writer_input.len() {
                let chunk = &writer_input[offset..];
                // SAFETY: writes from a live slice to the pipe's write end.
                let written = unsafe { libc::write(fds[1], chunk.as_ptr().cast(), chunk.len()) };
                assert!(written > 0, "pipe write failed");
                offset += written.unsigned_abs();
            }
            // SAFETY: closes the write end owned by this thread.
            unsafe { libc::close(fds[1]) };
        });
        let mut reader = SecretLineReader::from_raw_fd(fds[0]).expect("reader");
        let mut out = Vec::new();
        loop {
            match reader.read_line() {
                Ok(Some(line)) => out.push(Ok(line.as_str().to_owned())),
                Ok(None) => break,
                Err(error) => out.push(Err(error.kind())),
            }
        }
        writer.join().expect("writer");
        // SAFETY: closes the read end owned by this test.
        unsafe { libc::close(fds[0]) };
        out
    }

    #[cfg(unix)]
    #[test]
    fn reads_lines_strips_terminators_and_keeps_the_tail() {
        let lines = read_all(b"room-code\r\nhello\n\nlast without newline");
        assert_eq!(
            lines,
            vec![
                Ok("room-code".to_owned()),
                Ok("hello".to_owned()),
                Ok(String::new()),
                Ok("last without newline".to_owned()),
            ]
        );
    }

    #[cfg(unix)]
    #[test]
    fn overlong_and_invalid_lines_are_rejected_without_losing_the_next_one() {
        let mut input = vec![b'a'; MAX_SECRET_LINE_BYTES * 2 + 17];
        input.extend_from_slice(b"\nok\n\xff\xfe\nafter\n");
        let lines = read_all(&input);
        assert_eq!(
            lines,
            vec![
                Err(io::ErrorKind::InvalidData),
                Ok("ok".to_owned()),
                Err(io::ErrorKind::InvalidData),
                Ok("after".to_owned()),
            ]
        );
    }

    #[test]
    fn guard_is_harmless_without_a_terminal() {
        // Under `cargo test` stdin is usually not a TTY; either way dropping
        // the guard must restore whatever was there.
        let guard = EchoGuard::disable_stdin_echo();
        let _ = guard.is_active();
        drop(guard);
    }
}
