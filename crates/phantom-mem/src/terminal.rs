//! Terminal echo control for secret prompts.
//!
//! Room codes and `PHANTOM1` bundles are secrets: passing them as command-line
//! arguments exposes them in `/proc/<pid>/cmdline` (readable by every local
//! user through `ps`) and in the shell history. The CLI therefore reads them
//! from standard input, and [`EchoGuard`] turns terminal echo off while it does
//! so, restoring the previous mode on drop. `phantom-mem` is the only crate
//! allowed to issue the underlying `tcgetattr`/`tcsetattr` calls.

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

    #[test]
    fn guard_is_harmless_without_a_terminal() {
        // Under `cargo test` stdin is usually not a TTY; either way dropping
        // the guard must restore whatever was there.
        let guard = EchoGuard::disable_stdin_echo();
        let _ = guard.is_active();
        drop(guard);
    }
}
