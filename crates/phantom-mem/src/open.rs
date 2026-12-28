//! Opening a file that somebody else may be moving meanwhile.

use std::fs::{File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};

/// Opens `path` to read it, and says where the file that was opened really is.
///
/// Between a check on a path and its opening, another program could put
/// something else there. Whoever cares about what is read has to look at the
/// file and at the place that this gives, not at `path`. It does not wait, even
/// if `path` is a pipe in which nobody writes.
///
/// # Errors
/// When it cannot be opened, or the system does not say where it is.
pub fn open_to_read(path: &Path) -> io::Result<(File, PathBuf)> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::custom_flags(&mut options, libc::O_NONBLOCK);
    let file = options.open(path)?;
    let place = place_of(&file, path)?;
    Ok((file, place))
}

#[cfg(target_os = "linux")]
fn place_of(file: &File, _path: &Path) -> io::Result<PathBuf> {
    use std::os::fd::AsRawFd;

    std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd()))
}

/// Here the system is asked again about the path: a file that changes place in
/// that moment is not noticed.
#[cfg(not(target_os = "linux"))]
fn place_of(_file: &File, path: &Path) -> io::Result<PathBuf> {
    std::fs::canonicalize(path)
}
