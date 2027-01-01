//! The end of the program: nothing of it stays in RAM.
//!
//! What a program had in memory goes back to the system as it is, and stays
//! there until somebody else needs the room. Whoever reads the RAM meanwhile
//! finds the keys, the messages, what was on the screen. To drop every value
//! first takes time, misses what the libraries never drop, and cannot be done
//! at all after an internal error: [`vanish`] stops every other thread where it
//! is, and writes zeros over everything.

/// Wipes all the memory of this process and ends it with this exit status.
///
/// It can be called at any moment, by any thread. No destructor runs: files in
/// RAM have to be removed before ([`crate::wipe_scratch`]). The pages of
/// `memfd_secret` are wiped by the system when it takes them back.
///
/// Only on Linux: elsewhere the program just ends.
pub fn vanish(status: i32) -> ! {
    #[cfg(target_os = "linux")]
    linux::vanish(status);
    #[cfg(not(target_os = "linux"))]
    std::process::exit(status)
}

/// Lets [`vanish`] stop the threads that this one will start: whoever started
/// the program may have left its signal blocked, and that is inherited. Then
/// they would go on while their memory is wiped, and crash the program halfway.
#[cfg(target_os = "linux")]
pub(crate) fn let_threads_be_stopped() -> crate::KernelResult<()> {
    linux::unblock_stop()
}

#[cfg(target_os = "linux")]
mod linux {
    use std::ffi::CStr;
    use std::ops::Range;
    use std::sync::atomic::{AtomicI32, AtomicUsize, Ordering};
    use std::time::Duration;

    use zeroize::optimization_barrier;

    /// The signal that stops a thread: nothing else here uses it.
    const STOP: libc::c_int = libc::SIGUSR2;

    /// Milliseconds given to the other threads to stop.
    const PATIENCE: usize = 100;

    /// What is looked at in one go: the size of a page, almost everywhere.
    const PAGE: usize = 4096;

    /// Nothing at all.
    static ZEROS: [u8; PAGE] = [0; PAGE];

    /// Stack left to the functions that [`wipe_and_exit`] calls.
    const ROOM: usize = 16 * 1024;

    /// The first thread that called [`vanish`].
    static ENDING: AtomicI32 = AtomicI32::new(0);

    /// Threads that have stopped.
    static STOPPED: AtomicUsize = AtomicUsize::new(0);

    pub(super) fn unblock_stop() -> crate::KernelResult<()> {
        // SAFETY: zeros are a valid value of the type, which only holds numbers,
        // and every pointer is to this variable.
        let errno = unsafe {
            let mut signal: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&raw mut signal);
            libc::sigaddset(&raw mut signal, STOP);
            libc::pthread_sigmask(libc::SIG_UNBLOCK, &raw const signal, std::ptr::null_mut())
        };
        if errno != 0 {
            return Err(crate::KernelError::Syscall {
                call: "pthread_sigmask",
                errno,
            });
        }
        Ok(())
    }

    pub(super) fn vanish(status: i32) -> ! {
        // SAFETY: no arguments, always succeeds.
        let this = unsafe { libc::syscall(libc::SYS_gettid) } as libc::pid_t;
        match ENDING.compare_exchange(0, this, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => stop_the_others(this),
            // An error in here: there is nothing better to do.
            // SAFETY: ends the process, whatever its state.
            Err(first) if first == this => unsafe { libc::_exit(status) },
            Err(_) => wait_for_the_end(),
        }
        wipe_finished_calls();
        let last = 0u8;
        wipe_and_exit(&raw const last as usize, status)
    }

    fn wait_for_the_end() -> ! {
        loop {
            // SAFETY: no arguments; a signal handler may call it.
            unsafe { libc::pause() };
        }
    }

    extern "C" fn stop(_signal: libc::c_int) {
        STOPPED.fetch_add(1, Ordering::Release);
        wait_for_the_end();
    }

    /// A thread that goes on would write again what it knows, or find its
    /// memory gone and end the program halfway.
    fn stop_the_others(this: libc::pid_t) {
        // SAFETY: zeros are valid values of both types, which only hold numbers,
        // and every pointer is to one of these two variables. The handler does
        // nothing that a handler may not do.
        unsafe {
            let mut all: libc::sigset_t = std::mem::zeroed();
            libc::sigfillset(&raw mut all);
            // The handlers of the program would not find its memory either.
            libc::pthread_sigmask(libc::SIG_SETMASK, &raw const all, std::ptr::null_mut());
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = stop as extern "C" fn(libc::c_int) as usize;
            action.sa_mask = all;
            libc::sigaction(STOP, &raw const action, std::ptr::null_mut());
        }
        for _ in 0..PATIENCE {
            // Counted before looking: until it stops, a thread may start others.
            let stopped = STOPPED.load(Ordering::Acquire);
            if tell_the_others(this).is_some_and(|others| others <= stopped) {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// Sends [`STOP`] to all the other threads, and returns how many they are.
    ///
    /// No memory is asked for: one of them may have stopped while it held the
    /// lock for that.
    fn tell_the_others(this: libc::pid_t) -> Option<usize> {
        let directory = open(c"/proc/self/task")?;
        let process = std::process::id() as libc::pid_t;
        let mut text = [0u8; PAGE];
        let mut others = 0;
        loop {
            // SAFETY: the kernel writes at most the length of the buffer.
            let read = unsafe {
                libc::syscall(
                    libc::SYS_getdents64,
                    directory,
                    text.as_mut_ptr(),
                    text.len(),
                )
            };
            let mut entries = usize::try_from(read)
                .ok()
                .and_then(|read| text.get(..read))
                .unwrap_or_default();
            if entries.is_empty() {
                break;
            }
            // Each one has 16 bytes of other numbers, its length, its kind and
            // then the name, which here is the number of a thread.
            while let Some(&[low, high]) = entries.get(16..18) {
                let length = usize::from(u16::from_ne_bytes([low, high])).max(19);
                let thread = entries.get(19..length).and_then(|name| {
                    let digits = name.split(|byte| *byte == 0).next()?;
                    std::str::from_utf8(digits).ok()?.parse().ok()
                });
                if let Some(thread) = thread.filter(|thread: &libc::pid_t| *thread != this) {
                    // SAFETY: only numbers.
                    unsafe { libc::syscall(libc::SYS_tgkill, process, thread, STOP) };
                    others += 1;
                }
                entries = entries.get(length..).unwrap_or_default();
            }
        }
        // SAFETY: opened here.
        unsafe { libc::close(directory) };
        Some(others)
    }

    /// Opens something to read, also when the program has as many files open
    /// as it may: its input makes room, since it reads nothing any more.
    fn open(path: &CStr) -> Option<libc::c_int> {
        // SAFETY: the path ends with a zero.
        let file = unsafe {
            libc::close(libc::STDIN_FILENO);
            libc::syscall(
                libc::SYS_openat,
                libc::AT_FDCWD,
                path.as_ptr(),
                libc::O_RDONLY,
            )
        };
        libc::c_int::try_from(file).ok().filter(|file| *file >= 0)
    }

    /// Wipes what the calls made so far left on the stack, where
    /// [`wipe_and_exit`] needs room.
    #[inline(never)]
    fn wipe_finished_calls() {
        let room = [0u8; 4 * ROOM];
        optimization_barrier(&room);
    }

    /// Writes zeros over all the memory of the process, except the part of the
    /// stack in use here: what is above, from `caller` on, is needed no more.
    ///
    /// Nothing that needs the rest of the memory may be called from here: only
    /// the kernel, directly.
    #[inline(never)]
    fn wipe_and_exit(caller: usize, status: i32) -> ! {
        let mut text = [0u8; PAGE];
        let mut line = [0u8; 128];
        let mut length = 0;
        let in_use = (text.as_ptr() as usize - ROOM)..caller;
        let maps = open(c"/proc/self/maps").unwrap_or(-1);
        loop {
            // SAFETY: the kernel writes at most the length of the buffer.
            let read =
                unsafe { libc::syscall(libc::SYS_read, maps, text.as_mut_ptr(), text.len()) };
            let read = usize::try_from(read).unwrap_or(0);
            if read == 0 {
                break;
            }
            for byte in text.iter().take(read) {
                if *byte != b'\n' {
                    // The end of a long line does not matter.
                    if let Some(place) = line.get_mut(length) {
                        *place = *byte;
                        length += 1;
                    }
                    continue;
                }
                if let Some(memory) = line.get(..length).and_then(own_memory) {
                    wipe(memory.start..memory.end.min(in_use.start));
                    wipe(memory.start.max(in_use.end)..memory.end);
                }
                length = 0;
            }
        }
        // SAFETY: ends the process, whatever its state.
        unsafe { libc::_exit(status) }
    }

    /// The memory that a line of `/proc/self/maps` is about, if the process can
    /// write it, and neither shares it nor takes it from a file.
    pub(super) fn own_memory(line: &[u8]) -> Option<Range<usize>> {
        let mut fields = line
            .split(|byte| *byte == b' ')
            .filter(|field| !field.is_empty());
        let (start, end) = std::str::from_utf8(fields.next()?).ok()?.split_once('-')?;
        let rights = fields.next()?;
        // After offset, device and inode.
        let name = fields.nth(3).unwrap_or_default();
        let address = |digits| usize::from_str_radix(digits, 16).ok();
        (rights == b"rw-p" && !name.starts_with(b"/")).then_some(address(start)?..address(end)?)
    }

    /// Pages without anything are only looked at: most of them do not exist
    /// yet, and the system would have to find room for them.
    fn wipe(memory: Range<usize>) {
        if memory.is_empty() {
            return;
        }
        let start = std::ptr::with_exposed_provenance_mut::<u8>(memory.start);
        // SAFETY: the caller took these addresses from the list of what the
        // process can write, and left out its own stack. Whoever had something
        // there has been stopped.
        let memory = unsafe { std::slice::from_raw_parts_mut(start, memory.len()) };
        for page in memory.chunks_mut(PAGE) {
            if ZEROS.get(..page.len()) != Some(&*page) {
                page.fill(0);
                optimization_barrier(page);
            }
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
#[path = "vanish_tests.rs"]
pub(crate) mod tests;
