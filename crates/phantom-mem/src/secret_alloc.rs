//! Secure memory allocation with a three-tier fallback.
//!
//! The allocator attempts, in order:
//!
//! 1. [`MemorySecurityTier::SecretMemfd`] — Linux >= 5.14 `memfd_secret(2)`,
//!    pages removed from the kernel direct map (on by default since 6.5).
//! 2. [`MemorySecurityTier::MlockedGuarded`] — anonymous pages locked with
//!    `mlock` / `VirtualLock`.
//! 3. [`MemorySecurityTier::GuardedHeap`] — the same without a hard lock.
//!
//! The first two count against `RLIMIT_MEMLOCK`, which is often 8 MiB: what
//! goes over it ends up in the next one, down to the third.
//!
//! Every mapping is surrounded by `PROT_NONE` guard pages, excluded from core
//! dumps with `MADV_DONTDUMP`, and deterministically zeroed with volatile
//! writes and a `SeqCst` compiler fence before the pages are released.

use std::ops::{Deref, DerefMut};
use std::ptr::NonNull;
use std::slice;
use std::sync::atomic::{compiler_fence, Ordering};

use rand::rngs::SysRng;
use rand::TryRng;
use zeroize::Zeroize;

/// Protection level actually granted to a secret allocation.
///
/// Variants are ordered strongest to weakest, and `PartialOrd`/`Ord` are
/// deliberately **not** derived: the derived order would make the weakest tier
/// compare as "greater", so a natural-looking `tier >= MlockedGuarded` check
/// would accept the swappable fallback. Use [`Self::at_least`] instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MemorySecurityTier {
    /// `memfd_secret`: pages removed from the kernel direct map.
    SecretMemfd,
    /// Guarded anonymous mapping, `mlock`ed and excluded from core dumps.
    MlockedGuarded,
    /// Guarded anonymous mapping, excluded from core dumps, not locked.
    GuardedHeap,
}

impl MemorySecurityTier {
    /// `true` when this tier is at least as strong as `minimum`.
    ///
    /// ```
    /// use phantom_mem::MemorySecurityTier;
    /// assert!(MemorySecurityTier::SecretMemfd.at_least(MemorySecurityTier::MlockedGuarded));
    /// assert!(!MemorySecurityTier::GuardedHeap.at_least(MemorySecurityTier::MlockedGuarded));
    /// ```
    #[must_use]
    pub const fn at_least(self, minimum: Self) -> bool {
        self.as_u8() <= minimum.as_u8()
    }

    /// Short machine-friendly identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SecretMemfd => "secret_memfd",
            Self::MlockedGuarded => "mlocked_guarded",
            Self::GuardedHeap => "guarded_heap",
        }
    }

    const fn as_u8(self) -> u8 {
        match self {
            Self::SecretMemfd => 0,
            Self::MlockedGuarded => 1,
            Self::GuardedHeap => 2,
        }
    }
}

/// Fallback page size used when the OS page size cannot be queried.
pub const PAGE_SIZE_FALLBACK: usize = 4096;

/// Hard ceiling for a single secret allocation (256 MiB).
pub const DEFAULT_MAX_SECRET_BYTES: usize = 256 * 1024 * 1024;

/// Number of `PROT_NONE` guard pages placed before and after a secret mapping.
pub const GUARD_PAGES_PER_SIDE: usize = 1;

/// Secret allocation failures. All variants are fail-closed.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SecretAllocError {
    #[error("{requested} byte sono troppi (massimo {limit})")]
    TooLarge { requested: usize, limit: usize },
    #[error("dimensione non valida")]
    LengthOverflow,
    #[error("memoria non concessa dal sistema ({0})")]
    AllocationFailed(&'static str),
}

/// A fixed-length, zeroizing, guarded secret buffer.
///
/// The buffer is not `Clone`: accidental duplication of secrets is a
/// deliberate compile-time error. Access is through `Deref<Target = [u8]>`.
pub struct SecretVec {
    storage: Storage,
    len: usize,
}

// SAFETY: `SecretVec` owns its mapping exclusively. `&SecretVec` only exposes
// immutable bytes and mutation requires `&mut SecretVec`, so moving or sharing
// the owner across threads cannot create aliased mutable access.
unsafe impl Send for SecretVec {}
// SAFETY: see the `Send` impl above.
unsafe impl Sync for SecretVec {}

impl SecretVec {
    /// Allocates `len` zero-initialised secret bytes.
    pub fn new(len: usize) -> Result<Self, SecretAllocError> {
        Self::allocate(len, true)
    }

    /// The same for ciphertext, which leaves to the secrets what the system
    /// grants only up to a limit: memory that stays in RAM and, on Windows,
    /// exclusions from the error reports.
    pub(crate) fn new_ciphertext(len: usize) -> Result<Self, SecretAllocError> {
        Self::allocate(len, false)
    }

    fn allocate(len: usize, secret: bool) -> Result<Self, SecretAllocError> {
        if len > DEFAULT_MAX_SECRET_BYTES {
            return Err(SecretAllocError::TooLarge {
                requested: len,
                limit: DEFAULT_MAX_SECRET_BYTES,
            });
        }
        if len == 0 {
            return Ok(Self {
                storage: Storage::Empty([]),
                len: 0,
            });
        }
        let storage = allocate_storage(len, secret)?;
        Ok(Self { storage, len })
    }

    /// Copies `data` into a fresh secret allocation.
    pub fn from_slice(data: &[u8]) -> Result<Self, SecretAllocError> {
        let mut out = Self::new(data.len())?;
        out.as_mut_slice().copy_from_slice(data);
        Ok(out)
    }

    /// Allocates `len` bytes and fills them straight from the random numbers
    /// of the system: a generator inside the program would remember them.
    pub fn random(len: usize) -> Result<Self, SecretAllocError> {
        let mut out = Self::new(len)?;
        SysRng
            .try_fill_bytes(out.as_mut_slice())
            .map_err(|_| SecretAllocError::AllocationFailed("no random numbers"))?;
        Ok(out)
    }

    /// Number of usable bytes.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` when the buffer has no usable bytes.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Protection tier of the underlying mapping.
    #[must_use]
    pub fn tier(&self) -> MemorySecurityTier {
        self.storage.tier()
    }

    /// Immutable byte slice.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        self.storage.as_slice(self.len)
    }

    /// Mutable byte slice.
    #[must_use]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        self.storage.as_mut_slice(self.len)
    }
}

impl Deref for SecretVec {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

impl DerefMut for SecretVec {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.as_mut_slice()
    }
}

impl Zeroize for SecretVec {
    fn zeroize(&mut self) {
        self.storage.zeroize();
    }
}

impl Drop for SecretVec {
    fn drop(&mut self) {
        // The mapped storage zeroes again in its own `Drop`; this also covers
        // the heap fallback used on platforms without mmap/VirtualAlloc.
        self.storage.zeroize();
    }
}

impl std::fmt::Debug for SecretVec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretVec")
            .field("len", &self.len)
            .field("tier", &self.tier())
            .finish_non_exhaustive()
    }
}

enum Storage {
    Empty([u8; 0]),
    #[cfg(any(unix, windows))]
    Mapped(Mapping),
    #[cfg(not(any(unix, windows)))]
    Heap(Vec<u8>),
}

impl Storage {
    fn as_slice(&self, len: usize) -> &[u8] {
        match self {
            Self::Empty(empty) => &empty[..],
            #[cfg(any(unix, windows))]
            // SAFETY: `data` points to a live mapping of at least `data_span`
            // bytes and `len <= data_span` by construction.
            Self::Mapped(mapping) => unsafe { slice::from_raw_parts(mapping.data.as_ptr(), len) },
            #[cfg(not(any(unix, windows)))]
            Self::Heap(bytes) => &bytes[..len],
        }
    }

    fn as_mut_slice(&mut self, len: usize) -> &mut [u8] {
        match self {
            Self::Empty(empty) => &mut empty[..],
            #[cfg(any(unix, windows))]
            // SAFETY: exclusive access is guaranteed by `&mut self`; the
            // mapping is live and at least `data_span` bytes long.
            Self::Mapped(mapping) => unsafe {
                slice::from_raw_parts_mut(mapping.data.as_ptr(), len)
            },
            #[cfg(not(any(unix, windows)))]
            Self::Heap(bytes) => &mut bytes[..len],
        }
    }

    fn tier(&self) -> MemorySecurityTier {
        match self {
            Self::Empty(_) => MemorySecurityTier::GuardedHeap,
            #[cfg(any(unix, windows))]
            Self::Mapped(mapping) => mapping.tier,
            #[cfg(not(any(unix, windows)))]
            Self::Heap(_) => MemorySecurityTier::GuardedHeap,
        }
    }

    fn zeroize(&mut self) {
        match self {
            Self::Empty(_) => {}
            #[cfg(any(unix, windows))]
            Self::Mapped(mapping) => mapping.zeroize(),
            #[cfg(not(any(unix, windows)))]
            Self::Heap(bytes) => bytes.zeroize(),
        }
    }
}

#[cfg(any(unix, windows))]
struct Mapping {
    base: NonNull<u8>,
    data: NonNull<u8>,
    #[cfg(unix)]
    mapped_len: usize,
    data_span: usize,
    tier: MemorySecurityTier,
    locked: bool,
    #[cfg(windows)]
    wer_excluded: bool,
}

#[cfg(any(unix, windows))]
impl Mapping {
    fn zeroize(&mut self) {
        if self.data_span > 0 {
            // SAFETY: `data` is a live mapping of `data_span` bytes.
            let bytes = unsafe { slice::from_raw_parts_mut(self.data.as_ptr(), self.data_span) };
            bytes.zeroize();
        }
        compiler_fence(Ordering::SeqCst);
    }
}

#[cfg(unix)]
impl Drop for Mapping {
    fn drop(&mut self) {
        self.zeroize();
        // SAFETY: the mapping is still live and was created with mmap/mlock.
        unsafe {
            if self.locked {
                libc::munlock(self.data.as_ptr().cast(), self.data_span);
            }
            libc::munmap(self.base.as_ptr().cast(), self.mapped_len);
        }
    }
}

#[cfg(windows)]
impl Drop for Mapping {
    fn drop(&mut self) {
        use windows_sys::Win32::System::ErrorReporting::WerUnregisterExcludedMemoryBlock;
        use windows_sys::Win32::System::Memory::{VirtualFree, VirtualUnlock, MEM_RELEASE};

        self.zeroize();
        // SAFETY: the mapping is still live and was created with VirtualAlloc.
        unsafe {
            if self.wer_excluded {
                WerUnregisterExcludedMemoryBlock(self.data.as_ptr().cast());
            }
            if self.locked {
                VirtualUnlock(self.data.as_ptr().cast(), self.data_span);
            }
            VirtualFree(self.base.as_ptr().cast(), 0, MEM_RELEASE);
        }
    }
}

fn allocate_storage(len: usize, secret: bool) -> Result<Storage, SecretAllocError> {
    #[cfg(any(unix, windows))]
    {
        let best = if secret { allocate_tier1(len) } else { None };
        match best {
            Some(mapping) => Ok(Storage::Mapped(mapping)),
            None => Ok(Storage::Mapped(allocate_guarded(len, secret)?)),
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = secret;
        Ok(Storage::Heap(vec![0u8; len]))
    }
}

#[cfg(target_os = "linux")]
fn allocate_tier1(len: usize) -> Option<Mapping> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    let (_, _, total) = guard_layout(len, page_size()).ok()?;
    // The kernel takes the flag of `open`, not the one of `fcntl` that the
    // manual page names: with that one it always answers `EINVAL`.
    // SAFETY: a number is the only argument.
    let fd = unsafe { libc::syscall(libc::SYS_memfd_secret, libc::O_CLOEXEC) };
    if fd < 0 {
        return None;
    }
    // SAFETY: a new descriptor, that nobody else owns.
    let file = unsafe { OwnedFd::from_raw_fd(fd as libc::c_int) };
    // SAFETY: `file` is open.
    if unsafe { libc::ftruncate(file.as_raw_fd(), total as libc::off_t) } != 0 {
        return None;
    }
    // The mapping stays valid after the descriptor is closed.
    let mut mapping = map_between_guards(len, Some(&file)).ok()?;
    if !has_every_page(&mapping) {
        // There is nothing to wipe, and to write there would end the program.
        mapping.data_span = 0;
        return None;
    }
    mapping.tier = MemorySecurityTier::SecretMemfd;
    Some(mapping)
}

/// Asks for every page now, and says whether the system gives them all.
///
/// Over the limit of locked memory, Linux used to refuse the mapping. Since
/// 2026 (CVE-2026-93243) it counts a page when something is first written
/// there, together with those of the other programs of the same user, and over
/// the limit it kills the program (`SIGBUS`). Only when it is the kernel itself
/// that writes, the answer is an error.
#[cfg(target_os = "linux")]
fn has_every_page(mapping: &Mapping) -> bool {
    (0..mapping.data_span).step_by(page_size()).all(|offset| {
        // SAFETY: inside the data pages.
        let first = unsafe { mapping.data.add(offset) }.as_ptr();
        // Not the function of the C library, which can do without the kernel.
        // SAFETY: the kernel writes one byte, where the program may write too.
        let written = unsafe { libc::syscall(libc::SYS_getrandom, first, 1_usize, 0) };
        if written == 1 {
            // SAFETY: the page is there. New memory is all zeros.
            unsafe { first.write(0) };
        }
        written == 1
    })
}

#[cfg(not(target_os = "linux"))]
#[cfg(any(unix, windows))]
fn allocate_tier1(_len: usize) -> Option<Mapping> {
    None
}

#[cfg(any(unix, windows))]
fn guard_layout(len: usize, page: usize) -> Result<(usize, usize, usize), SecretAllocError> {
    let data_span = round_up(len, page).ok_or(SecretAllocError::LengthOverflow)?;
    let guard = page
        .checked_mul(GUARD_PAGES_PER_SIDE)
        .ok_or(SecretAllocError::LengthOverflow)?;
    let total = data_span
        .checked_add(
            guard
                .checked_mul(2)
                .ok_or(SecretAllocError::LengthOverflow)?,
        )
        .ok_or(SecretAllocError::LengthOverflow)?;
    Ok((data_span, guard, total))
}

/// A mapping of `file`, which it must fill, or of ordinary memory, with a page
/// on each side that can be neither read nor written.
#[cfg(unix)]
fn map_between_guards(
    len: usize,
    file: Option<&std::os::fd::OwnedFd>,
) -> Result<Mapping, SecretAllocError> {
    use std::os::fd::AsRawFd;

    let (data_span, guard, total) = guard_layout(len, page_size())?;
    let (flags, fd) = match file {
        Some(file) => (libc::MAP_SHARED, file.as_raw_fd()),
        None => (libc::MAP_PRIVATE | libc::MAP_ANONYMOUS, -1),
    };
    // SAFETY: a new mapping, away from all the others.
    let base = unsafe { libc::mmap(std::ptr::null_mut(), total, libc::PROT_NONE, flags, fd, 0) };
    if base == libc::MAP_FAILED {
        return Err(SecretAllocError::AllocationFailed("mmap"));
    }
    let base = NonNull::new(base.cast::<u8>())
        .ok_or(SecretAllocError::AllocationFailed("mmap returned null"))?;
    // From here on, whoever drops it gives the memory back.
    let mut mapping = Mapping {
        base,
        // SAFETY: the guard is shorter than the mapping.
        data: unsafe { base.add(guard) },
        mapped_len: total,
        data_span: 0,
        tier: MemorySecurityTier::GuardedHeap,
        locked: false,
    };
    // SAFETY: the data pages lie inside the mapping.
    let writable = unsafe {
        libc::mprotect(
            mapping.data.as_ptr().cast(),
            data_span,
            libc::PROT_READ | libc::PROT_WRITE,
        )
    };
    if writable != 0 {
        return Err(SecretAllocError::AllocationFailed("mprotect data pages"));
    }
    mapping.data_span = data_span;

    #[cfg(target_os = "linux")]
    // SAFETY: a live mapping of `total` bytes.
    unsafe {
        libc::madvise(base.as_ptr().cast(), total, libc::MADV_DONTDUMP);
    }
    Ok(mapping)
}

#[cfg(unix)]
fn allocate_guarded(len: usize, secret: bool) -> Result<Mapping, SecretAllocError> {
    let mut mapping = map_between_guards(len, None)?;
    // SAFETY: the data pages are mapped and writable.
    mapping.locked =
        secret && unsafe { libc::mlock(mapping.data.as_ptr().cast(), mapping.data_span) } == 0;
    if mapping.locked {
        mapping.tier = MemorySecurityTier::MlockedGuarded;
    }
    Ok(mapping)
}

#[cfg(windows)]
fn allocate_guarded(len: usize, secret: bool) -> Result<Mapping, SecretAllocError> {
    use windows_sys::Win32::System::Memory::{
        VirtualAlloc, VirtualFree, VirtualLock, VirtualProtect, VirtualUnlock, MEM_COMMIT,
        MEM_RELEASE, MEM_RESERVE, PAGE_NOACCESS, PAGE_READWRITE,
    };

    let (data_span, guard, total) = guard_layout(len, PAGE_SIZE_FALLBACK)?;

    // SAFETY: standard VirtualAlloc; the result is checked for null.
    let base_ptr = unsafe {
        VirtualAlloc(
            std::ptr::null(),
            total,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_NOACCESS,
        )
    };
    if base_ptr.is_null() {
        return Err(SecretAllocError::AllocationFailed("VirtualAlloc"));
    }
    let base = NonNull::new(base_ptr.cast::<u8>()).ok_or(SecretAllocError::AllocationFailed(
        "VirtualAlloc returned null",
    ))?;
    // SAFETY: `guard < total` by construction.
    let data_ptr = unsafe { base_ptr.cast::<u8>().add(guard) };
    let mut old_protect = 0u32;
    // SAFETY: the data range lies inside the reservation.
    let protected =
        unsafe { VirtualProtect(data_ptr.cast(), data_span, PAGE_READWRITE, &mut old_protect) };
    if protected == 0 {
        // SAFETY: `base_ptr` was allocated above.
        unsafe {
            VirtualFree(base_ptr, 0, MEM_RELEASE);
        }
        return Err(SecretAllocError::AllocationFailed("VirtualProtect"));
    }
    // SAFETY: the data range is committed and writable.
    let locked = secret && unsafe { VirtualLock(data_ptr.cast(), data_span) } != 0;
    let tier = if locked {
        MemorySecurityTier::MlockedGuarded
    } else {
        MemorySecurityTier::GuardedHeap
    };
    let data = NonNull::new(data_ptr).ok_or(SecretAllocError::AllocationFailed(
        "VirtualAlloc guard offset",
    ))?;
    if secret {
        let wer_size = u32::try_from(data_span)
            .map_err(|_| SecretAllocError::AllocationFailed("WER memory block size"))?;
        // Register before any secret is copied into the allocation. Failure is
        // fatal rather than allowing the mapping into an otherwise collectable WER report.
        let wer_status = unsafe {
            windows_sys::Win32::System::ErrorReporting::WerRegisterExcludedMemoryBlock(
                data_ptr.cast(),
                wer_size,
            )
        };
        if wer_status < 0 {
            // SAFETY: `base_ptr` was allocated above and has not been registered.
            unsafe {
                if locked {
                    VirtualUnlock(data_ptr.cast(), data_span);
                }
                VirtualFree(base_ptr, 0, MEM_RELEASE);
            }
            return Err(SecretAllocError::AllocationFailed(
                "WerRegisterExcludedMemoryBlock",
            ));
        }
    }

    Ok(Mapping {
        base,
        data,
        data_span,
        tier,
        locked,
        wer_excluded: secret,
    })
}

#[cfg(unix)]
fn page_size() -> usize {
    // SAFETY: `sysconf` has no pointer arguments and is thread-safe.
    let value = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if value <= 0 {
        PAGE_SIZE_FALLBACK
    } else {
        value as usize
    }
}

fn round_up(len: usize, page: usize) -> Option<usize> {
    let pages = len.checked_add(page.checked_sub(1)?)? / page;
    pages.checked_mul(page)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_vec_various_sizes_and_zeroize() {
        for len in [1usize, 4096, 1024 * 1024] {
            let mut secret = SecretVec::new(len).expect("allocation must succeed");
            assert_eq!(secret.len(), len);
            assert!(!secret.is_empty());
            assert!(secret.iter().all(|&byte| byte == 0));

            for (index, byte) in secret.as_mut_slice().iter_mut().enumerate() {
                *byte = (index as u8).wrapping_mul(31).wrapping_add(7);
            }
            let snapshot = secret.as_slice().to_vec();
            assert_eq!(secret.as_slice(), snapshot.as_slice());

            secret.zeroize();
            assert!(secret.iter().all(|&byte| byte == 0));
        }
    }

    /// Runs the test `name` alone in a process of its own, with `variable` set
    /// to `value`.
    #[cfg(unix)]
    fn alone(name: &str, variable: &str, value: &str) -> std::process::ExitStatus {
        let module = module_path!();
        let module = module.strip_prefix("phantom_mem::").unwrap_or(module);
        std::process::Command::new(std::env::current_exe().expect("test program"))
            .args(["--exact", "--test-threads=1", "--nocapture"])
            .arg(format!("{module}::{name}"))
            .env(variable, value)
            // Let a sanitizer die like any other program.
            .env("ASAN_OPTIONS", "handle_segv=0:detect_leaks=0")
            .stdout(std::process::Stdio::null())
            .status()
            .expect("child")
    }

    /// A request that the system refuses goes unnoticed, and leaves a weaker
    /// memory in its place.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_strongest_memory_is_used_where_there_is_one() {
        const CHILD: &str = "PHANTOM_STRONGEST_CHILD";
        if std::env::var_os(CHILD).is_none() {
            // The other tests may be using all the memory that can be locked.
            let status = alone(
                "the_strongest_memory_is_used_where_there_is_one",
                CHILD,
                "1",
            );
            assert!(status.success(), "{status}");
            return;
        }
        // SAFETY: a number is the only argument.
        let fd = unsafe { libc::syscall(libc::SYS_memfd_secret, 0) };
        let expected = if fd < 0 {
            MemorySecurityTier::MlockedGuarded
        } else {
            // SAFETY: a new descriptor, that nobody else owns.
            unsafe { libc::close(fd as libc::c_int) };
            MemorySecurityTier::SecretMemfd
        };
        for len in [1, 4096, 1 << 20] {
            assert_eq!(SecretVec::new(len).expect("allocation").tier(), expected);
        }
    }

    #[test]
    fn secret_vec_rejects_oversized_allocation() {
        let err = SecretVec::new(DEFAULT_MAX_SECRET_BYTES + 1).unwrap_err();
        assert!(matches!(err, SecretAllocError::TooLarge { .. }));
        assert!(SecretVec::new(0).unwrap().is_empty());
    }

    #[cfg(windows)]
    #[test]
    fn ciphertext_allocations_do_not_exhaust_wer_exclusions() {
        let ciphertext: Vec<_> = (0..513)
            .map(|_| SecretVec::new_ciphertext(1))
            .collect::<Result<_, _>>()
            .expect("ciphertext must not consume WER registry slots");
        let plaintext = SecretVec::new(1).expect("plaintext WER exclusion must remain available");

        assert_eq!(ciphertext.len(), 513);
        assert_eq!(plaintext.len(), 1);
    }

    #[test]
    fn secret_vec_from_slice_roundtrip() {
        let source = b"phantomroom-secret-roundtrip";
        let secret = SecretVec::from_slice(source).expect("allocation");
        assert_eq!(secret.as_slice(), source);
    }

    /// Puts this process, which has to be of the test alone, under a limit of
    /// locked memory.
    #[cfg(target_os = "linux")]
    fn limit_locked_memory(bytes: usize) {
        // It does not always bind the administrator.
        // SAFETY: scalar arguments only.
        let rc = unsafe {
            match libc::geteuid() {
                0 => libc::setresuid(65_534, 65_534, 65_534),
                _ => 0,
            }
        };
        assert_eq!(rc, 0, "setresuid: {}", std::io::Error::last_os_error());

        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `limit` points to a valid rlimit structure.
        let rc = unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &raw mut limit) };
        assert_eq!(rc, 0, "getrlimit: {}", std::io::Error::last_os_error());
        limit.rlim_cur = limit.rlim_max.min(bytes as libc::rlim_t);
        // SAFETY: `limit` points to a valid rlimit structure.
        let rc = unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &raw const limit) };
        assert_eq!(rc, 0, "setrlimit: {}", std::io::Error::last_os_error());
    }

    /// Memory that the system grants only in part is weaker, and works: it does
    /// not end the program.
    #[cfg(target_os = "linux")]
    #[test]
    fn what_goes_over_the_limit_is_weaker_and_works() {
        const CHILD: &str = "PHANTOM_LIMIT_CHILD";
        const LIMIT: usize = 64 * 1024;
        if std::env::var_os(CHILD).is_none() {
            let status = alone("what_goes_over_the_limit_is_weaker_and_works", CHILD, "1");
            assert!(status.success(), "{status}");
            return;
        }
        limit_locked_memory(LIMIT);
        // An area that is larger, then many that are when put together.
        for (areas, len) in [(1, 4 * LIMIT), (4 * LIMIT / 4096, 4096)] {
            let mut secrets: Vec<_> = (0..areas)
                .map(|_| SecretVec::new(len).expect("allocation must still succeed"))
                .collect();
            for secret in &mut secrets {
                assert!(secret.iter().all(|byte| *byte == 0));
                secret.fill(7);
            }
            assert!(secrets
                .iter()
                .flat_map(|secret| secret.iter())
                .all(|byte| *byte == 7));
            // Any of them, not only the first ones: other programs of the same
            // user may give back meanwhile what they had.
            let strongest = secrets
                .iter()
                .filter(|secret| secret.tier() == MemorySecurityTier::SecretMemfd);
            assert!(strongest.count() * len <= LIMIT);
        }
    }

    /// The same where the limit is looked at earlier: here a page is missing
    /// because the file is too short for it.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_page_that_is_not_there_is_an_error_and_not_a_signal() {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

        // SAFETY: the name ends with a zero.
        let fd = unsafe { libc::memfd_create(c"short".as_ptr(), libc::MFD_CLOEXEC) };
        assert!(fd >= 0, "{}", std::io::Error::last_os_error());
        // SAFETY: a new descriptor, that nobody else owns.
        let file = unsafe { OwnedFd::from_raw_fd(fd) };
        let page = page_size();
        for (pages, all_there) in [(5, true), (4, true), (3, false), (1, false)] {
            // SAFETY: `file` is open.
            let rc = unsafe { libc::ftruncate(file.as_raw_fd(), (pages * page) as libc::off_t) };
            assert_eq!(rc, 0, "{}", std::io::Error::last_os_error());
            // A guard, three pages of data and the other guard.
            let mut mapping = map_between_guards(3 * page, Some(&file)).expect("mapping");
            assert_eq!(has_every_page(&mapping), all_there, "{pages} pages");
            if !all_there {
                mapping.data_span = 0;
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn secret_vec_falls_back_to_guarded_heap_when_mlock_denied() {
        if std::env::var_os("PHANTOM_MLOCK_CHILD").is_some() {
            limit_locked_memory(0);

            // What was refused leaves nothing behind.
            let mappings = || {
                let maps = std::fs::read_to_string("/proc/self/maps").expect("maps");
                maps.lines().count()
            };
            let before = mappings();
            for _ in 0..100 {
                let secret = SecretVec::new(4096).expect("allocation must still succeed");
                assert_eq!(secret.tier(), MemorySecurityTier::GuardedHeap);
            }
            let after = mappings();
            assert!(after < before + 20, "{before} mappings, then {after}");
            return;
        }

        let status = alone(
            "secret_vec_falls_back_to_guarded_heap_when_mlock_denied",
            "PHANTOM_MLOCK_CHILD",
            "1",
        );
        assert!(status.success(), "mlock child failed: {status}");
    }

    /// `smaps` entry of the mapping that contains `address`.
    #[cfg(target_os = "linux")]
    fn smaps_flags(address: usize) -> String {
        let smaps = std::fs::read_to_string("/proc/self/smaps").expect("smaps");
        let mut inside = false;
        for line in smaps.lines() {
            let range = line.split(' ').next().and_then(|range| {
                let (start, end) = range.split_once('-')?;
                let parse = |text| usize::from_str_radix(text, 16).ok();
                Some(parse(start)?..parse(end)?)
            });
            if let Some(range) = range {
                inside = range.contains(&address);
            } else if let (true, Some(flags)) = (inside, line.strip_prefix("VmFlags:")) {
                return flags.to_owned();
            }
        }
        panic!("address {address:#x} is not mapped");
    }

    /// Guarded allocation, whatever the machine offers.
    #[cfg(target_os = "linux")]
    fn guarded(len: usize) -> SecretVec {
        SecretVec {
            storage: Storage::Mapped(allocate_guarded(len, true).expect("allocation")),
            len,
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn secrets_are_left_out_of_core_dumps() {
        for secret in [SecretVec::new(5000).expect("allocation"), guarded(5000)] {
            let start = secret.as_ptr() as usize;
            for address in [start, start + 4999] {
                let flags = smaps_flags(address);
                assert!(
                    flags.split_whitespace().any(|flag| flag == "dd"),
                    "{}: {flags}",
                    secret.tier().as_str()
                );
            }
        }
    }

    /// Reading just outside a guarded allocation kills the process instead of
    /// giving whatever is there: tried for real, in a child process.
    #[cfg(target_os = "linux")]
    #[test]
    fn guard_pages_stop_reads_outside_the_secret() {
        use std::os::unix::process::ExitStatusExt;

        const CHILD: &str = "PHANTOM_GUARD_CHILD";
        let page = page_size();
        if let Ok(place) = std::env::var(CHILD) {
            let (kind, side) = place.split_once(' ').expect("kind and side");
            let secret = match kind {
                "best" => SecretVec::new(page).expect("allocation"),
                _ => guarded(page),
            };
            let start = secret.as_ptr();
            let address = match side {
                "before" => start.wrapping_sub(1),
                "after" => start.wrapping_add(page),
                _ => start.wrapping_add(page - 1),
            };
            // SAFETY: none for "before" and "after": the kernel must stop them.
            let byte = unsafe { std::ptr::read_volatile(address) };
            assert_eq!(byte, 0);
            return;
        }
        for (side, signal) in [
            ("best inside", None),
            ("best before", Some(libc::SIGSEGV)),
            ("best after", Some(libc::SIGSEGV)),
            ("other inside", None),
            ("other before", Some(libc::SIGSEGV)),
            ("other after", Some(libc::SIGSEGV)),
        ] {
            let status = alone("guard_pages_stop_reads_outside_the_secret", CHILD, side);
            assert_eq!(status.signal(), signal, "{side}: {status}");
            assert_eq!(status.success(), signal.is_none(), "{side}: {status}");
        }
    }
}
