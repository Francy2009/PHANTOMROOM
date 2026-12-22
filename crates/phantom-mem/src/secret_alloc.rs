//! Secure memory allocation with a three-tier fallback.
//!
//! The allocator attempts, in order:
//!
//! 1. [`MemorySecurityTier::SecretMemfd`] — Linux >= 5.14 `memfd_secret(2)`,
//!    pages removed from the kernel direct map.
//! 2. [`MemorySecurityTier::MlockedGuarded`] — anonymous pages surrounded by
//!    `PROT_NONE` guard pages, locked with `mlock` / `VirtualLock`, excluded
//!    from core dumps with `MADV_DONTDUMP`.
//! 3. [`MemorySecurityTier::GuardedHeap`] — guard pages + `MADV_DONTDUMP`
//!    without a hard lock, used when `RLIMIT_MEMLOCK` denies non-root users.
//!
//! Every mapping is deterministically zeroed with volatile writes and a
//! `SeqCst` compiler fence before the pages are released.

use std::ops::{Deref, DerefMut};
use std::ptr::NonNull;
use std::slice;
use std::sync::atomic::{compiler_fence, AtomicU8, Ordering};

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

    const fn from_u8(value: u8) -> Self {
        match value {
            0 => Self::SecretMemfd,
            1 => Self::MlockedGuarded,
            _ => Self::GuardedHeap,
        }
    }
}

/// Fallback page size used when the OS page size cannot be queried.
pub const PAGE_SIZE_FALLBACK: usize = 4096;

/// Hard ceiling for a single secret allocation (256 MiB).
pub const DEFAULT_MAX_SECRET_BYTES: usize = 256 * 1024 * 1024;

/// Number of `PROT_NONE` guard pages placed before and after a secret mapping.
pub const GUARD_PAGES_PER_SIDE: usize = 1;

/// Tier of the most recent successful allocation.
static ACTIVE_TIER: AtomicU8 = AtomicU8::new(MemorySecurityTier::GuardedHeap.as_u8());

/// Test-only switch used to exercise the Tier 3 fallback on kernels where
/// `memfd_secret` is available (and would otherwise bypass `mlock`).
#[cfg(all(test, target_os = "linux"))]
static DISABLE_TIER1: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Returns the tier used by the most recent successful [`SecretVec`]
/// allocation. The boot screen displays this value verbatim.
#[must_use]
pub fn active_memory_tier() -> MemorySecurityTier {
    MemorySecurityTier::from_u8(ACTIVE_TIER.load(Ordering::Relaxed))
}

/// Raises the soft `RLIMIT_MEMLOCK` to the hard limit, best effort.
///
/// Containers and some distributions ship with an 8 MiB soft limit, which is
/// smaller than the vault quota and would silently downgrade every secret to
/// the unlocked tier. Raising the soft limit never exceeds the hard limit, so
/// this cannot weaken the system policy.
pub fn raise_memlock_limit() {
    #[cfg(unix)]
    {
        let mut limit = std::mem::MaybeUninit::<libc::rlimit>::uninit();
        // SAFETY: `getrlimit` only writes into the provided struct.
        if unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, limit.as_mut_ptr()) } != 0 {
            return;
        }
        // SAFETY: `getrlimit` succeeded, so the struct is initialised.
        let mut limit = unsafe { limit.assume_init() };
        if limit.rlim_cur == limit.rlim_max {
            return;
        }
        limit.rlim_cur = limit.rlim_max;
        // SAFETY: `setrlimit` reads the struct and clamps the soft limit to the
        // hard limit; failure is harmless and leaves the current limit in place.
        let _ = unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &limit) };
    }
}

/// Probes the tier a secret of `bytes` would actually get.
///
/// `active_memory_tier` only reports the most recent allocation, so a check at
/// startup must allocate something representative: a tier that looks fine for
/// a 4 KiB probe can still degrade for the 64 MiB vault when
/// `RLIMIT_MEMLOCK` is small.
#[must_use]
pub fn probe_memory_tier(bytes: usize) -> MemorySecurityTier {
    match SecretVec::new(bytes) {
        Ok(secret) => secret.tier(),
        Err(_) => MemorySecurityTier::GuardedHeap,
    }
}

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
        Self::new_with_wer_policy(len, true)
    }

    /// Allocates guarded storage for ciphertext without consuming a WER exclusion.
    pub(crate) fn new_ciphertext(len: usize) -> Result<Self, SecretAllocError> {
        Self::new_with_wer_policy(len, false)
    }

    fn new_with_wer_policy(len: usize, exclude_from_wer: bool) -> Result<Self, SecretAllocError> {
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
        let storage = allocate_storage(len, exclude_from_wer)?;
        ACTIVE_TIER.store(storage.tier().as_u8(), Ordering::Relaxed);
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

fn allocate_storage(len: usize, exclude_from_wer: bool) -> Result<Storage, SecretAllocError> {
    #[cfg(any(unix, windows))]
    {
        if let Some(mapping) = allocate_tier1(len) {
            return Ok(Storage::Mapped(mapping));
        }
        Ok(Storage::Mapped(allocate_guarded(len, exclude_from_wer)?))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = exclude_from_wer;
        Ok(Storage::Heap(vec![0u8; len]))
    }
}

#[cfg(target_os = "linux")]
fn allocate_tier1(len: usize) -> Option<Mapping> {
    #[cfg(test)]
    if DISABLE_TIER1.load(Ordering::Relaxed) {
        return None;
    }

    let page = page_size();
    let data_span = round_up(len, page)?;
    // SAFETY: `memfd_secret` is a plain syscall with a single flags argument.
    let fd = unsafe { libc::syscall(libc::SYS_memfd_secret, libc::FD_CLOEXEC) };
    if fd < 0 {
        return None;
    }
    let fd = fd as libc::c_int;
    // SAFETY: `fd` is a freshly created memfd_secret descriptor.
    let truncated = unsafe { libc::ftruncate(fd, data_span as libc::off_t) };
    if truncated != 0 {
        // SAFETY: `fd` is owned by this function.
        unsafe {
            libc::close(fd);
        }
        return None;
    }
    // SAFETY: the descriptor is valid; MAP_SHARED is required by secretmem.
    let ptr = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            data_span,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            fd,
            0,
        )
    };
    // The mapping stays valid after closing the descriptor.
    // SAFETY: `fd` is owned by this function.
    unsafe {
        libc::close(fd);
    }
    if ptr == libc::MAP_FAILED {
        return None;
    }
    let base = NonNull::new(ptr.cast::<u8>())?;
    // SAFETY: `ptr` is a live mapping of `data_span` bytes.
    unsafe {
        libc::madvise(ptr, data_span, libc::MADV_DONTDUMP);
    }
    Some(Mapping {
        base,
        data: base,
        mapped_len: data_span,
        data_span,
        tier: MemorySecurityTier::SecretMemfd,
        locked: false,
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

#[cfg(unix)]
fn allocate_guarded(len: usize, _exclude_from_wer: bool) -> Result<Mapping, SecretAllocError> {
    let (data_span, guard, total) = guard_layout(len, page_size())?;

    // SAFETY: standard anonymous mmap; the result is checked against MAP_FAILED.
    let base_ptr = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            total,
            libc::PROT_NONE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if base_ptr == libc::MAP_FAILED {
        return Err(SecretAllocError::AllocationFailed("mmap guard region"));
    }
    let base = NonNull::new(base_ptr.cast::<u8>())
        .ok_or(SecretAllocError::AllocationFailed("mmap returned null"))?;
    // SAFETY: `guard < total` by construction.
    let data_ptr = unsafe { base_ptr.cast::<u8>().add(guard) };
    // SAFETY: the data range lies inside the mapping.
    let protected = unsafe {
        libc::mprotect(
            data_ptr.cast(),
            data_span,
            libc::PROT_READ | libc::PROT_WRITE,
        )
    };
    if protected != 0 {
        // SAFETY: `base_ptr`/`total` describe the mapping created above.
        unsafe {
            libc::munmap(base_ptr, total);
        }
        return Err(SecretAllocError::AllocationFailed("mprotect data pages"));
    }

    #[cfg(target_os = "linux")]
    // SAFETY: `base_ptr`/`total` describe a live mapping.
    unsafe {
        libc::madvise(base_ptr, total, libc::MADV_DONTDUMP);
    }

    // SAFETY: the data range is inside the mapping and writable.
    let locked = unsafe { libc::mlock(data_ptr.cast(), data_span) } == 0;
    let tier = if locked {
        MemorySecurityTier::MlockedGuarded
    } else {
        MemorySecurityTier::GuardedHeap
    };
    let data = NonNull::new(data_ptr).ok_or(SecretAllocError::AllocationFailed(
        "guard offset returned null",
    ))?;

    Ok(Mapping {
        base,
        data,
        mapped_len: total,
        data_span,
        tier,
        locked,
    })
}

#[cfg(windows)]
fn allocate_guarded(len: usize, exclude_from_wer: bool) -> Result<Mapping, SecretAllocError> {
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
    let locked = unsafe { VirtualLock(data_ptr.cast(), data_span) } != 0;
    let tier = if locked {
        MemorySecurityTier::MlockedGuarded
    } else {
        MemorySecurityTier::GuardedHeap
    };
    let data = NonNull::new(data_ptr).ok_or(SecretAllocError::AllocationFailed(
        "VirtualAlloc guard offset",
    ))?;
    if exclude_from_wer {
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
        wer_excluded: exclude_from_wer,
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

            let tier = secret.tier();
            eprintln!("SecretVec({len}) allocated with tier: {}", tier.as_str());
            assert!(matches!(
                tier,
                MemorySecurityTier::SecretMemfd
                    | MemorySecurityTier::MlockedGuarded
                    | MemorySecurityTier::GuardedHeap
            ));
            assert!(matches!(
                active_memory_tier(),
                MemorySecurityTier::SecretMemfd
                    | MemorySecurityTier::MlockedGuarded
                    | MemorySecurityTier::GuardedHeap
            ));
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

    #[cfg(target_os = "linux")]
    #[test]
    fn secret_vec_falls_back_to_guarded_heap_when_mlock_denied() {
        if std::env::var_os("PHANTOM_MLOCK_CHILD").is_some() {
            DISABLE_TIER1.store(true, Ordering::Relaxed);

            // The limit does not bind the administrator.
            // SAFETY: scalar arguments only, in a process of its own.
            let rc = unsafe {
                match libc::geteuid() {
                    0 => libc::setresuid(65_534, 65_534, 65_534),
                    _ => 0,
                }
            };
            assert_eq!(rc, 0, "setresuid: {}", std::io::Error::last_os_error());

            let mut current = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            // SAFETY: `current` points to a valid rlimit structure.
            let rc = unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut current) };
            assert_eq!(rc, 0, "getrlimit: {}", std::io::Error::last_os_error());
            let limit = libc::rlimit {
                rlim_cur: 0,
                rlim_max: current.rlim_max,
            };
            // SAFETY: `limit` points to a valid rlimit structure.
            let rc = unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &limit) };
            assert_eq!(rc, 0, "setrlimit: {}", std::io::Error::last_os_error());

            let secret = SecretVec::new(4096).expect("allocation must still succeed");
            assert_eq!(secret.tier(), MemorySecurityTier::GuardedHeap);
            return;
        }

        let exe = std::env::current_exe().expect("current test binary");
        let module = module_path!();
        let module = module.strip_prefix("phantom_mem::").unwrap_or(module);
        let filter = format!("{module}::secret_vec_falls_back_to_guarded_heap_when_mlock_denied");
        let status = std::process::Command::new(exe)
            .arg("--exact")
            .arg(filter)
            .arg("--nocapture")
            .env("PHANTOM_MLOCK_CHILD", "1")
            .status()
            .expect("spawn mlock child");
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
        if let Some(side) = std::env::var_os(CHILD) {
            let secret = guarded(page);
            let start = secret.as_ptr();
            let address = match side.to_str() {
                Some("before") => start.wrapping_sub(1),
                Some("after") => start.wrapping_add(page),
                _ => start.wrapping_add(page - 1),
            };
            // SAFETY: none for "before" and "after": the kernel must stop them.
            let byte = unsafe { std::ptr::read_volatile(address) };
            assert_eq!(byte, 0);
            return;
        }
        for (side, signal) in [
            ("inside", None),
            ("before", Some(libc::SIGSEGV)),
            ("after", Some(libc::SIGSEGV)),
        ] {
            let module = module_path!();
            let module = module.strip_prefix("phantom_mem::").unwrap_or(module);
            let status = std::process::Command::new(std::env::current_exe().expect("test binary"))
                .args(["--exact", "--test-threads=1"])
                .arg(format!(
                    "{module}::guard_pages_stop_reads_outside_the_secret"
                ))
                .env(CHILD, side)
                // Let a sanitizer die like any other program.
                .env("ASAN_OPTIONS", "handle_segv=0")
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .expect("child");
            assert_eq!(status.signal(), signal, "{side}: {status}");
            assert_eq!(status.success(), signal.is_none(), "{side}: {status}");
        }
    }
}
