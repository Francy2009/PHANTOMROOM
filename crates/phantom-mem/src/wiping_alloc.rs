//! Memory that is wiped as soon as it is freed.

use std::alloc::{GlobalAlloc, Layout, System};
use std::slice;

use zeroize::optimization_barrier;

/// The allocator of the system, but every block is filled with zeros before it
/// goes back.
///
/// It reaches what no `Zeroizing` can: the copies that a `Vec` or a `String`
/// leaves behind when it grows, the buffers of the libraries, what a task kept
/// from one step to the next.
///
/// It does nothing for what is not freed: whoever keeps a secret for long has
/// to wipe it as soon as it is no longer needed. What C code asks for does not
/// pass from here either: SQLite, which keeps the public list of the Tor
/// relays, and AWS-LC, which wipes what it frees by itself.
pub struct WipingAllocator<A = System>(A);

impl WipingAllocator {
    /// To be declared as the `#[global_allocator]`.
    #[must_use]
    #[allow(clippy::new_without_default)]
    pub const fn new() -> Self {
        Self(System)
    }
}

// SAFETY: every request goes as it is to the allocator inside, which keeps the
// promises of this trait. All that is added is a write in a block that its owner
// is giving back.
//
// `realloc` is the one of the trait: a new block, a copy, and `dealloc` for the
// old one. That of the system can leave the old one behind as it was.
unsafe impl<A: GlobalAlloc> GlobalAlloc for WipingAllocator<A> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller made the same promises to us.
        unsafe { self.0.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller made the same promises to us.
        unsafe { self.0.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        // SAFETY: the block was given with this layout, so all of it can be
        // written, and nobody else uses it any more.
        unsafe {
            block.write_bytes(0, layout.size());
            // Nobody reads these zeros: the compiler could leave them out.
            optimization_barrier(slice::from_raw_parts(block, layout.size()));
            self.0.dealloc(block, layout);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    /// Looks at the blocks that come back.
    struct Inspector {
        dirty: AtomicUsize,
        freed: AtomicUsize,
    }

    // SAFETY: it reads a block before giving it to the system.
    unsafe impl GlobalAlloc for Inspector {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            unsafe { System.alloc_zeroed(layout) }
        }

        unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
            let bytes = unsafe { slice::from_raw_parts(block, layout.size()) };
            let dirty = bytes.iter().filter(|byte| **byte != 0).count();
            self.dirty.fetch_add(dirty, Ordering::Relaxed);
            self.freed.fetch_add(bytes.len(), Ordering::Relaxed);
            unsafe { System.dealloc(block, layout) }
        }
    }

    /// Also with optimisations: CI runs it both ways.
    #[test]
    fn what_is_freed_is_wiped_also_when_it_grows() {
        let allocator = WipingAllocator(Inspector {
            dirty: AtomicUsize::new(0),
            freed: AtomicUsize::new(0),
        });
        for size in [1, 7, 24, 4096, 100_000] {
            let small = Layout::from_size_align(size, 1).expect("layout");
            let large = Layout::from_size_align(size * 3, 1).expect("layout");
            // SAFETY: each block is used within the layout it was asked for.
            unsafe {
                let block = allocator.alloc(small);
                assert!(!block.is_null());
                block.write_bytes(0xA7, size);
                let block = allocator.realloc(block, small, large.size());
                assert!(!block.is_null());
                assert!(slice::from_raw_parts(block, size)
                    .iter()
                    .all(|byte| *byte == 0xA7));
                allocator.dealloc(block, large);
            }
        }
        let sizes = 1 + 7 + 24 + 4096 + 100_000;
        assert_eq!(allocator.0.freed.load(Ordering::Relaxed), sizes * 4);
        assert_eq!(allocator.0.dirty.load(Ordering::Relaxed), 0);
    }
}
