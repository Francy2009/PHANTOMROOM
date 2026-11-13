//! Isochronous constant-bit-rate 4096-byte tunnel.
//!
//! The metronome has three gears: Stealth (16 KiB/s), Balanced (128 KiB/s)
//! and Burst (512 KiB/s). At each tick the scheduler pops from a priority
//! queue; when every queue is empty it emits an encrypted `CHAFF` cell so the
//! wire rate never drops.

/// Stealth gear: 16 KiB/s, i.e. four 4096-byte cells per second.
pub const STEALTH_BYTES_PER_SEC: u64 = 16 * 1024;

/// Balanced gear: 128 KiB/s.
pub const BALANCED_BYTES_PER_SEC: u64 = 128 * 1024;

/// Burst gear: 512 KiB/s.
pub const BURST_BYTES_PER_SEC: u64 = 512 * 1024;

/// Tunnel gears.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MetronomeGear {
    /// 16 KiB/s.
    Stealth,
    /// 128 KiB/s.
    Balanced,
    /// 512 KiB/s.
    Burst,
}

impl MetronomeGear {
    /// Configured wire rate in bytes per second.
    #[must_use]
    pub const fn bytes_per_sec(self) -> u64 {
        match self {
            Self::Stealth => STEALTH_BYTES_PER_SEC,
            Self::Balanced => BALANCED_BYTES_PER_SEC,
            Self::Burst => BURST_BYTES_PER_SEC,
        }
    }

    /// Interval between cells, in microseconds.
    #[must_use]
    pub fn cell_interval_micros(self) -> u64 {
        let cells_per_sec = self.bytes_per_sec() / 4096;
        1_000_000u64.checked_div(cells_per_sec).unwrap_or(1_000_000)
    }
}
