//! Explicit CDR buffer limits and checked working-set accounting.
//!
//! The guest linear-memory limit and the host buffer working-set limit are
//! separate. The latter accounts for the input copy, guest input/output wire
//! buffers, host output wire copy and final output payload. It is a logical
//! byte budget, not a process RSS measurement: interpreter metadata, thread
//! stacks and allocations owned by the caller are outside this accounting.

use std::{cell::Cell, rc::Rc};

const MIB: usize = 1024 * 1024;

/// Hard ceiling for the guest's single wasm linear memory (64 MiB).
///
/// This limits guest linear memory only. It is not a cap on total host memory;
/// host-owned buffers are constrained by [`MAX_HOST_WORKING_SET_BYTES`].
pub const MAX_GUEST_LINEAR_MEMORY_BYTES: usize = 64 * MIB;

/// Maximum accepted raw input size (8 MiB).
pub const MAX_INPUT_BYTES: usize = 8 * MIB;

/// Maximum accepted guest output wire envelope (64 MiB).
///
/// The limit includes the 13-byte result header, so the returned payload is
/// smaller by at most that header length.
pub const MAX_OUTPUT_BYTES: usize = 64 * MIB;

/// Length of the guest result envelope header.
pub const GUEST_RESULT_HEADER_LEN: usize = 13;

/// Maximum logical bytes simultaneously charged to CDR host buffers (128 MiB).
///
/// This covers the host input copy, guest input/output wire buffers, host
/// output wire copy and final output payload. Guest linear memory has its own
/// 64 MiB limit; only its logical wire buffers are charged here, not the whole
/// linear-memory allocation. This is not a process RSS limit and does not
/// include interpreter metadata, thread stacks or the caller's original input
/// allocation.
pub const MAX_HOST_WORKING_SET_BYTES: usize = 128 * MIB;

/// Maximum guest input wire-buffer size.
pub const MAX_GUEST_INPUT_WIRE_BYTES: usize = MAX_INPUT_BYTES;

/// Maximum guest output wire-buffer size.
pub const MAX_GUEST_OUTPUT_WIRE_BYTES: usize = MAX_OUTPUT_BYTES;

/// Maximum final output payload size.
pub const MAX_OUTPUT_PAYLOAD_BYTES: usize = MAX_OUTPUT_BYTES - GUEST_RESULT_HEADER_LEN;

/// A buffer charged against the per-run CDR working set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HostBuffer {
    Input,
    GuestInputWire,
    GuestOutputWire,
    HostOutputWire,
    OutputPayload,
}

impl HostBuffer {
    fn limit(self, limits: &WorkingSetLimits) -> usize {
        match self {
            Self::Input => limits.input,
            Self::GuestInputWire => limits.guest_input_wire,
            Self::GuestOutputWire => limits.guest_output_wire,
            Self::HostOutputWire => limits.host_output_wire,
            Self::OutputPayload => limits.output_payload,
        }
    }
}

/// Per-buffer and aggregate limits used by [`HostWorkingSet`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WorkingSetLimits {
    pub(crate) total: usize,
    pub(crate) input: usize,
    pub(crate) guest_input_wire: usize,
    pub(crate) guest_output_wire: usize,
    pub(crate) host_output_wire: usize,
    pub(crate) output_payload: usize,
}

impl Default for WorkingSetLimits {
    fn default() -> Self {
        Self {
            total: MAX_HOST_WORKING_SET_BYTES,
            input: MAX_INPUT_BYTES,
            guest_input_wire: MAX_GUEST_INPUT_WIRE_BYTES,
            guest_output_wire: MAX_GUEST_OUTPUT_WIRE_BYTES,
            host_output_wire: MAX_OUTPUT_BYTES,
            output_payload: MAX_OUTPUT_PAYLOAD_BYTES,
        }
    }
}

/// Fail-closed working-set accounting errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WorkingSetError {
    BufferLimitExceeded {
        buffer: HostBuffer,
        requested: usize,
        limit: usize,
    },
    TotalLimitExceeded {
        used: usize,
        requested: usize,
        limit: usize,
    },
    AccountingOverflow,
}

#[derive(Debug)]
struct WorkingSetState {
    used: Cell<usize>,
}

/// Checked logical-byte accounting for one CDR run.
#[derive(Debug, Clone)]
pub(crate) struct HostWorkingSet {
    state: Rc<WorkingSetState>,
    limits: WorkingSetLimits,
}

impl HostWorkingSet {
    /// Creates a working set with the production CDR limits.
    pub(crate) fn new() -> Self {
        Self::with_limits(WorkingSetLimits::default())
    }

    /// Creates a working set with explicit limits, primarily for regression tests.
    pub(crate) fn with_limits(limits: WorkingSetLimits) -> Self {
        Self {
            state: Rc::new(WorkingSetState {
                used: Cell::new(0),
            }),
            limits,
        }
    }

    /// Reserves `bytes` for a buffer, leaving usage unchanged on every error.
    pub(crate) fn reserve(
        &self,
        buffer: HostBuffer,
        bytes: usize,
    ) -> Result<WorkingSetReservation, WorkingSetError> {
        let buffer_limit = buffer.limit(&self.limits);
        if bytes > buffer_limit {
            return Err(WorkingSetError::BufferLimitExceeded {
                buffer,
                requested: bytes,
                limit: buffer_limit,
            });
        }

        let used = self.state.used.get();
        let total = used
            .checked_add(bytes)
            .ok_or(WorkingSetError::AccountingOverflow)?;
        if total > self.limits.total {
            return Err(WorkingSetError::TotalLimitExceeded {
                used,
                requested: bytes,
                limit: self.limits.total,
            });
        }

        self.state.used.set(total);
        Ok(WorkingSetReservation {
            working_set: self.clone(),
            bytes,
        })
    }

    /// Returns the currently charged logical-byte count.
    #[cfg(test)]
    pub(crate) fn used(&self) -> usize {
        self.state.used.get()
    }
}

/// An RAII reservation released when its buffer is dropped.
#[derive(Debug)]
pub(crate) struct WorkingSetReservation {
    working_set: HostWorkingSet,
    bytes: usize,
}

impl Drop for WorkingSetReservation {
    fn drop(&mut self) {
        // Reservations are created only after a checked addition and are
        // released exactly once. Saturating subtraction keeps a future logic
        // error from wrapping the counter and admitting more allocations.
        let used = self.working_set.state.used.get();
        self.working_set
            .state
            .used
            .set(used.saturating_sub(self.bytes));
    }
}
