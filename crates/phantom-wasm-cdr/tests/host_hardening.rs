//! Host-only regression tests for the CDR buffer working set.
//!
//! This file intentionally includes the dependency-free limits module directly
//! so it can also be run with `rustc --test` when the wasm32 guest target is not
//! installed and the crate's guest-building build script cannot run.

#![forbid(unsafe_code)]

#[path = "../src/limits.rs"]
mod limits;

use limits::{
    GUEST_RESULT_HEADER_LEN, HostBuffer, HostWorkingSet, MAX_GUEST_LINEAR_MEMORY_BYTES,
    MAX_HOST_WORKING_SET_BYTES, MAX_INPUT_BYTES, MAX_OUTPUT_BYTES, WorkingSetError,
    WorkingSetLimits,
};

fn small_limits(total: usize) -> WorkingSetLimits {
    WorkingSetLimits {
        total,
        input: 3,
        guest_input_wire: 3,
        guest_output_wire: 5,
        host_output_wire: 5,
        output_payload: 5,
    }
}

#[test]
fn per_buffer_limit_fails_closed_without_changing_usage() {
    let working_set = HostWorkingSet::with_limits(small_limits(10));
    let reservation = working_set
        .reserve(HostBuffer::Input, 3)
        .expect("exact per-buffer limit is accepted");

    assert_eq!(
        working_set.reserve(HostBuffer::Input, 4).unwrap_err(),
        WorkingSetError::BufferLimitExceeded {
            buffer: HostBuffer::Input,
            requested: 4,
            limit: 3,
        }
    );
    assert_eq!(working_set.used(), 3);
    drop(reservation);
    assert_eq!(working_set.used(), 0);
}

#[test]
fn aggregate_limit_fails_closed_and_released_capacity_is_reusable() {
    let working_set = HostWorkingSet::with_limits(small_limits(4));
    let input = working_set
        .reserve(HostBuffer::Input, 3)
        .expect("input reservation");
    let guest_input = working_set
        .reserve(HostBuffer::GuestInputWire, 1)
        .expect("guest input reservation");

    assert_eq!(
        working_set
            .reserve(HostBuffer::HostOutputWire, 1)
            .unwrap_err(),
        WorkingSetError::TotalLimitExceeded {
            used: 4,
            requested: 1,
            limit: 4,
        }
    );
    assert_eq!(working_set.used(), 4);

    drop(guest_input);
    let output = working_set
        .reserve(HostBuffer::HostOutputWire, 1)
        .expect("released capacity is reusable");
    assert_eq!(working_set.used(), 4);
    drop(output);
    drop(input);
    assert_eq!(working_set.used(), 0);
}

#[test]
fn accounting_addition_overflow_is_rejected_without_wrapping() {
    let limits = WorkingSetLimits {
        total: usize::MAX,
        input: usize::MAX,
        guest_input_wire: usize::MAX,
        guest_output_wire: usize::MAX,
        host_output_wire: usize::MAX,
        output_payload: usize::MAX,
    };
    let working_set = HostWorkingSet::with_limits(limits);
    let reservation = working_set
        .reserve(HostBuffer::Input, usize::MAX)
        .expect("maximum reservation");

    assert_eq!(
        working_set
            .reserve(HostBuffer::GuestInputWire, 1)
            .unwrap_err(),
        WorkingSetError::AccountingOverflow
    );
    assert_eq!(working_set.used(), usize::MAX);
    drop(reservation);
    assert_eq!(working_set.used(), 0);
}

#[test]
fn reservation_is_released_during_unwind() {
    let working_set = HostWorkingSet::with_limits(small_limits(4));
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _reservation = working_set
            .reserve(HostBuffer::Input, 3)
            .expect("reservation before panic");
        panic!("exercise RAII accounting");
    }));

    assert!(outcome.is_err());
    assert_eq!(working_set.used(), 0);
}

#[test]
fn production_limits_bound_each_buffer_phase_separately_from_guest_memory() {
    assert_eq!(MAX_GUEST_LINEAR_MEMORY_BYTES, 64 * 1024 * 1024);
    assert_eq!(MAX_HOST_WORKING_SET_BYTES, 128 * 1024 * 1024);

    let working_set = HostWorkingSet::new();
    let host_input = working_set
        .reserve(HostBuffer::Input, MAX_INPUT_BYTES)
        .expect("maximum host input");
    let guest_input = working_set
        .reserve(HostBuffer::GuestInputWire, MAX_INPUT_BYTES)
        .expect("maximum guest input");
    assert_eq!(working_set.used(), 2 * MAX_INPUT_BYTES);

    // The host copy is released after it has been copied into guest memory.
    drop(host_input);
    let guest_output = working_set
        .reserve(HostBuffer::GuestOutputWire, MAX_OUTPUT_BYTES)
        .expect("maximum guest output");
    assert!(working_set.used() <= MAX_HOST_WORKING_SET_BYTES);

    // The guest consumes its input before returning the output envelope.
    drop(guest_input);
    let host_output = working_set
        .reserve(HostBuffer::HostOutputWire, MAX_OUTPUT_BYTES)
        .expect("maximum host output wire");
    assert_eq!(working_set.used(), MAX_HOST_WORKING_SET_BYTES);

    // Linear memory is wiped and dropped before the final payload is allocated.
    drop(guest_output);
    let payload = working_set
        .reserve(
            HostBuffer::OutputPayload,
            MAX_OUTPUT_BYTES - GUEST_RESULT_HEADER_LEN,
        )
        .expect("maximum output payload");
    assert!(working_set.used() <= MAX_HOST_WORKING_SET_BYTES);

    drop(payload);
    drop(host_output);
    assert_eq!(working_set.used(), 0);
}
