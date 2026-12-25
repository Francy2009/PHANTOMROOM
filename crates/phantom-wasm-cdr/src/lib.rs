//! # phantom-wasm-cdr
//!
//! Host-side zero-JIT sandbox for Content Disarm and Reconstruction.
//!
//! Every received file is parsed in a **fresh** `wasmi` interpreter instance:
//! no JIT, no executable wasm pages and a hard fuel budget. The guest's initial
//! and maximum 64 MiB [`MAX_GUEST_LINEAR_MEMORY_BYTES`] are fixed at link time and
//! apply only to guest linear memory,
//! not total host memory. A separate 128 MiB
//! [`MAX_HOST_WORKING_SET_BYTES`] logical-byte budget accounts for host input,
//! guest wire buffers, the host output wire copy and the final payload; it is
//! not a process RSS limit.
//!
//! The documents that a person sends (PDF, DOCX) go through the same sandbox,
//! which takes out their text: see [`CdrEngine::document_text`].
//!
//! Sensitive guest wire buffers and host-owned CDR byte buffers are zeroizing.
//! All accessible guest linear memory is wiped before the `Store` and
//! `Instance` are dropped, including on error paths. The sanitised output is
//! copied into a `phantom-mem` secret and handed to the caller.
//!
//! The guest module itself lives in `wasm-guests/cdr-guest` and is built for
//! `wasm32-unknown-unknown` without WASI.

mod limits;

pub mod cdr;
pub mod engine;
mod metadata;

pub use cdr::{
    CdrError, CdrKind, DocumentKind, DOCUMENT_FUEL_BUDGET, FUEL_BUDGET,
    MAX_GUEST_LINEAR_MEMORY_BYTES, MAX_HOST_WORKING_SET_BYTES, MAX_IMAGE_DIMENSION,
    MAX_INPUT_BYTES, MAX_OUTPUT_BYTES,
};
pub use engine::{CdrEngine, CdrOutput};
pub use metadata::strip_metadata;
