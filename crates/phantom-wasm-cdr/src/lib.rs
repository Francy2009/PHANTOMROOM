//! # phantom-wasm-cdr
//!
//! Host-side zero-JIT sandbox for Content Disarm and Reconstruction.
//!
//! Every received file is parsed in a **fresh** `wasmi` interpreter instance:
//! no JIT, no executable wasm pages, a hard fuel budget and a 64 MiB linear
//! memory ceiling. The sanitised output is copied into a `phantom-mem`
//! [`phantom_mem`] secret and handed to the caller; the instance is dropped
//! immediately afterwards.
//!
//! The guest module itself lives in `wasm-guests/cdr-guest` and is built for
//! `wasm32-unknown-unknown` without WASI.

pub mod cdr;
pub mod engine;

pub use cdr::{
    CdrError, CdrKind, FUEL_BUDGET, MAX_IMAGE_DIMENSION, MAX_INPUT_BYTES, MAX_OUTPUT_BYTES,
    MAX_WASM_MEMORY_BYTES,
};
pub use engine::{CdrEngine, CdrOutput};
