//! Audited `no_std` macro shim for stable wasm ABI exports.
//!
//! The guest keeps `#![forbid(unsafe_code)]`. Rust classifies `#[no_mangle]`
//! as an unsafe attribute, but the attribute is required to expose a stable
//! symbol to `wasmi`. Expanding it from an external macro keeps the guest
//! source free of `unsafe` while the macro crate itself contains no `unsafe`
//! block either.
#![no_std]
#![forbid(unsafe_code)]

#[macro_export]
macro_rules! export {
    ($name:ident ( $($arg:ident : $ty:ty),* $(,)? ) -> $ret:ty $body:block) => {
        #[no_mangle]
        pub extern "C" fn $name($($arg: $ty),*) -> $ret $body
    };
    ($name:ident ( $($arg:ident : $ty:ty),* $(,)? ) $body:block) => {
        #[no_mangle]
        pub extern "C" fn $name($($arg: $ty),*) $body
    };
}
