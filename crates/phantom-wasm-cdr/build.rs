//! Builds the WASI-free CDR guest and embeds the resulting `.wasm` module.

use std::path::PathBuf;
use std::process::Command;

fn main() {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let guest_dir = manifest.join("../../wasm-guests/cdr-guest");
    let guest_manifest = guest_dir.join("Cargo.toml");
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());

    let status = Command::new(cargo)
        .env_remove("RUSTC_WORKSPACE_WRAPPER")
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .env_remove("CARGO_TARGET_DIR")
        .arg("build")
        .arg("--manifest-path")
        .arg(&guest_manifest)
        .args(["--target", "wasm32-unknown-unknown", "--release"])
        .status()
        .expect("failed to spawn cargo for cdr-guest");
    assert!(status.success(), "cdr-guest build failed");

    let wasm = guest_dir.join("target/wasm32-unknown-unknown/release/cdr_guest.wasm");
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR"));
    std::fs::copy(&wasm, out_dir.join("cdr_guest.wasm")).expect("copy cdr_guest.wasm");

    println!("cargo:rerun-if-changed={}", guest_dir.join("src").display());
    println!("cargo:rerun-if-changed={}", guest_manifest.display());
    println!(
        "cargo:rerun-if-changed={}",
        manifest
            .join("../../wasm-guests/cdr-guest-abi/src")
            .display()
    );
}
