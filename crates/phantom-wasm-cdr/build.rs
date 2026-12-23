//! Builds the WASI-free CDR guest and embeds the resulting `.wasm` module.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;

/// The names of the source files stay in the module, and with it in the
/// program: whoever receives it must not find the folders, and so the name, of
/// whoever compiled it. The later ones win over the earlier ones.
fn without_folders(folders: &[(PathBuf, &str)]) -> String {
    let flags: Vec<String> = folders
        .iter()
        .map(|(folder, name)| {
            let flag = format!("--remap-path-prefix={}={name}", folder.display());
            format!("{flag:?}")
        })
        .collect();
    // It is added to what the guest has in `.cargo/config.toml`.
    format!(
        "target.wasm32-unknown-unknown.rustflags=[{}]",
        flags.join(",")
    )
}

fn guest_build_command(cargo: OsString, guest_manifest: &Path) -> Command {
    let mut command = Command::new(cargo);
    command
        .current_dir(guest_manifest.parent().expect("guest manifest parent"))
        .env_remove("RUSTC_WORKSPACE_WRAPPER")
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .env_remove("CARGO_TARGET_DIR")
        .arg("build")
        .arg("--locked")
        .arg("--manifest-path")
        .arg(guest_manifest)
        .args(["--target", "wasm32-unknown-unknown", "--release"]);
    command
}

fn tracked_paths(manifest: &Path) -> [PathBuf; 8] {
    let guest_dir = manifest.join("../../wasm-guests/cdr-guest");
    let abi_dir = manifest.join("../../wasm-guests/cdr-guest-abi");
    let text_dir = manifest.join("../phantom-text");
    [
        guest_dir.join("src"),
        guest_dir.join(".cargo/config.toml"),
        guest_dir.join("Cargo.toml"),
        guest_dir.join("Cargo.lock"),
        abi_dir.join("src"),
        abi_dir.join("Cargo.toml"),
        text_dir.join("src"),
        text_dir.join("Cargo.toml"),
    ]
}

fn main() {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let guest_dir = manifest.join("../../wasm-guests/cdr-guest");
    let guest_manifest = guest_dir.join("Cargo.toml");
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());

    let home = std::env::var_os("HOME").map(PathBuf::from);
    let libraries = std::env::var_os("CARGO_HOME").map(PathBuf::from);
    let libraries = libraries.or_else(|| Some(home.as_ref()?.join(".cargo")));
    let sources = std::fs::canonicalize(manifest.join("../..")).expect("sources");
    let folders: Vec<_> = [
        (home, "~"),
        (libraries, "/cargo"),
        (Some(sources), "/phantom"),
    ]
    .into_iter()
    .filter_map(|(folder, name)| Some((folder?, name)))
    .collect();

    let status = guest_build_command(cargo, &guest_manifest)
        .args(["--config", &without_folders(&folders)])
        .status()
        .expect("failed to spawn cargo for cdr-guest");
    assert!(status.success(), "cdr-guest build failed");

    let wasm = guest_dir.join("target/wasm32-unknown-unknown/release/cdr_guest.wasm");
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR"));
    std::fs::copy(&wasm, out_dir.join("cdr_guest.wasm")).expect("copy cdr_guest.wasm");

    for path in tracked_paths(&manifest) {
        println!("cargo:rerun-if-changed={}", path.display());
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;

    use super::*;

    #[test]
    fn guest_build_uses_the_locked_wasm32_release_configuration() {
        let manifest = Path::new("wasm-guests/cdr-guest/Cargo.toml");
        let command = guest_build_command(OsString::from("cargo"), manifest);
        let args: Vec<_> = command.get_args().collect();

        assert!(args.contains(&OsStr::new("build")));
        assert!(args.contains(&OsStr::new("--locked")));
        assert!(args.contains(&manifest.as_os_str()));
        assert_eq!(
            command.get_current_dir(),
            Some(manifest.parent().expect("parent"))
        );
        assert!(args.contains(&OsStr::new("wasm32-unknown-unknown")));
        assert!(args.contains(&OsStr::new("--release")));
    }

    #[test]
    fn folders_are_left_out_of_the_guest() {
        let folders = [
            (PathBuf::from("/home/a \"b\""), "~"),
            (PathBuf::from("/x"), "/phantom"),
        ];
        assert_eq!(
            without_folders(&folders),
            r#"target.wasm32-unknown-unknown.rustflags=["--remap-path-prefix=/home/a \"b\"=~","--remap-path-prefix=/x=/phantom"]"#
        );
    }

    #[test]
    fn guest_sources_and_lockfiles_are_build_dependencies() {
        let paths = tracked_paths(Path::new("/host/crates/phantom-wasm-cdr"));
        for expected in [
            "wasm-guests/cdr-guest/Cargo.lock",
            "wasm-guests/cdr-guest/.cargo/config.toml",
            "wasm-guests/cdr-guest/Cargo.toml",
            "wasm-guests/cdr-guest-abi/Cargo.toml",
            "phantom-text/src",
        ] {
            assert!(paths.iter().any(|path| path.ends_with(expected)));
        }
    }
}
