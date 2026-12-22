//! The real program, as a shell starts it.

use std::process::{Command, Output, Stdio};

fn phantom() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_phantom"));
    command.stdin(Stdio::null());
    command
}

fn told(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn it_starts_only_in_a_terminal() {
    let output = phantom().output().expect("run");
    assert_eq!(output.status.code(), Some(2));
    assert!(
        told(&output).contains("terminale interattivo"),
        "{output:?}"
    );
}

#[cfg(unix)]
#[test]
fn an_argument_that_is_not_text_is_refused() {
    use std::os::unix::ffi::OsStrExt;

    let odd = std::ffi::OsStr::from_bytes(b"\xff");
    let output = phantom().arg(odd).output().expect("run");
    assert_eq!(output.status.code(), Some(2));
    assert!(told(&output).contains("opzione sconosciuta"), "{output:?}");
}

/// The name of a file may come from somebody else.
#[test]
fn what_is_refused_does_not_command_the_terminal() {
    let output = phantom()
        .arg("\x1b]0;title\x07\x1b[2Jodd")
        .output()
        .expect("run");
    assert_eq!(output.status.code(), Some(2));
    assert!(
        told(&output).starts_with("phantom: opzione sconosciuta: odd "),
        "{output:?}"
    );
}

/// `phantom --help | head -1`.
#[test]
fn the_help_may_be_read_halfway() {
    for option in ["--help", "--version", "--licenze"] {
        let (reader, writer) = std::io::pipe().expect("pipe");
        drop(reader);
        let output = phantom().arg(option).stdout(writer).output().expect("run");
        assert_eq!(output.status.code(), Some(0));
        assert_eq!(told(&output), "");
    }
}

#[test]
fn it_says_what_it_is_and_under_which_licence() {
    let read = |option: &str| {
        let output = phantom().arg(option).output().expect("run");
        assert_eq!(output.status.code(), Some(0));
        String::from_utf8(output.stdout).expect("text")
    };
    let help = read("--help");
    for told in phantom_app::DISCLAIMER {
        assert!(help.contains(told), "{told}");
    }
    for told in ["AGPL", env!("CARGO_PKG_REPOSITORY"), "\n  --licenze "] {
        assert!(help.contains(told), "{told}");
    }
    let widest = help.lines().map(|line| line.chars().count()).max();
    assert!(widest <= Some(80), "{widest:?} columns");
    let licences = read("--licenze");
    for told in [
        env!("CARGO_PKG_REPOSITORY"),
        "GNU AFFERO GENERAL PUBLIC LICENSE",
        "Electronic Frontier Foundation",
        "The Tor Project, Inc.",
        "SQLite",
    ] {
        assert!(licences.contains(told), "{told}");
    }
}
