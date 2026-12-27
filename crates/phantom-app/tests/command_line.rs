//! The real program, as a shell starts it.

use std::process::{Command, Output, Stdio};

fn phantomroom() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_phantomroom"));
    command.stdin(Stdio::null());
    command
}

fn told(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn it_starts_only_in_a_terminal() {
    let output = phantomroom().output().expect("run");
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
    let output = phantomroom().arg(odd).output().expect("run");
    assert_eq!(output.status.code(), Some(2));
    assert!(told(&output).contains("opzione sconosciuta"), "{output:?}");
}

/// The name of a file may come from somebody else.
#[test]
fn what_is_refused_does_not_command_the_terminal() {
    let output = phantomroom()
        .arg("\x1b]0;title\x07\x1b[2Jodd")
        .output()
        .expect("run");
    assert_eq!(output.status.code(), Some(2));
    assert!(
        told(&output).starts_with("phantomroom: opzione sconosciuta: odd "),
        "{output:?}"
    );
}

/// `phantomroom --help | head -1`.
#[test]
fn the_help_may_be_read_halfway() {
    for option in ["--help", "--version", "--licenze"] {
        let (reader, writer) = std::io::pipe().expect("pipe");
        drop(reader);
        let output = phantomroom()
            .arg(option)
            .stdout(writer)
            .output()
            .expect("run");
        assert_eq!(output.status.code(), Some(0));
        assert_eq!(told(&output), "");
    }
}

#[test]
fn it_says_what_it_is_and_under_which_licence() {
    let read = |option: &str| {
        let output = phantomroom().arg(option).output().expect("run");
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

/// The emergency key, in the real program inside a terminal. To the shell, and
/// to the logs of the system, it is a program that ended as usual.
#[cfg(target_os = "linux")]
#[test]
fn the_emergency_key_ends_the_program_quietly() {
    use std::io::{Read, Write};

    let program = env!("CARGO_BIN_EXE_phantomroom");
    let mut terminal = Command::new("script")
        .args(["--quiet", "--return", "/dev/null", "--command"])
        .arg(format!("stty rows 30 cols 100 && exec '{program}' --demo"))
        .env("TERM", "xterm")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("script, of util-linux");
    let mut screen = terminal.stdout.take().expect("screen");
    let mut shown = Vec::new();
    while !String::from_utf8_lossy(&shown).contains("PANICO") {
        let mut piece = [0; 4096];
        let read = screen.read(&mut piece).expect("screen");
        assert!(read > 0, "{}", String::from_utf8_lossy(&shown));
        shown.extend_from_slice(&piece[..read]);
    }
    let mut keyboard = terminal.stdin.take().expect("keyboard");
    keyboard.write_all(b"\x1b[24~").expect("F12");
    let mut rest = String::new();
    screen.read_to_string(&mut rest).expect("end of the screen");
    let status = terminal.wait().expect("end");
    assert_eq!(status.code(), Some(0), "{rest:?}");
    assert!(!rest.contains("phantomroom:"), "{rest:?}");
}
