//! The memory of a program at its very end, seen from another one.

use std::fs::File;
use std::hint::black_box;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::FileExt;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::{Arc, Barrier};
use std::time::Duration;

use super::linux::own_memory;
use crate::kernel_cage::{engage_kernel_cage, CageRules};

const CHILD: &str = "PHANTOM_VANISH_CHILD";

/// Where the program of the test leaves its secrets.
const PLACES: [&str; 7] = [
    "a block that nobody frees",
    "a large block",
    "the stack of a thread that sleeps",
    "the stack of a thread that works",
    "a variable of the thread that ends the program",
    "the stack after a call that has returned",
    "a variable of a thread that asks for memory",
];

fn secret(place: usize) -> [u8; 32] {
    std::array::from_fn(|index| (index as u8).wrapping_mul(91) ^ (0x51 + place as u8))
}

/// It uses more stack than what [`crate::vanish`] keeps for itself.
#[inline(never)]
fn returned_call() {
    black_box(&mut [secret(5); 1_000]);
}

/// Starts `command` as a program that had the signal of [`crate::vanish`]
/// blocked would.
pub(crate) fn block_stop_in(command: &mut Command) {
    // SAFETY: between `fork` and `exec` it only calls functions that a signal
    // handler may call, on a variable of its own.
    unsafe {
        command.pre_exec(|| {
            let mut signal: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&raw mut signal);
            libc::sigaddset(&raw mut signal, libc::SIGUSR2);
            match libc::pthread_sigmask(libc::SIG_BLOCK, &raw const signal, std::ptr::null_mut()) {
                0 => Ok(()),
                errno => Err(std::io::Error::from_raw_os_error(errno)),
            }
        });
    }
}

fn leave_secrets_and_vanish() -> ! {
    // As the application does when it starts.
    super::let_threads_be_stopped().expect("signal");
    let mut large = vec![0; 4 << 20];
    large[3 << 20..][..32].copy_from_slice(&secret(1));
    std::mem::forget(black_box((secret(0).to_vec(), large)));
    let threads: [fn(); 3] = [
        || std::thread::sleep(Duration::from_secs(3600)),
        || {
            black_box(0u64);
        },
        || {
            black_box(vec![1u8; 100_000]);
        },
    ];
    // Whoever looks at this program must not come before the threads.
    let ready = Arc::new(Barrier::new(threads.len() + 1));
    for (place, step) in [2, 3, 6].into_iter().zip(threads) {
        let ready = ready.clone();
        std::thread::spawn(move || {
            let held = secret(place);
            black_box(&held);
            ready.wait();
            loop {
                black_box(&held);
                step();
            }
        });
    }
    ready.wait();
    let held = secret(4);
    // What the application does before it has anything to hide.
    engage_kernel_cage(&CageRules {
        read: vec!["/proc".into()],
        ..CageRules::default()
    })
    .expect("cage");
    returned_call();
    // SAFETY: no arguments, always succeeds.
    println!("\nthread {}", unsafe { libc::syscall(libc::SYS_gettid) });
    std::io::stdin().read_line(&mut String::new()).expect("go");
    // No more files can be opened.
    // SAFETY: only a number.
    while unsafe { libc::dup(libc::STDIN_FILENO) } >= 0 {}
    // While some threads are being stopped, others are born.
    std::thread::spawn(|| loop {
        let _ = std::thread::Builder::new().stack_size(1 << 16).spawn(|| {
            let held = secret(3);
            for _ in 0..20 {
                black_box(&held);
                std::thread::sleep(Duration::from_millis(1));
            }
        });
    });
    std::thread::sleep(Duration::from_millis(5));
    black_box(&held);
    crate::vanish(7)
}

/// How many times each secret is in the memory that thread `thread` can write.
fn copies(thread: libc::pid_t) -> Vec<(&'static str, usize)> {
    let maps = std::fs::read_to_string(format!("/proc/{thread}/maps")).expect("maps");
    let memory = File::open(format!("/proc/{thread}/mem")).expect("memory");
    let mut found = PLACES.map(|place| (place, 0));
    for line in maps.lines().filter(|line| line.contains(" rw-")) {
        let (start, end) = line
            .split_once(' ')
            .expect("range")
            .0
            .split_once('-')
            .expect("range");
        let [start, end] = [start, end].map(|at| usize::from_str_radix(at, 16).expect("address"));
        let mut bytes = vec![0; end - start];
        if memory.read_exact_at(&mut bytes, start as u64).is_err() {
            continue;
        }
        for (place, (_, count)) in found.iter_mut().enumerate() {
            let secret = secret(place);
            let firsts = bytes
                .iter()
                .enumerate()
                .filter(|(_, byte)| **byte == secret[0]);
            *count += firsts
                .filter(|(at, _)| bytes[*at..].starts_with(&secret))
                .count();
        }
    }
    found.to_vec()
}

#[test]
fn nothing_stays_in_ram_after_the_end() {
    look_after_the_end("nothing_stays_in_ram_after_the_end", |_| {});
}

/// Without [`super::let_threads_be_stopped`] the threads go on, and one of them
/// crashes the program before its memory is wiped.
#[test]
fn nothing_stays_in_ram_when_the_signal_was_blocked() {
    look_after_the_end(
        "nothing_stays_in_ram_when_the_signal_was_blocked",
        block_stop_in,
    );
}

/// Runs `test` again in a new process, started as `prepare` says, and looks for
/// its secrets when it has ended.
fn look_after_the_end(test: &str, prepare: fn(&mut Command)) {
    if std::env::var_os(CHILD).is_some() {
        leave_secrets_and_vanish();
    }
    let module = module_path!().trim_start_matches("phantom_mem::");
    let mut command = Command::new(std::env::current_exe().expect("test program"));
    command
        .args(["--exact", &format!("{module}::{test}")])
        .arg("--nocapture")
        .env(CHILD, "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped());
    prepare(&mut command);
    let mut child = command.spawn().expect("child");
    let lines = BufReader::new(child.stdout.take().expect("output")).lines();
    let thread: libc::pid_t = lines
        .map_while(Result::ok)
        .find_map(|line| line.strip_prefix("thread ")?.parse().ok())
        .expect("the child is ready");
    let before = copies(thread);
    assert!(before.iter().all(|(_, copies)| *copies > 0), "{before:?}");

    // The kernel stops the thread that ends the program just before it takes
    // the memory back.
    // SAFETY: only numbers; the child is ours and is waiting.
    let traced = unsafe { libc::ptrace(libc::PTRACE_SEIZE, thread, 0, libc::PTRACE_O_TRACEEXIT) };
    assert_eq!(traced, 0, "{}", std::io::Error::last_os_error());
    child
        .stdin
        .take()
        .expect("input")
        .write_all(b"\n")
        .expect("go");
    let mut state = 0;
    // SAFETY: `state` outlives the call.
    let stopped = unsafe { libc::waitpid(thread, &raw mut state, libc::__WALL) };
    assert_eq!(stopped, thread, "{}", std::io::Error::last_os_error());
    assert_eq!(state >> 8, libc::SIGTRAP | libc::PTRACE_EVENT_EXIT << 8);
    let after = copies(thread);
    // SAFETY: as above.
    unsafe { libc::ptrace(libc::PTRACE_DETACH, thread, 0, 0) };
    let status = child.wait().expect("end");
    assert!(after.iter().all(|(_, copies)| *copies == 0), "{after:?}");
    assert_eq!(status.code(), Some(7), "{status}");
}

#[test]
fn only_private_memory_is_wiped() {
    let memory = |line: &str| own_memory(line.as_bytes());
    let line = |rights: &str, name: &str| {
        format!("7f0012340000-7f0012350000 {rights} 00000000 00:00 0 {name}")
    };
    for name in ["", "[heap]", "[stack]", "  [anon: glibc: malloc arena]"] {
        let found = memory(&line("rw-p", name));
        assert_eq!(found, Some(0x7f00_1234_0000..0x7f00_1235_0000), "{name}");
    }
    for (rights, name) in [
        ("rw-s", "/secretmem (deleted)"),
        ("rw-p", "/usr/bin/phantomroom"),
        ("r--p", ""),
        ("---p", ""),
        ("r-xp", "[vdso]"),
    ] {
        assert_eq!(memory(&line(rights, name)), None, "{rights} {name}");
    }
    for odd in ["", "x", "7f0012340000 rw-p", "g-h rw-p 0 0 0"] {
        assert_eq!(memory(odd), None, "{odd}");
    }
}
