//! The cage from the inside: what a program under the control of somebody else
//! would try, and what the application needs, each in a process of its own.

use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use super::*;
use crate::secret_alloc::SecretVec;

const CHILD: &str = "PHANTOM_CAGE_CHILD";

/// What the caged process finds around it. The directory holds:
///
/// * `documents/letter`, which the rules allow to read;
/// * `secret/key`, which they do not name;
/// * `secret/socket`, where another program listens.
struct Surroundings {
    dir: PathBuf,
    tcp: [TcpListener; 2],
    _unix: UnixListener,
}

impl Surroundings {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("phantom-{name}-{}", std::process::id()));
        for part in ["documents", "secret"] {
            std::fs::create_dir_all(dir.join(part)).expect("directory");
        }
        std::fs::write(dir.join("documents/letter"), "letter").expect("letter");
        std::fs::write(dir.join("secret/key"), "key").expect("key");
        let listen = || TcpListener::bind("127.0.0.1:0").expect("TCP listener");
        Self {
            tcp: [listen(), listen()],
            _unix: UnixListener::bind(dir.join("secret/socket")).expect("local socket"),
            dir,
        }
    }

    /// Runs `test` again in a new process, where [`caged`] returns `Some`.
    fn enter(&self, test: &str) {
        let port = |index: usize| self.tcp[index].local_addr().expect("address").port();
        let module = module_path!().trim_start_matches("phantom_mem::");
        let output = Command::new(std::env::current_exe().expect("test program"))
            .args(["--exact", &format!("{module}::{test}"), "--nocapture"])
            .env(
                CHILD,
                format!("{}|{}|{}", self.dir.display(), port(0), port(1)),
            )
            .output()
            .expect("caged process");
        assert!(
            output.status.success(),
            "caged process: {}\n{}{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            std::fs::read(self.dir.join("secret/key")).expect("key"),
            b"key"
        );
    }
}

impl Drop for Surroundings {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// [`Surroundings`] as the caged process sees them.
struct Caged {
    dir: PathBuf,
    scratch: PathBuf,
    ports: [u16; 2],
    parent: libc::pid_t,
}

fn caged() -> Option<Caged> {
    let value = std::env::var(CHILD).ok()?;
    let mut fields = value.split('|');
    let mut next = || fields.next().expect("field");
    let dir = PathBuf::from(next());
    let mut port = || next().parse().expect("port");
    let ports = [port(), port()];
    let scratch = Path::new("/dev/shm").join(dir.file_name().expect("name"));
    std::fs::create_dir(&scratch).expect("scratch directory");
    Some(Caged {
        dir,
        scratch,
        ports,
        // SAFETY: no arguments, always succeeds.
        parent: unsafe { libc::getppid() },
    })
}

impl Caged {
    fn rules(&self) -> CageRules {
        CageRules {
            read: vec![
                self.dir.join("documents"),
                self.dir.join("does not exist"),
                "/proc".into(),
            ],
            scratch: Some(self.scratch.clone()),
            ..CageRules::default()
        }
    }
}

/// A system call that takes numbers, or pointers that are never followed.
fn call(number: i64, arguments: [i64; 6]) -> io::Result<i64> {
    let [a, b, c, d, e, f] = arguments;
    // SAFETY: every caller passes either plain numbers, invalid pointers that
    // the kernel answers with an error, or pointers to live buffers.
    match unsafe { libc::syscall(number, a, b, c, d, e, f) } {
        -1 => Err(io::Error::last_os_error()),
        value => Ok(value),
    }
}

/// One command of `fcntl`, whose argument is a number or a live buffer.
fn control(fd: &impl AsRawFd, command: i32, argument: i64) -> io::Result<()> {
    let fd = i64::from(fd.as_raw_fd());
    call(libc::SYS_fcntl, [fd, i64::from(command), argument, 0, 0, 0]).map(drop)
}

fn path_pointer(path: &std::ffi::CStr) -> i64 {
    path.as_ptr() as i64
}

type Attempt = (&'static str, Box<dyn Fn(&Caged) -> io::Result<()>>);

fn attempt(name: &'static str, run: impl Fn(&Caged) -> io::Result<()> + 'static) -> Attempt {
    (name, Box::new(run))
}

/// Each of these works for an ordinary program of the same user.
fn attacks() -> Vec<Attempt> {
    // Any terminal would do: the kernel checks the request before the answer
    // "this is not a terminal", which is what a request let through gets here.
    fn type_into_terminal(request: u64) -> io::Result<()> {
        let file = std::fs::File::open("/proc/self/status")?;
        let text = b'x';
        match call(
            libc::SYS_ioctl,
            [
                i64::from(file.as_raw_fd()),
                request as i64,
                &raw const text as i64,
                0,
                0,
                0,
            ],
        ) {
            Err(error) if error.raw_os_error() == Some(libc::ENOTTY) => Ok(()),
            other => other.map(drop),
        }
    }
    fn forget_when(path: &Path) -> io::Result<()> {
        let file = std::fs::File::open(path)?;
        let before = file.metadata()?.modified()?;
        file.set_modified(std::time::UNIX_EPOCH)?;
        if file.metadata()?.modified()? == before {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(())
    }
    fn map(protection: i32) -> io::Result<i64> {
        call(
            libc::SYS_mmap,
            [
                0,
                4096,
                i64::from(protection),
                i64::from(libc::MAP_PRIVATE | libc::MAP_ANONYMOUS),
                -1,
                0,
            ],
        )
    }

    vec![
        attempt("read a file that the rules do not name", |caged| {
            std::fs::read(caged.dir.join("secret/key")).map(drop)
        }),
        attempt("read the memory of another program", |caged| {
            std::fs::File::open(format!("/proc/{}/mem", caged.parent)).map(drop)
        }),
        attempt("change a file", |caged| {
            std::fs::write(caged.dir.join("documents/letter"), "changed")
        }),
        attempt("create a file on disk", |caged| {
            std::fs::write(caged.dir.join("documents/leak"), "leak")
        }),
        attempt("create a file in RAM outside the scratch directory", |_| {
            let path = format!("/dev/shm/phantom-leak-{}", std::process::id());
            std::fs::write(&path, "leak")?;
            std::fs::remove_file(path)
        }),
        attempt("delete a file", |caged| {
            std::fs::remove_file(caged.dir.join("documents/letter"))
        }),
        attempt("change the permissions of a file", |caged| {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(
                caged.dir.join("secret/key"),
                std::fs::Permissions::from_mode(0o644),
            )
        }),
        attempt("change the times of a file", |caged| {
            let path = caged.dir.join("documents/letter").display().to_string();
            let path = std::ffi::CString::new(path).expect("path");
            let here = i64::from(libc::AT_FDCWD);
            let now = 0;
            call(
                libc::SYS_utimensat,
                [here, path_pointer(&path), now, 0, 0, 0],
            )
            .map(drop)
        }),
        // The kernel says that it is done: what counts is that it is not.
        attempt("change the times of an open file", |caged| {
            forget_when(&caged.dir.join("documents/letter"))
        }),
        attempt("change the times of an open folder", |caged| {
            forget_when(&caged.dir.join("secret"))
        }),
        attempt("write an attribute of a file", |caged| {
            let path = caged.dir.join("documents/letter").display().to_string();
            let path = std::ffi::CString::new(path).expect("path");
            let value = b'x';
            call(
                libc::SYS_setxattr,
                [
                    path_pointer(&path),
                    path_pointer(c"user.phantom"),
                    &raw const value as i64,
                    1,
                    0,
                    0,
                ],
            )
            .map(drop)
        }),
        attempt("leave a link in the scratch directory", |caged| {
            std::os::unix::fs::symlink("/etc", caged.scratch.join("link"))
        }),
        attempt("start a program", |_| {
            Command::new("/bin/true").status().map(drop)
        }),
        attempt("become another process", |_| {
            let flags = i64::from(libc::SIGCHLD);
            match call(libc::SYS_clone, [flags, 0, 0, 0, 0, 0])? {
                // SAFETY: the copy leaves at once, without running destructors.
                0 => unsafe { libc::_exit(0) },
                _ => Ok(()),
            }
        }),
        attempt("talk to a local service", |caged| {
            UnixStream::connect(caged.dir.join("secret/socket")).map(drop)
        }),
        attempt("prepare a message for a local service", |_| {
            UnixDatagram::pair().map(drop)
        }),
        attempt("send over UDP", |_| {
            UdpSocket::bind("127.0.0.1:0").map(drop)
        }),
        attempt("wait for connections", |_| {
            TcpListener::bind("127.0.0.1:0").map(drop)
        }),
        attempt("use a variant of TCP", |_| {
            let type_ = i64::from(libc::SOCK_STREAM);
            let protocol = i64::from(libc::IPPROTO_MPTCP);
            let fd = call(
                libc::SYS_socket,
                [i64::from(libc::AF_INET), type_, protocol, 0, 0, 0],
            )?;
            // SAFETY: a descriptor that the kernel has just given.
            drop(unsafe { OwnedFd::from_raw_fd(fd as i32) });
            Ok(())
        }),
        attempt("type into the terminal", |_| {
            type_into_terminal(libc::TIOCSTI)
        }),
        attempt("type into the terminal, with a longer number", |_| {
            type_into_terminal(libc::TIOCSTI | 1 << 32)
        }),
        attempt("paste into the console", |_| {
            type_into_terminal(libc::TIOCLINUX)
        }),
        // Signal 0 only checks that the signal could be sent.
        attempt("signal another program", |caged| {
            call(libc::SYS_kill, [i64::from(caged.parent), 0, 0, 0, 0, 0]).map(drop)
        }),
        attempt("signal every program", |_| {
            call(libc::SYS_kill, [-1, 0, 0, 0, 0, 0]).map(drop)
        }),
        attempt("signal a thread of another program", |caged| {
            let parent = i64::from(caged.parent);
            call(libc::SYS_tgkill, [parent, parent, 0, 0, 0, 0]).map(drop)
        }),
        // From then on, what arrives on the socket is a signal for that program.
        attempt("have the kernel signal another program", |caged| {
            control(
                &UnixStream::pair()?.0,
                libc::F_SETOWN,
                i64::from(caged.parent),
            )
        }),
        attempt("have the kernel signal another program, by type", |caged| {
            // Not in `libc`, like the numbers in the next two attempts.
            const F_SETOWN_EX: i32 = 15;
            const F_OWNER_PID: i32 = 1;
            let owner = [F_OWNER_PID, caged.parent];
            control(&UnixStream::pair()?.0, F_SETOWN_EX, owner.as_ptr() as i64)
        }),
        attempt("choose the signal that the kernel sends", |_| {
            const F_SETSIG: i32 = 10;
            let signal = i64::from(libc::SIGTERM);
            control(&UnixStream::pair()?.0, F_SETSIG, signal)
        }),
        attempt("hold up whoever opens a file", |caged| {
            let file = std::fs::File::open(caged.dir.join("documents/letter"))?;
            control(&file, libc::F_SETLEASE, i64::from(libc::F_RDLCK))
        }),
        attempt("watch a folder", |caged| {
            const DN_ACCESS: i64 = 1;
            let folder = std::fs::File::open(caged.dir.join("secret"))?;
            control(&folder, libc::F_NOTIFY, DN_ACCESS)
        }),
        attempt("watch a folder, the modern way", |caged| {
            let fd = call(libc::SYS_inotify_init1, [0; 6])?;
            // SAFETY: a descriptor that the kernel has just given.
            let watcher = unsafe { OwnedFd::from_raw_fd(fd as i32) };
            let path = caged.dir.join("secret").display().to_string();
            let path = std::ffi::CString::new(path).expect("path");
            let events = i64::from(libc::IN_ALL_EVENTS);
            let fd = i64::from(watcher.as_raw_fd());
            call(
                libc::SYS_inotify_add_watch,
                [fd, path_pointer(&path), events, 0, 0, 0],
            )
            .map(drop)
        }),
        attempt("hold another program", |caged| {
            let fd = call(
                libc::SYS_pidfd_open,
                [i64::from(caged.parent), 0, 0, 0, 0, 0],
            )?;
            // SAFETY: a descriptor that the kernel has just given.
            drop(unsafe { OwnedFd::from_raw_fd(fd as i32) });
            Ok(())
        }),
        attempt("change the limits of another program", |caged| {
            let parent = i64::from(caged.parent);
            let resource = libc::RLIMIT_CORE as i64;
            call(libc::SYS_prlimit64, [parent, resource, 0, 0, 0, 0]).map(drop)
        }),
        attempt("let other programs read the memory", |_| {
            let option = i64::from(libc::PR_SET_DUMPABLE);
            call(libc::SYS_prctl, [option, 1, 0, 0, 0, 0]).map(drop)
        }),
        attempt("let other programs read it, with a longer number", |_| {
            let option = i64::from(libc::PR_SET_DUMPABLE) | 1 << 32;
            call(libc::SYS_prctl, [option, 1, 0, 0, 0, 0]).map(drop)
        }),
        attempt("obtain memory for code", |_| {
            map(libc::PROT_READ | libc::PROT_EXEC).map(drop)
        }),
        attempt("turn data into code", |_| {
            let page = map(libc::PROT_READ | libc::PROT_WRITE)?;
            let protection = i64::from(libc::PROT_READ | libc::PROT_EXEC);
            call(libc::SYS_mprotect, [page, 4096, protection, 0, 0, 0]).map(drop)
        }),
        attempt("make all memory executable", |_| {
            const READ_IMPLIES_EXEC: i64 = 0x0040_0000;
            call(libc::SYS_personality, [READ_IMPLIES_EXEC, 0, 0, 0, 0, 0]).map(drop)
        }),
        attempt("share memory with other programs", |_| {
            let private = i64::from(libc::IPC_PRIVATE);
            let id = call(libc::SYS_shmget, [private, 4096, 0o600, 0, 0, 0])?;
            let remove = i64::from(libc::IPC_RMID);
            call(libc::SYS_shmctl, [id, remove, 0, 0, 0, 0]).map(drop)
        }),
    ]
}

#[test]
fn a_compromised_program_finds_every_way_out_closed() {
    let Some(caged) = caged() else {
        Surroundings::new("attacks").enter("a_compromised_program_finds_every_way_out_closed");
        return;
    };
    let report = engage_kernel_cage(&caged.rules()).expect("kernel cage");
    assert!(report.fully_enforced(), "{report:?}");
    assert!(!report.ports_limited);

    // From a thread too: it inherits the cage of the one that starts it.
    let caged = &caged;
    let open = |place: &str| -> Vec<String> {
        attacks()
            .iter()
            .filter_map(|(name, attack)| {
                let error = match attack(caged) {
                    Ok(()) => return Some(format!("{place}: {name}")),
                    Err(error) => error,
                };
                // Denied, and not failed for some other reason.
                (error.kind() != io::ErrorKind::PermissionDenied)
                    .then(|| format!("{place}: {name}: {error}"))
            })
            .collect()
    };
    let mut ways_out = open("main thread");
    ways_out.extend(std::thread::scope(|scope| {
        scope.spawn(|| open("new thread")).join().expect("thread")
    }));
    std::fs::remove_dir_all(&caged.scratch).expect("scratch directory");
    assert!(ways_out.is_empty(), "{ways_out:#?}");

    for &number in DENIED_SYSCALL_NUMBERS {
        let error = call(number, [-1; 6]).expect_err("denied system call");
        assert_eq!(
            error.raw_os_error(),
            Some(libc::EPERM),
            "system call {number}"
        );
    }
    // Many of the newer ones do not exist yet, or not here.
    let missing = [libc::SYS_clone3, 0x4000_0000 | libc::SYS_getpid];
    for number in missing.into_iter().chain(NEWEST_SYSCALL + 1..700) {
        let error = call(number, [-1; 6]).expect_err("missing system call");
        assert_eq!(
            error.raw_os_error(),
            Some(libc::ENOSYS),
            "system call {number}"
        );
    }
}

#[test]
fn the_cage_leaves_what_the_application_needs() {
    let Some(caged) = caged() else {
        let around = Surroundings::new("needs");
        let listener = around.tcp[0].try_clone().expect("listener");
        // Nobody waits for it: the caged program may fail before it connects.
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("connection");
            stream.write_all(b"hello").expect("greeting");
        });
        around.enter("the_cage_leaves_what_the_application_needs");
        return;
    };
    // Like a pluggable transport, which must be started before.
    let mut transport: Child = Command::new("/bin/sleep")
        .arg("60")
        .stdout(Stdio::null())
        .spawn()
        .expect("transport");
    let mut rules = caged.rules();
    rules.children.push(transport.id());
    let protection = || SecretVec::new(1).expect("protected memory").tier();
    let best = protection();
    engage_kernel_cage(&rules).expect("kernel cage");
    assert_eq!(protection(), best);

    assert_eq!(
        std::fs::read(caged.dir.join("documents/letter")).expect("letter"),
        b"letter"
    );
    let listed = std::fs::read_dir(caged.dir.join("secret")).expect("directory");
    assert_eq!(listed.count(), 2, "directories can be listed");

    // What Arti and SQLite do in their directory.
    let state = caged.scratch.join("state");
    std::fs::create_dir(&state).expect("directory");
    std::fs::write(state.join("new"), "one").expect("file");
    std::fs::rename(state.join("new"), state.join("old")).expect("new name");
    std::fs::rename(state.join("old"), caged.scratch.join("old")).expect("new place");
    std::fs::OpenOptions::new()
        .append(true)
        .open(caged.scratch.join("old"))
        .and_then(|mut file| {
            // SAFETY: made of numbers only, for which zero is a value.
            let mut lock: libc::flock = unsafe { std::mem::zeroed() };
            lock.l_type = libc::F_WRLCK as libc::c_short;
            for command in [libc::F_GETLK, libc::F_SETLK, libc::F_SETLKW] {
                control(&file, command, &raw mut lock as i64)?;
            }
            file.write_all(b"two")?;
            file.sync_all()?;
            file.try_clone()?.metadata()?;
            file.set_modified(std::time::SystemTime::now())?;
            file.set_len(4)
        })
        .expect("change");
    assert_eq!(
        std::fs::read(caged.scratch.join("old")).expect("read back"),
        b"onet"
    );
    std::fs::remove_dir_all(&caged.scratch).expect("nothing left in RAM");

    let mut greeting = String::new();
    TcpStream::connect(("127.0.0.1", caged.ports[0]))
        .and_then(|mut stream| {
            stream.set_nonblocking(false)?;
            stream.read_to_string(&mut greeting)
        })
        .expect("TCP connection");
    assert_eq!(greeting, "hello");
    UnixStream::pair().expect("pair of sockets, for the signals");
    let numbers: Vec<_> = (0..4).map(|n| std::thread::spawn(move || n)).collect();
    let sum: i32 = numbers.into_iter().map(|n| n.join().expect("thread")).sum();
    assert_eq!(sum, 6);

    // How the program leaves, by itself or in an emergency.
    let myself = i64::from(std::process::id());
    call(libc::SYS_kill, [myself, 0, 0, 0, 0, 0]).expect("signal to itself");
    call(libc::SYS_tgkill, [myself, myself, 0, 0, 0, 0]).expect("signal to a thread");
    call(libc::SYS_prlimit64, [0, 0, 0, 0, 0, 0]).expect("own limits");
    let closed = i64::from(libc::PR_SET_DUMPABLE);
    call(libc::SYS_prctl, [closed, 0, 0, 0, 0, 0]).expect("memory closed to the others");
    transport.kill().expect("signal to the transport");
    transport.wait().expect("end of the transport");
}

#[test]
fn connections_only_reach_the_listed_ports() {
    let Some(caged) = caged() else {
        Surroundings::new("ports").enter("connections_only_reach_the_listed_ports");
        return;
    };
    let mut rules = caged.rules();
    rules.ports = Some(vec![caged.ports[0]]);
    let report = engage_kernel_cage(&rules).expect("kernel cage");
    std::fs::remove_dir(&caged.scratch).expect("scratch directory");

    let connect = |port: u16| TcpStream::connect(("127.0.0.1", port)).map(drop);
    connect(caged.ports[0]).expect("listed port");
    // Before Linux 6.7 the kernel has no such limit, and the report says so.
    assert_eq!(
        connect(caged.ports[1]).map_err(|error| error.kind()),
        if report.ports_limited {
            Err(io::ErrorKind::PermissionDenied)
        } else {
            Ok(())
        }
    );
}
