//! Whether the system may copy the memory of the program to the disk.
//!
//! What is in RAM disappears with the program, unless the system had written it
//! to the swap area meanwhile: from there it can be read for a long time. It
//! happens when
//!
//! * other programs need room, and the memory used least is moved away;
//! * the computer hibernates: all of the RAM goes to that area.
//!
//! Locking pages one by one ([`crate::secret_alloc`]) stops only the first, and
//! only for those pages: messages and keys also pass through the ordinary
//! memory of the program and of its libraries.

use std::io::ErrorKind;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;

use crate::secret_alloc::{MemorySecurityTier, SecretVec, PAGE_SIZE_FALLBACK};

/// [`lock_memory`] could lock everything.
static ALL_LOCKED: AtomicBool = AtomicBool::new(false);

/// Locks in RAM as much as the system allows: everything, if the limit
/// (`ulimit -l`) is absent or does not count for this program, otherwise what
/// [`crate::secret_alloc`] asks for.
///
/// Within a limit the rest cannot be locked: the program would stop as soon as
/// it reached it. The limit in force is first raised to the highest one that
/// can be had without asking.
pub fn lock_memory() {
    #[cfg(unix)]
    {
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `getrlimit` only writes into the provided struct.
        if unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut limit) } != 0 {
            return;
        }
        limit.rlim_cur = limit.rlim_max;
        // SAFETY: `setrlimit` only reads the struct; failure is harmless and
        // leaves the current limit in place.
        let _ = unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &limit) };
        #[cfg(target_os = "linux")]
        if limit.rlim_max == libc::RLIM_INFINITY || may_lock_more_than(limit.rlim_max) {
            // Pages are locked when they are first used, and not before.
            let flags = libc::MCL_CURRENT | libc::MCL_FUTURE | libc::MCL_ONFAULT;
            // SAFETY: a number is the only argument; the content of the memory
            // stays as it is.
            let locked = unsafe { libc::mlockall(flags) } == 0;
            ALL_LOCKED.store(locked, Ordering::Relaxed);
        }
    }
}

/// Whether the limit does not count for this program, which is so if it has the
/// right to lock memory (`CAP_IPC_LOCK`). Tried on addresses that nobody uses.
#[cfg(target_os = "linux")]
fn may_lock_more_than(limit: libc::rlim_t) -> bool {
    let Some(length) = usize::try_from(limit)
        .ok()
        .and_then(|limit| limit.checked_add(PAGE_SIZE_FALLBACK))
    else {
        return false;
    };
    // SAFETY: a new mapping, away from all the others. Only this function knows
    // where it is, and nothing reads it or writes it before it is removed.
    unsafe {
        let place = libc::mmap(
            std::ptr::null_mut(),
            length,
            libc::PROT_READ,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE,
            -1,
            0,
        );
        if place == libc::MAP_FAILED {
            return false;
        }
        let locked = libc::mlock2(place, length, libc::MLOCK_ONFAULT as libc::c_uint) == 0;
        libc::munmap(place, length);
        locked
    }
}

/// Whether what the program has in RAM may end up on the disk. It can change
/// while the program runs, and is `true` where nothing can be known.
#[must_use]
pub fn may_reach_disk() -> bool {
    let Ok(areas) = std::fs::read_to_string("/proc/swaps") else {
        return true;
    };
    let stays_in_ram = || {
        ALL_LOCKED.load(Ordering::Relaxed)
            || std::fs::read_to_string("/proc/self/cgroup")
                .is_ok_and(|groups| swap_is_forbidden(&groups, Path::new("/sys/fs/cgroup")))
    };
    any_on_disk(&areas, Path::new("/sys/block")) && !(stays_in_ram() && hibernation_is_blocked())
}

/// `areas` is the content of `/proc/swaps`: a heading, then a swap area in each
/// line.
fn any_on_disk(areas: &str, devices: &Path) -> bool {
    let mut names = areas
        .lines()
        .skip(1)
        .filter_map(|line| line.split_whitespace().next());
    names.any(|name| {
        // Compressed memory is not a disk, unless it has one behind.
        let Some(device) = name
            .strip_prefix("/dev/")
            .filter(|name| name.starts_with("zram"))
        else {
            return true;
        };
        match std::fs::read_to_string(devices.join(device).join("backing_dev")) {
            Ok(disk) => disk.trim() != "none",
            Err(error) => error.kind() != ErrorKind::NotFound,
        }
    })
}

/// Whether the control group of the program, or one around it, has no right to
/// swap. `groups` is the content of `/proc/self/cgroup`.
fn swap_is_forbidden(groups: &str, root: &Path) -> bool {
    // The groups of the first version have a number and a name.
    let Some(group) = groups.lines().find_map(|line| line.strip_prefix("0::/")) else {
        return false;
    };
    Path::new(group).ancestors().any(|group| {
        std::fs::read_to_string(root.join(group).join("memory.swap.max"))
            .is_ok_and(|limit| limit.trim() == "0")
    })
}

/// Linux does not hibernate while a program holds secret memory
/// (`memfd_secret`). The vault does, and this makes sure of it.
fn hibernation_is_blocked() -> bool {
    static HELD: OnceLock<Option<SecretVec>> = OnceLock::new();
    HELD.get_or_init(|| SecretVec::new(1).ok())
        .as_ref()
        .is_some_and(|held| held.tier() == MemorySecurityTier::SecretMemfd)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    const HEADING: &str = "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n";

    /// A directory of the tests, removed at the end.
    struct Tree(std::path::PathBuf);

    impl Tree {
        fn new(name: &str, files: &[(&str, &str)]) -> Self {
            let root = std::env::temp_dir().join(format!("phantom-{name}-{}", std::process::id()));
            for (path, content) in files {
                let path = root.join(path);
                std::fs::create_dir_all(path.parent().expect("folder")).expect("create");
                std::fs::write(path, content).expect("write");
            }
            Self(root)
        }
    }

    impl Drop for Tree {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn only_compressed_memory_is_not_a_disk() {
        let devices = Tree::new(
            "swap-devices",
            &[
                ("zram0/backing_dev", "none\n"),
                ("zram1/backing_dev", "/dev/sda3\n"),
                ("zram2/size", "0\n"),
            ],
        );
        let on_disk = |names: &[&str]| {
            let line = |name: &&str| format!("{name}\t\tpartition\t8388604\t\t0\t\t-2\n");
            let areas: String = names.iter().map(line).collect();
            any_on_disk(&format!("{HEADING}{areas}"), &devices.0)
        };
        assert!(!on_disk(&[]));
        assert!(!on_disk(&["/dev/zram0", "/dev/zram2"]));
        for name in ["/dev/zram1", "/dev/sda2", "/dev/dm-1", "/swap.img", "/zram"] {
            assert!(on_disk(&[name]), "{name}");
            assert!(on_disk(&["/dev/zram0", name]), "{name}");
        }
    }

    #[test]
    fn a_group_around_the_program_may_forbid_swap() {
        let root = Tree::new(
            "swap-groups",
            &[
                ("user/memory.swap.max", "max\n"),
                ("user/no.scope/memory.swap.max", "0\n"),
                ("user/no.scope/inner/memory.swap.max", "max\n"),
                ("user/yes.scope/memory.swap.max", "1048576\n"),
            ],
        );
        let forbidden = |groups: &str| swap_is_forbidden(groups, &root.0);
        assert!(forbidden("0::/user/no.scope\n"));
        assert!(forbidden("1:name=systemd:/x\n0::/user/no.scope/inner\n"));
        for groups in [
            "0::/\n",
            "0::/user/yes.scope\n",
            "0::/user/unknown.scope\n",
            "4:memory:/user/no.scope\n",
            "",
        ] {
            assert!(!forbidden(groups), "{groups}");
        }
    }

    /// Tried for real, in child processes: it lasts until the program ends.
    #[test]
    fn everything_is_locked_unless_a_limit_counts() {
        const CHILD: &str = "PHANTOM_LOCK_CHILD";
        if let Some(who) = std::env::var_os(CHILD) {
            // SAFETY: scalar arguments only, in a process of its own.
            if who == "nobody" && unsafe { libc::geteuid() } == 0 {
                // SAFETY: as above.
                let rc = unsafe { libc::setresuid(65_534, 65_534, 65_534) };
                assert_eq!(rc, 0, "{}", std::io::Error::last_os_error());
            }
            let mut limit = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            // SAFETY: `limit` is a valid struct to write into.
            let rc = unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut limit) };
            assert_eq!(rc, 0);
            let unlimited = limit.rlim_max == libc::RLIM_INFINITY;

            lock_memory();
            let all = ALL_LOCKED.load(Ordering::Relaxed);
            if who == "nobody" {
                assert_eq!(all, unlimited);
            }
            let fresh = vec![1u8; 4 * 1024 * 1024];
            let status = std::fs::read_to_string("/proc/self/status").expect("status");
            let locked: usize = status
                .lines()
                .find_map(|line| line.strip_prefix("VmLck:"))
                .and_then(|size| size.trim().strip_suffix(" kB")?.parse().ok())
                .expect("locked memory");
            println!("as {}: {locked} kB", who.display());
            assert_eq!(locked * 1024 >= fresh.len(), all);
            return;
        }
        for who in ["the one who runs the tests", "nobody"] {
            let status = std::process::Command::new(std::env::current_exe().expect("test binary"))
                .args(["--exact", "--nocapture"])
                .arg("swap::tests::everything_is_locked_unless_a_limit_counts")
                .env(CHILD, who)
                // So small that locking everything would work within the usual
                // limit of 8 MiB, and stop the program at the next allocation.
                .env("MALLOC_ARENA_MAX", "1")
                .status()
                .expect("child");
            assert!(status.success(), "{who}: {status}");
        }
    }
}
