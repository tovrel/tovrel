//! The exclusive lock a supervisor holds for as long as its container exists.
//!
//! One lock file per workspace, created together with the workspace and left
//! in place until the workspace is deleted and all its cgroups are gone. A
//! supervisor that can't take the lock exits at once; the one that holds it
//! keeps it until the container has ended.
//!
//! The lock alone is not the check for an old container. A supervisor that
//! crashed has released its lock while its container may still run, so the
//! holder must also look at every other cgroup in the workspace's slice.
//!
//! What this module can and can't notice about a replaced lock file:
//!
//! - If the path stops pointing at the file that was locked (deleted, renamed
//!   or swapped while it is held, or between opening and locking), the holder
//!   sees it with [`WorkspaceLock::still_in_place`] and at acquisition.
//! - If the file was replaced before a supervisor opened it, while another
//!   supervisor still holds the old one, the newcomer locks the new file and
//!   sees nothing wrong. Only the cgroup check catches that case. The
//!   directory is writable by root alone, and the launcher itself never
//!   removes a lock file of an existing workspace.

use std::fs::{File, TryLockError};
use std::io;
use std::path::Path;

/// Why the lock was not obtained.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockError {
    /// The lock file doesn't exist. It is not created here.
    Missing,
    /// Another supervisor holds the lock.
    Held,
    /// The path no longer points at the file that was locked.
    Replaced,
    /// The path is not a regular file.
    NotAFile,
    /// The system refused an operation.
    Io(io::ErrorKind),
}

impl core::fmt::Display for LockError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Missing => f.write_str("lock file is missing"),
            Self::Held => f.write_str("lock is held by another supervisor"),
            Self::Replaced => f.write_str("lock file was replaced"),
            Self::NotAFile => f.write_str("lock path is not a regular file"),
            Self::Io(kind) => write!(f, "lock operation failed: {kind}"),
        }
    }
}

impl core::error::Error for LockError {}

impl From<io::Error> for LockError {
    fn from(error: io::Error) -> Self {
        let kind = error.kind();
        if kind == io::ErrorKind::NotFound {
            Self::Missing
        } else {
            Self::Io(kind)
        }
    }
}

/// A held workspace lock. Dropping it, or the process ending, releases it.
///
/// The standard library opens files with close-on-exec on Linux, so a program
/// the supervisor starts doesn't inherit the lock. A test checks this on
/// Linux; nothing may hand the file to a child on purpose.
#[derive(Debug)]
pub struct WorkspaceLock {
    file: File,
}

impl WorkspaceLock {
    /// Creates the lock file of a new workspace. Fails if it exists.
    pub fn create_file(path: &Path) -> Result<(), LockError> {
        File::create_new(path)?.sync_all()?;
        Ok(())
    }

    /// Takes the lock without waiting.
    pub fn try_acquire(path: &Path) -> Result<Self, LockError> {
        // Opened without creating: a missing lock file is an error.
        let file = File::options().read(true).write(true).open(path)?;
        if !file.metadata()?.is_file() {
            return Err(LockError::NotAFile);
        }
        match file.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => return Err(LockError::Held),
            Err(TryLockError::Error(error)) => return Err(error.into()),
        }
        let lock = Self { file };
        // The file may have been swapped between opening and locking.
        lock.still_in_place(path)?;
        Ok(lock)
    }

    /// Checks that `path` still points at the locked file.
    pub fn still_in_place(&self, path: &Path) -> Result<(), LockError> {
        let at_path = match std::fs::symlink_metadata(path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Err(LockError::Replaced);
            }
            Err(error) => return Err(error.into()),
        };
        if !at_path.is_file() {
            return Err(LockError::Replaced);
        }
        if same_file(&self.file.metadata()?, &at_path) {
            Ok(())
        } else {
            Err(LockError::Replaced)
        }
    }
}

#[cfg(unix)]
fn same_file(held: &std::fs::Metadata, at_path: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    held.dev() == at_path.dev() && held.ino() == at_path.ino()
}

/// Windows doesn't let an open file be deleted or replaced, and the launcher
/// doesn't run there; this exists so the rest of the crate can be tested.
#[cfg(not(unix))]
fn same_file(_held: &std::fs::Metadata, _at_path: &std::fs::Metadata) -> bool {
    true
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU32, Ordering};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            static NEXT: AtomicU32 = AtomicU32::new(0);
            let dir = std::env::temp_dir().join(format!(
                "launch-lock-test-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir(&dir).unwrap();
            Self(dir)
        }

        fn lock_path(&self) -> PathBuf {
            self.0.join("w.lock")
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn only_one_holder_at_a_time() {
        let dir = TempDir::new();
        let path = dir.lock_path();
        WorkspaceLock::create_file(&path).unwrap();

        let first = WorkspaceLock::try_acquire(&path).unwrap();
        assert_eq!(
            WorkspaceLock::try_acquire(&path).unwrap_err(),
            LockError::Held
        );
        assert_eq!(
            WorkspaceLock::try_acquire(&path).unwrap_err(),
            LockError::Held
        );
        first.still_in_place(&path).unwrap();

        drop(first);
        let second = WorkspaceLock::try_acquire(&path).unwrap();
        assert_eq!(
            WorkspaceLock::try_acquire(&path).unwrap_err(),
            LockError::Held
        );
        drop(second);
    }

    #[test]
    fn a_failed_attempt_does_not_disturb_the_holder() {
        let dir = TempDir::new();
        let path = dir.lock_path();
        WorkspaceLock::create_file(&path).unwrap();
        let holder = WorkspaceLock::try_acquire(&path).unwrap();
        for _ in 0..50 {
            assert_eq!(
                WorkspaceLock::try_acquire(&path).unwrap_err(),
                LockError::Held
            );
        }
        holder.still_in_place(&path).unwrap();
    }

    #[test]
    fn many_threads_race_and_one_wins() {
        let dir = TempDir::new();
        let path = dir.lock_path();
        WorkspaceLock::create_file(&path).unwrap();
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(16));
        let handles: Vec<_> = (0..16)
            .map(|_| {
                let (path, barrier) = (path.clone(), barrier.clone());
                std::thread::spawn(move || {
                    barrier.wait();
                    let result = WorkspaceLock::try_acquire(&path);
                    // Keep it until everyone has tried.
                    std::thread::sleep(std::time::Duration::from_millis(300));
                    result.is_ok()
                })
            })
            .collect();
        let winners = handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .filter(|won| *won)
            .count();
        assert_eq!(winners, 1);
    }

    #[test]
    fn a_missing_lock_file_is_an_error_and_is_not_created() {
        let dir = TempDir::new();
        let path = dir.lock_path();
        assert_eq!(
            WorkspaceLock::try_acquire(&path).unwrap_err(),
            LockError::Missing
        );
        assert!(!std::fs::exists(&path).unwrap());
    }

    #[test]
    fn the_lock_file_of_a_workspace_is_created_once() {
        let dir = TempDir::new();
        let path = dir.lock_path();
        WorkspaceLock::create_file(&path).unwrap();
        assert!(WorkspaceLock::create_file(&path).is_err());
    }

    #[test]
    fn a_directory_is_not_a_lock() {
        let dir = TempDir::new();
        let path = dir.lock_path();
        std::fs::create_dir(&path).unwrap();
        assert!(WorkspaceLock::try_acquire(&path).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn the_holder_notices_a_deleted_or_replaced_file() {
        let dir = TempDir::new();
        let path = dir.lock_path();
        WorkspaceLock::create_file(&path).unwrap();
        let holder = WorkspaceLock::try_acquire(&path).unwrap();

        std::fs::remove_file(&path).unwrap();
        assert_eq!(
            holder.still_in_place(&path).unwrap_err(),
            LockError::Replaced
        );

        // A new file under the same name is a different lock.
        WorkspaceLock::create_file(&path).unwrap();
        assert_eq!(
            holder.still_in_place(&path).unwrap_err(),
            LockError::Replaced
        );

        // This is the case the module can't catch from the newcomer's side:
        // it locks the new file while the old one is still held. The cgroup
        // check has to stop it. The test pins the behaviour down so that
        // nobody takes the lock for more than it is.
        let newcomer = WorkspaceLock::try_acquire(&path).unwrap();
        newcomer.still_in_place(&path).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_in_place_of_the_lock_is_noticed() {
        let dir = TempDir::new();
        let path = dir.lock_path();
        WorkspaceLock::create_file(&path).unwrap();
        let holder = WorkspaceLock::try_acquire(&path).unwrap();

        let moved = dir.0.join("moved");
        std::fs::rename(&path, &moved).unwrap();
        std::os::unix::fs::symlink(&moved, &path).unwrap();
        // The link leads to the very file that is locked, but the path itself
        // is no longer that file.
        assert_eq!(
            holder.still_in_place(&path).unwrap_err(),
            LockError::Replaced
        );
    }

    /// A program started by the supervisor must not inherit the lock.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_lock_is_not_inherited_by_started_programs() {
        use std::os::fd::AsRawFd;

        let dir = TempDir::new();
        let path = dir.lock_path();
        WorkspaceLock::create_file(&path).unwrap();
        let holder = WorkspaceLock::try_acquire(&path).unwrap();
        let fd = holder.file.as_raw_fd();

        // The kernel's own view of the descriptor's flags (octal).
        let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{fd}")).unwrap();
        let flags = info
            .lines()
            .find_map(|line| line.strip_prefix("flags:"))
            .map(|value| u32::from_str_radix(value.trim(), 8).unwrap())
            .unwrap();
        const O_CLOEXEC: u32 = 0o2000000;
        assert_ne!(flags & O_CLOEXEC, 0, "flags {flags:o}");

        // And in practice: a child sees no descriptor for the lock file, and
        // once the holder is gone the lock is free although the child lives.
        let child = std::process::Command::new("sh")
            .arg("-c")
            .arg("ls -l /proc/self/fd; sleep 2")
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        drop(holder);
        let again = WorkspaceLock::try_acquire(&path);
        let output = child.wait_with_output().unwrap();
        let listing = String::from_utf8_lossy(&output.stdout);
        assert!(!listing.contains("w.lock"), "{listing}");
        assert!(again.is_ok());
    }
}
