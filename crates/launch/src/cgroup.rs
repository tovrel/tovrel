//! Reading what the kernel says about a workspace's cgroups.
//!
//! "Is an old container still there" and "has it stopped" are answered from
//! the cgroup tree, never from systemd's unit state and never from a list of
//! starts the launcher saved: a process can outlive both.
//!
//! Every function takes the directory of a cgroup. Anything that can't be
//! read or understood is an error, and the caller must then refuse to start
//! and must not report "stopped".

use std::fs;
use std::io::{self, Read, Write};
use std::path::Path;
use std::time::{Duration, Instant};

/// Upper bound on `cgroup.events`, in bytes. The kernel writes two short
/// lines today ("populated 0", "frozen 0"); the bound leaves room for more
/// keys without accepting an unbounded file.
const MAX_EVENTS_LEN: u64 = 4096;

/// Why a cgroup could not be judged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CgroupError {
    /// The system refused an operation.
    Io(io::ErrorKind),
    /// A file didn't have the expected content.
    Unexpected,
}

impl core::fmt::Display for CgroupError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Io(kind) => write!(f, "reading a cgroup failed: {kind}"),
            Self::Unexpected => f.write_str("a cgroup file has unexpected content"),
        }
    }
}

impl core::error::Error for CgroupError {}

impl From<io::Error> for CgroupError {
    fn from(error: io::Error) -> Self {
        Self::Io(error.kind())
    }
}

/// What is known about one cgroup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Presence {
    /// The cgroup doesn't exist.
    Gone,
    /// It exists and neither it nor anything below it has a process.
    Empty,
    /// It, or a cgroup below it, has at least one process.
    Populated,
}

impl Presence {
    /// Whether a stop can be reported: only when no process is left.
    pub fn is_stopped(self) -> bool {
        match self {
            Self::Gone | Self::Empty => true,
            Self::Populated => false,
        }
    }
}

/// Reads the `populated` line of a cgroup's `cgroup.events`. The kernel
/// counts processes in the cgroup and in everything below it.
pub fn presence(cgroup: &Path) -> Result<Presence, CgroupError> {
    let file = match fs::File::open(cgroup.join("cgroup.events")) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            // Missing file: fine only if the whole cgroup is gone. A cgroup
            // directory without the file is not a cgroup we understand.
            return match fs::symlink_metadata(cgroup) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Presence::Gone),
                Err(error) => Err(error.into()),
                Ok(_) => Err(CgroupError::Unexpected),
            };
        }
        Err(error) => return Err(error.into()),
    };
    let mut text = String::new();
    file.take(MAX_EVENTS_LEN + 1).read_to_string(&mut text)?;
    if text.len() as u64 > MAX_EVENTS_LEN {
        return Err(CgroupError::Unexpected);
    }
    parse_populated(&text)
}

fn parse_populated(events: &str) -> Result<Presence, CgroupError> {
    let mut found = None;
    for line in events.lines() {
        if let Some(value) = line.strip_prefix("populated ") {
            if found.is_some() {
                return Err(CgroupError::Unexpected);
            }
            found = Some(match value {
                "0" => Presence::Empty,
                "1" => Presence::Populated,
                _ => return Err(CgroupError::Unexpected),
            });
        }
    }
    found.ok_or(CgroupError::Unexpected)
}

/// Names of the cgroups directly inside a workspace's slice, other than
/// `own`, that have a process somewhere below them.
///
/// `own` is the caller's own unit: a supervisor is itself a process in the
/// slice. A supervisor that lost the race for the lock also shows up here
/// until it exits, which is why the caller keeps the lock and looks again
/// before it refuses.
pub fn other_populated(slice: &Path, own: &str) -> Result<Vec<String>, CgroupError> {
    let mut populated = Vec::new();
    for entry in fs::read_dir(slice)? {
        let entry = entry?;
        // cgroupfs has no links; a link here means this isn't cgroupfs.
        let kind = entry.file_type()?;
        if kind.is_symlink() {
            return Err(CgroupError::Unexpected);
        }
        if !kind.is_dir() {
            continue;
        }
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| CgroupError::Unexpected)?;
        if name == own {
            continue;
        }
        match presence(&entry.path())? {
            Presence::Populated => populated.push(name),
            // Removed between listing and reading, or empty.
            Presence::Gone | Presence::Empty => {}
        }
    }
    populated.sort();
    Ok(populated)
}

/// The process IDs in one cgroup, from `cgroup.procs`. Doesn't include
/// cgroups below it.
pub fn process_ids(cgroup: &Path) -> Result<Vec<u32>, CgroupError> {
    let text = fs::read_to_string(cgroup.join("cgroup.procs"))?;
    text.lines()
        .map(|line| {
            // Digits only: `parse` alone would also take a leading `+`.
            if line.bytes().all(|byte| byte.is_ascii_digit()) {
                line.parse().map_err(|_| CgroupError::Unexpected)
            } else {
                Err(CgroupError::Unexpected)
            }
        })
        .collect()
}

/// What is known after trying to stop a cgroup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopOutcome {
    /// No process is left. Only now may "stopped" be reported and the
    /// start's directories be cleaned up.
    Stopped,
    /// The kill was sent, but processes were still there when the wait
    /// ended. A process stuck in the kernel doesn't die at once even on
    /// `SIGKILL`. The caller reports "not yet confirmed", keeps the record of
    /// this start, and must not start another container on these files.
    Unconfirmed,
}

/// Kills every process in a cgroup and everything below it, then waits for
/// the kernel to report it empty.
///
/// Writing `1` to `cgroup.kill` sends `SIGKILL` to the whole subtree and
/// also catches processes that are being created at that moment, which
/// killing a list of process IDs can't.
///
/// `wait` is how long to look for the cgroup to empty, and `poll` how often.
/// Both come from the caller: the right wait is a measured value, and this
/// function gives none of its own. Sending the kill is not the same as
/// having stopped, so the answer is taken only from the kernel.
pub fn kill_and_confirm(
    cgroup: &Path,
    wait: Duration,
    poll: Duration,
) -> Result<StopOutcome, CgroupError> {
    if presence(cgroup)?.is_stopped() {
        return Ok(StopOutcome::Stopped);
    }
    // Opened without creating: on a real cgroup the kernel provides the
    // file, and anything else is not a cgroup this code should touch.
    match fs::OpenOptions::new()
        .write(true)
        .open(cgroup.join("cgroup.kill"))
    {
        Ok(mut file) => file.write_all(b"1")?,
        // The cgroup may have emptied and been removed in between.
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return match presence(cgroup)? {
                Presence::Gone => Ok(StopOutcome::Stopped),
                Presence::Empty | Presence::Populated => Err(CgroupError::Unexpected),
            };
        }
        Err(error) => return Err(error.into()),
    }
    let deadline = Instant::now() + wait;
    loop {
        if presence(cgroup)?.is_stopped() {
            return Ok(StopOutcome::Stopped);
        }
        let now = Instant::now();
        if now >= deadline {
            return Ok(StopOutcome::Unconfirmed);
        }
        std::thread::sleep(poll.min(deadline - now));
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU32, Ordering};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            static NEXT: AtomicU32 = AtomicU32::new(0);
            let dir = std::env::temp_dir().join(format!(
                "launch-cgroup-test-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir(&dir).unwrap();
            Self(dir)
        }

        /// A fake child cgroup with the given `cgroup.events`.
        fn child(&self, name: &str, events: &str) -> PathBuf {
            let dir = self.0.join(name);
            fs::create_dir(&dir).unwrap();
            fs::write(dir.join("cgroup.events"), events).unwrap();
            dir
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn populated_is_read_from_the_kernels_format() {
        assert_eq!(
            parse_populated("populated 0\nfrozen 0\n"),
            Ok(Presence::Empty)
        );
        assert_eq!(
            parse_populated("populated 1\nfrozen 0\n"),
            Ok(Presence::Populated)
        );
        assert_eq!(
            parse_populated("frozen 1\npopulated 1\n"),
            Ok(Presence::Populated)
        );
    }

    #[test]
    fn anything_else_is_an_error_not_empty() {
        for bad in [
            "",
            "frozen 0\n",
            "populated\n",
            "populated 2\n",
            "populated 01\n",
            "populated  0\n",
            "populated 0 \n",
            "Populated 0\n",
            " populated 0\n",
            "populated 0\npopulated 1\n",
            "populated 1\npopulated 0\n",
            "populated yes\n",
        ] {
            assert_eq!(
                parse_populated(bad),
                Err(CgroupError::Unexpected),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn only_no_processes_counts_as_stopped() {
        assert!(Presence::Gone.is_stopped());
        assert!(Presence::Empty.is_stopped());
        assert!(!Presence::Populated.is_stopped());
    }

    #[test]
    fn a_missing_cgroup_is_gone_but_a_broken_one_is_an_error() {
        let dir = TempDir::new();
        assert_eq!(presence(&dir.0.join("absent")), Ok(Presence::Gone));

        // A directory without cgroup.events isn't a cgroup we can judge.
        fs::create_dir(dir.0.join("odd")).unwrap();
        assert_eq!(presence(&dir.0.join("odd")), Err(CgroupError::Unexpected));

        let big = dir.child("big", &"x".repeat(10_000));
        assert_eq!(presence(&big), Err(CgroupError::Unexpected));

        let empty = dir.child("empty", "populated 0\nfrozen 0\n");
        assert_eq!(presence(&empty), Ok(Presence::Empty));
    }

    #[test]
    fn other_cgroups_with_processes_are_found() {
        let dir = TempDir::new();
        dir.child("own.service", "populated 1\nfrozen 0\n");
        dir.child("old.service", "populated 1\nfrozen 0\n");
        dir.child("loser.service", "populated 1\nfrozen 0\n");
        dir.child("ended.service", "populated 0\nfrozen 0\n");
        // The slice's own control files are not cgroups.
        fs::write(dir.0.join("cgroup.events"), "populated 1\nfrozen 0\n").unwrap();
        fs::write(dir.0.join("cgroup.procs"), "").unwrap();

        assert_eq!(
            other_populated(&dir.0, "own.service"),
            Ok(vec!["loser.service".to_owned(), "old.service".to_owned()])
        );
    }

    #[test]
    fn a_slice_with_only_the_caller_is_clear() {
        let dir = TempDir::new();
        dir.child("own.service", "populated 1\nfrozen 0\n");
        dir.child("ended.service", "populated 0\nfrozen 0\n");
        assert_eq!(other_populated(&dir.0, "own.service"), Ok(Vec::new()));
    }

    #[test]
    fn the_callers_own_name_must_match_exactly() {
        let dir = TempDir::new();
        dir.child("own.service", "populated 1\nfrozen 0\n");
        for almost in ["own", "own.servic", "own.service ", "OWN.service", ""] {
            assert_eq!(
                other_populated(&dir.0, almost),
                Ok(vec!["own.service".to_owned()]),
                "{almost:?}"
            );
        }
    }

    #[test]
    fn one_unreadable_cgroup_makes_the_whole_answer_an_error() {
        let dir = TempDir::new();
        dir.child("own.service", "populated 1\n");
        dir.child("ended.service", "populated 0\n");
        dir.child("odd.service", "garbage\n");
        assert_eq!(
            other_populated(&dir.0, "own.service"),
            Err(CgroupError::Unexpected)
        );
        // And so does a slice that can't be listed at all.
        assert!(other_populated(&dir.0.join("absent"), "own.service").is_err());
    }

    /// Swaps a file's content in one step, as the kernel's files change: a
    /// reader sees the old text or the new, never an empty file in between.
    /// A plain write truncates first, and a reader that came at that moment
    /// made these tests fail now and then.
    fn replace(path: &Path, text: &str) {
        let staged = path.with_extension("new");
        fs::write(&staged, text).unwrap();
        fs::rename(&staged, path).unwrap();
    }

    const SHORT: Duration = Duration::from_millis(150);
    const TICK: Duration = Duration::from_millis(5);

    #[test]
    fn a_cgroup_that_is_already_gone_or_empty_is_stopped_without_a_kill() {
        let dir = TempDir::new();
        assert_eq!(
            kill_and_confirm(&dir.0.join("absent"), SHORT, TICK),
            Ok(StopOutcome::Stopped)
        );
        let empty = dir.child("empty", "populated 0\n");
        fs::write(empty.join("cgroup.kill"), "").unwrap();
        assert_eq!(
            kill_and_confirm(&empty, SHORT, TICK),
            Ok(StopOutcome::Stopped)
        );
        assert_eq!(fs::read(empty.join("cgroup.kill")).unwrap(), b"");
    }

    /// The kill was sent, nothing died: that is "unconfirmed", never
    /// "stopped", however long the caller waits.
    #[test]
    fn processes_that_stay_are_reported_as_unconfirmed() {
        let dir = TempDir::new();
        let stuck = dir.child("stuck", "populated 1\n");
        fs::write(stuck.join("cgroup.kill"), "").unwrap();
        let before = Instant::now();
        assert_eq!(
            kill_and_confirm(&stuck, SHORT, TICK),
            Ok(StopOutcome::Unconfirmed)
        );
        assert!(before.elapsed() >= SHORT);
        assert_eq!(fs::read(stuck.join("cgroup.kill")).unwrap(), b"1");
        // No waiting at all still sends the kill and still doesn't claim
        // success.
        fs::write(stuck.join("cgroup.kill"), "").unwrap();
        assert_eq!(
            kill_and_confirm(&stuck, Duration::ZERO, TICK),
            Ok(StopOutcome::Unconfirmed)
        );
        assert_eq!(fs::read(stuck.join("cgroup.kill")).unwrap(), b"1");
    }

    #[test]
    fn stopping_is_confirmed_when_the_cgroup_empties_during_the_wait() {
        let dir = TempDir::new();
        let cgroup = dir.child("slow", "populated 1\n");
        fs::write(cgroup.join("cgroup.kill"), "").unwrap();
        let events = cgroup.join("cgroup.events");
        let flip = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(60));
            replace(&events, "populated 0\n");
        });
        assert_eq!(
            kill_and_confirm(&cgroup, Duration::from_secs(20), TICK),
            Ok(StopOutcome::Stopped)
        );
        flip.join().unwrap();
    }

    #[test]
    fn anything_unreadable_while_stopping_is_an_error_not_a_success() {
        let dir = TempDir::new();
        // No cgroup.kill: not a cgroup we know how to stop.
        let odd = dir.child("odd", "populated 1\n");
        assert_eq!(
            kill_and_confirm(&odd, SHORT, TICK),
            Err(CgroupError::Unexpected)
        );
        // The state becomes unreadable during the wait.
        let broken = dir.child("broken", "populated 1\n");
        fs::write(broken.join("cgroup.kill"), "").unwrap();
        let events = broken.join("cgroup.events");
        let flip = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(40));
            replace(&events, "garbage\n");
        });
        assert_eq!(
            kill_and_confirm(&broken, Duration::from_secs(20), TICK),
            Err(CgroupError::Unexpected)
        );
        flip.join().unwrap();
    }

    /// Against the real kernel: a service whose processes ignore the polite
    /// signal, one of them detached into its own session.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "needs root on Linux with systemd"]
    fn a_real_cgroup_is_killed_and_seen_empty() {
        use std::process::Command;

        let unit = format!("launch-cgroup-test-{}", std::process::id());
        let status = Command::new("systemd-run")
            .args(["--quiet", "--collect", "--unit", &unit, "sh", "-c"])
            .arg("trap '' TERM INT HUP; setsid sleep 600 & sleep 600 & sleep 600")
            .status()
            .unwrap();
        assert!(status.success());
        let cgroup = Path::new("/sys/fs/cgroup/system.slice").join(format!("{unit}.service"));

        // Wait for the shell to have started its children.
        let started = Instant::now();
        while process_ids(&cgroup).map(|pids| pids.len()).unwrap_or(0) < 4 {
            assert!(
                started.elapsed() < Duration::from_secs(10),
                "service didn't start"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(presence(&cgroup), Ok(Presence::Populated));
        assert_eq!(
            other_populated(cgroup.parent().unwrap(), "none")
                .map(|v| v.contains(&format!("{unit}.service"))),
            Ok(true)
        );

        let outcome = kill_and_confirm(&cgroup, Duration::from_secs(10), TICK);
        let _ = Command::new("systemctl").args(["stop", &unit]).status();
        assert_eq!(outcome, Ok(StopOutcome::Stopped));
        assert!(presence(&cgroup).unwrap().is_stopped());
    }

    #[test]
    fn process_ids_are_read_strictly() {
        let dir = TempDir::new();
        let cgroup = dir.child("c", "populated 1\n");
        fs::write(cgroup.join("cgroup.procs"), "12\n3456\n4294967295\n").unwrap();
        assert_eq!(process_ids(&cgroup), Ok(vec![12, 3456, u32::MAX]));
        fs::write(cgroup.join("cgroup.procs"), "").unwrap();
        assert_eq!(process_ids(&cgroup), Ok(Vec::new()));
        for bad in ["12\n\n", "12 13\n", "-1\n", "+1\n", "x\n", "4294967296\n"] {
            fs::write(cgroup.join("cgroup.procs"), bad).unwrap();
            assert_eq!(
                process_ids(&cgroup),
                Err(CgroupError::Unexpected),
                "{bad:?}"
            );
        }
    }
}
