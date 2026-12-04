//! Giving up host root.
//!
//! systemd starts the supervisor as root. Before it starts gVisor it must
//! stop being root on the host, in this order. Entering a user namespace is
//! not enough: the process would still be user 0 on the host and keep root's
//! supplementary groups.
//!
//! 1. Confirm the process has one thread. Linux refuses to move a
//!    multi-threaded process into a new user namespace, and the steps below
//!    change the calling thread only.
//! 2. Clear the supplementary groups.
//! 3. Enter a private mount namespace and stop mount changes from flowing
//!    back to the host. Fixed mounts that need host root belong here, before
//!    the next step; there are none yet.
//! 4. Start a short-lived helper while still root, enter a new user
//!    namespace, and let the helper write `setgroups=deny` and the ID
//!    mappings from outside. Wait until the helper has exited.
//! 5. Switch every user and group ID (real, effective, saved; the filesystem
//!    IDs follow) to the container's 0, which is the workspace's first host
//!    ID, and forbid gaining privileges by running a program.
//! 6. Remove from the capability bounding set everything gVisor doesn't
//!    need, then check the result against the kernel's own account of the
//!    process.
//!
//! Only after all six succeed may the caller start `runsc`, as a child that
//! it waits for; it must not replace itself with `exec`.
//!
//! The helper is this same executable, started again with one fixed
//! argument. It takes the process to map from its own parent and the first
//! host ID from its standard input, so nothing about it can be steered from
//! a command line.
//!
//! No `unsafe` is used. See the manifest for why two crates are needed.

use std::fs;
use std::io::{Read, Write};
use std::process::{Command, Stdio};

use nix::mount::{MsFlags, mount};
use nix::sched::{CloneFlags, unshare};
use nix::sys::prctl::set_no_new_privs;
use nix::unistd::{Gid, Uid, setgroups, setresgid, setresuid};
use rustix::thread::{
    CapabilitySet, CapabilitySets, remove_capability_from_bounding_set, set_capabilities,
};

use crate::ids::HostIds;

/// The one argument that makes the executable act as the mapping helper.
pub const MAP_HELPER_ARG: &str = "map-helper";

/// The capabilities left in the bounding set, by their Linux numbers. They
/// are valid only inside the workspace's user namespace, where they reach
/// nothing but files owned by the workspace's three IDs.
///
/// - `runsc` needs these to build its sandbox (measured on
///   `release-20261130.0`): `CAP_SETGID` 6, `CAP_SETUID` 7,
///   `CAP_SYS_CHROOT` 18, `CAP_SYS_ADMIN` 21.
/// - gVisor's file proxy needs these to act on files for the container user,
///   which is a different host ID from its own: `CAP_CHOWN` 0,
///   `CAP_DAC_OVERRIDE` 1, `CAP_DAC_READ_SEARCH` 2, `CAP_FOWNER` 3,
///   `CAP_FSETID` 4. Without `CAP_CHOWN` and `CAP_DAC_OVERRIDE` the
///   container user can't create a file in its own directory (measured); the
///   other three are the rest of the set the file proxy keeps for itself.
///
/// A new gVisor version may need a different set; measure again on upgrade.
pub const KEPT_CAPABILITIES: [u32; 9] = [0, 1, 2, 3, 4, 6, 7, 18, 21];

/// The bounding set after step 6, as the kernel prints it in `CapBnd`.
pub fn kept_capability_mask() -> u64 {
    KEPT_CAPABILITIES
        .iter()
        .fold(0, |mask, capability| mask | (1u64 << capability))
}

/// Which step failed. After any failure the process must exit; it is in a
/// half-changed state that nothing should be started from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DropError {
    /// The process has more than one thread, or the count can't be read.
    NotSingleThreaded,
    /// Clearing the supplementary groups failed.
    ClearGroups,
    /// Entering or isolating the mount namespace failed.
    MountNamespace,
    /// The helper could not be started.
    StartHelper,
    /// Entering the user namespace failed.
    UserNamespace,
    /// The helper did not report success, or did not exit cleanly.
    Mapping,
    /// Switching the user and group IDs failed.
    SwitchIds,
    /// Forbidding new privileges failed.
    NoNewPrivileges,
    /// Shrinking the capability bounding set failed, or the kernel has more
    /// capabilities than this code knows how to count.
    Capabilities,
    /// The kernel's account of the process is not what the steps should
    /// have produced.
    Check(&'static str),
    /// The helper was started wrongly: bad input, or it could not write a
    /// mapping.
    Helper,
}

impl core::fmt::Display for DropError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NotSingleThreaded => f.write_str("process is not single-threaded"),
            Self::ClearGroups => f.write_str("clearing supplementary groups failed"),
            Self::MountNamespace => f.write_str("entering a private mount namespace failed"),
            Self::StartHelper => f.write_str("starting the mapping helper failed"),
            Self::UserNamespace => f.write_str("entering a user namespace failed"),
            Self::Mapping => f.write_str("writing the ID mappings failed"),
            Self::SwitchIds => f.write_str("switching user and group IDs failed"),
            Self::NoNewPrivileges => f.write_str("forbidding new privileges failed"),
            Self::Capabilities => f.write_str("shrinking the capability bounding set failed"),
            Self::Check(what) => write!(f, "check after giving up root failed: {what}"),
            Self::Helper => f.write_str("mapping helper failed"),
        }
    }
}

impl core::error::Error for DropError {}

/// One field of `/proc/self/status`, with its whitespace normalised. The key
/// must appear exactly once.
fn status_field(key: &str) -> Option<String> {
    let text = fs::read_to_string("/proc/self/status").ok()?;
    let mut found = text.lines().filter_map(|line| line.strip_prefix(key));
    match (found.next(), found.next()) {
        (Some(value), None) => Some(value.split_ascii_whitespace().collect::<Vec<_>>().join(" ")),
        (None, _) | (Some(_), Some(_)) => None,
    }
}

/// A mapping file with its whitespace normalised, one line per entry.
fn normalised(path: &str) -> Option<String> {
    let text = fs::read_to_string(path).ok()?;
    let mut out = String::new();
    for line in text.lines() {
        out.push_str(&line.split_ascii_whitespace().collect::<Vec<_>>().join(" "));
        out.push('\n');
    }
    Some(out)
}

/// Longest answer accepted from the helper: `ok` and a line break.
const HELPER_ANSWER: &[u8] = b"ok\n";

/// Gives up host root for the calling process. See the module text.
///
/// On success the process is the container's user 0 (the workspace's first
/// host ID) inside a new user namespace, with no supplementary groups, no way
/// to gain privileges through a program, and a bounding set of
/// [`KEPT_CAPABILITIES`].
pub fn drop_host_root(ids: &HostIds) -> Result<(), DropError> {
    // 1
    if status_field("Threads:").as_deref() != Some("1") {
        return Err(DropError::NotSingleThreaded);
    }
    // 2
    setgroups(&[]).map_err(|_| DropError::ClearGroups)?;
    // 3
    unshare(CloneFlags::CLONE_NEWNS).map_err(|_| DropError::MountNamespace)?;
    mount(
        None::<&str>,
        "/",
        None::<&str>,
        MsFlags::MS_REC | MsFlags::MS_SLAVE,
        None::<&str>,
    )
    .map_err(|_| DropError::MountNamespace)?;
    // 4. The helper starts now, as root in the old user namespace, and waits
    // for its input. It inherits nothing but its two pipes: the standard
    // library opens files close-on-exec, and the environment is cleared.
    let mut helper = Command::new("/proc/self/exe")
        .arg(MAP_HELPER_ARG)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| DropError::StartHelper)?;
    let entered = unshare(CloneFlags::CLONE_NEWUSER);
    // Whatever happened, give the helper its input (or end of input) and
    // collect it, so that no root process is left behind.
    let told = match (&entered, helper.stdin.take()) {
        (Ok(()), Some(mut stdin)) => stdin
            .write_all(format!("{}\n", ids.root()).as_bytes())
            .is_ok(),
        (Ok(()), None) | (Err(_), _) => false,
    };
    let mut answer = Vec::new();
    let read = match helper.stdout.take() {
        Some(stdout) => stdout
            .take(HELPER_ANSWER.len() as u64 + 1)
            .read_to_end(&mut answer)
            .is_ok(),
        None => false,
    };
    let exited_cleanly = helper
        .wait()
        .map(|status| status.success())
        .unwrap_or(false);
    entered.map_err(|_| DropError::UserNamespace)?;
    if !(told && read && exited_cleanly && answer == HELPER_ANSWER) {
        return Err(DropError::Mapping);
    }
    // 5. Group first: after the user ID changes, the right to change groups
    // is gone in the old namespace's terms.
    let (uid, gid) = (Uid::from_raw(0), Gid::from_raw(0));
    setresgid(gid, gid, gid).map_err(|_| DropError::SwitchIds)?;
    setresuid(uid, uid, uid).map_err(|_| DropError::SwitchIds)?;
    set_no_new_privs().map_err(|_| DropError::NoNewPrivileges)?;
    // 6
    let last: u32 = fs::read_to_string("/proc/sys/kernel/cap_last_cap")
        .ok()
        .and_then(|text| text.trim().parse().ok())
        .ok_or(DropError::Capabilities)?;
    if last >= u64::BITS {
        return Err(DropError::Capabilities);
    }
    for capability in (0..=last).filter(|c| !KEPT_CAPABILITIES.contains(c)) {
        remove_capability_from_bounding_set(CapabilitySet::from_bits_retain(1 << capability))
            .map_err(|_| DropError::Capabilities)?;
    }
    check_after_drop(ids)
}

/// Compares the kernel's account of this process with what the steps should
/// have produced. Inside the new namespace the workspace's first host ID
/// shows as 0.
fn check_after_drop(ids: &HostIds) -> Result<(), DropError> {
    let expectations = [
        ("Threads:", "1".to_owned(), "thread count"),
        ("Uid:", "0 0 0 0".to_owned(), "user IDs"),
        ("Gid:", "0 0 0 0".to_owned(), "group IDs"),
        ("Groups:", String::new(), "supplementary groups"),
        ("NoNewPrivs:", "1".to_owned(), "no-new-privileges flag"),
        (
            "CapBnd:",
            format!("{:016x}", kept_capability_mask()),
            "capability bounding set",
        ),
    ];
    for (key, expected, what) in expectations {
        if status_field(key).as_deref() != Some(expected.as_str()) {
            return Err(DropError::Check(what));
        }
    }
    if normalised("/proc/self/setgroups").as_deref() != Some("deny\n") {
        return Err(DropError::Check("setgroups is not denied"));
    }
    let map = ids.id_map();
    if normalised("/proc/self/uid_map").as_deref() != Some(map.as_str()) {
        return Err(DropError::Check("user ID mapping"));
    }
    if normalised("/proc/self/gid_map").as_deref() != Some(map.as_str()) {
        return Err(DropError::Check("group ID mapping"));
    }
    Ok(())
}

/// Gives up the capabilities the calling process itself still holds.
///
/// After [`drop_host_root`] the supervisor has every capability inside its
/// user namespace; `runsc` needs to inherit that. Once `runsc` is running,
/// the supervisor only waits, so it keeps none. Call this after starting the
/// child, never before: a program started without them could not regain them.
pub fn drop_own_capabilities() -> Result<(), DropError> {
    let none = CapabilitySet::empty();
    set_capabilities(
        None,
        CapabilitySets {
            effective: none,
            permitted: none,
            inheritable: none,
        },
    )
    .map_err(|_| DropError::Capabilities)?;
    for key in ["CapEff:", "CapPrm:", "CapInh:"] {
        if status_field(key).as_deref() != Some("0000000000000000") {
            return Err(DropError::Check("own capabilities"));
        }
    }
    Ok(())
}

/// Longest input the helper reads: a `u32` in decimal and a line break.
const HELPER_INPUT_MAX: u64 = 11;

/// The body of the mapping helper. Call it when the executable is started
/// with [`MAP_HELPER_ARG`] as its only argument, and exit with its result.
///
/// It reads the workspace's first host ID from standard input. Input arrives
/// only once the parent has entered its new user namespace. It then denies
/// `setgroups` for that namespace and writes the three-line mappings: `deny`
/// must be written first, the kernel refuses the other order. The process it
/// maps is always its own parent.
pub fn map_helper() -> Result<(), DropError> {
    let mut input = String::new();
    std::io::stdin()
        .take(HELPER_INPUT_MAX + 1)
        .read_to_string(&mut input)
        .map_err(|_| DropError::Helper)?;
    let digits = input.strip_suffix('\n').ok_or(DropError::Helper)?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(DropError::Helper);
    }
    let first: u32 = digits.parse().map_err(|_| DropError::Helper)?;
    let ids = HostIds::from_first(first).ok_or(DropError::Helper)?;

    let parent = std::os::unix::process::parent_id();
    let map = ids.id_map();
    for (file, content) in [
        ("setgroups", "deny"),
        ("uid_map", map.as_str()),
        ("gid_map", map.as_str()),
    ] {
        fs::write(format!("/proc/{parent}/{file}"), content).map_err(|_| DropError::Helper)?;
    }
    std::io::stdout()
        .write_all(HELPER_ANSWER)
        .map_err(|_| DropError::Helper)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_kept_set_is_the_nine_measured_capabilities() {
        // CHOWN, DAC_OVERRIDE, DAC_READ_SEARCH, FOWNER, FSETID, SETGID,
        // SETUID, SYS_CHROOT, SYS_ADMIN.
        assert_eq!(kept_capability_mask(), 0x0000_0000_0024_00df);
        let mut sorted = KEPT_CAPABILITIES;
        sorted.sort_unstable();
        assert_eq!(sorted, KEPT_CAPABILITIES);
        // Nothing that would matter outside a user namespace slipped in:
        // no raw network, no module loading, no ptrace, no setpcap.
        for dangerous in [8, 12, 13, 16, 19] {
            assert!(!KEPT_CAPABILITIES.contains(&dangerous));
        }
    }
}
