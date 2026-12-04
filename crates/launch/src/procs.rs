//! Checking which host IDs a process really runs with.
//!
//! After a start, every process in the container's cgroup is checked from the
//! host's side: all four user IDs and all four group IDs (real, effective,
//! saved, filesystem) must be among the workspace's own three, and there must
//! be no supplementary group. IDs seen inside the container prove nothing.
//!
//! This module reads the text of `/proc/<pid>/status` as the host's initial
//! user namespace shows it. Anything it can't read as expected is a failure.

use core::fmt;

use crate::ids::HostIds;

/// The IDs of one process, as the host sees them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessIds {
    /// Real, effective, saved and filesystem user ID.
    pub uids: [u32; 4],
    /// Real, effective, saved and filesystem group ID.
    pub gids: [u32; 4],
    /// Supplementary groups.
    pub groups: Vec<u32>,
    /// Whether the process can no longer gain privileges by running a
    /// program.
    pub no_new_privs: bool,
}

/// Why a process failed the check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Violation {
    /// The status text is not in the expected form.
    Unreadable,
    /// A user ID that isn't one of the workspace's. `0` here means host root.
    ForeignUser(u32),
    /// A group ID that isn't one of the workspace's.
    ForeignGroup(u32),
    /// The process has a supplementary group.
    SupplementaryGroup(u32),
    /// The process could still gain privileges by running a program.
    MayGainPrivileges,
}

impl fmt::Display for Violation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unreadable => f.write_str("process status can't be read"),
            Self::ForeignUser(id) => write!(f, "process uses host user ID {id}"),
            Self::ForeignGroup(id) => write!(f, "process uses host group ID {id}"),
            Self::SupplementaryGroup(id) => write!(f, "process has supplementary group {id}"),
            Self::MayGainPrivileges => f.write_str("process may still gain privileges"),
        }
    }
}

impl core::error::Error for Violation {}

/// Reads the fields the check needs from the text of `/proc/<pid>/status`.
///
/// The `Name:` line holds text the process chose, and it may contain anything
/// except a line break (the kernel escapes those). Each field is therefore
/// taken only from a line that starts with its key, and each key must appear
/// exactly once.
pub fn parse_status(status: &str) -> Result<ProcessIds, Violation> {
    let uids = four(only_line(status, "Uid:")?)?;
    let gids = four(only_line(status, "Gid:")?)?;
    let groups = only_line(status, "Groups:")?
        .split_ascii_whitespace()
        .map(id)
        .collect::<Result<Vec<u32>, Violation>>()?;
    let no_new_privs = match only_line(status, "NoNewPrivs:")?.trim() {
        "0" => false,
        "1" => true,
        _ => return Err(Violation::Unreadable),
    };
    Ok(ProcessIds {
        uids,
        gids,
        groups,
        no_new_privs,
    })
}

fn only_line<'a>(status: &'a str, key: &str) -> Result<&'a str, Violation> {
    let mut matches = status.lines().filter_map(|line| line.strip_prefix(key));
    match (matches.next(), matches.next()) {
        (Some(value), None) => Ok(value),
        (None, _) | (Some(_), Some(_)) => Err(Violation::Unreadable),
    }
}

fn four(value: &str) -> Result<[u32; 4], Violation> {
    let ids = value
        .split_ascii_whitespace()
        .map(id)
        .collect::<Result<Vec<u32>, Violation>>()?;
    <[u32; 4]>::try_from(ids).map_err(|_| Violation::Unreadable)
}

fn id(text: &str) -> Result<u32, Violation> {
    if !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(Violation::Unreadable);
    }
    text.parse().map_err(|_| Violation::Unreadable)
}

/// Checks one process of a workspace's container.
pub fn check(process: &ProcessIds, workspace: &HostIds) -> Result<(), Violation> {
    let own = [workspace.root(), workspace.user(), workspace.sandbox()];
    if let Some(&foreign) = process.uids.iter().find(|uid| !own.contains(uid)) {
        return Err(Violation::ForeignUser(foreign));
    }
    if let Some(&foreign) = process.gids.iter().find(|gid| !own.contains(gid)) {
        return Err(Violation::ForeignGroup(foreign));
    }
    if let Some(&group) = process.groups.first() {
        return Err(Violation::SupplementaryGroup(group));
    }
    if !process.no_new_privs {
        return Err(Violation::MayGainPrivileges);
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::ids::HostIdRange;

    fn workspace() -> HostIds {
        HostIdRange::new(200_000, 30).unwrap().slot(0).unwrap()
    }

    /// The shape of a real status file, shortened.
    fn status(uid: &str, gid: &str, groups: &str, no_new_privs: &str) -> String {
        format!(
            "Name:\trunsc-sandbox\nUmask:\t0022\nState:\tS (sleeping)\nTgid:\t4242\n\
             Pid:\t4242\nPPid:\t4200\nTracerPid:\t0\nUid:\t{uid}\nGid:\t{gid}\n\
             FDSize:\t64\nGroups:\t{groups}\nNStgid:\t4242\tVmPeak:\t 1234 kB\n\
             Threads:\t9\nNoNewPrivs:\t{no_new_privs}\nSeccomp:\t2\n"
        )
    }

    #[test]
    fn a_real_looking_status_is_read() {
        let text = status(
            "200002\t200002\t200002\t200002",
            "200002\t200002\t200002\t200002",
            "",
            "1",
        );
        let ids = parse_status(&text).unwrap();
        assert_eq!(ids.uids, [200_002; 4]);
        assert_eq!(ids.gids, [200_002; 4]);
        assert!(ids.groups.is_empty());
        assert!(ids.no_new_privs);
        assert_eq!(check(&ids, &workspace()), Ok(()));
    }

    #[test]
    fn each_of_the_three_ids_is_accepted() {
        for uid in [200_000u32, 200_001, 200_002] {
            let ids = ProcessIds {
                uids: [uid; 4],
                gids: [200_000; 4],
                groups: Vec::new(),
                no_new_privs: true,
            };
            assert_eq!(check(&ids, &workspace()), Ok(()));
        }
    }

    /// Host root hiding in any one of the four positions must be found. A
    /// process that entered a user namespace without switching IDs looks
    /// like this.
    #[test]
    fn host_root_in_any_position_fails() {
        for position in 0..4 {
            let mut uids = [200_000u32; 4];
            if let Some(slot) = uids.get_mut(position) {
                *slot = 0;
            }
            let ids = ProcessIds {
                uids,
                gids: [200_000; 4],
                groups: Vec::new(),
                no_new_privs: true,
            };
            assert_eq!(check(&ids, &workspace()), Err(Violation::ForeignUser(0)));

            let mut gids = [200_000u32; 4];
            if let Some(slot) = gids.get_mut(position) {
                *slot = 0;
            }
            let ids = ProcessIds {
                uids: [200_000; 4],
                gids,
                groups: Vec::new(),
                no_new_privs: true,
            };
            assert_eq!(check(&ids, &workspace()), Err(Violation::ForeignGroup(0)));
        }
    }

    #[test]
    fn a_neighbouring_workspaces_ids_fail() {
        for foreign in [199_999u32, 200_003, 65_534, 1000] {
            let ids = ProcessIds {
                uids: [200_000, 200_000, foreign, 200_000],
                gids: [200_000; 4],
                groups: Vec::new(),
                no_new_privs: true,
            };
            assert_eq!(
                check(&ids, &workspace()),
                Err(Violation::ForeignUser(foreign))
            );
        }
    }

    /// Supplementary groups are the easy thing to miss: the IDs all look
    /// right while the process still belongs to host root's group.
    #[test]
    fn any_supplementary_group_fails_even_the_workspaces_own() {
        for group in [0u32, 200_000, 27] {
            let text = status(
                "200000\t200000\t200000\t200000",
                "200000\t200000\t200000\t200000",
                &format!("{group} "),
                "1",
            );
            let ids = parse_status(&text).unwrap();
            assert_eq!(
                check(&ids, &workspace()),
                Err(Violation::SupplementaryGroup(group))
            );
        }
    }

    #[test]
    fn a_process_that_may_gain_privileges_fails() {
        let text = status(
            "200000\t200000\t200000\t200000",
            "200000\t200000\t200000\t200000",
            "",
            "0",
        );
        let ids = parse_status(&text).unwrap();
        assert_eq!(check(&ids, &workspace()), Err(Violation::MayGainPrivileges));
    }

    #[test]
    fn a_process_name_cannot_forge_a_field() {
        // The name is chosen by the process. The kernel escapes line breaks
        // in it, so it can't start a line of its own; text inside the name
        // line must not be taken for a field.
        let text = "Name:\tx Uid:\t200000\t200000\t200000\t200000\n\
                    Uid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\nGroups:\t\nNoNewPrivs:\t1\n";
        let ids = parse_status(text).unwrap();
        assert_eq!(ids.uids, [0; 4]);
        assert_eq!(check(&ids, &workspace()), Err(Violation::ForeignUser(0)));
    }

    #[test]
    fn repeated_missing_or_malformed_fields_are_unreadable() {
        let good = status(
            "200000\t200000\t200000\t200000",
            "200000\t200000\t200000\t200000",
            "",
            "1",
        );
        assert!(parse_status(&good).is_ok());

        // A second Uid line: which one is true?
        let doubled = format!("{good}Uid:\t200000\t200000\t200000\t200000\n");
        assert_eq!(parse_status(&doubled), Err(Violation::Unreadable));

        for (from, to) in [
            (
                "Uid:\t200000\t200000\t200000\t200000",
                "Uid:\t200000\t200000\t200000",
            ),
            (
                "Uid:\t200000\t200000\t200000\t200000",
                "Uid:\t200000\t200000\t200000\t200000\t200000",
            ),
            ("Uid:\t200000", "Uid:\t+200000"),
            ("Uid:\t200000", "Uid:\t-1"),
            ("Uid:\t200000", "Uid:\t4294967296"),
            ("Uid:\t200000", "Uid:\t0x30d40"),
            ("Uid:\t200000", "uid:\t200000"),
            ("Gid:\t200000", "Gid:\tnobody"),
            ("Groups:\t", "Groups:\tx"),
            ("Groups:\t", "Group:\t"),
            ("NoNewPrivs:\t1", "NoNewPrivs:\t2"),
            ("NoNewPrivs:\t1", "NoNewPrivs:\t"),
            ("NoNewPrivs:\t1", "NoNewPriv:\t1"),
        ] {
            let bad = good.replacen(from, to, 1);
            assert_ne!(bad, good, "{from:?} not found");
            assert_eq!(parse_status(&bad), Err(Violation::Unreadable), "{to:?}");
        }
        assert_eq!(parse_status(""), Err(Violation::Unreadable));
    }
}
