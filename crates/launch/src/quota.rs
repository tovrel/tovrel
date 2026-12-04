//! Disk limits for workspaces: XFS project quotas.
//!
//! All workspace files live in one XFS filesystem reserved for them, mounted
//! with project quotas. Each workspace's directory tree carries the
//! workspace's own project ID, which new files and directories inherit, and
//! each project has a limit on space and on the number of files. A workspace
//! can't change its project ID: Linux lets only the host's own user
//! namespace do that, and workspace programs never run there.
//!
//! The work is done by `xfs_quota` and `xfs_io` from xfsprogs, run with
//! fixed arguments, no shell, and paths this crate built itself.
//!
//! **Their exit status is not evidence.** `xfs_quota` exits with 0 after
//! printing that it could not do what it was asked (measured with xfsprogs
//! on Debian 13: a wrong mount path gives an error message and exit 0). So
//! every change is read back from the kernel and compared; a change that
//! can't be confirmed is an error.
//!
//! A project ID is given to a directory tree once, when the workspace is
//! created and the tree is still empty. `xfs_quota` walks the tree to do it,
//! and root must not walk a tree a workspace has written to.

use std::path::Path;
use std::process::{Command, Stdio};

const XFS_QUOTA: &str = "/usr/sbin/xfs_quota";
const XFS_IO: &str = "/usr/sbin/xfs_io";

/// XFS keeps block limits in filesystem blocks and reports them in units of
/// 1024 bytes. A limit must be a whole number of both, so that what is read
/// back is exactly what was asked for: 4096 bytes, the XFS default block
/// size.
pub const LIMIT_UNIT: u64 = 4096;

/// Why a quota operation failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuotaError {
    /// The space for workspaces is not a mounted XFS filesystem with project
    /// quotas at the configured place.
    NotAQuotaMount,
    /// A tool could not be run.
    Tool,
    /// A tool's output was not in the expected form.
    Output,
    /// The kernel doesn't show what was just set.
    NotApplied,
    /// The limit is zero or not a multiple of [`LIMIT_UNIT`].
    BadLimit,
}

impl core::fmt::Display for QuotaError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::NotAQuotaMount => "workspace space is not an XFS mount with project quotas",
            Self::Tool => "a quota tool could not be run",
            Self::Output => "a quota tool printed something unexpected",
            Self::NotApplied => "a quota setting did not take effect",
            Self::BadLimit => "disk limit is zero or not a whole number of blocks",
        })
    }
}

impl core::error::Error for QuotaError {}

/// Whether `mountinfo` (the text of `/proc/self/mountinfo`) shows an XFS
/// filesystem with project quotas mounted exactly at `mount_point`.
///
/// When several filesystems are mounted over the same place, the last line
/// is the one in effect.
pub fn is_quota_mount(mountinfo: &str, mount_point: &str) -> bool {
    let mut in_effect = None;
    for line in mountinfo.lines() {
        let Some((before, after)) = line.split_once(" - ") else {
            continue;
        };
        // Before the separator: ID, parent, device, root, mount point, ...
        if before.split(' ').nth(4) != Some(mount_point) {
            continue;
        }
        let mut after = after.split(' ');
        let kind = after.next();
        let options = after.nth(1).unwrap_or("");
        in_effect = Some(
            kind == Some("xfs")
                && options
                    .split(',')
                    .any(|option| option == "prjquota" || option == "pquota"),
        );
    }
    in_effect == Some(true)
}

/// What the kernel reports for one project.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Usage {
    /// Space in use, in bytes.
    pub bytes_used: u64,
    /// The hard limit on space, in bytes. 0 means none.
    pub bytes_limit: u64,
    /// Files and directories in use.
    pub files_used: u64,
    /// The hard limit on their number. 0 means none.
    pub files_limit: u64,
}

/// Reads one line of `xfs_quota -c "quota -p -b -i -N <id>"`:
/// device, blocks used, soft, hard, warnings, grace, files used, soft, hard,
/// warnings, grace, mount point. Blocks are in units of 1024 bytes.
fn parse_quota_line(output: &str) -> Result<Usage, QuotaError> {
    let mut lines = output.lines().filter(|line| !line.trim().is_empty());
    let (Some(line), None) = (lines.next(), lines.next()) else {
        return Err(QuotaError::Output);
    };
    let fields: Vec<&str> = line.split_ascii_whitespace().collect();
    let number = |index: usize| -> Result<u64, QuotaError> {
        let text = fields.get(index).ok_or(QuotaError::Output)?;
        if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
            return Err(QuotaError::Output);
        }
        text.parse().map_err(|_| QuotaError::Output)
    };
    let kib = |index: usize| number(index)?.checked_mul(1024).ok_or(QuotaError::Output);
    if fields.len() != 12 {
        return Err(QuotaError::Output);
    }
    Ok(Usage {
        bytes_used: kib(1)?,
        bytes_limit: kib(3)?,
        files_used: number(6)?,
        files_limit: number(8)?,
    })
}

/// Reads the project ID and the inherit flag from `xfs_io -c stat` output.
fn parse_project(output: &str) -> Result<(u32, bool), QuotaError> {
    let field = |key: &str| -> Result<&str, QuotaError> {
        let mut found = output
            .lines()
            .filter_map(|line| line.strip_prefix(key)?.strip_prefix(" = "));
        match (found.next(), found.next()) {
            (Some(value), None) => Ok(value),
            (None, _) | (Some(_), Some(_)) => Err(QuotaError::Output),
        }
    };
    let id = field("fsxattr.projid")?;
    if id.is_empty() || !id.bytes().all(|b| b.is_ascii_digit()) {
        return Err(QuotaError::Output);
    }
    let id = id.parse().map_err(|_| QuotaError::Output)?;
    // "0x80000200 [--------P-------X]": the letters name the flags that are
    // set; `P` is "new entries inherit the project ID".
    let flags = field("fsxattr.xflags")?;
    let (_, letters) = flags.split_once(" [").ok_or(QuotaError::Output)?;
    let letters = letters.strip_suffix(']').ok_or(QuotaError::Output)?;
    Ok((id, letters.contains('P')))
}

/// Runs a tool with fixed arguments and returns what it printed. Whether it
/// worked is decided by the caller from that output and from reading back,
/// not from the exit status.
fn run(program: &str, args: &[&str]) -> Result<String, QuotaError> {
    let output = Command::new(program)
        .env_clear()
        .args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map_err(|_| QuotaError::Tool)?;
    String::from_utf8(output.stdout).map_err(|_| QuotaError::Output)
}

/// The quota filesystem for workspaces, at its mount point.
#[derive(Clone, Copy, Debug)]
pub struct Quota<'a> {
    mount_point: &'a str,
}

impl<'a> Quota<'a> {
    /// Confirms that `mount_point` is an XFS mount with project quotas right
    /// now. It is checked on every use: a filesystem that isn't mounted
    /// would leave workspaces writing, without limits, to the disk below.
    pub fn at(mount_point: &'a str) -> Result<Self, QuotaError> {
        let mountinfo =
            std::fs::read_to_string("/proc/self/mountinfo").map_err(|_| QuotaError::Tool)?;
        if is_quota_mount(&mountinfo, mount_point) {
            Ok(Self { mount_point })
        } else {
            Err(QuotaError::NotAQuotaMount)
        }
    }

    /// Gives a new, still empty workspace tree its project ID, and confirms
    /// that every directory in `expect` now carries it with the inherit flag.
    pub fn assign_project(
        &self,
        top: &Path,
        expect: &[&Path],
        project: u32,
    ) -> Result<(), QuotaError> {
        let top = top.to_str().ok_or(QuotaError::Output)?;
        run(
            XFS_QUOTA,
            &[
                "-x",
                "-c",
                &format!("project -s -p {top} {project}"),
                self.mount_point,
            ],
        )?;
        for dir in expect {
            let dir = dir.to_str().ok_or(QuotaError::Output)?;
            let seen = parse_project(&run(XFS_IO, &["-r", "-c", "stat", dir])?)?;
            if seen != (project, true) {
                return Err(QuotaError::NotApplied);
            }
        }
        Ok(())
    }

    /// What the kernel reports for a project. A project with no usage and no
    /// limit is reported by the tool as nothing at all.
    pub fn usage(&self, project: u32) -> Result<Usage, QuotaError> {
        let output = run(
            XFS_QUOTA,
            &[
                "-x",
                "-c",
                &format!("quota -p -b -i -N {project}"),
                self.mount_point,
            ],
        )?;
        if output.trim().is_empty() {
            return Ok(Usage {
                bytes_used: 0,
                bytes_limit: 0,
                files_used: 0,
                files_limit: 0,
            });
        }
        parse_quota_line(&output)
    }

    /// Sets a project's hard limits and confirms them.
    pub fn set_limit(&self, project: u32, bytes: u64, files: u64) -> Result<(), QuotaError> {
        if bytes == 0 || files == 0 || !bytes.is_multiple_of(LIMIT_UNIT) {
            return Err(QuotaError::BadLimit);
        }
        self.write_limit(project, bytes, files)
    }

    /// Removes a project's limits, for a workspace that has been deleted.
    pub fn clear_limit(&self, project: u32) -> Result<(), QuotaError> {
        self.write_limit(project, 0, 0)
    }

    fn write_limit(&self, project: u32, bytes: u64, files: u64) -> Result<(), QuotaError> {
        let command = format!("limit -p bsoft=0 bhard={bytes} isoft=0 ihard={files} {project}");
        run(XFS_QUOTA, &["-x", "-c", &command, self.mount_point])?;
        let seen = self.usage(project)?;
        if (seen.bytes_limit, seen.files_limit) == (bytes, files) {
            Ok(())
        } else {
            Err(QuotaError::NotApplied)
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const MOUNTINFO: &str = "\
22 1 8:32 / / rw,relatime - ext4 /dev/sdd rw,discard,errors=remount-ro,data=ordered
170 85 7:0 / /srv/ws rw,relatime - xfs /dev/loop0 rw,inode64,logbufs=8,logbsize=32k,prjquota
171 85 7:1 / /srv/plain rw,relatime - xfs /dev/loop1 rw,inode64,noquota
172 85 7:2 / /srv/user rw,relatime - xfs /dev/loop2 rw,inode64,usrquota
173 85 8:1 / /srv/ext rw,relatime shared:1 - ext4 /dev/sda1 rw,prjquota
";

    #[test]
    fn only_an_xfs_mount_with_project_quotas_at_that_exact_place_counts() {
        assert!(is_quota_mount(MOUNTINFO, "/srv/ws"));
        for not in [
            "/srv/plain",
            "/srv/user",
            "/srv/ext",
            "/",
            "/srv",
            "/srv/ws/a",
            "/srv/w",
            "",
        ] {
            assert!(!is_quota_mount(MOUNTINFO, not), "{not:?}");
        }
        assert!(!is_quota_mount("", "/srv/ws"));
        // The older spelling of the option.
        assert!(is_quota_mount(
            "1 2 7:0 / /srv/ws rw - xfs /dev/loop0 rw,pquota\n",
            "/srv/ws"
        ));
        // An option that merely contains the word doesn't count.
        assert!(!is_quota_mount(
            "1 2 7:0 / /srv/ws rw - xfs /dev/loop0 rw,noprjquota,xprjquotax\n",
            "/srv/ws"
        ));
    }

    /// A workspace directory that isn't a mount point lies on the filesystem
    /// below. Another filesystem mounted over the right one hides it.
    #[test]
    fn the_last_mount_over_a_place_is_the_one_in_effect() {
        let covered = format!("{MOUNTINFO}180 85 8:1 / /srv/ws rw - ext4 /dev/sda1 rw\n");
        assert!(!is_quota_mount(&covered, "/srv/ws"));
        let restored = format!("{covered}181 85 7:0 / /srv/ws rw - xfs /dev/loop0 rw,prjquota\n");
        assert!(is_quota_mount(&restored, "/srv/ws"));
    }

    #[test]
    fn quota_output_is_read_as_measured() {
        let line = "/dev/loop0               10240          0      10240   00 [--------]           5          0         50   00 [--------] /var/tmp/x/mnt\n";
        assert_eq!(
            parse_quota_line(line),
            Ok(Usage {
                bytes_used: 10_485_760,
                bytes_limit: 10_485_760,
                files_used: 5,
                files_limit: 50,
            })
        );
    }

    #[test]
    fn unexpected_quota_output_is_an_error_not_a_zero() {
        let good = "/dev/loop0 10 0 20 00 [--------] 5 0 50 00 [--------] /mnt\n";
        assert!(parse_quota_line(good).is_ok());
        for bad in [
            "",
            "xfs_quota: cannot setup path for mount /x: No such device or address\n",
            "/dev/loop0 10 0 20 00 [--------] 5 0 50 00 [--------]\n",
            "/dev/loop0 10 0 20 00 [--------] 5 0 50 00 [--------] /mnt extra\n",
            "/dev/loop0 x 0 20 00 [--------] 5 0 50 00 [--------] /mnt\n",
            "/dev/loop0 10 0 -20 00 [--------] 5 0 50 00 [--------] /mnt\n",
            "/dev/loop0 10 0 +20 00 [--------] 5 0 50 00 [--------] /mnt\n",
            "/dev/loop0 10 0 20 00 [--------] 5 0 5e1 00 [--------] /mnt\n",
            "/dev/loop0 10 0 99999999999999999999 00 [--------] 5 0 50 00 [--------] /mnt\n",
            "/dev/loop0 10 0 18014398509481984 00 [--------] 5 0 50 00 [--------] /mnt\n",
        ] {
            assert_eq!(parse_quota_line(bad), Err(QuotaError::Output), "{bad:?}");
        }
        // Two lines: which one is the project's?
        assert_eq!(
            parse_quota_line(&format!("{good}{good}")),
            Err(QuotaError::Output)
        );
    }

    #[test]
    fn project_and_inherit_flag_are_read_as_measured() {
        let set = "fd.path = \"/srv/ws/a/files\"\nstat.type = directory\n\
                   fsxattr.xflags = 0x80000200 [--------P-------X]\nfsxattr.projid = 5001\n\
                   fsxattr.extsize = 0\n";
        assert_eq!(parse_project(set), Ok((5001, true)));
        let unset = "fsxattr.xflags = 0x80000000 [----------------X]\nfsxattr.projid = 0\n";
        assert_eq!(parse_project(unset), Ok((0, false)));
        // The ID alone, without the inherit flag, is not what was asked for.
        let no_inherit = "fsxattr.xflags = 0x80000000 [----------------X]\nfsxattr.projid = 5001\n";
        assert_eq!(parse_project(no_inherit), Ok((5001, false)));
    }

    #[test]
    fn unexpected_stat_output_is_an_error() {
        for bad in [
            "",
            "fsxattr.projid = 5001\n",
            "fsxattr.xflags = 0x200 [P]\n",
            "fsxattr.xflags = 0x200 [P]\nfsxattr.projid = \n",
            "fsxattr.xflags = 0x200 [P]\nfsxattr.projid = -1\n",
            "fsxattr.xflags = 0x200 [P]\nfsxattr.projid = 5001 \n",
            "fsxattr.xflags = 0x200 [P]\nfsxattr.projid = 4294967296\n",
            "fsxattr.xflags = 0x200 P\nfsxattr.projid = 5001\n",
            "fsxattr.xflags = 0x200 [P\nfsxattr.projid = 5001\n",
            "fsxattr.xflags = 0x200 [P]\nfsxattr.projid = 5001\nfsxattr.projid = 0\n",
        ] {
            assert_eq!(parse_project(bad), Err(QuotaError::Output), "{bad:?}");
        }
    }
}
