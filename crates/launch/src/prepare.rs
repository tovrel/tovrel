//! The directories of one start, and checking that they are what they should
//! be.
//!
//! Every start gets a new directory. Nothing in it is reused from an earlier
//! start, and a start directory that already exists is an error.
//!
//! ```text
//! <run root>/                     root, not writable by anyone else
//!   <workspace>/                  root, 0711
//!     <start>/                    root, 0711
//!       host/                     <core>:<workspace group 0>, 02710
//!       net/                      <network proxy>:<workspace group 0>, 02710
//!                                 (only for an open workspace)
//!       state/                    <workspace 0>:<workspace 0>, 0700
//!       bundle/                   root, 0755; config.json root, 0644
//! ```
//!
//! Why these modes:
//!
//! - `host/` and `net/` belong to the service that will create a socket
//!   there. The group is the host group behind container group 0, which the
//!   workspace's programs run with, and `02710` lets that group enter but not
//!   list, create, delete or replace. The leading `2` gives a new socket the
//!   directory's group, so the service needs neither membership of the group
//!   nor a privilege to change ownership. The service then sets its socket to
//!   `0660`.
//! - `state/` is gVisor's own directory; `runsc` runs as the workspace's
//!   container user 0 and writes there.
//! - `bundle/` and the settings in it stay root's. The workspace's processes
//!   can read them and nothing else, so even after an escape they can't
//!   change the settings a later inspection would read.
//!
//! Root writes only into directories that only root can change. Each
//! directory is created, given its owner and then its mode while its parent
//! is still root's alone, and before any service or workspace process knows
//! about it.
//!
//! Owner and mode are set through an open handle on the directory, not by
//! name. Code that later works inside a directory a workspace can write to
//! (cleaning up, deleting) must go further and open every level that way.
//!
//! This module is for Linux.

use std::fs::{self, DirBuilder};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt, fchown};
use std::path::{Path, PathBuf};

use nix::fcntl::OFlag;
use tovrel_launch_wire::{StartId, WorkspaceId};

use crate::ids::HostIds;
use crate::names::{SocketPathError, check_socket_path};

/// Mode of the per-workspace and per-start directories: root may do
/// anything; others may pass through to a directory they know the name of.
pub const PASS_THROUGH_MODE: u32 = 0o711;
/// Mode of a socket directory. See the module text.
pub const SOCKET_DIR_MODE: u32 = 0o2710;
/// Mode of gVisor's state directory.
pub const STATE_DIR_MODE: u32 = 0o700;
/// Mode of the bundle directory.
pub const BUNDLE_DIR_MODE: u32 = 0o755;
/// Mode of the settings file.
pub const CONFIG_MODE: u32 = 0o644;

const ROOT: u32 = 0;
/// The permission bits and the setuid, setgid and sticky bits.
const MODE_MASK: u32 = 0o7777;

/// The host accounts of the services that create sockets. From root's
/// configuration, never from a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServiceAccounts {
    /// The account that creates the host socket.
    pub core: u32,
    /// The account that creates the network socket.
    pub network_proxy: u32,
}

/// The directories of one start.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StartDirs {
    /// The start's own directory.
    pub start: PathBuf,
    /// Where the host socket goes.
    pub host: PathBuf,
    /// Where the network socket goes, for an open workspace.
    pub net: Option<PathBuf>,
    /// gVisor's state directory.
    pub state: PathBuf,
    /// The directory with the settings file.
    pub bundle: PathBuf,
}

/// Why preparing or checking failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrepareError {
    /// The system refused an operation.
    Io(io::ErrorKind),
    /// A directory for this start already exists. Start IDs are not reused.
    StartExists,
    /// Something is not what the layout says: wrong type, owner, group or
    /// mode. The start must not go ahead.
    Unexpected,
    /// A socket path would be too long to connect to.
    SocketPath(SocketPathError),
    /// A service account is one that must never own a socket directory:
    /// root or one of the workspace's own IDs.
    BadServiceAccount,
}

impl core::fmt::Display for PrepareError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Io(kind) => write!(f, "file operation failed: {kind}"),
            Self::StartExists => f.write_str("a directory for this start already exists"),
            Self::Unexpected => f.write_str("a directory is not as the layout requires"),
            Self::SocketPath(error) => write!(f, "{error}"),
            Self::BadServiceAccount => f.write_str("service account is not acceptable"),
        }
    }
}

impl core::error::Error for PrepareError {}

impl From<io::Error> for PrepareError {
    fn from(error: io::Error) -> Self {
        Self::Io(error.kind())
    }
}

impl From<SocketPathError> for PrepareError {
    fn from(error: SocketPathError) -> Self {
        Self::SocketPath(error)
    }
}

/// What a path must be.
#[derive(Clone, Copy)]
struct Expect {
    uid: u32,
    gid: u32,
    mode: u32,
}

fn expect_dir(path: &Path, expect: Expect) -> Result<(), PrepareError> {
    // Not following a link: a link in place of a directory is never right.
    let metadata = fs::symlink_metadata(path)?;
    let ok = metadata.is_dir()
        && metadata.uid() == expect.uid
        && metadata.gid() == expect.gid
        && metadata.mode() & MODE_MASK == expect.mode;
    if ok {
        Ok(())
    } else {
        Err(PrepareError::Unexpected)
    }
}

/// Creates a directory that must not exist yet, owned as given.
fn make_dir(path: &Path, expect: Expect) -> Result<(), PrepareError> {
    // Created closed, then handed over, then opened up: nobody else can use
    // it in between.
    DirBuilder::new().mode(0o700).create(path)?;
    // From here on through an open handle, never by name again: the handle
    // is of a directory, and opening refuses to follow a link in the last
    // place. Owner and mode are then set on that directory whatever happens
    // to the name meanwhile. (Changing an owner by name follows links.)
    let flags = OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
    let dir = fs::OpenOptions::new()
        .read(true)
        .custom_flags(flags.bits())
        .open(path)?;
    fchown(&dir, Some(expect.uid), Some(expect.gid))?;
    // After the change of owner: changing the owner may clear special bits.
    dir.set_permissions(fs::Permissions::from_mode(expect.mode))?;
    let made = dir.metadata()?;
    // And the name must still lead to the directory that was set up.
    let named = fs::symlink_metadata(path)?;
    if made.dev() != named.dev() || made.ino() != named.ino() {
        return Err(PrepareError::Unexpected);
    }
    expect_dir(path, expect)
}

/// The run root must be root's and closed to everyone else's changes;
/// otherwise nothing below it can be trusted.
fn check_run_root(run_root: &Path) -> Result<(), PrepareError> {
    let metadata = fs::symlink_metadata(run_root)?;
    let others_may_write = metadata.mode() & 0o022 != 0;
    if metadata.is_dir() && metadata.uid() == ROOT && !others_may_write {
        Ok(())
    } else {
        Err(PrepareError::Unexpected)
    }
}

fn paths(run_root: &Path, workspace: WorkspaceId, start: StartId, net: bool) -> StartDirs {
    let start_dir = run_root.join(workspace.to_string()).join(start.to_string());
    StartDirs {
        host: start_dir.join("host"),
        net: net.then(|| start_dir.join("net")),
        state: start_dir.join("state"),
        bundle: start_dir.join("bundle"),
        start: start_dir,
    }
}

fn check_accounts(ids: &HostIds, accounts: ServiceAccounts) -> Result<(), PrepareError> {
    let forbidden = [ROOT, ids.root(), ids.user(), ids.sandbox()];
    if forbidden.contains(&accounts.core) || forbidden.contains(&accounts.network_proxy) {
        return Err(PrepareError::BadServiceAccount);
    }
    Ok(())
}

fn expectations(ids: &HostIds, accounts: ServiceAccounts) -> [Expect; 5] {
    let root_pass = Expect {
        uid: ROOT,
        gid: ROOT,
        mode: PASS_THROUGH_MODE,
    };
    [
        root_pass,
        Expect {
            uid: accounts.core,
            gid: ids.root(),
            mode: SOCKET_DIR_MODE,
        },
        Expect {
            uid: accounts.network_proxy,
            gid: ids.root(),
            mode: SOCKET_DIR_MODE,
        },
        Expect {
            uid: ids.root(),
            gid: ids.root(),
            mode: STATE_DIR_MODE,
        },
        Expect {
            uid: ROOT,
            gid: ROOT,
            mode: BUNDLE_DIR_MODE,
        },
    ]
}

/// Creates the directories of a new start.
///
/// `net` says whether the workspace is open; a private workspace gets no
/// network socket directory at all.
pub fn prepare_start_dirs(
    run_root: &Path,
    workspace: WorkspaceId,
    start: StartId,
    ids: &HostIds,
    accounts: ServiceAccounts,
    net: bool,
) -> Result<StartDirs, PrepareError> {
    check_accounts(ids, accounts)?;
    check_run_root(run_root)?;
    let dirs = paths(run_root, workspace, start, net);
    // Checked before anything is created: the full host path of each socket
    // must fit. Identifiers are never shortened to make it fit.
    for dir in [Some(&dirs.host), dirs.net.as_ref()].into_iter().flatten() {
        check_socket_path(dir.join("s").as_os_str().as_encoded_bytes())?;
    }
    let [pass, host, net_dir, state, bundle] = expectations(ids, accounts);

    // The workspace's directory is shared by its starts; it may exist, but
    // then it must be exactly right.
    let workspace_dir = run_root.join(workspace.to_string());
    match make_dir(&workspace_dir, pass) {
        Ok(()) => {}
        Err(PrepareError::Io(io::ErrorKind::AlreadyExists)) => expect_dir(&workspace_dir, pass)?,
        Err(other) => return Err(other),
    }

    match make_dir(&dirs.start, pass) {
        Ok(()) => {}
        Err(PrepareError::Io(io::ErrorKind::AlreadyExists)) => {
            return Err(PrepareError::StartExists);
        }
        Err(other) => return Err(other),
    }
    make_dir(&dirs.bundle, bundle)?;
    make_dir(&dirs.state, state)?;
    make_dir(&dirs.host, host)?;
    if let Some(net_path) = &dirs.net {
        make_dir(net_path, net_dir)?;
    }
    Ok(dirs)
}

/// Mode of a workspace's own directories: its user and nobody else.
pub const WORKSPACE_DIR_MODE: u32 = 0o700;

/// The directories that hold a workspace's files. They outlive its starts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkspaceDirs {
    /// The workspace's files, mounted at the container's working directory.
    pub files: PathBuf,
    /// The workspace's temporary directory, on disk rather than in memory.
    pub tmp: PathBuf,
}

fn workspace_paths(data_root: &Path, workspace: WorkspaceId) -> (PathBuf, WorkspaceDirs) {
    let top = data_root.join(workspace.to_string());
    let dirs = WorkspaceDirs {
        files: top.join("files"),
        tmp: top.join("tmp"),
    };
    (top, dirs)
}

fn workspace_expectations(ids: &HostIds) -> (Expect, Expect) {
    (
        Expect {
            uid: ROOT,
            gid: ROOT,
            mode: PASS_THROUGH_MODE,
        },
        // Owned by the account programs run as; the group is the one they
        // run with. Other workspaces have other IDs and get nothing.
        Expect {
            uid: ids.user(),
            gid: ids.root(),
            mode: WORKSPACE_DIR_MODE,
        },
    )
}

/// Creates the directories of a new workspace. Fails if any exists: a
/// workspace is created once, and its directories are never handed to
/// another one.
///
/// The top directory stays root's, so the workspace can't rename or replace
/// its own directories. Root never opens anything inside `files` or `tmp`.
/// Disk quotas are not set here.
pub fn create_workspace_dirs(
    data_root: &Path,
    workspace: WorkspaceId,
    ids: &HostIds,
) -> Result<WorkspaceDirs, PrepareError> {
    check_run_root(data_root)?;
    let (top, dirs) = workspace_paths(data_root, workspace);
    let (pass, own) = workspace_expectations(ids);
    make_dir(&top, pass)?;
    make_dir(&dirs.files, own)?;
    make_dir(&dirs.tmp, own)?;
    Ok(dirs)
}

/// Checks a workspace's directories before a start: the top directory and
/// the two directories themselves, without looking inside them.
pub fn verify_workspace_dirs(
    data_root: &Path,
    workspace: WorkspaceId,
    ids: &HostIds,
) -> Result<WorkspaceDirs, PrepareError> {
    check_run_root(data_root)?;
    let (top, dirs) = workspace_paths(data_root, workspace);
    let (pass, own) = workspace_expectations(ids);
    expect_dir(&top, pass)?;
    // The workspace may change the mode of its own directories (it owns
    // them), so only type and ownership are required here. A directory it
    // closed completely is still its own.
    for dir in [&dirs.files, &dirs.tmp] {
        let metadata = fs::symlink_metadata(dir)?;
        if !(metadata.is_dir() && metadata.uid() == own.uid && metadata.gid() == own.gid) {
            return Err(PrepareError::Unexpected);
        }
    }
    Ok(dirs)
}

/// Writes the settings file into a start's bundle directory. Fails if it
/// exists: settings are written once per start.
pub fn write_config(dirs: &StartDirs, config: &str) -> Result<(), PrepareError> {
    let path = dirs.bundle.join("config.json");
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(CONFIG_MODE)
        .open(&path)?;
    file.write_all(config.as_bytes())?;
    // The mode given at creation is reduced by the process's umask.
    file.set_permissions(fs::Permissions::from_mode(CONFIG_MODE))?;
    file.sync_all()?;
    Ok(())
}

/// Checks the directories of a start again, right before they are used.
///
/// The socket directories are owned by services by then, which may have
/// created their sockets; this checks the directories themselves and that
/// nothing is where the layout has nothing.
pub fn verify_start_dirs(
    run_root: &Path,
    workspace: WorkspaceId,
    start: StartId,
    ids: &HostIds,
    accounts: ServiceAccounts,
    net: bool,
) -> Result<StartDirs, PrepareError> {
    check_accounts(ids, accounts)?;
    check_run_root(run_root)?;
    let dirs = paths(run_root, workspace, start, net);
    let [pass, host, net_dir, state, bundle] = expectations(ids, accounts);

    expect_dir(&run_root.join(workspace.to_string()), pass)?;
    expect_dir(&dirs.start, pass)?;
    expect_dir(&dirs.bundle, bundle)?;
    expect_dir(&dirs.state, state)?;
    expect_dir(&dirs.host, host)?;
    if let Some(net_path) = &dirs.net {
        expect_dir(net_path, net_dir)?;
    }

    // Exactly the expected entries: a `net` directory that appeared for a
    // private workspace is as wrong as a missing `host`.
    let mut expected = vec!["bundle", "host", "state"];
    if net {
        expected.push("net");
    }
    let mut found = Vec::new();
    for entry in fs::read_dir(&dirs.start)? {
        found.push(entry?.file_name());
    }
    found.sort();
    expected.sort_unstable();
    if found != expected {
        return Err(PrepareError::Unexpected);
    }

    let config = fs::symlink_metadata(dirs.bundle.join("config.json"))?;
    let config_ok = config.is_file()
        && config.uid() == ROOT
        && config.gid() == ROOT
        && config.mode() & MODE_MASK == CONFIG_MODE
        && config.nlink() == 1;
    if !config_ok {
        return Err(PrepareError::Unexpected);
    }
    Ok(dirs)
}

/// These tests create directories owned by other accounts, so they need
/// root. They are ignored by default; run them as root on a throwaway Linux
/// machine with `cargo test -- --include-ignored`.
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::ids::HostIdRange;
    use std::os::unix::fs::{chown, symlink};
    use std::sync::atomic::{AtomicU32, Ordering};

    const ACCOUNTS: ServiceAccounts = ServiceAccounts {
        core: 65_501,
        network_proxy: 65_502,
    };

    struct RunRoot(PathBuf);

    impl RunRoot {
        fn new() -> Self {
            assert!(is_root(), "these tests must run as root");
            static NEXT: AtomicU32 = AtomicU32::new(0);
            // Short, so that socket paths fit.
            let dir = PathBuf::from(format!(
                "/tmp/lp{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = fs::remove_dir_all(&dir);
            DirBuilder::new().mode(0o711).create(&dir).unwrap();
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o711)).unwrap();
            Self(dir)
        }
    }

    impl Drop for RunRoot {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn is_root() -> bool {
        fs::metadata("/proc/self")
            .map(|m| m.uid() == 0)
            .unwrap_or(false)
    }

    fn ids() -> HostIds {
        HostIdRange::new(200_000, 30).unwrap().slot(2).unwrap()
    }

    fn ws() -> WorkspaceId {
        WorkspaceId::from_bytes([0xa1; 16])
    }

    fn start(n: u8) -> StartId {
        StartId::from_bytes([n; 16])
    }

    fn stat(path: &Path) -> (u32, u32, u32) {
        let m = fs::symlink_metadata(path).unwrap();
        (m.uid(), m.gid(), m.mode() & MODE_MASK)
    }

    fn prepare(root: &RunRoot, n: u8, net: bool) -> StartDirs {
        let dirs = prepare_start_dirs(&root.0, ws(), start(n), &ids(), ACCOUNTS, net).unwrap();
        write_config(&dirs, "{}\n").unwrap();
        dirs
    }

    fn verify(root: &RunRoot, n: u8, net: bool) -> Result<StartDirs, PrepareError> {
        verify_start_dirs(&root.0, ws(), start(n), &ids(), ACCOUNTS, net)
    }

    #[test]
    #[ignore = "needs root on Linux"]
    fn an_open_start_gets_exactly_the_designed_directories() {
        let root = RunRoot::new();
        let dirs = prepare(&root, 1, true);
        let group = ids().root();

        assert_eq!(stat(&root.0.join(ws().to_string())), (0, 0, 0o711));
        assert_eq!(stat(&dirs.start), (0, 0, 0o711));
        assert_eq!(stat(&dirs.host), (ACCOUNTS.core, group, 0o2710));
        assert_eq!(
            stat(dirs.net.as_ref().unwrap()),
            (ACCOUNTS.network_proxy, group, 0o2710)
        );
        assert_eq!(stat(&dirs.state), (group, group, 0o700));
        assert_eq!(stat(&dirs.bundle), (0, 0, 0o755));
        assert_eq!(stat(&dirs.bundle.join("config.json")), (0, 0, 0o644));
        assert_eq!(verify(&root, 1, true), Ok(dirs));
    }

    #[test]
    #[ignore = "needs root on Linux"]
    fn a_private_start_has_no_network_directory() {
        let root = RunRoot::new();
        let dirs = prepare(&root, 1, false);
        assert_eq!(dirs.net, None);
        assert!(!fs::exists(dirs.start.join("net")).unwrap());
        assert_eq!(verify(&root, 1, false), Ok(dirs.clone()));

        // One that appears later must stop the start, and so must asking for
        // one that was never prepared.
        assert_eq!(
            verify(&root, 1, true).unwrap_err(),
            PrepareError::Io(io::ErrorKind::NotFound)
        );
        make_dir(
            &dirs.start.join("net"),
            Expect {
                uid: ACCOUNTS.network_proxy,
                gid: ids().root(),
                mode: SOCKET_DIR_MODE,
            },
        )
        .unwrap();
        assert_eq!(verify(&root, 1, false), Err(PrepareError::Unexpected));
    }

    #[test]
    #[ignore = "needs root on Linux"]
    fn a_start_directory_is_never_reused() {
        let root = RunRoot::new();
        prepare(&root, 1, true);
        assert_eq!(
            prepare_start_dirs(&root.0, ws(), start(1), &ids(), ACCOUNTS, true),
            Err(PrepareError::StartExists)
        );
        // Another start of the same workspace is fine and shares nothing.
        let second = prepare(&root, 2, true);
        assert!(second.start.ends_with(start(2).to_string()));
        assert_eq!(
            verify(&root, 1, true).map(|d| d.start != second.start),
            Ok(true)
        );
    }

    #[test]
    #[ignore = "needs root on Linux"]
    fn socket_paths_fit_with_full_identifiers() {
        let root = RunRoot::new();
        let dirs = prepare(&root, 1, true);
        let longest = dirs.host.join("s");
        assert!(longest.as_os_str().len() <= crate::names::SOCKET_PATH_MAX);

        // Under a deep run root the path would not fit: refuse before
        // creating anything, instead of shortening an identifier.
        let deep = root.0.join("d".repeat(40));
        DirBuilder::new().mode(0o711).create(&deep).unwrap();
        fs::set_permissions(&deep, fs::Permissions::from_mode(0o711)).unwrap();
        assert_eq!(
            prepare_start_dirs(&deep, ws(), start(3), &ids(), ACCOUNTS, true),
            Err(PrepareError::SocketPath(SocketPathError::TooLong))
        );
        assert_eq!(fs::read_dir(&deep).unwrap().count(), 0);
    }

    #[test]
    #[ignore = "needs root on Linux"]
    fn a_run_root_that_others_can_change_is_refused() {
        let root = RunRoot::new();
        for mode in [0o777, 0o775, 0o757, 0o1777] {
            fs::set_permissions(&root.0, fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(
                prepare_start_dirs(&root.0, ws(), start(1), &ids(), ACCOUNTS, true),
                Err(PrepareError::Unexpected),
                "{mode:o}"
            );
        }
        fs::set_permissions(&root.0, fs::Permissions::from_mode(0o711)).unwrap();
        chown(&root.0, Some(ACCOUNTS.core), None).unwrap();
        assert_eq!(
            prepare_start_dirs(&root.0, ws(), start(1), &ids(), ACCOUNTS, true),
            Err(PrepareError::Unexpected)
        );
        assert_eq!(fs::read_dir(&root.0).unwrap().count(), 0);
    }

    #[test]
    #[ignore = "needs root on Linux"]
    fn service_accounts_that_would_blur_identities_are_refused() {
        let root = RunRoot::new();
        let w = ids();
        for bad in [0, w.root(), w.user(), w.sandbox()] {
            for accounts in [
                ServiceAccounts {
                    core: bad,
                    ..ACCOUNTS
                },
                ServiceAccounts {
                    network_proxy: bad,
                    ..ACCOUNTS
                },
            ] {
                assert_eq!(
                    prepare_start_dirs(&root.0, ws(), start(1), &w, accounts, true),
                    Err(PrepareError::BadServiceAccount)
                );
            }
        }
        assert_eq!(fs::read_dir(&root.0).unwrap().count(), 0);
    }

    /// Each of these is something a mistake or an attacker with a service
    /// account might leave behind. The start must not go ahead.
    #[test]
    #[ignore = "needs root on Linux"]
    fn verification_notices_every_kind_of_tampering() {
        type Tamper = fn(&StartDirs);
        let cases: [(&str, Tamper); 12] = [
            ("host dir mode opened up", |d| {
                fs::set_permissions(&d.host, fs::Permissions::from_mode(0o2770)).unwrap();
            }),
            ("host dir lost its setgid bit", |d| {
                fs::set_permissions(&d.host, fs::Permissions::from_mode(0o710)).unwrap();
            }),
            ("host dir readable by the group", |d| {
                fs::set_permissions(&d.host, fs::Permissions::from_mode(0o2750)).unwrap();
            }),
            ("host dir open to others", |d| {
                fs::set_permissions(&d.host, fs::Permissions::from_mode(0o2711)).unwrap();
            }),
            ("host dir owned by the network proxy", |d| {
                chown(&d.host, Some(ACCOUNTS.network_proxy), None).unwrap();
            }),
            ("host dir with another workspace's group", |d| {
                chown(&d.host, None, Some(200_009)).unwrap();
            }),
            ("net dir owned by the workspace", |d| {
                chown(d.net.as_ref().unwrap(), Some(200_007), None).unwrap();
            }),
            ("state dir owned by root", |d| {
                chown(&d.state, Some(0), Some(0)).unwrap();
            }),
            ("bundle writable by the workspace", |d| {
                chown(&d.bundle, Some(200_006), None).unwrap();
            }),
            ("config replaced by a link", |d| {
                let config = d.bundle.join("config.json");
                fs::remove_file(&config).unwrap();
                symlink("/etc/hostname", &config).unwrap();
            }),
            ("config with a second name", |d| {
                fs::hard_link(d.bundle.join("config.json"), d.bundle.join("other")).unwrap();
            }),
            ("an extra entry in the start directory", |d| {
                fs::write(d.start.join("extra"), "x").unwrap();
            }),
        ];
        for (index, (name, tamper)) in cases.into_iter().enumerate() {
            let root = RunRoot::new();
            let n = u8::try_from(index).unwrap() + 1;
            let dirs = prepare(&root, n, true);
            assert!(
                verify(&root, n, true).is_ok(),
                "{name}: not valid before tampering"
            );
            tamper(&dirs);
            assert!(verify(&root, n, true).is_err(), "{name}: not noticed");
        }
    }

    #[test]
    #[ignore = "needs root on Linux"]
    fn a_link_in_place_of_a_directory_is_not_followed() {
        let root = RunRoot::new();
        let dirs = prepare(&root, 1, true);
        // A real directory with the right owner and mode elsewhere, and a
        // link to it where `host` should be.
        let elsewhere = root.0.join("elsewhere");
        make_dir(
            &elsewhere,
            Expect {
                uid: ACCOUNTS.core,
                gid: ids().root(),
                mode: SOCKET_DIR_MODE,
            },
        )
        .unwrap();
        fs::remove_dir(&dirs.host).unwrap();
        symlink(&elsewhere, &dirs.host).unwrap();
        assert_eq!(verify(&root, 1, true), Err(PrepareError::Unexpected));
    }

    #[test]
    #[ignore = "needs root on Linux"]
    fn an_existing_workspace_directory_must_be_exactly_right() {
        let root = RunRoot::new();
        let workspace_dir = root.0.join(ws().to_string());
        DirBuilder::new()
            .mode(0o755)
            .create(&workspace_dir)
            .unwrap();
        fs::set_permissions(&workspace_dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            prepare_start_dirs(&root.0, ws(), start(1), &ids(), ACCOUNTS, true),
            Err(PrepareError::Unexpected)
        );
        assert_eq!(fs::read_dir(&workspace_dir).unwrap().count(), 0);
    }

    #[test]
    #[ignore = "needs root on Linux"]
    fn a_workspace_gets_its_own_closed_directories_once() {
        let root = RunRoot::new();
        let w = ids();
        let dirs = create_workspace_dirs(&root.0, ws(), &w).unwrap();
        assert_eq!(stat(&root.0.join(ws().to_string())), (0, 0, 0o711));
        assert_eq!(stat(&dirs.files), (w.user(), w.root(), 0o700));
        assert_eq!(stat(&dirs.tmp), (w.user(), w.root(), 0o700));
        assert_eq!(verify_workspace_dirs(&root.0, ws(), &w), Ok(dirs.clone()));

        // Created once: a second request must not adopt what is there.
        assert_eq!(
            create_workspace_dirs(&root.0, ws(), &w),
            Err(PrepareError::Io(io::ErrorKind::AlreadyExists))
        );
        // Another workspace's IDs don't match these directories.
        let other = HostIdRange::new(200_000, 30).unwrap().slot(3).unwrap();
        assert_eq!(
            verify_workspace_dirs(&root.0, ws(), &other),
            Err(PrepareError::Unexpected)
        );
    }

    #[test]
    #[ignore = "needs root on Linux"]
    fn a_workspace_may_close_its_own_directory_but_not_swap_it() {
        let root = RunRoot::new();
        let w = ids();
        let dirs = create_workspace_dirs(&root.0, ws(), &w).unwrap();

        // The workspace owns `files` and may set any mode on it.
        fs::set_permissions(&dirs.files, fs::Permissions::from_mode(0o000)).unwrap();
        assert!(verify_workspace_dirs(&root.0, ws(), &w).is_ok());

        // A link, a file, or a directory with another owner in its place is
        // refused.
        fs::remove_dir(&dirs.tmp).unwrap();
        symlink("/etc", &dirs.tmp).unwrap();
        assert_eq!(
            verify_workspace_dirs(&root.0, ws(), &w),
            Err(PrepareError::Unexpected)
        );
        fs::remove_file(&dirs.tmp).unwrap();
        fs::write(&dirs.tmp, "x").unwrap();
        assert_eq!(
            verify_workspace_dirs(&root.0, ws(), &w),
            Err(PrepareError::Unexpected)
        );
        fs::remove_file(&dirs.tmp).unwrap();
        DirBuilder::new().mode(0o700).create(&dirs.tmp).unwrap();
        assert_eq!(
            verify_workspace_dirs(&root.0, ws(), &w),
            Err(PrepareError::Unexpected)
        );
    }

    #[test]
    #[ignore = "needs root on Linux"]
    fn the_settings_file_is_written_once_with_a_fixed_mode() {
        let root = RunRoot::new();
        let dirs = prepare_start_dirs(&root.0, ws(), start(1), &ids(), ACCOUNTS, false).unwrap();
        // Verification fails until the settings exist.
        assert!(verify(&root, 1, false).is_err());
        write_config(&dirs, "{\"a\":1}\n").unwrap();
        assert_eq!(
            fs::read(dirs.bundle.join("config.json")).unwrap(),
            b"{\"a\":1}\n"
        );
        assert_eq!(stat(&dirs.bundle.join("config.json")), (0, 0, 0o644));
        assert_eq!(
            write_config(&dirs, "other"),
            Err(PrepareError::Io(io::ErrorKind::AlreadyExists))
        );
        assert_eq!(
            fs::read(dirs.bundle.join("config.json")).unwrap(),
            b"{\"a\":1}\n"
        );
    }
}
