//! The launcher's operations, joined from the parts in this crate.
//!
//! Five operations run as root, each in its own short-lived process, on
//! behalf of a request that names only a workspace, a start and an installed
//! image:
//!
//! - **create** records the workspace, gives it IDs and makes its
//!   directories and its lock file;
//! - **prepare** makes the directories of one start and writes the fixed
//!   container settings;
//! - **start** asks systemd to run the supervisor in the workspace's slice,
//!   then looks at every process of the start from the host's side. Only
//!   when all of them pass is the start recorded as started; otherwise it is
//!   killed and recorded as failed;
//! - **stop** kills the start's cgroup and reports "stopped" only when the
//!   kernel shows it empty;
//! - **supervise** is what systemd runs. See [`Launcher::supervise`].
//!
//! Further operations: query, list, set image and delete.
//!
//! Further operations: set a disk limit (XFS project quotas, see `quota`).
//!
//! Not here yet: resource limits on the unit (their values need a source
//! first), and checking the image and the gVisor files against recorded
//! hashes.

use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tovrel_launch_wire::{ImageId, StartId, WorkspaceId};

use crate::cgroup::{self, CgroupError, StopOutcome};
use crate::config::{Config, ConfigError};
use crate::ids::HostIds;
use crate::lock::{LockError, WorkspaceLock};
use crate::names;
use crate::prepare::{
    self, PrepareError, ServiceAccounts, StartDirs, WorkspaceDirs, create_workspace_dirs,
    prepare_start_dirs, verify_start_dirs, verify_workspace_dirs,
};
use crate::privdrop::{DropError, drop_host_root, drop_own_capabilities};
use crate::procs::{self, Violation};
use crate::quota::{Quota, QuotaError, Usage};
use crate::record::{LastStart, Record, StartOutcome, WorkspaceState};
use crate::spec::{Layout, LayoutError, oci_config, runsc_args};
use crate::store::{Store, StoreError};

/// Where the kernel shows cgroups. systemd mounts the unified hierarchy
/// here.
const CGROUP_ROOT: &str = "/sys/fs/cgroup";

/// How often a wait looks again. It only trades a little processor time for
/// noticing sooner; no decision depends on its value.
const POLL: Duration = Duration::from_millis(10);

/// Why an operation did not go through.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpError {
    /// The configuration could not be used.
    Config(ConfigError),
    /// The records could not be used.
    Store(StoreError),
    /// A directory was not as required.
    Prepare(PrepareError),
    /// The workspace lock was not obtained or is no longer in place.
    Lock(LockError),
    /// A cgroup could not be judged.
    Cgroup(CgroupError),
    /// A path could not go into the container settings.
    Layout(LayoutError),
    /// Giving up host root failed.
    Drop(DropError),
    /// A disk limit could not be set or confirmed.
    Quota(QuotaError),
    /// A process of the start is not what it must be.
    Violation(Violation),
    /// The system refused an operation.
    Io(io::ErrorKind),
    /// The request doesn't fit the state of the workspace. The text says
    /// which rule refused it.
    Refused(&'static str),
}

impl core::fmt::Display for OpError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Config(e) => write!(f, "{e}"),
            Self::Store(e) => write!(f, "{e}"),
            Self::Prepare(e) => write!(f, "{e}"),
            Self::Lock(e) => write!(f, "{e}"),
            Self::Cgroup(e) => write!(f, "{e}"),
            Self::Layout(e) => write!(f, "{e}"),
            Self::Drop(e) => write!(f, "{e}"),
            Self::Quota(e) => write!(f, "{e}"),
            Self::Violation(e) => write!(f, "{e}"),
            Self::Io(kind) => write!(f, "operation failed: {kind}"),
            Self::Refused(why) => write!(f, "refused: {why}"),
        }
    }
}

impl core::error::Error for OpError {}

macro_rules! from_error {
    ($($source:ty => $variant:ident),* $(,)?) => {$(
        impl From<$source> for OpError {
            fn from(error: $source) -> Self {
                Self::$variant(error)
            }
        }
    )*};
}

from_error!(
    ConfigError => Config,
    StoreError => Store,
    PrepareError => Prepare,
    LockError => Lock,
    CgroupError => Cgroup,
    LayoutError => Layout,
    DropError => Drop,
    Violation => Violation,
    QuotaError => Quota,
);

impl From<io::Error> for OpError {
    fn from(error: io::Error) -> Self {
        Self::Io(error.kind())
    }
}

/// The launcher with its configuration and records.
#[derive(Debug)]
pub struct Launcher {
    config: Config,
    store: Store,
}

fn now_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}

fn utf8(path: &Path) -> Result<&str, OpError> {
    path.to_str().ok_or(OpError::Refused("path is not text"))
}

/// A regular file that belongs to root and that nobody else can write.
fn expect_root_file(path: &Path) -> Result<(), OpError> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.is_file() && metadata.uid() == 0 && metadata.mode() & 0o022 == 0 {
        Ok(())
    } else {
        Err(OpError::Refused("file is not root's alone"))
    }
}

/// Waits for a child with a limit. A child that outlives it is killed.
fn wait_with_limit(mut child: std::process::Child, limit: Duration) -> Result<bool, OpError> {
    let deadline = Instant::now() + limit;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status.success());
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(OpError::Io(io::ErrorKind::TimedOut));
        }
        std::thread::sleep(POLL);
    }
}

impl Launcher {
    /// Loads root's configuration from its fixed place and opens the records.
    pub fn open() -> Result<Self, OpError> {
        Self::with_config(Config::load()?)
    }

    fn with_config(config: Config) -> Result<Self, OpError> {
        let store = Store::open(&config.record_dir, config.range, config.project_id_first)?;
        Ok(Self { config, store })
    }

    fn accounts(&self) -> ServiceAccounts {
        ServiceAccounts {
            core: self.config.core_uid,
            network_proxy: self.config.network_proxy_uid,
        }
    }

    fn ids(&self, record: &Record) -> Result<HostIds, OpError> {
        self.config
            .range
            .slot(record.slot)
            .ok_or(OpError::Store(StoreError::Inconsistent))
    }

    fn lock_path(&self, workspace: WorkspaceId) -> PathBuf {
        Path::new(&self.config.record_dir)
            .join("locks")
            .join(format!("{workspace}.lock"))
    }

    fn image_dir(&self, image: ImageId) -> PathBuf {
        Path::new(&self.config.image_root).join(image.to_string())
    }

    fn slice_cgroup(&self, workspace: WorkspaceId) -> PathBuf {
        Path::new(CGROUP_ROOT)
            .join(names::product_slice())
            .join(names::workspaces_slice())
            .join(names::workspace_slice(workspace))
    }

    fn unit_cgroup(&self, workspace: WorkspaceId, start: StartId) -> PathBuf {
        self.slice_cgroup(workspace)
            .join(names::start_unit(workspace, start))
    }

    /// The record of a usable workspace whose most recent start is `start`.
    fn record_for_start(
        &self,
        workspace: WorkspaceId,
        start: StartId,
    ) -> Result<(Record, LastStart), OpError> {
        let record = self.store.load(workspace)?;
        if record.state != WorkspaceState::Usable {
            return Err(OpError::Refused("workspace is being deleted or is deleted"));
        }
        match record.last_start {
            Some(last) if last.start == start => Ok((record, last)),
            Some(_) | None => Err(OpError::Refused("not the workspace's current start")),
        }
    }

    fn layout_strings(
        &self,
        record: &Record,
        files: &WorkspaceDirs,
        dirs: &StartDirs,
    ) -> Result<[String; 8], OpError> {
        let image = self.image_dir(record.image).join("rootfs");
        Ok([
            utf8(&image)?.to_owned(),
            utf8(&files.files)?.to_owned(),
            utf8(&files.tmp)?.to_owned(),
            utf8(&dirs.host)?.to_owned(),
            match &dirs.net {
                Some(net) => utf8(net)?.to_owned(),
                None => String::new(),
            },
            self.config.runner_dir.clone(),
            utf8(&dirs.state)?.to_owned(),
            utf8(&dirs.bundle)?.to_owned(),
        ])
    }

    /// The launcher's record of a workspace.
    pub fn record(&self, workspace: WorkspaceId) -> Result<Record, OpError> {
        Ok(self.store.load(workspace)?)
    }

    /// The digest recorded for an installed image at installation.
    ///
    /// An installed image is a directory named by the image ID that holds
    /// `rootfs` and a `sha256` file, all root's. The image's contents are not
    /// checked against the digest here.
    fn installed_image(&self, image: ImageId) -> Result<[u8; 32], OpError> {
        let image_dir = self.image_dir(image);
        // An image that isn't there is a request the rules refuse, not an
        // operation that failed part way.
        let not_installed = OpError::Refused("image is not an installed image");
        let rootfs = match fs::symlink_metadata(image_dir.join("rootfs")) {
            Ok(rootfs) => rootfs,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Err(not_installed),
            Err(error) => return Err(error.into()),
        };
        if !(rootfs.is_dir() && rootfs.uid() == 0 && rootfs.mode() & 0o022 == 0) {
            return Err(not_installed);
        }
        let digest_path = image_dir.join("sha256");
        expect_root_file(&digest_path)?;
        let digest_text = fs::read_to_string(&digest_path)?;
        digest_text
            .strip_suffix('\n')
            .and_then(parse_sha256)
            .ok_or(OpError::Refused("image digest is unreadable"))
    }

    /// Whether any cgroup of the workspace's slice has a process. A slice
    /// that doesn't exist has none.
    fn has_processes(&self, workspace: WorkspaceId) -> Result<bool, OpError> {
        match cgroup::other_populated(&self.slice_cgroup(workspace), "") {
            Ok(populated) => Ok(!populated.is_empty()),
            Err(CgroupError::Io(io::ErrorKind::NotFound)) => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    /// Records a new workspace and makes its directories and its lock file.
    /// The image must be installed; its digest is recorded with the
    /// workspace.
    pub fn create(&self, workspace: WorkspaceId, image: ImageId) -> Result<Record, OpError> {
        let digest = self.installed_image(image)?;
        let record = self.store.create(workspace, image, digest)?;
        let ids = self.ids(&record)?;
        // The reserved space must be there before anything is put in it.
        let quota = Quota::at(&self.config.data_root)?;
        let dirs = create_workspace_dirs(Path::new(&self.config.data_root), workspace, &ids)?;
        // The tree gets its project ID now, while it is empty and nothing
        // of the workspace has ever run.
        let top = Path::new(&self.config.data_root).join(workspace.to_string());
        quota.assign_project(&top, &[&top, &dirs.files, &dirs.tmp], record.project_id)?;
        WorkspaceLock::create_file(&self.lock_path(workspace))?;
        Ok(record)
    }

    /// Makes the directories of a new start and writes its settings.
    pub fn prepare(
        &self,
        workspace: WorkspaceId,
        start: StartId,
        open: bool,
    ) -> Result<StartDirs, OpError> {
        let record = self.store.load(workspace)?;
        if record.state != WorkspaceState::Usable {
            return Err(OpError::Refused("workspace is being deleted or is deleted"));
        }
        // A start that may still be running blocks the next one. Whether it
        // has stopped is decided by `stop`, from the cgroup, not here.
        match record.last_start.map(|last| last.outcome) {
            None | Some(StartOutcome::Prepared | StartOutcome::Stopped | StartOutcome::Failed) => {}
            Some(StartOutcome::Started) => {
                return Err(OpError::Refused("the previous start has not been stopped"));
            }
            Some(StartOutcome::StopUnconfirmed) => {
                return Err(OpError::Refused(
                    "the previous start is not confirmed stopped",
                ));
            }
        }
        // No limit, no start: without one the workspace could fill the space
        // all workspaces share. And the limit recorded must be the one the
        // kernel enforces right now.
        if record.disk_bytes == 0 || record.disk_files == 0 {
            return Err(OpError::Refused("the workspace has no disk limit"));
        }
        let enforced = Quota::at(&self.config.data_root)?.usage(record.project_id)?;
        if (enforced.bytes_limit, enforced.files_limit) != (record.disk_bytes, record.disk_files) {
            return Err(OpError::Quota(QuotaError::NotApplied));
        }
        let ids = self.ids(&record)?;
        let files = verify_workspace_dirs(Path::new(&self.config.data_root), workspace, &ids)?;
        let dirs = prepare_start_dirs(
            Path::new(&self.config.run_root),
            workspace,
            start,
            &ids,
            self.accounts(),
            open,
        )?;
        let config = self.settings(&record, &files, &dirs)?;
        prepare::write_config(&dirs, &config)?;
        self.store.update(workspace, |record| {
            record.last_start = Some(LastStart {
                start,
                open,
                unix_seconds: now_seconds(),
                outcome: StartOutcome::Prepared,
            });
        })?;
        Ok(dirs)
    }

    fn settings(
        &self,
        record: &Record,
        files: &WorkspaceDirs,
        dirs: &StartDirs,
    ) -> Result<String, OpError> {
        let [image, files, tmp, host, net, runner, state, bundle] =
            self.layout_strings(record, files, dirs)?;
        Ok(oci_config(&Layout {
            image_root: &image,
            files: &files,
            tmp: &tmp,
            host_socket_dir: &host,
            net_socket_dir: dirs.net.as_ref().map(|_| net.as_str()),
            runner_dir: &runner,
            state_dir: &state,
            bundle_dir: &bundle,
        })?)
    }

    /// Asks systemd to run the supervisor for a prepared start, then checks
    /// the start from the host's side.
    ///
    /// Returns the number of processes that were checked. On any failure the
    /// start's cgroup is killed and the start is recorded as failed (or as
    /// not confirmed stopped, if the kernel still shows processes).
    pub fn start(&self, workspace: WorkspaceId, start: StartId) -> Result<usize, OpError> {
        let (record, last) = self.record_for_start(workspace, start)?;
        if last.outcome != StartOutcome::Prepared {
            return Err(OpError::Refused("start is not in the prepared state"));
        }
        let ids = self.ids(&record)?;
        expect_root_file(Path::new(&self.config.launcher))?;

        // A fixed command. The unit name and the slice are built from the
        // two identifiers; the supervisor gets the identifiers and nothing
        // else. No shell is involved.
        let child = Command::new("/usr/bin/systemd-run")
            .env_clear()
            .args(["--quiet", "--collect"])
            .arg(format!("--unit={}", names::start_unit(workspace, start)))
            .arg(format!("--slice={}", names::workspace_slice(workspace)))
            .arg(&self.config.launcher)
            .arg(SUPERVISE_ARG)
            .arg(workspace.to_string())
            .arg(start.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let limit = Duration::from_millis(u64::from(self.config.start_check_ms));
        let asked = wait_with_limit(child, limit);

        let checked = match asked {
            Ok(true) => self.wait_for_clean_start(workspace, start, &ids, limit),
            Ok(false) => Err(OpError::Refused("systemd did not accept the unit")),
            Err(error) => Err(error),
        };
        match checked {
            Ok(count) => {
                self.set_outcome(workspace, start, StartOutcome::Started)?;
                Ok(count)
            }
            Err(error) => {
                // Whatever did start must not stay.
                let outcome = match self.kill(workspace, start) {
                    Ok(StopOutcome::Stopped) => StartOutcome::Failed,
                    Ok(StopOutcome::Unconfirmed) | Err(_) => StartOutcome::StopUnconfirmed,
                };
                self.set_outcome(workspace, start, outcome)?;
                Err(error)
            }
        }
    }

    /// Looks at the start's processes until they all pass, or the wait ends.
    ///
    /// While the supervisor is still giving up root, it is user 0 on the
    /// host and fails the check; that is expected for a moment. What counts
    /// is that within the wait there is a point where gVisor's processes
    /// exist and every process of the start passes.
    fn wait_for_clean_start(
        &self,
        workspace: WorkspaceId,
        start: StartId,
        ids: &HostIds,
        limit: Duration,
    ) -> Result<usize, OpError> {
        let cgroup = self.unit_cgroup(workspace, start);
        let deadline = Instant::now() + limit;
        loop {
            // systemd has started the unit by now, so an empty or missing
            // cgroup means the supervisor gave up. No point in waiting.
            if cgroup::presence(&cgroup)?.is_stopped() {
                return Err(OpError::Refused(
                    "the supervisor ended before the container came up",
                ));
            }
            match check_processes(&cgroup, ids) {
                // Passing processes alone are not a started container: the
                // supervisor passes as soon as it has given up root. gVisor's
                // sandbox process runs as the workspace's third ID, and only
                // exists once the sandbox has been created.
                Ok(seen) if seen.sandbox > 0 => return Ok(seen.total),
                Ok(_) | Err(_) if Instant::now() < deadline => std::thread::sleep(POLL),
                Ok(_) => return Err(OpError::Refused("the container did not come up")),
                Err(error) => return Err(error),
            }
        }
    }

    fn kill(&self, workspace: WorkspaceId, start: StartId) -> Result<StopOutcome, OpError> {
        Ok(cgroup::kill_and_confirm(
            &self.unit_cgroup(workspace, start),
            Duration::from_millis(u64::from(self.config.stop_wait_ms)),
            POLL,
        )?)
    }

    fn set_outcome(
        &self,
        workspace: WorkspaceId,
        start: StartId,
        outcome: StartOutcome,
    ) -> Result<(), OpError> {
        self.store.update(workspace, |record| {
            if let Some(last) = record.last_start.as_mut()
                && last.start == start
            {
                last.outcome = outcome;
                last.unix_seconds = now_seconds();
            }
        })?;
        Ok(())
    }

    /// What is recorded about a start, and whether the kernel shows a process
    /// in its cgroup right now.
    pub fn query(
        &self,
        workspace: WorkspaceId,
        start: StartId,
    ) -> Result<(StartOutcome, bool), OpError> {
        let (_, last) = self.record_for_start(workspace, start)?;
        let running = !cgroup::presence(&self.unit_cgroup(workspace, start))?.is_stopped();
        Ok((last.outcome, running))
    }

    /// The workspaces that have a process right now, from the kernel's view
    /// of the cgroups and not from the records.
    pub fn list_running(&self) -> Result<Vec<WorkspaceId>, OpError> {
        let all = Path::new(CGROUP_ROOT)
            .join(names::product_slice())
            .join(names::workspaces_slice());
        let entries = match fs::read_dir(&all) {
            Ok(entries) => entries,
            // No workspace has been started since boot.
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(error.into()),
        };
        let prefix = format!("{}-", names::workspaces_slice().trim_end_matches(".slice"));
        let mut running = Vec::new();
        for entry in entries {
            let entry = entry?;
            if !entry.file_type()?.is_dir() {
                continue;
            }
            let name = entry.file_name();
            // Anything in this slice that isn't a workspace's slice is not
            // ours to explain; say so instead of leaving it out.
            let workspace = name
                .to_str()
                .and_then(|name| name.strip_prefix(&prefix))
                .and_then(|name| name.strip_suffix(".slice"))
                .and_then(WorkspaceId::from_hex)
                .ok_or(OpError::Cgroup(CgroupError::Unexpected))?;
            if !cgroup::presence(&entry.path())?.is_stopped() {
                running.push(workspace);
            }
        }
        running.sort();
        Ok(running)
    }

    /// Gives a workspace another installed image. Nothing of the workspace
    /// may be running: decided from the kernel's view of its slice, and from
    /// the record of its last start.
    pub fn set_image(&self, workspace: WorkspaceId, image: ImageId) -> Result<(), OpError> {
        let record = self.store.load(workspace)?;
        if record.state != WorkspaceState::Usable {
            return Err(OpError::Refused("workspace is being deleted or is deleted"));
        }
        match record.last_start.map(|last| last.outcome) {
            None | Some(StartOutcome::Prepared | StartOutcome::Stopped | StartOutcome::Failed) => {}
            Some(StartOutcome::Started | StartOutcome::StopUnconfirmed) => {
                return Err(OpError::Refused("the workspace is not confirmed stopped"));
            }
        }
        if self.has_processes(workspace)? {
            return Err(OpError::Refused("the workspace has processes"));
        }
        let digest = self.installed_image(image)?;
        self.store.update(workspace, |record| {
            record.image = image;
            record.image_sha256 = digest;
            // A start that was prepared with the old image's settings must
            // not be started with them.
            if let Some(last) = record.last_start.as_mut()
                && last.outcome == StartOutcome::Prepared
            {
                last.outcome = StartOutcome::Failed;
            }
        })?;
        Ok(())
    }

    /// Sets a workspace's disk limits. They may be changed while it runs.
    ///
    /// No single workspace may be given more than the total root configured.
    /// The limit is applied first and recorded after it has been read back
    /// from the kernel.
    pub fn set_disk_limit(
        &self,
        workspace: WorkspaceId,
        bytes: u64,
        files: u64,
    ) -> Result<(), OpError> {
        let record = self.store.load(workspace)?;
        if record.state != WorkspaceState::Usable {
            return Err(OpError::Refused("workspace is being deleted or is deleted"));
        }
        if bytes > self.config.disk_total_bytes || files > self.config.disk_total_files {
            return Err(OpError::Refused("disk limit is above the configured total"));
        }
        match Quota::at(&self.config.data_root)?.set_limit(record.project_id, bytes, files) {
            Ok(()) => {}
            Err(QuotaError::BadLimit) => {
                return Err(OpError::Refused(
                    "disk limit is zero or not a whole number of blocks",
                ));
            }
            Err(error) => return Err(error.into()),
        }
        self.store.update(workspace, |record| {
            record.disk_bytes = bytes;
            record.disk_files = files;
        })?;
        Ok(())
    }

    /// What the kernel reports the workspace uses, and its limits.
    pub fn disk_usage(&self, workspace: WorkspaceId) -> Result<Usage, OpError> {
        let record = self.store.load(workspace)?;
        Ok(Quota::at(&self.config.data_root)?.usage(record.project_id)?)
    }

    /// Deletes a workspace: its files, the directories of its starts and its
    /// lock file. Its record stays, marked deleted, so that its identifier,
    /// host IDs and project ID are never used again.
    ///
    /// Nothing of the workspace may be running. The record is marked
    /// "deleting" on disk before anything is removed, and "deleted" only
    /// after everything is gone; a deletion that fails part way stays
    /// "deleting" and can be asked for again.
    ///
    /// Root does not go into the workspace's own directories. A helper
    /// process does, after giving up host root exactly as a supervisor does:
    /// inside the workspace's user namespace it may pass every permission
    /// check on the workspace's own files (a workspace can make a directory
    /// unreadable even to its owner) and on nothing else. Root then removes
    /// the directories themselves, which must be empty by then, one by one
    /// and never recursively.
    pub fn delete(&self, workspace: WorkspaceId) -> Result<(), OpError> {
        let record = self.store.load(workspace)?;
        match record.state {
            WorkspaceState::Deleted => return Ok(()),
            WorkspaceState::Deleting => {}
            WorkspaceState::Usable => match record.last_start.map(|last| last.outcome) {
                None
                | Some(StartOutcome::Prepared | StartOutcome::Stopped | StartOutcome::Failed) => {}
                Some(StartOutcome::Started | StartOutcome::StopUnconfirmed) => {
                    return Err(OpError::Refused("the workspace is not confirmed stopped"));
                }
            },
        }
        // Held to the end, so that no supervisor can start meanwhile.
        let lock_path = self.lock_path(workspace);
        let lock = match WorkspaceLock::try_acquire(&lock_path) {
            Ok(lock) => Some(lock),
            // A deletion that got as far as removing the lock file.
            Err(LockError::Missing) if record.state == WorkspaceState::Deleting => None,
            Err(LockError::Held) => return Err(OpError::Refused("the workspace is in use")),
            Err(error) => return Err(error.into()),
        };
        if self.has_processes(workspace)? {
            return Err(OpError::Refused("the workspace has processes"));
        }
        self.store
            .update(workspace, |record| record.state = WorkspaceState::Deleting)?;

        // The helper empties what belongs to the workspace.
        let helper = Command::new("/proc/self/exe")
            .env_clear()
            .arg(CLEAN_HELPER_ARG)
            .arg(workspace.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .status()?;
        if !helper.success() {
            return Err(OpError::Refused(
                "the workspace's files could not be removed",
            ));
        }

        // Root removes the now-empty directories, by name, inside
        // directories only root can change. `remove_dir` fails on anything
        // that isn't an empty directory, and never follows a link.
        let gone = |result: io::Result<()>| match result {
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
            Ok(()) | Err(_) => Ok(()),
        };
        let data = Path::new(&self.config.data_root).join(workspace.to_string());
        gone(fs::remove_dir(data.join("files")))?;
        gone(fs::remove_dir(data.join("tmp")))?;
        gone(fs::remove_dir(&data))?;
        let run = Path::new(&self.config.run_root).join(workspace.to_string());
        for start_dir in start_dirs(&run)? {
            gone(fs::remove_dir(start_dir.join("state")))?;
            gone(fs::remove_file(
                start_dir.join("bundle").join("config.json"),
            ))?;
            gone(fs::remove_dir(start_dir.join("bundle")))?;
            // The services remove their own sockets; root doesn't reach into
            // a directory a service owns. A socket left behind stops the
            // deletion here, and it can be asked for again.
            gone(fs::remove_dir(start_dir.join("host")))?;
            gone(fs::remove_dir(start_dir.join("net")))?;
            gone(fs::remove_dir(&start_dir))?;
        }
        gone(fs::remove_dir(&run))?;
        // The project ID is never used again; its limits go with the files.
        Quota::at(&self.config.data_root)?.clear_limit(record.project_id)?;

        if self.has_processes(workspace)? {
            return Err(OpError::Refused("the workspace has processes"));
        }
        self.store
            .update(workspace, |record| record.state = WorkspaceState::Deleted)?;
        // Last, and only now that nothing of the workspace exists.
        gone(fs::remove_file(&lock_path))?;
        drop(lock);
        Ok(())
    }

    /// The body of the helper that empties a workspace's own directories.
    /// It runs in a process of its own, single-threaded and as root, started
    /// by [`Launcher::delete`] and by nothing else.
    fn clean(&self, workspace: WorkspaceId) -> Result<(), OpError> {
        let record = self.store.load(workspace)?;
        if record.state != WorkspaceState::Deleting {
            return Err(OpError::Refused("workspace is not being deleted"));
        }
        let ids = self.ids(&record)?;
        // Everything that needs root's eyes is looked at first: which
        // directories there are, and that each is the workspace's own.
        let mut targets = Vec::new();
        let data_root = Path::new(&self.config.data_root);
        match verify_workspace_dirs(data_root, workspace, &ids) {
            Ok(dirs) => targets.extend([dirs.files, dirs.tmp]),
            // Already removed by an earlier attempt.
            Err(PrepareError::Io(io::ErrorKind::NotFound)) => {}
            Err(error) => return Err(error.into()),
        }
        let run = Path::new(&self.config.run_root).join(workspace.to_string());
        for start_dir in start_dirs(&run)? {
            let state = start_dir.join("state");
            match fs::symlink_metadata(&state) {
                Ok(found) if found.is_dir() && found.uid() == ids.root() => targets.push(state),
                Ok(_) => return Err(OpError::Prepare(PrepareError::Unexpected)),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }

        drop_host_root(&ids)?;

        // From here on this process is the workspace's own container user 0
        // and nothing more. Removing a tree doesn't follow links: a link is
        // removed, not what it points at.
        for target in targets {
            for entry in fs::read_dir(&target)? {
                let entry = entry?;
                if entry.file_type()?.is_dir() {
                    fs::remove_dir_all(entry.path())?;
                } else {
                    fs::remove_file(entry.path())?;
                }
            }
        }
        Ok(())
    }

    /// Stops a start. "Stopped" is returned, and recorded, only when the
    /// kernel shows the start's cgroup empty or gone.
    pub fn stop(&self, workspace: WorkspaceId, start: StartId) -> Result<StopOutcome, OpError> {
        self.record_for_start(workspace, start)?;
        let outcome = self.kill(workspace, start);
        let recorded = match outcome {
            Ok(StopOutcome::Stopped) => StartOutcome::Stopped,
            Ok(StopOutcome::Unconfirmed) | Err(_) => StartOutcome::StopUnconfirmed,
        };
        self.set_outcome(workspace, start, recorded)?;
        outcome
    }

    /// What systemd runs for one start. The calling process must be the main
    /// process of the start's unit, single-threaded, and root.
    ///
    /// In order: take the workspace's lock, or leave at once; confirm this
    /// process is in the unit it should be in; look at every other cgroup of
    /// the workspace's slice, and if any has a process, keep the lock and
    /// look again for a limited time before refusing; check the directories
    /// and that the settings file is byte for byte what this code generates;
    /// give up host root; start `runsc` as a child; give up the remaining
    /// capabilities; wait. The lock is held until the container has ended,
    /// and the process never replaces itself with another program.
    ///
    /// Returns the exit code of `runsc`.
    pub fn supervise(&self, workspace: WorkspaceId, start: StartId) -> Result<u8, OpError> {
        let (record, last) = self.record_for_start(workspace, start)?;
        if last.outcome != StartOutcome::Prepared {
            return Err(OpError::Refused("start is not in the prepared state"));
        }
        let ids = self.ids(&record)?;

        let lock_path = self.lock_path(workspace);
        let lock = WorkspaceLock::try_acquire(&lock_path)?;

        let unit = names::start_unit(workspace, start);
        let expected_cgroup = format!(
            "0::/{}/{}/{}/{unit}\n",
            names::product_slice(),
            names::workspaces_slice(),
            names::workspace_slice(workspace),
        );
        if fs::read_to_string("/proc/self/cgroup")? != expected_cgroup {
            return Err(OpError::Refused("not running in the start's own unit"));
        }

        let slice = self.slice_cgroup(workspace);
        let deadline =
            Instant::now() + Duration::from_millis(u64::from(self.config.start_recheck_ms));
        while !cgroup::other_populated(&slice, &unit)?.is_empty() {
            if Instant::now() >= deadline {
                return Err(OpError::Refused(
                    "another start of this workspace has processes",
                ));
            }
            std::thread::sleep(POLL);
        }
        lock.still_in_place(&lock_path)?;

        let files = verify_workspace_dirs(Path::new(&self.config.data_root), workspace, &ids)?;
        let dirs = verify_start_dirs(
            Path::new(&self.config.run_root),
            workspace,
            start,
            &ids,
            self.accounts(),
            last.open,
        )?;
        let settings = self.settings(&record, &files, &dirs)?;
        if fs::read(dirs.bundle.join("config.json"))? != settings.as_bytes() {
            return Err(OpError::Refused("settings file is not the fixed settings"));
        }
        let runsc = Path::new(&self.config.gvisor_dir).join("runsc");
        expect_root_file(&runsc)?;
        let [image, files, tmp, host, net, runner, state, bundle] =
            self.layout_strings(&record, &files, &dirs)?;
        let args = runsc_args(&Layout {
            image_root: &image,
            files: &files,
            tmp: &tmp,
            host_socket_dir: &host,
            net_socket_dir: dirs.net.as_ref().map(|_| net.as_str()),
            runner_dir: &runner,
            state_dir: &state,
            bundle_dir: &bundle,
        })?;

        drop_host_root(&ids)?;

        // A child, with nothing inherited but the standard output and error
        // that systemd gave this unit. The lock's file is close-on-exec.
        let mut child = Command::new(&runsc)
            .env_clear()
            .args(&args)
            .stdin(Stdio::null())
            .spawn()?;
        if let Err(error) = drop_own_capabilities() {
            let _ = child.kill();
            let _ = child.wait();
            return Err(error.into());
        }
        let status = child.wait()?;
        drop(lock);
        Ok(status
            .code()
            .and_then(|code| u8::try_from(code).ok())
            .unwrap_or(1))
    }
}

/// The argument that makes the executable empty the directories of a
/// workspace that is being deleted. It is followed by the workspace.
pub const CLEAN_HELPER_ARG: &str = "clean-helper";

/// Runs the cleaning helper from the executable's `main`.
pub fn clean_main(workspace: &str) -> u8 {
    let Some(workspace) = WorkspaceId::from_hex(workspace) else {
        return 1;
    };
    match Launcher::open().and_then(|launcher| launcher.clean(workspace)) {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("launcher: cleaning: {error}");
            1
        }
    }
}

/// The directories of a workspace's starts: the entries of its run
/// directory, each of which must be named like a start. A run directory
/// that doesn't exist has none.
fn start_dirs(run: &Path) -> Result<Vec<PathBuf>, OpError> {
    let entries = match fs::read_dir(run) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error.into()),
    };
    let mut dirs = Vec::new();
    for entry in entries {
        let entry = entry?;
        let named_like_a_start = entry
            .file_name()
            .to_str()
            .is_some_and(|name| StartId::from_hex(name).is_some());
        if !named_like_a_start || !entry.file_type()?.is_dir() {
            return Err(OpError::Prepare(PrepareError::Unexpected));
        }
        dirs.push(entry.path());
    }
    Ok(dirs)
}

/// The argument that makes the executable act as a supervisor. It is
/// followed by the workspace and the start, and nothing else.
pub const SUPERVISE_ARG: &str = "supervise";

/// Runs the supervisor from the executable's `main` and returns its exit
/// code. Any failure is 1; details go to standard error, which systemd keeps
/// in the journal. Identifiers are not secrets.
pub fn supervise_main(workspace: &str, start: &str) -> u8 {
    let ids = WorkspaceId::from_hex(workspace).zip(StartId::from_hex(start));
    let Some((workspace, start)) = ids else {
        eprintln!("supervisor: malformed identifier");
        return 1;
    };
    match Launcher::open().and_then(|launcher| launcher.supervise(workspace, start)) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("supervisor: {error}");
            1
        }
    }
}

fn parse_sha256(text: &str) -> Option<[u8; 32]> {
    let (pairs, []) = text.as_bytes().as_chunks::<2>() else {
        return None;
    };
    if pairs.len() != 32 {
        return None;
    }
    let mut out = [0u8; 32];
    for (slot, pair) in out.iter_mut().zip(pairs) {
        let text = core::str::from_utf8(pair).ok()?;
        if !text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return None;
        }
        *slot = u8::from_str_radix(text, 16).ok()?;
    }
    Some(out)
}

/// How many processes a check looked at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Checked {
    /// All processes that were checked.
    pub total: usize,
    /// Those running entirely as the workspace's third host ID, which is
    /// what gVisor's sandbox process does.
    pub sandbox: usize,
}

/// Checks every process in a cgroup and in the cgroups below it: host IDs,
/// supplementary groups, the no-new-privileges flag, and that it is not in
/// the host's own user namespace.
///
/// A process that ends between being listed and being read is skipped.
pub fn check_processes(cgroup: &Path, ids: &HostIds) -> Result<Checked, OpError> {
    let host_namespace = fs::read_link("/proc/self/ns/user")?;
    let mut pending = vec![cgroup.to_path_buf()];
    let mut checked = Checked {
        total: 0,
        sandbox: 0,
    };
    while let Some(dir) = pending.pop() {
        for pid in cgroup::process_ids(&dir)? {
            let status = match fs::read_to_string(format!("/proc/{pid}/status")) {
                Ok(status) => status,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                // A process that has just exited can also read as "no such
                // process".
                Err(error) if error.raw_os_error() == Some(3) => continue,
                Err(error) => return Err(error.into()),
            };
            let process = procs::parse_status(&status)?;
            procs::check(&process, ids)?;
            match fs::read_link(format!("/proc/{pid}/ns/user")) {
                Ok(namespace) if namespace != host_namespace => {}
                Ok(_) => {
                    return Err(OpError::Refused(
                        "a process is in the host's user namespace",
                    ));
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error.into()),
            }
            checked.total += 1;
            if process.uids == [ids.sandbox(); 4] {
                checked.sandbox += 1;
            }
        }
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let kind = entry.file_type()?;
            if kind.is_symlink() {
                return Err(OpError::Cgroup(CgroupError::Unexpected));
            }
            if kind.is_dir() {
                pending.push(entry.path());
            }
        }
    }
    Ok(checked)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn image_digests_are_read_strictly() {
        let good = "ab".repeat(32);
        assert_eq!(parse_sha256(&good), Some([0xab; 32]));
        for bad in [
            "ab".repeat(31),
            "ab".repeat(33),
            "AB".repeat(32),
            format!("+{}", "a".repeat(63)),
            format!("{} ", "a".repeat(63)),
            "zz".repeat(32),
            String::new(),
        ] {
            assert_eq!(parse_sha256(&bad), None, "{bad:?}");
        }
    }
}
