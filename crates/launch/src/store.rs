//! The launcher's records on disk.
//!
//! Layout, inside a directory that only root can enter:
//!
//! ```text
//! store.lock       held while anything here is changed
//! next-slot        how many slots were ever handed out
//! ws/<id>.rec      one record per workspace, kept after deletion
//! ```
//!
//! Rules this module keeps:
//!
//! - **Nothing is created on demand.** The installer creates the directory,
//!   the lock file and the counter. If any of them is missing, every
//!   operation fails; a missing counter is never taken to mean "start at 0".
//! - **A slot is never handed out twice.** The counter is made durable before
//!   the record that uses the slot is written, so a crash can waste a slot but
//!   can't repeat one. A counter that is lower than a slot found in a record
//!   (a rolled-back or replaced file) stops creation.
//! - **A record is replaced whole.** New content goes to a temporary file,
//!   is flushed to disk, and is then renamed over the old one.
//! - **A record's identity never changes**, and its state only moves forward.
//!
//! The write order is the one that survived the power-loss trials of the
//! design phase, but this code has not been through a power-loss test itself.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use tovrel_launch_wire::{ImageId, WorkspaceId};

use crate::ids::HostIdRange;
use crate::record::{MAX_RECORD_LEN, Record, RecordError, WorkspaceState};

const LOCK_FILE: &str = "store.lock";
const COUNTER_FILE: &str = "next-slot";
const RECORD_DIR: &str = "ws";
const RECORD_SUFFIX: &str = ".rec";
const TEMP_SUFFIX: &str = ".tmp";

/// Longest counter file: a `u32` in decimal and a line break.
const MAX_COUNTER_LEN: usize = 11;

/// Why a store operation failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreError {
    /// The system refused an operation on a file.
    Io(io::ErrorKind),
    /// There is no record for this workspace. It must not be recreated.
    Missing,
    /// There already is a record for this workspace, perhaps a deleted one.
    Exists,
    /// A record file can't be read as a record.
    Record(RecordError),
    /// The files contradict each other or the configuration.
    Inconsistent,
    /// Every slot has been handed out. Deleted workspaces don't free slots.
    RangeUsedUp,
    /// The change isn't allowed: it alters a record's identity or moves its
    /// state backwards.
    Forbidden,
}

impl core::fmt::Display for StoreError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Io(kind) => write!(f, "file operation failed: {kind}"),
            Self::Missing => f.write_str("no record for this workspace"),
            Self::Exists => f.write_str("a record for this workspace already exists"),
            Self::Record(error) => write!(f, "{error}"),
            Self::Inconsistent => f.write_str("records are inconsistent"),
            Self::RangeUsedUp => f.write_str("no unused host IDs are left"),
            Self::Forbidden => f.write_str("this change to a record is not allowed"),
        }
    }
}

impl core::error::Error for StoreError {}

impl From<io::Error> for StoreError {
    fn from(error: io::Error) -> Self {
        Self::Io(error.kind())
    }
}

impl From<RecordError> for StoreError {
    fn from(error: RecordError) -> Self {
        Self::Record(error)
    }
}

/// The launcher's records.
#[derive(Debug)]
pub struct Store {
    dir: PathBuf,
    range: HostIdRange,
    project_id_first: u32,
}

/// Holds the store lock; released when dropped.
struct Locked(#[allow(dead_code)] File);

impl Store {
    /// Uses an existing store. Fails if any part of it is missing.
    ///
    /// `range` and `project_id_first` come from root's configuration. A slot
    /// `n` uses the `n`th triple of host IDs and project ID
    /// `project_id_first + n`.
    pub fn open(
        dir: impl Into<PathBuf>,
        range: HostIdRange,
        project_id_first: u32,
    ) -> Result<Self, StoreError> {
        let store = Self {
            dir: dir.into(),
            range,
            project_id_first,
        };
        if !fs::metadata(store.dir.join(RECORD_DIR))?.is_dir() {
            return Err(StoreError::Inconsistent);
        }
        if !fs::metadata(store.dir.join(LOCK_FILE))?.is_file() {
            return Err(StoreError::Inconsistent);
        }
        store.read_counter()?;
        Ok(store)
    }

    /// Creates an empty store. For the installer and for tests; the launcher
    /// never calls this while serving a request.
    pub fn initialize_empty(dir: &Path) -> Result<(), StoreError> {
        fs::create_dir(dir.join(RECORD_DIR))?;
        File::create_new(dir.join(LOCK_FILE))?.sync_all()?;
        let mut counter = File::create_new(dir.join(COUNTER_FILE))?;
        counter.write_all(b"0\n")?;
        counter.sync_all()?;
        sync_dir(dir)?;
        Ok(())
    }

    /// Records a new workspace and gives it IDs that were never used.
    pub fn create(
        &self,
        workspace: WorkspaceId,
        image: ImageId,
        image_sha256: [u8; 32],
    ) -> Result<Record, StoreError> {
        let _lock = self.lock()?;
        if fs::exists(self.record_path(workspace))? {
            return Err(StoreError::Exists);
        }
        let slot = self.read_counter()?;
        // A counter at or below a slot that is already in use means the
        // counter file was rolled back or replaced.
        if self
            .list_unlocked()?
            .iter()
            .any(|record| record.slot >= slot)
        {
            return Err(StoreError::Inconsistent);
        }
        let ids = self.range.slot(slot).ok_or(StoreError::RangeUsedUp)?;
        let project_id = self
            .project_id_first
            .checked_add(slot)
            .ok_or(StoreError::RangeUsedUp)?;
        let next = slot.checked_add(1).ok_or(StoreError::RangeUsedUp)?;

        // First the counter, durably; only then the record that uses the slot.
        write_durable(&self.dir, COUNTER_FILE, format!("{next}\n").as_bytes())?;
        let record = Record {
            workspace,
            state: WorkspaceState::Usable,
            slot,
            host_id_first: ids.root(),
            project_id,
            image,
            image_sha256,
            disk_bytes: 0,
            disk_files: 0,
            last_start: None,
        };
        self.write_record(&record)?;
        Ok(record)
    }

    /// Reads the record of a workspace.
    pub fn load(&self, workspace: WorkspaceId) -> Result<Record, StoreError> {
        let record = self.read_record_file(&self.record_path(workspace))?;
        if record.workspace != workspace {
            return Err(StoreError::Inconsistent);
        }
        Ok(record)
    }

    /// Changes the record of a workspace and returns the new record.
    ///
    /// The workspace, slot, host IDs and project ID can't be changed, and the
    /// state can only move from usable to deleting to deleted.
    pub fn update(
        &self,
        workspace: WorkspaceId,
        change: impl FnOnce(&mut Record),
    ) -> Result<Record, StoreError> {
        let _lock = self.lock()?;
        let old = self.load(workspace)?;
        let mut new = old;
        change(&mut new);
        let same_identity = new.workspace == old.workspace
            && new.slot == old.slot
            && new.host_id_first == old.host_id_first
            && new.project_id == old.project_id;
        if !same_identity || !state_may_follow(old.state, new.state) {
            return Err(StoreError::Forbidden);
        }
        self.write_record(&new)?;
        Ok(new)
    }

    /// Every record, including those of deleted workspaces.
    pub fn list(&self) -> Result<Vec<Record>, StoreError> {
        let _lock = self.lock()?;
        self.list_unlocked()
    }

    fn lock(&self) -> Result<Locked, StoreError> {
        // Opened without creating: a missing lock file is an error.
        let file = File::options()
            .read(true)
            .write(true)
            .open(self.dir.join(LOCK_FILE))?;
        file.lock()?;
        Ok(Locked(file))
    }

    fn record_path(&self, workspace: WorkspaceId) -> PathBuf {
        self.dir
            .join(RECORD_DIR)
            .join(format!("{workspace}{RECORD_SUFFIX}"))
    }

    fn read_counter(&self) -> Result<u32, StoreError> {
        let bytes = read_limited(&self.dir.join(COUNTER_FILE), MAX_COUNTER_LEN)?;
        let text = core::str::from_utf8(&bytes).map_err(|_| StoreError::Inconsistent)?;
        let value: u32 = text
            .strip_suffix('\n')
            .and_then(|digits| digits.parse().ok())
            .ok_or(StoreError::Inconsistent)?;
        if format!("{value}\n") != text {
            return Err(StoreError::Inconsistent);
        }
        Ok(value)
    }

    fn read_record_file(&self, path: &Path) -> Result<Record, StoreError> {
        let bytes = match read_limited(path, MAX_RECORD_LEN) {
            Ok(bytes) => bytes,
            Err(StoreError::Io(io::ErrorKind::NotFound)) => return Err(StoreError::Missing),
            Err(other) => return Err(other),
        };
        let record = Record::parse(&bytes)?;
        // The numbers in a record must be the ones its slot gives under the
        // current configuration.
        let ids = self
            .range
            .slot(record.slot)
            .ok_or(StoreError::Inconsistent)?;
        let project_id = self.project_id_first.checked_add(record.slot);
        if ids.root() != record.host_id_first || project_id != Some(record.project_id) {
            return Err(StoreError::Inconsistent);
        }
        Ok(record)
    }

    fn write_record(&self, record: &Record) -> Result<(), StoreError> {
        let name = format!("{}{RECORD_SUFFIX}", record.workspace);
        write_durable(
            &self.dir.join(RECORD_DIR),
            &name,
            record.encode().as_bytes(),
        )
    }

    fn list_unlocked(&self) -> Result<Vec<Record>, StoreError> {
        let mut records: Vec<Record> = Vec::new();
        for entry in fs::read_dir(self.dir.join(RECORD_DIR))? {
            let entry = entry?;
            let name = entry.file_name();
            let name = name.to_str().ok_or(StoreError::Inconsistent)?;
            if name.ends_with(TEMP_SUFFIX) {
                // Left by a write that didn't finish; never read as a record.
                continue;
            }
            let workspace = name
                .strip_suffix(RECORD_SUFFIX)
                .and_then(WorkspaceId::from_hex)
                .ok_or(StoreError::Inconsistent)?;
            let record = self.load(workspace)?;
            if records.iter().any(|other| other.slot == record.slot) {
                return Err(StoreError::Inconsistent);
            }
            records.push(record);
        }
        records.sort_by_key(|record| record.slot);
        Ok(records)
    }
}

fn state_may_follow(old: WorkspaceState, new: WorkspaceState) -> bool {
    use WorkspaceState::{Deleted, Deleting, Usable};
    match (old, new) {
        (Usable, Usable | Deleting) | (Deleting, Deleting | Deleted) | (Deleted, Deleted) => true,
        (Usable, Deleted) | (Deleting, Usable) | (Deleted, Usable | Deleting) => false,
    }
}

/// Reads a whole file, refusing one that is longer than `limit` bytes.
fn read_limited(path: &Path, limit: usize) -> Result<Vec<u8>, StoreError> {
    let file = File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err(StoreError::Inconsistent);
    }
    let mut bytes = Vec::new();
    let cap = u64::try_from(limit)
        .ok()
        .and_then(|limit| limit.checked_add(1))
        .ok_or(StoreError::Inconsistent)?;
    file.take(cap).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(StoreError::Inconsistent);
    }
    Ok(bytes)
}

/// Replaces `dir/name` with `bytes` so that a crash leaves either the old or
/// the new content: write a temporary file, flush it, rename it over the
/// target, flush the directory. The caller holds the store lock.
fn write_durable(dir: &Path, name: &str, bytes: &[u8]) -> Result<(), StoreError> {
    let target = dir.join(name);
    let temp = dir.join(format!("{name}{TEMP_SUFFIX}"));
    match fs::remove_file(&temp) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let mut file = File::create_new(&temp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&temp, &target)?;
    sync_dir(dir)?;
    Ok(())
}

/// Flushes a directory, so that a rename or a new file in it survives a power
/// loss. Linux needs this; Windows has no such operation on a directory, and
/// the launcher doesn't run there.
fn sync_dir(dir: &Path) -> Result<(), StoreError> {
    if cfg!(unix) {
        File::open(dir)?.sync_all()?;
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
mod tests {
    use super::*;
    use crate::record::{LastStart, StartOutcome};
    use std::sync::atomic::{AtomicU32, Ordering};
    use tovrel_launch_wire::StartId;

    /// A directory that is removed when the test ends.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            static NEXT: AtomicU32 = AtomicU32::new(0);
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .subsec_nanos();
            let dir = std::env::temp_dir().join(format!(
                "launch-store-test-{}-{}-{nanos}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    const FIRST: u32 = 200_000;
    const PROJECT_FIRST: u32 = 5_000;

    fn store_with(dir: &TempDir, workspaces: u32) -> Store {
        Store::initialize_empty(&dir.0).unwrap();
        open(dir, workspaces)
    }

    fn open(dir: &TempDir, workspaces: u32) -> Store {
        let range = HostIdRange::new(FIRST, workspaces * 3).unwrap();
        Store::open(&dir.0, range, PROJECT_FIRST).unwrap()
    }

    fn ws(n: u8) -> WorkspaceId {
        WorkspaceId::from_bytes([n; 16])
    }

    fn image() -> ImageId {
        ImageId::from_bytes([0xee; 16])
    }

    fn rec_path(dir: &TempDir, workspace: WorkspaceId) -> PathBuf {
        dir.0.join("ws").join(format!("{workspace}.rec"))
    }

    #[test]
    fn created_workspaces_get_consecutive_unused_ids() {
        let dir = TempDir::new();
        let store = store_with(&dir, 10);
        for n in 0..5u8 {
            let record = store.create(ws(n), image(), [n; 32]).unwrap();
            assert_eq!(record.slot, u32::from(n));
            assert_eq!(record.host_id_first, FIRST + 3 * u32::from(n));
            assert_eq!(record.project_id, PROJECT_FIRST + u32::from(n));
            assert_eq!(record.state, WorkspaceState::Usable);
            assert_eq!(record.last_start, None);
            assert_eq!(store.load(ws(n)), Ok(record));
        }
        assert_eq!(store.list().unwrap().len(), 5);
        // A second process opening the same directory sees the same records.
        assert_eq!(open(&dir, 10).list().unwrap(), store.list().unwrap());
    }

    #[test]
    fn a_workspace_can_be_created_only_once() {
        let dir = TempDir::new();
        let store = store_with(&dir, 10);
        store.create(ws(1), image(), [0; 32]).unwrap();
        assert_eq!(
            store.create(ws(1), image(), [0; 32]),
            Err(StoreError::Exists)
        );
        // The refused request didn't use up a slot.
        assert_eq!(store.create(ws(2), image(), [0; 32]).unwrap().slot, 1);
    }

    #[test]
    fn deleting_a_workspace_frees_neither_its_ids_nor_its_name() {
        let dir = TempDir::new();
        let store = store_with(&dir, 10);
        store.create(ws(1), image(), [0; 32]).unwrap();
        store
            .update(ws(1), |r| r.state = WorkspaceState::Deleting)
            .unwrap();
        store
            .update(ws(1), |r| r.state = WorkspaceState::Deleted)
            .unwrap();

        assert_eq!(store.load(ws(1)).unwrap().state, WorkspaceState::Deleted);
        assert_eq!(
            store.create(ws(1), image(), [0; 32]),
            Err(StoreError::Exists)
        );
        assert_eq!(store.create(ws(2), image(), [0; 32]).unwrap().slot, 1);
    }

    #[test]
    fn a_used_up_range_stops_creation_and_writes_nothing() {
        let dir = TempDir::new();
        let store = store_with(&dir, 2);
        store.create(ws(1), image(), [0; 32]).unwrap();
        store.create(ws(2), image(), [0; 32]).unwrap();
        assert_eq!(
            store.create(ws(3), image(), [0; 32]),
            Err(StoreError::RangeUsedUp)
        );
        assert_eq!(store.load(ws(3)), Err(StoreError::Missing));
        assert_eq!(fs::read(dir.0.join("next-slot")).unwrap(), b"2\n");
        // Deleting one doesn't make room.
        store
            .update(ws(1), |r| r.state = WorkspaceState::Deleting)
            .unwrap();
        store
            .update(ws(1), |r| r.state = WorkspaceState::Deleted)
            .unwrap();
        assert_eq!(
            store.create(ws(3), image(), [0; 32]),
            Err(StoreError::RangeUsedUp)
        );
    }

    #[test]
    fn a_missing_record_is_an_error_and_is_not_recreated() {
        let dir = TempDir::new();
        let store = store_with(&dir, 10);
        store.create(ws(1), image(), [0; 32]).unwrap();
        fs::remove_file(rec_path(&dir, ws(1))).unwrap();

        assert_eq!(store.load(ws(1)), Err(StoreError::Missing));
        assert_eq!(
            store.update(ws(1), |r| r.state = WorkspaceState::Deleting),
            Err(StoreError::Missing)
        );
        assert!(!fs::exists(rec_path(&dir, ws(1))).unwrap());
    }

    #[test]
    fn a_store_with_a_missing_part_does_not_open() {
        for missing in ["next-slot", "store.lock", "ws"] {
            let dir = TempDir::new();
            Store::initialize_empty(&dir.0).unwrap();
            let path = dir.0.join(missing);
            if path.is_dir() {
                fs::remove_dir(&path).unwrap();
            } else {
                fs::remove_file(&path).unwrap();
            }
            let range = HostIdRange::new(FIRST, 30).unwrap();
            assert!(
                Store::open(&dir.0, range, PROJECT_FIRST).is_err(),
                "{missing}"
            );
            // Opening must not have put the missing part back.
            assert!(!fs::exists(&path).unwrap(), "{missing} was recreated");
        }
    }

    #[test]
    fn a_counter_that_disappears_later_stops_creation() {
        let dir = TempDir::new();
        let store = store_with(&dir, 10);
        store.create(ws(1), image(), [0; 32]).unwrap();
        fs::remove_file(dir.0.join("next-slot")).unwrap();
        assert!(store.create(ws(2), image(), [0; 32]).is_err());
        assert!(!fs::exists(dir.0.join("next-slot")).unwrap());
        assert_eq!(store.load(ws(2)), Err(StoreError::Missing));
    }

    /// Replaying an old counter file must not hand a used slot to a new
    /// workspace: two workspaces would share host IDs.
    #[test]
    fn a_rolled_back_counter_stops_creation() {
        let dir = TempDir::new();
        let store = store_with(&dir, 10);
        store.create(ws(1), image(), [0; 32]).unwrap();
        store.create(ws(2), image(), [0; 32]).unwrap();
        for old in ["0\n", "1\n"] {
            fs::write(dir.0.join("next-slot"), old).unwrap();
            assert_eq!(
                store.create(ws(3), image(), [0; 32]),
                Err(StoreError::Inconsistent)
            );
        }
        // A counter that jumped ahead only wastes slots.
        fs::write(dir.0.join("next-slot"), "7\n").unwrap();
        assert_eq!(store.create(ws(3), image(), [0; 32]).unwrap().slot, 7);
    }

    #[test]
    fn a_malformed_counter_stops_creation() {
        for bad in [
            "",
            "0",
            "00\n",
            "+1\n",
            " 1\n",
            "1\n\n",
            "-1\n",
            "4294967296\n",
            "x\n",
        ] {
            let dir = TempDir::new();
            let store = store_with(&dir, 10);
            fs::write(dir.0.join("next-slot"), bad).unwrap();
            assert!(store.create(ws(1), image(), [0; 32]).is_err(), "{bad:?}");
            assert_eq!(store.load(ws(1)), Err(StoreError::Missing));
        }
    }

    #[test]
    fn a_record_under_another_name_is_not_accepted() {
        let dir = TempDir::new();
        let store = store_with(&dir, 10);
        store.create(ws(1), image(), [0; 32]).unwrap();
        fs::copy(rec_path(&dir, ws(1)), rec_path(&dir, ws(2))).unwrap();

        assert_eq!(store.load(ws(2)), Err(StoreError::Inconsistent));
        // Two files claiming one slot also stop creation and listing.
        assert!(store.create(ws(3), image(), [0; 32]).is_err());
        assert!(store.list().is_err());
    }

    #[test]
    fn a_record_that_disagrees_with_the_configuration_is_not_accepted() {
        let dir = TempDir::new();
        let store = store_with(&dir, 10);
        let record = store.create(ws(1), image(), [0; 32]).unwrap();

        // Host IDs that belong to another slot, or to nobody: for example
        // root's.
        for host_id_first in [0, FIRST + 3, FIRST + 1] {
            let forged = Record {
                host_id_first,
                ..record
            };
            fs::write(rec_path(&dir, ws(1)), forged.encode()).unwrap();
            assert_eq!(store.load(ws(1)), Err(StoreError::Inconsistent));
        }
        let forged = Record {
            project_id: 0,
            ..record
        };
        fs::write(rec_path(&dir, ws(1)), forged.encode()).unwrap();
        assert_eq!(store.load(ws(1)), Err(StoreError::Inconsistent));

        // The same directory under a different configuration.
        fs::write(rec_path(&dir, ws(1)), record.encode()).unwrap();
        let other_range = HostIdRange::new(FIRST + 300, 30).unwrap();
        let other = Store::open(&dir.0, other_range, PROJECT_FIRST).unwrap();
        assert_eq!(other.load(ws(1)), Err(StoreError::Inconsistent));
    }

    #[test]
    fn a_damaged_record_is_an_error() {
        let dir = TempDir::new();
        let store = store_with(&dir, 10);
        let record = store.create(ws(1), image(), [0; 32]).unwrap();
        let text = record.encode();

        fs::write(rec_path(&dir, ws(1)), &text[..text.len() / 2]).unwrap();
        assert!(matches!(store.load(ws(1)), Err(StoreError::Record(_))));
        fs::write(rec_path(&dir, ws(1)), "").unwrap();
        assert!(matches!(store.load(ws(1)), Err(StoreError::Record(_))));
        fs::write(rec_path(&dir, ws(1)), vec![b'a'; 1 << 20]).unwrap();
        assert_eq!(store.load(ws(1)), Err(StoreError::Inconsistent));
        // And it blocks creating others, because slots can't be checked.
        assert!(store.create(ws(2), image(), [0; 32]).is_err());
    }

    #[test]
    fn an_unexpected_file_among_the_records_stops_creation() {
        let dir = TempDir::new();
        let store = store_with(&dir, 10);
        fs::write(dir.0.join("ws").join("notes.txt"), "x").unwrap();
        assert_eq!(
            store.create(ws(1), image(), [0; 32]),
            Err(StoreError::Inconsistent)
        );
    }

    #[test]
    fn a_leftover_temporary_file_is_never_read_and_does_not_block() {
        let dir = TempDir::new();
        let store = store_with(&dir, 10);
        let record = store.create(ws(1), image(), [0; 32]).unwrap();
        // A write that stopped before the rename.
        let temp = dir.0.join("ws").join(format!("{}.rec.tmp", ws(1)));
        let half = Record {
            state: WorkspaceState::Deleted,
            ..record
        }
        .encode();
        fs::write(&temp, half).unwrap();

        assert_eq!(store.load(ws(1)).unwrap().state, WorkspaceState::Usable);
        assert_eq!(store.list().unwrap(), vec![record]);
        let image2 = ImageId::from_bytes([0xdd; 16]);
        let updated = store.update(ws(1), |r| r.image = image2).unwrap();
        assert_eq!(updated.image, image2);
        assert!(!fs::exists(&temp).unwrap());
    }

    #[test]
    fn state_only_moves_forward() {
        use WorkspaceState::{Deleted, Deleting, Usable};
        let all = [Usable, Deleting, Deleted];
        for (from_index, from) in all.into_iter().enumerate() {
            for (to_index, to) in all.into_iter().enumerate() {
                let allowed = to_index == from_index || to_index == from_index + 1;
                assert_eq!(state_may_follow(from, to), allowed, "{from:?} -> {to:?}");
            }
        }

        let dir = TempDir::new();
        let store = store_with(&dir, 10);
        store.create(ws(1), image(), [0; 32]).unwrap();
        assert_eq!(
            store.update(ws(1), |r| r.state = Deleted),
            Err(StoreError::Forbidden)
        );
        store.update(ws(1), |r| r.state = Deleting).unwrap();
        assert_eq!(
            store.update(ws(1), |r| r.state = Usable),
            Err(StoreError::Forbidden)
        );
        assert_eq!(store.load(ws(1)).unwrap().state, Deleting);
    }

    #[test]
    fn identity_cannot_be_changed() {
        let dir = TempDir::new();
        let store = store_with(&dir, 10);
        let record = store.create(ws(1), image(), [0; 32]).unwrap();
        let changes: [fn(&mut Record); 4] = [
            |r| r.workspace = WorkspaceId::from_bytes([9; 16]),
            |r| r.slot += 1,
            |r| r.host_id_first = 0,
            |r| r.project_id += 1,
        ];
        for change in changes {
            assert_eq!(store.update(ws(1), change), Err(StoreError::Forbidden));
            assert_eq!(store.load(ws(1)), Ok(record));
        }
    }

    #[test]
    fn the_last_start_is_kept() {
        let dir = TempDir::new();
        let store = store_with(&dir, 10);
        store.create(ws(1), image(), [0; 32]).unwrap();
        let last = LastStart {
            start: StartId::from_bytes([5; 16]),
            open: false,
            unix_seconds: 1_796_256_000,
            outcome: StartOutcome::StopUnconfirmed,
        };
        store.update(ws(1), |r| r.last_start = Some(last)).unwrap();
        assert_eq!(open(&dir, 10).load(ws(1)).unwrap().last_start, Some(last));
    }

    /// Requests are separate processes in production; threads with their own
    /// `Store` stand in for them here. No two may get the same slot.
    #[test]
    fn concurrent_creation_never_repeats_a_slot() {
        const THREADS: u8 = 8;
        const EACH: u8 = 12;
        let dir = TempDir::new();
        Store::initialize_empty(&dir.0).unwrap();
        let path = dir.0.clone();

        let handles: Vec<_> = (0..THREADS)
            .map(|thread| {
                let path = path.clone();
                std::thread::spawn(move || {
                    let range = HostIdRange::new(FIRST, 3_000).unwrap();
                    let store = Store::open(path, range, PROJECT_FIRST).unwrap();
                    (0..EACH)
                        .map(|n| {
                            let id = WorkspaceId::from_bytes([thread * EACH + n; 16]);
                            store.create(id, image(), [0; 32]).unwrap().slot
                        })
                        .collect::<Vec<u32>>()
                })
            })
            .collect();

        let mut slots: Vec<u32> = handles
            .into_iter()
            .flat_map(|handle| handle.join().unwrap())
            .collect();
        slots.sort_unstable();
        let total = u32::from(THREADS) * u32::from(EACH);
        assert_eq!(slots, (0..total).collect::<Vec<u32>>());
        assert_eq!(open(&dir, 1_000).list().unwrap().len(), total as usize);
    }
}
