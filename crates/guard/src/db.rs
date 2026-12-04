//! The guard's database.
//!
//! One SQLite file, used through one connection on one thread.
//!
//! - **The guard never creates it.** A missing or foreign database at start
//!   is an error, and the guard stops; it does not begin again with an empty
//!   one, which would forget every revoked device and every pause.
//!   [`Db::create`] is for the installer and for tests.
//! - Settings are applied and then **read back**; a setting that didn't take
//!   is an error:
//!   - write-ahead log with `synchronous=FULL`, so a committed change
//!     survives a power loss as far as the disk honours a flush;
//!   - `secure_delete=ON`, so deleted content is overwritten in the file;
//!   - `locking_mode=EXCLUSIVE`, so no other connection can open the
//!     database while the guard has it. A second reader would also keep the
//!     write-ahead log from being truncated after a deletion.
//!
//! None of this reaches backups, snapshots or what an SSD keeps.

use std::path::Path;

use rusqlite::{Connection, OpenFlags};

use crate::ids::InstanceId;

/// The schema this code reads and writes.
const SCHEMA_VERSION: i64 = 1;

const SCHEMA: &str = "
CREATE TABLE meta (
    key   TEXT PRIMARY KEY,
    value BLOB NOT NULL
) STRICT;

-- The roster. A device is never removed from it, only revoked: its
-- identifier must not come back as a new device.
CREATE TABLE devices (
    id               BLOB PRIMARY KEY CHECK (length(id) = 32),
    public_key       BLOB NOT NULL CHECK (length(public_key) = 65),
    -- What the user called it. Text from outside: shown as plain text.
    name             TEXT NOT NULL,
    -- The salt of the commitment to the name that the adding device
    -- signed. Deleted together with the name. NULL for a device paired
    -- through the terminal's link, where no device signed for the name.
    name_salt        BLOB CHECK (name_salt IS NULL OR length(name_salt) = 32),
    -- NULL: added from the host terminal. Otherwise the device that signed.
    added_by         BLOB,
    added_at         INTEGER NOT NULL,
    revoked_at       INTEGER,
    last_verified_at INTEGER
) STRICT;

-- Every pause has a number of its own. AUTOINCREMENT, so that a number is
-- never given out twice even after rows are deleted.
CREATE TABLE pauses (
    number     INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at INTEGER NOT NULL,
    lifted_at  INTEGER,
    lifted_by  BLOB
) STRICT;

-- Workspaces. A row is never removed: an identifier is used once.
CREATE TABLE workspaces (
    id         BLOB PRIMARY KEY CHECK (length(id) = 16),
    -- 0 open, 1 switching, 2 private. It only ever goes up.
    state      INTEGER NOT NULL CHECK (state IN (0, 1, 2)),
    -- 0 the user, 1 an open task, 2 a private task.
    origin     INTEGER NOT NULL,
    parent     BLOB,
    -- The current start; NULL while not running.
    start      BLOB,
    -- The switch in progress; set only while switching.
    switch     BLOB,
    -- Which services have confirmed the switch: a set of three bits.
    confirmed  INTEGER NOT NULL DEFAULT 0 CHECK (confirmed BETWEEN 0 AND 7),
    created_at INTEGER NOT NULL,
    deleted_at INTEGER
) STRICT;

-- The rule that matters most about a workspace, kept by the database too:
-- whatever the code above it does, a state never goes back.
CREATE TRIGGER workspace_state_only_rises
BEFORE UPDATE OF state ON workspaces
WHEN NEW.state < OLD.state
BEGIN
    SELECT RAISE(ABORT, 'a workspace state cannot go back');
END;

CREATE TRIGGER workspace_is_never_removed
BEFORE DELETE ON workspaces
BEGIN
    SELECT RAISE(ABORT, 'a workspace row is never removed');
END;

-- Every start there ever was. An identifier is used once.
CREATE TABLE starts (
    id            BLOB PRIMARY KEY CHECK (length(id) = 16),
    workspace     BLOB NOT NULL REFERENCES workspaces (id),
    registered_at INTEGER NOT NULL,
    ended_at      INTEGER
) STRICT;

-- Connections. A row is never removed: an identifier is used once.
CREATE TABLE connections (
    id                BLOB PRIMARY KEY CHECK (length(id) = 16),
    -- 0 mail, 1 model, 2 search.
    kind              INTEGER NOT NULL CHECK (kind IN (0, 1, 2)),
    -- 0 waiting for its secret, 1 waiting for a test, 2 enabled,
    -- 3 disabled, 4 deleted.
    state             INTEGER NOT NULL CHECK (state BETWEEN 0 AND 4),
    -- The settings, as canonical bytes. They may name an account, so they
    -- are deleted, with the two values below, when the connection is.
    settings          BLOB,
    -- The salt of the commitment the devices sign.
    salt              BLOB CHECK (salt IS NULL OR length(salt) = 32),
    -- What the vault and the connector compare before a secret is used.
    -- Not salted: it must not outlive the settings.
    config_hash       BLOB CHECK (config_hash IS NULL OR length(config_hash) = 32),
    -- The salted commitment to kind and settings. It is in the activity log
    -- too, and says nothing once the salt is gone.
    commitment        BLOB NOT NULL CHECK (length(commitment) = 32),
    created_by        BLOB NOT NULL,
    created_at        INTEGER NOT NULL,
    deleted_at        INTEGER,
    -- When the vault said it had deleted the secret.
    secret_deleted_at INTEGER,
    CHECK ((state = 4) = (settings IS NULL)),
    CHECK ((state = 4) = (salt IS NULL)),
    CHECK ((state = 4) = (config_hash IS NULL)),
    CHECK ((state = 4) = (deleted_at IS NOT NULL))
) STRICT;

CREATE TRIGGER connection_is_never_removed
BEFORE DELETE ON connections
BEGIN
    SELECT RAISE(ABORT, 'a connection row is never removed');
END;

CREATE TRIGGER deleted_connection_stays_deleted
BEFORE UPDATE OF state ON connections
WHEN OLD.state = 4 AND NEW.state <> 4
BEGIN
    SELECT RAISE(ABORT, 'a deleted connection does not come back');
END;

-- Actions the guard had to ask a person about. Reads are not kept here.
CREATE TABLE actions (
    id          BLOB PRIMARY KEY CHECK (length(id) = 16),
    workspace   BLOB NOT NULL REFERENCES workspaces (id),
    -- The host's number for the tool call. Not repeated in a workspace.
    call        BLOB NOT NULL CHECK (length(call) = 16),
    connection  BLOB REFERENCES connections (id),
    operation   TEXT NOT NULL,
    -- 0 a tool call of the model, 1 a program in the workspace.
    source      INTEGER NOT NULL CHECK (source IN (0, 1)),
    -- The parameters, as canonical bytes, and the fingerprint computed from
    -- them. The fingerprint is not salted. Both are deleted with the
    -- workspace.
    params      BLOB,
    fingerprint BLOB CHECK (fingerprint IS NULL OR length(fingerprint) = 32),
    created_at  INTEGER NOT NULL,
    UNIQUE (workspace, call),
    CHECK ((params IS NULL) = (fingerprint IS NULL))
) STRICT;

-- Approval cards. One card asks about one action.
CREATE TABLE cards (
    id         BLOB PRIMARY KEY CHECK (length(id) = 16),
    action     BLOB NOT NULL UNIQUE REFERENCES actions (id),
    -- 0 pending, 1 approved, 2 rejected, 3 withdrawn.
    state      INTEGER NOT NULL CHECK (state BETWEEN 0 AND 3),
    created_at INTEGER NOT NULL,
    closed_at  INTEGER,
    -- The card's own single-use number. It is in the manifest and in the
    -- bytes a device signs to decide the card.
    nonce         BLOB NOT NULL CHECK (length(nonce) = 16),
    -- What the user is shown, as canonical bytes, with a salt of its own
    -- inside. Deleted with the workspace.
    manifest      BLOB,
    -- SHA-256 of the manifest: what a device signs. It stays; the salt in
    -- the manifest keeps it from being used to test guesses.
    manifest_hash BLOB NOT NULL CHECK (length(manifest_hash) = 32),
    CHECK ((state = 0) = (closed_at IS NULL))
) STRICT;

-- Every state but pending is final.
CREATE TRIGGER card_is_decided_once
BEFORE UPDATE OF state ON cards
WHEN OLD.state <> 0
BEGIN
    SELECT RAISE(ABORT, 'a card that is no longer pending does not change');
END;

-- External operations: approved actions, each carried out at most once.
CREATE TABLE externals (
    id         BLOB PRIMARY KEY CHECK (length(id) = 16),
    action     BLOB NOT NULL REFERENCES actions (id),
    -- What it rests on: a card's approval, or a grant. One approval, one
    -- operation; a grant's use is recorded with the mail it answers.
    card       BLOB UNIQUE REFERENCES cards (id),
    grant_id   BLOB REFERENCES grants (id),
    -- 1 for a reply sent under a grant: it carries Auto-Submitted.
    auto_reply INTEGER NOT NULL DEFAULT 0 CHECK (auto_reply IN (0, 1)),
    -- 0 waiting to start, 1 started, 2 done, 3 failed (it did not happen),
    -- 4 outcome unknown, 5 void (it never started).
    state      INTEGER NOT NULL CHECK (state BETWEEN 0 AND 5),
    created_at INTEGER NOT NULL,
    started_at INTEGER,
    closed_at  INTEGER,
    CHECK ((state IN (0, 5)) = (started_at IS NULL)),
    CHECK ((state IN (0, 1)) = (closed_at IS NULL)),
    CHECK ((card IS NULL) <> (grant_id IS NULL)),
    CHECK (auto_reply = 0 OR grant_id IS NOT NULL)
) STRICT;

-- At most once, kept by the database too: an operation starts only from
-- waiting, and nothing brings one back to waiting or to started. The only
-- step out of an end state is from unknown to done, when it is found
-- to have happened.
CREATE TRIGGER external_moves_only_forward
BEFORE UPDATE OF state ON externals
WHEN NOT (
    (OLD.state = 0 AND NEW.state IN (1, 5))
    OR (OLD.state = 1 AND NEW.state IN (2, 3, 4))
    OR (OLD.state = 4 AND NEW.state = 2)
)
BEGIN
    SELECT RAISE(ABORT, 'an external operation does not move that way');
END;

-- Releases: an approval for text to leave a private workspace. Each is
-- good for creating one open workspace.
CREATE TABLE releases (
    id         BLOB PRIMARY KEY CHECK (length(id) = 16),
    action     BLOB NOT NULL REFERENCES actions (id),
    card       BLOB NOT NULL UNIQUE REFERENCES cards (id),
    created_at INTEGER NOT NULL,
    -- The one workspace created from it.
    used_by    BLOB UNIQUE REFERENCES workspaces (id),
    used_at    INTEGER,
    -- Set when it was withdrawn before it was used.
    void_at    INTEGER,
    CHECK ((used_by IS NULL) = (used_at IS NULL)),
    CHECK (used_by IS NULL OR void_at IS NULL)
) STRICT;

CREATE TRIGGER release_is_used_once
BEFORE UPDATE OF used_by ON releases
WHEN OLD.used_by IS NOT NULL OR OLD.void_at IS NOT NULL
BEGIN
    SELECT RAISE(ABORT, 'a release is used once, and not after it is void');
END;

-- Repeating scheduled tasks, with the settings the user last confirmed.
CREATE TABLE timers (
    id           BLOB PRIMARY KEY CHECK (length(id) = 16),
    -- Counts the confirmations. A change names the version it was made from.
    version      INTEGER NOT NULL CHECK (version >= 1),
    -- The confirmed settings, as canonical bytes.
    settings     BLOB NOT NULL,
    -- The card whose approval confirmed this version.
    card         BLOB NOT NULL REFERENCES cards (id),
    confirmed_at INTEGER NOT NULL
) STRICT;

CREATE TRIGGER timer_version_goes_up_by_one
BEFORE UPDATE ON timers
WHEN NEW.version <> OLD.version + 1
BEGIN
    SELECT RAISE(ABORT, 'a scheduled task changes only with a new version');
END;

-- Attachments: files stored with the guard before the action that sends
-- them is submitted.
CREATE TABLE attachments (
    id         BLOB PRIMARY KEY CHECK (length(id) = 16),
    -- The workspace that uploaded it. Nobody else can use it.
    workspace  BLOB NOT NULL REFERENCES workspaces (id),
    -- Deleted with the workspace, all three.
    name       TEXT,
    size       INTEGER,
    sha256     BLOB CHECK (sha256 IS NULL OR length(sha256) = 32),
    -- 0 while it is being uploaded.
    complete   INTEGER NOT NULL CHECK (complete IN (0, 1)),
    -- Bytes of the workspace's allowance it holds: its size while the
    -- content is stored or expected, 0 afterwards.
    held       INTEGER NOT NULL CHECK (held >= 0),
    -- The action it was put into, and where in that action's list.
    action     BLOB REFERENCES actions (id),
    position   INTEGER,
    created_at INTEGER NOT NULL,
    CHECK ((action IS NULL) = (position IS NULL))
) STRICT;

-- The content, in the pieces it arrived in.
CREATE TABLE attachment_chunks (
    attachment BLOB NOT NULL REFERENCES attachments (id),
    seq        INTEGER NOT NULL,
    data       BLOB NOT NULL,
    PRIMARY KEY (attachment, seq)
) STRICT, WITHOUT ROWID;

-- An attachment goes into one action and stays there.
CREATE TRIGGER attachment_is_attached_once
BEFORE UPDATE OF action ON attachments
WHEN OLD.action IS NOT NULL
BEGIN
    SELECT RAISE(ABORT, 'an attachment belongs to one action');
END;

-- Checks of outside content. A row is never removed while anything may
-- depend on it.
CREATE TABLE checks (
    id           BLOB PRIMARY KEY CHECK (length(id) = 16),
    -- The workspace that holds the content.
    holder       BLOB NOT NULL REFERENCES workspaces (id),
    -- 0 not checked, 1 nothing found, 2 suspected, 3 can't be checked,
    -- 4 cleared by the user.
    state        INTEGER NOT NULL CHECK (state BETWEEN 0 AND 4),
    -- Whether an attempt to check it failed. It stays unchecked.
    failed       INTEGER NOT NULL DEFAULT 0 CHECK (failed IN (0, 1)),
    -- The hash of the content that was checked, and the salt of the
    -- commitment to it. Both are deleted with the holder.
    content_hash BLOB CHECK (content_hash IS NULL OR length(content_hash) = 32),
    salt         BLOB CHECK (salt IS NULL OR length(salt) = 32),
    commitment   BLOB CHECK (commitment IS NULL OR length(commitment) = 32),
    created_at   INTEGER NOT NULL
) STRICT;

-- A result is not taken back. Only a person clears a suspicion or a check
-- that keeps failing; nothing clears content that can't be checked, and
-- nothing makes checked content unchecked again.
CREATE TRIGGER check_result_stands
BEFORE UPDATE OF state ON checks
WHEN NOT (
    (OLD.state = 0 AND NEW.state IN (1, 2, 3, 4))
    OR (OLD.state = 2 AND NEW.state = 4)
)
BEGIN
    SELECT RAISE(ABORT, 'a check does not move that way');
END;

-- The checks a workspace depends on directly: content it took in itself.
CREATE TABLE workspace_checks (
    workspace BLOB NOT NULL REFERENCES workspaces (id),
    check_id  BLOB NOT NULL REFERENCES checks (id),
    PRIMARY KEY (workspace, check_id)
) STRICT, WITHOUT ROWID;

-- What a workspace depended on when it saved something for others.
CREATE TABLE snapshots (
    id         BLOB PRIMARY KEY CHECK (length(id) = 16),
    source     BLOB NOT NULL REFERENCES workspaces (id),
    created_at INTEGER NOT NULL
) STRICT;

CREATE TABLE snapshot_checks (
    snapshot BLOB NOT NULL REFERENCES snapshots (id),
    check_id BLOB NOT NULL REFERENCES checks (id),
    PRIMARY KEY (snapshot, check_id)
) STRICT, WITHOUT ROWID;

-- The snapshots whose content a workspace was given.
CREATE TABLE workspace_snapshots (
    workspace BLOB NOT NULL REFERENCES workspaces (id),
    snapshot  BLOB NOT NULL REFERENCES snapshots (id),
    PRIMARY KEY (workspace, snapshot)
) STRICT, WITHOUT ROWID;

-- Grants. So far only one kind: reply once to each new mail from one
-- address. A row stays after it is revoked; the card that made it can't
-- make another.
CREATE TABLE grants (
    id         BLOB PRIMARY KEY CHECK (length(id) = 16),
    -- 0 reply.
    kind       INTEGER NOT NULL CHECK (kind = 0),
    connection BLOB NOT NULL REFERENCES connections (id),
    -- The address, with its domain in ASCII.
    address    TEXT NOT NULL,
    -- 0 only the mail that triggered the reply, 1 other private content too.
    scope      INTEGER NOT NULL CHECK (scope IN (0, 1)),
    card       BLOB NOT NULL UNIQUE REFERENCES cards (id),
    created_at INTEGER NOT NULL,
    revoked_at INTEGER
) STRICT;

-- At most one reply grant in force per address and connection.
CREATE UNIQUE INDEX one_grant_per_address
ON grants (connection, address) WHERE revoked_at IS NULL;

-- A grant only ever narrows, and a revoked one stays revoked.
CREATE TRIGGER grant_only_narrows
BEFORE UPDATE ON grants
WHEN NEW.scope > OLD.scope
    OR (OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS NOT OLD.revoked_at)
    OR NEW.kind IS NOT OLD.kind
    OR NEW.connection IS NOT OLD.connection
    OR NEW.address IS NOT OLD.address
    OR NEW.card IS NOT OLD.card
BEGIN
    SELECT RAISE(ABORT, 'a grant only narrows or is revoked');
END;

-- New mail the mail connector reported, and the private workspace made for
-- each.
CREATE TABLE mails (
    connection BLOB NOT NULL REFERENCES connections (id),
    mail       BLOB NOT NULL CHECK (length(mail) = 16),
    -- Set only when the mail may get an automatic reply: the grant in force
    -- when it arrived, its scope then, and the mail's Message-ID and sender
    -- (domain in ASCII). Message-ID and sender go with the workspace.
    grant_id   BLOB REFERENCES grants (id),
    scope      INTEGER CHECK (scope IS NULL OR scope IN (0, 1)),
    message_id TEXT,
    sender     TEXT,
    -- The one workspace made for this mail.
    workspace  BLOB UNIQUE REFERENCES workspaces (id),
    -- 1 once that workspace was given other private content. Never undone.
    used_other INTEGER NOT NULL DEFAULT 0 CHECK (used_other IN (0, 1)),
    -- The automatic reply that used the mail's one chance.
    external   BLOB UNIQUE REFERENCES externals (id),
    -- 1 when the chance can no longer be used: revoked, or the workspace
    -- deleted before it was used.
    void       INTEGER NOT NULL DEFAULT 0 CHECK (void IN (0, 1)),
    reported_at INTEGER NOT NULL,
    PRIMARY KEY (connection, mail),
    CHECK ((grant_id IS NULL) = (scope IS NULL))
) STRICT, WITHOUT ROWID;

-- One Message-ID gets at most one chance on a connection, however many
-- mails carry it.
CREATE UNIQUE INDEX one_chance_per_message_id
ON mails (connection, message_id) WHERE grant_id IS NOT NULL;

CREATE TRIGGER mail_chance_is_used_once
BEFORE UPDATE ON mails
WHEN (OLD.used_other = 1 AND NEW.used_other = 0)
    OR (OLD.void = 1 AND NEW.void = 0)
    OR (OLD.external IS NOT NULL AND NEW.external IS NOT OLD.external)
    OR (OLD.workspace IS NOT NULL AND NEW.workspace IS NOT OLD.workspace)
    OR NEW.grant_id IS NOT OLD.grant_id
    OR NEW.scope IS NOT OLD.scope
BEGIN
    SELECT RAISE(ABORT, 'a mail gets one chance at an automatic reply');
END;

-- Automatic replies, and whether the user has opened each in full.
CREATE TABLE auto_replies (
    external   BLOB PRIMARY KEY REFERENCES externals (id),
    connection BLOB NOT NULL REFERENCES connections (id),
    address    TEXT NOT NULL,
    seen_at    INTEGER
) STRICT;

-- The activity log. Records are only ever added. `record` is the canonical
-- bytes of one record, `chain` their SHA-256.
CREATE TABLE log (
    seq    INTEGER PRIMARY KEY,
    record BLOB NOT NULL,
    chain  BLOB NOT NULL CHECK (length(chain) = 32)
) STRICT;
";

/// Why the database could not be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DbError {
    /// The file is not there. It is not created.
    Missing,
    /// The file is there but is not this guard's database, or is of another
    /// schema version.
    NotOurs,
    /// A required setting did not take effect.
    Setting(&'static str),
    /// SQLite refused an operation.
    Sqlite,
}

impl core::fmt::Display for DbError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Missing => f.write_str("the guard's database is missing"),
            Self::NotOurs => f.write_str("the file is not this guard's database"),
            Self::Setting(name) => write!(f, "database setting {name} did not take effect"),
            Self::Sqlite => f.write_str("a database operation failed"),
        }
    }
}

impl core::error::Error for DbError {}

impl From<rusqlite::Error> for DbError {
    fn from(_: rusqlite::Error) -> Self {
        // SQLite's own text can quote values; it is not passed on.
        Self::Sqlite
    }
}

/// The guard's one connection.
pub struct Db {
    pub(crate) conn: Connection,
}

impl Db {
    /// Creates a new database for a new instance. Fails if the file exists.
    /// For the installer and for tests; the guard never calls this on its
    /// own.
    pub fn create(path: &Path, instance: InstanceId) -> Result<(), DbError> {
        // The empty file is made first, and only if nothing is there: an
        // existing database is never opened for creation.
        std::fs::File::create_new(path).map_err(|_| DbError::Sqlite)?;
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        configure(&conn)?;
        conn.execute_batch(&format!(
            "BEGIN IMMEDIATE;{SCHEMA}PRAGMA user_version = {SCHEMA_VERSION};COMMIT;"
        ))?;
        conn.execute(
            "INSERT INTO meta (key, value) VALUES ('instance', ?1)",
            [instance.as_bytes().as_slice()],
        )?;
        conn.close().map_err(|_| DbError::Sqlite)
    }

    /// Opens the existing database.
    pub fn open(path: &Path) -> Result<Self, DbError> {
        // SQLite would create an empty file for a missing path only with the
        // CREATE flag, which is not given; this check gives a clear error.
        if !path.is_file() {
            return Err(DbError::Missing);
        }
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        configure(&conn)?;
        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .map_err(|_| DbError::NotOurs)?;
        if version != SCHEMA_VERSION {
            return Err(DbError::NotOurs);
        }
        Ok(Self { conn })
    }

    /// The instance this database belongs to.
    pub fn instance(&self) -> Result<InstanceId, DbError> {
        let bytes: Vec<u8> = self
            .conn
            .query_row("SELECT value FROM meta WHERE key = 'instance'", [], |row| {
                row.get(0)
            })
            .map_err(|_| DbError::NotOurs)?;
        <[u8; 16]>::try_from(bytes)
            .map(InstanceId::from_bytes)
            .map_err(|_| DbError::NotOurs)
    }

    /// Empties the write-ahead log, so that content deleted from the
    /// database is not still readable there. `false` when the log could not
    /// be emptied; the content must then not be reported as cleared.
    pub(crate) fn truncate_log(&self) -> bool {
        let busy: rusqlite::Result<i64> =
            self.conn
                .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| row.get(0));
        busy == Ok(0)
    }
}

fn configure(conn: &Connection) -> Result<(), DbError> {
    // Each setting is written, then read back and compared.
    let settings: [(&'static str, &str, &str); 5] = [
        ("locking_mode", "EXCLUSIVE", "exclusive"),
        ("journal_mode", "WAL", "wal"),
        ("synchronous", "FULL", "2"),
        ("secure_delete", "ON", "1"),
        ("foreign_keys", "ON", "1"),
    ];
    for (name, value, expected) in settings {
        // `PRAGMA x = y` may itself return a row; ignore it and ask again.
        let _: Result<String, _> = conn.query_row(&format!("PRAGMA {name} = {value}"), [], text);
        let seen = conn
            .query_row(&format!("PRAGMA {name}"), [], text)
            .map_err(|_| DbError::NotOurs)?;
        if !seen.eq_ignore_ascii_case(expected) {
            return Err(DbError::Setting(name));
        }
    }
    Ok(())
}

/// A pragma's value as text, whether SQLite returns it as text or a number.
fn text(row: &rusqlite::Row<'_>) -> rusqlite::Result<String> {
    use rusqlite::types::ValueRef;
    Ok(match row.get_ref(0)? {
        ValueRef::Integer(number) => number.to_string(),
        ValueRef::Text(bytes) => String::from_utf8_lossy(bytes).into_owned(),
        ValueRef::Null | ValueRef::Real(_) | ValueRef::Blob(_) => String::new(),
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
pub(crate) mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU32, Ordering};

    /// A directory that is removed when the test ends.
    pub(crate) struct TempDir(pub(crate) PathBuf);

    impl TempDir {
        pub(crate) fn new() -> Self {
            static NEXT: AtomicU32 = AtomicU32::new(0);
            let dir = std::env::temp_dir().join(format!(
                "guard-test-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir(&dir).unwrap();
            Self(dir)
        }

        pub(crate) fn db(&self) -> PathBuf {
            self.0.join("guard.db")
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    const INSTANCE: InstanceId = InstanceId::from_bytes([7; 16]);

    #[test]
    fn a_created_database_opens_with_every_setting_in_effect() {
        let dir = TempDir::new();
        Db::create(&dir.db(), INSTANCE).unwrap();
        let db = Db::open(&dir.db()).unwrap();
        assert_eq!(db.instance(), Ok(INSTANCE));
        let pragma = |name: &str| -> String {
            db.conn
                .query_row(&format!("PRAGMA {name}"), [], text)
                .unwrap()
        };
        assert_eq!(pragma("journal_mode"), "wal");
        assert_eq!(pragma("synchronous"), "2");
        assert_eq!(pragma("secure_delete"), "1");
        assert_eq!(pragma("locking_mode"), "exclusive");
        assert_eq!(pragma("user_version"), "1");
    }

    #[test]
    fn a_missing_database_is_an_error_and_is_not_created() {
        let dir = TempDir::new();
        assert_eq!(Db::open(&dir.db()).err(), Some(DbError::Missing));
        assert!(!dir.db().exists());
        assert_eq!(std::fs::read_dir(&dir.0).unwrap().count(), 0);
    }

    #[test]
    fn creating_over_an_existing_database_fails() {
        let dir = TempDir::new();
        Db::create(&dir.db(), INSTANCE).unwrap();
        assert!(Db::create(&dir.db(), InstanceId::from_bytes([8; 16])).is_err());
        assert_eq!(Db::open(&dir.db()).unwrap().instance(), Ok(INSTANCE));
    }

    #[test]
    fn a_file_that_is_not_the_guards_database_is_refused() {
        let dir = TempDir::new();
        // An empty file: SQLite takes it for an empty database.
        std::fs::write(dir.db(), b"").unwrap();
        assert_eq!(Db::open(&dir.db()).err(), Some(DbError::NotOurs));
        // Not a database at all.
        std::fs::write(dir.db(), b"this is not a database, it is a text file").unwrap();
        assert!(Db::open(&dir.db()).is_err());
        // Somebody else's database.
        std::fs::remove_file(dir.db()).unwrap();
        let other = Connection::open(dir.db()).unwrap();
        other
            .execute_batch("CREATE TABLE t (x); PRAGMA user_version = 7;")
            .unwrap();
        other.close().unwrap();
        assert_eq!(Db::open(&dir.db()).err(), Some(DbError::NotOurs));
    }

    /// While the guard has the database, nothing else can read or write it.
    #[test]
    fn no_second_connection_can_use_the_database() {
        let dir = TempDir::new();
        Db::create(&dir.db(), INSTANCE).unwrap();
        let db = Db::open(&dir.db()).unwrap();
        // Touch it, so that the exclusive lock is really taken.
        db.conn
            .execute("INSERT INTO pauses (created_at) VALUES (1)", [])
            .unwrap();

        let second = Connection::open_with_flags(dir.db(), OpenFlags::SQLITE_OPEN_READ_ONLY);
        let read = second.and_then(|conn| {
            conn.query_row("SELECT count(*) FROM pauses", [], |row| {
                row.get::<_, i64>(0)
            })
        });
        assert!(read.is_err(), "a second connection read {read:?}");
        assert!(Db::open(&dir.db()).is_err());
        drop(db);
        assert!(Db::open(&dir.db()).is_ok());
    }

    /// Deleted content must not stay readable in the database file or its
    /// write-ahead log.
    #[test]
    fn deleted_content_is_gone_from_the_files() {
        let dir = TempDir::new();
        Db::create(&dir.db(), INSTANCE).unwrap();
        let db = Db::open(&dir.db()).unwrap();
        let marker = b"MARKER-7f3a9c-THAT-MUST-NOT-REMAIN";
        db.conn
            .execute(
                "INSERT INTO meta (key, value) VALUES ('m', ?1)",
                [marker.as_slice()],
            )
            .unwrap();
        let contains = |needle: &[u8]| {
            ["guard.db", "guard.db-wal"].iter().any(|name| {
                std::fs::read(dir.0.join(name))
                    .map(|bytes| bytes.windows(needle.len()).any(|w| w == needle))
                    .unwrap_or(false)
            })
        };
        // Control: before deletion it really is in the files.
        assert!(contains(marker), "the marker never reached the files");

        db.conn
            .execute("DELETE FROM meta WHERE key = 'm'", [])
            .unwrap();
        let (busy, _, _): (i64, i64, i64) = db
            .conn
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })
            .unwrap();
        assert_eq!(busy, 0, "the checkpoint was blocked");
        assert!(!contains(marker), "deleted content is still in the files");
    }
}
