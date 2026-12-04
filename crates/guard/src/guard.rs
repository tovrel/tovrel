//! The guard's decisions about devices and pauses.
//!
//! Everything a device agrees to goes through [`Guard::act`]:
//!
//! 1. the signing device is on the roster and not revoked;
//! 2. the nonce was issued to that device for exactly that action and is
//!    alive;
//! 3. the guard builds the signed bytes itself and checks the signature
//!    against the key on the roster;
//! 4. inside one database transaction, the state the action depends on is
//!    checked again and the action is applied;
//! 5. after the commit the nonce is used up.
//!
//! A bad signature doesn't use the nonce up: otherwise whoever relays
//! requests could burn a user's nonces. A second submission of the same,
//! valid request finds its nonce gone and is refused.
//!
//! Pausing needs no signature, so that it still works when a device is lost.
//! Lifting a pause does.

use std::collections::HashMap;
use std::time::Duration;

use rusqlite::{OptionalExtension, TransactionBehavior};

use crate::action::IssuedReceipt;
use crate::add::PendingName;
use crate::attachment::Upload;
use crate::commit;
use crate::connection::{self, Change, PendingConnection};
use crate::db::{Db, DbError};
use crate::ids::{AttachmentId, DeviceId, GrantId, InstanceId, Nonce, ReceiptId};
use crate::key::{DeviceKey, SIGNATURE_LEN};
use crate::log::{self, Entry, Signed};
use crate::message::Action;
use crate::nonce::{NonceError, NonceTable};

/// Where the guard gets random bytes from. Passed in so that tests are
/// repeatable.
pub trait Entropy {
    /// Fills `out` with unpredictable bytes, or reports failure. On failure
    /// nothing may be issued.
    fn fill(&mut self, out: &mut [u8]) -> bool;
}

/// The operating system's random bytes.
pub struct OsEntropy;

impl Entropy for OsEntropy {
    fn fill(&mut self, out: &mut [u8]) -> bool {
        use std::io::Read;
        std::fs::File::open("/dev/urandom")
            .and_then(|mut file| file.read_exact(out))
            .is_ok()
    }
}

/// The two clocks an operation needs.
#[derive(Clone, Copy, Debug)]
pub struct Now {
    /// Time since the guard started, from a monotonic clock. Decides whether
    /// a nonce is alive.
    pub monotonic: Duration,
    /// Wall-clock time in seconds since the Unix epoch. Only written into
    /// records for people to read; no decision depends on it.
    pub unix_seconds: i64,
}

/// Why something was not done.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Denied {
    /// The key is not a P-256 public key in the accepted form.
    BadKey,
    /// The device is not on the roster.
    UnknownDevice,
    /// The device has been revoked.
    RevokedDevice,
    /// The device is already on the roster. Its identifier is never reused.
    KnownDevice,
    /// The roster has a device that isn't revoked, so a new one must be
    /// added with that device's signature, not from the terminal.
    DevicesExist,
    /// No pairing link is open under that number, or it has expired.
    NoPairing,
    /// The proof was not made with the link's secret over this request.
    BadProof,
    /// The link was used for another request.
    PairingUsed,
    /// The nonce was not accepted.
    Nonce(NonceError),
    /// The signature is not the device's signature over this action.
    BadSignature,
    /// The action refers to a pause that is not the current one, or nothing
    /// is paused.
    NotCurrentPause,
    /// The action can't be put into signed bytes.
    Unencodable,
    /// This action needs content the guard must be given first; it has its
    /// own request.
    NeedsContent,
    /// No workspace has this identifier.
    UnknownWorkspace,
    /// The identifier belongs to a workspace already, perhaps a deleted one.
    KnownWorkspace,
    /// The workspace has been deleted.
    DeletedWorkspace,
    /// The workspace is not in the state this needs.
    WrongState,
    /// Not the workspace's current start.
    WrongStart,
    /// The start's identifier was used before.
    KnownStart,
    /// The workspace has a current start.
    Running,
    /// Not the switch in progress.
    WrongSwitch,
    /// Everything is paused.
    Paused,
    /// The settings are not in the accepted form.
    BadConfig,
    /// No connection has this identifier.
    UnknownConnection,
    /// The identifier belongs to a connection already, perhaps a deleted
    /// one.
    KnownConnection,
    /// The connection has been deleted.
    DeletedConnection,
    /// The connection is not in the state this needs.
    WrongConnectionState,
    /// The configuration named is not the connection's.
    ChangedConfig,
    /// No card has this identifier.
    UnknownCard,
    /// The card is no longer pending: it was decided or withdrawn.
    CardClosed,
    /// No release has this identifier.
    UnknownRelease,
    /// The release was used for another workspace, or withdrawn.
    ReleaseUsed,
    /// No scheduled task has this identifier.
    UnknownTimer,
    /// The scheduled task's settings are no longer the version the change
    /// was made from.
    ChangedTimer,
    /// No external operation has this identifier.
    UnknownExternal,
    /// The external operation is not in the state this needs. One that was
    /// started is never started again.
    WrongExternalState,
    /// No grant has this identifier.
    UnknownGrant,
    /// The grant has been revoked.
    GrantRevoked,
    /// A grant for this already exists: the card made one, or one is in
    /// force for the address.
    GrantExists,
    /// The card doesn't offer this, or its manifest is gone.
    NotOffered,
    /// The card was not approved.
    CardNotApproved,
    /// The grant can't be narrowed further.
    AlreadyNarrow,
    /// No mail was reported under this identifier.
    UnknownMail,
    /// The mail has its workspace already.
    MailTaken,
    /// No check has this identifier.
    UnknownCheck,
    /// The check is not in the state this needs.
    WrongCheckState,
    /// Not the content this check is about.
    ChangedContent,
    /// No snapshot has this identifier.
    UnknownSnapshot,
    /// No upload is going on under this identifier.
    UnknownAttachment,
    /// The upload was not the size it declared, or declared a size that
    /// can't be written down. It was deleted.
    BadUpload,
    /// Not a plain file name.
    BadName,
    /// The workspace's space for attachments is used up. What it has
    /// stored stays; it can free space by giving something up.
    NoSpace,
    /// The receipt was never issued, was used, has expired, was voided by a
    /// restart, or is for another read.
    BadReceipt,
    /// The decision took effect, but what it deleted may still be readable
    /// in the database's log file. Clearing has to be tried again; nothing
    /// may be shown as cleared before that.
    NotCleared,
    /// Random bytes could not be had.
    NoEntropy,
    /// The database refused. Nothing was changed.
    Storage,
}

impl core::fmt::Display for Denied {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::BadKey => "not an acceptable device key",
            Self::UnknownDevice => "unknown device",
            Self::RevokedDevice => "device is revoked",
            Self::KnownDevice => "device is already known",
            Self::DevicesExist => "a device exists; the terminal can't add another",
            Self::NoPairing => "no such pairing link",
            Self::BadProof => "pairing proof does not match",
            Self::PairingUsed => "pairing link was already used",
            Self::Nonce(NonceError::Unknown) => "nonce is unknown or already used",
            Self::Nonce(NonceError::Expired) => "nonce has expired",
            Self::Nonce(NonceError::Mismatch) => "nonce is for another device or action",
            Self::BadSignature => "signature does not verify",
            Self::NotCurrentPause => "not the current pause",
            Self::Unencodable => "action can't be encoded",
            Self::NeedsContent => "this action has its own request",
            Self::UnknownWorkspace => "unknown workspace",
            Self::KnownWorkspace => "workspace identifier is already used",
            Self::DeletedWorkspace => "workspace is deleted",
            Self::WrongState => "workspace is not in the required state",
            Self::WrongStart => "not the workspace's current start",
            Self::KnownStart => "start identifier is already used",
            Self::Running => "workspace is running",
            Self::WrongSwitch => "not the switch in progress",
            Self::Paused => "everything is paused",
            Self::BadConfig => "settings are not in the accepted form",
            Self::UnknownConnection => "unknown connection",
            Self::KnownConnection => "connection identifier is already used",
            Self::DeletedConnection => "connection is deleted",
            Self::WrongConnectionState => "connection is not in the required state",
            Self::ChangedConfig => "not the connection's configuration",
            Self::UnknownCard => "unknown card",
            Self::CardClosed => "card is no longer pending",
            Self::UnknownRelease => "unknown release",
            Self::ReleaseUsed => "release was used or withdrawn",
            Self::UnknownTimer => "unknown scheduled task",
            Self::ChangedTimer => "scheduled task has other settings now",
            Self::UnknownExternal => "unknown external operation",
            Self::WrongExternalState => "external operation is not in the required state",
            Self::UnknownGrant => "unknown grant",
            Self::GrantRevoked => "grant is revoked",
            Self::GrantExists => "such a grant exists already",
            Self::NotOffered => "the card does not offer this",
            Self::CardNotApproved => "card was not approved",
            Self::AlreadyNarrow => "grant is already as narrow as it gets",
            Self::UnknownMail => "unknown mail",
            Self::MailTaken => "the mail has its workspace already",
            Self::UnknownCheck => "unknown check",
            Self::WrongCheckState => "check is not in the required state",
            Self::ChangedContent => "not the content this check is about",
            Self::UnknownSnapshot => "unknown snapshot",
            Self::UnknownAttachment => "unknown attachment",
            Self::BadUpload => "upload was not the size it declared",
            Self::BadName => "not a plain file name",
            Self::NoSpace => "the workspace's space for attachments is used up",
            Self::BadReceipt => "receipt is not valid for this read",
            Self::NotCleared => "done, but deleted content is not yet cleared",
            Self::NoEntropy => "no random bytes",
            Self::Storage => "the database refused",
        })
    }
}

impl core::error::Error for Denied {}

impl From<log::AppendError> for Denied {
    fn from(_: log::AppendError) -> Self {
        Self::Storage
    }
}

impl From<rusqlite::Error> for Denied {
    fn from(_: rusqlite::Error) -> Self {
        Self::Storage
    }
}

/// A device as the roster has it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Device {
    /// Its identifier.
    pub id: DeviceId,
    /// Its public key.
    pub key: DeviceKey,
    /// What the user called it. Text from outside.
    pub name: String,
    /// The device that added it; `None` for the host terminal.
    pub added_by: Option<DeviceId>,
    /// Whether it has been revoked.
    pub revoked: bool,
}

/// What the guard is told at start. The two lifetimes have no built-in
/// value: the right ones come from watching real pairings and approvals.
#[derive(Clone, Debug)]
pub struct Settings {
    /// How long an issued nonce may be used.
    pub nonce_lifetime: Duration,
    /// How long a pairing link may be used.
    pub pairing_lifetime: Duration,
    /// How long a receipt for a read can be used. It only has to cover the
    /// hop between two host services; the value comes from measuring that.
    pub receipt_lifetime: Duration,
    /// How many bytes of attachments one workspace may have stored or be
    /// uploading at a time. Computed by whoever installs the guard, from
    /// the disk and the user's choices.
    pub attachment_space: u64,
    /// The console's origin, as configured on the host. It is part of what a
    /// pairing proves.
    pub console_origin: String,
}

/// The guard.
pub struct Guard<E: Entropy> {
    pub(crate) db: Db,
    pub(crate) instance: InstanceId,
    pub(crate) nonces: NonceTable,
    pub(crate) entropy: E,
    pub(crate) settings: Settings,
    pub(crate) pairing: Option<crate::pairing::Open>,
    pub(crate) pending_names: HashMap<Nonce, PendingName>,
    pub(crate) pending_connections: HashMap<Nonce, PendingConnection>,
    pub(crate) receipts: HashMap<ReceiptId, IssuedReceipt>,
    pub(crate) uploads: HashMap<AttachmentId, Upload>,
}

impl<E: Entropy> Guard<E> {
    /// Starts on an existing database.
    pub fn open(db: Db, entropy: E, settings: Settings, now: Now) -> Result<Self, DbError> {
        let instance = db.instance()?;
        let mut guard = Self {
            db,
            instance,
            nonces: NonceTable::new(settings.nonce_lifetime),
            entropy,
            settings,
            pairing: None,
            pending_names: HashMap::new(),
            pending_connections: HashMap::new(),
            receipts: HashMap::new(),
            uploads: HashMap::new(),
        };
        // A restart leaves every unfinished switch unfinished.
        guard.discard_confirmations().map_err(|_| DbError::Sqlite)?;
        // And nothing that was approved before the restart starts after it.
        guard.settle_externals(now).map_err(|_| DbError::Sqlite)?;
        // An upload that was going on is over.
        guard.discard_incomplete().map_err(|_| DbError::Sqlite)?;
        Ok(guard)
    }

    /// This installation's identifier.
    pub fn instance(&self) -> InstanceId {
        self.instance
    }

    /// Looks a device up on the roster.
    pub fn device(&self, id: DeviceId) -> Result<Option<Device>, Denied> {
        let row = self
            .db
            .conn
            .query_row(
                "SELECT public_key, added_by, revoked_at, name FROM devices WHERE id = ?1",
                [id.as_bytes().as_slice()],
                |row| {
                    Ok((
                        row.get::<_, Vec<u8>>(0)?,
                        row.get::<_, Option<Vec<u8>>>(1)?,
                        row.get::<_, Option<i64>>(2)?,
                        row.get::<_, String>(3)?,
                    ))
                },
            )
            .optional()?;
        let Some((key, added_by, revoked_at, name)) = row else {
            return Ok(None);
        };
        // What is stored was checked when it was stored; if it doesn't read
        // back as a key for this identifier, the database is not to be
        // trusted.
        let key = DeviceKey::from_bytes(&key).ok_or(Denied::Storage)?;
        if key.device_id() != id {
            return Err(Denied::Storage);
        }
        let added_by = match added_by {
            None => None,
            Some(bytes) => Some(
                <[u8; 32]>::try_from(bytes)
                    .map(DeviceId::from_bytes)
                    .map_err(|_| Denied::Storage)?,
            ),
        };
        Ok(Some(Device {
            id,
            key,
            name,
            added_by,
            revoked: revoked_at.is_some(),
        }))
    }

    /// A device that may sign: on the roster and not revoked.
    pub(crate) fn active_device(&self, id: DeviceId) -> Result<Device, Denied> {
        match self.device(id)? {
            None => Err(Denied::UnknownDevice),
            Some(device) if device.revoked => Err(Denied::RevokedDevice),
            Some(device) => Ok(device),
        }
    }

    /// How many devices on the roster can sign.
    pub(crate) fn able_devices(&self) -> Result<i64, Denied> {
        Ok(self.db.conn.query_row(
            "SELECT count(*) FROM devices WHERE revoked_at IS NULL",
            [],
            |row| row.get(0),
        )?)
    }

    /// Puts a device on the roster by way of the host terminal's pairing
    /// link. Only when no device on the roster can sign: the first device,
    /// or after every device was lost and revoked. Otherwise a new device
    /// needs an existing device's signature.
    pub(crate) fn register_first(
        &mut self,
        key: &DeviceKey,
        name: &str,
        now: Now,
    ) -> Result<DeviceId, Denied> {
        let id = key.device_id();
        let tx = self
            .db
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let able: i64 = tx.query_row(
            "SELECT count(*) FROM devices WHERE revoked_at IS NULL",
            [],
            |row| row.get(0),
        )?;
        if able != 0 {
            return Err(Denied::DevicesExist);
        }
        let known: i64 = tx.query_row(
            "SELECT count(*) FROM devices WHERE id = ?1",
            [id.as_bytes().as_slice()],
            |row| row.get(0),
        )?;
        if known != 0 {
            // A revoked device doesn't come back under the same key.
            return Err(Denied::KnownDevice);
        }
        tx.execute(
            "INSERT INTO devices (id, public_key, name, added_by, added_at) \
             VALUES (?1, ?2, ?3, NULL, ?4)",
            rusqlite::params![
                id.as_bytes().as_slice(),
                key.as_bytes().as_slice(),
                name,
                now.unix_seconds
            ],
        )?;
        log::append(&tx, now.unix_seconds, &Entry::DeviceEnrolled { device: id })?;
        tx.commit()?;
        Ok(id)
    }

    /// The activity log's records after number `after`, as their bytes, for
    /// a device to check with [`log::verify`] from the point it remembers.
    pub fn log_after(&self, after: u64) -> Result<Vec<Vec<u8>>, Denied> {
        Ok(log::read_after(&self.db.conn, after)?)
    }

    /// The number of the pause in effect, if anything is paused.
    pub fn paused(&self) -> Result<Option<u64>, Denied> {
        let number: Option<i64> = self.db.conn.query_row(
            "SELECT max(number) FROM pauses WHERE lifted_at IS NULL",
            [],
            |row| row.get(0),
        )?;
        number
            .map(|n| u64::try_from(n).map_err(|_| Denied::Storage))
            .transpose()
    }

    /// Pauses everything and returns the number of this pause. Needs no
    /// signature. Pausing again while paused gives a new number, and only
    /// that one can then be lifted.
    pub fn pause(&mut self, now: Now) -> Result<u64, Denied> {
        let tx = self
            .db
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO pauses (created_at) VALUES (?1)",
            [now.unix_seconds],
        )?;
        let pause = u64::try_from(tx.last_insert_rowid()).map_err(|_| Denied::Storage)?;
        // If it can't be recorded, it doesn't happen. For a pause that is
        // the worse outcome; the design keeps a small separate store for
        // exactly this, which doesn't exist yet.
        log::append(&tx, now.unix_seconds, &Entry::Paused { pause })?;
        tx.commit()?;
        Ok(pause)
    }

    /// Whether the state an action depends on is what the action says.
    fn fits_current_state(conn: &rusqlite::Connection, action: Action) -> Result<(), Denied> {
        match action {
            Action::RevokeDevice { target } => {
                let revoked: Option<Option<i64>> = conn
                    .query_row(
                        "SELECT revoked_at FROM devices WHERE id = ?1",
                        [target.as_bytes().as_slice()],
                        |row| row.get(0),
                    )
                    .optional()?;
                match revoked {
                    None => Err(Denied::UnknownDevice),
                    Some(Some(_)) => Err(Denied::RevokedDevice),
                    Some(None) => Ok(()),
                }
            }
            Action::AddDevice { public_key, .. } => {
                // Not on the roster in any state: a revoked device doesn't
                // come back under the same key.
                let id = DeviceId::of_public_key(&public_key);
                let known: i64 = conn.query_row(
                    "SELECT count(*) FROM devices WHERE id = ?1",
                    [id.as_bytes().as_slice()],
                    |row| row.get(0),
                )?;
                if known == 0 {
                    Ok(())
                } else {
                    Err(Denied::KnownDevice)
                }
            }
            Action::Resume { pause } => {
                let current: Option<i64> = conn.query_row(
                    "SELECT max(number) FROM pauses WHERE lifted_at IS NULL",
                    [],
                    |row| row.get(0),
                )?;
                if current.and_then(|n| u64::try_from(n).ok()) == Some(pause) {
                    Ok(())
                } else {
                    Err(Denied::NotCurrentPause)
                }
            }
            Action::CreateConnection { connection, config } => {
                connection::fits(conn, Change::Create, connection, config)
            }
            Action::EnableConnection { connection, config } => {
                connection::fits(conn, Change::Enable, connection, config)
            }
            Action::DisableConnection { connection, config } => {
                connection::fits(conn, Change::Disable, connection, config)
            }
            Action::DeleteConnection { connection, config } => {
                connection::fits(conn, Change::Delete, connection, config)
            }
            Action::ConfirmFalseAlarm { check, content } => {
                crate::check::fits(conn, check, content, false)
            }
            Action::AllowFailedCheck { check, content } => {
                crate::check::fits(conn, check, content, true)
            }
            Action::CreateGrant {
                card,
                manifest,
                option,
            } => crate::grant::fits_create(conn, card, manifest, option).map(|_| ()),
            Action::NarrowGrant { grant } => crate::grant::fits_narrow(conn, grant),
            Action::RevokeGrant { grant } => crate::grant::fits_revoke(conn, grant),
        }
    }

    /// Issues a nonce to a device for an action, and returns it with the
    /// bytes the device is to sign. An action that doesn't fit the current
    /// state gets none.
    pub fn request_nonce(
        &mut self,
        device: DeviceId,
        action: Action,
        now: Now,
    ) -> Result<(Nonce, Vec<u8>), Denied> {
        match action {
            Action::RevokeDevice { .. }
            | Action::Resume { .. }
            | Action::EnableConnection { .. }
            | Action::DisableConnection { .. }
            | Action::DeleteConnection { .. }
            | Action::ConfirmFalseAlarm { .. }
            | Action::AllowFailedCheck { .. }
            | Action::CreateGrant { .. }
            | Action::NarrowGrant { .. }
            | Action::RevokeGrant { .. } => self.issue(device, action, now),
            // The guard has to be given the name, or the settings, first.
            Action::AddDevice { .. } | Action::CreateConnection { .. } => Err(Denied::NeedsContent),
        }
    }

    /// Issues a nonce for an action that fits the current state.
    pub(crate) fn issue(
        &mut self,
        device: DeviceId,
        action: Action,
        now: Now,
    ) -> Result<(Nonce, Vec<u8>), Denied> {
        self.active_device(device)?;
        Self::fits_current_state(&self.db.conn, action)?;
        let mut bytes = [0u8; 16];
        if !self.entropy.fill(&mut bytes) {
            return Err(Denied::NoEntropy);
        }
        let nonce = Nonce::from_bytes(bytes);
        let to_sign = action
            .signed_bytes(self.instance, device, nonce)
            .ok_or(Denied::Unencodable)?;
        self.nonces.issue(nonce, device, action, now.monotonic);
        Ok((nonce, to_sign))
    }

    /// Carries out an action a device signed. See the module text for the
    /// order of the checks.
    pub fn act(
        &mut self,
        device: DeviceId,
        action: Action,
        nonce: Nonce,
        signature: &[u8],
        now: Now,
    ) -> Result<(), Denied> {
        let signer = self.active_device(device)?;
        self.nonces
            .check(nonce, device, action, now.monotonic)
            .map_err(Denied::Nonce)?;
        let signed = action
            .signed_bytes(self.instance, device, nonce)
            .ok_or(Denied::Unencodable)?;
        if !signer.key.verify(&signed, signature) {
            return Err(Denied::BadSignature);
        }
        // For a new device: the name and salt the guard stored when it made
        // the offer. They must still give the commitment that was signed.
        let new_device = match action {
            Action::AddDevice {
                public_key,
                name_commitment,
            } => {
                let pending = self
                    .pending_names
                    .get(&nonce)
                    .ok_or(Denied::Nonce(NonceError::Unknown))?;
                if commit::device_name(&pending.salt, &pending.name) != Some(name_commitment) {
                    return Err(Denied::Storage);
                }
                let key = DeviceKey::from_bytes(&public_key).ok_or(Denied::BadKey)?;
                Some((key, pending.name.clone(), pending.salt))
            }
            Action::RevokeDevice { .. }
            | Action::Resume { .. }
            | Action::CreateConnection { .. }
            | Action::EnableConnection { .. }
            | Action::DisableConnection { .. }
            | Action::DeleteConnection { .. }
            | Action::ConfirmFalseAlarm { .. }
            | Action::AllowFailedCheck { .. }
            | Action::CreateGrant { .. }
            | Action::NarrowGrant { .. }
            | Action::RevokeGrant { .. } => None,
        };
        // For a new connection: the settings and salt the guard stored when
        // it made the offer, checked the same way.
        let new_connection = match action {
            Action::CreateConnection { config, .. } => {
                let pending = self
                    .pending_connections
                    .get(&nonce)
                    .ok_or(Denied::Nonce(NonceError::Unknown))?;
                if pending.config.commitment(&pending.salt) != Some(config) {
                    return Err(Denied::Storage);
                }
                Some(pending.clone())
            }
            Action::RevokeDevice { .. }
            | Action::AddDevice { .. }
            | Action::Resume { .. }
            | Action::EnableConnection { .. }
            | Action::DisableConnection { .. }
            | Action::DeleteConnection { .. }
            | Action::ConfirmFalseAlarm { .. }
            | Action::AllowFailedCheck { .. }
            | Action::CreateGrant { .. }
            | Action::NarrowGrant { .. }
            | Action::RevokeGrant { .. } => None,
        };

        // A new grant's identifier.
        let mut fresh = [0u8; 16];
        if let Action::CreateGrant { .. } = action
            && !self.entropy.fill(&mut fresh)
        {
            return Err(Denied::NoEntropy);
        }
        let fresh = GrantId::from_bytes(fresh);

        let tx = self
            .db
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        Self::fits_current_state(&tx, action)?;
        match action {
            Action::RevokeDevice { target } => {
                tx.execute(
                    "UPDATE devices SET revoked_at = ?1 WHERE id = ?2 AND revoked_at IS NULL",
                    rusqlite::params![now.unix_seconds, target.as_bytes().as_slice()],
                )?;
            }
            Action::AddDevice { .. } => {
                let (key, name, salt) = new_device.as_ref().ok_or(Denied::Storage)?;
                tx.execute(
                    "INSERT INTO devices (id, public_key, name, name_salt, added_by, added_at) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    rusqlite::params![
                        key.device_id().as_bytes().as_slice(),
                        key.as_bytes().as_slice(),
                        name,
                        salt.as_slice(),
                        device.as_bytes().as_slice(),
                        now.unix_seconds
                    ],
                )?;
            }
            Action::Resume { pause } => {
                // The current pause and any earlier one still standing: the
                // user saw "paused, number N" and lifted that.
                let pause = i64::try_from(pause).map_err(|_| Denied::Unencodable)?;
                tx.execute(
                    "UPDATE pauses SET lifted_at = ?1, lifted_by = ?2 \
                     WHERE lifted_at IS NULL AND number <= ?3",
                    rusqlite::params![now.unix_seconds, device.as_bytes().as_slice(), pause],
                )?;
            }
            Action::CreateConnection { connection, config } => {
                let pending = new_connection.as_ref().ok_or(Denied::Storage)?;
                connection::insert(&tx, connection, pending, config, device, now)?;
            }
            Action::EnableConnection { connection, .. } => {
                connection::apply(&tx, Change::Enable, connection, now)?;
            }
            Action::DisableConnection { connection, .. } => {
                connection::apply(&tx, Change::Disable, connection, now)?;
            }
            Action::DeleteConnection { connection, .. } => {
                connection::apply(&tx, Change::Delete, connection, now)?;
            }
            Action::ConfirmFalseAlarm { check, .. } | Action::AllowFailedCheck { check, .. } => {
                crate::check::clear(&tx, check)?;
            }
            Action::CreateGrant {
                card,
                manifest,
                option,
            } => {
                crate::grant::create(&tx, fresh, card, manifest, option, now)?;
            }
            Action::NarrowGrant { grant } => crate::grant::narrow(&tx, grant)?,
            Action::RevokeGrant { grant } => crate::grant::revoke(&tx, grant, now)?,
        }
        let signed = Signed {
            device,
            bytes: signed,
            signature: <[u8; SIGNATURE_LEN]>::try_from(signature)
                .map_err(|_| Denied::BadSignature)?,
        };
        let entry = match action {
            Action::RevokeDevice { target } => Entry::DeviceRevoked { target, signed },
            Action::AddDevice { public_key, .. } => Entry::DeviceAdded {
                device: DeviceId::of_public_key(&public_key),
                signed,
            },
            Action::Resume { pause } => Entry::Resumed { pause, signed },
            Action::CreateConnection { connection, .. } => {
                Entry::ConnectionCreated { connection, signed }
            }
            Action::EnableConnection { connection, .. } => {
                Entry::ConnectionEnabled { connection, signed }
            }
            Action::DisableConnection { connection, .. } => {
                Entry::ConnectionDisabled { connection, signed }
            }
            Action::DeleteConnection { connection, .. } => {
                Entry::ConnectionDeleted { connection, signed }
            }
            Action::ConfirmFalseAlarm { check, .. } => Entry::FalseAlarmConfirmed { check, signed },
            Action::AllowFailedCheck { check, .. } => Entry::FailedCheckAllowed { check, signed },
            Action::CreateGrant { card, .. } => Entry::GrantCreated {
                grant: fresh,
                card,
                signed,
            },
            Action::NarrowGrant { grant } => Entry::GrantNarrowed { grant, signed },
            Action::RevokeGrant { grant } => Entry::GrantRevoked { grant, signed },
        };
        log::append(&tx, now.unix_seconds, &entry)?;
        tx.execute(
            "UPDATE devices SET last_verified_at = ?1 WHERE id = ?2",
            rusqlite::params![now.unix_seconds, device.as_bytes().as_slice()],
        )?;
        tx.commit()?;

        self.nonces.consume(nonce);
        self.pending_names.remove(&nonce);
        if let Action::RevokeDevice { target } = action {
            // Whatever the revoked device was about to sign is void too.
            self.nonces.void_device(target);
        }
        self.pending_connections.remove(&nonce);
        if let Action::DeleteConnection { .. } = action {
            // The settings are out of the database; they must be out of its
            // log file too before anyone is told they are gone.
            if !self.db.truncate_log() {
                return Err(Denied::NotCleared);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
pub(crate) mod tests {
    use super::*;
    use crate::db::tests::TempDir;
    use crate::key::tests::TestDevice;

    /// Repeatable "random" bytes: a counter. It can be told to run dry
    /// after a number of fills.
    pub(crate) struct Counter {
        count: u64,
        left: u64,
    }

    impl Counter {
        pub(crate) fn new() -> Self {
            Self {
                count: 0,
                left: u64::MAX,
            }
        }
    }

    impl Entropy for Counter {
        fn fill(&mut self, out: &mut [u8]) -> bool {
            if self.left == 0 {
                return false;
            }
            self.left -= 1;
            self.count += 1;
            for (index, byte) in out.iter_mut().enumerate() {
                *byte = (self.count >> ((index % 8) * 8)) as u8 ^ index as u8;
            }
            true
        }
    }

    pub(crate) const ORIGIN: &str = "https://console.example";

    pub(crate) fn settings() -> Settings {
        Settings {
            nonce_lifetime: LIFE,
            pairing_lifetime: PAIRING_LIFE,
            receipt_lifetime: RECEIPT_LIFE,
            attachment_space: 1 << 20,
            console_origin: ORIGIN.to_owned(),
        }
    }

    impl Guard<Counter> {
        /// Pairs a device the way the first device is paired: a link from
        /// the terminal, then an honest page's request. The private key is
        /// looked up among the test devices by the public key.
        pub(crate) fn enroll_from_terminal(
            &mut self,
            public_key: &[u8],
            now: Now,
        ) -> Result<DeviceId, Denied> {
            let link = self.start_pairing(now)?;
            let device = (1..=9)
                .map(TestDevice::new)
                .find(|device| device.key.as_bytes().as_slice() == public_key);
            let request = crate::pairing::tests::request_for(
                self.instance,
                ORIGIN,
                &link,
                public_key,
                device.as_ref(),
                "test device",
            );
            self.pair(&request, now).map(|paired| paired.device)
        }
    }

    struct Broken;

    impl Entropy for Broken {
        fn fill(&mut self, _: &mut [u8]) -> bool {
            false
        }
    }

    pub(crate) const LIFE: Duration = Duration::from_secs(120);
    pub(crate) const PAIRING_LIFE: Duration = Duration::from_secs(600);
    pub(crate) const RECEIPT_LIFE: Duration = Duration::from_secs(30);

    pub(crate) fn at(seconds: u64) -> Now {
        Now {
            monotonic: Duration::from_secs(seconds),
            unix_seconds: 1_796_000_000 + seconds as i64,
        }
    }

    pub(crate) fn guard_in(dir: &TempDir, instance: u8) -> Guard<Counter> {
        Db::create(&dir.db(), InstanceId::from_bytes([instance; 16])).unwrap();
        reopen(dir)
    }

    pub(crate) fn reopen(dir: &TempDir) -> Guard<Counter> {
        Guard::open(
            Db::open(&dir.db()).unwrap(),
            Counter::new(),
            settings(),
            at(0),
        )
        .unwrap()
    }

    /// A guard with one enrolled device.
    fn with_device(dir: &TempDir) -> (Guard<Counter>, TestDevice) {
        let mut guard = guard_in(dir, 1);
        let device = TestDevice::new(1);
        guard
            .enroll_from_terminal(device.key.as_bytes(), at(0))
            .unwrap();
        (guard, device)
    }

    /// Requests a nonce, signs, and submits.
    fn sign_and_act(
        guard: &mut Guard<Counter>,
        device: &TestDevice,
        action: Action,
        now: Now,
    ) -> Result<(), Denied> {
        let id = device.key.device_id();
        let (nonce, bytes) = guard.request_nonce(id, action, now)?;
        guard.act(id, action, nonce, &device.sign(&bytes), now)
    }

    #[test]
    fn the_terminal_adds_the_first_device_and_then_no_more() {
        let dir = TempDir::new();
        let mut guard = guard_in(&dir, 1);
        let first = TestDevice::new(1);
        let id = guard
            .enroll_from_terminal(first.key.as_bytes(), at(0))
            .unwrap();
        assert_eq!(id, first.key.device_id());
        let on_roster = guard.device(id).unwrap().unwrap();
        assert_eq!(on_roster.key, first.key);
        assert_eq!(on_roster.added_by, None);
        assert!(!on_roster.revoked);

        let second = TestDevice::new(2);
        assert_eq!(
            guard.enroll_from_terminal(second.key.as_bytes(), at(1)),
            Err(Denied::DevicesExist)
        );
        assert_eq!(guard.device(second.key.device_id()), Ok(None));
    }

    #[test]
    fn when_every_device_is_revoked_the_terminal_can_add_one_again() {
        let dir = TempDir::new();
        let (mut guard, lost) = with_device(&dir);
        let lost_id = lost.key.device_id();
        sign_and_act(
            &mut guard,
            &lost,
            Action::RevokeDevice { target: lost_id },
            at(1),
        )
        .unwrap();
        assert!(guard.device(lost_id).unwrap().unwrap().revoked);

        // The revoked one does not come back under the same key.
        assert_eq!(
            guard.enroll_from_terminal(lost.key.as_bytes(), at(2)),
            Err(Denied::KnownDevice)
        );
        let new = TestDevice::new(2);
        assert!(
            guard
                .enroll_from_terminal(new.key.as_bytes(), at(2))
                .is_ok()
        );
        assert!(guard.device(lost_id).unwrap().unwrap().revoked);
    }

    #[test]
    fn pausing_needs_no_signature_and_lifting_it_does() {
        let dir = TempDir::new();
        let (mut guard, device) = with_device(&dir);
        assert_eq!(guard.paused(), Ok(None));
        let number = guard.pause(at(1)).unwrap();
        assert_eq!(guard.paused(), Ok(Some(number)));

        sign_and_act(&mut guard, &device, Action::Resume { pause: number }, at(2)).unwrap();
        assert_eq!(guard.paused(), Ok(None));
        // Nothing is paused now, so there is nothing to sign for.
        assert_eq!(
            guard.request_nonce(
                device.key.device_id(),
                Action::Resume { pause: number },
                at(3)
            ),
            Err(Denied::NotCurrentPause)
        );
    }

    /// The attack this is for: the user lifts pause 1, the request is held
    /// back, the user pauses again, and the held request is released. It
    /// must not lift the second pause.
    #[test]
    fn a_held_back_resume_does_not_lift_a_later_pause() {
        let dir = TempDir::new();
        let (mut guard, device) = with_device(&dir);
        let id = device.key.device_id();
        let first = guard.pause(at(1)).unwrap();
        let action = Action::Resume { pause: first };
        let (nonce, bytes) = guard.request_nonce(id, action, at(2)).unwrap();
        let signature = device.sign(&bytes);

        // Held back. Meanwhile, a second pause.
        let second = guard.pause(at(3)).unwrap();
        assert!(second > first);
        assert_eq!(
            guard.act(id, action, nonce, &signature, at(4)),
            Err(Denied::NotCurrentPause)
        );
        assert_eq!(guard.paused(), Ok(Some(second)));

        // Signing for the pause that is in effect lifts both.
        sign_and_act(&mut guard, &device, Action::Resume { pause: second }, at(5)).unwrap();
        assert_eq!(guard.paused(), Ok(None));
    }

    #[test]
    fn the_same_approval_takes_effect_once() {
        let dir = TempDir::new();
        let (mut guard, device) = with_device(&dir);
        let id = device.key.device_id();
        let first = guard.pause(at(1)).unwrap();
        let action = Action::Resume { pause: first };
        let (nonce, bytes) = guard.request_nonce(id, action, at(2)).unwrap();
        let signature = device.sign(&bytes);
        assert_eq!(guard.act(id, action, nonce, &signature, at(3)), Ok(()));

        // Replayed as it was, and replayed after the next pause.
        assert_eq!(
            guard.act(id, action, nonce, &signature, at(4)),
            Err(Denied::Nonce(NonceError::Unknown))
        );
        guard.pause(at(5)).unwrap();
        assert_eq!(
            guard.act(id, action, nonce, &signature, at(6)),
            Err(Denied::Nonce(NonceError::Unknown))
        );
        assert!(guard.paused().unwrap().is_some());
    }

    /// Anyone can turn a valid signature into another valid one. That is
    /// accepted once like the original, and is no way around the nonce.
    #[test]
    fn a_reshaped_signature_is_the_same_approval() {
        let dir = TempDir::new();
        let (mut guard, device) = with_device(&dir);
        let id = device.key.device_id();
        let number = guard.pause(at(1)).unwrap();
        let action = Action::Resume { pause: number };
        let (nonce, bytes) = guard.request_nonce(id, action, at(2)).unwrap();
        let signature = device.sign(&bytes);
        let reshaped = TestDevice::other_form(&signature);
        assert_ne!(signature, reshaped);

        assert_eq!(guard.act(id, action, nonce, &reshaped, at(3)), Ok(()));
        guard.pause(at(4)).unwrap();
        assert_eq!(
            guard.act(id, action, nonce, &signature, at(5)),
            Err(Denied::Nonce(NonceError::Unknown))
        );
    }

    #[test]
    fn a_signature_for_one_action_is_not_one_for_another() {
        let dir = TempDir::new();
        let (mut guard, device) = with_device(&dir);
        let id = device.key.device_id();
        let number = guard.pause(at(1)).unwrap();
        let resume = Action::Resume { pause: number };
        let revoke = Action::RevokeDevice { target: id };

        // A signature over "resume", presented as "revoke" with the nonce
        // issued for "resume": the nonce doesn't match the action.
        let (nonce, bytes) = guard.request_nonce(id, resume, at(2)).unwrap();
        let signature = device.sign(&bytes);
        assert_eq!(
            guard.act(id, revoke, nonce, &signature, at(3)),
            Err(Denied::Nonce(NonceError::Mismatch))
        );
        // With a nonce really issued for "revoke", the resume signature
        // doesn't verify: other purpose, other nonce.
        let (revoke_nonce, _) = guard.request_nonce(id, revoke, at(3)).unwrap();
        assert_eq!(
            guard.act(id, revoke, revoke_nonce, &signature, at(3)),
            Err(Denied::BadSignature)
        );
        assert!(!guard.device(id).unwrap().unwrap().revoked);
        // Neither failure used the first nonce up.
        assert_eq!(guard.act(id, resume, nonce, &signature, at(4)), Ok(()));
    }

    #[test]
    fn a_bad_signature_changes_nothing_and_burns_nothing() {
        let dir = TempDir::new();
        let (mut guard, device) = with_device(&dir);
        let id = device.key.device_id();
        let number = guard.pause(at(1)).unwrap();
        let action = Action::Resume { pause: number };
        let (nonce, bytes) = guard.request_nonce(id, action, at(2)).unwrap();
        let good = device.sign(&bytes);

        let stranger = TestDevice::new(9);
        let mut flipped = good.clone();
        flipped[10] ^= 1;
        for bad in [
            stranger.sign(&bytes),
            flipped,
            vec![],
            vec![0; 64],
            good[..63].to_vec(),
        ] {
            assert_eq!(
                guard.act(id, action, nonce, &bad, at(3)),
                Err(Denied::BadSignature)
            );
        }
        assert_eq!(guard.paused(), Ok(Some(number)));
        assert_eq!(guard.act(id, action, nonce, &good, at(4)), Ok(()));
    }

    #[test]
    fn a_nonce_dies_with_time_and_with_a_restart() {
        let dir = TempDir::new();
        let (mut guard, device) = with_device(&dir);
        let id = device.key.device_id();
        let number = guard.pause(at(1)).unwrap();
        let action = Action::Resume { pause: number };

        let (nonce, bytes) = guard.request_nonce(id, action, at(2)).unwrap();
        let signature = device.sign(&bytes);
        let too_late = at(2 + LIFE.as_secs());
        assert_eq!(
            guard.act(id, action, nonce, &signature, too_late),
            Err(Denied::Nonce(NonceError::Expired))
        );

        // A fresh nonce, then a restart before it is used.
        let (nonce, bytes) = guard.request_nonce(id, action, too_late).unwrap();
        let signature = device.sign(&bytes);
        drop(guard);
        let mut guard = reopen(&dir);
        assert_eq!(
            guard.act(id, action, nonce, &signature, at(1)),
            Err(Denied::Nonce(NonceError::Unknown))
        );
        // What was decided before the restart is still there.
        assert_eq!(guard.paused(), Ok(Some(number)));
        assert!(guard.device(id).unwrap().is_some());
    }

    #[test]
    fn a_revoked_device_can_do_nothing_more() {
        let dir = TempDir::new();
        let mut guard = guard_in(&dir, 1);
        let keeper = TestDevice::new(1);
        let lost = TestDevice::new(2);
        guard
            .enroll_from_terminal(keeper.key.as_bytes(), at(0))
            .unwrap();
        // The second device is put on the roster directly; adding a device
        // by an existing device's signature is not built yet.
        guard
            .db
            .conn
            .execute(
                "INSERT INTO devices (id, public_key, name, added_by, added_at) VALUES (?1, ?2, 'lost', ?3, 0)",
                rusqlite::params![
                    lost.key.device_id().as_bytes().as_slice(),
                    lost.key.as_bytes().as_slice(),
                    keeper.key.device_id().as_bytes().as_slice()
                ],
            )
            .unwrap();
        let lost_id = lost.key.device_id();
        assert_eq!(
            guard.device(lost_id).unwrap().unwrap().added_by,
            Some(keeper.key.device_id())
        );

        // The lost device has a nonce in hand and a signature ready.
        let number = guard.pause(at(1)).unwrap();
        let action = Action::Resume { pause: number };
        let (nonce, bytes) = guard.request_nonce(lost_id, action, at(2)).unwrap();
        let signature = lost.sign(&bytes);

        sign_and_act(
            &mut guard,
            &keeper,
            Action::RevokeDevice { target: lost_id },
            at(3),
        )
        .unwrap();

        assert_eq!(
            guard.act(lost_id, action, nonce, &signature, at(4)),
            Err(Denied::RevokedDevice)
        );
        assert_eq!(
            guard.request_nonce(lost_id, action, at(4)),
            Err(Denied::RevokedDevice)
        );
        assert_eq!(guard.paused(), Ok(Some(number)));
        // Revoking it again is refused: the state has changed.
        assert_eq!(
            sign_and_act(
                &mut guard,
                &keeper,
                Action::RevokeDevice { target: lost_id },
                at(5)
            ),
            Err(Denied::RevokedDevice)
        );
        // And it stays revoked across a restart.
        drop(guard);
        assert!(reopen(&dir).device(lost_id).unwrap().unwrap().revoked);
    }

    #[test]
    fn a_device_that_is_not_on_the_roster_gets_nothing() {
        let dir = TempDir::new();
        let (mut guard, device) = with_device(&dir);
        let stranger = TestDevice::new(9);
        let number = guard.pause(at(1)).unwrap();
        let action = Action::Resume { pause: number };
        assert_eq!(
            guard.request_nonce(stranger.key.device_id(), action, at(2)),
            Err(Denied::UnknownDevice)
        );
        // With a nonce issued to the real device, signed by the stranger and
        // presented under either name.
        let id = device.key.device_id();
        let (nonce, bytes) = guard.request_nonce(id, action, at(2)).unwrap();
        let forged = stranger.sign(&bytes);
        assert_eq!(
            guard.act(id, action, nonce, &forged, at(3)),
            Err(Denied::BadSignature)
        );
        assert_eq!(
            guard.act(stranger.key.device_id(), action, nonce, &forged, at(3)),
            Err(Denied::UnknownDevice)
        );
        assert_eq!(
            guard.request_nonce(
                id,
                Action::RevokeDevice {
                    target: stranger.key.device_id()
                },
                at(3)
            ),
            Err(Denied::UnknownDevice)
        );
    }

    /// The same device key paired with two installations: an approval given
    /// to one is worth nothing at the other.
    #[test]
    fn an_approval_for_one_instance_means_nothing_to_another() {
        let (dir_a, dir_b) = (TempDir::new(), TempDir::new());
        let device = TestDevice::new(1);
        let id = device.key.device_id();
        let mut a = guard_in(&dir_a, 0xa);
        let mut b = guard_in(&dir_b, 0xb);
        for guard in [&mut a, &mut b] {
            guard
                .enroll_from_terminal(device.key.as_bytes(), at(0))
                .unwrap();
            assert_eq!(guard.pause(at(1)), Ok(1));
        }
        // Both use the same counter for "random" bytes, so they issue the
        // same nonce: the worst case for this test.
        let action = Action::Resume { pause: 1 };
        let (nonce_a, bytes_a) = a.request_nonce(id, action, at(2)).unwrap();
        let (nonce_b, bytes_b) = b.request_nonce(id, action, at(2)).unwrap();
        assert_eq!(nonce_a, nonce_b);
        assert_ne!(bytes_a, bytes_b);

        let for_a = device.sign(&bytes_a);
        assert_eq!(
            b.act(id, action, nonce_b, &for_a, at(3)),
            Err(Denied::BadSignature)
        );
        assert_eq!(b.paused(), Ok(Some(1)));
        assert_eq!(a.act(id, action, nonce_a, &for_a, at(3)), Ok(()));
    }

    #[test]
    fn without_random_bytes_nothing_is_issued() {
        // No pairing link.
        let dir = TempDir::new();
        Db::create(&dir.db(), InstanceId::from_bytes([1; 16])).unwrap();
        let mut dry = Guard::open(Db::open(&dir.db()).unwrap(), Broken, settings(), at(0)).unwrap();
        assert_eq!(dry.start_pairing(at(0)), Err(Denied::NoEntropy));
        drop(dry);

        // No nonce, once the source runs dry after pairing.
        let (mut guard, device) = with_device(&TempDir::new());
        let id = device.key.device_id();
        let number = guard.pause(at(1)).unwrap();
        guard.entropy.left = 0;
        assert_eq!(
            guard.request_nonce(id, Action::Resume { pause: number }, at(2)),
            Err(Denied::NoEntropy)
        );
        // A link needs two fills; one is not enough, and no half-made link
        // is left open.
        let (mut other, lost) = with_device(&TempDir::new());
        let lost_id = lost.key.device_id();
        sign_and_act(
            &mut other,
            &lost,
            Action::RevokeDevice { target: lost_id },
            at(1),
        )
        .unwrap();
        other.entropy.left = 1;
        assert_eq!(other.start_pairing(at(2)), Err(Denied::NoEntropy));
        // The failed attempt left nothing behind that the next one trips on.
        other.entropy.left = u64::MAX;
        assert!(other.start_pairing(at(3)).is_ok());
    }

    #[test]
    fn pause_numbers_are_never_given_out_twice() {
        let dir = TempDir::new();
        let (mut guard, device) = with_device(&dir);
        let mut seen = Vec::new();
        for round in 0..5u64 {
            let number = guard.pause(at(round * 10)).unwrap();
            assert!(seen.iter().all(|earlier| *earlier < number));
            seen.push(number);
            sign_and_act(
                &mut guard,
                &device,
                Action::Resume { pause: number },
                at(round * 10 + 1),
            )
            .unwrap();
        }
        // Not even after a restart, or after old rows are gone.
        guard.db.conn.execute("DELETE FROM pauses", []).unwrap();
        drop(guard);
        let mut guard = reopen(&dir);
        assert!(guard.pause(at(100)).unwrap() > *seen.last().unwrap());
    }

    /// Every decision leaves a record, in order, and a device's agreement
    /// can be checked later from the record alone and the roster's key.
    #[test]
    fn every_decision_is_recorded_and_signed_ones_can_be_checked() {
        use tovrel_manifest::{Key, Value, decode};

        let dir = TempDir::new();
        let (mut guard, device) = with_device(&dir);
        let id = device.key.device_id();
        let pause = guard.pause(at(1)).unwrap();
        sign_and_act(&mut guard, &device, Action::Resume { pause }, at(2)).unwrap();
        sign_and_act(
            &mut guard,
            &device,
            Action::RevokeDevice { target: id },
            at(3),
        )
        .unwrap();

        let records = guard.log_after(0).unwrap();
        assert!(log::verify(0, &log::GENESIS, &records).is_ok());
        let kinds: Vec<String> = records
            .iter()
            .map(|record| {
                let Value::Object(members) = decode(record, 1).unwrap() else {
                    panic!("not an object")
                };
                let Some(Value::Str(kind)) = members.get(&Key::new("kind").unwrap()) else {
                    panic!("no kind")
                };
                kind.clone()
            })
            .collect();
        assert_eq!(
            kinds,
            ["device-enrolled", "paused", "resumed", "device-revoked"]
        );

        // From the records alone: the bytes that were signed and the
        // signature verify against the key on the roster.
        let key = guard.device(id).unwrap().unwrap().key;
        for record in &records[2..] {
            let Value::Object(members) = decode(record, 1).unwrap() else {
                panic!("not an object")
            };
            let text = |name: &str| match members.get(&Key::new(name).unwrap()) {
                Some(Value::Str(text)) => text.clone(),
                other => panic!("{name}: {other:?}"),
            };
            assert_eq!(text("signer"), id.to_string());
            let signature: [u8; 64] = crate::ids::parse_hex(&text("signature")).unwrap();
            assert!(key.verify(text("signed").as_bytes(), &signature));
            assert!(text("signed").contains(&guard.instance().to_string()));
        }
        // A device that remembered the point after the second record sees
        // the rest continue from there.
        let remembered = log::chain_value(&records[1]);
        let later = guard.log_after(2).unwrap();
        assert_eq!(later.len(), 2);
        assert!(log::verify(2, &remembered, &later).is_ok());
    }

    #[test]
    fn what_was_refused_leaves_no_record() {
        let dir = TempDir::new();
        let (mut guard, device) = with_device(&dir);
        let id = device.key.device_id();
        let pause = guard.pause(at(1)).unwrap();
        let before = guard.log_after(0).unwrap().len();

        let action = Action::Resume { pause };
        let (nonce, bytes) = guard.request_nonce(id, action, at(2)).unwrap();
        let stranger = TestDevice::new(9);
        assert!(
            guard
                .act(id, action, nonce, &stranger.sign(&bytes), at(3))
                .is_err()
        );
        assert!(
            guard
                .act(
                    id,
                    Action::Resume { pause: pause + 1 },
                    nonce,
                    &device.sign(&bytes),
                    at(3)
                )
                .is_err()
        );
        assert!(
            guard
                .enroll_from_terminal(stranger.key.as_bytes(), at(3))
                .is_err()
        );
        assert_eq!(guard.log_after(0).unwrap().len(), before);
    }

    /// If the record can't be written, the decision is not carried out.
    #[test]
    fn a_decision_that_cannot_be_recorded_does_not_happen() {
        let dir = TempDir::new();
        let (mut guard, device) = with_device(&dir);
        let id = device.key.device_id();
        let pause = guard.pause(at(1)).unwrap();
        let action = Action::Resume { pause };
        let (nonce, bytes) = guard.request_nonce(id, action, at(2)).unwrap();
        let signature = device.sign(&bytes);

        // The log can no longer take a record.
        guard
            .db
            .conn
            .execute_batch(
                "CREATE TRIGGER log_full BEFORE INSERT ON log \
                 BEGIN SELECT RAISE(ABORT, 'full'); END;",
            )
            .unwrap();
        assert_eq!(
            guard.act(id, action, nonce, &signature, at(3)),
            Err(Denied::Storage)
        );
        assert_eq!(guard.paused(), Ok(Some(pause)), "resumed without a record");
        assert_eq!(guard.pause(at(3)), Err(Denied::Storage));
        assert_eq!(guard.paused(), Ok(Some(pause)), "paused without a record");
        let new = TestDevice::new(2);
        // (Not reachable through the rules while a device exists; checked
        // on a second guard below.)
        let _ = new;

        // Once the log works again, the same signed request still goes
        // through: the failure did not use its nonce up.
        guard
            .db
            .conn
            .execute_batch("DROP TRIGGER log_full;")
            .unwrap();
        assert_eq!(guard.act(id, action, nonce, &signature, at(4)), Ok(()));
        assert_eq!(guard.paused(), Ok(None));

        let other = TempDir::new();
        let mut empty = guard_in(&other, 2);
        empty
            .db
            .conn
            .execute_batch(
                "CREATE TRIGGER log_full BEFORE INSERT ON log \
                 BEGIN SELECT RAISE(ABORT, 'full'); END;",
            )
            .unwrap();
        assert_eq!(
            empty.enroll_from_terminal(device.key.as_bytes(), at(0)),
            Err(Denied::Storage)
        );
        assert_eq!(empty.device(id), Ok(None), "enrolled without a record");
    }

    /// Someone with the database file changes an old record. The device that
    /// had seen it finds out when it reads on from the point it remembers.
    #[test]
    fn a_rewritten_log_does_not_continue_from_a_remembered_point() {
        let dir = TempDir::new();
        let (mut guard, device) = with_device(&dir);
        let first = guard.pause(at(1)).unwrap();
        sign_and_act(&mut guard, &device, Action::Resume { pause: first }, at(2)).unwrap();
        let seen = guard.log_after(0).unwrap();
        let remembered = (seen.len() as u64, log::chain_value(seen.last().unwrap()));

        // Record 2 ("paused") is replaced, and its stored chain value with
        // it, as someone who can write the file would do.
        let forged = String::from_utf8(seen[1].clone())
            .unwrap()
            .replace("\"kind\":\"paused\"", "\"kind\":\"pausex\"");
        assert_ne!(forged.as_bytes(), seen[1].as_slice());
        guard
            .db
            .conn
            .execute(
                "UPDATE log SET record = ?1, chain = ?2 WHERE seq = 2",
                rusqlite::params![
                    forged.as_bytes(),
                    log::chain_value(forged.as_bytes()).as_slice()
                ],
            )
            .unwrap();
        guard.pause(at(3)).unwrap();

        // Read again from the start: broken at the record after the change.
        let all = guard.log_after(0).unwrap();
        assert_eq!(
            log::verify(0, &log::GENESIS, &all),
            Err(log::ChainError::Broken { index: 2 })
        );
        // Reading on from the remembered point: the new record still links
        // to the old chain, so this alone shows nothing. The device must
        // also keep, and compare, what it saw.
        assert!(
            log::verify(
                remembered.0,
                &remembered.1,
                &guard.log_after(remembered.0).unwrap()
            )
            .is_ok()
        );
        assert_ne!(all[1], seen[1]);
    }
}
