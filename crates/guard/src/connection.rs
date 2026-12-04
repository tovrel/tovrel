//! Connections: the accounts and services this installation uses.
//!
//! A mailbox, a model service and a search service are each a connection.
//! The guard keeps which ones exist, what they are configured as, and
//! whether they may be used. It never holds their secrets: those are the
//! vault's.
//!
//! ```text
//! waiting for its secret ── waiting for a test ── enabled ⇄ disabled
//!            └──────────────────┴──────────────────┴───────────┴── deleted
//! ```
//!
//! - **Creating, enabling, disabling and deleting each need a device's
//!   signature,** and each is a purpose of its own: a signature for
//!   "disable" is not one for "enable" or "delete".
//! - **What a device signs is the connection's identifier and a salted
//!   commitment to its kind and settings,** not the settings and not a
//!   plain hash of them. The signed bytes can then stay in the activity log
//!   after the settings are deleted without letting anyone test guesses at
//!   an account or a host.
//! - A new connection can't be used. The vault reports that it holds the
//!   secret; the connection is then waiting for a test, and is enabled only
//!   when the test is reported to have passed. Both reports name the
//!   configuration by its hash, so a report about other settings counts for
//!   nothing.
//! - **An identifier is used once.** A deleted connection keeps its row,
//!   without settings, salt or hash, and never comes back.
//! - Deleting leaves a notice for the vault. The vault deletes a secret
//!   because of that notice, never because it can't find a connection.
//!
//! Not here yet: changing a connection's settings, entering or replacing a
//! secret (tickets), which models may be used for private tasks, and
//! telling apart which service makes a report. The guard also doesn't yet
//! know what the settings of each kind must contain: it accepts any flat
//! object, and the checks of hosts, ports and addresses are still to be
//! written with the connectors.

use std::collections::BTreeMap;

use rusqlite::{OptionalExtension, TransactionBehavior};
use sha2::{Digest, Sha256};
use tovrel_manifest::{Key, Value, decode, encode};

use crate::commit::{self, SALT_LEN};
use crate::guard::{Denied, Entropy, Guard, Now};
use crate::ids::{ConnectionId, DeviceId, Nonce};
use crate::log::{self, Entry};
use crate::message::Action;

/// How deeply settings nest: an object, and lists of text inside it. This
/// is the structure itself, not a limit chosen for size.
const SETTINGS_DEPTH: usize = 2;

/// What a connection connects to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A mailbox.
    Mail,
    /// A model service.
    Model,
    /// A search service.
    Search,
}

impl Kind {
    fn code(self) -> i64 {
        match self {
            Self::Mail => 0,
            Self::Model => 1,
            Self::Search => 2,
        }
    }

    fn from_code(code: i64) -> Option<Self> {
        match code {
            0 => Some(Self::Mail),
            1 => Some(Self::Model),
            2 => Some(Self::Search),
            _ => None,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Mail => "mail",
            Self::Model => "model",
            Self::Search => "search",
        }
    }
}

/// Whether a connection may be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectionState {
    /// Created; the vault doesn't hold its secret yet.
    AwaitingSecret,
    /// The secret is stored; it may be used only to test it.
    Unverified,
    /// It may be used.
    Enabled,
    /// The user turned it off.
    Disabled,
    /// Deleted. Its settings are gone and its identifier is spent.
    Deleted,
}

impl ConnectionState {
    fn code(self) -> i64 {
        match self {
            Self::AwaitingSecret => 0,
            Self::Unverified => 1,
            Self::Enabled => 2,
            Self::Disabled => 3,
            Self::Deleted => 4,
        }
    }

    fn from_code(code: i64) -> Option<Self> {
        match code {
            0 => Some(Self::AwaitingSecret),
            1 => Some(Self::Unverified),
            2 => Some(Self::Enabled),
            3 => Some(Self::Disabled),
            4 => Some(Self::Deleted),
            _ => None,
        }
    }
}

/// A connection's kind and settings, checked.
///
/// The settings are an object in the canonical encoding whose members are
/// text, integers, booleans or lists of text. They hold no secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    kind: Kind,
    settings: Value,
}

fn is_text(value: &Value) -> bool {
    match value {
        Value::Str(_) => true,
        Value::Bool(_) | Value::Int(_) | Value::Array(_) | Value::Object(_) => false,
    }
}

/// Decodes the one canonical writing of a flat object: its members are
/// text, integers, booleans or lists of text. `None` for anything else.
pub(crate) fn flat_object(bytes: &[u8]) -> Option<Value> {
    let value = decode(bytes, SETTINGS_DEPTH).ok()?;
    let Value::Object(members) = &value else {
        return None;
    };
    for member in members.values() {
        let accepted = match member {
            Value::Bool(_) | Value::Int(_) | Value::Str(_) => true,
            Value::Array(items) => items.iter().all(is_text),
            Value::Object(_) => false,
        };
        if !accepted {
            return None;
        }
    }
    Some(value)
}

/// The kind of a connection that is enabled; `None` if there is no such
/// connection or it isn't enabled.
pub(crate) fn enabled_kind(
    conn: &rusqlite::Connection,
    id: ConnectionId,
) -> Result<Option<Kind>, Denied> {
    let Some(connection) = load(conn, id)? else {
        return Ok(None);
    };
    Ok(match connection.state {
        ConnectionState::Enabled => Some(connection.kind),
        ConnectionState::AwaitingSecret
        | ConnectionState::Unverified
        | ConnectionState::Disabled
        | ConnectionState::Deleted => None,
    })
}

impl Config {
    /// Checks settings as they arrived. `None` unless they are the one
    /// canonical writing of an accepted object.
    pub fn parse(kind: Kind, settings: &[u8]) -> Option<Self> {
        Some(Self {
            kind,
            settings: flat_object(settings)?,
        })
    }

    /// The kind.
    pub fn kind(&self) -> Kind {
        self.kind
    }

    /// The settings, in their canonical bytes.
    pub fn settings(&self) -> Vec<u8> {
        encode(&self.settings)
    }

    /// Kind and settings as one object: what is committed to and hashed.
    fn content(&self) -> Option<Value> {
        let mut object = BTreeMap::new();
        object.insert(Key::new("kind")?, Value::Str(self.kind.name().to_owned()));
        object.insert(Key::new("settings")?, self.settings.clone());
        Some(Value::Object(object))
    }

    /// The salted commitment a device signs.
    pub fn commitment(&self, salt: &[u8; SALT_LEN]) -> Option<[u8; 32]> {
        commit::connection_config(salt, self.content()?)
    }

    /// The hash the vault and the connector compare while the connection
    /// exists. It is not salted, so it is deleted with the settings and
    /// never signed or logged.
    pub fn hash(&self) -> Option<[u8; 32]> {
        Some(Sha256::digest(encode(&self.content()?)).into())
    }
}

/// A connection, as the guard has it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Connection {
    /// Its identifier.
    pub id: ConnectionId,
    /// What it connects to.
    pub kind: Kind,
    /// Whether it may be used.
    pub state: ConnectionState,
    /// Its settings in canonical bytes. `None` once deleted.
    pub settings: Option<Vec<u8>>,
    /// The salt of the commitment. `None` once deleted.
    pub salt: Option<[u8; SALT_LEN]>,
    /// The hash of kind and settings. `None` once deleted.
    pub config_hash: Option<[u8; 32]>,
    /// The commitment devices sign.
    pub commitment: [u8; 32],
}

/// What the guard hands a device to sign for a new connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectionOffer {
    /// The action to sign for. It names the new connection.
    pub action: Action,
    /// The nonce for it.
    pub nonce: Nonce,
    /// The salt of the commitment in the action. The page computes the
    /// commitment again from what it shows, and signs only if it agrees.
    pub salt: [u8; SALT_LEN],
    /// The bytes to sign.
    pub to_sign: Vec<u8>,
}

/// Settings waiting for the signature that will create their connection.
#[derive(Clone)]
pub(crate) struct PendingConnection {
    pub(crate) config: Config,
    pub(crate) salt: [u8; SALT_LEN],
}

/// Proof that a connection was enabled, with the configuration named, and
/// that nothing was paused, when it was asked for. It can only be had from
/// [`Guard::require_enabled`].
#[derive(Debug, PartialEq, Eq)]
pub struct EnabledConnection {
    connection: ConnectionId,
}

impl EnabledConnection {
    /// The connection.
    pub fn connection(&self) -> ConnectionId {
        self.connection
    }
}

/// A signed change to a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Change {
    Create,
    Enable,
    Disable,
    Delete,
}

fn load(conn: &rusqlite::Connection, id: ConnectionId) -> Result<Option<Connection>, Denied> {
    type Row = (
        i64,
        i64,
        Option<Vec<u8>>,
        Option<Vec<u8>>,
        Option<Vec<u8>>,
        Vec<u8>,
    );
    let row: Option<Row> = conn
        .query_row(
            "SELECT kind, state, settings, salt, config_hash, commitment \
             FROM connections WHERE id = ?1",
            [id.as_bytes().as_slice()],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                ))
            },
        )
        .optional()?;
    let Some((kind, state, settings, salt, config_hash, commitment)) = row else {
        return Ok(None);
    };
    let fixed = |bytes: Option<Vec<u8>>| -> Result<Option<[u8; 32]>, Denied> {
        bytes
            .map(|bytes| <[u8; 32]>::try_from(bytes).map_err(|_| Denied::Storage))
            .transpose()
    };
    Ok(Some(Connection {
        id,
        kind: Kind::from_code(kind).ok_or(Denied::Storage)?,
        state: ConnectionState::from_code(state).ok_or(Denied::Storage)?,
        settings,
        salt: fixed(salt)?,
        config_hash: fixed(config_hash)?,
        commitment: <[u8; 32]>::try_from(commitment).map_err(|_| Denied::Storage)?,
    }))
}

/// A connection that exists and isn't deleted.
fn live(conn: &rusqlite::Connection, id: ConnectionId) -> Result<Connection, Denied> {
    let connection = load(conn, id)?.ok_or(Denied::UnknownConnection)?;
    match connection.state {
        ConnectionState::Deleted => Err(Denied::DeletedConnection),
        ConnectionState::AwaitingSecret
        | ConnectionState::Unverified
        | ConnectionState::Enabled
        | ConnectionState::Disabled => Ok(connection),
    }
}

/// Whether a signed change fits the connection as it is now: it exists (or,
/// for a new one, doesn't), the configuration is the one the signature
/// names, and the state allows the change.
pub(crate) fn fits(
    conn: &rusqlite::Connection,
    change: Change,
    id: ConnectionId,
    commitment: [u8; 32],
) -> Result<(), Denied> {
    if change == Change::Create {
        // In no state: a deleted connection's identifier is spent too.
        return match load(conn, id)? {
            None => Ok(()),
            Some(_) => Err(Denied::KnownConnection),
        };
    }
    let connection = live(conn, id)?;
    if connection.commitment != commitment {
        return Err(Denied::ChangedConfig);
    }
    let allowed = match (change, connection.state) {
        (Change::Enable, ConnectionState::Disabled) => true,
        (
            Change::Enable,
            ConnectionState::AwaitingSecret
            | ConnectionState::Unverified
            | ConnectionState::Enabled
            | ConnectionState::Deleted,
        ) => false,
        (Change::Disable, ConnectionState::Enabled) => true,
        (
            Change::Disable,
            ConnectionState::AwaitingSecret
            | ConnectionState::Unverified
            | ConnectionState::Disabled
            | ConnectionState::Deleted,
        ) => false,
        (
            Change::Delete,
            ConnectionState::AwaitingSecret
            | ConnectionState::Unverified
            | ConnectionState::Enabled
            | ConnectionState::Disabled,
        ) => true,
        (Change::Delete, ConnectionState::Deleted) => false,
        (Change::Create, _) => false,
    };
    if allowed {
        Ok(())
    } else {
        Err(Denied::WrongConnectionState)
    }
}

/// Writes a new connection. The caller has checked that it fits.
pub(crate) fn insert(
    conn: &rusqlite::Connection,
    id: ConnectionId,
    pending: &PendingConnection,
    commitment: [u8; 32],
    by: DeviceId,
    now: Now,
) -> Result<(), Denied> {
    let hash = pending.config.hash().ok_or(Denied::Unencodable)?;
    conn.execute(
        "INSERT INTO connections \
         (id, kind, state, settings, salt, config_hash, commitment, created_by, created_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        rusqlite::params![
            id.as_bytes().as_slice(),
            pending.config.kind().code(),
            ConnectionState::AwaitingSecret.code(),
            pending.config.settings(),
            pending.salt.as_slice(),
            hash.as_slice(),
            commitment.as_slice(),
            by.as_bytes().as_slice(),
            now.unix_seconds
        ],
    )?;
    Ok(())
}

fn set_state(
    conn: &rusqlite::Connection,
    id: ConnectionId,
    state: ConnectionState,
) -> Result<(), Denied> {
    let changed = conn.execute(
        "UPDATE connections SET state = ?1 WHERE id = ?2",
        rusqlite::params![state.code(), id.as_bytes().as_slice()],
    )?;
    if changed == 1 {
        Ok(())
    } else {
        Err(Denied::Storage)
    }
}

/// Carries out a signed change. The caller has checked that it fits.
pub(crate) fn apply(
    conn: &rusqlite::Connection,
    change: Change,
    id: ConnectionId,
    now: Now,
) -> Result<(), Denied> {
    match change {
        // A new connection is written with its settings, by `insert`.
        Change::Create => Err(Denied::Storage),
        Change::Enable => set_state(conn, id, ConnectionState::Enabled),
        Change::Disable => set_state(conn, id, ConnectionState::Disabled),
        Change::Delete => {
            let changed = conn.execute(
                "UPDATE connections SET state = ?1, settings = NULL, salt = NULL, \
                 config_hash = NULL, deleted_at = ?2 WHERE id = ?3",
                rusqlite::params![
                    ConnectionState::Deleted.code(),
                    now.unix_seconds,
                    id.as_bytes().as_slice()
                ],
            )?;
            if changed == 1 {
                Ok(())
            } else {
                Err(Denied::Storage)
            }
        }
    }
}

impl<E: Entropy> Guard<E> {
    /// A connection, or `None` if there is none under this identifier.
    pub fn connection(&self, id: ConnectionId) -> Result<Option<Connection>, Denied> {
        load(&self.db.conn, id)
    }

    /// Checks settings for a new connection and offers a device something
    /// to sign. Nothing is stored until the signature arrives; the offer
    /// dies with its nonce.
    pub fn request_create_connection(
        &mut self,
        signer: DeviceId,
        kind: Kind,
        settings: &[u8],
        now: Now,
    ) -> Result<ConnectionOffer, Denied> {
        self.active_device(signer)?;
        let config = Config::parse(kind, settings).ok_or(Denied::BadConfig)?;
        let mut id = [0u8; 16];
        let mut salt = [0u8; SALT_LEN];
        if !self.entropy.fill(&mut id) || !self.entropy.fill(&mut salt) {
            return Err(Denied::NoEntropy);
        }
        let action = Action::CreateConnection {
            connection: ConnectionId::from_bytes(id),
            config: config.commitment(&salt).ok_or(Denied::Unencodable)?,
        };
        let (nonce, to_sign) = self.issue(signer, action, now)?;
        // Settings whose nonce is no longer alive are dropped here.
        self.pending_connections
            .retain(|pending, _| self.nonces.contains(*pending));
        self.pending_connections
            .insert(nonce, PendingConnection { config, salt });
        Ok(ConnectionOffer {
            action,
            nonce,
            salt,
            to_sign,
        })
    }

    /// The vault reports that it holds the secret of this connection as
    /// configured. The connection is then waiting for its test. Saying so
    /// again changes nothing.
    pub fn secret_stored(
        &mut self,
        id: ConnectionId,
        config_hash: [u8; 32],
        now: Now,
    ) -> Result<(), Denied> {
        let tx = self
            .db
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let connection = live(&tx, id)?;
        if connection.config_hash != Some(config_hash) {
            return Err(Denied::ChangedConfig);
        }
        match connection.state {
            ConnectionState::AwaitingSecret => {}
            ConnectionState::Unverified => return Ok(()),
            // Replacing the secret of a connection in use isn't built yet.
            ConnectionState::Enabled | ConnectionState::Disabled | ConnectionState::Deleted => {
                return Err(Denied::WrongConnectionState);
            }
        }
        set_state(&tx, id, ConnectionState::Unverified)?;
        log::append(
            &tx,
            now.unix_seconds,
            &Entry::ConnectionSecretStored { connection: id },
        )?;
        tx.commit()?;
        Ok(())
    }

    /// The test of this connection as configured passed: it is enabled. A
    /// report that arrives after the user disabled the connection does not
    /// enable it again.
    pub fn connection_verified(
        &mut self,
        id: ConnectionId,
        config_hash: [u8; 32],
        now: Now,
    ) -> Result<(), Denied> {
        let tx = self
            .db
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let connection = live(&tx, id)?;
        if connection.config_hash != Some(config_hash) {
            return Err(Denied::ChangedConfig);
        }
        match connection.state {
            ConnectionState::Unverified => {}
            ConnectionState::Enabled => return Ok(()),
            ConnectionState::AwaitingSecret
            | ConnectionState::Disabled
            | ConnectionState::Deleted => return Err(Denied::WrongConnectionState),
        }
        set_state(&tx, id, ConnectionState::Enabled)?;
        log::append(
            &tx,
            now.unix_seconds,
            &Entry::ConnectionVerified { connection: id },
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Checks that a connection is enabled, that its configuration is the
    /// one the caller has, and that nothing is paused.
    pub fn require_enabled(
        &self,
        id: ConnectionId,
        config_hash: [u8; 32],
    ) -> Result<EnabledConnection, Denied> {
        if self.paused()?.is_some() {
            return Err(Denied::Paused);
        }
        let connection = live(&self.db.conn, id)?;
        if connection.config_hash != Some(config_hash) {
            return Err(Denied::ChangedConfig);
        }
        match connection.state {
            ConnectionState::Enabled => Ok(EnabledConnection { connection: id }),
            ConnectionState::AwaitingSecret
            | ConnectionState::Unverified
            | ConnectionState::Disabled
            | ConnectionState::Deleted => Err(Denied::WrongConnectionState),
        }
    }

    /// Deleted connections whose secret the vault hasn't yet reported
    /// deleted, oldest first.
    pub fn secrets_to_delete(&self) -> Result<Vec<ConnectionId>, Denied> {
        let mut statement = self.db.conn.prepare(
            "SELECT id FROM connections \
             WHERE state = ?1 AND secret_deleted_at IS NULL ORDER BY deleted_at, id",
        )?;
        let rows = statement.query_map([ConnectionState::Deleted.code()], |row| {
            row.get::<_, Vec<u8>>(0)
        })?;
        let mut out = Vec::new();
        for row in rows {
            let id = <[u8; 16]>::try_from(row?).map_err(|_| Denied::Storage)?;
            out.push(ConnectionId::from_bytes(id));
        }
        Ok(out)
    }

    /// The vault reports that it deleted the secret of a deleted
    /// connection. Saying so again changes nothing.
    pub fn secret_deleted(&mut self, id: ConnectionId, now: Now) -> Result<(), Denied> {
        let tx = self
            .db
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let connection = load(&tx, id)?.ok_or(Denied::UnknownConnection)?;
        match connection.state {
            ConnectionState::Deleted => {}
            ConnectionState::AwaitingSecret
            | ConnectionState::Unverified
            | ConnectionState::Enabled
            | ConnectionState::Disabled => return Err(Denied::WrongConnectionState),
        }
        let changed = tx.execute(
            "UPDATE connections SET secret_deleted_at = ?1 \
             WHERE id = ?2 AND secret_deleted_at IS NULL",
            rusqlite::params![now.unix_seconds, id.as_bytes().as_slice()],
        )?;
        if changed == 1 {
            log::append(
                &tx,
                now.unix_seconds,
                &Entry::ConnectionSecretDeleted { connection: id },
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Tries again to clear deleted content from the database's log file,
    /// after a deletion reported [`Denied::NotCleared`].
    pub fn clear_deleted(&mut self) -> Result<(), Denied> {
        if self.db.truncate_log() {
            Ok(())
        } else {
            Err(Denied::NotCleared)
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
pub(crate) mod tests {
    use super::*;
    use crate::db::tests::TempDir;
    use crate::guard::tests::{Counter, LIFE, at, guard_in, reopen};
    use crate::key::tests::TestDevice;
    use crate::nonce::NonceError;

    const MAIL: &[u8] =
        br#"{"account":"someone@example.com","host":"imap.example.com","port":993,"security":"tls"}"#;

    /// A guard with one paired device.
    pub(crate) fn paired(dir: &TempDir) -> (Guard<Counter>, TestDevice) {
        let mut guard = guard_in(dir, 1);
        let device = TestDevice::new(1);
        guard
            .enroll_from_terminal(device.key.as_bytes(), at(0))
            .unwrap();
        (guard, device)
    }

    /// Creates a connection, honestly, and returns its identifier.
    pub(crate) fn create(
        guard: &mut Guard<Counter>,
        device: &TestDevice,
        kind: Kind,
        settings: &[u8],
    ) -> ConnectionId {
        let signer = device.key.device_id();
        let offer = guard
            .request_create_connection(signer, kind, settings, at(1))
            .unwrap();
        let signature = device.sign(&offer.to_sign);
        guard
            .act(signer, offer.action, offer.nonce, &signature, at(1))
            .unwrap();
        let Action::CreateConnection { connection, .. } = offer.action else {
            panic!("not an offer for a connection");
        };
        connection
    }

    /// Creates a connection and takes it through secret and test.
    pub(crate) fn enabled(
        guard: &mut Guard<Counter>,
        device: &TestDevice,
    ) -> (ConnectionId, [u8; 32]) {
        let id = create(guard, device, Kind::Mail, MAIL);
        let hash = guard.connection(id).unwrap().unwrap().config_hash.unwrap();
        guard.secret_stored(id, hash, at(2)).unwrap();
        guard.connection_verified(id, hash, at(3)).unwrap();
        (id, hash)
    }

    fn state(guard: &Guard<Counter>, id: ConnectionId) -> ConnectionState {
        guard.connection(id).unwrap().unwrap().state
    }

    fn commitment(guard: &Guard<Counter>, id: ConnectionId) -> [u8; 32] {
        guard.connection(id).unwrap().unwrap().commitment
    }

    /// Requests a nonce, signs, and submits.
    pub(crate) fn sign_and_act(
        guard: &mut Guard<Counter>,
        device: &TestDevice,
        action: Action,
        seconds: u64,
    ) -> Result<(), Denied> {
        let signer = device.key.device_id();
        let (nonce, bytes) = guard.request_nonce(signer, action, at(seconds))?;
        guard.act(signer, action, nonce, &device.sign(&bytes), at(seconds))
    }

    fn kinds(guard: &Guard<Counter>) -> Vec<String> {
        guard
            .log_after(0)
            .unwrap()
            .iter()
            .map(|record| {
                let text = String::from_utf8(record.clone()).unwrap();
                let start = text.find("\"kind\":\"").unwrap() + 8;
                let end = text[start..].find('"').unwrap();
                text[start..start + end].to_owned()
            })
            .filter(|kind| kind.starts_with("connection"))
            .collect()
    }

    #[test]
    fn a_connection_is_usable_only_after_secret_and_test() {
        let dir = TempDir::new();
        let (mut guard, device) = paired(&dir);
        let id = create(&mut guard, &device, Kind::Mail, MAIL);
        let connection = guard.connection(id).unwrap().unwrap();
        assert_eq!(connection.state, ConnectionState::AwaitingSecret);
        assert_eq!(connection.kind, Kind::Mail);
        assert_eq!(connection.settings.as_deref(), Some(MAIL));
        let hash = connection.config_hash.unwrap();

        assert_eq!(
            guard.require_enabled(id, hash),
            Err(Denied::WrongConnectionState)
        );
        // A test can't pass before there is a secret to test.
        assert_eq!(
            guard.connection_verified(id, hash, at(2)),
            Err(Denied::WrongConnectionState)
        );
        guard.secret_stored(id, hash, at(2)).unwrap();
        guard.secret_stored(id, hash, at(2)).unwrap();
        assert_eq!(state(&guard, id), ConnectionState::Unverified);
        assert_eq!(
            guard.require_enabled(id, hash),
            Err(Denied::WrongConnectionState)
        );
        guard.connection_verified(id, hash, at(3)).unwrap();
        guard.connection_verified(id, hash, at(3)).unwrap();
        assert_eq!(guard.require_enabled(id, hash).unwrap().connection(), id);

        // It is all still there after a restart.
        drop(guard);
        let guard = reopen(&dir);
        assert_eq!(guard.require_enabled(id, hash).unwrap().connection(), id);
        assert_eq!(
            kinds(&guard),
            [
                "connection-created",
                "connection-secret-stored",
                "connection-verified"
            ]
        );
    }

    #[test]
    fn what_is_signed_names_the_connection_and_commits_to_its_settings() {
        let dir = TempDir::new();
        let (mut guard, device) = paired(&dir);
        let signer = device.key.device_id();
        let offer = guard
            .request_create_connection(signer, Kind::Mail, MAIL, at(1))
            .unwrap();
        let Action::CreateConnection { connection, config } = offer.action else {
            panic!("not an offer for a connection");
        };
        // The page can compute the commitment from what it shows.
        let shown = Config::parse(Kind::Mail, MAIL).unwrap();
        assert_eq!(shown.commitment(&offer.salt), Some(config));
        // Kind is part of it: the same settings as a model are another
        // commitment.
        let other = Config::parse(Kind::Model, MAIL).unwrap();
        assert_ne!(other.commitment(&offer.salt), Some(config));

        let text = String::from_utf8(offer.to_sign.clone()).unwrap();
        assert!(text.contains(&connection.to_string()));
        assert!(text.contains("/connection-create/v1"));
        // Neither the settings nor their plain hash are in the signed
        // bytes, or in the record that keeps them.
        let plain: String = shown
            .hash()
            .unwrap()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        guard
            .act(
                signer,
                offer.action,
                offer.nonce,
                &device.sign(&offer.to_sign),
                at(1),
            )
            .unwrap();
        let mut texts = vec![text];
        for record in guard.log_after(0).unwrap() {
            texts.push(String::from_utf8(record).unwrap());
        }
        for text in texts {
            assert!(!text.contains("example.com"), "settings in: {text}");
            assert!(!text.contains(&plain), "plain hash in: {text}");
        }
    }

    #[test]
    fn the_same_settings_get_a_different_identifier_and_commitment() {
        let dir = TempDir::new();
        let (mut guard, device) = paired(&dir);
        let one = create(&mut guard, &device, Kind::Mail, MAIL);
        let two = create(&mut guard, &device, Kind::Mail, MAIL);
        assert_ne!(one, two);
        assert_ne!(commitment(&guard, one), commitment(&guard, two));
    }

    #[test]
    fn settings_that_are_not_the_accepted_form_are_refused() {
        let dir = TempDir::new();
        let (mut guard, device) = paired(&dir);
        let signer = device.key.device_id();
        let refused: [&[u8]; 8] = [
            b"",
            b"[]",
            br#""text""#,
            // A space: not the canonical writing.
            br#"{"host": "a.example"}"#,
            // Keys out of order.
            br#"{"port":1,"host":"a.example"}"#,
            // An object inside.
            br#"{"host":{"name":"a.example"}}"#,
            // A list of something other than text.
            br#"{"aliases":[1]}"#,
            br#"{"aliases":[["a@example.com"]]}"#,
        ];
        for settings in refused {
            assert_eq!(
                guard.request_create_connection(signer, Kind::Mail, settings, at(1)),
                Err(Denied::BadConfig),
                "{}",
                String::from_utf8_lossy(settings)
            );
        }
        let accepted: [&[u8]; 3] = [
            b"{}",
            br#"{"aliases":["a@example.com","b@example.com"],"tls":true}"#,
            MAIL,
        ];
        for settings in accepted {
            assert!(
                guard
                    .request_create_connection(signer, Kind::Mail, settings, at(1))
                    .is_ok()
            );
        }
    }

    #[test]
    fn disabling_and_enabling_are_signed_and_are_different_signatures() {
        let dir = TempDir::new();
        let (mut guard, device) = paired(&dir);
        let (id, hash) = enabled(&mut guard, &device);
        let config = commitment(&guard, id);
        let signer = device.key.device_id();
        let disable = Action::DisableConnection {
            connection: id,
            config,
        };
        let enable = Action::EnableConnection {
            connection: id,
            config,
        };
        let delete = Action::DeleteConnection {
            connection: id,
            config,
        };

        // Enabling what is enabled is not offered.
        assert_eq!(
            guard.request_nonce(signer, enable, at(4)),
            Err(Denied::WrongConnectionState)
        );

        // A signature for "disable" presented as "enable" or "delete".
        let (nonce, bytes) = guard.request_nonce(signer, disable, at(4)).unwrap();
        let signature = device.sign(&bytes);
        for other in [enable, delete] {
            assert_eq!(
                guard.act(signer, other, nonce, &signature, at(4)),
                Err(Denied::Nonce(NonceError::Mismatch))
            );
        }
        assert_eq!(state(&guard, id), ConnectionState::Enabled);
        // And the other way: a nonce issued for "delete", with the device's
        // signature over the "disable" bytes.
        let (delete_nonce, _) = guard.request_nonce(signer, delete, at(4)).unwrap();
        assert_eq!(
            guard.act(signer, delete, delete_nonce, &signature, at(4)),
            Err(Denied::BadSignature)
        );
        assert_eq!(state(&guard, id), ConnectionState::Enabled);

        guard
            .act(signer, disable, nonce, &signature, at(4))
            .unwrap();
        assert_eq!(state(&guard, id), ConnectionState::Disabled);
        assert_eq!(
            guard.require_enabled(id, hash),
            Err(Denied::WrongConnectionState)
        );
        // The same agreement again does nothing.
        assert!(
            guard
                .act(signer, disable, nonce, &signature, at(4))
                .is_err()
        );
        // A late report that the test passed doesn't turn it back on.
        assert_eq!(
            guard.connection_verified(id, hash, at(5)),
            Err(Denied::WrongConnectionState)
        );
        assert_eq!(state(&guard, id), ConnectionState::Disabled);

        sign_and_act(&mut guard, &device, enable, 6).unwrap();
        assert_eq!(guard.require_enabled(id, hash).unwrap().connection(), id);
        assert_eq!(
            kinds(&guard)[3..],
            ["connection-disabled", "connection-enabled"]
        );
    }

    #[test]
    fn a_signature_names_the_configuration_the_user_saw() {
        let dir = TempDir::new();
        let (mut guard, device) = paired(&dir);
        let (one, hash) = enabled(&mut guard, &device);
        let (two, _) = enabled(&mut guard, &device);
        let signer = device.key.device_id();
        // The other connection's commitment, and a made-up one.
        for config in [commitment(&guard, two), [0x5a; 32]] {
            let action = Action::DisableConnection {
                connection: one,
                config,
            };
            assert_eq!(
                guard.request_nonce(signer, action, at(4)),
                Err(Denied::ChangedConfig)
            );
        }
        // Reports and uses name the configuration too.
        assert_eq!(
            guard.require_enabled(one, [0x5a; 32]),
            Err(Denied::ChangedConfig)
        );
        assert_eq!(
            guard.secret_stored(one, [0x5a; 32], at(4)),
            Err(Denied::ChangedConfig)
        );
        assert_eq!(guard.require_enabled(one, hash).unwrap().connection(), one);
        // A connection nobody created.
        let nowhere = ConnectionId::from_bytes([9; 16]);
        assert_eq!(
            guard.require_enabled(nowhere, hash),
            Err(Denied::UnknownConnection)
        );
        assert_eq!(
            guard.request_nonce(
                signer,
                Action::DeleteConnection {
                    connection: nowhere,
                    config: [0; 32]
                },
                at(4)
            ),
            Err(Denied::UnknownConnection)
        );
    }

    #[test]
    fn a_pause_stops_the_use_of_every_connection() {
        let dir = TempDir::new();
        let (mut guard, device) = paired(&dir);
        let (id, hash) = enabled(&mut guard, &device);
        let pause = guard.pause(at(4)).unwrap();
        assert_eq!(guard.require_enabled(id, hash), Err(Denied::Paused));
        // Turning a connection off still works while paused.
        let config = commitment(&guard, id);
        sign_and_act(
            &mut guard,
            &device,
            Action::DisableConnection {
                connection: id,
                config,
            },
            5,
        )
        .unwrap();
        sign_and_act(&mut guard, &device, Action::Resume { pause }, 6).unwrap();
        assert_eq!(
            guard.require_enabled(id, hash),
            Err(Denied::WrongConnectionState)
        );
    }

    #[test]
    fn a_deleted_connection_is_gone_for_good_and_its_settings_with_it() {
        let dir = TempDir::new();
        let (mut guard, device) = paired(&dir);
        let marker = "MARKER-51c0de-THAT-MUST-NOT-REMAIN";
        let settings = format!("{{\"account\":\"{marker}\"}}");
        let id = create(&mut guard, &device, Kind::Mail, settings.as_bytes());
        let before = guard.connection(id).unwrap().unwrap();
        let hash = before.config_hash.unwrap();
        guard.secret_stored(id, hash, at(2)).unwrap();
        guard.connection_verified(id, hash, at(3)).unwrap();

        let contains = |needle: &[u8]| {
            ["guard.db", "guard.db-wal"].iter().any(|name| {
                std::fs::read(dir.0.join(name))
                    .map(|bytes| bytes.windows(needle.len()).any(|w| w == needle))
                    .unwrap_or(false)
            })
        };
        // Control: the settings, their salt and their hash are in the files.
        assert!(contains(marker.as_bytes()));
        assert!(contains(&before.salt.unwrap()));
        assert!(contains(&hash));
        assert_eq!(guard.secrets_to_delete().unwrap(), []);

        let delete = Action::DeleteConnection {
            connection: id,
            config: before.commitment,
        };
        sign_and_act(&mut guard, &device, delete, 4).unwrap();
        let after = guard.connection(id).unwrap().unwrap();
        assert_eq!(after.state, ConnectionState::Deleted);
        assert_eq!(
            (after.settings, after.salt, after.config_hash),
            (None, None, None)
        );
        assert!(!contains(marker.as_bytes()), "settings still in the files");
        assert!(!contains(&before.salt.unwrap()), "salt still in the files");
        assert!(!contains(&hash), "hash still in the files");
        guard.clear_deleted().unwrap();

        // Nothing brings it back or uses it.
        let signer = device.key.device_id();
        assert_eq!(
            guard.require_enabled(id, hash),
            Err(Denied::DeletedConnection)
        );
        assert_eq!(
            guard.connection_verified(id, hash, at(5)),
            Err(Denied::DeletedConnection)
        );
        for action in [
            delete,
            Action::EnableConnection {
                connection: id,
                config: before.commitment,
            },
        ] {
            assert_eq!(
                guard.request_nonce(signer, action, at(5)),
                Err(Denied::DeletedConnection)
            );
        }
        // Not past the guard's own code either: the database refuses.
        assert!(
            guard
                .db
                .conn
                .execute("UPDATE connections SET state = 2", [])
                .is_err()
        );
        assert!(
            guard
                .db
                .conn
                .execute("DELETE FROM connections", [])
                .is_err()
        );

        // The vault is told, once, and its answer is recorded.
        assert_eq!(guard.secrets_to_delete().unwrap(), [id]);
        guard.secret_deleted(id, at(6)).unwrap();
        guard.secret_deleted(id, at(7)).unwrap();
        assert_eq!(guard.secrets_to_delete().unwrap(), []);
        assert_eq!(
            kinds(&guard)[3..],
            ["connection-deleted", "connection-secret-deleted"]
        );
        // The signature that deleted it can still be checked from the
        // record, though what it committed to is gone.
        let records = guard.log_after(0).unwrap();
        let record = records
            .iter()
            .map(|record| String::from_utf8(record.clone()).unwrap())
            .find(|text| text.contains("\"kind\":\"connection-deleted\""))
            .unwrap();
        assert!(record.contains("/connection-delete/v1"));
    }

    #[test]
    fn the_vault_is_not_told_to_delete_the_secret_of_a_live_connection() {
        let dir = TempDir::new();
        let (mut guard, device) = paired(&dir);
        let (id, hash) = enabled(&mut guard, &device);
        assert_eq!(
            guard.secret_deleted(id, at(4)),
            Err(Denied::WrongConnectionState)
        );
        assert_eq!(
            guard.secret_deleted(ConnectionId::from_bytes([9; 16]), at(4)),
            Err(Denied::UnknownConnection)
        );
        assert_eq!(guard.require_enabled(id, hash).unwrap().connection(), id);
    }

    #[test]
    fn an_offer_creates_one_connection_once_and_dies_with_its_nonce() {
        let dir = TempDir::new();
        let (mut guard, device) = paired(&dir);
        let signer = device.key.device_id();

        // The plain request for a nonce doesn't make a connection: the
        // guard must have the settings first.
        let made_up = Action::CreateConnection {
            connection: ConnectionId::from_bytes([9; 16]),
            config: [0x5a; 32],
        };
        assert_eq!(
            guard.request_nonce(signer, made_up, at(1)),
            Err(Denied::NeedsContent)
        );

        let offer = guard
            .request_create_connection(signer, Kind::Model, MAIL, at(1))
            .unwrap();
        let signature = device.sign(&offer.to_sign);
        // Too late: nothing is created.
        let late = at(1 + LIFE.as_secs() + 1);
        assert!(matches!(
            guard.act(signer, offer.action, offer.nonce, &signature, late),
            Err(Denied::Nonce(_))
        ));
        assert_eq!(kinds(&guard), Vec::<String>::new());
        // The next offer drops what can no longer be signed for.
        let offer = guard
            .request_create_connection(signer, Kind::Model, MAIL, late)
            .unwrap();
        assert_eq!(guard.pending_connections.len(), 1);
        let signature = device.sign(&offer.to_sign);
        guard
            .act(signer, offer.action, offer.nonce, &signature, late)
            .unwrap();
        assert!(guard.pending_connections.is_empty());
        assert!(
            guard
                .act(signer, offer.action, offer.nonce, &signature, late)
                .is_err()
        );
        assert_eq!(kinds(&guard), ["connection-created"]);
    }

    #[test]
    fn only_a_device_on_the_roster_changes_connections() {
        let dir = TempDir::new();
        let (mut guard, device) = paired(&dir);
        let (id, hash) = enabled(&mut guard, &device);
        let config = commitment(&guard, id);
        let stranger = TestDevice::new(2);
        let disable = Action::DisableConnection {
            connection: id,
            config,
        };
        assert_eq!(
            guard.request_create_connection(stranger.key.device_id(), Kind::Mail, MAIL, at(4)),
            Err(Denied::UnknownDevice)
        );
        assert_eq!(
            guard.request_nonce(stranger.key.device_id(), disable, at(4)),
            Err(Denied::UnknownDevice)
        );
        // The stranger's signature under the real device's nonce.
        let signer = device.key.device_id();
        let (nonce, bytes) = guard.request_nonce(signer, disable, at(4)).unwrap();
        assert_eq!(
            guard.act(signer, disable, nonce, &stranger.sign(&bytes), at(4)),
            Err(Denied::BadSignature)
        );
        assert_eq!(guard.require_enabled(id, hash).unwrap().connection(), id);
    }
}
