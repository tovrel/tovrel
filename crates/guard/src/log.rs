//! The activity log: what the guard decided, in a chain.
//!
//! Only the guard writes it. Each record is written in the same database
//! transaction as the change it describes, so a decision that can't be
//! recorded is not carried out.
//!
//! A record is one object in the canonical encoding. It names its number,
//! the chain value of the record before it, when it was written, what kind
//! it is, and the kind's own members. Its chain value is the SHA-256 of
//! those bytes. Changing, dropping or reordering a record breaks the chain
//! from that point on.
//!
//! What the chain does and doesn't give:
//!
//! - A device that remembers a number and its chain value can tell whether
//!   what it is shown later continues from there: it recomputes, it doesn't
//!   compare a value somebody reports. [`verify`] is that computation.
//! - It says nothing about records the device had not seen. The newest
//!   records can be cut off, or rewritten with the chain recomputed, and no
//!   check finds it. A guard can also show different devices different
//!   chains. None of this is "tamper-proof".
//!
//! For an action a device signed, the record keeps the signature and the
//! signed bytes, so that the device's agreement can be checked later
//! against its public key instead of taking the guard's word. That is done
//! only for actions whose signed bytes hold nothing but identifiers and
//! choices, which is true of every action that exists so far. No record
//! holds content, a host name, an address or a secret.
//!
//! Not here yet: records with deletable content and their salted hashes,
//! the append-only file next to the database, retention and checkpoints,
//! accounting of the log's space, and the head a device signs.

use std::collections::BTreeMap;

use rusqlite::{Connection, OptionalExtension};
use sha2::{Digest, Sha256};
use tovrel_manifest::{Int, Key, Value, decode, encode};

use crate::ids::{
    ActionId, CardId, CheckId, ConnectionId, DeviceId, ExternalId, GrantId, ReleaseId, StartId,
    SwitchId, TimerId, WorkspaceId,
};
use crate::workspace::{Origin, State};

/// The chain value before the first record.
pub const GENESIS: [u8; 32] = [0; 32];

/// How deeply a record nests: one object.
const RECORD_DEPTH: usize = 1;

/// A device's agreement, as kept in a record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signed {
    /// The device that signed.
    pub device: DeviceId,
    /// The exact bytes it signed. They are canonical text.
    pub bytes: Vec<u8>,
    /// Its signature, as it was submitted.
    pub signature: [u8; 64],
}

/// What a record says happened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Entry {
    /// A device was put on the roster from the host terminal.
    DeviceEnrolled {
        /// The new device.
        device: DeviceId,
    },
    /// A device was added because an existing device agreed to it.
    DeviceAdded {
        /// The new device.
        device: DeviceId,
        /// The agreement of the device that added it. It covers the new
        /// public key and a commitment to the name, not the name.
        signed: Signed,
    },
    /// A device was revoked.
    DeviceRevoked {
        /// The device that was revoked.
        target: DeviceId,
        /// The agreement of the device that asked for it.
        signed: Signed,
    },
    /// Everything was paused. No signature is needed for that.
    Paused {
        /// The number of the pause.
        pause: u64,
    },
    /// A pause was lifted.
    Resumed {
        /// The number of the pause that was lifted.
        pause: u64,
        /// The agreement of the device that lifted it.
        signed: Signed,
    },
    /// A workspace was registered.
    WorkspaceRegistered {
        /// The workspace.
        workspace: WorkspaceId,
        /// Its first state.
        state: State,
        /// Where it comes from.
        origin: Origin,
    },
    /// A start of a workspace was registered.
    StartRegistered {
        /// The workspace.
        workspace: WorkspaceId,
        /// The start.
        start: StartId,
    },
    /// A start was ended. Whether the container has gone is another matter.
    StartEnded {
        /// The workspace.
        workspace: WorkspaceId,
        /// The start.
        start: StartId,
    },
    /// A workspace began to switch to private.
    SwitchBegan {
        /// The workspace.
        workspace: WorkspaceId,
        /// The identifier confirmations must carry.
        switch: SwitchId,
    },
    /// A workspace became private: all three services confirmed.
    BecamePrivate {
        /// The workspace.
        workspace: WorkspaceId,
        /// The switch that was completed.
        switch: SwitchId,
    },
    /// A workspace was deleted.
    WorkspaceDeleted {
        /// The workspace.
        workspace: WorkspaceId,
    },
    /// A connection was created. It can't be used yet.
    ConnectionCreated {
        /// The connection.
        connection: ConnectionId,
        /// The agreement of the device that created it.
        signed: Signed,
    },
    /// The vault reported that it holds the connection's secret.
    ConnectionSecretStored {
        /// The connection.
        connection: ConnectionId,
    },
    /// The connection passed its test and is enabled.
    ConnectionVerified {
        /// The connection.
        connection: ConnectionId,
    },
    /// A disabled connection was enabled again.
    ConnectionEnabled {
        /// The connection.
        connection: ConnectionId,
        /// The agreement of the device that enabled it.
        signed: Signed,
    },
    /// A connection was disabled.
    ConnectionDisabled {
        /// The connection.
        connection: ConnectionId,
        /// The agreement of the device that disabled it.
        signed: Signed,
    },
    /// A connection was deleted, with its settings.
    ConnectionDeleted {
        /// The connection.
        connection: ConnectionId,
        /// The agreement of the device that deleted it.
        signed: Signed,
    },
    /// The vault reported that it deleted the secret of a deleted
    /// connection.
    ConnectionSecretDeleted {
        /// The connection.
        connection: ConnectionId,
    },
    /// An action needs a person's decision: a card was created.
    CardCreated {
        /// The workspace that asked.
        workspace: WorkspaceId,
        /// The action.
        action: ActionId,
        /// The card.
        card: CardId,
        /// The operation's fixed name.
        operation: &'static str,
    },
    /// A pending card was withdrawn. It can no longer be approved.
    CardWithdrawn {
        /// The card.
        card: CardId,
    },
    /// A card was approved, and an external operation now waits to start.
    CardApproved {
        /// The card.
        card: CardId,
        /// The external operation.
        external: ExternalId,
        /// The agreement of the device that approved.
        signed: Signed,
    },
    /// A card was rejected.
    CardRejected {
        /// The card.
        card: CardId,
        /// The decision of the device that rejected.
        signed: Signed,
    },
    /// A check found what may be planted instructions. Every workspace that
    /// depends on it can use no grant.
    CheckSuspected {
        /// The check.
        check: CheckId,
    },
    /// Content can't be checked. Grants stay off for what depends on it.
    CheckImpossible {
        /// The check.
        check: CheckId,
    },
    /// The user confirmed that a suspicion was a false alarm.
    FalseAlarmConfirmed {
        /// The check.
        check: CheckId,
        /// The agreement of the device that confirmed.
        signed: Signed,
    },
    /// The user let content whose check keeps failing count as checked.
    FailedCheckAllowed {
        /// The check.
        check: CheckId,
        /// The agreement of the device that allowed it.
        signed: Signed,
    },
    /// A grant was created from an approved card.
    GrantCreated {
        /// The grant.
        grant: GrantId,
        /// The card that offered it.
        card: CardId,
        /// The agreement of the device that created it.
        signed: Signed,
    },
    /// A grant was narrowed to the mail that triggered each reply.
    GrantNarrowed {
        /// The grant.
        grant: GrantId,
        /// The agreement of the device that narrowed it.
        signed: Signed,
    },
    /// A grant was revoked.
    GrantRevoked {
        /// The grant.
        grant: GrantId,
        /// The agreement of the device that revoked it.
        signed: Signed,
    },
    /// A grant allowed an external operation without asking.
    GrantUsed {
        /// The grant.
        grant: GrantId,
        /// The external operation.
        external: ExternalId,
        /// The workspace that asked.
        workspace: WorkspaceId,
    },
    /// A private workspace was made for one new mail.
    MailWorkspaceRegistered {
        /// The workspace.
        workspace: WorkspaceId,
    },
    /// A workspace made for one mail was given other private content.
    OtherContentUsed {
        /// The workspace.
        workspace: WorkspaceId,
    },
    /// The user opened an automatic reply in full.
    AutoReplySeen {
        /// The external operation that sent it.
        external: ExternalId,
    },
    /// A release was approved. One open workspace can be created from it.
    ReleaseApproved {
        /// The card.
        card: CardId,
        /// The release.
        release: ReleaseId,
        /// The agreement of the device that approved.
        signed: Signed,
    },
    /// A release was used: this open workspace was created from it.
    ReleaseUsed {
        /// The release.
        release: ReleaseId,
        /// The new workspace.
        workspace: WorkspaceId,
    },
    /// The settings of a scheduled task were confirmed.
    TimerConfirmed {
        /// The card.
        card: CardId,
        /// The scheduled task.
        timer: TimerId,
        /// The version these settings now are.
        version: u64,
        /// The agreement of the device that confirmed.
        signed: Signed,
    },
    /// An external operation was allowed to start. This is on disk before
    /// the answer is given.
    ExternalStarted {
        /// The external operation.
        external: ExternalId,
    },
    /// An external operation reached an end state.
    ExternalEnded {
        /// The external operation.
        external: ExternalId,
        /// The state's fixed name.
        outcome: &'static str,
    },
}

fn hex(bytes: &[u8]) -> String {
    use core::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// The bytes of a record. `None` if a number is too large for the encoding
/// or the signed bytes are not text, neither of which the guard produces.
fn record_bytes(seq: u64, prev: &[u8; 32], at: i64, entry: &Entry) -> Option<Vec<u8>> {
    let mut record = BTreeMap::new();
    let mut put = |key: &str, value: Value| -> Option<()> {
        record.insert(Key::new(key)?, value);
        Some(())
    };
    put("seq", Value::Int(Int::new(seq)?))?;
    put("prev", Value::Str(hex(prev)))?;
    put("at", Value::Int(Int::new(u64::try_from(at).ok()?)?))?;
    let (kind, signed) = match entry {
        Entry::DeviceEnrolled { device } => {
            put("device", Value::Str(device.to_string()))?;
            put("by", Value::Str("terminal".to_owned()))?;
            ("device-enrolled", None)
        }
        Entry::DeviceAdded { device, signed } => {
            put("device", Value::Str(device.to_string()))?;
            ("device-added", Some(signed))
        }
        Entry::DeviceRevoked { target, signed } => {
            put("device", Value::Str(target.to_string()))?;
            ("device-revoked", Some(signed))
        }
        Entry::Paused { pause } => {
            put("pause", Value::Int(Int::new(*pause)?))?;
            ("paused", None)
        }
        Entry::Resumed { pause, signed } => {
            put("pause", Value::Int(Int::new(*pause)?))?;
            ("resumed", Some(signed))
        }
        Entry::WorkspaceRegistered {
            workspace,
            state,
            origin,
        } => {
            put("workspace", Value::Str(workspace.to_string()))?;
            put("state", Value::Str(state.name().to_owned()))?;
            put("origin", Value::Str(origin.name().to_owned()))?;
            if let Some(parent) = origin.parent() {
                put("parent", Value::Str(parent.to_string()))?;
            }
            ("workspace-registered", None)
        }
        Entry::StartRegistered { workspace, start } => {
            put("workspace", Value::Str(workspace.to_string()))?;
            put("start", Value::Str(start.to_string()))?;
            ("start-registered", None)
        }
        Entry::StartEnded { workspace, start } => {
            put("workspace", Value::Str(workspace.to_string()))?;
            put("start", Value::Str(start.to_string()))?;
            ("start-ended", None)
        }
        Entry::SwitchBegan { workspace, switch } => {
            put("workspace", Value::Str(workspace.to_string()))?;
            put("switch", Value::Str(switch.to_string()))?;
            ("switch-began", None)
        }
        Entry::BecamePrivate { workspace, switch } => {
            put("workspace", Value::Str(workspace.to_string()))?;
            put("switch", Value::Str(switch.to_string()))?;
            ("became-private", None)
        }
        Entry::WorkspaceDeleted { workspace } => {
            put("workspace", Value::Str(workspace.to_string()))?;
            ("workspace-deleted", None)
        }
        Entry::ConnectionCreated { connection, signed } => {
            put("connection", Value::Str(connection.to_string()))?;
            ("connection-created", Some(signed))
        }
        Entry::ConnectionSecretStored { connection } => {
            put("connection", Value::Str(connection.to_string()))?;
            ("connection-secret-stored", None)
        }
        Entry::ConnectionVerified { connection } => {
            put("connection", Value::Str(connection.to_string()))?;
            ("connection-verified", None)
        }
        Entry::ConnectionEnabled { connection, signed } => {
            put("connection", Value::Str(connection.to_string()))?;
            ("connection-enabled", Some(signed))
        }
        Entry::ConnectionDisabled { connection, signed } => {
            put("connection", Value::Str(connection.to_string()))?;
            ("connection-disabled", Some(signed))
        }
        Entry::ConnectionDeleted { connection, signed } => {
            put("connection", Value::Str(connection.to_string()))?;
            ("connection-deleted", Some(signed))
        }
        Entry::ConnectionSecretDeleted { connection } => {
            put("connection", Value::Str(connection.to_string()))?;
            ("connection-secret-deleted", None)
        }
        Entry::CardCreated {
            workspace,
            action,
            card,
            operation,
        } => {
            put("workspace", Value::Str(workspace.to_string()))?;
            put("action", Value::Str(action.to_string()))?;
            put("card", Value::Str(card.to_string()))?;
            put("operation", Value::Str((*operation).to_owned()))?;
            ("card-created", None)
        }
        Entry::CardWithdrawn { card } => {
            put("card", Value::Str(card.to_string()))?;
            ("card-withdrawn", None)
        }
        Entry::CardApproved {
            card,
            external,
            signed,
        } => {
            put("card", Value::Str(card.to_string()))?;
            put("external", Value::Str(external.to_string()))?;
            ("card-approved", Some(signed))
        }
        Entry::CardRejected { card, signed } => {
            put("card", Value::Str(card.to_string()))?;
            ("card-rejected", Some(signed))
        }
        Entry::CheckSuspected { check } => {
            put("check", Value::Str(check.to_string()))?;
            ("check-suspected", None)
        }
        Entry::CheckImpossible { check } => {
            put("check", Value::Str(check.to_string()))?;
            ("check-impossible", None)
        }
        Entry::FalseAlarmConfirmed { check, signed } => {
            put("check", Value::Str(check.to_string()))?;
            ("false-alarm-confirmed", Some(signed))
        }
        Entry::FailedCheckAllowed { check, signed } => {
            put("check", Value::Str(check.to_string()))?;
            ("failed-check-allowed", Some(signed))
        }
        Entry::GrantCreated {
            grant,
            card,
            signed,
        } => {
            put("grant", Value::Str(grant.to_string()))?;
            put("card", Value::Str(card.to_string()))?;
            ("grant-created", Some(signed))
        }
        Entry::GrantNarrowed { grant, signed } => {
            put("grant", Value::Str(grant.to_string()))?;
            ("grant-narrowed", Some(signed))
        }
        Entry::GrantRevoked { grant, signed } => {
            put("grant", Value::Str(grant.to_string()))?;
            ("grant-revoked", Some(signed))
        }
        Entry::GrantUsed {
            grant,
            external,
            workspace,
        } => {
            put("grant", Value::Str(grant.to_string()))?;
            put("external", Value::Str(external.to_string()))?;
            put("workspace", Value::Str(workspace.to_string()))?;
            ("grant-used", None)
        }
        Entry::MailWorkspaceRegistered { workspace } => {
            put("workspace", Value::Str(workspace.to_string()))?;
            ("mail-workspace-registered", None)
        }
        Entry::OtherContentUsed { workspace } => {
            put("workspace", Value::Str(workspace.to_string()))?;
            ("other-content-used", None)
        }
        Entry::AutoReplySeen { external } => {
            put("external", Value::Str(external.to_string()))?;
            ("auto-reply-seen", None)
        }
        Entry::ReleaseApproved {
            card,
            release,
            signed,
        } => {
            put("card", Value::Str(card.to_string()))?;
            put("release", Value::Str(release.to_string()))?;
            ("release-approved", Some(signed))
        }
        Entry::ReleaseUsed { release, workspace } => {
            put("release", Value::Str(release.to_string()))?;
            put("workspace", Value::Str(workspace.to_string()))?;
            ("release-used", None)
        }
        Entry::TimerConfirmed {
            card,
            timer,
            version,
            signed,
        } => {
            put("card", Value::Str(card.to_string()))?;
            put("timer", Value::Str(timer.to_string()))?;
            put("version", Value::Int(Int::new(*version)?))?;
            ("timer-confirmed", Some(signed))
        }
        Entry::ExternalStarted { external } => {
            put("external", Value::Str(external.to_string()))?;
            ("external-started", None)
        }
        Entry::ExternalEnded { external, outcome } => {
            put("external", Value::Str(external.to_string()))?;
            put("outcome", Value::Str((*outcome).to_owned()))?;
            ("external-ended", None)
        }
    };
    put("kind", Value::Str(kind.to_owned()))?;
    if let Some(signed) = signed {
        put("signer", Value::Str(signed.device.to_string()))?;
        put(
            "signed",
            Value::Str(String::from_utf8(signed.bytes.clone()).ok()?),
        )?;
        put("signature", Value::Str(hex(&signed.signature)))?;
    }
    Some(encode(&Value::Object(record)))
}

/// The chain value of a record: the hash of its bytes, which include the
/// chain value before it.
pub fn chain_value(record: &[u8]) -> [u8; 32] {
    Sha256::digest(record).into()
}

/// Why appending failed. Whatever was being decided must then not happen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AppendError;

/// Appends a record inside the caller's transaction and returns its number.
pub(crate) fn append(conn: &Connection, at: i64, entry: &Entry) -> Result<u64, AppendError> {
    let last: Option<(i64, Vec<u8>)> = conn
        .query_row(
            "SELECT seq, chain FROM log ORDER BY seq DESC LIMIT 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(|_| AppendError)?;
    let (seq, prev) = match last {
        None => (1u64, GENESIS),
        Some((seq, chain)) => (
            u64::try_from(seq)
                .ok()
                .and_then(|seq| seq.checked_add(1))
                .ok_or(AppendError)?,
            <[u8; 32]>::try_from(chain).map_err(|_| AppendError)?,
        ),
    };
    let record = record_bytes(seq, &prev, at, entry).ok_or(AppendError)?;
    let chain = chain_value(&record);
    conn.execute(
        "INSERT INTO log (seq, record, chain) VALUES (?1, ?2, ?3)",
        rusqlite::params![
            i64::try_from(seq).map_err(|_| AppendError)?,
            record,
            chain.as_slice()
        ],
    )
    .map_err(|_| AppendError)?;
    Ok(seq)
}

/// Reads the records after number `after`, in order, as their bytes.
pub(crate) fn read_after(conn: &Connection, after: u64) -> rusqlite::Result<Vec<Vec<u8>>> {
    let after = i64::try_from(after).unwrap_or(i64::MAX);
    let mut statement = conn.prepare("SELECT record FROM log WHERE seq > ?1 ORDER BY seq")?;
    let rows = statement.query_map([after], |row| row.get(0))?;
    rows.collect()
}

/// Why a run of records does not continue a remembered point.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChainError {
    /// A record is not in the canonical form or lacks its number or its
    /// link.
    Malformed {
        /// The position in the run that was given, from 0.
        index: usize,
    },
    /// A record's number is not the one that follows.
    OutOfOrder {
        /// The position in the run.
        index: usize,
    },
    /// A record does not link to the chain value before it: something
    /// before this point was changed, dropped or replaced.
    Broken {
        /// The position in the run.
        index: usize,
    },
}

/// Checks that `records` are the records numbered `after + 1` onwards and
/// that they continue from `remembered`, the chain value of record `after`
/// (or [`GENESIS`] for `after == 0`). Returns the chain value of the last
/// one.
///
/// This is what a device does with the point it remembers. It proves only
/// that these records continue from that point; see the module text for
/// what it can't show.
pub fn verify(
    after: u64,
    remembered: &[u8; 32],
    records: &[Vec<u8>],
) -> Result<[u8; 32], ChainError> {
    let mut chain = *remembered;
    let mut expected_seq = after;
    for (index, record) in records.iter().enumerate() {
        let malformed = ChainError::Malformed { index };
        let Ok(Value::Object(members)) = decode(record, RECORD_DEPTH) else {
            return Err(malformed);
        };
        let member = |name: &str| Key::new(name).and_then(|key| members.get(&key));
        let (Some(Value::Int(seq)), Some(Value::Str(prev))) = (member("seq"), member("prev"))
        else {
            return Err(malformed);
        };
        expected_seq = expected_seq.checked_add(1).ok_or(malformed)?;
        if seq.get() != expected_seq {
            return Err(ChainError::OutOfOrder { index });
        }
        if *prev != hex(&chain) {
            return Err(ChainError::Broken { index });
        }
        chain = chain_value(record);
    }
    Ok(chain)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn device(n: u8) -> DeviceId {
        DeviceId::from_bytes([n; 32])
    }

    fn signed(n: u8) -> Signed {
        Signed {
            device: device(n),
            bytes: br#"{"a":1}"#.to_vec(),
            signature: [n; 64],
        }
    }

    /// A chain of five records, built without a database.
    fn sample() -> Vec<Vec<u8>> {
        let entries = [
            Entry::DeviceEnrolled { device: device(1) },
            Entry::Paused { pause: 1 },
            Entry::Resumed {
                pause: 1,
                signed: signed(1),
            },
            Entry::Paused { pause: 2 },
            Entry::DeviceRevoked {
                target: device(1),
                signed: signed(1),
            },
        ];
        let mut prev = GENESIS;
        let mut records = Vec::new();
        for (index, entry) in entries.iter().enumerate() {
            let record =
                record_bytes(index as u64 + 1, &prev, 1_796_000_000 + index as i64, entry).unwrap();
            prev = chain_value(&record);
            records.push(record);
        }
        records
    }

    #[test]
    fn a_record_is_fixed_text() {
        let record = record_bytes(1, &GENESIS, 1_796_000_000, &Entry::Paused { pause: 3 }).unwrap();
        assert_eq!(
            String::from_utf8(record).unwrap(),
            format!(
                "{{\"at\":1796000000,\"kind\":\"paused\",\"pause\":3,\"prev\":\"{}\",\"seq\":1}}",
                "00".repeat(32)
            )
        );
        let record = record_bytes(
            2,
            &[0xab; 32],
            5,
            &Entry::Resumed {
                pause: 3,
                signed: signed(7),
            },
        )
        .unwrap();
        let text = String::from_utf8(record).unwrap();
        // The signed bytes are kept as they were, inside a string.
        assert!(text.contains(r#""signed":"{\"a\":1}""#), "{text}");
        assert!(text.contains(&format!("\"signature\":\"{}\"", "07".repeat(64))));
        assert!(text.contains(&format!("\"signer\":\"{}\"", "07".repeat(32))));
    }

    #[test]
    fn an_untouched_chain_verifies_from_the_start_and_from_any_point() {
        let records = sample();
        let head = verify(0, &GENESIS, &records).unwrap();
        assert_eq!(head, chain_value(&records[4]));
        for remembered in 1..records.len() {
            let chain = chain_value(&records[remembered - 1]);
            assert_eq!(
                verify(remembered as u64, &chain, &records[remembered..]),
                Ok(head)
            );
        }
        // Nothing new: the remembered value is the head.
        assert_eq!(verify(5, &head, &[]), Ok(head));
    }

    #[test]
    fn a_changed_record_breaks_the_chain_at_the_next_one() {
        let records = sample();
        for changed in 0..records.len() - 1 {
            let mut tampered = records.clone();
            // A pause number, a device, a time: any member.
            let text = String::from_utf8(tampered[changed].clone()).unwrap();
            tampered[changed] = text.replacen("\"at\":1796", "\"at\":1797", 1).into_bytes();
            assert_ne!(tampered[changed], records[changed]);
            assert_eq!(
                verify(0, &GENESIS, &tampered),
                Err(ChainError::Broken { index: changed + 1 })
            );
        }
    }

    #[test]
    fn dropped_reordered_and_repeated_records_are_found() {
        let records = sample();
        let mut dropped = records.clone();
        dropped.remove(2);
        assert_eq!(
            verify(0, &GENESIS, &dropped),
            Err(ChainError::OutOfOrder { index: 2 })
        );
        let mut swapped = records.clone();
        swapped.swap(1, 2);
        assert_eq!(
            verify(0, &GENESIS, &swapped),
            Err(ChainError::OutOfOrder { index: 1 })
        );
        let mut repeated = records.clone();
        repeated.insert(3, records[2].clone());
        assert_eq!(
            verify(0, &GENESIS, &repeated),
            Err(ChainError::OutOfOrder { index: 3 })
        );
        // The first record missing.
        assert_eq!(
            verify(0, &GENESIS, &records[1..]),
            Err(ChainError::OutOfOrder { index: 0 })
        );
    }

    /// The attack a chain alone doesn't stop: change an old record and
    /// recompute everything after it. A device that remembers a point at or
    /// after the change sees the break; verifying from the start does not.
    #[test]
    fn a_recomputed_chain_is_found_only_from_a_remembered_point() {
        let records = sample();
        let remembered_seq = 3u64;
        let remembered = chain_value(&records[2]);

        // Rewrite record 2 (a pause with another number) and rebuild 2..5.
        let mut forged = vec![records[0].clone()];
        let mut prev = chain_value(&records[0]);
        let entries = [
            Entry::Paused { pause: 9 },
            Entry::Resumed {
                pause: 9,
                signed: signed(1),
            },
            Entry::Paused { pause: 2 },
            Entry::DeviceRevoked {
                target: device(1),
                signed: signed(1),
            },
        ];
        for (offset, entry) in entries.iter().enumerate() {
            let record = record_bytes(
                offset as u64 + 2,
                &prev,
                1_796_000_001 + offset as i64,
                entry,
            )
            .unwrap();
            prev = chain_value(&record);
            forged.push(record);
        }
        // From the start, the forged chain is perfectly consistent.
        assert!(verify(0, &GENESIS, &forged).is_ok());
        // From what the device remembers, it is not.
        assert_eq!(
            verify(remembered_seq, &remembered, &forged[3..]),
            Err(ChainError::Broken { index: 0 })
        );
    }

    /// What no check finds, pinned down so that nobody claims otherwise.
    #[test]
    fn cutting_off_the_newest_records_is_not_found() {
        let records = sample();
        let shorter = &records[..3];
        assert_eq!(verify(0, &GENESIS, shorter), Ok(chain_value(&records[2])));
    }

    #[test]
    fn records_that_are_not_canonical_are_refused() {
        let records = sample();
        for bad in [
            b"".to_vec(),
            b"{}".to_vec(),
            b"[1]".to_vec(),
            b"{\"seq\":1}".to_vec(),
            format!("{{\"prev\":\"{}\"}}", "00".repeat(32)).into_bytes(),
            format!("{{\"prev\":\"{}\",\"seq\":\"1\"}}", "00".repeat(32)).into_bytes(),
            format!("{{\"prev\":\"{}\", \"seq\":1}}", "00".repeat(32)).into_bytes(),
            format!("{{\"seq\":1,\"prev\":\"{}\"}}", "00".repeat(32)).into_bytes(),
            format!(
                "{{\"prev\":\"{}\",\"seq\":1,\"x\":{{\"y\":1}}}}",
                "00".repeat(32)
            )
            .into_bytes(),
        ] {
            assert_eq!(
                verify(0, &GENESIS, std::slice::from_ref(&bad)),
                Err(ChainError::Malformed { index: 0 }),
                "{}",
                String::from_utf8_lossy(&bad)
            );
        }
        // An upper-case link is not the same link.
        let upper = String::from_utf8(records[1].clone()).unwrap();
        let prev = hex(&chain_value(&records[0]));
        let upper = upper.replace(&prev, &prev.to_uppercase());
        if upper.as_bytes() != records[1] {
            assert_eq!(
                verify(1, &chain_value(&records[0]), &[upper.into_bytes()]),
                Err(ChainError::Broken { index: 0 })
            );
        }
    }
}
