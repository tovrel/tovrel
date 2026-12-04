//! Approval cards: what the user is shown, and the decision.
//!
//! **The manifest** is what a card shows as fact. The guard builds it, once,
//! when the card is created, only from the parameters that were actually
//! submitted and from its own records; nothing the agent says about the
//! action is in it. It is an object in the canonical encoding with:
//!
//! - `purpose`, the instance, the card, the card's own single-use `nonce`
//!   and the time it was made;
//! - a 32-byte `salt` that exists nowhere else and is deleted with the
//!   manifest;
//! - the workspace and its state, the operation, the connection if there is
//!   one, and the action's fingerprint;
//! - `content`: the parameters themselves;
//! - `attachments`: every attachment's name, size and SHA-256, in order;
//! - `offers`: the grants the user may create from this card once it is
//!   approved, each with its number, kind, address and scope.
//!
//! **A decision** is a device's signature over the card, the SHA-256 of the
//! manifest, and "approve" or "reject", under the card's nonce. The guard
//! builds the signed bytes itself and, in one transaction:
//!
//! 1. the card is still pending;
//! 2. the device is on the roster and the signature is its signature;
//! 3. the stored manifest still has the hash that was signed, and the
//!    stored parameters still have the action's fingerprint;
//! 4. for an approval: nothing is paused, the workspace exists and is in
//!    the state the operation needs, and the connection is enabled;
//! 5. the card changes state, and an approval has its one effect: an
//!    external operation waiting to start, a release, or the confirmed
//!    settings of a scheduled task.
//!
//! A card is decided once. The same approval submitted again finds the card
//! closed. Rejecting works while paused; approving doesn't.
//!
//! Not here yet: a reason given with a rejection, grants offered on a card,
//! a stopped task, changing the text of a release in the console, and the
//! manifest's layout per operation: `content` is the parameters as they are.

use std::collections::BTreeMap;

use rusqlite::{OptionalExtension, TransactionBehavior};
use sha2::{Digest, Sha256};
use tovrel_brand::PRODUCT_ID;
use tovrel_manifest::{Int, Key, Value, encode};

use crate::action::{self, CardState, Category, Executor, Operation, fingerprint_with};
use crate::attachment::{self, Listed};
use crate::connection::{self, Kind};
use crate::guard::{Denied, Entropy, Guard, Now};
use crate::ids::{
    ActionId, CardId, ConnectionId, DeviceId, ExternalId, InstanceId, Nonce, ReleaseId, TimerId,
    WorkspaceId,
};
use crate::key::SIGNATURE_LEN;
use crate::log::{self, Entry, Signed};
use crate::message::card_decision_bytes;
use crate::workspace::{self, State};

/// How deeply a manifest nests: the manifest, its content, and the lists
/// in the content. This follows from the structure; it is not a limit
/// chosen for size.
pub const MANIFEST_DEPTH: usize = 3;

fn hex(bytes: &[u8]) -> String {
    use core::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Everything a manifest is made from.
pub(crate) struct Shown<'a> {
    pub(crate) instance: InstanceId,
    pub(crate) card: CardId,
    pub(crate) nonce: Nonce,
    pub(crate) salt: [u8; 32],
    pub(crate) created_at: i64,
    pub(crate) workspace: WorkspaceId,
    pub(crate) state: State,
    pub(crate) connection: Option<ConnectionId>,
    pub(crate) operation: Operation,
    pub(crate) fingerprint: [u8; 32],
    pub(crate) params: &'a [u8],
    pub(crate) attachments: &'a [Listed],
}

/// The manifest's bytes. `None` if the parameters are not an accepted
/// object or the time can't be written.
pub(crate) fn manifest(shown: &Shown<'_>) -> Option<Vec<u8>> {
    let mut object = BTreeMap::new();
    let mut put = |key: &str, value: Value| -> Option<()> {
        object.insert(Key::new(key)?, value);
        Some(())
    };
    put("purpose", Value::Str(format!("{PRODUCT_ID}/card/v1")))?;
    put("instance", Value::Str(shown.instance.to_string()))?;
    put("card", Value::Str(shown.card.to_string()))?;
    put("nonce", Value::Str(shown.nonce.to_string()))?;
    put(
        "created_at",
        Value::Int(Int::new(u64::try_from(shown.created_at).ok()?)?),
    )?;
    put("salt", Value::Str(hex(&shown.salt)))?;
    put("workspace", Value::Str(shown.workspace.to_string()))?;
    put("workspace_state", Value::Str(shown.state.name().to_owned()))?;
    put("operation", Value::Str(shown.operation.name().to_owned()))?;
    if let Some(connection) = shown.connection {
        put("connection", Value::Str(connection.to_string()))?;
    }
    put("fingerprint", Value::Str(hex(&shown.fingerprint)))?;
    put("content", connection::flat_object(shown.params)?)?;
    // Always there, also when it is empty: every attachment is shown, and
    // so is the fact that there is none.
    put("attachments", attachment::list_value(shown.attachments)?)?;
    // What approving this card would let the user grant afterwards, with a
    // separate signature. Always there; usually empty.
    put(
        "offers",
        crate::grant::offers(shown.operation, shown.params, shown.attachments)?,
    )?;
    Some(encode(&Value::Object(object)))
}

/// What became of a decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    /// Approved. This external operation now waits to start.
    Approved {
        /// The external operation.
        external: ExternalId,
    },
    /// Approved. One open workspace can be created from this release.
    Released {
        /// The release.
        release: ReleaseId,
    },
    /// Approved. The scheduled task now has these settings.
    Scheduled {
        /// The scheduled task.
        timer: TimerId,
        /// The version of its settings.
        version: u64,
    },
    /// Rejected.
    Rejected,
}

struct Pending {
    action: ActionId,
    nonce: Nonce,
    manifest_hash: [u8; 32],
}

/// A card that can still be decided, with its manifest checked against the
/// hash that is signed.
fn pending(conn: &rusqlite::Connection, card: CardId) -> Result<Pending, Denied> {
    type Row = (Vec<u8>, i64, Vec<u8>, Option<Vec<u8>>, Vec<u8>);
    let row: Option<Row> = conn
        .query_row(
            "SELECT action, state, nonce, manifest, manifest_hash FROM cards WHERE id = ?1",
            [card.as_bytes().as_slice()],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            },
        )
        .optional()?;
    let (action, state, nonce, manifest, manifest_hash) = row.ok_or(Denied::UnknownCard)?;
    match CardState::from_code(state).ok_or(Denied::Storage)? {
        CardState::Pending => {}
        CardState::Approved | CardState::Rejected | CardState::Withdrawn => {
            return Err(Denied::CardClosed);
        }
    }
    let manifest = manifest.ok_or(Denied::Storage)?;
    let manifest_hash = <[u8; 32]>::try_from(manifest_hash).map_err(|_| Denied::Storage)?;
    let now: [u8; 32] = Sha256::digest(&manifest).into();
    if now != manifest_hash {
        return Err(Denied::Storage);
    }
    Ok(Pending {
        action: ActionId::from_bytes(action::id16(action)?),
        nonce: Nonce::from_bytes(action::id16(nonce)?),
        manifest_hash,
    })
}

impl<E: Entropy> Guard<E> {
    /// A card's manifest: the bytes the user is shown and whose hash a
    /// device signs. `None` if there is no such card or its workspace was
    /// deleted.
    pub fn card_manifest(&self, card: CardId) -> Result<Option<Vec<u8>>, Denied> {
        let manifest: Option<Option<Vec<u8>>> = self
            .db
            .conn
            .query_row(
                "SELECT manifest FROM cards WHERE id = ?1",
                [card.as_bytes().as_slice()],
                |row| row.get(0),
            )
            .optional()?;
        Ok(manifest.flatten())
    }

    /// The bytes this device would sign to approve or reject a pending
    /// card. The page builds the same bytes itself from the manifest it
    /// showed; this is what the guard will check against.
    pub fn decision_bytes(
        &self,
        device: DeviceId,
        card: CardId,
        approve: bool,
    ) -> Result<Vec<u8>, Denied> {
        self.active_device(device)?;
        let pending = pending(&self.db.conn, card)?;
        card_decision_bytes(
            approve,
            card,
            &pending.manifest_hash,
            self.instance,
            device,
            pending.nonce,
        )
        .ok_or(Denied::Unencodable)
    }

    /// Carries out a device's decision on a card. See the module text.
    pub fn decide_card(
        &mut self,
        device: DeviceId,
        card: CardId,
        approve: bool,
        signature: &[u8],
        now: Now,
    ) -> Result<Decision, Denied> {
        let signer = self.active_device(device)?;
        let tx = self
            .db
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let pending = pending(&tx, card)?;
        let signed = card_decision_bytes(
            approve,
            card,
            &pending.manifest_hash,
            self.instance,
            device,
            pending.nonce,
        )
        .ok_or(Denied::Unencodable)?;
        if !signer.key.verify(&signed, signature) {
            return Err(Denied::BadSignature);
        }
        let signed = Signed {
            device,
            bytes: signed,
            signature: <[u8; SIGNATURE_LEN]>::try_from(signature)
                .map_err(|_| Denied::BadSignature)?,
        };

        // What would be carried out is still what the manifest was made
        // from.
        type Row = (
            Vec<u8>,
            Option<Vec<u8>>,
            String,
            Option<Vec<u8>>,
            Option<Vec<u8>>,
        );
        let (workspace, connection, operation, params, stored): Row = tx.query_row(
            "SELECT workspace, connection, operation, params, fingerprint \
             FROM actions WHERE id = ?1",
            [pending.action.as_bytes().as_slice()],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            },
        )?;
        let workspace = WorkspaceId::from_bytes(action::id16(workspace)?);
        let connection = connection
            .map(|bytes| action::id16(bytes).map(ConnectionId::from_bytes))
            .transpose()?;
        let operation = Operation::from_name(&operation).ok_or(Denied::Storage)?;
        let params = params.ok_or(Denied::Storage)?;
        let listed = attachment::listed(&tx, pending.action)?.ok_or(Denied::Storage)?;
        let print =
            fingerprint_with(connection, operation, &params, &listed).ok_or(Denied::Unencodable)?;
        if stored.as_deref() != Some(print.as_slice()) {
            return Err(Denied::Storage);
        }

        let decision = if approve {
            if workspace::paused(&tx)? {
                return Err(Denied::Paused);
            }
            let state = workspace::live_state(&tx, workspace)?;
            match (operation.category(), state) {
                (Category::Schedule, State::Open | State::Switching | State::Private) => {}
                (
                    Category::Read
                    | Category::Organize
                    | Category::Send
                    | Category::Irreversible
                    | Category::Release,
                    State::Private,
                ) => {}
                (
                    Category::Read
                    | Category::Organize
                    | Category::Send
                    | Category::Irreversible
                    | Category::Release,
                    State::Open | State::Switching,
                ) => return Err(Denied::WrongState),
            }
            let mut fresh = [0u8; 16];
            if !self.entropy.fill(&mut fresh) {
                return Err(Denied::NoEntropy);
            }
            match (operation.executor(), connection) {
                (Executor::Mail, Some(id)) => {
                    match connection::enabled_kind(&tx, id)? {
                        Some(Kind::Mail) => {}
                        Some(Kind::Model | Kind::Search) | None => {
                            return Err(Denied::WrongConnectionState);
                        }
                    }
                    let external = ExternalId::from_bytes(fresh);
                    tx.execute(
                        "INSERT INTO externals (id, action, card, state, created_at) \
                         VALUES (?1, ?2, ?3, 0, ?4)",
                        rusqlite::params![
                            external.as_bytes().as_slice(),
                            pending.action.as_bytes().as_slice(),
                            card.as_bytes().as_slice(),
                            now.unix_seconds
                        ],
                    )?;
                    log::append(
                        &tx,
                        now.unix_seconds,
                        &Entry::CardApproved {
                            card,
                            external,
                            signed,
                        },
                    )?;
                    Decision::Approved { external }
                }
                (Executor::Mail, None) | (Executor::Host, Some(_)) => {
                    return Err(Denied::Storage);
                }
                (Executor::Host, None) => match operation.category() {
                    Category::Release => {
                        let release = ReleaseId::from_bytes(fresh);
                        crate::release::create(&tx, release, pending.action, card, now)?;
                        log::append(
                            &tx,
                            now.unix_seconds,
                            &Entry::ReleaseApproved {
                                card,
                                release,
                                signed,
                            },
                        )?;
                        Decision::Released { release }
                    }
                    Category::Schedule => {
                        let (timer, version) = crate::schedule::confirm(
                            &tx,
                            TimerId::from_bytes(fresh),
                            operation,
                            &params,
                            card,
                            now,
                        )?;
                        log::append(
                            &tx,
                            now.unix_seconds,
                            &Entry::TimerConfirmed {
                                card,
                                timer,
                                version,
                                signed,
                            },
                        )?;
                        Decision::Scheduled { timer, version }
                    }
                    Category::Read
                    | Category::Organize
                    | Category::Send
                    | Category::Irreversible => return Err(Denied::Storage),
                },
            }
        } else {
            log::append(&tx, now.unix_seconds, &Entry::CardRejected { card, signed })?;
            // It will not be sent: its attachments' content goes.
            attachment::drop_content(&tx, pending.action)?;
            Decision::Rejected
        };
        let state = match decision {
            Decision::Approved { .. } | Decision::Released { .. } | Decision::Scheduled { .. } => {
                CardState::Approved
            }
            Decision::Rejected => CardState::Rejected,
        };
        let changed = tx.execute(
            "UPDATE cards SET state = ?1, closed_at = ?2 WHERE id = ?3 AND state = ?4",
            rusqlite::params![
                state.code(),
                now.unix_seconds,
                card.as_bytes().as_slice(),
                CardState::Pending.code()
            ],
        )?;
        if changed != 1 {
            return Err(Denied::Storage);
        }
        tx.execute(
            "UPDATE devices SET last_verified_at = ?1 WHERE id = ?2",
            rusqlite::params![now.unix_seconds, device.as_bytes().as_slice()],
        )?;
        tx.commit()?;
        Ok(decision)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
pub(crate) mod tests {
    use super::*;
    use crate::action::tests::{SEND, ST, WS, card_in, ready, submission};
    use crate::action::{Verdict, fingerprint};
    use crate::connection::tests::sign_and_act;
    use crate::db::tests::TempDir;
    use crate::external::{Basis, ExternalState};
    use crate::guard::tests::{Counter, at, reopen};
    use crate::key::tests::TestDevice;
    use crate::message::Action;
    use tovrel_manifest::decode;

    /// A private workspace with one pending card for sending a mail.
    pub(crate) fn with_card(dir: &TempDir) -> (Guard<Counter>, TestDevice, ConnectionId, CardId) {
        let (mut guard, device, mail) = ready(dir, true);
        let send = submission(1, Some(mail), Operation::MailSend, SEND);
        let card = card_in(guard.submit_action(&send, at(4)).unwrap());
        (guard, device, mail, card)
    }

    /// Signs the decision honestly and submits it.
    pub(crate) fn decide(
        guard: &mut Guard<Counter>,
        device: &TestDevice,
        card: CardId,
        approve: bool,
        seconds: u64,
    ) -> Result<Decision, Denied> {
        let id = device.key.device_id();
        let bytes = guard.decision_bytes(id, card, approve)?;
        guard.decide_card(id, card, approve, &device.sign(&bytes), at(seconds))
    }

    fn state(guard: &Guard<Counter>, card: CardId) -> CardState {
        guard.card(card).unwrap().unwrap().state
    }

    fn externals(guard: &Guard<Counter>) -> i64 {
        guard
            .db
            .conn
            .query_row("SELECT count(*) FROM externals", [], |row| row.get(0))
            .unwrap()
    }

    #[test]
    fn a_manifest_is_fixed_text_made_from_what_was_submitted() {
        let shown = Shown {
            instance: InstanceId::from_bytes([0x11; 16]),
            card: CardId::from_bytes([0x22; 16]),
            nonce: Nonce::from_bytes([0x33; 16]),
            salt: [0x44; 32],
            created_at: 1_796_000_000,
            workspace: WorkspaceId::from_bytes([0x55; 16]),
            state: State::Private,
            connection: Some(ConnectionId::from_bytes([0x66; 16])),
            operation: Operation::MailSend,
            fingerprint: [0x77; 32],
            params: SEND,
            attachments: &[],
        };
        let text = String::from_utf8(manifest(&shown).unwrap()).unwrap();
        assert_eq!(
            text,
            format!(
                "{{\"attachments\":[],\"card\":\"{}\",\"connection\":\"{}\",\"content\":{},\"created_at\":1796000000,\"fingerprint\":\"{}\",\"instance\":\"{}\",\"nonce\":\"{}\",\"offers\":[],\"operation\":\"mail.send\",\"purpose\":\"{PRODUCT_ID}/card/v1\",\"salt\":\"{}\",\"workspace\":\"{}\",\"workspace_state\":\"private\"}}",
                "22".repeat(16),
                "66".repeat(16),
                String::from_utf8_lossy(SEND),
                "77".repeat(32),
                "11".repeat(16),
                "33".repeat(16),
                "44".repeat(32),
                "55".repeat(16),
            )
        );
        // It passes the check a page makes, at the depth its structure has
        // and at no smaller one.
        assert!(decode(text.as_bytes(), MANIFEST_DEPTH).is_ok());
        assert!(decode(text.as_bytes(), MANIFEST_DEPTH - 1).is_err());
        // Without a connection there is no such member, not an empty one.
        let host = Shown {
            connection: None,
            operation: Operation::FlowRelease,
            ..shown
        };
        let text = String::from_utf8(manifest(&host).unwrap()).unwrap();
        assert!(!text.contains("\"connection\""));
    }

    #[test]
    fn a_cards_manifest_holds_the_real_content_and_its_own_salt_and_nonce() {
        let dir = TempDir::new();
        let (mut guard, _, mail, card) = with_card(&dir);
        let bytes = guard.card_manifest(card).unwrap().unwrap();
        let Value::Object(members) = decode(&bytes, MANIFEST_DEPTH).unwrap() else {
            panic!("not an object");
        };
        let text = |key: &str| match members.get(&Key::new(key).unwrap()) {
            Some(Value::Str(text)) => text.clone(),
            _ => panic!("no text under {key}"),
        };
        assert_eq!(text("card"), card.to_string());
        assert_eq!(text("instance"), guard.instance().to_string());
        assert_eq!(text("workspace"), WS.to_string());
        assert_eq!(text("workspace_state"), "private");
        assert_eq!(text("connection"), mail.to_string());
        assert_eq!(text("operation"), "mail.send");
        assert_eq!(
            text("fingerprint"),
            hex(&fingerprint(Some(mail), Operation::MailSend, SEND))
        );
        assert_eq!(
            members.get(&Key::new("content").unwrap()),
            Some(&connection::flat_object(SEND).unwrap())
        );

        // Another card for other content: another salt and another nonce.
        let other = br#"{"bcc":[],"body":"Bye.","cc":[],"subject":"Hi","to":["a@example.com"]}"#;
        let send = submission(2, Some(mail), Operation::MailSend, other);
        let second = card_in(guard.submit_action(&send, at(4)).unwrap());
        let bytes = guard.card_manifest(second).unwrap().unwrap();
        let Value::Object(theirs) = decode(&bytes, MANIFEST_DEPTH).unwrap() else {
            panic!("not an object");
        };
        for key in ["salt", "nonce"] {
            let key = Key::new(key).unwrap();
            assert_ne!(members.get(&key), theirs.get(&key));
        }
        assert_eq!(guard.card_manifest(CardId::from_bytes([9; 16])), Ok(None));
    }

    #[test]
    fn an_approval_creates_one_external_operation_once() {
        let dir = TempDir::new();
        let (mut guard, device, _, card) = with_card(&dir);
        let id = device.key.device_id();
        let bytes = guard.decision_bytes(id, card, true).unwrap();
        let signature = device.sign(&bytes);
        let text = String::from_utf8(bytes.clone()).unwrap();
        assert!(text.contains("/card-approve/v1"));
        assert!(text.contains(&card.to_string()));
        let manifest = guard.card_manifest(card).unwrap().unwrap();
        assert!(text.contains(&hex(&Sha256::digest(&manifest))));

        let decision = guard
            .decide_card(id, card, true, &signature, at(5))
            .unwrap();
        let Decision::Approved { external } = decision else {
            panic!("not approved");
        };
        assert_eq!(state(&guard, card), CardState::Approved);
        let kept = guard.external(external).unwrap().unwrap();
        assert_eq!(
            (kept.basis, kept.state),
            (Basis::Card(card), ExternalState::Waiting)
        );
        assert_eq!(kept.action, guard.card(card).unwrap().unwrap().action);

        // The same approval again, the other form of the signature, and
        // after a restart: nothing more happens.
        assert_eq!(
            guard.decide_card(id, card, true, &signature, at(6)),
            Err(Denied::CardClosed)
        );
        let reshaped = TestDevice::other_form(&signature);
        assert_eq!(
            guard.decide_card(id, card, true, &reshaped, at(6)),
            Err(Denied::CardClosed)
        );
        drop(guard);
        let mut guard = reopen(&dir);
        assert_eq!(
            guard.decide_card(id, card, true, &signature, at(7)),
            Err(Denied::CardClosed)
        );
        assert_eq!(
            decide(&mut guard, &device, card, false, 7),
            Err(Denied::CardClosed)
        );
        assert_eq!(externals(&guard), 1);

        // The agent asking again is told what became of the card.
        let send = submission(1, kept_connection(&guard, card), Operation::MailSend, SEND);
        assert_eq!(
            guard.submit_action(&send, at(8)),
            Ok(Verdict::Ask {
                card,
                state: CardState::Approved
            })
        );
        // The record holds the signed bytes and the signature.
        let records = guard.log_after(0).unwrap();
        let record = records
            .iter()
            .map(|record| String::from_utf8(record.clone()).unwrap())
            .find(|text| text.contains("\"kind\":\"card-approved\""))
            .unwrap();
        assert!(record.contains(&external.to_string()));
        assert!(record.contains(&hex(&signature)));
        assert!(!record.contains("example.com") && !record.contains("Hello"));
    }

    fn kept_connection(guard: &Guard<Counter>, card: CardId) -> Option<ConnectionId> {
        let action = guard.card(card).unwrap().unwrap().action;
        guard.action(action).unwrap().unwrap().connection
    }

    #[test]
    fn approving_and_rejecting_are_different_signatures() {
        let dir = TempDir::new();
        let (mut guard, device, _, card) = with_card(&dir);
        let id = device.key.device_id();
        let approve = device.sign(&guard.decision_bytes(id, card, true).unwrap());
        let reject = device.sign(&guard.decision_bytes(id, card, false).unwrap());
        // Each presented as the other.
        assert_eq!(
            guard.decide_card(id, card, true, &reject, at(5)),
            Err(Denied::BadSignature)
        );
        assert_eq!(
            guard.decide_card(id, card, false, &approve, at(5)),
            Err(Denied::BadSignature)
        );
        assert_eq!(state(&guard, card), CardState::Pending);

        assert_eq!(
            guard.decide_card(id, card, false, &reject, at(5)),
            Ok(Decision::Rejected)
        );
        assert_eq!(state(&guard, card), CardState::Rejected);
        // A rejected card is not approved afterwards.
        assert_eq!(
            guard.decide_card(id, card, true, &approve, at(6)),
            Err(Denied::CardClosed)
        );
        assert_eq!(externals(&guard), 0);
    }

    #[test]
    fn a_signature_decides_only_the_card_and_content_it_was_made_for() {
        let dir = TempDir::new();
        let (mut guard, device, mail, card) = with_card(&dir);
        let id = device.key.device_id();
        let other = br#"{"bcc":[],"body":"Hello.","cc":[],"subject":"Hi","to":["b@example.com"]}"#;
        let send = submission(2, Some(mail), Operation::MailSend, other);
        let second = card_in(guard.submit_action(&send, at(4)).unwrap());

        // The approval of one card, presented for the other.
        let signature = device.sign(&guard.decision_bytes(id, card, true).unwrap());
        assert_eq!(
            guard.decide_card(id, second, true, &signature, at(5)),
            Err(Denied::BadSignature)
        );
        // Somebody who isn't on the roster, and a signature that isn't the
        // device's.
        let stranger = TestDevice::new(2);
        assert_eq!(
            guard.decision_bytes(stranger.key.device_id(), card, true),
            Err(Denied::UnknownDevice)
        );
        let forged = stranger.sign(&guard.decision_bytes(id, card, true).unwrap());
        assert_eq!(
            guard.decide_card(id, card, true, &forged, at(5)),
            Err(Denied::BadSignature)
        );
        assert_eq!(
            guard.decide_card(id, card, true, &signature[..63], at(5)),
            Err(Denied::BadSignature)
        );
        assert_eq!(
            guard.decide_card(id, CardId::from_bytes([9; 16]), true, &signature, at(5)),
            Err(Denied::UnknownCard)
        );

        // The stored content changed under the card: the approval is not
        // for what would now be sent.
        guard
            .db
            .conn
            .execute(
                "UPDATE actions SET params = ?1 WHERE id = ?2",
                rusqlite::params![
                    other.as_slice(),
                    guard
                        .card(card)
                        .unwrap()
                        .unwrap()
                        .action
                        .as_bytes()
                        .as_slice()
                ],
            )
            .unwrap();
        assert_eq!(
            guard.decide_card(id, card, true, &signature, at(5)),
            Err(Denied::Storage)
        );
        // And the manifest changed under the hash.
        let signature = device.sign(&guard.decision_bytes(id, second, true).unwrap());
        guard
            .db
            .conn
            .execute(
                "UPDATE cards SET manifest = ?1 WHERE id = ?2",
                rusqlite::params![b"{}".as_slice(), second.as_bytes().as_slice()],
            )
            .unwrap();
        assert_eq!(
            guard.decide_card(id, second, true, &signature, at(5)),
            Err(Denied::Storage)
        );
        assert_eq!(externals(&guard), 0);
        assert_eq!(state(&guard, card), CardState::Pending);
        assert_eq!(state(&guard, second), CardState::Pending);
    }

    #[test]
    fn a_revoked_device_decides_nothing() {
        let dir = TempDir::new();
        let (mut guard, device, _, card) = with_card(&dir);
        let id = device.key.device_id();
        let signature = device.sign(&guard.decision_bytes(id, card, true).unwrap());
        sign_and_act(&mut guard, &device, Action::RevokeDevice { target: id }, 5).unwrap();
        assert_eq!(
            guard.decide_card(id, card, true, &signature, at(6)),
            Err(Denied::RevokedDevice)
        );
        assert_eq!(state(&guard, card), CardState::Pending);
    }

    #[test]
    fn while_paused_a_card_can_be_rejected_and_not_approved() {
        let dir = TempDir::new();
        let (mut guard, device, mail, card) = with_card(&dir);
        let other = br#"{"bcc":[],"body":"Bye.","cc":[],"subject":"Hi","to":["a@example.com"]}"#;
        let send = submission(2, Some(mail), Operation::MailSend, other);
        let second = card_in(guard.submit_action(&send, at(4)).unwrap());
        let pause = guard.pause(at(5)).unwrap();
        assert_eq!(
            decide(&mut guard, &device, card, true, 5),
            Err(Denied::Paused)
        );
        assert_eq!(state(&guard, card), CardState::Pending);
        assert_eq!(
            decide(&mut guard, &device, second, false, 5),
            Ok(Decision::Rejected)
        );
        // The card is still there after the pause, and the same signature
        // would still do.
        sign_and_act(&mut guard, &device, Action::Resume { pause }, 6).unwrap();
        assert!(matches!(
            decide(&mut guard, &device, card, true, 7),
            Ok(Decision::Approved { .. })
        ));
    }

    #[test]
    fn an_approval_needs_the_connection_and_the_workspace_as_they_must_be() {
        let dir = TempDir::new();
        let (mut guard, device, mail, card) = with_card(&dir);
        let config = guard.connection(mail).unwrap().unwrap().commitment;
        let disable = Action::DisableConnection {
            connection: mail,
            config,
        };
        sign_and_act(&mut guard, &device, disable, 5).unwrap();
        assert_eq!(
            decide(&mut guard, &device, card, true, 5),
            Err(Denied::WrongConnectionState)
        );
        assert_eq!(
            (state(&guard, card), externals(&guard)),
            (CardState::Pending, 0)
        );
        let enable = Action::EnableConnection {
            connection: mail,
            config,
        };
        sign_and_act(&mut guard, &device, enable, 6).unwrap();

        // The workspace is deleted: its card is withdrawn, and nothing
        // approves it.
        guard.end_start(WS, ST, at(7)).unwrap();
        guard.delete_workspace(WS, at(7)).unwrap();
        assert_eq!(state(&guard, card), CardState::Withdrawn);
        assert_eq!(
            decide(&mut guard, &device, card, true, 8),
            Err(Denied::CardClosed)
        );
        assert_eq!(guard.card_manifest(card), Ok(None));
        assert_eq!(externals(&guard), 0);
    }

    #[test]
    fn deleting_a_workspace_voids_what_was_approved_and_deletes_the_manifest() {
        let dir = TempDir::new();
        let (mut guard, device, mail) = ready(&dir, true);
        let marker = "MARKER-c4rd00-THAT-MUST-NOT-REMAIN";
        let params = format!(
            "{{\"bcc\":[],\"body\":\"{marker}\",\"cc\":[],\"subject\":\"s\",\"to\":[\"a@example.com\"]}}"
        );
        let send = submission(1, Some(mail), Operation::MailSend, params.as_bytes());
        let card = card_in(guard.submit_action(&send, at(4)).unwrap());
        let manifest = guard.card_manifest(card).unwrap().unwrap();
        let Value::Object(members) = decode(&manifest, MANIFEST_DEPTH).unwrap() else {
            panic!("not an object");
        };
        let Some(Value::Str(salt)) = members.get(&Key::new("salt").unwrap()) else {
            panic!("no salt");
        };
        let Decision::Approved { external } = decide(&mut guard, &device, card, true, 5).unwrap()
        else {
            panic!("not approved");
        };

        let contains = |needle: &[u8]| {
            ["guard.db", "guard.db-wal"].iter().any(|name| {
                std::fs::read(dir.0.join(name))
                    .map(|bytes| bytes.windows(needle.len()).any(|w| w == needle))
                    .unwrap_or(false)
            })
        };
        assert!(contains(marker.as_bytes()));
        assert!(contains(salt.as_bytes()));

        guard.end_start(WS, ST, at(6)).unwrap();
        guard.delete_workspace(WS, at(6)).unwrap();
        assert_eq!(
            guard.external(external).unwrap().unwrap().state,
            ExternalState::Void
        );
        // The card was decided; that stays as it was.
        assert_eq!(state(&guard, card), CardState::Approved);
        assert_eq!(guard.card_manifest(card), Ok(None));
        assert!(!contains(marker.as_bytes()), "content still in the files");
        assert!(!contains(salt.as_bytes()), "salt still in the files");
        // Void is final.
        assert!(
            guard
                .db
                .conn
                .execute("UPDATE externals SET state = 0, closed_at = NULL", [])
                .is_err()
        );
    }
}
