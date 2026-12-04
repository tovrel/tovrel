//! External operations: carried out at most once.
//!
//! An approved action becomes an external operation. Whether it may start
//! is decided from the guard's records alone, never from what a connector
//! remembers.
//!
//! ```text
//! waiting ──┬─ started ──┬─ done
//!           │            ├─ failed (it did not happen)
//!           │            └─ unknown ── found to have happened ──> done
//!           └─ void (it never started)
//! ```
//!
//! 1. The connector takes the content. **Having the content is not
//!    permission.** It connects, signs in and does whatever has no effect
//!    outside.
//! 2. It asks to start. In one transaction the guard checks again that
//!    nothing is paused, that the workspace exists and is private, that the
//!    connection is enabled and that the stored content still has the
//!    action's fingerprint; then it writes "started". **Only after that is
//!    on disk does it answer that the operation may be carried out.**
//! 3. An operation that was started is never started again. The connector
//!    does not retry.
//! 4. The connector reports the outcome in fixed terms.
//!
//! **Nothing waits for a better moment.** When the checks at start fail,
//! the operation is void and the user is asked again; it does not run when
//! the pause is lifted or the connection is back. A restart of the guard
//! voids every operation that had not started, and turns every started
//! one without a result into "unknown". Unknown is not retried: it may
//! have happened. A later report can only turn it into "done".
//!
//! Not here yet: telling which service is asking (there is no interface),
//! the numbered events for the core, the `Message-ID` of a mail, what a
//! user is told about an unknown outcome, and grants, whose operations
//! would be checked here too.

use rusqlite::{OptionalExtension, TransactionBehavior};

use crate::action::{self, Operation, fingerprint_with};
use crate::attachment::{self, Listed};
use crate::connection::{self, Kind};
use crate::guard::{Denied, Entropy, Guard, Now};
use crate::ids::{ActionId, CardId, ConnectionId, ExternalId, GrantId, WorkspaceId};
use crate::log::{self, Entry};
use crate::workspace::{self, State};

/// The state of an external operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExternalState {
    /// Approved and waiting to start.
    Waiting,
    /// Allowed to start. What happened is not yet known.
    Started,
    /// It happened: the other side accepted it.
    Done,
    /// It did not happen.
    Failed,
    /// It may have happened. It is not tried again.
    Unknown,
    /// It never started and never will.
    Void,
}

impl ExternalState {
    fn code(self) -> i64 {
        match self {
            Self::Waiting => 0,
            Self::Started => 1,
            Self::Done => 2,
            Self::Failed => 3,
            Self::Unknown => 4,
            Self::Void => 5,
        }
    }

    fn from_code(code: i64) -> Option<Self> {
        match code {
            0 => Some(Self::Waiting),
            1 => Some(Self::Started),
            2 => Some(Self::Done),
            3 => Some(Self::Failed),
            4 => Some(Self::Unknown),
            5 => Some(Self::Void),
            _ => None,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Waiting => "waiting",
            Self::Started => "started",
            Self::Done => "done",
            Self::Failed => "failed",
            Self::Unknown => "unknown",
            Self::Void => "void",
        }
    }
}

/// What an external operation rests on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Basis {
    /// A person approved it on this card.
    Card(CardId),
    /// This grant allowed it.
    Grant(GrantId),
}

/// An external operation the guard keeps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct External {
    /// Its identifier.
    pub id: ExternalId,
    /// The action it carries out.
    pub action: ActionId,
    /// What it rests on.
    pub basis: Basis,
    /// Its state.
    pub state: ExternalState,
}

/// What is to be carried out: the stored content that was approved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExternalContent {
    /// The connection to use.
    pub connection: ConnectionId,
    /// The operation.
    pub operation: Operation,
    /// The parameters, exactly as they were approved.
    pub params: Vec<u8>,
    /// The attachments, in order. Their content is read separately.
    pub attachments: Vec<Listed>,
    /// Whether it is an automatic reply: the mail then carries
    /// `Auto-Submitted: auto-replied`, and nothing else is added.
    pub auto_reply: bool,
}

/// Proof that "started" is on disk for this operation. It can only be had
/// from [`Guard::start_external`], once.
#[derive(Debug, PartialEq, Eq)]
pub struct MayStart {
    external: ExternalId,
}

impl MayStart {
    /// The operation that may now be carried out.
    pub fn external(&self) -> ExternalId {
        self.external
    }
}

/// What a connector reports about an operation it was allowed to start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The other side accepted it.
    Done,
    /// It did not happen: refused outright, or never submitted.
    Failed,
    /// No clear answer came back.
    Unknown,
}

fn load(conn: &rusqlite::Connection, id: ExternalId) -> Result<Option<External>, Denied> {
    type Row = (Vec<u8>, Option<Vec<u8>>, Option<Vec<u8>>, i64);
    let row: Option<Row> = conn
        .query_row(
            "SELECT action, card, grant_id, state FROM externals WHERE id = ?1",
            [id.as_bytes().as_slice()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .optional()?;
    let Some((action, card, grant, state)) = row else {
        return Ok(None);
    };
    let basis = match (card, grant) {
        (Some(card), None) => Basis::Card(CardId::from_bytes(action::id16(card)?)),
        (None, Some(grant)) => Basis::Grant(GrantId::from_bytes(action::id16(grant)?)),
        (Some(_), Some(_)) | (None, None) => return Err(Denied::Storage),
    };
    Ok(Some(External {
        id,
        action: ActionId::from_bytes(action::id16(action)?),
        basis,
        state: ExternalState::from_code(state).ok_or(Denied::Storage)?,
    }))
}

/// The content of an action, with the workspace it belongs to, checked
/// against the action's fingerprint. `None` when it has been deleted or no
/// longer is what was approved.
fn content(
    conn: &rusqlite::Connection,
    action: ActionId,
) -> Result<(WorkspaceId, Option<ExternalContent>), Denied> {
    type Row = (
        Vec<u8>,
        Option<Vec<u8>>,
        String,
        Option<Vec<u8>>,
        Option<Vec<u8>>,
    );
    let (workspace, connection, operation, params, stored): Row = conn.query_row(
        "SELECT workspace, connection, operation, params, fingerprint FROM actions WHERE id = ?1",
        [action.as_bytes().as_slice()],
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
    let operation = Operation::from_name(&operation).ok_or(Denied::Storage)?;
    let (Some(connection), Some(params)) = (connection, params) else {
        return Ok((workspace, None));
    };
    let connection = ConnectionId::from_bytes(action::id16(connection)?);
    let Some(attachments) = attachment::listed(conn, action)? else {
        return Ok((workspace, None));
    };
    let print = fingerprint_with(Some(connection), operation, &params, &attachments)
        .ok_or(Denied::Unencodable)?;
    if stored.as_deref() != Some(print.as_slice()) {
        return Ok((workspace, None));
    }
    Ok((
        workspace,
        Some(ExternalContent {
            connection,
            operation,
            params,
            attachments,
            auto_reply: false,
        }),
    ))
}

/// Why an operation that is waiting may not start now, if anything.
fn obstacle(conn: &rusqlite::Connection, external: &External) -> Result<Option<Denied>, Denied> {
    let action = external.action;
    if workspace::paused(conn)? {
        return Ok(Some(Denied::Paused));
    }
    // One that rests on a grant starts only while the grant is in force.
    if let Basis::Grant(grant) = external.basis
        && !crate::grant::in_force(conn, grant)?
    {
        return Ok(Some(Denied::GrantRevoked));
    }
    let (workspace, content) = content(conn, action)?;
    match workspace::state_if_live(conn, workspace)? {
        Some(State::Private) => {}
        Some(State::Open | State::Switching) => return Ok(Some(Denied::WrongState)),
        None => return Ok(Some(Denied::DeletedWorkspace)),
    }
    let Some(content) = content else {
        return Ok(Some(Denied::Storage));
    };
    // The stored copies are hashed again: what starts is what was approved.
    if !attachment::intact(conn, action)? {
        return Ok(Some(Denied::Storage));
    }
    Ok(match connection::enabled_kind(conn, content.connection)? {
        Some(Kind::Mail) => None,
        Some(Kind::Model | Kind::Search) | None => Some(Denied::WrongConnectionState),
    })
}

/// Moves an operation to an end state and records it.
pub(crate) fn end(
    conn: &rusqlite::Connection,
    id: ExternalId,
    state: ExternalState,
    now: Now,
) -> Result<(), Denied> {
    let changed = conn.execute(
        "UPDATE externals SET state = ?1, closed_at = ?2 WHERE id = ?3",
        rusqlite::params![state.code(), now.unix_seconds, id.as_bytes().as_slice()],
    )?;
    if changed != 1 {
        return Err(Denied::Storage);
    }
    // It will not be sent, or not again: its attachments' content goes.
    let action: Vec<u8> = conn.query_row(
        "SELECT action FROM externals WHERE id = ?1",
        [id.as_bytes().as_slice()],
        |row| row.get(0),
    )?;
    attachment::drop_content(conn, ActionId::from_bytes(action::id16(action)?))?;
    log::append(
        conn,
        now.unix_seconds,
        &Entry::ExternalEnded {
            external: id,
            outcome: state.name(),
        },
    )?;
    Ok(())
}

impl<E: Entropy> Guard<E> {
    /// An external operation, or `None`.
    pub fn external(&self, id: ExternalId) -> Result<Option<External>, Denied> {
        load(&self.db.conn, id)
    }

    /// The content of an operation that is waiting to start, for the
    /// connector to prepare with. It permits nothing.
    pub fn external_content(&self, id: ExternalId) -> Result<ExternalContent, Denied> {
        let external = load(&self.db.conn, id)?.ok_or(Denied::UnknownExternal)?;
        match external.state {
            ExternalState::Waiting => {}
            ExternalState::Started
            | ExternalState::Done
            | ExternalState::Failed
            | ExternalState::Unknown
            | ExternalState::Void => return Err(Denied::WrongExternalState),
        }
        let mut found = content(&self.db.conn, external.action)?
            .1
            .ok_or(Denied::Storage)?;
        let auto_reply: i64 = self.db.conn.query_row(
            "SELECT auto_reply FROM externals WHERE id = ?1",
            [id.as_bytes().as_slice()],
            |row| row.get(0),
        )?;
        found.auto_reply = auto_reply == 1;
        Ok(found)
    }

    /// Decides whether an operation may be carried out now, and if so
    /// writes "started" before saying so.
    ///
    /// When it may not, it is made void and the reason is returned: it is
    /// not kept for later. An operation that is not waiting is refused
    /// without any change.
    pub fn start_external(&mut self, id: ExternalId, now: Now) -> Result<MayStart, Denied> {
        let tx = self
            .db
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let external = load(&tx, id)?.ok_or(Denied::UnknownExternal)?;
        match external.state {
            ExternalState::Waiting => {}
            ExternalState::Started
            | ExternalState::Done
            | ExternalState::Failed
            | ExternalState::Unknown
            | ExternalState::Void => return Err(Denied::WrongExternalState),
        }
        if let Some(reason) = obstacle(&tx, &external)? {
            end(&tx, id, ExternalState::Void, now)?;
            tx.commit()?;
            return Err(reason);
        }
        let changed = tx.execute(
            "UPDATE externals SET state = ?1, started_at = ?2 WHERE id = ?3",
            rusqlite::params![
                ExternalState::Started.code(),
                now.unix_seconds,
                id.as_bytes().as_slice()
            ],
        )?;
        if changed != 1 {
            return Err(Denied::Storage);
        }
        log::append(
            &tx,
            now.unix_seconds,
            &Entry::ExternalStarted { external: id },
        )?;
        tx.commit()?;
        // Committed with synchronous=FULL: "started" is on disk.
        Ok(MayStart { external: id })
    }

    /// The connector could not get ready: the operation is void. Saying so
    /// again changes nothing. An operation that was started can't be made
    /// void.
    pub fn void_external(&mut self, id: ExternalId, now: Now) -> Result<(), Denied> {
        let tx = self
            .db
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let external = load(&tx, id)?.ok_or(Denied::UnknownExternal)?;
        match external.state {
            ExternalState::Waiting => {}
            ExternalState::Void => return Ok(()),
            ExternalState::Started
            | ExternalState::Done
            | ExternalState::Failed
            | ExternalState::Unknown => return Err(Denied::WrongExternalState),
        }
        end(&tx, id, ExternalState::Void, now)?;
        tx.commit()?;
        Ok(())
    }

    /// Records what the connector reports about an operation it was
    /// allowed to start. The same report again changes nothing. After
    /// "unknown", only "done" is accepted.
    pub fn report_external(
        &mut self,
        id: ExternalId,
        outcome: Outcome,
        now: Now,
    ) -> Result<(), Denied> {
        let target = match outcome {
            Outcome::Done => ExternalState::Done,
            Outcome::Failed => ExternalState::Failed,
            Outcome::Unknown => ExternalState::Unknown,
        };
        let tx = self
            .db
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let external = load(&tx, id)?.ok_or(Denied::UnknownExternal)?;
        if external.state == target {
            return Ok(());
        }
        let accepted = match (external.state, outcome) {
            (ExternalState::Started, Outcome::Done | Outcome::Failed | Outcome::Unknown) => true,
            (ExternalState::Unknown, Outcome::Done) => true,
            (ExternalState::Unknown, Outcome::Failed | Outcome::Unknown) => false,
            (
                ExternalState::Waiting
                | ExternalState::Done
                | ExternalState::Failed
                | ExternalState::Void,
                Outcome::Done | Outcome::Failed | Outcome::Unknown,
            ) => false,
        };
        if !accepted {
            return Err(Denied::WrongExternalState);
        }
        end(&tx, id, target, now)?;
        tx.commit()?;
        Ok(())
    }

    /// At start: what had not started is void, and what had started
    /// without a result is unknown.
    pub(crate) fn settle_externals(&mut self, now: Now) -> Result<(), Denied> {
        let tx = self
            .db
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let open: Vec<(Vec<u8>, i64)> = {
            let mut statement = tx.prepare(
                "SELECT id, state FROM externals WHERE state IN (?1, ?2) ORDER BY created_at, id",
            )?;
            let rows = statement.query_map(
                [ExternalState::Waiting.code(), ExternalState::Started.code()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?;
            rows.collect::<rusqlite::Result<_>>()?
        };
        for (id, state) in open {
            let id = ExternalId::from_bytes(action::id16(id)?);
            let becomes = if state == ExternalState::Waiting.code() {
                ExternalState::Void
            } else {
                ExternalState::Unknown
            };
            end(&tx, id, becomes, now)?;
        }
        tx.commit()?;
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
mod tests {
    use super::*;
    use crate::action::tests::{SEND, ST, WS, card_in, submission};
    use crate::card::Decision;
    use crate::card::tests::{decide, with_card};
    use crate::connection::tests::sign_and_act;
    use crate::db::tests::TempDir;
    use crate::guard::tests::{Counter, at, reopen};
    use crate::key::tests::TestDevice;
    use crate::message::Action;

    /// A guard with one approved mail, waiting to start.
    fn approved(dir: &TempDir) -> (Guard<Counter>, TestDevice, ConnectionId, ExternalId) {
        let (mut guard, device, mail, card) = with_card(dir);
        let Decision::Approved { external } = decide(&mut guard, &device, card, true, 5).unwrap()
        else {
            panic!("not approved");
        };
        (guard, device, mail, external)
    }

    fn state(guard: &Guard<Counter>, id: ExternalId) -> ExternalState {
        guard.external(id).unwrap().unwrap().state
    }

    fn kinds(guard: &Guard<Counter>) -> Vec<String> {
        guard
            .log_after(0)
            .unwrap()
            .iter()
            .map(|record| String::from_utf8(record.clone()).unwrap())
            .filter(|text| text.contains("\"kind\":\"external-"))
            .map(|text| {
                text.find("\"outcome\":\"")
                    .map(|at| {
                        let rest = &text[at + 11..];
                        rest[..rest.find('"').unwrap()].to_owned()
                    })
                    .unwrap_or_else(|| "started".to_owned())
            })
            .collect()
    }

    #[test]
    fn an_approved_operation_is_started_once_and_carries_what_was_approved() {
        let dir = TempDir::new();
        let (mut guard, _, mail, external) = approved(&dir);
        let content = guard.external_content(external).unwrap();
        assert_eq!(
            content,
            ExternalContent {
                connection: mail,
                operation: Operation::MailSend,
                params: SEND.to_vec(),
                attachments: Vec::new(),
                auto_reply: false,
            }
        );
        // Taking the content changed nothing.
        assert_eq!(state(&guard, external), ExternalState::Waiting);

        let permit = guard.start_external(external, at(6)).unwrap();
        assert_eq!(permit.external(), external);
        assert_eq!(state(&guard, external), ExternalState::Started);
        // Never a second time, however often it is asked.
        for _ in 0..3 {
            assert_eq!(
                guard.start_external(external, at(6)),
                Err(Denied::WrongExternalState)
            );
        }
        assert_eq!(
            guard.external_content(external),
            Err(Denied::WrongExternalState)
        );
        assert_eq!(
            guard.void_external(external, at(6)),
            Err(Denied::WrongExternalState)
        );

        guard
            .report_external(external, Outcome::Done, at(7))
            .unwrap();
        guard
            .report_external(external, Outcome::Done, at(7))
            .unwrap();
        assert_eq!(state(&guard, external), ExternalState::Done);
        // Done is final.
        for outcome in [Outcome::Failed, Outcome::Unknown] {
            assert_eq!(
                guard.report_external(external, outcome, at(8)),
                Err(Denied::WrongExternalState)
            );
        }
        assert_eq!(
            guard.start_external(external, at(8)),
            Err(Denied::WrongExternalState)
        );
        assert_eq!(kinds(&guard), ["started", "done"]);
    }

    #[test]
    fn what_may_not_start_now_is_void_and_does_not_run_later() {
        // Paused at the moment of starting.
        let dir = TempDir::new();
        let (mut guard, device, _, external) = approved(&dir);
        let pause = guard.pause(at(6)).unwrap();
        assert_eq!(guard.start_external(external, at(6)), Err(Denied::Paused));
        assert_eq!(state(&guard, external), ExternalState::Void);
        sign_and_act(&mut guard, &device, Action::Resume { pause }, 7).unwrap();
        assert_eq!(
            guard.start_external(external, at(8)),
            Err(Denied::WrongExternalState)
        );
        assert_eq!(kinds(&guard), ["void"]);

        // The connection was turned off after the approval.
        let dir = TempDir::new();
        let (mut guard, device, mail, external) = approved(&dir);
        let config = guard.connection(mail).unwrap().unwrap().commitment;
        let disable = Action::DisableConnection {
            connection: mail,
            config,
        };
        sign_and_act(&mut guard, &device, disable, 6).unwrap();
        assert_eq!(
            guard.start_external(external, at(6)),
            Err(Denied::WrongConnectionState)
        );
        let enable = Action::EnableConnection {
            connection: mail,
            config,
        };
        sign_and_act(&mut guard, &device, enable, 7).unwrap();
        assert_eq!(
            guard.start_external(external, at(8)),
            Err(Denied::WrongExternalState)
        );
        assert_eq!(state(&guard, external), ExternalState::Void);

        // The stored content is no longer what was approved.
        let dir = TempDir::new();
        let (mut guard, _, _, external) = approved(&dir);
        guard
            .db
            .conn
            .execute(
                "UPDATE actions SET params = ?1",
                [
                    br#"{"bcc":[],"body":"Other.","cc":[],"subject":"Hi","to":["x@example.com"]}"#
                        .as_slice(),
                ],
            )
            .unwrap();
        assert_eq!(guard.external_content(external), Err(Denied::Storage));
        assert_eq!(guard.start_external(external, at(6)), Err(Denied::Storage));
        assert_eq!(state(&guard, external), ExternalState::Void);
    }

    #[test]
    fn a_restart_voids_what_had_not_started_and_cannot_know_the_rest() {
        let dir = TempDir::new();
        let (mut guard, device, mail, waiting) = approved(&dir);
        // A second approved mail, which is started before the restart.
        let other = br#"{"bcc":[],"body":"Bye.","cc":[],"subject":"Hi","to":["a@example.com"]}"#;
        let send = submission(2, Some(mail), Operation::MailSend, other);
        let card = card_in(guard.submit_action(&send, at(5)).unwrap());
        let Decision::Approved { external: started } =
            decide(&mut guard, &device, card, true, 5).unwrap()
        else {
            panic!("not approved");
        };
        guard.start_external(started, at(6)).unwrap();
        drop(guard);

        let mut guard = reopen(&dir);
        assert_eq!(state(&guard, waiting), ExternalState::Void);
        assert_eq!(state(&guard, started), ExternalState::Unknown);
        // Neither runs now.
        for external in [waiting, started] {
            assert_eq!(
                guard.start_external(external, at(7)),
                Err(Denied::WrongExternalState)
            );
        }
        // A connector that is still running may report that it happened;
        // nothing may claim afterwards that it did not.
        assert_eq!(
            guard.report_external(started, Outcome::Failed, at(7)),
            Err(Denied::WrongExternalState)
        );
        guard
            .report_external(started, Outcome::Done, at(8))
            .unwrap();
        assert_eq!(state(&guard, started), ExternalState::Done);
        assert_eq!(
            guard.report_external(waiting, Outcome::Done, at(8)),
            Err(Denied::WrongExternalState)
        );
        assert_eq!(kinds(&guard), ["started", "void", "unknown", "done"]);

        // Another restart changes nothing more.
        drop(guard);
        let guard = reopen(&dir);
        assert_eq!(state(&guard, waiting), ExternalState::Void);
        assert_eq!(state(&guard, started), ExternalState::Done);
        assert_eq!(kinds(&guard).len(), 4);
    }

    #[test]
    fn an_outcome_is_reported_once_and_unknown_is_not_tried_again() {
        let dir = TempDir::new();
        let (mut guard, _, _, external) = approved(&dir);
        // Nothing to report before it started.
        assert_eq!(
            guard.report_external(external, Outcome::Done, at(6)),
            Err(Denied::WrongExternalState)
        );
        guard.start_external(external, at(6)).unwrap();
        guard
            .report_external(external, Outcome::Unknown, at(7))
            .unwrap();
        assert_eq!(state(&guard, external), ExternalState::Unknown);
        assert_eq!(
            guard.start_external(external, at(8)),
            Err(Denied::WrongExternalState)
        );
        assert_eq!(
            guard.report_external(external, Outcome::Failed, at(8)),
            Err(Denied::WrongExternalState)
        );
        guard
            .report_external(external, Outcome::Done, at(9))
            .unwrap();
        assert_eq!(kinds(&guard), ["started", "unknown", "done"]);

        let dir = TempDir::new();
        let (mut guard, _, _, external) = approved(&dir);
        guard.start_external(external, at(6)).unwrap();
        guard
            .report_external(external, Outcome::Failed, at(7))
            .unwrap();
        assert_eq!(
            guard.report_external(external, Outcome::Done, at(8)),
            Err(Denied::WrongExternalState)
        );
        assert_eq!(state(&guard, external), ExternalState::Failed);
    }

    #[test]
    fn a_connector_that_cannot_get_ready_makes_the_operation_void() {
        let dir = TempDir::new();
        let (mut guard, _, _, external) = approved(&dir);
        guard.void_external(external, at(6)).unwrap();
        guard.void_external(external, at(6)).unwrap();
        assert_eq!(state(&guard, external), ExternalState::Void);
        assert_eq!(
            guard.start_external(external, at(7)),
            Err(Denied::WrongExternalState)
        );
        assert_eq!(kinds(&guard), ["void"]);

        let nowhere = ExternalId::from_bytes([9; 16]);
        assert_eq!(guard.external(nowhere), Ok(None));
        assert_eq!(
            guard.start_external(nowhere, at(7)),
            Err(Denied::UnknownExternal)
        );
        assert_eq!(
            guard.external_content(nowhere),
            Err(Denied::UnknownExternal)
        );
        assert_eq!(
            guard.report_external(nowhere, Outcome::Done, at(7)),
            Err(Denied::UnknownExternal)
        );
    }

    #[test]
    fn the_database_itself_refuses_a_second_start() {
        let dir = TempDir::new();
        let (mut guard, _, _, external) = approved(&dir);
        guard.start_external(external, at(6)).unwrap();
        let set = |guard: &Guard<Counter>, state: i64| {
            guard.db.conn.execute(
                "UPDATE externals SET state = ?1, started_at = NULL, closed_at = NULL",
                [state],
            )
        };
        // Back to waiting, so that it could start again.
        assert!(set(&guard, 0).is_err());
        guard
            .report_external(external, Outcome::Unknown, at(7))
            .unwrap();
        for state in [0, 1] {
            assert!(set(&guard, state).is_err());
        }
        assert!(
            guard
                .db
                .conn
                .execute("UPDATE externals SET state = 1", [])
                .is_err()
        );
        assert_eq!(state(&guard, external), ExternalState::Unknown);
    }

    #[test]
    fn a_started_operation_can_still_be_reported_after_its_workspace_is_deleted() {
        let dir = TempDir::new();
        let (mut guard, _, _, external) = approved(&dir);
        guard.start_external(external, at(6)).unwrap();
        guard.end_start(WS, ST, at(7)).unwrap();
        guard.delete_workspace(WS, at(7)).unwrap();
        // It was started: deleting the task doesn't make it not have been.
        assert_eq!(state(&guard, external), ExternalState::Started);
        guard
            .report_external(external, Outcome::Done, at(8))
            .unwrap();
        assert_eq!(state(&guard, external), ExternalState::Done);
    }
}
