//! Actions and verdicts.
//!
//! An action is one thing an agent asks to have done with an account or by
//! the host: read a mail, send one, let text leave a private task. The guard
//! answers with a verdict.
//!
//! **The table of operations is compiled in.** Neither the agent nor a
//! configuration file can add an operation or change its category.
//!
//! The order of the checks:
//!
//! 1. The request: the workspace exists and runs under this start; the
//!    parameters are in the accepted form; the connection fits the
//!    operation and is enabled; the call's number isn't already taken by
//!    other content.
//! 2. Nothing is paused. A call that was answered before gets no answer
//!    while paused either.
//! 3. The workspace's state. Account data is for private workspaces only:
//!    an open one is told to become private first, which is not a
//!    permission, and one that is switching gets nothing.
//! 4. A read gets a receipt: single-use, short-lived, kept in memory, bound
//!    to the workspace, its start, the connection, the operation and the
//!    fingerprint. There is no count of reads.
//! 5. Anything else needs a person. Only a tool call of the model can make
//!    a card; a program in the workspace is refused. If the workspace
//!    already has a pending card for the same content, that card is the
//!    answer.
//!
//! The fingerprint is computed from the stored bytes and is not salted, so
//! it and the parameters are deleted with the workspace.
//!
//! Not here yet, each of which changes what a verdict can be:
//!
//! - what the parameters of reading and organizing mail must contain.
//!   Sending a mail, saving a draft, a release and a scheduled task are
//!   checked by `tovrel-ops`, the code a connector uses too; for the others
//!   any flat object is accepted so far;
//! - what a card shows and how it is decided. A card can be created and
//!   withdrawn, and nothing can approve one;
//! - grants, so nothing is allowed without asking except a read;
//! - stopping a task;
//! - recording refusals in the activity log, which first needs an account
//!   of how much of the log each task may fill.

use core::fmt;
use std::time::Duration;

use rusqlite::{OptionalExtension, TransactionBehavior};
use sha2::{Digest, Sha256};
use tovrel_brand::PRODUCT_ID;
use tovrel_manifest::{Value, encode};

use crate::attachment::{self, Listed};
use crate::connection::{self, Kind};
use crate::grant;
use crate::guard::{Denied, Entropy, Guard, Now};
use crate::ids::{
    ActionId, AttachmentId, CallId, CardId, CheckId, ConnectionId, ExternalId, MailId, Nonce,
    ReceiptId, StartId, WorkspaceId,
};
use crate::log::{self, Entry};
use crate::workspace::{self, State};

/// Everything a connector or the host can be asked to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Operation {
    /// List the folders of a mailbox.
    MailFolders,
    /// Search a mailbox by fixed conditions.
    MailSearch,
    /// Read one mail.
    MailRead,
    /// Hand an attachment or an HTML body to the workspace.
    MailAttachment,
    /// Mark as read or unread.
    MailMark,
    /// Move to the archive folder.
    MailArchive,
    /// Move to a folder the user already has.
    MailMove,
    /// Move to the trash.
    MailTrash,
    /// One of the above for a batch of mails.
    MailOrganize,
    /// Send a mail.
    MailSend,
    /// Put a draft into the mailbox.
    MailSaveDraft,
    /// Let text or a package list leave a private workspace.
    FlowRelease,
    /// Create a repeating scheduled task.
    TimerCreate,
    /// Change a repeating scheduled task.
    TimerChange,
}

/// What kind of thing an operation is. The guard derives it from the
/// operation; nobody supplies it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Category {
    /// Reads account data.
    Read,
    /// Changes an account in a way that can be undone.
    Organize,
    /// Sends something out.
    Send,
    /// Can't be undone. Asked about every time. No operation is in this
    /// category yet.
    Irreversible,
    /// Lets content leave a private workspace. Not an account operation.
    Release,
    /// Sets up a repeating task. Not an account operation.
    Schedule,
}

/// Which service carries an operation out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Executor {
    /// The mail connector, for a mail connection.
    Mail,
    /// The host itself. No connection is involved.
    Host,
}

impl Operation {
    /// Every operation.
    pub const ALL: [Self; 14] = [
        Self::MailFolders,
        Self::MailSearch,
        Self::MailRead,
        Self::MailAttachment,
        Self::MailMark,
        Self::MailArchive,
        Self::MailMove,
        Self::MailTrash,
        Self::MailOrganize,
        Self::MailSend,
        Self::MailSaveDraft,
        Self::FlowRelease,
        Self::TimerCreate,
        Self::TimerChange,
    ];

    /// The fixed name.
    pub fn name(self) -> &'static str {
        match self {
            Self::MailFolders => "mail.folders",
            Self::MailSearch => "mail.search",
            Self::MailRead => "mail.read",
            Self::MailAttachment => "mail.attachment",
            Self::MailMark => "mail.mark",
            Self::MailArchive => "mail.archive",
            Self::MailMove => "mail.move",
            Self::MailTrash => "mail.trash",
            Self::MailOrganize => "mail.organize",
            Self::MailSend => "mail.send",
            Self::MailSaveDraft => "mail.save_draft",
            Self::FlowRelease => "flow.release",
            Self::TimerCreate => "timer.create",
            Self::TimerChange => "timer.change",
        }
    }

    /// The operation with this name, if there is one.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|operation| operation.name() == name)
    }

    /// The category.
    pub fn category(self) -> Category {
        match self {
            Self::MailFolders | Self::MailSearch | Self::MailRead | Self::MailAttachment => {
                Category::Read
            }
            Self::MailMark
            | Self::MailArchive
            | Self::MailMove
            | Self::MailTrash
            | Self::MailOrganize => Category::Organize,
            Self::MailSend | Self::MailSaveDraft => Category::Send,
            Self::FlowRelease => Category::Release,
            Self::TimerCreate | Self::TimerChange => Category::Schedule,
        }
    }

    /// Who carries it out.
    pub fn executor(self) -> Executor {
        match self {
            Self::MailFolders
            | Self::MailSearch
            | Self::MailRead
            | Self::MailAttachment
            | Self::MailMark
            | Self::MailArchive
            | Self::MailMove
            | Self::MailTrash
            | Self::MailOrganize
            | Self::MailSend
            | Self::MailSaveDraft => Executor::Mail,
            Self::FlowRelease | Self::TimerCreate | Self::TimerChange => Executor::Host,
        }
    }
}

/// The fingerprint of an action: SHA-256 over a fixed label, the
/// connection, the operation's name, the parameters and the list of
/// attachments, each preceded by its length as eight bytes. The lengths
/// keep one part from running into the next.
///
/// It is not salted. It must not be kept after the parameters are deleted.
pub fn fingerprint(
    connection: Option<ConnectionId>,
    operation: Operation,
    params: &[u8],
) -> [u8; 32] {
    hash_parts(
        connection,
        operation,
        params,
        &encode(&Value::Array(Vec::new())),
    )
}

/// The fingerprint of an action with attachments. Each is listed with its
/// name, size and SHA-256, in the order they were given, so renaming a
/// file or changing the order makes another action. `None` only if a size
/// can't be written in the encoding.
pub fn fingerprint_with(
    connection: Option<ConnectionId>,
    operation: Operation,
    params: &[u8],
    attachments: &[Listed],
) -> Option<[u8; 32]> {
    Some(hash_parts(
        connection,
        operation,
        params,
        &encode(&attachment::list_value(attachments)?),
    ))
}

fn hash_parts(
    connection: Option<ConnectionId>,
    operation: Operation,
    params: &[u8],
    attachments: &[u8],
) -> [u8; 32] {
    let label = format!("{PRODUCT_ID}/action/v1");
    let connection = connection.map(|id| *id.as_bytes());
    let parts: [&[u8]; 5] = [
        label.as_bytes(),
        connection.as_ref().map_or(&[], |bytes| bytes.as_slice()),
        operation.name().as_bytes(),
        params,
        attachments,
    ];
    let mut hash = Sha256::new();
    for part in parts {
        hash.update(u64::try_from(part.len()).unwrap_or(u64::MAX).to_be_bytes());
        hash.update(part);
    }
    hash.finalize().into()
}

/// Whether parameters are in the form the operation takes. The same code
/// reads them again where the operation is carried out.
fn params_accepted(operation: Operation, params: &[u8]) -> bool {
    match operation {
        Operation::MailSend | Operation::MailSaveDraft => {
            tovrel_ops::mail::Send::parse(params).is_ok()
        }
        Operation::FlowRelease => tovrel_ops::flow::Release::parse(params).is_ok(),
        Operation::TimerCreate => tovrel_ops::timer::Schedule::parse(params, false).is_ok(),
        Operation::TimerChange => tovrel_ops::timer::Schedule::parse(params, true).is_ok(),
        // No structure of their own yet: any flat object.
        Operation::MailFolders
        | Operation::MailSearch
        | Operation::MailRead
        | Operation::MailAttachment
        | Operation::MailMark
        | Operation::MailArchive
        | Operation::MailMove
        | Operation::MailTrash
        | Operation::MailOrganize => connection::flat_object(params).is_some(),
    }
}

/// Whether an operation can have attachments.
fn carries_attachments(operation: Operation) -> bool {
    match operation {
        Operation::MailSend => true,
        // A draft takes none in this version.
        Operation::MailSaveDraft
        | Operation::MailFolders
        | Operation::MailSearch
        | Operation::MailRead
        | Operation::MailAttachment
        | Operation::MailMark
        | Operation::MailArchive
        | Operation::MailMove
        | Operation::MailTrash
        | Operation::MailOrganize
        | Operation::FlowRelease
        | Operation::TimerCreate
        | Operation::TimerChange => false,
    }
}

/// Who asked. The service that passes the request on fills this in from
/// what it saved itself; nothing in the request decides it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// A tool call in a reply of the model.
    Model,
    /// A program running in the workspace.
    Script,
}

impl Source {
    fn code(self) -> i64 {
        match self {
            Self::Model => 0,
            Self::Script => 1,
        }
    }
}

/// An action as it is submitted.
#[derive(Clone, Copy, Debug)]
pub struct Submission<'a> {
    /// The workspace, as the host knows it from the socket.
    pub workspace: WorkspaceId,
    /// The start it runs under.
    pub start: StartId,
    /// The host's number for the tool call.
    pub call: CallId,
    /// The connection, for an operation a connector carries out.
    pub connection: Option<ConnectionId>,
    /// The operation.
    pub operation: Operation,
    /// The parameters, in canonical bytes.
    pub params: &'a [u8],
    /// Who asked.
    pub source: Source,
    /// The attachments, uploaded before, in the order they are to be
    /// listed. Only sending a mail carries any.
    pub attachments: &'a [AttachmentId],
}

/// Why an action was refused. Fixed codes: they tell the agent what to do
/// next and say nothing about anything it didn't send.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    /// The parameters are not in the accepted form.
    BadParameters,
    /// The operation needs a connection of another kind, or none, or one
    /// was needed and not named.
    WrongConnection,
    /// The connection doesn't exist or isn't enabled.
    ConnectionUnavailable,
    /// The call's number was used for other content.
    CallConflict,
    /// Everything is paused.
    Paused,
    /// The workspace is moving to private and can use nothing until it has.
    Switching,
    /// Only a private workspace can ask for this.
    OnlyFromPrivate,
    /// This would need a person's approval, and a program in the workspace
    /// can't ask for one.
    ScriptMayNot,
    /// An attachment is not a finished upload of this workspace, is named
    /// twice, is already in another action, or the operation carries none.
    BadAttachment,
}

/// The state of a card.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CardState {
    /// Waiting for the user.
    Pending,
    /// Approved.
    Approved,
    /// Rejected.
    Rejected,
    /// Withdrawn: it can no longer be approved.
    Withdrawn,
}

impl CardState {
    pub(crate) fn code(self) -> i64 {
        match self {
            Self::Pending => 0,
            Self::Approved => 1,
            Self::Rejected => 2,
            Self::Withdrawn => 3,
        }
    }

    pub(crate) fn from_code(code: i64) -> Option<Self> {
        match code {
            0 => Some(Self::Pending),
            1 => Some(Self::Approved),
            2 => Some(Self::Rejected),
            3 => Some(Self::Withdrawn),
            _ => None,
        }
    }
}

/// A receipt for one read. It passes between host services only and never
/// enters a workspace.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Receipt {
    id: ReceiptId,
}

impl Receipt {
    /// The number to present when the read is made.
    pub fn id(&self) -> ReceiptId {
        self.id
    }
}

impl fmt::Debug for Receipt {
    // Whoever holds the number can make the read: keep it out of logs.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Receipt(..)")
    }
}

/// What the guard keeps about a receipt until it is used or expires.
pub(crate) struct IssuedReceipt {
    pub(crate) workspace: WorkspaceId,
    start: StartId,
    connection: Option<ConnectionId>,
    operation: Operation,
    fingerprint: [u8; 32],
    expires: Duration,
}

/// The guard's answer to an action.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// A read may be made, once, with this receipt.
    Read(Receipt),
    /// The workspace has to become private first. This permits nothing:
    /// the action is submitted again after the switch.
    NeedsPrivate,
    /// Refused.
    Denied(Reason),
    /// A grant allows it: this external operation was created and waits to
    /// start. Nobody was asked.
    Allowed {
        /// The external operation.
        external: ExternalId,
    },
    /// A grant would allow it, but outside content the workspace depends on
    /// is still being checked. Nothing was stored: submit it again once the
    /// checks are done. If a check can't run, its failure is reported and
    /// the answer becomes a card.
    WaitForCheck,
    /// A person has to decide. The card may be one that existed already,
    /// and may have been decided since.
    Ask {
        /// The card.
        card: CardId,
        /// Its state now.
        state: CardState,
    },
}

/// Proof that a receipt was good for exactly this read when it was
/// presented, and is now used up.
#[derive(Debug, PartialEq, Eq)]
pub struct ReadPermit {
    workspace: WorkspaceId,
    connection: ConnectionId,
    check: CheckId,
}

impl ReadPermit {
    /// The workspace the result goes to.
    pub fn workspace(&self) -> WorkspaceId {
        self.workspace
    }

    /// The connection to read from.
    pub fn connection(&self) -> ConnectionId {
        self.connection
    }

    /// The check under which what is read was registered. It is on disk,
    /// and the workspace's grants are off, before the read is made.
    pub fn check(&self) -> CheckId {
        self.check
    }
}

/// An action the guard keeps.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActionRecord {
    /// Its identifier.
    pub id: ActionId,
    /// The workspace that asked.
    pub workspace: WorkspaceId,
    /// The connection, if the operation has one.
    pub connection: Option<ConnectionId>,
    /// The operation.
    pub operation: Operation,
    /// The parameters, exactly as submitted. `None` once the workspace is
    /// deleted.
    pub params: Option<Vec<u8>>,
    /// The fingerprint. `None` once the workspace is deleted.
    pub fingerprint: Option<[u8; 32]>,
}

/// A card the guard keeps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Card {
    /// Its identifier.
    pub id: CardId,
    /// The action it asks about.
    pub action: ActionId,
    /// Its state.
    pub state: CardState,
}

pub(crate) fn id16(bytes: Vec<u8>) -> Result<[u8; 16], Denied> {
    <[u8; 16]>::try_from(bytes).map_err(|_| Denied::Storage)
}

/// The card of an action, with its state.
fn card_of(
    conn: &rusqlite::Connection,
    column: &'static str,
    key: &[u8],
) -> Result<Option<Card>, Denied> {
    // `column` is one of two fixed names, never anything from outside.
    let sql = match column {
        "id" => "SELECT id, action, state FROM cards WHERE id = ?1",
        _ => "SELECT id, action, state FROM cards WHERE action = ?1",
    };
    let row: Option<(Vec<u8>, Vec<u8>, i64)> = conn
        .query_row(sql, [key], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        })
        .optional()?;
    let Some((id, action, state)) = row else {
        return Ok(None);
    };
    Ok(Some(Card {
        id: CardId::from_bytes(id16(id)?),
        action: ActionId::from_bytes(id16(action)?),
        state: CardState::from_code(state).ok_or(Denied::Storage)?,
    }))
}

/// Withdraws a deleted workspace's pending cards and deletes what its
/// actions held. The caller empties the database's log file afterwards.
pub(crate) fn clear_workspace(
    conn: &rusqlite::Connection,
    workspace: WorkspaceId,
    now: Now,
) -> Result<(), Denied> {
    let pending: Vec<Vec<u8>> = {
        let mut statement = conn.prepare(
            "SELECT cards.id FROM cards JOIN actions ON actions.id = cards.action \
             WHERE actions.workspace = ?1 AND cards.state = ?2 ORDER BY cards.created_at, cards.id",
        )?;
        let rows = statement.query_map(
            rusqlite::params![workspace.as_bytes().as_slice(), CardState::Pending.code()],
            |row| row.get(0),
        )?;
        rows.collect::<rusqlite::Result<_>>()?
    };
    for card in pending {
        conn.execute(
            "UPDATE cards SET state = ?1, closed_at = ?2 WHERE id = ?3",
            rusqlite::params![CardState::Withdrawn.code(), now.unix_seconds, card],
        )?;
        attachment::drop_content_of_card(conn, &card)?;
        let card = CardId::from_bytes(id16(card)?);
        log::append(conn, now.unix_seconds, &Entry::CardWithdrawn { card })?;
    }
    // An approved release that was not used can't be used any more.
    conn.execute(
        "UPDATE releases SET void_at = ?1 WHERE used_by IS NULL AND void_at IS NULL \
         AND action IN (SELECT id FROM actions WHERE workspace = ?2)",
        rusqlite::params![now.unix_seconds, workspace.as_bytes().as_slice()],
    )?;
    // Approved but not started: it will not start.
    conn.execute(
        "UPDATE externals SET state = 5, closed_at = ?1 WHERE state = 0 \
         AND action IN (SELECT id FROM actions WHERE workspace = ?2)",
        rusqlite::params![now.unix_seconds, workspace.as_bytes().as_slice()],
    )?;
    conn.execute(
        "UPDATE cards SET manifest = NULL \
         WHERE action IN (SELECT id FROM actions WHERE workspace = ?1)",
        [workspace.as_bytes().as_slice()],
    )?;
    attachment::clear_workspace(conn, workspace)?;
    grant::clear_workspace(conn, workspace)?;
    crate::check::clear_workspace(conn, workspace, now)?;
    conn.execute(
        "UPDATE actions SET params = NULL, fingerprint = NULL WHERE workspace = ?1",
        [workspace.as_bytes().as_slice()],
    )?;
    Ok(())
}

impl<E: Entropy> Guard<E> {
    /// Decides on an action. See the module text for the order of the
    /// checks. `Err` means the request itself can't be placed (no such
    /// workspace, not its current start) or the guard could not decide;
    /// either way nothing is permitted.
    pub fn submit_action(
        &mut self,
        submission: &Submission<'_>,
        now: Now,
    ) -> Result<Verdict, Denied> {
        let Submission {
            workspace,
            start,
            call,
            connection,
            operation,
            params,
            source,
            attachments,
        } = *submission;
        let tx = self
            .db
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;

        // 1. The request.
        let state = workspace::current(&tx, workspace, start)?.state;
        if !params_accepted(operation, params) {
            return Ok(Verdict::Denied(Reason::BadParameters));
        }
        match (operation.executor(), connection) {
            (Executor::Host, None) => {}
            (Executor::Mail, Some(id)) => match connection::enabled_kind(&tx, id)? {
                Some(Kind::Mail) => {}
                Some(Kind::Model | Kind::Search) => {
                    return Ok(Verdict::Denied(Reason::WrongConnection));
                }
                None => return Ok(Verdict::Denied(Reason::ConnectionUnavailable)),
            },
            (Executor::Mail, None) | (Executor::Host, Some(_)) => {
                return Ok(Verdict::Denied(Reason::WrongConnection));
            }
        }
        let resolved = if attachments.is_empty() {
            Vec::new()
        } else {
            if !carries_attachments(operation) {
                return Ok(Verdict::Denied(Reason::BadAttachment));
            }
            match attachment::resolve(&tx, workspace, attachments)? {
                Some(resolved) => resolved,
                None => return Ok(Verdict::Denied(Reason::BadAttachment)),
            }
        };
        let already_attached = resolved.iter().any(|one| one.attached);
        let listed: Vec<Listed> = resolved.into_iter().map(|one| one.listed).collect();
        let print =
            fingerprint_with(connection, operation, params, &listed).ok_or(Denied::Unencodable)?;
        let earlier: Option<(Vec<u8>, Option<Vec<u8>>)> = tx
            .query_row(
                "SELECT id, fingerprint FROM actions WHERE workspace = ?1 AND call = ?2",
                [workspace.as_bytes().as_slice(), call.as_bytes().as_slice()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        if let Some((_, stored)) = &earlier {
            // The fingerprint covers connection, operation and parameters.
            if stored.as_deref() != Some(print.as_slice()) {
                return Ok(Verdict::Denied(Reason::CallConflict));
            }
        }

        // 2. Paused: not even an earlier answer is given again.
        if workspace::paused(&tx)? {
            return Ok(Verdict::Denied(Reason::Paused));
        }
        if let Some((action, _)) = earlier {
            if let Some(card) = card_of(&tx, "action", &action)? {
                return Ok(Verdict::Ask {
                    card: card.id,
                    state: card.state,
                });
            }
            // No card: a grant allowed it.
            let external: Vec<u8> = tx.query_row(
                "SELECT id FROM externals WHERE action = ?1",
                [&action],
                |row| row.get(0),
            )?;
            return Ok(Verdict::Allowed {
                external: ExternalId::from_bytes(id16(external)?),
            });
        }

        // 3. The workspace's state.
        let category = operation.category();
        match (category, state) {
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
                State::Switching,
            ) => return Ok(Verdict::Denied(Reason::Switching)),
            (
                Category::Read | Category::Organize | Category::Send | Category::Irreversible,
                State::Open,
            ) => return Ok(Verdict::NeedsPrivate),
            // An open task starts an open subtask without a release.
            (Category::Release, State::Open) => {
                return Ok(Verdict::Denied(Reason::OnlyFromPrivate));
            }
        }

        // 4. A read: a receipt, and nothing is stored.
        match category {
            Category::Read => {
                drop(tx);
                let mut id = [0u8; 16];
                if !self.entropy.fill(&mut id) {
                    return Err(Denied::NoEntropy);
                }
                let id = ReceiptId::from_bytes(id);
                let monotonic = now.monotonic;
                self.receipts
                    .retain(|_, receipt| monotonic < receipt.expires);
                self.receipts.insert(
                    id,
                    IssuedReceipt {
                        workspace,
                        start,
                        connection,
                        operation,
                        fingerprint: print,
                        expires: monotonic.saturating_add(self.settings.receipt_lifetime),
                    },
                );
                return Ok(Verdict::Read(Receipt { id }));
            }
            Category::Organize
            | Category::Send
            | Category::Irreversible
            | Category::Release
            | Category::Schedule => {}
        }

        // A program in the workspace can't ask a person, and no grant it
        // could use exists yet.
        match source {
            Source::Model => {}
            Source::Script => return Ok(Verdict::Denied(Reason::ScriptMayNot)),
        }
        let same: Option<Vec<u8>> = tx
            .query_row(
                "SELECT cards.id FROM cards JOIN actions ON actions.id = cards.action \
                 WHERE actions.workspace = ?1 AND actions.fingerprint = ?2 AND cards.state = ?3",
                rusqlite::params![
                    workspace.as_bytes().as_slice(),
                    print.as_slice(),
                    CardState::Pending.code()
                ],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(card) = same {
            return Ok(Verdict::Ask {
                card: CardId::from_bytes(id16(card)?),
                state: CardState::Pending,
            });
        }
        // A new action: its attachments must not be in another one.
        if already_attached {
            return Ok(Verdict::Denied(Reason::BadAttachment));
        }

        // 7. A grant may allow it without asking.
        if let Some(id) = connection {
            match grant::try_reply(&tx, workspace, id, operation, params, &listed)? {
                grant::Use::Allowed(fit) => {
                    let mut action = [0u8; 16];
                    let mut external = [0u8; 16];
                    if !self.entropy.fill(&mut action) || !self.entropy.fill(&mut external) {
                        return Err(Denied::NoEntropy);
                    }
                    let action = ActionId::from_bytes(action);
                    let external = ExternalId::from_bytes(external);
                    tx.execute(
                        "INSERT INTO actions \
                         (id, workspace, call, connection, operation, source, params, fingerprint, \
                          created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                        rusqlite::params![
                            action.as_bytes().as_slice(),
                            workspace.as_bytes().as_slice(),
                            call.as_bytes().as_slice(),
                            id.as_bytes().as_slice(),
                            operation.name(),
                            source.code(),
                            params,
                            print.as_slice(),
                            now.unix_seconds
                        ],
                    )?;
                    tx.execute(
                        "INSERT INTO externals (id, action, grant_id, auto_reply, state, created_at) \
                         VALUES (?1, ?2, ?3, 1, 0, ?4)",
                        rusqlite::params![
                            external.as_bytes().as_slice(),
                            action.as_bytes().as_slice(),
                            fit.grant.as_bytes().as_slice(),
                            now.unix_seconds
                        ],
                    )?;
                    grant::record_use(&tx, &fit, external, workspace, now)?;
                    tx.commit()?;
                    return Ok(Verdict::Allowed { external });
                }
                grant::Use::Wait => return Ok(Verdict::WaitForCheck),
                grant::Use::Ask | grant::Use::NotApplicable => {}
            }
        }

        // 8. A person decides.
        let mut action = [0u8; 16];
        let mut card = [0u8; 16];
        if !self.entropy.fill(&mut action) || !self.entropy.fill(&mut card) {
            return Err(Denied::NoEntropy);
        }
        let action = ActionId::from_bytes(action);
        let card = CardId::from_bytes(card);
        tx.execute(
            "INSERT INTO actions \
             (id, workspace, call, connection, operation, source, params, fingerprint, created_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            rusqlite::params![
                action.as_bytes().as_slice(),
                workspace.as_bytes().as_slice(),
                call.as_bytes().as_slice(),
                connection.as_ref().map(|id| id.as_bytes().as_slice()),
                operation.name(),
                source.code(),
                params,
                print.as_slice(),
                now.unix_seconds
            ],
        )?;
        attachment::attach(&tx, action, attachments)?;
        let mut nonce = [0u8; 16];
        let mut salt = [0u8; 32];
        if !self.entropy.fill(&mut nonce) || !self.entropy.fill(&mut salt) {
            return Err(Denied::NoEntropy);
        }
        let manifest = crate::card::manifest(&crate::card::Shown {
            instance: self.instance,
            card,
            nonce: Nonce::from_bytes(nonce),
            salt,
            created_at: now.unix_seconds,
            workspace,
            state,
            connection,
            operation,
            fingerprint: print,
            params,
            attachments: &listed,
        })
        .ok_or(Denied::Unencodable)?;
        let manifest_hash: [u8; 32] = Sha256::digest(&manifest).into();
        tx.execute(
            "INSERT INTO cards (id, action, state, created_at, nonce, manifest, manifest_hash) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            rusqlite::params![
                card.as_bytes().as_slice(),
                action.as_bytes().as_slice(),
                CardState::Pending.code(),
                now.unix_seconds,
                nonce.as_slice(),
                manifest,
                manifest_hash.as_slice()
            ],
        )?;
        log::append(
            &tx,
            now.unix_seconds,
            &Entry::CardCreated {
                workspace,
                action,
                card,
                operation: operation.name(),
            },
        )?;
        tx.commit()?;
        Ok(Verdict::Ask {
            card,
            state: CardState::Pending,
        })
    }

    /// Uses a receipt up. The service that is about to read presents the
    /// receipt with the connection, the operation and the fingerprint it
    /// computed from the parameters it was given, and, for a read of one
    /// mail, that mail's identifier (`None` for a search or a list). Whatever the outcome, the
    /// receipt can't be presented again.
    pub fn redeem_receipt(
        &mut self,
        receipt: ReceiptId,
        connection: ConnectionId,
        operation: Operation,
        fingerprint: [u8; 32],
        mail: Option<MailId>,
        now: Now,
    ) -> Result<ReadPermit, Denied> {
        let issued = self.receipts.remove(&receipt).ok_or(Denied::BadReceipt)?;
        if now.monotonic >= issued.expires
            || issued.connection != Some(connection)
            || issued.operation != operation
            || issued.fingerprint != fingerprint
        {
            return Err(Denied::BadReceipt);
        }
        // Everything is checked again: the receipt says what was true when
        // it was issued.
        self.require_private(issued.workspace, issued.start)?;
        match connection::enabled_kind(&self.db.conn, connection)? {
            Some(Kind::Mail) => {}
            Some(Kind::Model | Kind::Search) | None => {
                return Err(Denied::WrongConnectionState);
            }
        }
        // A workspace made for one mail that reads anything but that mail
        // has used other private content, from now on.
        self.note_read(issued.workspace, connection, mail, now)?;
        // What is about to be read is outside content: it is registered,
        // and with that the workspace's grants are off, before it is read.
        let check = self.register_content(issued.workspace, now)?;
        Ok(ReadPermit {
            workspace: issued.workspace,
            connection,
            check,
        })
    }

    /// A card, or `None` if there is none under this identifier.
    pub fn card(&self, id: CardId) -> Result<Option<Card>, Denied> {
        card_of(&self.db.conn, "id", id.as_bytes())
    }

    /// An action the guard keeps, or `None`.
    pub fn action(&self, id: ActionId) -> Result<Option<ActionRecord>, Denied> {
        type Row = (
            Vec<u8>,
            Option<Vec<u8>>,
            String,
            Option<Vec<u8>>,
            Option<Vec<u8>>,
        );
        let row: Option<Row> = self
            .db
            .conn
            .query_row(
                "SELECT workspace, connection, operation, params, fingerprint \
                 FROM actions WHERE id = ?1",
                [id.as_bytes().as_slice()],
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
        let Some((workspace, connection, operation, params, print)) = row else {
            return Ok(None);
        };
        Ok(Some(ActionRecord {
            id,
            workspace: WorkspaceId::from_bytes(id16(workspace)?),
            connection: connection
                .map(|bytes| id16(bytes).map(ConnectionId::from_bytes))
                .transpose()?,
            operation: Operation::from_name(&operation).ok_or(Denied::Storage)?,
            params,
            fingerprint: print
                .map(|bytes| <[u8; 32]>::try_from(bytes).map_err(|_| Denied::Storage))
                .transpose()?,
        }))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
pub(crate) mod tests {
    use super::*;
    use crate::connection::tests::{enabled, paired, sign_and_act};
    use crate::db::tests::TempDir;
    use crate::guard::tests::{Counter, RECEIPT_LIFE, at, reopen};
    use crate::key::tests::TestDevice;
    use crate::message::Action;
    use crate::workspace::{Origin, Party};

    pub(crate) const WS: WorkspaceId = WorkspaceId::from_bytes([1; 16]);
    pub(crate) const ST: StartId = StartId::from_bytes([1; 16]);
    pub(crate) const SEND: &[u8] =
        br#"{"bcc":[],"body":"Hello.","cc":[],"subject":"Hi","to":["a@example.com"]}"#;
    pub(crate) const RELEASE: &[u8] = br#"{"text":"What is the weather in Paris?"}"#;
    pub(crate) const TIMER: &[u8] = br#"{"connections":[],"missed":"run_once","private":false,"repeat":"daily","task":"Summarize the news.","time":"08:00","timezone":"UTC"}"#;
    const TIMER_CHANGE: &[u8] = br#"{"connections":[],"missed":"run_once","private":false,"repeat":"daily","task":"Summarize the news.","time":"08:00","timer":"0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c","timezone":"UTC","version":1}"#;
    const READ: &[u8] = br#"{"mail":"0011"}"#;

    fn call(n: u8) -> CallId {
        CallId::from_bytes([n; 16])
    }

    /// A guard with one device, one enabled mail connection, and workspace
    /// `WS` running under `ST`.
    pub(crate) fn ready(
        dir: &TempDir,
        private: bool,
    ) -> (Guard<Counter>, TestDevice, ConnectionId) {
        let (mut guard, device) = paired(dir);
        let (mail, _) = enabled(&mut guard, &device);
        guard
            .register_workspace(WS, Origin::User { private }, at(3))
            .unwrap();
        guard.register_start(WS, ST, at(3)).unwrap();
        (guard, device, mail)
    }

    pub(crate) fn submission(
        n: u8,
        connection: Option<ConnectionId>,
        operation: Operation,
        params: &[u8],
    ) -> Submission<'_> {
        Submission {
            workspace: WS,
            start: ST,
            call: call(n),
            connection,
            operation,
            params,
            source: Source::Model,
            attachments: &[],
        }
    }

    pub(crate) fn card_in(verdict: Verdict) -> CardId {
        match verdict {
            Verdict::Ask { card, .. } => card,
            Verdict::Read(_)
            | Verdict::NeedsPrivate
            | Verdict::Denied(_)
            | Verdict::Allowed { .. }
            | Verdict::WaitForCheck => {
                panic!("not a card: {verdict:?}")
            }
        }
    }

    fn receipt_in(verdict: Verdict) -> ReceiptId {
        match verdict {
            Verdict::Read(receipt) => receipt.id(),
            Verdict::Ask { .. }
            | Verdict::NeedsPrivate
            | Verdict::Denied(_)
            | Verdict::Allowed { .. }
            | Verdict::WaitForCheck => {
                panic!("not a receipt: {verdict:?}")
            }
        }
    }

    fn count(guard: &Guard<Counter>, table: &str) -> i64 {
        guard
            .db
            .conn
            .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                row.get(0)
            })
            .unwrap()
    }

    #[test]
    fn the_table_is_what_the_design_lists() {
        use Category::{Organize, Read, Release, Schedule, Send};
        let expected = [
            ("mail.folders", Read, Executor::Mail),
            ("mail.search", Read, Executor::Mail),
            ("mail.read", Read, Executor::Mail),
            ("mail.attachment", Read, Executor::Mail),
            ("mail.mark", Organize, Executor::Mail),
            ("mail.archive", Organize, Executor::Mail),
            ("mail.move", Organize, Executor::Mail),
            ("mail.trash", Organize, Executor::Mail),
            ("mail.organize", Organize, Executor::Mail),
            ("mail.send", Send, Executor::Mail),
            ("mail.save_draft", Send, Executor::Mail),
            ("flow.release", Release, Executor::Host),
            ("timer.create", Schedule, Executor::Host),
            ("timer.change", Schedule, Executor::Host),
        ];
        assert_eq!(expected.len(), Operation::ALL.len());
        for (operation, (name, category, executor)) in Operation::ALL.into_iter().zip(expected) {
            assert_eq!(operation.name(), name);
            assert_eq!(operation.category(), category);
            assert_eq!(operation.executor(), executor);
            assert_eq!(Operation::from_name(name), Some(operation));
        }
        // Nothing that isn't in the table, however close.
        for name in ["mail.delete", "mail.send ", "MAIL.SEND", "", "mail"] {
            assert_eq!(Operation::from_name(name), None);
        }
    }

    #[test]
    fn a_fingerprint_is_the_hash_of_fixed_bytes_and_every_part_changes_it() {
        let connection = ConnectionId::from_bytes([7; 16]);
        let mut bytes = Vec::new();
        let label = format!("{PRODUCT_ID}/action/v1");
        let parts: [&[u8]; 5] = [label.as_bytes(), &[7; 16], b"mail.send", SEND, b"[]"];
        for part in parts {
            bytes.extend_from_slice(&(part.len() as u64).to_be_bytes());
            bytes.extend_from_slice(part);
        }
        let expected: [u8; 32] = Sha256::digest(&bytes).into();
        let base = fingerprint(Some(connection), Operation::MailSend, SEND);
        assert_eq!(base, expected);

        let others = [
            fingerprint(None, Operation::MailSend, SEND),
            fingerprint(
                Some(ConnectionId::from_bytes([8; 16])),
                Operation::MailSend,
                SEND,
            ),
            fingerprint(Some(connection), Operation::MailSaveDraft, SEND),
            fingerprint(
                Some(connection),
                Operation::MailSend,
                br#"{"bcc":[],"body":"Hello!","cc":[],"subject":"Hi","to":["a@example.com"]}"#,
            ),
        ];
        let mut seen = std::collections::HashSet::from([base]);
        for other in others {
            assert!(seen.insert(other));
        }
    }

    #[test]
    fn a_read_gets_a_receipt_that_works_once_for_exactly_that_read() {
        let dir = TempDir::new();
        let (mut guard, _, mail) = ready(&dir, true);
        let read = submission(1, Some(mail), Operation::MailRead, READ);
        let print = fingerprint(Some(mail), Operation::MailRead, READ);

        let receipt = receipt_in(guard.submit_action(&read, at(4)).unwrap());
        let permit = guard
            .redeem_receipt(receipt, mail, Operation::MailRead, print, None, at(4))
            .unwrap();
        assert_eq!((permit.workspace(), permit.connection()), (WS, mail));
        assert_eq!(
            guard.redeem_receipt(receipt, mail, Operation::MailRead, print, None, at(4)),
            Err(Denied::BadReceipt)
        );

        // The same call again is a new attempt with a new receipt; reads
        // are not counted and nothing about them is stored.
        let again = receipt_in(guard.submit_action(&read, at(5)).unwrap());
        assert_ne!(again, receipt);
        assert_eq!(count(&guard, "actions"), 0);

        // Presented for other parameters, another operation or another
        // connection, it is refused, and it is used up by the attempt.
        let other = fingerprint(Some(mail), Operation::MailRead, br#"{"mail":"0012"}"#);
        assert_eq!(
            guard.redeem_receipt(again, mail, Operation::MailRead, other, None, at(5)),
            Err(Denied::BadReceipt)
        );
        assert_eq!(
            guard.redeem_receipt(again, mail, Operation::MailRead, print, None, at(5)),
            Err(Denied::BadReceipt)
        );
        let third = receipt_in(guard.submit_action(&read, at(6)).unwrap());
        assert_eq!(
            guard.redeem_receipt(third, mail, Operation::MailSearch, print, None, at(6)),
            Err(Denied::BadReceipt)
        );
        // A number nobody was given.
        assert_eq!(
            guard.redeem_receipt(
                ReceiptId::from_bytes([9; 16]),
                mail,
                Operation::MailRead,
                print,
                None,
                at(6)
            ),
            Err(Denied::BadReceipt)
        );
    }

    #[test]
    fn a_receipt_says_only_what_was_true_when_it_was_issued() {
        let dir = TempDir::new();
        let (mut guard, device, mail) = ready(&dir, true);
        let read = submission(1, Some(mail), Operation::MailRead, READ);
        let print = fingerprint(Some(mail), Operation::MailRead, READ);
        let redeem = |guard: &mut Guard<Counter>, receipt, seconds| {
            guard.redeem_receipt(receipt, mail, Operation::MailRead, print, None, at(seconds))
        };

        // Its time passes.
        let receipt = receipt_in(guard.submit_action(&read, at(10)).unwrap());
        let late = 10 + RECEIPT_LIFE.as_secs();
        assert_eq!(redeem(&mut guard, receipt, late), Err(Denied::BadReceipt));

        // A pause comes between.
        let receipt = receipt_in(guard.submit_action(&read, at(50)).unwrap());
        let pause = guard.pause(at(50)).unwrap();
        assert_eq!(redeem(&mut guard, receipt, 50), Err(Denied::Paused));
        sign_and_act(&mut guard, &device, Action::Resume { pause }, 51).unwrap();
        assert_eq!(redeem(&mut guard, receipt, 51), Err(Denied::BadReceipt));

        // The connection is turned off between.
        let receipt = receipt_in(guard.submit_action(&read, at(52)).unwrap());
        let config = guard.connection(mail).unwrap().unwrap().commitment;
        let disable = Action::DisableConnection {
            connection: mail,
            config,
        };
        sign_and_act(&mut guard, &device, disable, 52).unwrap();
        assert_eq!(
            redeem(&mut guard, receipt, 52),
            Err(Denied::WrongConnectionState)
        );
        let enable = Action::EnableConnection {
            connection: mail,
            config,
        };
        sign_and_act(&mut guard, &device, enable, 53).unwrap();

        // The start ends between.
        let receipt = receipt_in(guard.submit_action(&read, at(54)).unwrap());
        guard.end_start(WS, ST, at(54)).unwrap();
        assert_eq!(redeem(&mut guard, receipt, 54), Err(Denied::WrongStart));

        // A restart voids every receipt.
        let next = StartId::from_bytes([2; 16]);
        guard.register_start(WS, next, at(55)).unwrap();
        let read = Submission {
            start: next,
            ..read
        };
        let receipt = receipt_in(guard.submit_action(&read, at(55)).unwrap());
        drop(guard);
        let mut guard = reopen(&dir);
        assert_eq!(redeem(&mut guard, receipt, 55), Err(Denied::BadReceipt));
    }

    #[test]
    fn account_data_is_for_private_workspaces_only() {
        let dir = TempDir::new();
        let (mut guard, _, mail) = ready(&dir, false);
        let read = submission(1, Some(mail), Operation::MailRead, READ);
        let send = submission(2, Some(mail), Operation::MailSend, SEND);

        // Open: told to become private. Nothing is permitted or stored.
        for action in [&read, &send] {
            assert_eq!(
                guard.submit_action(action, at(4)),
                Ok(Verdict::NeedsPrivate)
            );
        }
        // Switching: nothing at all.
        let switch = guard.begin_switch(WS, at(5)).unwrap();
        for action in [&read, &send] {
            assert_eq!(
                guard.submit_action(action, at(5)),
                Ok(Verdict::Denied(Reason::Switching))
            );
        }
        assert_eq!((count(&guard, "actions"), guard.receipts.len()), (0, 0));

        // Private: the same calls, submitted again, are decided.
        for party in [Party::NetworkProxy, Party::ModelProxy, Party::Core] {
            guard
                .confirm_switch(WS, Some(ST), switch, party, at(6))
                .unwrap();
        }
        receipt_in(guard.submit_action(&read, at(7)).unwrap());
        card_in(guard.submit_action(&send, at(7)).unwrap());
    }

    #[test]
    fn what_is_not_a_read_becomes_one_card_per_content() {
        let dir = TempDir::new();
        let (mut guard, _, mail) = ready(&dir, true);
        let send = submission(1, Some(mail), Operation::MailSend, SEND);
        let verdict = guard.submit_action(&send, at(4)).unwrap();
        let card = card_in(verdict);
        assert_eq!(
            verdict,
            Verdict::Ask {
                card,
                state: CardState::Pending
            }
        );
        let kept = guard.card(card).unwrap().unwrap();
        let action = guard.action(kept.action).unwrap().unwrap();
        assert_eq!(action.params.as_deref(), Some(SEND));
        assert_eq!(
            action.fingerprint,
            Some(fingerprint(Some(mail), Operation::MailSend, SEND))
        );
        assert_eq!(
            (action.workspace, action.connection, action.operation),
            (WS, Some(mail), Operation::MailSend)
        );

        // The same call again, also after a restart: the same card.
        assert_eq!(guard.submit_action(&send, at(5)), Ok(verdict));
        drop(guard);
        let mut guard = reopen(&dir);
        assert_eq!(guard.submit_action(&send, at(6)), Ok(verdict));
        // The same number with other content is refused.
        let changed =
            br#"{"bcc":[],"body":"Hello.","cc":[],"subject":"Hi","to":["b@example.com"]}"#;
        for other in [
            submission(1, Some(mail), Operation::MailSend, changed),
            submission(1, Some(mail), Operation::MailSaveDraft, SEND),
        ] {
            assert_eq!(
                guard.submit_action(&other, at(6)),
                Ok(Verdict::Denied(Reason::CallConflict))
            );
        }
        // Another call with the same content: the card that is waiting.
        let repeat = submission(2, Some(mail), Operation::MailSend, SEND);
        assert_eq!(guard.submit_action(&repeat, at(6)), Ok(verdict));
        // Other content: a card of its own.
        let other = submission(3, Some(mail), Operation::MailSend, changed);
        assert_ne!(card_in(guard.submit_action(&other, at(6)).unwrap()), card);
        assert_eq!((count(&guard, "actions"), count(&guard, "cards")), (2, 2));

        // The record of a card names what was asked, not what it contains.
        let records = guard.log_after(0).unwrap();
        let created: Vec<String> = records
            .iter()
            .map(|record| String::from_utf8(record.clone()).unwrap())
            .filter(|text| text.contains("\"kind\":\"card-created\""))
            .collect();
        assert_eq!(created.len(), 2);
        assert!(created[0].contains(&card.to_string()));
        assert!(created[0].contains("\"operation\":\"mail.send\""));
        for text in created {
            assert!(!text.contains("example.com") && !text.contains("Hello"));
        }
    }

    #[test]
    fn a_program_in_the_workspace_can_read_and_cannot_make_cards() {
        let dir = TempDir::new();
        let (mut guard, _, mail) = ready(&dir, true);
        let script = |n, connection, operation, params| Submission {
            source: Source::Script,
            ..submission(n, connection, operation, params)
        };
        receipt_in(
            guard
                .submit_action(&script(1, Some(mail), Operation::MailSearch, READ), at(4))
                .unwrap(),
        );
        let refused = [
            script(2, Some(mail), Operation::MailSend, SEND),
            script(3, Some(mail), Operation::MailSaveDraft, SEND),
            script(4, Some(mail), Operation::MailArchive, READ),
            script(5, Some(mail), Operation::MailOrganize, READ),
            script(6, None, Operation::FlowRelease, RELEASE),
            script(7, None, Operation::TimerCreate, TIMER),
            script(8, None, Operation::TimerChange, TIMER_CHANGE),
        ];
        for action in &refused {
            assert_eq!(
                guard.submit_action(action, at(4)),
                Ok(Verdict::Denied(Reason::ScriptMayNot)),
                "{:?}",
                action.operation
            );
        }
        assert_eq!((count(&guard, "actions"), count(&guard, "cards")), (0, 0));
    }

    #[test]
    fn while_paused_nothing_is_answered_not_even_again() {
        let dir = TempDir::new();
        let (mut guard, device, mail) = ready(&dir, true);
        let send = submission(1, Some(mail), Operation::MailSend, SEND);
        let read = submission(2, Some(mail), Operation::MailRead, READ);
        let verdict = guard.submit_action(&send, at(4)).unwrap();
        let pause = guard.pause(at(5)).unwrap();
        for action in [&send, &read] {
            assert_eq!(
                guard.submit_action(action, at(5)),
                Ok(Verdict::Denied(Reason::Paused))
            );
        }
        // A number used for other content is still a conflict: that check
        // comes first.
        let conflict = submission(1, Some(mail), Operation::MailSaveDraft, SEND);
        assert_eq!(
            guard.submit_action(&conflict, at(5)),
            Ok(Verdict::Denied(Reason::CallConflict))
        );
        sign_and_act(&mut guard, &device, Action::Resume { pause }, 6).unwrap();
        assert_eq!(guard.submit_action(&send, at(7)), Ok(verdict));
        receipt_in(guard.submit_action(&read, at(7)).unwrap());
    }

    #[test]
    fn the_connection_must_fit_the_operation_and_be_enabled() {
        let dir = TempDir::new();
        let (mut guard, device, mail) = ready(&dir, true);
        let model = crate::connection::tests::create(&mut guard, &device, Kind::Model, b"{}");
        let hash = guard
            .connection(model)
            .unwrap()
            .unwrap()
            .config_hash
            .unwrap();
        let waiting = crate::connection::tests::create(&mut guard, &device, Kind::Mail, b"{}");
        let nowhere = ConnectionId::from_bytes([9; 16]);
        let denied = |reason| Ok(Verdict::Denied(reason));

        // Not enabled, or not there.
        for connection in [waiting, nowhere] {
            let read = submission(1, Some(connection), Operation::MailRead, READ);
            assert_eq!(
                guard.submit_action(&read, at(4)),
                denied(Reason::ConnectionUnavailable)
            );
        }
        // Enabled, but not a mailbox.
        guard.secret_stored(model, hash, at(4)).unwrap();
        guard.connection_verified(model, hash, at(4)).unwrap();
        let read = submission(1, Some(model), Operation::MailRead, READ);
        assert_eq!(
            guard.submit_action(&read, at(4)),
            denied(Reason::WrongConnection)
        );
        // A mail operation without a connection; a host operation with one.
        let read = submission(1, None, Operation::MailRead, READ);
        assert_eq!(
            guard.submit_action(&read, at(4)),
            denied(Reason::WrongConnection)
        );
        let release = submission(1, Some(mail), Operation::FlowRelease, RELEASE);
        assert_eq!(
            guard.submit_action(&release, at(4)),
            denied(Reason::WrongConnection)
        );
        // Turned off after it was used once.
        let read = submission(1, Some(mail), Operation::MailRead, READ);
        receipt_in(guard.submit_action(&read, at(4)).unwrap());
        let config = guard.connection(mail).unwrap().unwrap().commitment;
        let disable = Action::DisableConnection {
            connection: mail,
            config,
        };
        sign_and_act(&mut guard, &device, disable, 5).unwrap();
        assert_eq!(
            guard.submit_action(&read, at(5)),
            denied(Reason::ConnectionUnavailable)
        );
    }

    #[test]
    fn parameters_that_are_not_the_accepted_form_are_refused() {
        let dir = TempDir::new();
        let (mut guard, _, mail) = ready(&dir, true);
        let refused: [&[u8]; 5] = [
            b"",
            b"[]",
            br#"{"to": ["a@example.com"]}"#,
            br#"{"to":"a@example.com","body":"x"}"#,
            br#"{"headers":{"reply_to":"x@example.com"}}"#,
        ];
        for params in refused {
            for operation in [Operation::MailSend, Operation::MailRead] {
                let action = submission(1, Some(mail), operation, params);
                assert_eq!(
                    guard.submit_action(&action, at(4)),
                    Ok(Verdict::Denied(Reason::BadParameters))
                );
            }
        }
        assert_eq!((count(&guard, "actions"), guard.receipts.len()), (0, 0));
    }

    #[test]
    fn a_mail_is_checked_before_anyone_is_asked_about_it() {
        let dir = TempDir::new();
        let (mut guard, _, mail) = ready(&dir, true);
        let refused: [&[u8]; 6] = [
            // A header the agent would like to set.
            br#"{"bcc":[],"body":"x","cc":[],"reply_to":"x@example.com","subject":"s","to":["a@example.com"]}"#,
            // A display name in front of another address.
            br#"{"bcc":[],"body":"x","cc":[],"subject":"s","to":["a@example.com <x@example.net>"]}"#,
            // A second header smuggled into the subject.
            br#"{"bcc":[],"body":"x","cc":[],"subject":"s\r\nBcc: x@example.com","to":["a@example.com"]}"#,
            // Nobody to send to.
            br#"{"bcc":[],"body":"x","cc":[],"subject":"s","to":[]}"#,
            // What was accepted before the keys were fixed.
            br#"{"body":"x","subject":"s","to":["a@example.com"]}"#,
            br#"{"mail":"0011"}"#,
        ];
        for params in refused {
            for operation in [Operation::MailSend, Operation::MailSaveDraft] {
                let action = submission(1, Some(mail), operation, params);
                assert_eq!(
                    guard.submit_action(&action, at(4)),
                    Ok(Verdict::Denied(Reason::BadParameters)),
                    "{}",
                    String::from_utf8_lossy(params)
                );
            }
        }
        assert_eq!((count(&guard, "actions"), count(&guard, "cards")), (0, 0));
        // A hidden recipient is fine, and is on the card like the others.
        let hidden = br#"{"bcc":["h@example.com"],"body":"x","cc":[],"subject":"s","to":[]}"#;
        let action = submission(1, Some(mail), Operation::MailSend, hidden);
        let card = card_in(guard.submit_action(&action, at(4)).unwrap());
        let manifest = guard.card_manifest(card).unwrap().unwrap();
        assert!(
            String::from_utf8(manifest)
                .unwrap()
                .contains("h@example.com")
        );
    }

    #[test]
    fn a_release_is_asked_only_from_a_private_workspace() {
        let dir = TempDir::new();
        let (mut guard, _, _) = ready(&dir, false);
        let release = submission(1, None, Operation::FlowRelease, RELEASE);
        let timer = submission(2, None, Operation::TimerCreate, TIMER);
        assert_eq!(
            guard.submit_action(&release, at(4)),
            Ok(Verdict::Denied(Reason::OnlyFromPrivate))
        );
        // A scheduled task uses no account: an open workspace may ask.
        card_in(guard.submit_action(&timer, at(4)).unwrap());

        let dir = TempDir::new();
        let (mut guard, _, _) = ready(&dir, true);
        card_in(guard.submit_action(&release, at(4)).unwrap());
        card_in(guard.submit_action(&timer, at(4)).unwrap());
    }

    #[test]
    fn a_request_that_cannot_be_placed_is_an_error() {
        let dir = TempDir::new();
        let (mut guard, _, mail) = ready(&dir, true);
        let read = submission(1, Some(mail), Operation::MailRead, READ);
        let stale = Submission {
            start: StartId::from_bytes([2; 16]),
            ..read
        };
        assert_eq!(guard.submit_action(&stale, at(4)), Err(Denied::WrongStart));
        let unknown = Submission {
            workspace: WorkspaceId::from_bytes([2; 16]),
            ..read
        };
        assert_eq!(
            guard.submit_action(&unknown, at(4)),
            Err(Denied::UnknownWorkspace)
        );
        guard.end_start(WS, ST, at(5)).unwrap();
        assert_eq!(guard.submit_action(&read, at(5)), Err(Denied::WrongStart));
    }

    #[test]
    fn deleting_a_workspace_withdraws_its_cards_and_deletes_what_they_held() {
        let dir = TempDir::new();
        let (mut guard, _, mail) = ready(&dir, true);
        let marker = "MARKER-ac710n-THAT-MUST-NOT-REMAIN";
        let params = format!(
            "{{\"bcc\":[],\"body\":\"{marker}\",\"cc\":[],\"subject\":\"s\",\"to\":[\"a@example.com\"]}}"
        );
        let send = submission(1, Some(mail), Operation::MailSend, params.as_bytes());
        let card = card_in(guard.submit_action(&send, at(4)).unwrap());
        let action = guard.card(card).unwrap().unwrap().action;
        let print = fingerprint(Some(mail), Operation::MailSend, params.as_bytes());
        let read = submission(2, Some(mail), Operation::MailRead, READ);
        let receipt = receipt_in(guard.submit_action(&read, at(4)).unwrap());

        // Another workspace's card is not touched.
        let other = WorkspaceId::from_bytes([2; 16]);
        guard
            .register_workspace(other, Origin::User { private: true }, at(4))
            .unwrap();
        guard.register_start(other, ST_OTHER, at(4)).unwrap();
        let theirs = Submission {
            workspace: other,
            start: ST_OTHER,
            ..submission(1, Some(mail), Operation::MailSend, SEND)
        };
        let their_card = card_in(guard.submit_action(&theirs, at(4)).unwrap());

        let contains = |needle: &[u8]| {
            ["guard.db", "guard.db-wal"].iter().any(|name| {
                std::fs::read(dir.0.join(name))
                    .map(|bytes| bytes.windows(needle.len()).any(|w| w == needle))
                    .unwrap_or(false)
            })
        };
        assert!(contains(marker.as_bytes()));
        assert!(contains(&print));

        guard.end_start(WS, ST, at(5)).unwrap();
        guard.delete_workspace(WS, at(6)).unwrap();
        assert_eq!(
            guard.card(card).unwrap().unwrap().state,
            CardState::Withdrawn
        );
        let kept = guard.action(action).unwrap().unwrap();
        assert_eq!((kept.params, kept.fingerprint), (None, None));
        assert!(
            !contains(marker.as_bytes()),
            "parameters still in the files"
        );
        assert!(!contains(&print), "fingerprint still in the files");
        assert_eq!(
            guard.card(their_card).unwrap().unwrap().state,
            CardState::Pending
        );
        // Its receipt went with it.
        let read_print = fingerprint(Some(mail), Operation::MailRead, READ);
        assert_eq!(
            guard.redeem_receipt(receipt, mail, Operation::MailRead, read_print, None, at(6)),
            Err(Denied::BadReceipt)
        );
        // A withdrawn card stays withdrawn, whatever is tried.
        assert!(
            guard
                .db
                .conn
                .execute("UPDATE cards SET state = 1 WHERE state = 3", [])
                .is_err()
        );
        let records = guard.log_after(0).unwrap();
        let withdrawn = records
            .iter()
            .map(|record| String::from_utf8(record.clone()).unwrap())
            .filter(|text| text.contains("\"kind\":\"card-withdrawn\""))
            .count();
        assert_eq!(withdrawn, 1);
    }

    const ST_OTHER: StartId = StartId::from_bytes([3; 16]);
}
