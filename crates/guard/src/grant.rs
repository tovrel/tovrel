//! Grants: permission to act without asking each time.
//!
//! So far there is one kind, the **reply grant**: after a new mail from one
//! address arrives, the agent may answer it once, automatically.
//!
//! **Creating one.** A card for a reply to one address, without copies or
//! attachments, offers two grants in its manifest: one whose replies may
//! use only the mail that triggered them, and one whose replies may also
//! use other private content. Once the card is approved, the user may
//! create one of them with a separate device signature over the card, the
//! manifest's hash and the offer's number. A card makes at most one grant,
//! so a revoked grant can't be brought back with the old signature. At most
//! one grant is in force per address. Narrowing (to the triggering mail
//! only) and revoking are signed too, and take effect at once.
//!
//! **New mail.** The mail connector reports every new mail to the guard
//! directly, with its own verdict on whether it may be answered
//! automatically: the checks of senders, `Authentication-Results`,
//! `Return-Path`, recipients and header syntax are the connector's, and the
//! guard parses no mail. A mail gets a chance at an automatic reply only if
//! the connector says so, its sender and `Message-ID` are in the accepted
//! form, a grant for that sender is in force when it arrives, and no other
//! mail on the connection got a chance under the same `Message-ID`. The
//! grant's scope at that moment is recorded: widening a grant later does
//! not reach mail that came before.
//!
//! **One workspace per mail.** The host makes a private workspace for each
//! new mail, registered here. Only that workspace can use the mail's chance.
//! When it is given other private content (any read but of that mail,
//! anything the core hands over on its own), that is recorded first, never
//! undone, and from then on a grant that allows only the triggering mail
//! doesn't apply.
//!
//! **Replying.** When the model of that workspace submits `mail.send`, the
//! grant allows it without a card if everything holds: one recipient, the
//! grant's address, no copies, no attachments, a reply to exactly that
//! mail's `Message-ID`; the chance not used; the grant in force; the scope
//! allows what the workspace has used; the user has opened the previous
//! automatic reply to that address; and everything the workspace depends on
//! was checked with nothing found. While a check is still running the
//! answer is to wait; if a check failed or found something, a card. In one
//! transaction the chance is used and an external operation is created; it
//! carries `Auto-Submitted: auto-replied`. The chance is not given back if
//! the reply fails.
//!
//! Revoking voids the chances not used yet and cancels replies that haven't
//! started.
//!
//! Not here yet: grants for organizing mail, which need the parameters of
//! those operations; the console's wording of a grant (the manifest holds
//! fixed fields, kind, address and scope, and the console words them in
//! both languages); and telling the user on the card why a reply that a
//! grant could have allowed needs approval.

use std::collections::BTreeMap;

use rusqlite::{OptionalExtension, TransactionBehavior};
use tovrel_manifest::{Int, Key, Value, decode};
use tovrel_ops::mail::{Address, MessageId, Send};

use crate::action::{self, Operation};
use crate::attachment::Listed;
use crate::card::MANIFEST_DEPTH;
use crate::check::{self, GrantState};
use crate::connection::{self, Kind};
use crate::guard::{Denied, Entropy, Guard, Now};
use crate::ids::{CardId, ConnectionId, ExternalId, GrantId, MailId, WorkspaceId};
use crate::log::{self, Entry};
use crate::workspace;

/// What a reply under a grant may draw on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Scope {
    /// Only the mail that triggered it, its attachments, content that may
    /// be used openly, and the settings for language and tone.
    ThisMail,
    /// Other private content too.
    OtherContent,
}

impl Scope {
    fn code(self) -> i64 {
        match self {
            Self::ThisMail => 0,
            Self::OtherContent => 1,
        }
    }

    fn from_code(code: i64) -> Option<Self> {
        match code {
            0 => Some(Self::ThisMail),
            1 => Some(Self::OtherContent),
            _ => None,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::ThisMail => "this_mail",
            Self::OtherContent => "other_content",
        }
    }

    fn from_name(name: &str) -> Option<Self> {
        match name {
            "this_mail" => Some(Self::ThisMail),
            "other_content" => Some(Self::OtherContent),
            _ => None,
        }
    }
}

/// A reply grant as the guard has it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grant {
    /// Its identifier.
    pub id: GrantId,
    /// The connection it is for.
    pub connection: ConnectionId,
    /// The address replies go to, with its domain in ASCII.
    pub address: String,
    /// What a reply may draw on.
    pub scope: Scope,
    /// The card that offered it.
    pub card: CardId,
    /// Whether it was revoked.
    pub revoked: bool,
}

/// The grants a card offers, as the manifest lists them. A card offers
/// reply grants only when it is a plain reply to one address.
pub(crate) fn offers(operation: Operation, params: &[u8], attachments: &[Listed]) -> Option<Value> {
    let plain_reply = match operation {
        Operation::MailSend => attachments.is_empty(),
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
    };
    let mut items = Vec::new();
    if plain_reply
        && let Ok(send) = Send::parse(params)
        && let ([only], [], [], Some(_)) = (
            send.to.as_slice(),
            send.cc.as_slice(),
            send.bcc.as_slice(),
            &send.in_reply_to,
        )
    {
        for (option, scope) in [(1, Scope::ThisMail), (2, Scope::OtherContent)] {
            let mut offer = BTreeMap::new();
            offer.insert(Key::new("option")?, Value::Int(Int::new(option)?));
            offer.insert(Key::new("kind")?, Value::Str("reply".to_owned()));
            offer.insert(Key::new("address")?, Value::Str(only.ascii().to_owned()));
            offer.insert(Key::new("scope")?, Value::Str(scope.name().to_owned()));
            items.push(Value::Object(offer));
        }
    }
    Some(Value::Array(items))
}

/// What an approved card offers under one number.
pub(crate) struct Offered {
    connection: ConnectionId,
    address: String,
    scope: Scope,
}

fn load(conn: &rusqlite::Connection, id: GrantId) -> Result<Option<Grant>, Denied> {
    type Row = (Vec<u8>, String, i64, Vec<u8>, Option<i64>);
    let row: Option<Row> = conn
        .query_row(
            "SELECT connection, address, scope, card, revoked_at FROM grants WHERE id = ?1",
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
    let Some((connection, address, scope, card, revoked)) = row else {
        return Ok(None);
    };
    Ok(Some(Grant {
        id,
        connection: ConnectionId::from_bytes(action::id16(connection)?),
        address,
        scope: Scope::from_code(scope).ok_or(Denied::Storage)?,
        card: CardId::from_bytes(action::id16(card)?),
        revoked: revoked.is_some(),
    }))
}

/// Whether a grant exists and is not revoked.
pub(crate) fn in_force(conn: &rusqlite::Connection, id: GrantId) -> Result<bool, Denied> {
    Ok(load(conn, id)?.is_some_and(|grant| !grant.revoked))
}

/// Whether an approved card offers this grant, under the manifest hash the
/// device signs, and whether it may be created now.
pub(crate) fn fits_create(
    conn: &rusqlite::Connection,
    card: CardId,
    manifest_hash: [u8; 32],
    option: u64,
) -> Result<Offered, Denied> {
    type Row = (i64, Option<Vec<u8>>, Vec<u8>, Option<Vec<u8>>);
    let row: Option<Row> = conn
        .query_row(
            "SELECT cards.state, cards.manifest, cards.manifest_hash, actions.connection \
             FROM cards JOIN actions ON actions.id = cards.action WHERE cards.id = ?1",
            [card.as_bytes().as_slice()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .optional()?;
    let (state, manifest, stored_hash, connection) = row.ok_or(Denied::UnknownCard)?;
    // 1 is approved.
    if state != 1 {
        return Err(Denied::CardNotApproved);
    }
    if stored_hash != manifest_hash {
        return Err(Denied::NotOffered);
    }
    let made: i64 = conn.query_row(
        "SELECT count(*) FROM grants WHERE card = ?1",
        [card.as_bytes().as_slice()],
        |row| row.get(0),
    )?;
    if made != 0 {
        return Err(Denied::GrantExists);
    }
    let manifest = manifest.ok_or(Denied::NotOffered)?;
    let connection = connection.ok_or(Denied::NotOffered)?;
    let Ok(Value::Object(members)) = decode(&manifest, MANIFEST_DEPTH) else {
        return Err(Denied::Storage);
    };
    let Some(Value::Array(offers)) = Key::new("offers").and_then(|key| members.get(&key)) else {
        return Err(Denied::Storage);
    };
    let field = |offer: &BTreeMap<Key, Value>, name: &str| -> Option<Value> {
        offer.get(&Key::new(name)?).cloned()
    };
    let chosen = offers.iter().find_map(|offer| match offer {
        Value::Object(offer) => match field(offer, "option") {
            Some(Value::Int(number)) if number.get() == option => Some(offer.clone()),
            _ => None,
        },
        Value::Bool(_) | Value::Int(_) | Value::Str(_) | Value::Array(_) => None,
    });
    let chosen = chosen.ok_or(Denied::NotOffered)?;
    let (Some(Value::Str(address)), Some(Value::Str(scope))) =
        (field(&chosen, "address"), field(&chosen, "scope"))
    else {
        return Err(Denied::Storage);
    };
    let offered = Offered {
        connection: ConnectionId::from_bytes(action::id16(connection)?),
        address,
        scope: Scope::from_name(&scope).ok_or(Denied::Storage)?,
    };
    let in_force: i64 = conn.query_row(
        "SELECT count(*) FROM grants \
         WHERE connection = ?1 AND address = ?2 AND revoked_at IS NULL",
        rusqlite::params![
            offered.connection.as_bytes().as_slice(),
            offered.address.as_str()
        ],
        |row| row.get(0),
    )?;
    if in_force != 0 {
        return Err(Denied::GrantExists);
    }
    Ok(offered)
}

/// Creates a grant. The caller checked the signature, in this transaction.
pub(crate) fn create(
    conn: &rusqlite::Connection,
    id: GrantId,
    card: CardId,
    manifest_hash: [u8; 32],
    option: u64,
    now: Now,
) -> Result<(), Denied> {
    let offered = fits_create(conn, card, manifest_hash, option)?;
    conn.execute(
        "INSERT INTO grants (id, kind, connection, address, scope, card, created_at) \
         VALUES (?1, 0, ?2, ?3, ?4, ?5, ?6)",
        rusqlite::params![
            id.as_bytes().as_slice(),
            offered.connection.as_bytes().as_slice(),
            offered.address,
            offered.scope.code(),
            card.as_bytes().as_slice(),
            now.unix_seconds
        ],
    )?;
    Ok(())
}

/// Whether a grant can be narrowed now.
pub(crate) fn fits_narrow(conn: &rusqlite::Connection, id: GrantId) -> Result<(), Denied> {
    let grant = load(conn, id)?.ok_or(Denied::UnknownGrant)?;
    if grant.revoked {
        return Err(Denied::GrantRevoked);
    }
    match grant.scope {
        Scope::OtherContent => Ok(()),
        Scope::ThisMail => Err(Denied::AlreadyNarrow),
    }
}

/// Narrows a grant to the triggering mail. Replies not yet submitted, to
/// mail that came before too, follow the narrower scope from now on.
pub(crate) fn narrow(conn: &rusqlite::Connection, id: GrantId) -> Result<(), Denied> {
    let changed = conn.execute(
        "UPDATE grants SET scope = 0 WHERE id = ?1",
        [id.as_bytes().as_slice()],
    )?;
    if changed == 1 {
        Ok(())
    } else {
        Err(Denied::Storage)
    }
}

/// Whether a grant can be revoked now.
pub(crate) fn fits_revoke(conn: &rusqlite::Connection, id: GrantId) -> Result<(), Denied> {
    let grant = load(conn, id)?.ok_or(Denied::UnknownGrant)?;
    if grant.revoked {
        Err(Denied::GrantRevoked)
    } else {
        Ok(())
    }
}

/// Revokes a grant: its unused chances are void, and replies under it that
/// have not started never will.
pub(crate) fn revoke(conn: &rusqlite::Connection, id: GrantId, now: Now) -> Result<(), Denied> {
    let changed = conn.execute(
        "UPDATE grants SET revoked_at = ?1 WHERE id = ?2 AND revoked_at IS NULL",
        rusqlite::params![now.unix_seconds, id.as_bytes().as_slice()],
    )?;
    if changed != 1 {
        return Err(Denied::Storage);
    }
    conn.execute(
        "UPDATE mails SET void = 1 WHERE grant_id = ?1 AND external IS NULL",
        [id.as_bytes().as_slice()],
    )?;
    let waiting: Vec<Vec<u8>> = {
        let mut statement = conn.prepare(
            "SELECT id FROM externals WHERE grant_id = ?1 AND state = 0 ORDER BY created_at, id",
        )?;
        let rows = statement.query_map([id.as_bytes().as_slice()], |row| row.get(0))?;
        rows.collect::<rusqlite::Result<_>>()?
    };
    for external in waiting {
        let external = ExternalId::from_bytes(action::id16(external)?);
        crate::external::end(conn, external, crate::external::ExternalState::Void, now)?;
    }
    Ok(())
}

/// What a deleted workspace's mail held: its `Message-ID` and sender go,
/// and an unused chance is void.
pub(crate) fn clear_workspace(
    conn: &rusqlite::Connection,
    workspace: WorkspaceId,
) -> Result<(), Denied> {
    conn.execute(
        "UPDATE mails SET message_id = NULL, sender = NULL, \
         void = CASE WHEN external IS NULL THEN 1 ELSE void END WHERE workspace = ?1",
        [workspace.as_bytes().as_slice()],
    )?;
    Ok(())
}

/// A grant that allows one reply, found by [`try_reply`].
pub(crate) struct Fit {
    pub(crate) grant: GrantId,
    connection: ConnectionId,
    mail: MailId,
    address: String,
}

/// What a grant says about an action.
pub(crate) enum Use {
    /// It allows it now.
    Allowed(Fit),
    /// It would, once the checks the workspace depends on are done.
    Wait,
    /// A grant applies to this workspace, but not to this action, or not
    /// now: a person decides.
    Ask,
    /// No grant has anything to do with it.
    NotApplicable,
}

/// Whether a reply grant allows this action now. See the module text.
pub(crate) fn try_reply(
    conn: &rusqlite::Connection,
    workspace: WorkspaceId,
    connection: ConnectionId,
    operation: Operation,
    params: &[u8],
    attachments: &[Listed],
) -> Result<Use, Denied> {
    match operation {
        Operation::MailSend => {}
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
        | Operation::TimerChange => return Ok(Use::NotApplicable),
    }
    type Row = (
        Vec<u8>,
        Vec<u8>,
        Option<Vec<u8>>,
        Option<i64>,
        Option<String>,
        i64,
        Option<Vec<u8>>,
        i64,
    );
    let row: Option<Row> = conn
        .query_row(
            "SELECT connection, mail, grant_id, scope, message_id, used_other, external, void \
             FROM mails WHERE workspace = ?1",
            [workspace.as_bytes().as_slice()],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                    row.get(7)?,
                ))
            },
        )
        .optional()?;
    // Only the workspace made for a mail can use that mail's chance.
    let Some((mail_connection, mail, grant, scope, message_id, used_other, used, void)) = row
    else {
        return Ok(Use::NotApplicable);
    };
    let (Some(grant), Some(scope), Some(message_id), None, 0) =
        (grant, scope, message_id, used, void)
    else {
        return Ok(Use::Ask);
    };
    let grant = load(conn, GrantId::from_bytes(action::id16(grant)?))?.ok_or(Denied::Storage)?;
    if grant.revoked || grant.connection != connection || mail_connection != connection.as_bytes() {
        return Ok(Use::Ask);
    }
    // Exactly a reply to that mail, to that address, and nothing more.
    let Ok(send) = Send::parse(params) else {
        return Ok(Use::Ask);
    };
    let plain = match (
        send.to.as_slice(),
        send.cc.as_slice(),
        send.bcc.as_slice(),
        &send.in_reply_to,
    ) {
        ([only], [], [], Some(answered)) => {
            only.ascii() == grant.address && answered.as_str() == message_id
        }
        _ => false,
    };
    if !plain || !attachments.is_empty() {
        return Ok(Use::Ask);
    }
    // The narrower of the scope when the mail came and the scope now.
    let scope = Scope::from_code(scope)
        .ok_or(Denied::Storage)?
        .min(grant.scope);
    if scope == Scope::ThisMail && used_other != 0 {
        return Ok(Use::Ask);
    }
    // The user has opened the previous automatic reply to this address,
    // unless it certainly never went out.
    let unseen: i64 = conn.query_row(
        "SELECT count(*) FROM auto_replies JOIN externals ON externals.id = auto_replies.external \
         WHERE auto_replies.connection = ?1 AND auto_replies.address = ?2 \
         AND auto_replies.seen_at IS NULL AND externals.state NOT IN (3, 5)",
        rusqlite::params![connection.as_bytes().as_slice(), grant.address.as_str()],
        |row| row.get(0),
    )?;
    if unseen != 0 {
        return Ok(Use::Ask);
    }
    let fit = Fit {
        grant: grant.id,
        connection,
        mail: MailId::from_bytes(action::id16(mail)?),
        address: grant.address,
    };
    Ok(match check::state_of(conn, workspace)? {
        GrantState::Usable => Use::Allowed(fit),
        GrantState::Waiting if !check::any_failed(conn, workspace)? => Use::Wait,
        GrantState::Waiting | GrantState::Uncheckable | GrantState::Suspected => Use::Ask,
    })
}

/// Uses the mail's chance for this external operation, in the transaction
/// that created it.
pub(crate) fn record_use(
    conn: &rusqlite::Connection,
    fit: &Fit,
    external: ExternalId,
    workspace: WorkspaceId,
    now: Now,
) -> Result<(), Denied> {
    let changed = conn.execute(
        "UPDATE mails SET external = ?1 \
         WHERE connection = ?2 AND mail = ?3 AND external IS NULL AND void = 0",
        rusqlite::params![
            external.as_bytes().as_slice(),
            fit.connection.as_bytes().as_slice(),
            fit.mail.as_bytes().as_slice()
        ],
    )?;
    if changed != 1 {
        return Err(Denied::Storage);
    }
    conn.execute(
        "INSERT INTO auto_replies (external, connection, address) VALUES (?1, ?2, ?3)",
        rusqlite::params![
            external.as_bytes().as_slice(),
            fit.connection.as_bytes().as_slice(),
            fit.address.as_str()
        ],
    )?;
    log::append(
        conn,
        now.unix_seconds,
        &Entry::GrantUsed {
            grant: fit.grant,
            external,
            workspace,
        },
    )?;
    Ok(())
}

impl<E: Entropy> Guard<E> {
    /// A grant, or `None`.
    pub fn grant(&self, id: GrantId) -> Result<Option<Grant>, Denied> {
        load(&self.db.conn, id)
    }

    /// The mail connector reports a new mail. `replyable` is its own verdict
    /// on whether the mail may get an automatic reply at all. Returns
    /// whether the mail got a chance at one. Reporting the same mail again
    /// changes nothing.
    pub fn report_new_mail(
        &mut self,
        connection: ConnectionId,
        mail: MailId,
        message_id: &str,
        sender: &str,
        replyable: bool,
        now: Now,
    ) -> Result<bool, Denied> {
        let tx = self
            .db
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        match connection::enabled_kind(&tx, connection)? {
            Some(Kind::Mail) => {}
            Some(Kind::Model | Kind::Search) | None => return Err(Denied::WrongConnectionState),
        }
        let earlier: Option<(Option<Vec<u8>>, i64)> = tx
            .query_row(
                "SELECT grant_id, void FROM mails WHERE connection = ?1 AND mail = ?2",
                [connection.as_bytes().as_slice(), mail.as_bytes().as_slice()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        if let Some((grant, void)) = earlier {
            return Ok(grant.is_some() && void == 0);
        }
        let sender = Address::parse(sender).map(|address| address.ascii().to_owned());
        let message_id = MessageId::parse(message_id).map(|id| id.as_str().to_owned());
        let mut chance: Option<(Vec<u8>, i64, String, String)> = None;
        if replyable && let (Some(sender), Some(message_id)) = (sender, message_id) {
            let taken: i64 = tx.query_row(
                "SELECT count(*) FROM mails \
                 WHERE connection = ?1 AND message_id = ?2 AND grant_id IS NOT NULL",
                rusqlite::params![connection.as_bytes().as_slice(), message_id.as_str()],
                |row| row.get(0),
            )?;
            if taken == 0 {
                let grant: Option<(Vec<u8>, i64)> = tx
                    .query_row(
                        "SELECT id, scope FROM grants \
                         WHERE connection = ?1 AND address = ?2 AND revoked_at IS NULL",
                        rusqlite::params![connection.as_bytes().as_slice(), sender.as_str()],
                        |row| Ok((row.get(0)?, row.get(1)?)),
                    )
                    .optional()?;
                chance = grant.map(|(grant, scope)| (grant, scope, message_id, sender));
            }
        }
        let eligible = chance.is_some();
        // Without a chance, nothing of the mail's content is kept.
        let (grant, scope, message_id, sender) = match chance {
            Some((grant, scope, message_id, sender)) => {
                (Some(grant), Some(scope), Some(message_id), Some(sender))
            }
            None => (None, None, None, None),
        };
        tx.execute(
            "INSERT INTO mails \
             (connection, mail, grant_id, scope, message_id, sender, reported_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            rusqlite::params![
                connection.as_bytes().as_slice(),
                mail.as_bytes().as_slice(),
                grant,
                scope,
                message_id,
                sender,
                now.unix_seconds
            ],
        )?;
        tx.commit()?;
        Ok(eligible)
    }

    /// Registers the private workspace made for one reported mail. Each
    /// mail gets one, and each such workspace is new.
    pub fn register_mail_workspace(
        &mut self,
        connection: ConnectionId,
        mail: MailId,
        workspace: WorkspaceId,
        now: Now,
    ) -> Result<(), Denied> {
        let tx = self
            .db
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let bound: Option<Option<Vec<u8>>> = tx
            .query_row(
                "SELECT workspace FROM mails WHERE connection = ?1 AND mail = ?2",
                [connection.as_bytes().as_slice(), mail.as_bytes().as_slice()],
                |row| row.get(0),
            )
            .optional()?;
        match bound {
            None => return Err(Denied::UnknownMail),
            Some(Some(_)) => return Err(Denied::MailTaken),
            Some(None) => {}
        }
        let known: i64 = tx.query_row(
            "SELECT count(*) FROM workspaces WHERE id = ?1",
            [workspace.as_bytes().as_slice()],
            |row| row.get(0),
        )?;
        if known != 0 {
            return Err(Denied::KnownWorkspace);
        }
        // Private from the start. Origin 4: made for a new mail.
        tx.execute(
            "INSERT INTO workspaces (id, state, origin, parent, confirmed, created_at) \
             VALUES (?1, 2, 4, NULL, 0, ?2)",
            rusqlite::params![workspace.as_bytes().as_slice(), now.unix_seconds],
        )?;
        tx.execute(
            "UPDATE mails SET workspace = ?1 WHERE connection = ?2 AND mail = ?3",
            [
                workspace.as_bytes().as_slice(),
                connection.as_bytes().as_slice(),
                mail.as_bytes().as_slice(),
            ],
        )?;
        log::append(
            &tx,
            now.unix_seconds,
            &Entry::MailWorkspaceRegistered { workspace },
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Records, before it is provided, that a workspace is being given
    /// private content other than its triggering mail. For a workspace that
    /// was not made for a mail it changes nothing. The content may be
    /// provided only after this returned.
    pub fn record_other_content(&mut self, workspace: WorkspaceId, now: Now) -> Result<(), Denied> {
        let tx = self
            .db
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        workspace::live_state(&tx, workspace)?;
        let changed = tx.execute(
            "UPDATE mails SET used_other = 1 WHERE workspace = ?1 AND used_other = 0",
            [workspace.as_bytes().as_slice()],
        )?;
        if changed == 1 {
            log::append(
                &tx,
                now.unix_seconds,
                &Entry::OtherContentUsed { workspace },
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Before a read: anything but the workspace's own triggering mail
    /// counts as other private content. The guard compares identifiers
    /// only.
    pub(crate) fn note_read(
        &mut self,
        workspace: WorkspaceId,
        connection: ConnectionId,
        mail: Option<MailId>,
        now: Now,
    ) -> Result<(), Denied> {
        let trigger: Option<(Vec<u8>, Vec<u8>)> = self
            .db
            .conn
            .query_row(
                "SELECT connection, mail FROM mails WHERE workspace = ?1",
                [workspace.as_bytes().as_slice()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let Some((trigger_connection, trigger_mail)) = trigger else {
            return Ok(());
        };
        let own = trigger_connection == connection.as_bytes()
            && mail.is_some_and(|mail| trigger_mail == mail.as_bytes());
        if own {
            Ok(())
        } else {
            self.record_other_content(workspace, now)
        }
    }

    /// The user opened an automatic reply in full, in a console that was
    /// signed in. Until then, no further automatic reply goes to that
    /// address.
    pub fn auto_reply_seen(&mut self, external: ExternalId, now: Now) -> Result<(), Denied> {
        let tx = self
            .db
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let seen: Option<Option<i64>> = tx
            .query_row(
                "SELECT seen_at FROM auto_replies WHERE external = ?1",
                [external.as_bytes().as_slice()],
                |row| row.get(0),
            )
            .optional()?;
        match seen {
            None => return Err(Denied::UnknownExternal),
            Some(Some(_)) => return Ok(()),
            Some(None) => {}
        }
        tx.execute(
            "UPDATE auto_replies SET seen_at = ?1 WHERE external = ?2",
            rusqlite::params![now.unix_seconds, external.as_bytes().as_slice()],
        )?;
        log::append(&tx, now.unix_seconds, &Entry::AutoReplySeen { external })?;
        tx.commit()?;
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
mod tests {
    use super::*;
    use crate::action::tests::{WS, card_in, ready, submission};
    use crate::action::{Reason, Source, Submission, Verdict, fingerprint};
    use crate::card::tests::decide;
    use crate::check::CheckResult;
    use crate::connection::tests::sign_and_act;
    use crate::db::tests::TempDir;
    use crate::external::{Basis, ExternalState};
    use crate::guard::tests::{Counter, at, reopen};
    use crate::ids::StartId;
    use crate::key::tests::TestDevice;
    use crate::message::Action;

    const MAIL_WS: WorkspaceId = WorkspaceId::from_bytes([5; 16]);
    const MAIL_ST: StartId = StartId::from_bytes([5; 16]);

    /// A reply to `message_id` at `to`.
    fn reply(to: &str, message_id: &str) -> Vec<u8> {
        format!(
            "{{\"bcc\":[],\"body\":\"Thanks.\",\"cc\":[],\"in_reply_to\":\"{message_id}\",\"subject\":\"Re: Hi\",\"to\":[\"{to}\"]}}"
        )
        .into_bytes()
    }

    fn mail(n: u8) -> MailId {
        MailId::from_bytes([n; 16])
    }

    fn message_id(n: u8) -> String {
        format!("<m{n}@example.com>")
    }

    struct World {
        guard: Guard<Counter>,
        device: TestDevice,
        connection: ConnectionId,
    }

    /// Approves a reply from `WS` to `to` and creates the grant under
    /// `option`.
    fn grant_for(world: &mut World, call: u8, to: &str, option: u64) -> Result<GrantId, Denied> {
        let params = reply(to, &message_id(0));
        let ask = submission(call, Some(world.connection), Operation::MailSend, &params);
        let card = card_in(world.guard.submit_action(&ask, at(4)).unwrap());
        decide(&mut world.guard, &world.device, card, true, 5).unwrap();
        create_from(world, card, option)
    }

    fn create_from(world: &mut World, card: CardId, option: u64) -> Result<GrantId, Denied> {
        let manifest = world.guard.card_manifest(card).unwrap().unwrap();
        let hash: [u8; 32] = sha2::Sha256::digest(&manifest).into();
        let action = Action::CreateGrant {
            card,
            manifest: hash,
            option,
        };
        sign_and_act(&mut world.guard, &world.device, action, 6)?;
        let id: Vec<u8> = world
            .guard
            .db
            .conn
            .query_row(
                "SELECT id FROM grants WHERE card = ?1",
                [card.as_bytes().as_slice()],
                |row| row.get(0),
            )
            .unwrap();
        Ok(GrantId::from_bytes(action::id16(id).unwrap()))
    }

    use sha2::Digest as _;

    /// A world with a reply grant to a@example.com under `option`.
    fn setup(dir: &TempDir, option: u64) -> (World, GrantId) {
        let (guard, device, connection) = ready(dir, true);
        let mut world = World {
            guard,
            device,
            connection,
        };
        let grant = grant_for(&mut world, 1, "a@example.com", option).unwrap();
        (world, grant)
    }

    /// A new mail from `sender` arrives, with its own workspace running.
    fn arrives(world: &mut World, n: u8, sender: &str) -> (WorkspaceId, StartId, bool) {
        let chance = world
            .guard
            .report_new_mail(
                world.connection,
                mail(n),
                &message_id(n),
                sender,
                true,
                at(7),
            )
            .unwrap();
        let workspace = WorkspaceId::from_bytes([0x50 + n; 16]);
        let start = StartId::from_bytes([0x50 + n; 16]);
        world
            .guard
            .register_mail_workspace(world.connection, mail(n), workspace, at(7))
            .unwrap();
        world.guard.register_start(workspace, start, at(7)).unwrap();
        (workspace, start, chance)
    }

    /// The model of `workspace` submits `params`.
    fn answer(
        world: &mut World,
        workspace: WorkspaceId,
        start: StartId,
        call: u8,
        params: &[u8],
    ) -> Verdict {
        let action = Submission {
            workspace,
            start,
            ..submission(call, Some(world.connection), Operation::MailSend, params)
        };
        world.guard.submit_action(&action, at(8)).unwrap()
    }

    fn allowed(verdict: Verdict) -> ExternalId {
        match verdict {
            Verdict::Allowed { external } => external,
            other @ (Verdict::Read(_)
            | Verdict::NeedsPrivate
            | Verdict::Denied(_)
            | Verdict::WaitForCheck
            | Verdict::Ask { .. }) => panic!("not allowed: {other:?}"),
        }
    }

    fn asked(verdict: Verdict) -> bool {
        matches!(verdict, Verdict::Ask { .. })
    }

    #[test]
    fn a_plain_reply_offers_two_grants_and_anything_else_none() {
        let dir = TempDir::new();
        let (guard, _, connection) = ready(&dir, true);
        let mut world = World {
            guard,
            device: TestDevice::new(1),
            connection,
        };
        let offers_of = |world: &mut World, call: u8, params: &[u8]| {
            let ask = submission(call, Some(world.connection), Operation::MailSend, params);
            let card = card_in(world.guard.submit_action(&ask, at(4)).unwrap());
            let manifest = world.guard.card_manifest(card).unwrap().unwrap();
            let Value::Object(members) = decode(&manifest, MANIFEST_DEPTH).unwrap() else {
                panic!("not an object");
            };
            match members.get(&Key::new("offers").unwrap()) {
                Some(Value::Array(items)) => items.len(),
                _ => panic!("no offers"),
            }
        };
        assert_eq!(
            offers_of(&mut world, 1, &reply("a@b\u{fc}cher.example", "<x@y>")),
            2
        );
        // Not a reply, a copy, two recipients: no offers.
        let not_reply = br#"{"bcc":[],"body":"x","cc":[],"subject":"s","to":["a@example.com"]}"#;
        let copy = br#"{"bcc":[],"body":"x","cc":["c@example.com"],"in_reply_to":"<x@y>","subject":"s","to":["a@example.com"]}"#;
        let two = br#"{"bcc":[],"body":"x","cc":[],"in_reply_to":"<x@y>","subject":"s","to":["a@example.com","b@example.com"]}"#;
        for (n, params) in [(2, not_reply.as_slice()), (3, copy), (4, two)] {
            assert_eq!(offers_of(&mut world, n, params), 0);
        }
        // The address offered is the ASCII form.
        let params = reply("a@b\u{fc}cher.example", "<x@y>");
        let ask = submission(9, Some(connection), Operation::MailSend, &params);
        let card = card_in(world.guard.submit_action(&ask, at(4)).unwrap());
        let manifest =
            String::from_utf8(world.guard.card_manifest(card).unwrap().unwrap()).unwrap();
        assert!(manifest.contains("\"address\":\"a@xn--bcher-kva.example\""));
    }

    #[test]
    fn a_grant_is_created_once_from_an_approved_card() {
        let dir = TempDir::new();
        let (guard, device, connection) = ready(&dir, true);
        let mut world = World {
            guard,
            device,
            connection,
        };
        let params = reply("a@example.com", "<x@y>");
        let ask = submission(1, Some(connection), Operation::MailSend, &params);
        let card = card_in(world.guard.submit_action(&ask, at(4)).unwrap());
        // Not approved yet.
        assert_eq!(
            create_from(&mut world, card, 1),
            Err(Denied::CardNotApproved)
        );
        decide(&mut world.guard, &world.device, card, true, 5).unwrap();
        // An offer the card doesn't make, and another manifest's hash.
        assert_eq!(create_from(&mut world, card, 3), Err(Denied::NotOffered));
        let signer = world.device.key.device_id();
        let other = Action::CreateGrant {
            card,
            manifest: [7; 32],
            option: 1,
        };
        assert_eq!(
            world.guard.request_nonce(signer, other, at(6)),
            Err(Denied::NotOffered)
        );
        let grant = create_from(&mut world, card, 2).unwrap();
        let kept = world.guard.grant(grant).unwrap().unwrap();
        assert_eq!(
            (kept.address.as_str(), kept.scope, kept.card, kept.revoked),
            ("a@example.com", Scope::OtherContent, card, false)
        );
        // The same card makes no second grant, under either offer.
        for option in [1, 2] {
            assert_eq!(
                create_from(&mut world, card, option),
                Err(Denied::GrantExists)
            );
        }
        // Another card for the same address: one grant per address.
        assert_eq!(
            grant_for(&mut world, 2, "a@example.com", 1),
            Err(Denied::GrantExists)
        );
        // After revoking, the old card still makes none; a new card may.
        sign_and_act(
            &mut world.guard,
            &world.device,
            Action::RevokeGrant { grant },
            7,
        )
        .unwrap();
        assert_eq!(create_from(&mut world, card, 1), Err(Denied::GrantExists));
        assert!(grant_for(&mut world, 3, "a@example.com", 1).is_ok());
        // A rejected card makes none.
        let params = reply("b@example.com", "<x@y>");
        let ask = submission(4, Some(connection), Operation::MailSend, &params);
        let card = card_in(world.guard.submit_action(&ask, at(4)).unwrap());
        decide(&mut world.guard, &world.device, card, false, 5).unwrap();
        assert_eq!(
            create_from(&mut world, card, 1),
            Err(Denied::CardNotApproved)
        );

        let kinds: Vec<String> = world
            .guard
            .log_after(0)
            .unwrap()
            .iter()
            .map(|record| String::from_utf8(record.clone()).unwrap())
            .filter(|text| text.contains("\"kind\":\"grant-"))
            .collect();
        assert_eq!(kinds.len(), 3);
        assert!(kinds[0].contains("/grant-create/v1"));
        assert!(kinds.iter().all(|text| !text.contains("example.com")));
    }

    #[test]
    fn a_new_mail_gets_one_automatic_reply_from_its_own_workspace() {
        let dir = TempDir::new();
        let (mut world, grant) = setup(&dir, 1);
        let (ws, st, chance) = arrives(&mut world, 1, "a@example.com");
        assert!(chance);
        let params = reply("a@example.com", &message_id(1));

        // Another private workspace can't use the chance.
        assert!(asked(answer(
            &mut world,
            WS,
            crate::action::tests::ST,
            20,
            &params
        )));

        let external = allowed(answer(&mut world, ws, st, 1, &params));
        let kept = world.guard.external(external).unwrap().unwrap();
        assert_eq!(
            (kept.basis, kept.state),
            (Basis::Grant(grant), ExternalState::Waiting)
        );
        let content = world.guard.external_content(external).unwrap();
        assert!(content.auto_reply);
        assert_eq!(content.params, params);
        // The same call again: the same answer, also after a restart, which
        // voids the reply that hadn't started.
        assert_eq!(
            answer(&mut world, ws, st, 1, &params),
            Verdict::Allowed { external }
        );
        // Another call: the chance is used.
        assert!(asked(answer(&mut world, ws, st, 2, &params)));
        drop(world.guard);
        world.guard = reopen(&dir);
        assert_eq!(
            answer(&mut world, ws, st, 1, &params),
            Verdict::Allowed { external }
        );
        assert_eq!(
            world.guard.external(external).unwrap().unwrap().state,
            ExternalState::Void
        );
        assert!(asked(answer(&mut world, ws, st, 3, &params)));

        let used: Vec<String> = world
            .guard
            .log_after(0)
            .unwrap()
            .iter()
            .map(|record| String::from_utf8(record.clone()).unwrap())
            .filter(|text| text.contains("\"kind\":\"grant-used\""))
            .collect();
        assert_eq!(used.len(), 1);
        assert!(used[0].contains(&external.to_string()));
    }

    #[test]
    fn anything_beyond_the_grant_is_asked() {
        let dir = TempDir::new();
        let (mut world, _) = setup(&dir, 2);
        let (ws, st, _) = arrives(&mut world, 1, "a@example.com");
        let other_id = message_id(9);
        let beyond: [Vec<u8>; 4] = [
            reply("b@example.com", &message_id(1)),
            reply("a@example.com", &other_id),
            br#"{"bcc":[],"body":"x","cc":["c@example.com"],"in_reply_to":"<m1@example.com>","subject":"s","to":["a@example.com"]}"#.to_vec(),
            br#"{"bcc":["c@example.com"],"body":"x","cc":[],"in_reply_to":"<m1@example.com>","subject":"s","to":["a@example.com"]}"#.to_vec(),
        ];
        for (n, params) in beyond.iter().enumerate() {
            assert!(
                asked(answer(&mut world, ws, st, n as u8 + 1, params)),
                "{n}"
            );
        }
        // Not a reply at all.
        let new = br#"{"bcc":[],"body":"x","cc":[],"subject":"s","to":["a@example.com"]}"#;
        assert!(asked(answer(&mut world, ws, st, 10, new)));
        // A draft, or a program in the workspace.
        let params = reply("a@example.com", &message_id(1));
        let draft = Submission {
            workspace: ws,
            start: st,
            ..submission(
                11,
                Some(world.connection),
                Operation::MailSaveDraft,
                &params,
            )
        };
        assert!(asked(world.guard.submit_action(&draft, at(8)).unwrap()));
        let script = Submission {
            workspace: ws,
            start: st,
            source: Source::Script,
            ..submission(12, Some(world.connection), Operation::MailSend, &params)
        };
        assert_eq!(
            world.guard.submit_action(&script, at(8)),
            Ok(Verdict::Denied(Reason::ScriptMayNot))
        );
        // With an attachment.
        let id = world.guard.begin_upload(ws, st, "a.txt", 1, at(8)).unwrap();
        world.guard.upload_chunk(id, b"x").unwrap();
        world.guard.finish_upload(id).unwrap();
        let ids = [id];
        let with_file = Submission {
            workspace: ws,
            start: st,
            attachments: &ids,
            ..submission(13, Some(world.connection), Operation::MailSend, &params)
        };
        assert!(asked(world.guard.submit_action(&with_file, at(8)).unwrap()));
        // None of that used the chance.
        allowed(answer(&mut world, ws, st, 14, &params));
    }

    #[test]
    fn only_new_mail_that_the_connector_vouches_for_gets_a_chance() {
        let dir = TempDir::new();
        let (guard, device, connection) = ready(&dir, true);
        let mut world = World {
            guard,
            device,
            connection,
        };
        // Before the grant existed.
        let early = world
            .guard
            .report_new_mail(
                connection,
                mail(1),
                &message_id(1),
                "a@example.com",
                true,
                at(3),
            )
            .unwrap();
        assert!(!early);
        grant_for(&mut world, 1, "a@example.com", 1).unwrap();
        let report = |world: &mut World, n: u8, id: &str, from: &str, ok: bool| {
            world
                .guard
                .report_new_mail(world.connection, mail(n), id, from, ok, at(7))
                .unwrap()
        };
        assert!(!report(
            &mut world,
            2,
            &message_id(2),
            "a@example.com",
            false
        ));
        assert!(!report(
            &mut world,
            3,
            &message_id(3),
            "b@example.com",
            true
        ));
        assert!(!report(
            &mut world,
            4,
            &message_id(4),
            "A <a@example.com>",
            true
        ));
        assert!(!report(&mut world, 5, "not-an-id", "a@example.com", true));
        assert!(report(&mut world, 6, &message_id(6), "a@example.com", true));
        // The same mail again changes nothing; a second mail carrying the
        // same Message-ID gets no second chance.
        assert!(report(&mut world, 6, &message_id(6), "a@example.com", true));
        assert!(!report(
            &mut world,
            7,
            &message_id(6),
            "a@example.com",
            true
        ));
        // A mail with no chance keeps nothing of its content.
        let kept: i64 = world
            .guard
            .db
            .conn
            .query_row(
                "SELECT count(*) FROM mails WHERE message_id IS NOT NULL OR sender IS NOT NULL",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(kept, 1);
        // One workspace per mail.
        let ws = WorkspaceId::from_bytes([0x56; 16]);
        world
            .guard
            .register_mail_workspace(connection, mail(6), ws, at(8))
            .unwrap();
        assert_eq!(
            world.guard.register_mail_workspace(
                connection,
                mail(6),
                WorkspaceId::from_bytes([0x66; 16]),
                at(8)
            ),
            Err(Denied::MailTaken)
        );
        assert_eq!(
            world
                .guard
                .register_mail_workspace(connection, mail(2), ws, at(8)),
            Err(Denied::KnownWorkspace)
        );
        assert_eq!(
            world
                .guard
                .register_mail_workspace(connection, mail(99), MAIL_WS, at(8)),
            Err(Denied::UnknownMail)
        );
        assert_eq!(
            world.guard.workspace(ws).unwrap().unwrap().state,
            crate::workspace::State::Private
        );
    }

    #[test]
    fn the_previous_automatic_reply_is_seen_before_the_next_goes() {
        let dir = TempDir::new();
        let (mut world, _) = setup(&dir, 1);
        let (ws1, st1, _) = arrives(&mut world, 1, "a@example.com");
        let (ws2, st2, _) = arrives(&mut world, 2, "a@example.com");
        let first = allowed(answer(
            &mut world,
            ws1,
            st1,
            1,
            &reply("a@example.com", &message_id(1)),
        ));
        let second = reply("a@example.com", &message_id(2));
        let card = answer(&mut world, ws2, st2, 1, &second);
        assert!(asked(card));
        world.guard.auto_reply_seen(first, at(9)).unwrap();
        world.guard.auto_reply_seen(first, at(9)).unwrap();
        // That reply is a card now, and stays one: the same content while
        // its card is pending gets the card (the design's step 6 comes
        // before grants). The user approves or rejects it.
        assert_eq!(answer(&mut world, ws2, st2, 2, &second), card);
        // The next mail is answered automatically again.
        let (ws3, st3, _) = arrives(&mut world, 3, "a@example.com");
        allowed(answer(
            &mut world,
            ws3,
            st3,
            1,
            &reply("a@example.com", &message_id(3)),
        ));
        assert_eq!(
            world
                .guard
                .auto_reply_seen(ExternalId::from_bytes([9; 16]), at(9)),
            Err(Denied::UnknownExternal)
        );
    }

    #[test]
    fn a_reply_that_never_went_out_does_not_need_to_be_seen() {
        let dir = TempDir::new();
        let (mut world, _) = setup(&dir, 1);
        let (ws1, st1, _) = arrives(&mut world, 1, "a@example.com");
        let (ws2, st2, _) = arrives(&mut world, 2, "a@example.com");
        let first = allowed(answer(
            &mut world,
            ws1,
            st1,
            1,
            &reply("a@example.com", &message_id(1)),
        ));
        world.guard.void_external(first, at(9)).unwrap();
        allowed(answer(
            &mut world,
            ws2,
            st2,
            1,
            &reply("a@example.com", &message_id(2)),
        ));
    }

    #[test]
    fn other_private_content_ends_a_this_mail_grant_for_that_workspace() {
        let dir = TempDir::new();
        let (mut world, grant) = setup(&dir, 1);
        let (ws, st, _) = arrives(&mut world, 1, "a@example.com");
        let params = reply("a@example.com", &message_id(1));
        let connection = world.connection;
        // Reading its own mail is not other content.
        let read = |world: &mut World, call: u8, which: Option<MailId>| {
            let params = br#"{"mail":"x"}"#;
            let ask = Submission {
                workspace: ws,
                start: st,
                ..submission(call, Some(connection), Operation::MailRead, params)
            };
            let Verdict::Read(receipt) = world.guard.submit_action(&ask, at(8)).unwrap() else {
                panic!("no receipt");
            };
            let print = fingerprint(Some(connection), Operation::MailRead, params);
            let permit = world
                .guard
                .redeem_receipt(
                    receipt.id(),
                    connection,
                    Operation::MailRead,
                    print,
                    which,
                    at(8),
                )
                .unwrap();
            world
                .guard
                .report_check(permit.check(), [call; 32], CheckResult::Clean, at(8))
                .unwrap();
        };
        read(&mut world, 30, Some(mail(1)));
        // Any other mail is.
        read(&mut world, 31, Some(mail(2)));
        assert!(asked(answer(&mut world, ws, st, 1, &params)));
        let records: Vec<String> = world
            .guard
            .log_after(0)
            .unwrap()
            .iter()
            .map(|record| String::from_utf8(record.clone()).unwrap())
            .filter(|text| text.contains("\"kind\":\"other-content-used\""))
            .collect();
        assert_eq!(records.len(), 1);
        // Recorded for good.
        assert!(
            world
                .guard
                .db
                .conn
                .execute("UPDATE mails SET used_other = 0", [])
                .is_err()
        );

        // A grant that allows other content doesn't mind. It needs a
        // grant created after revoking the narrow one, and a new mail.
        sign_and_act(
            &mut world.guard,
            &world.device,
            Action::RevokeGrant { grant },
            9,
        )
        .unwrap();
        grant_for(&mut world, 2, "a@example.com", 2).unwrap();
        let (ws2, st2, _) = arrives(&mut world, 2, "a@example.com");
        world.guard.record_other_content(ws2, at(9)).unwrap();
        allowed(answer(
            &mut world,
            ws2,
            st2,
            1,
            &reply("a@example.com", &message_id(2)),
        ));
        // A workspace not made for a mail is not affected by recording.
        world.guard.record_other_content(WS, at(9)).unwrap();
        let _ = MAIL_ST;
    }

    #[test]
    fn narrowing_applies_at_once_and_widening_reaches_only_later_mail() {
        let dir = TempDir::new();
        let (mut world, grant) = setup(&dir, 2);
        let (ws, st, _) = arrives(&mut world, 1, "a@example.com");
        world.guard.record_other_content(ws, at(8)).unwrap();
        sign_and_act(
            &mut world.guard,
            &world.device,
            Action::NarrowGrant { grant },
            8,
        )
        .unwrap();
        assert_eq!(
            world.guard.grant(grant).unwrap().unwrap().scope,
            Scope::ThisMail
        );
        assert!(asked(answer(
            &mut world,
            ws,
            st,
            1,
            &reply("a@example.com", &message_id(1))
        )));
        // Narrow already; and widening is refused by the database itself.
        let signer = world.device.key.device_id();
        assert_eq!(
            world
                .guard
                .request_nonce(signer, Action::NarrowGrant { grant }, at(9)),
            Err(Denied::AlreadyNarrow)
        );
        assert!(
            world
                .guard
                .db
                .conn
                .execute("UPDATE grants SET scope = 1", [])
                .is_err()
        );

        // A mail that came under a narrow grant keeps the narrow scope when
        // a wide grant follows.
        let dir = TempDir::new();
        let (mut world, narrow) = setup(&dir, 1);
        let (ws, st, _) = arrives(&mut world, 1, "a@example.com");
        sign_and_act(
            &mut world.guard,
            &world.device,
            Action::RevokeGrant { grant: narrow },
            8,
        )
        .unwrap();
        grant_for(&mut world, 2, "a@example.com", 2).unwrap();
        world.guard.record_other_content(ws, at(9)).unwrap();
        assert!(asked(answer(
            &mut world,
            ws,
            st,
            1,
            &reply("a@example.com", &message_id(1))
        )));
    }

    #[test]
    fn revoking_voids_the_chances_and_the_replies_that_have_not_started() {
        let dir = TempDir::new();
        let (mut world, grant) = setup(&dir, 1);
        let (ws1, st1, _) = arrives(&mut world, 1, "a@example.com");
        let (ws2, st2, _) = arrives(&mut world, 2, "a@example.com");
        let external = allowed(answer(
            &mut world,
            ws1,
            st1,
            1,
            &reply("a@example.com", &message_id(1)),
        ));
        sign_and_act(
            &mut world.guard,
            &world.device,
            Action::RevokeGrant { grant },
            9,
        )
        .unwrap();
        assert!(world.guard.grant(grant).unwrap().unwrap().revoked);
        assert_eq!(
            world.guard.external(external).unwrap().unwrap().state,
            ExternalState::Void
        );
        assert!(asked(answer(
            &mut world,
            ws2,
            st2,
            1,
            &reply("a@example.com", &message_id(2))
        )));
        // New mail after revoking gets no chance.
        let later = world
            .guard
            .report_new_mail(
                world.connection,
                mail(3),
                &message_id(3),
                "a@example.com",
                true,
                at(10),
            )
            .unwrap();
        assert!(!later);
        let signer = world.device.key.device_id();
        assert_eq!(
            world
                .guard
                .request_nonce(signer, Action::RevokeGrant { grant }, at(10)),
            Err(Denied::GrantRevoked)
        );
        assert!(
            world
                .guard
                .db
                .conn
                .execute("UPDATE grants SET revoked_at = NULL", [])
                .is_err()
        );
    }

    #[test]
    fn a_grant_waits_for_running_checks_and_asks_when_they_found_something() {
        let dir = TempDir::new();
        let (mut world, _) = setup(&dir, 1);
        let (ws, st, _) = arrives(&mut world, 1, "a@example.com");
        let params = reply("a@example.com", &message_id(1));
        let check = world.guard.register_content(ws, at(8)).unwrap();
        assert_eq!(
            answer(&mut world, ws, st, 1, &params),
            Verdict::WaitForCheck
        );
        // Waiting stored nothing: the same call later is decided afresh.
        world
            .guard
            .report_check(check, [1; 32], CheckResult::Failed, at(8))
            .unwrap();
        assert!(asked(answer(&mut world, ws, st, 1, &params)));

        let dir = TempDir::new();
        let (mut world, _) = setup(&dir, 1);
        let (ws, st, _) = arrives(&mut world, 1, "a@example.com");
        let check = world.guard.register_content(ws, at(8)).unwrap();
        assert_eq!(
            answer(&mut world, ws, st, 1, &params),
            Verdict::WaitForCheck
        );
        world
            .guard
            .report_check(check, [1; 32], CheckResult::Clean, at(8))
            .unwrap();
        allowed(answer(&mut world, ws, st, 1, &params));

        let dir = TempDir::new();
        let (mut world, _) = setup(&dir, 1);
        let (ws, st, _) = arrives(&mut world, 1, "a@example.com");
        let check = world.guard.register_content(ws, at(8)).unwrap();
        world
            .guard
            .report_check(check, [1; 32], CheckResult::Suspected, at(8))
            .unwrap();
        assert!(asked(answer(&mut world, ws, st, 1, &params)));
    }

    #[test]
    fn a_reply_under_a_revoked_grant_does_not_start_and_nothing_is_paused_through() {
        let dir = TempDir::new();
        let (mut world, _) = setup(&dir, 1);
        let (ws, st, _) = arrives(&mut world, 1, "a@example.com");
        let pause = world.guard.pause(at(8)).unwrap();
        assert_eq!(
            answer(
                &mut world,
                ws,
                st,
                1,
                &reply("a@example.com", &message_id(1))
            ),
            Verdict::Denied(Reason::Paused)
        );
        sign_and_act(&mut world.guard, &world.device, Action::Resume { pause }, 9).unwrap();
        let external = allowed(answer(
            &mut world,
            ws,
            st,
            1,
            &reply("a@example.com", &message_id(1)),
        ));
        world.guard.start_external(external, at(10)).unwrap();
        assert_eq!(
            world.guard.external(external).unwrap().unwrap().state,
            ExternalState::Started
        );
    }

    #[test]
    fn deleting_the_mails_workspace_ends_its_chance_and_forgets_the_mail() {
        let dir = TempDir::new();
        let (mut world, _) = setup(&dir, 1);
        let (ws, st, _) = arrives(&mut world, 1, "a@example.com");
        world.guard.end_start(ws, st, at(8)).unwrap();
        world.guard.delete_workspace(ws, at(8)).unwrap();
        let (message, sender, void): (Option<String>, Option<String>, i64) = world
            .guard
            .db
            .conn
            .query_row(
                "SELECT message_id, sender, void FROM mails WHERE workspace = ?1",
                [ws.as_bytes().as_slice()],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!((message, sender, void), (None, None, 1));
    }
}
