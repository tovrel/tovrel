//! Attachments.
//!
//! A file that is to be sent is stored with the guard **before** the action
//! that sends it is submitted. What the user approves and what is later
//! sent is that stored copy; changing the file in the workspace afterwards
//! changes nothing.
//!
//! - **The content arrives as bytes.** A program in the workspace reads the
//!   file and uploads it; no host service opens a path the agent names.
//! - The guard computes the SHA-256 while it receives. An upload that ends
//!   with another size than it declared is deleted, as is one that was
//!   still going on when the guard restarted.
//! - **An attachment belongs to the workspace that uploaded it.** Only that
//!   workspace can put it into an action, and into one action only.
//! - Name, size and hash are part of the action's fingerprint and of the
//!   card's manifest, so renaming a file makes it another action, and every
//!   attachment is on the card.
//! - **Space is reserved before anything is received.** Each workspace has
//!   its own allowance; when it is used up the upload is refused, with a
//!   reason, and what is already stored stays.
//! - Before an operation starts, the stored content is hashed again.
//! - The content is deleted when it can no longer be sent: the card was
//!   rejected or withdrawn, or the operation reached an end state. An
//!   unknown outcome is not sent again, so its content isn't kept either.
//!   An upload that was never put into an action is deleted when its
//!   workspace's start ends. Name, size and hash go when the workspace is
//!   deleted.
//!
//! Not here yet: the allowance has no source of its own (it is a setting
//! the installer will have to compute from the disk and the user's
//! choices), and it counts attachments only, not the text of actions and
//! cards. Content is read back in one piece. What a mail server accepts as
//! the size of a mail is for the connector to say.

use std::collections::BTreeMap;

use rusqlite::OptionalExtension;
use sha2::{Digest, Sha256};
use tovrel_manifest::{Int, Key, MAX_INT, Value};

use crate::action;
use crate::external::ExternalState;
use crate::guard::{Denied, Entropy, Guard, Now};
use crate::ids::{ActionId, AttachmentId, ExternalId, StartId, WorkspaceId};

/// An attachment as it is listed in a fingerprint and on a card.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listed {
    /// The file's name.
    pub name: String,
    /// Its size in bytes.
    pub size: u64,
    /// The SHA-256 of its content.
    pub sha256: [u8; 32],
}

fn hex(bytes: &[u8]) -> String {
    use core::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// The list as a value of the canonical encoding: an array of objects with
/// `name`, `sha256` and `size`. `None` only for a size the encoding can't
/// hold, which an upload never has.
pub(crate) fn list_value(list: &[Listed]) -> Option<Value> {
    let mut items = Vec::with_capacity(list.len());
    for listed in list {
        let mut object = BTreeMap::new();
        object.insert(Key::new("name")?, Value::Str(listed.name.clone()));
        object.insert(Key::new("sha256")?, Value::Str(hex(&listed.sha256)));
        object.insert(Key::new("size")?, Value::Int(Int::new(listed.size)?));
        items.push(Value::Object(object));
    }
    Some(Value::Array(items))
}

/// An upload in progress. Kept in memory: a restart ends it.
pub(crate) struct Upload {
    pub(crate) workspace: WorkspaceId,
    hasher: Sha256,
    received: u64,
    size: u64,
    next: i64,
}

/// A stored attachment, as far as an action needs it.
pub(crate) struct Resolved {
    pub(crate) listed: Listed,
    /// Whether it is in an action already.
    pub(crate) attached: bool,
}

/// Looks up attachments a workspace wants to put into an action, in the
/// order given. `None` unless every one exists, is complete, belongs to
/// this workspace and is named once.
pub(crate) fn resolve(
    conn: &rusqlite::Connection,
    workspace: WorkspaceId,
    ids: &[AttachmentId],
) -> Result<Option<Vec<Resolved>>, Denied> {
    let mut out = Vec::with_capacity(ids.len());
    for (index, id) in ids.iter().enumerate() {
        if ids.iter().take(index).any(|earlier| earlier == id) {
            return Ok(None);
        }
        type Row = (
            Vec<u8>,
            Option<String>,
            Option<i64>,
            Option<Vec<u8>>,
            i64,
            Option<Vec<u8>>,
        );
        let row: Option<Row> = conn
            .query_row(
                "SELECT workspace, name, size, sha256, complete, action \
                 FROM attachments WHERE id = ?1",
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
        let Some((owner, Some(name), Some(size), Some(sha256), 1, attached)) = row else {
            return Ok(None);
        };
        if owner != workspace.as_bytes() {
            return Ok(None);
        }
        out.push(Resolved {
            listed: Listed {
                name,
                size: u64::try_from(size).map_err(|_| Denied::Storage)?,
                sha256: <[u8; 32]>::try_from(sha256).map_err(|_| Denied::Storage)?,
            },
            attached: attached.is_some(),
        });
    }
    Ok(Some(out))
}

/// Puts attachments into an action, in this order.
pub(crate) fn attach(
    conn: &rusqlite::Connection,
    action: ActionId,
    ids: &[AttachmentId],
) -> Result<(), Denied> {
    for (position, id) in ids.iter().enumerate() {
        let changed = conn.execute(
            "UPDATE attachments SET action = ?1, position = ?2 WHERE id = ?3 AND action IS NULL",
            rusqlite::params![
                action.as_bytes().as_slice(),
                i64::try_from(position).map_err(|_| Denied::Storage)?,
                id.as_bytes().as_slice()
            ],
        )?;
        if changed != 1 {
            return Err(Denied::Storage);
        }
    }
    Ok(())
}

/// The attachments of an action, in order. `None` once their names have
/// been deleted.
pub(crate) fn listed(
    conn: &rusqlite::Connection,
    action: ActionId,
) -> Result<Option<Vec<Listed>>, Denied> {
    let mut statement = conn.prepare(
        "SELECT name, size, sha256 FROM attachments WHERE action = ?1 ORDER BY position",
    )?;
    let rows = statement.query_map([action.as_bytes().as_slice()], |row| {
        Ok((
            row.get::<_, Option<String>>(0)?,
            row.get::<_, Option<i64>>(1)?,
            row.get::<_, Option<Vec<u8>>>(2)?,
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (Some(name), Some(size), Some(sha256)) = row? else {
            return Ok(None);
        };
        out.push(Listed {
            name,
            size: u64::try_from(size).map_err(|_| Denied::Storage)?,
            sha256: <[u8; 32]>::try_from(sha256).map_err(|_| Denied::Storage)?,
        });
    }
    Ok(Some(out))
}

/// The identifiers of an action's attachments, in order.
fn ids_of(conn: &rusqlite::Connection, action: ActionId) -> Result<Vec<Vec<u8>>, Denied> {
    let mut statement =
        conn.prepare("SELECT id FROM attachments WHERE action = ?1 ORDER BY position")?;
    let rows = statement.query_map([action.as_bytes().as_slice()], |row| row.get(0))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// The stored content of one attachment, in order.
fn chunks(conn: &rusqlite::Connection, id: &[u8]) -> Result<Vec<Vec<u8>>, Denied> {
    let mut statement =
        conn.prepare("SELECT data FROM attachment_chunks WHERE attachment = ?1 ORDER BY seq")?;
    let rows = statement.query_map([id], |row| row.get(0))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// Whether the stored content of every attachment of an action still has
/// the size and hash that were approved.
pub(crate) fn intact(conn: &rusqlite::Connection, action: ActionId) -> Result<bool, Denied> {
    let Some(list) = listed(conn, action)? else {
        return Ok(false);
    };
    for (id, expected) in ids_of(conn, action)?.iter().zip(&list) {
        let mut hasher = Sha256::new();
        let mut size = 0u64;
        for chunk in chunks(conn, id)? {
            size = size.saturating_add(u64::try_from(chunk.len()).unwrap_or(u64::MAX));
            hasher.update(&chunk);
        }
        let hash: [u8; 32] = hasher.finalize().into();
        if size != expected.size || hash != expected.sha256 {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Deletes the content of an action's attachments and gives their space
/// back. Names, sizes and hashes stay.
pub(crate) fn drop_content(conn: &rusqlite::Connection, action: ActionId) -> Result<(), Denied> {
    conn.execute(
        "DELETE FROM attachment_chunks WHERE attachment IN \
         (SELECT id FROM attachments WHERE action = ?1)",
        [action.as_bytes().as_slice()],
    )?;
    conn.execute(
        "UPDATE attachments SET held = 0 WHERE action = ?1",
        [action.as_bytes().as_slice()],
    )?;
    Ok(())
}

/// Deletes, whole, what a workspace uploaded and never put into an action.
pub(crate) fn drop_unsubmitted(
    conn: &rusqlite::Connection,
    workspace: WorkspaceId,
) -> Result<(), Denied> {
    conn.execute(
        "DELETE FROM attachment_chunks WHERE attachment IN \
         (SELECT id FROM attachments WHERE workspace = ?1 AND action IS NULL)",
        [workspace.as_bytes().as_slice()],
    )?;
    conn.execute(
        "DELETE FROM attachments WHERE workspace = ?1 AND action IS NULL",
        [workspace.as_bytes().as_slice()],
    )?;
    Ok(())
}

/// Deletes everything a deleted workspace's attachments held: content,
/// names, sizes and hashes. The rows of those in actions stay, empty.
pub(crate) fn clear_workspace(
    conn: &rusqlite::Connection,
    workspace: WorkspaceId,
) -> Result<(), Denied> {
    drop_unsubmitted(conn, workspace)?;
    conn.execute(
        "DELETE FROM attachment_chunks WHERE attachment IN \
         (SELECT id FROM attachments WHERE workspace = ?1)",
        [workspace.as_bytes().as_slice()],
    )?;
    conn.execute(
        "UPDATE attachments SET name = NULL, size = NULL, sha256 = NULL, held = 0 \
         WHERE workspace = ?1",
        [workspace.as_bytes().as_slice()],
    )?;
    Ok(())
}

fn remove(conn: &rusqlite::Connection, id: AttachmentId) -> Result<(), Denied> {
    conn.execute(
        "DELETE FROM attachment_chunks WHERE attachment = ?1",
        [id.as_bytes().as_slice()],
    )?;
    conn.execute(
        "DELETE FROM attachments WHERE id = ?1 AND action IS NULL",
        [id.as_bytes().as_slice()],
    )?;
    Ok(())
}

impl<E: Entropy> Guard<E> {
    /// Begins an upload for a private workspace: checks the name, reserves
    /// `size` bytes of the workspace's allowance, and returns the
    /// identifier the content is sent under.
    pub fn begin_upload(
        &mut self,
        workspace: WorkspaceId,
        start: StartId,
        name: &str,
        size: u64,
        now: Now,
    ) -> Result<AttachmentId, Denied> {
        self.require_private(workspace, start)?;
        if !tovrel_ops::mail::is_attachment_name(name) {
            return Err(Denied::BadName);
        }
        if size > MAX_INT {
            return Err(Denied::BadUpload);
        }
        let held: i64 = self.db.conn.query_row(
            "SELECT COALESCE(SUM(held), 0) FROM attachments WHERE workspace = ?1",
            [workspace.as_bytes().as_slice()],
            |row| row.get(0),
        )?;
        let held = u64::try_from(held).map_err(|_| Denied::Storage)?;
        if held.saturating_add(size) > self.settings.attachment_space {
            return Err(Denied::NoSpace);
        }
        let mut id = [0u8; 16];
        if !self.entropy.fill(&mut id) {
            return Err(Denied::NoEntropy);
        }
        let id = AttachmentId::from_bytes(id);
        let size_stored = i64::try_from(size).map_err(|_| Denied::BadUpload)?;
        self.db.conn.execute(
            "INSERT INTO attachments (id, workspace, name, size, complete, held, created_at) \
             VALUES (?1, ?2, ?3, ?4, 0, ?4, ?5)",
            rusqlite::params![
                id.as_bytes().as_slice(),
                workspace.as_bytes().as_slice(),
                name,
                size_stored,
                now.unix_seconds
            ],
        )?;
        self.uploads.insert(
            id,
            Upload {
                workspace,
                hasher: Sha256::new(),
                received: 0,
                size,
                next: 0,
            },
        );
        Ok(id)
    }

    /// Receives the next bytes of an upload. More bytes than were declared
    /// end the upload and delete it.
    pub fn upload_chunk(&mut self, id: AttachmentId, data: &[u8]) -> Result<(), Denied> {
        let upload = self.uploads.get_mut(&id).ok_or(Denied::UnknownAttachment)?;
        let length = u64::try_from(data.len()).map_err(|_| Denied::BadUpload)?;
        let fits = upload
            .received
            .checked_add(length)
            .is_some_and(|total| total <= upload.size);
        if !fits {
            self.uploads.remove(&id);
            remove(&self.db.conn, id)?;
            return Err(Denied::BadUpload);
        }
        if data.is_empty() {
            return Ok(());
        }
        self.db.conn.execute(
            "INSERT INTO attachment_chunks (attachment, seq, data) VALUES (?1, ?2, ?3)",
            rusqlite::params![id.as_bytes().as_slice(), upload.next, data],
        )?;
        upload.hasher.update(data);
        upload.received = upload.received.saturating_add(length);
        upload.next = upload.next.saturating_add(1);
        Ok(())
    }

    /// Ends an upload and returns the SHA-256 of what was received. An
    /// upload that is shorter than it declared is deleted.
    pub fn finish_upload(&mut self, id: AttachmentId) -> Result<[u8; 32], Denied> {
        let upload = self.uploads.remove(&id).ok_or(Denied::UnknownAttachment)?;
        if upload.received != upload.size {
            remove(&self.db.conn, id)?;
            return Err(Denied::BadUpload);
        }
        let hash: [u8; 32] = upload.hasher.finalize().into();
        let changed = self.db.conn.execute(
            "UPDATE attachments SET sha256 = ?1, complete = 1 WHERE id = ?2 AND complete = 0",
            rusqlite::params![hash.as_slice(), id.as_bytes().as_slice()],
        )?;
        if changed != 1 {
            return Err(Denied::Storage);
        }
        Ok(hash)
    }

    /// Gives an upload up. What was received is deleted.
    pub fn abort_upload(&mut self, id: AttachmentId) -> Result<(), Denied> {
        self.uploads.remove(&id).ok_or(Denied::UnknownAttachment)?;
        remove(&self.db.conn, id)
    }

    /// The content of one attachment of an external operation, by its
    /// position in the list, for the connector that prepares or carries
    /// out the operation. Having it permits nothing.
    pub fn external_attachment(
        &self,
        external: ExternalId,
        position: usize,
    ) -> Result<Vec<u8>, Denied> {
        let kept = self.external(external)?.ok_or(Denied::UnknownExternal)?;
        match kept.state {
            ExternalState::Waiting | ExternalState::Started => {}
            ExternalState::Done
            | ExternalState::Failed
            | ExternalState::Unknown
            | ExternalState::Void => return Err(Denied::WrongExternalState),
        }
        let ids = ids_of(&self.db.conn, kept.action)?;
        let id = ids.get(position).ok_or(Denied::UnknownAttachment)?;
        Ok(chunks(&self.db.conn, id)?.concat())
    }

    /// At start: uploads that were not finished are gone.
    pub(crate) fn discard_incomplete(&mut self) -> Result<(), Denied> {
        self.db.conn.execute(
            "DELETE FROM attachment_chunks WHERE attachment IN \
             (SELECT id FROM attachments WHERE complete = 0)",
            [],
        )?;
        self.db
            .conn
            .execute("DELETE FROM attachments WHERE complete = 0", [])?;
        Ok(())
    }
}

/// Used by `action` when a rejected or withdrawn card's content goes.
pub(crate) fn drop_content_of_card(conn: &rusqlite::Connection, card: &[u8]) -> Result<(), Denied> {
    let action: Vec<u8> =
        conn.query_row("SELECT action FROM cards WHERE id = ?1", [card], |row| {
            row.get(0)
        })?;
    drop_content(conn, ActionId::from_bytes(action::id16(action)?))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
mod tests {
    use super::*;
    use crate::action::tests::{SEND, ST, WS, card_in, ready, submission};
    use crate::action::{Operation, Reason, Submission, Verdict, fingerprint};
    use crate::card::tests::decide;
    use crate::card::{Decision, MANIFEST_DEPTH};
    use crate::db::tests::TempDir;
    use crate::guard::tests::{Counter, at, reopen};
    use crate::workspace::Origin;
    use tovrel_manifest::decode;

    /// Uploads `content` in pieces of `piece` bytes.
    fn upload(
        guard: &mut Guard<Counter>,
        name: &str,
        content: &[u8],
        piece: usize,
    ) -> AttachmentId {
        let id = guard
            .begin_upload(WS, ST, name, content.len() as u64, at(4))
            .unwrap();
        for chunk in content.chunks(piece.max(1)) {
            guard.upload_chunk(id, chunk).unwrap();
        }
        let hash = guard.finish_upload(id).unwrap();
        assert_eq!(hash, <[u8; 32]>::from(Sha256::digest(content)));
        id
    }

    fn send<'a>(n: u8, mail: crate::ids::ConnectionId, ids: &'a [AttachmentId]) -> Submission<'a> {
        Submission {
            attachments: ids,
            ..submission(n, Some(mail), Operation::MailSend, SEND)
        }
    }

    fn count(guard: &Guard<Counter>, sql: &str) -> i64 {
        guard.db.conn.query_row(sql, [], |row| row.get(0)).unwrap()
    }

    const CHUNKS: &str = "SELECT count(*) FROM attachment_chunks";
    const ROWS: &str = "SELECT count(*) FROM attachments";
    const HELD: &str = "SELECT COALESCE(SUM(held), 0) FROM attachments";

    #[test]
    fn an_attachment_is_on_the_card_and_in_the_fingerprint() {
        let dir = TempDir::new();
        let (mut guard, _, mail) = ready(&dir, true);
        let content: Vec<u8> = (0..1000u32).map(|n| (n % 251) as u8).collect();
        let report = upload(&mut guard, "report.pdf", &content, 300);
        let notes = upload(&mut guard, "notes \u{4e2d}\u{6587}.txt", b"hello", 5);
        let ids = [report, notes];
        let card = card_in(guard.submit_action(&send(1, mail, &ids), at(5)).unwrap());

        let action = guard.card(card).unwrap().unwrap().action;
        let kept = guard.action(action).unwrap().unwrap();
        // Another fingerprint than the same mail without attachments.
        assert_ne!(
            kept.fingerprint,
            Some(fingerprint(Some(mail), Operation::MailSend, SEND))
        );
        // Every attachment is on the card: name, size and hash, in order.
        let manifest = guard.card_manifest(card).unwrap().unwrap();
        let Value::Object(members) = decode(&manifest, MANIFEST_DEPTH).unwrap() else {
            panic!("not an object");
        };
        let expected = list_value(&[
            Listed {
                name: "report.pdf".to_owned(),
                size: 1000,
                sha256: Sha256::digest(&content).into(),
            },
            Listed {
                name: "notes \u{4e2d}\u{6587}.txt".to_owned(),
                size: 5,
                sha256: Sha256::digest(b"hello").into(),
            },
        ])
        .unwrap();
        assert_eq!(
            members.get(&Key::new("attachments").unwrap()),
            Some(&expected)
        );

        // The same call again: the same card, though the attachments are
        // now in an action.
        assert_eq!(
            card_in(guard.submit_action(&send(1, mail, &ids), at(6)).unwrap()),
            card
        );
        // The same content under another name, or in another order, is
        // another action.
        let renamed = upload(&mut guard, "final.pdf", &content, 1000);
        let other = [renamed];
        let second = card_in(guard.submit_action(&send(2, mail, &other), at(6)).unwrap());
        assert_ne!(second, card);
        let a = upload(&mut guard, "a", b"1", 1);
        let b = upload(&mut guard, "b", b"2", 1);
        let (ab, ba) = ([a, b], [b, a]);
        let first = guard.submit_action(&send(3, mail, &ab), at(6)).unwrap();
        // The same two files again, in the other order, are uploaded anew.
        let a2 = upload(&mut guard, "a", b"1", 1);
        let b2 = upload(&mut guard, "b", b"2", 1);
        let _ = ba;
        let swapped = [b2, a2];
        let second = guard
            .submit_action(&send(4, mail, &swapped), at(6))
            .unwrap();
        assert_ne!(card_in(first), card_in(second));
    }

    #[test]
    fn an_upload_must_be_exactly_what_it_declared() {
        let dir = TempDir::new();
        let (mut guard, _, mail) = ready(&dir, true);
        // Too short.
        let id = guard.begin_upload(WS, ST, "a.txt", 10, at(4)).unwrap();
        guard.upload_chunk(id, b"12345").unwrap();
        assert_eq!(guard.finish_upload(id), Err(Denied::BadUpload));
        // Too long.
        let id = guard.begin_upload(WS, ST, "a.txt", 4, at(4)).unwrap();
        guard.upload_chunk(id, b"123").unwrap();
        assert_eq!(guard.upload_chunk(id, b"45"), Err(Denied::BadUpload));
        assert_eq!(guard.finish_upload(id), Err(Denied::UnknownAttachment));
        // Given up.
        let id = guard.begin_upload(WS, ST, "a.txt", 4, at(4)).unwrap();
        guard.upload_chunk(id, b"12").unwrap();
        guard.abort_upload(id).unwrap();
        // Nothing of the three is left, and none can be sent.
        assert_eq!((count(&guard, ROWS), count(&guard, CHUNKS)), (0, 0));
        assert_eq!(
            guard.submit_action(&send(1, mail, &[id]), at(5)),
            Ok(Verdict::Denied(Reason::BadAttachment))
        );
        // An upload that is still going on can't be sent either.
        let going = guard.begin_upload(WS, ST, "a.txt", 4, at(4)).unwrap();
        assert_eq!(
            guard.submit_action(&send(1, mail, &[going]), at(5)),
            Ok(Verdict::Denied(Reason::BadAttachment))
        );
        // An empty file is a file.
        let empty = upload(&mut guard, "empty", b"", 1);
        card_in(
            guard
                .submit_action(&send(2, mail, &[empty]), at(5))
                .unwrap(),
        );
        let nowhere = AttachmentId::from_bytes([9; 16]);
        assert_eq!(
            guard.upload_chunk(nowhere, b"x"),
            Err(Denied::UnknownAttachment)
        );
        assert_eq!(guard.abort_upload(nowhere), Err(Denied::UnknownAttachment));
    }

    #[test]
    fn a_name_is_a_plain_file_name() {
        let dir = TempDir::new();
        let (mut guard, _, _) = ready(&dir, true);
        for name in [
            "",
            "a/b.txt",
            "..\\b.txt",
            "/etc/passwd",
            "a\nb",
            "a\r\nContent-Type: text/html",
            "a\u{0}b",
            "invoice\u{202e}fdp.exe",
            "a\u{2028}b",
        ] {
            assert_eq!(
                guard.begin_upload(WS, ST, name, 1, at(4)),
                Err(Denied::BadName),
                "{name:?}"
            );
        }
        assert_eq!(count(&guard, ROWS), 0);
        for name in [
            "a.txt",
            "My report (final) v2.pdf",
            "\u{62a5}\u{544a}.docx",
            ".hidden",
        ] {
            assert!(guard.begin_upload(WS, ST, name, 1, at(4)).is_ok(), "{name}");
        }
    }

    #[test]
    fn only_the_uploading_workspace_can_send_it_and_only_once() {
        let dir = TempDir::new();
        let (mut guard, _, mail) = ready(&dir, true);
        let id = upload(&mut guard, "a.txt", b"mine", 4);
        let denied = Ok(Verdict::Denied(Reason::BadAttachment));

        // Another private workspace names it.
        let other = WorkspaceId::from_bytes([2; 16]);
        let start = StartId::from_bytes([2; 16]);
        guard
            .register_workspace(other, Origin::User { private: true }, at(4))
            .unwrap();
        guard.register_start(other, start, at(4)).unwrap();
        let ids = [id];
        let theirs = Submission {
            workspace: other,
            start,
            ..send(1, mail, &ids)
        };
        assert_eq!(guard.submit_action(&theirs, at(5)), denied);
        // Named twice in one action.
        assert_eq!(
            guard.submit_action(&send(1, mail, &[id, id]), at(5)),
            denied
        );
        // On an operation that carries no attachments.
        for operation in [Operation::MailSaveDraft, Operation::MailRead] {
            let action = Submission {
                operation,
                ..send(1, mail, &ids)
            };
            assert_eq!(guard.submit_action(&action, at(5)), denied, "{operation:?}");
        }
        // In a second action, after it went into a first.
        card_in(guard.submit_action(&send(1, mail, &ids), at(5)).unwrap());
        let changed =
            br#"{"bcc":[],"body":"Other.","cc":[],"subject":"Hi","to":["a@example.com"]}"#;
        let second = Submission {
            params: changed,
            ..send(2, mail, &ids)
        };
        assert_eq!(guard.submit_action(&second, at(5)), denied);
        // An open workspace has nothing to attach to.
        let open = WorkspaceId::from_bytes([3; 16]);
        let start = StartId::from_bytes([3; 16]);
        guard
            .register_workspace(open, Origin::User { private: false }, at(4))
            .unwrap();
        guard.register_start(open, start, at(4)).unwrap();
        assert_eq!(
            guard.begin_upload(open, start, "a.txt", 1, at(5)),
            Err(Denied::WrongState)
        );
        // Not the current start.
        assert_eq!(
            guard.begin_upload(WS, start, "a.txt", 1, at(5)),
            Err(Denied::WrongStart)
        );
    }

    #[test]
    fn a_workspace_has_its_own_space_and_gets_it_back() {
        let dir = TempDir::new();
        let (mut guard, device, mail) = ready(&dir, true);
        guard.settings.attachment_space = 1000;
        let big = upload(&mut guard, "big", &[7; 600], 100);
        // Reserved at the start of an upload, before a byte arrives.
        assert_eq!(
            guard.begin_upload(WS, ST, "more", 401, at(4)),
            Err(Denied::NoSpace)
        );
        let going = guard.begin_upload(WS, ST, "more", 400, at(4)).unwrap();
        assert_eq!(
            guard.begin_upload(WS, ST, "tiny", 1, at(4)),
            Err(Denied::NoSpace)
        );
        // What is stored stays, and another workspace is not affected.
        let other = WorkspaceId::from_bytes([2; 16]);
        let start = StartId::from_bytes([2; 16]);
        guard
            .register_workspace(other, Origin::User { private: true }, at(4))
            .unwrap();
        guard.register_start(other, start, at(4)).unwrap();
        assert!(
            guard
                .begin_upload(other, start, "theirs", 1000, at(4))
                .is_ok()
        );

        // Giving an upload up, and a rejected card, give space back.
        guard.abort_upload(going).unwrap();
        assert!(guard.begin_upload(WS, ST, "more", 400, at(4)).is_ok());
        let card = card_in(guard.submit_action(&send(1, mail, &[big]), at(5)).unwrap());
        assert_eq!(
            decide(&mut guard, &device, card, false, 6),
            Ok(Decision::Rejected)
        );
        assert!(guard.begin_upload(WS, ST, "again", 600, at(7)).is_ok());
        // A size the encoding can't hold is not an upload.
        assert_eq!(
            guard.begin_upload(WS, ST, "huge", MAX_INT + 1, at(7)),
            Err(Denied::BadUpload)
        );
    }

    #[test]
    fn what_is_sent_is_the_stored_copy_checked_again_before_it_starts() {
        let dir = TempDir::new();
        let (mut guard, device, mail) = ready(&dir, true);
        let content: Vec<u8> = (0..700u32).map(|n| (n % 97) as u8).collect();
        let id = upload(&mut guard, "data.bin", &content, 256);
        let card = card_in(guard.submit_action(&send(1, mail, &[id]), at(5)).unwrap());
        let Decision::Approved { external } = decide(&mut guard, &device, card, true, 6).unwrap()
        else {
            panic!("not approved");
        };
        let got = guard.external_content(external).unwrap();
        assert_eq!(got.attachments.len(), 1);
        assert_eq!(got.attachments[0].name, "data.bin");
        assert_eq!(guard.external_attachment(external, 0).unwrap(), content);
        assert_eq!(
            guard.external_attachment(external, 1),
            Err(Denied::UnknownAttachment)
        );

        // One byte of the stored copy changes: it does not start.
        guard
            .db
            .conn
            .execute(
                "UPDATE attachment_chunks SET data = zeroblob(length(data)) WHERE seq = 1",
                [],
            )
            .unwrap();
        assert_eq!(guard.start_external(external, at(7)), Err(Denied::Storage));
        assert_eq!(
            guard.external(external).unwrap().unwrap().state,
            ExternalState::Void
        );
        // Void: the content is gone and so is its hold on the space.
        assert_eq!((count(&guard, CHUNKS), count(&guard, HELD)), (0, 0));
        assert_eq!(
            guard.external_attachment(external, 0),
            Err(Denied::WrongExternalState)
        );
    }

    #[test]
    fn content_is_kept_only_while_it_can_still_be_sent() {
        let dir = TempDir::new();
        let (mut guard, device, mail) = ready(&dir, true);
        let id = upload(&mut guard, "a.txt", b"content", 3);
        let card = card_in(guard.submit_action(&send(1, mail, &[id]), at(5)).unwrap());
        let Decision::Approved { external } = decide(&mut guard, &device, card, true, 6).unwrap()
        else {
            panic!("not approved");
        };
        guard.start_external(external, at(7)).unwrap();
        // Started: the connector is reading it now.
        assert_eq!(guard.external_attachment(external, 0).unwrap(), b"content");
        guard
            .report_external(external, crate::external::Outcome::Unknown, at(8))
            .unwrap();
        // Unknown is not sent again.
        assert_eq!((count(&guard, CHUNKS), count(&guard, HELD)), (0, 0));
        // The name, size and hash are still in the task's record.
        assert_eq!(count(&guard, ROWS), 1);

        // An upload that never went into an action goes when the start ends,
        // and one that is going on ends with it.
        let loose = upload(&mut guard, "loose.txt", b"loose", 5);
        let going = guard.begin_upload(WS, ST, "going.txt", 9, at(8)).unwrap();
        guard.end_start(WS, ST, at(9)).unwrap();
        assert_eq!(count(&guard, ROWS), 1);
        assert_eq!(
            guard.upload_chunk(going, b"x"),
            Err(Denied::UnknownAttachment)
        );
        let _ = loose;
    }

    #[test]
    fn a_restart_ends_uploads_and_a_deleted_workspace_leaves_nothing() {
        let dir = TempDir::new();
        let (mut guard, _, mail) = ready(&dir, true);
        let marker = b"MARKER-a77ac4-THAT-MUST-NOT-REMAIN";
        let name = "NAME-a77ac4-THAT-MUST-NOT-REMAIN.txt";
        let id = upload(&mut guard, name, marker, marker.len());
        let card = card_in(guard.submit_action(&send(1, mail, &[id]), at(5)).unwrap());
        let going = guard.begin_upload(WS, ST, "going.txt", 9, at(5)).unwrap();
        guard.upload_chunk(going, b"1234").unwrap();
        drop(guard);

        let mut guard = reopen(&dir);
        assert_eq!(
            guard.upload_chunk(going, b"5"),
            Err(Denied::UnknownAttachment)
        );
        assert_eq!(count(&guard, ROWS), 1);
        assert!(guard.card_manifest(card).unwrap().is_some());

        let contains = |needle: &[u8]| {
            ["guard.db", "guard.db-wal"].iter().any(|file| {
                std::fs::read(dir.0.join(file))
                    .map(|bytes| bytes.windows(needle.len()).any(|w| w == needle))
                    .unwrap_or(false)
            })
        };
        let hash: [u8; 32] = Sha256::digest(marker).into();
        assert!(contains(marker) && contains(name.as_bytes()) && contains(&hash));
        guard.end_start(WS, ST, at(6)).unwrap();
        guard.delete_workspace(WS, at(6)).unwrap();
        assert!(!contains(marker), "content still in the files");
        assert!(!contains(name.as_bytes()), "name still in the files");
        assert!(!contains(&hash), "hash still in the files");
        assert_eq!((count(&guard, CHUNKS), count(&guard, HELD)), (0, 0));
    }
}
