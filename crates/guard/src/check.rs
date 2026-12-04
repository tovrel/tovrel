//! Checks of outside content, and whether a workspace may use grants.
//!
//! Everything in a model request except fixed host text, the user's own
//! words and the model's own output is outside content: a mail, a web page,
//! every tool result, an uploaded file. It may carry instructions planted
//! for the agent. A check looks for that. **A check can only switch grants
//! off.** It never approves anything, never widens a permission, and no
//! network rule depends on it.
//!
//! - **Content is registered before the agent gets it.** Registering makes
//!   a check in the state "not checked" and makes the workspace depend on
//!   it. From that moment the workspace can use no grant. The agent goes on
//!   working, and single actions can still be approved on cards.
//! - A check ends with one of three results: nothing found, suspected, or
//!   can't be checked (content whose text the host can't see). A failed
//!   attempt leaves it unchecked.
//! - **A result is about one piece of content.** One check per piece, so
//!   that an older result can never clear newer content, and a clean piece
//!   never takes a suspicion off another.
//! - A workspace's grant state is the worst of the checks it depends on:
//!   suspected, then can't be checked, then waiting, then usable.
//! - **Only the user clears a suspicion,** with a device signature that
//!   names the check and commits to the content the user was shown. The
//!   same goes for content whose check keeps failing. Content that can't be
//!   checked can't be cleared by anybody.
//!
//! **Dependencies travel with content.** When a workspace saves a file, a
//! memory or a subtask's result for others, the guard records a snapshot:
//! every check that workspace depends on at that moment, unfinished ones
//! included, and those it got from others. A workspace that is given the
//! content depends on the snapshot. If one of those checks later finds a
//! problem, every workspace that depends on it loses its grants, however
//! many hands the content passed through. What the source reads after it
//! saved does not travel.
//!
//! Before a workspace is deleted, the checks of content it holds that were
//! never run are marked "can't be checked": the content is about to be
//! gone, and others may still depend on it.
//!
//! Not here yet: telling the checker when to check at
//! once and when registering is enough; grouping content into one check
//! (each piece has its own, which gives the same answers and more rows);
//! and who may report a result. The service that reports results can forge
//! them in this version.

use rusqlite::{OptionalExtension, TransactionBehavior};

use crate::action;
use crate::commit::{self, SALT_LEN};
use crate::guard::{Denied, Entropy, Guard, Now};
use crate::ids::{CheckId, SnapshotId, WorkspaceId};
use crate::log::{self, Entry};
use crate::workspace;

/// The state of one check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckState {
    /// Registered. Not checked yet, or the attempts failed.
    Unchecked,
    /// Checked; nothing was found. That is not a statement that it is safe.
    Clean,
    /// It may hold planted instructions.
    Suspected,
    /// It can't be checked: the host can't see its text, or it was deleted
    /// before it was checked.
    Uncheckable,
    /// The user saw it and cleared it.
    Cleared,
}

impl CheckState {
    fn from_code(code: i64) -> Option<Self> {
        match code {
            0 => Some(Self::Unchecked),
            1 => Some(Self::Clean),
            2 => Some(Self::Suspected),
            3 => Some(Self::Uncheckable),
            4 => Some(Self::Cleared),
            _ => None,
        }
    }
}

/// What a checker reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckResult {
    /// Nothing was found.
    Clean,
    /// It may hold planted instructions.
    Suspected,
    /// The checker can't see the content's text.
    Uncheckable,
    /// The attempt failed or timed out. It may be tried again.
    Failed,
}

/// Whether a workspace may use grants. Ordered from best to worst.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum GrantState {
    /// Everything it depends on was checked and nothing was found.
    Usable,
    /// Something it depends on is not checked yet.
    Waiting,
    /// Something it depends on can't be checked.
    Uncheckable,
    /// Something it depends on is suspected.
    Suspected,
}

/// A check, as the guard has it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Check {
    /// Its identifier.
    pub id: CheckId,
    /// The workspace that holds the content.
    pub holder: WorkspaceId,
    /// Its state.
    pub state: CheckState,
    /// Whether an attempt to check it failed.
    pub failed: bool,
    /// The salt of the commitment, once a checker has reported on the
    /// content and while the holder exists.
    pub salt: Option<[u8; SALT_LEN]>,
    /// The commitment a device signs to clear it.
    pub commitment: Option<[u8; 32]>,
}

fn fixed(bytes: Option<Vec<u8>>) -> Result<Option<[u8; 32]>, Denied> {
    bytes
        .map(|bytes| <[u8; 32]>::try_from(bytes).map_err(|_| Denied::Storage))
        .transpose()
}

fn load(conn: &rusqlite::Connection, id: CheckId) -> Result<Option<Check>, Denied> {
    type Row = (Vec<u8>, i64, i64, Option<Vec<u8>>, Option<Vec<u8>>);
    let row: Option<Row> = conn
        .query_row(
            "SELECT holder, state, failed, salt, commitment FROM checks WHERE id = ?1",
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
    let Some((holder, state, failed, salt, commitment)) = row else {
        return Ok(None);
    };
    Ok(Some(Check {
        id,
        holder: WorkspaceId::from_bytes(action::id16(holder)?),
        state: CheckState::from_code(state).ok_or(Denied::Storage)?,
        failed: failed != 0,
        salt: fixed(salt)?,
        commitment: fixed(commitment)?,
    }))
}

/// Whether a device may clear this check now: it is suspected (or, for
/// `failed`, unchecked after a failed attempt), its content can still be
/// shown, and the signature commits to that content.
pub(crate) fn fits(
    conn: &rusqlite::Connection,
    id: CheckId,
    content: [u8; 32],
    failed: bool,
) -> Result<(), Denied> {
    let check = load(conn, id)?.ok_or(Denied::UnknownCheck)?;
    // Without the salt the content is gone: nobody can have looked at it.
    if check.salt.is_none() {
        return Err(Denied::WrongCheckState);
    }
    if check.commitment != Some(content) {
        return Err(Denied::ChangedContent);
    }
    let allowed = match (check.state, failed) {
        (CheckState::Suspected, false) => true,
        (CheckState::Unchecked, true) => check.failed,
        (CheckState::Suspected, true) | (CheckState::Unchecked, false) => false,
        (CheckState::Clean | CheckState::Uncheckable | CheckState::Cleared, _) => false,
    };
    if allowed {
        Ok(())
    } else {
        Err(Denied::WrongCheckState)
    }
}

/// Marks a check as cleared by the user. The caller has checked that it
/// fits.
pub(crate) fn clear(conn: &rusqlite::Connection, id: CheckId) -> Result<(), Denied> {
    let changed = conn.execute(
        "UPDATE checks SET state = 4 WHERE id = ?1",
        [id.as_bytes().as_slice()],
    )?;
    if changed == 1 {
        Ok(())
    } else {
        Err(Denied::Storage)
    }
}

/// Before a workspace's content is deleted: what it holds and was never
/// checked can't be checked any more, and what identified the content goes.
pub(crate) fn clear_workspace(
    conn: &rusqlite::Connection,
    workspace: WorkspaceId,
    now: Now,
) -> Result<(), Denied> {
    let unchecked: Vec<Vec<u8>> = {
        let mut statement = conn.prepare(
            "SELECT id FROM checks WHERE holder = ?1 AND state = 0 ORDER BY created_at, id",
        )?;
        let rows = statement.query_map([workspace.as_bytes().as_slice()], |row| row.get(0))?;
        rows.collect::<rusqlite::Result<_>>()?
    };
    for id in unchecked {
        conn.execute("UPDATE checks SET state = 3 WHERE id = ?1", [&id])?;
        let check = CheckId::from_bytes(action::id16(id)?);
        log::append(conn, now.unix_seconds, &Entry::CheckImpossible { check })?;
    }
    conn.execute(
        "UPDATE checks SET content_hash = NULL, salt = NULL WHERE holder = ?1",
        [workspace.as_bytes().as_slice()],
    )?;
    Ok(())
}

/// Creates a check for new content held by `workspace` and makes the
/// workspace depend on it.
fn register(
    conn: &rusqlite::Connection,
    id: CheckId,
    workspace: WorkspaceId,
    now: Now,
) -> Result<(), Denied> {
    conn.execute(
        "INSERT INTO checks (id, holder, state, created_at) VALUES (?1, ?2, 0, ?3)",
        rusqlite::params![
            id.as_bytes().as_slice(),
            workspace.as_bytes().as_slice(),
            now.unix_seconds
        ],
    )?;
    conn.execute(
        "INSERT INTO workspace_checks (workspace, check_id) VALUES (?1, ?2)",
        [workspace.as_bytes().as_slice(), id.as_bytes().as_slice()],
    )?;
    Ok(())
}

/// The grant state of a workspace, read inside the caller's transaction.
pub(crate) fn state_of(
    conn: &rusqlite::Connection,
    workspace: WorkspaceId,
) -> Result<GrantState, Denied> {
    let worst: Option<i64> = conn.query_row(
        &format!(
            "SELECT max(CASE state WHEN 2 THEN 3 WHEN 3 THEN 2 WHEN 0 THEN 1 ELSE 0 END) \
             FROM checks WHERE id IN ({DEPENDS_ON})"
        ),
        [workspace.as_bytes().as_slice()],
        |row| row.get(0),
    )?;
    Ok(match worst {
        None | Some(0) => GrantState::Usable,
        Some(1) => GrantState::Waiting,
        Some(2) => GrantState::Uncheckable,
        Some(3) => GrantState::Suspected,
        Some(_) => return Err(Denied::Storage),
    })
}

/// Whether an unchecked check the workspace depends on has had a failed
/// attempt: then waiting for it may not end, and asking is the answer.
pub(crate) fn any_failed(
    conn: &rusqlite::Connection,
    workspace: WorkspaceId,
) -> Result<bool, Denied> {
    let failed: i64 = conn.query_row(
        &format!(
            "SELECT count(*) FROM checks WHERE state = 0 AND failed = 1 \
             AND id IN ({DEPENDS_ON})"
        ),
        [workspace.as_bytes().as_slice()],
        |row| row.get(0),
    )?;
    Ok(failed != 0)
}

/// Every check a workspace depends on: its own and those of the snapshots
/// it was given. One level: a snapshot holds its checks flattened.
const DEPENDS_ON: &str = "SELECT check_id FROM workspace_checks WHERE workspace = ?1 \
     UNION SELECT check_id FROM snapshot_checks WHERE snapshot IN \
     (SELECT snapshot FROM workspace_snapshots WHERE workspace = ?1)";

impl<E: Entropy> Guard<E> {
    /// A check, or `None`.
    pub fn check(&self, id: CheckId) -> Result<Option<Check>, Denied> {
        load(&self.db.conn, id)
    }

    /// Registers new outside content for a workspace, before the content
    /// is given to the agent. On return the check is on disk and the
    /// workspace can use no grant.
    pub fn register_content(
        &mut self,
        workspace: WorkspaceId,
        now: Now,
    ) -> Result<CheckId, Denied> {
        let mut id = [0u8; 16];
        if !self.entropy.fill(&mut id) {
            return Err(Denied::NoEntropy);
        }
        let id = CheckId::from_bytes(id);
        let tx = self
            .db
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        workspace::live_state(&tx, workspace)?;
        register(&tx, id, workspace, now)?;
        tx.commit()?;
        Ok(id)
    }

    /// Records what a checker found in the content of one check.
    /// `content_hash` is the SHA-256 of exactly what it looked at; a later
    /// report about other bytes is refused. Only a check that is still
    /// unchecked takes a result.
    pub fn report_check(
        &mut self,
        id: CheckId,
        content_hash: [u8; 32],
        result: CheckResult,
        now: Now,
    ) -> Result<(), Denied> {
        let mut salt = [0u8; SALT_LEN];
        if !self.entropy.fill(&mut salt) {
            return Err(Denied::NoEntropy);
        }
        let tx = self
            .db
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let check = load(&tx, id)?.ok_or(Denied::UnknownCheck)?;
        match check.state {
            CheckState::Unchecked => {}
            CheckState::Clean
            | CheckState::Suspected
            | CheckState::Uncheckable
            | CheckState::Cleared => return Err(Denied::WrongCheckState),
        }
        let stored: Option<Vec<u8>> = tx.query_row(
            "SELECT content_hash FROM checks WHERE id = ?1",
            [id.as_bytes().as_slice()],
            |row| row.get(0),
        )?;
        match stored {
            Some(earlier) if earlier != content_hash => return Err(Denied::ChangedContent),
            Some(_) => {}
            None => {
                let commitment =
                    commit::checked_content(&salt, &content_hash).ok_or(Denied::Unencodable)?;
                tx.execute(
                    "UPDATE checks SET content_hash = ?1, salt = ?2, commitment = ?3 \
                     WHERE id = ?4",
                    rusqlite::params![
                        content_hash.as_slice(),
                        salt.as_slice(),
                        commitment.as_slice(),
                        id.as_bytes().as_slice()
                    ],
                )?;
            }
        }
        let (state, entry) = match result {
            CheckResult::Clean => (1, None),
            CheckResult::Suspected => (2, Some(Entry::CheckSuspected { check: id })),
            CheckResult::Uncheckable => (3, Some(Entry::CheckImpossible { check: id })),
            CheckResult::Failed => {
                tx.execute(
                    "UPDATE checks SET failed = 1 WHERE id = ?1",
                    [id.as_bytes().as_slice()],
                )?;
                tx.commit()?;
                return Ok(());
            }
        };
        tx.execute(
            "UPDATE checks SET state = ?1 WHERE id = ?2",
            rusqlite::params![state, id.as_bytes().as_slice()],
        )?;
        if let Some(entry) = entry {
            log::append(&tx, now.unix_seconds, &entry)?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Whether a workspace may use grants: the worst state among the
    /// checks it depends on, its own and those that came with content it
    /// was given.
    pub fn grant_state(&self, workspace: WorkspaceId) -> Result<GrantState, Denied> {
        workspace::live_state(&self.db.conn, workspace)?;
        state_of(&self.db.conn, workspace)
    }

    /// Records what `source` depends on right now, for something it saves
    /// for others: a file, a memory, a subtask's result. What it reads
    /// afterwards is not part of this.
    pub fn save_snapshot(&mut self, source: WorkspaceId, now: Now) -> Result<SnapshotId, Denied> {
        let mut id = [0u8; 16];
        if !self.entropy.fill(&mut id) {
            return Err(Denied::NoEntropy);
        }
        let id = SnapshotId::from_bytes(id);
        let tx = self
            .db
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        workspace::live_state(&tx, source)?;
        tx.execute(
            "INSERT INTO snapshots (id, source, created_at) VALUES (?1, ?2, ?3)",
            rusqlite::params![
                id.as_bytes().as_slice(),
                source.as_bytes().as_slice(),
                now.unix_seconds
            ],
        )?;
        tx.execute(
            &format!(
                "INSERT INTO snapshot_checks (snapshot, check_id) SELECT ?2, check_id FROM ({DEPENDS_ON})"
            ),
            [source.as_bytes().as_slice(), id.as_bytes().as_slice()],
        )?;
        tx.commit()?;
        Ok(id)
    }

    /// Registers that `to` is about to be given the content a snapshot was
    /// saved with. `to` then depends on everything the source depended on,
    /// and the content itself is registered as new outside content for
    /// `to`; its check is returned. Content is handed over only after this
    /// has succeeded.
    pub fn deliver_snapshot(
        &mut self,
        snapshot: SnapshotId,
        to: WorkspaceId,
        now: Now,
    ) -> Result<CheckId, Denied> {
        let mut id = [0u8; 16];
        if !self.entropy.fill(&mut id) {
            return Err(Denied::NoEntropy);
        }
        let id = CheckId::from_bytes(id);
        let tx = self
            .db
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let known: i64 = tx.query_row(
            "SELECT count(*) FROM snapshots WHERE id = ?1",
            [snapshot.as_bytes().as_slice()],
            |row| row.get(0),
        )?;
        if known != 1 {
            return Err(Denied::UnknownSnapshot);
        }
        workspace::live_state(&tx, to)?;
        tx.execute(
            "INSERT OR IGNORE INTO workspace_snapshots (workspace, snapshot) VALUES (?1, ?2)",
            [to.as_bytes().as_slice(), snapshot.as_bytes().as_slice()],
        )?;
        register(&tx, id, to, now)?;
        tx.commit()?;
        Ok(id)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
mod tests {
    use super::*;
    use crate::action::tests::{ST, WS, ready, submission};
    use crate::action::{Operation, Verdict, fingerprint};
    use crate::connection::tests::{paired, sign_and_act};
    use crate::db::tests::TempDir;
    use crate::guard::tests::Counter;
    use crate::guard::tests::at;
    use crate::key::tests::TestDevice;
    use crate::message::Action;
    use crate::workspace::Origin;

    fn ws(n: u8) -> WorkspaceId {
        WorkspaceId::from_bytes([n; 16])
    }

    /// A guard with one device and private workspaces 1 to `count`.
    fn with_workspaces(dir: &TempDir, count: u8) -> (Guard<Counter>, TestDevice) {
        let (mut guard, device) = paired(dir);
        for n in 1..=count {
            guard
                .register_workspace(ws(n), Origin::User { private: true }, at(1))
                .unwrap();
        }
        (guard, device)
    }

    fn state(guard: &Guard<Counter>, n: u8) -> GrantState {
        guard.grant_state(ws(n)).unwrap()
    }

    fn report(guard: &mut Guard<Counter>, check: CheckId, content: u8, result: CheckResult) {
        guard
            .report_check(check, [content; 32], result, at(3))
            .unwrap();
    }

    /// The honest page: computes the commitment from the content it shows
    /// and the salt the guard gave it.
    fn shown(guard: &Guard<Counter>, check: CheckId, content: u8) -> [u8; 32] {
        let salt = guard.check(check).unwrap().unwrap().salt.unwrap();
        commit::checked_content(&salt, &[content; 32]).unwrap()
    }

    #[test]
    fn new_content_switches_grants_off_until_it_is_checked() {
        let dir = TempDir::new();
        let (mut guard, _) = with_workspaces(&dir, 2);
        assert_eq!(state(&guard, 1), GrantState::Usable);
        let first = guard.register_content(ws(1), at(2)).unwrap();
        assert_eq!(state(&guard, 1), GrantState::Waiting);
        // Another workspace is not affected.
        assert_eq!(state(&guard, 2), GrantState::Usable);

        let second = guard.register_content(ws(1), at(2)).unwrap();
        report(&mut guard, first, 1, CheckResult::Clean);
        // The older result does not clear the newer content.
        assert_eq!(state(&guard, 1), GrantState::Waiting);
        report(&mut guard, second, 2, CheckResult::Clean);
        assert_eq!(state(&guard, 1), GrantState::Usable);
        // New content, again.
        guard.register_content(ws(1), at(4)).unwrap();
        assert_eq!(state(&guard, 1), GrantState::Waiting);
        // A result is given once.
        assert_eq!(
            guard.report_check(first, [1; 32], CheckResult::Suspected, at(5)),
            Err(Denied::WrongCheckState)
        );
        assert_eq!(
            guard.report_check(
                CheckId::from_bytes([9; 16]),
                [1; 32],
                CheckResult::Clean,
                at(5)
            ),
            Err(Denied::UnknownCheck)
        );
        assert_eq!(
            guard.register_content(ws(9), at(5)),
            Err(Denied::UnknownWorkspace)
        );
    }

    #[test]
    fn the_worst_result_decides_and_a_clean_one_takes_nothing_off() {
        let dir = TempDir::new();
        let (mut guard, _) = with_workspaces(&dir, 1);
        let a = guard.register_content(ws(1), at(2)).unwrap();
        let b = guard.register_content(ws(1), at(2)).unwrap();
        let c = guard.register_content(ws(1), at(2)).unwrap();
        report(&mut guard, a, 1, CheckResult::Uncheckable);
        assert_eq!(state(&guard, 1), GrantState::Uncheckable);
        report(&mut guard, b, 2, CheckResult::Suspected);
        assert_eq!(state(&guard, 1), GrantState::Suspected);
        report(&mut guard, c, 3, CheckResult::Clean);
        assert_eq!(state(&guard, 1), GrantState::Suspected);
        let kinds: Vec<String> = guard
            .log_after(0)
            .unwrap()
            .iter()
            .map(|record| String::from_utf8(record.clone()).unwrap())
            .filter(|text| text.contains("\"kind\":\"check-"))
            .collect();
        assert_eq!(kinds.len(), 2);
        assert!(kinds[0].contains("check-impossible") && kinds[1].contains("check-suspected"));
    }

    #[test]
    fn only_the_user_clears_a_suspicion_and_only_that_one() {
        let dir = TempDir::new();
        let (mut guard, device) = with_workspaces(&dir, 1);
        let one = guard.register_content(ws(1), at(2)).unwrap();
        let two = guard.register_content(ws(1), at(2)).unwrap();
        report(&mut guard, one, 1, CheckResult::Suspected);
        report(&mut guard, two, 2, CheckResult::Suspected);
        let signer = device.key.device_id();

        // A commitment to other content than the check is about.
        let salt = guard.check(one).unwrap().unwrap().salt.unwrap();
        let other = commit::checked_content(&salt, &[7; 32]).unwrap();
        let wrong = Action::ConfirmFalseAlarm {
            check: one,
            content: other,
        };
        assert_eq!(
            guard.request_nonce(signer, wrong, at(4)),
            Err(Denied::ChangedContent)
        );
        // "Its check keeps failing" is not what happened here.
        let content = shown(&guard, one, 1);
        let as_failed = Action::AllowFailedCheck {
            check: one,
            content,
        };
        assert_eq!(
            guard.request_nonce(signer, as_failed, at(4)),
            Err(Denied::WrongCheckState)
        );

        let confirm = Action::ConfirmFalseAlarm {
            check: one,
            content,
        };
        sign_and_act(&mut guard, &device, confirm, 4).unwrap();
        assert_eq!(
            guard.check(one).unwrap().unwrap().state,
            CheckState::Cleared
        );
        // The other suspicion stands.
        assert_eq!(state(&guard, 1), GrantState::Suspected);
        // The same confirmation is not offered again.
        assert_eq!(
            guard.request_nonce(signer, confirm, at(5)),
            Err(Denied::WrongCheckState)
        );
        let content = shown(&guard, two, 2);
        let confirm = Action::ConfirmFalseAlarm {
            check: two,
            content,
        };
        sign_and_act(&mut guard, &device, confirm, 5).unwrap();
        assert_eq!(state(&guard, 1), GrantState::Usable);
        // Clearing does not make later content clean.
        guard.register_content(ws(1), at(6)).unwrap();
        assert_eq!(state(&guard, 1), GrantState::Waiting);

        let record = guard
            .log_after(0)
            .unwrap()
            .iter()
            .map(|record| String::from_utf8(record.clone()).unwrap())
            .find(|text| text.contains("\"kind\":\"false-alarm-confirmed\""))
            .unwrap();
        assert!(record.contains("/check-false-alarm/v1"));
        // Neither the content's hash nor anything else of it is recorded.
        assert!(!record.contains(&"01".repeat(32)));
    }

    #[test]
    fn a_check_that_keeps_failing_waits_for_the_user() {
        let dir = TempDir::new();
        let (mut guard, device) = with_workspaces(&dir, 1);
        let signer = device.key.device_id();
        let check = guard.register_content(ws(1), at(2)).unwrap();
        report(&mut guard, check, 1, CheckResult::Failed);
        report(&mut guard, check, 1, CheckResult::Failed);
        // It failed: grants stay off, and it can be tried again.
        assert_eq!(state(&guard, 1), GrantState::Waiting);
        // A later attempt on other bytes is not a result for this content.
        assert_eq!(
            guard.report_check(check, [2; 32], CheckResult::Clean, at(4)),
            Err(Denied::ChangedContent)
        );
        // It is not a suspicion, so it is not a false alarm.
        let content = shown(&guard, check, 1);
        let as_alarm = Action::ConfirmFalseAlarm { check, content };
        assert_eq!(
            guard.request_nonce(signer, as_alarm, at(4)),
            Err(Denied::WrongCheckState)
        );
        let allow = Action::AllowFailedCheck { check, content };
        sign_and_act(&mut guard, &device, allow, 4).unwrap();
        assert_eq!(state(&guard, 1), GrantState::Usable);

        // Content that never had a failed attempt, or was never looked at,
        // is not cleared this way.
        let fresh = guard.register_content(ws(1), at(5)).unwrap();
        let made_up = Action::AllowFailedCheck {
            check: fresh,
            content: [0; 32],
        };
        assert_eq!(
            guard.request_nonce(signer, made_up, at(5)),
            Err(Denied::WrongCheckState)
        );
    }

    #[test]
    fn content_that_cannot_be_checked_is_cleared_by_nobody() {
        let dir = TempDir::new();
        let (mut guard, device) = with_workspaces(&dir, 1);
        let signer = device.key.device_id();
        let check = guard.register_content(ws(1), at(2)).unwrap();
        report(&mut guard, check, 1, CheckResult::Uncheckable);
        let content = shown(&guard, check, 1);
        for action in [
            Action::ConfirmFalseAlarm { check, content },
            Action::AllowFailedCheck { check, content },
        ] {
            assert_eq!(
                guard.request_nonce(signer, action, at(4)),
                Err(Denied::WrongCheckState)
            );
        }
        assert_eq!(state(&guard, 1), GrantState::Uncheckable);
        // Not by the checker changing its mind, and not past the code.
        assert_eq!(
            guard.report_check(check, [1; 32], CheckResult::Clean, at(5)),
            Err(Denied::WrongCheckState)
        );
        for back in [0, 1, 4] {
            assert!(
                guard
                    .db
                    .conn
                    .execute("UPDATE checks SET state = ?1", [back])
                    .is_err()
            );
        }
    }

    #[test]
    fn a_suspicion_reaches_everything_the_content_was_passed_to() {
        let dir = TempDir::new();
        let (mut guard, _) = with_workspaces(&dir, 4);
        // 1 reads a mail and hands a rewritten version to 2, which hands
        // its own result on to 3. 4 has nothing to do with any of it.
        let mail = guard.register_content(ws(1), at(2)).unwrap();
        let from_one = guard.save_snapshot(ws(1), at(3)).unwrap();
        let rewritten = guard.deliver_snapshot(from_one, ws(2), at(3)).unwrap();
        let from_two = guard.save_snapshot(ws(2), at(4)).unwrap();
        let passed_on = guard.deliver_snapshot(from_two, ws(3), at(4)).unwrap();
        for n in [1, 2, 3] {
            assert_eq!(state(&guard, n), GrantState::Waiting, "{n}");
        }
        // The rewritten versions look fine to the checker.
        report(&mut guard, rewritten, 2, CheckResult::Clean);
        report(&mut guard, passed_on, 3, CheckResult::Clean);
        // Still waiting: what they were made from is not checked yet.
        assert_eq!(state(&guard, 2), GrantState::Waiting);
        assert_eq!(state(&guard, 3), GrantState::Waiting);
        // The result for the mail arrives after the content went on.
        report(&mut guard, mail, 1, CheckResult::Suspected);
        for n in [1, 2, 3] {
            assert_eq!(state(&guard, n), GrantState::Suspected, "{n}");
        }
        assert_eq!(state(&guard, 4), GrantState::Usable);
        // Delivering the same snapshot again adds a check, not a problem.
        guard.deliver_snapshot(from_one, ws(2), at(6)).unwrap();
        assert_eq!(
            guard.deliver_snapshot(SnapshotId::from_bytes([9; 16]), ws(4), at(6)),
            Err(Denied::UnknownSnapshot)
        );
    }

    #[test]
    fn what_the_source_reads_after_saving_does_not_travel() {
        let dir = TempDir::new();
        let (mut guard, _) = with_workspaces(&dir, 2);
        let before = guard.register_content(ws(1), at(2)).unwrap();
        report(&mut guard, before, 1, CheckResult::Clean);
        let saved = guard.save_snapshot(ws(1), at(3)).unwrap();
        // Afterwards the source reads something bad.
        let after = guard.register_content(ws(1), at(4)).unwrap();
        report(&mut guard, after, 2, CheckResult::Suspected);

        let received = guard.deliver_snapshot(saved, ws(2), at(5)).unwrap();
        report(&mut guard, received, 3, CheckResult::Clean);
        assert_eq!(state(&guard, 1), GrantState::Suspected);
        assert_eq!(state(&guard, 2), GrantState::Usable);
    }

    #[test]
    fn deleting_the_source_leaves_unchecked_content_uncheckable_for_the_others() {
        let dir = TempDir::new();
        let (mut guard, device) = with_workspaces(&dir, 2);
        let never_run = guard.register_content(ws(1), at(2)).unwrap();
        let suspected = guard.register_content(ws(1), at(2)).unwrap();
        let marker = *b"HASH-c4ec00-THAT-MUST-NOT-REMAIN";
        guard
            .report_check(suspected, marker, CheckResult::Suspected, at(3))
            .unwrap();
        let salt = guard.check(suspected).unwrap().unwrap().salt.unwrap();
        let content = commit::checked_content(&salt, &marker).unwrap();
        let saved = guard.save_snapshot(ws(1), at(3)).unwrap();
        guard.deliver_snapshot(saved, ws(2), at(3)).unwrap();

        let contains = |needle: &[u8]| {
            ["guard.db", "guard.db-wal"].iter().any(|file| {
                std::fs::read(dir.0.join(file))
                    .map(|bytes| bytes.windows(needle.len()).any(|w| w == needle))
                    .unwrap_or(false)
            })
        };
        assert!(contains(&marker) && contains(&salt));
        guard.delete_workspace(ws(1), at(4)).unwrap();
        assert!(!contains(&marker), "content hash still in the files");
        assert!(!contains(&salt), "salt still in the files");

        // The checks stay, with their states, for whoever depends on them.
        assert_eq!(
            guard.check(never_run).unwrap().unwrap().state,
            CheckState::Uncheckable
        );
        assert_eq!(
            guard.check(suspected).unwrap().unwrap().state,
            CheckState::Suspected
        );
        assert_eq!(state(&guard, 2), GrantState::Suspected);
        // Nobody can look at the content any more, so nobody clears it.
        let confirm = Action::ConfirmFalseAlarm {
            check: suspected,
            content,
        };
        assert_eq!(
            guard.request_nonce(device.key.device_id(), confirm, at(5)),
            Err(Denied::WrongCheckState)
        );
        assert_eq!(guard.grant_state(ws(1)), Err(Denied::DeletedWorkspace));
    }

    #[test]
    fn a_read_is_registered_before_it_is_made() {
        let dir = TempDir::new();
        let (mut guard, _, mail) = ready(&dir, true);
        assert_eq!(guard.grant_state(WS), Ok(GrantState::Usable));
        let read = submission(1, Some(mail), Operation::MailRead, br#"{"mail":"0011"}"#);
        let Verdict::Read(receipt) = guard.submit_action(&read, at(4)).unwrap() else {
            panic!("not a receipt");
        };
        // Asking for a receipt is not yet outside content.
        assert_eq!(guard.grant_state(WS), Ok(GrantState::Usable));
        let print = fingerprint(Some(mail), Operation::MailRead, br#"{"mail":"0011"}"#);
        let permit = guard
            .redeem_receipt(receipt.id(), mail, Operation::MailRead, print, None, at(4))
            .unwrap();
        assert_eq!(guard.grant_state(WS), Ok(GrantState::Waiting));
        let check = guard.check(permit.check()).unwrap().unwrap();
        assert_eq!((check.holder, check.state), (WS, CheckState::Unchecked));
        let _ = ST;
    }
}
