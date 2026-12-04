//! Releases: text that the user let leave a private workspace.
//!
//! A private workspace has no internet. When its task needs something
//! looked up, it asks, with `flow.release`, for one piece of text to be
//! handed to a new open task. The user reads the whole text on a card and
//! signs. That approval becomes a release.
//!
//! - **A release is used once, to create one new open workspace.** In one
//!   transaction the guard checks the release, registers the workspace as
//!   open and marks the release used; then it returns the text.
//! - **The text is the stored one.** The agent is not asked for it again,
//!   and what is returned was checked against the action's fingerprint.
//! - A caller that got no answer asks again with the same workspace
//!   identifier and gets the same text; with any other identifier it is
//!   refused, so a retry can't create a second task.
//! - A release that was not used when its private workspace is deleted is
//!   void.
//! - Nothing is created while everything is paused.
//!
//! The new workspace is an ordinary open one. That the private task must
//! not message, stop or re-budget it afterwards is for the service that
//! runs tasks; the guard gives it no way to learn anything about the
//! private task either.
//!
//! Not here yet: package lists, the user editing the text on the card, and
//! withdrawing the card when the private task ends by itself (the guard
//! isn't told that a task ended).

use rusqlite::{OptionalExtension, TransactionBehavior};
use tovrel_ops::flow::Release as ReleaseParams;

use crate::action::{self, Operation, fingerprint};
use crate::guard::{Denied, Entropy, Guard, Now};
use crate::ids::{ActionId, CardId, ReleaseId, WorkspaceId};
use crate::log::{self, Entry};
use crate::workspace::{self, State};

/// What became of a release.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReleaseState {
    /// Approved and not used yet.
    Unused,
    /// Used: this workspace was created from it.
    Used(WorkspaceId),
    /// Withdrawn before it was used.
    Void,
}

/// A release the guard keeps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Release {
    /// Its identifier.
    pub id: ReleaseId,
    /// The card whose approval it rests on.
    pub card: CardId,
    /// What became of it.
    pub state: ReleaseState,
}

/// Writes a new release. Called where a card is approved, in that
/// transaction.
pub(crate) fn create(
    conn: &rusqlite::Connection,
    id: ReleaseId,
    action: ActionId,
    card: CardId,
    now: Now,
) -> Result<(), Denied> {
    conn.execute(
        "INSERT INTO releases (id, action, card, created_at) VALUES (?1, ?2, ?3, ?4)",
        rusqlite::params![
            id.as_bytes().as_slice(),
            action.as_bytes().as_slice(),
            card.as_bytes().as_slice(),
            now.unix_seconds
        ],
    )?;
    Ok(())
}

fn load(conn: &rusqlite::Connection, id: ReleaseId) -> Result<Option<(Release, ActionId)>, Denied> {
    type Row = (Vec<u8>, Vec<u8>, Option<Vec<u8>>, Option<i64>);
    let row: Option<Row> = conn
        .query_row(
            "SELECT action, card, used_by, void_at FROM releases WHERE id = ?1",
            [id.as_bytes().as_slice()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .optional()?;
    let Some((action, card, used_by, void_at)) = row else {
        return Ok(None);
    };
    let state = match (used_by, void_at) {
        (Some(workspace), _) => {
            ReleaseState::Used(WorkspaceId::from_bytes(action::id16(workspace)?))
        }
        (None, Some(_)) => ReleaseState::Void,
        (None, None) => ReleaseState::Unused,
    };
    Ok(Some((
        Release {
            id,
            card: CardId::from_bytes(action::id16(card)?),
            state,
        },
        ActionId::from_bytes(action::id16(action)?),
    )))
}

/// The private workspace that asked, and the approved text, checked against
/// the action's fingerprint. `None` for the text when it has been deleted
/// or is no longer what was approved.
fn approved_text(
    conn: &rusqlite::Connection,
    action: ActionId,
) -> Result<(WorkspaceId, Option<String>), Denied> {
    let (workspace, params, stored): (Vec<u8>, Option<Vec<u8>>, Option<Vec<u8>>) = conn.query_row(
        "SELECT workspace, params, fingerprint FROM actions WHERE id = ?1",
        [action.as_bytes().as_slice()],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )?;
    let workspace = WorkspaceId::from_bytes(action::id16(workspace)?);
    let Some(params) = params else {
        return Ok((workspace, None));
    };
    if stored.as_deref() != Some(fingerprint(None, Operation::FlowRelease, &params).as_slice()) {
        return Ok((workspace, None));
    }
    Ok((
        workspace,
        ReleaseParams::parse(&params)
            .ok()
            .map(|release| release.text),
    ))
}

impl<E: Entropy> Guard<E> {
    /// A release, or `None`.
    pub fn release(&self, id: ReleaseId) -> Result<Option<Release>, Denied> {
        Ok(load(&self.db.conn, id)?.map(|(release, _)| release))
    }

    /// Uses a release: registers `workspace` as a new open workspace and
    /// returns the approved text for it. See the module text.
    pub fn use_release(
        &mut self,
        id: ReleaseId,
        workspace: WorkspaceId,
        now: Now,
    ) -> Result<String, Denied> {
        let tx = self
            .db
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (release, action) = load(&tx, id)?.ok_or(Denied::UnknownRelease)?;
        let (parent, text) = approved_text(&tx, action)?;
        match release.state {
            ReleaseState::Unused => {}
            // The caller asking again for the workspace it already created.
            ReleaseState::Used(by) if by == workspace => return text.ok_or(Denied::Storage),
            ReleaseState::Used(_) | ReleaseState::Void => return Err(Denied::ReleaseUsed),
        }
        if workspace::paused(&tx)? {
            return Err(Denied::Paused);
        }
        match workspace::state_if_live(&tx, parent)? {
            Some(State::Private) => {}
            Some(State::Open | State::Switching) => return Err(Denied::WrongState),
            None => return Err(Denied::DeletedWorkspace),
        }
        let text = text.ok_or(Denied::Storage)?;
        // New, and open. Origin 3: created from a release.
        let known: i64 = tx.query_row(
            "SELECT count(*) FROM workspaces WHERE id = ?1",
            [workspace.as_bytes().as_slice()],
            |row| row.get(0),
        )?;
        if known != 0 {
            return Err(Denied::KnownWorkspace);
        }
        tx.execute(
            "INSERT INTO workspaces (id, state, origin, parent, confirmed, created_at) \
             VALUES (?1, 0, 3, ?2, 0, ?3)",
            rusqlite::params![
                workspace.as_bytes().as_slice(),
                parent.as_bytes().as_slice(),
                now.unix_seconds
            ],
        )?;
        let changed = tx.execute(
            "UPDATE releases SET used_by = ?1, used_at = ?2 WHERE id = ?3",
            rusqlite::params![
                workspace.as_bytes().as_slice(),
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
            &Entry::ReleaseUsed {
                release: id,
                workspace,
            },
        )?;
        tx.commit()?;
        Ok(text)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
mod tests {
    use super::*;
    use crate::action::tests::{RELEASE, ST, WS, card_in, ready, submission};
    use crate::card::Decision;
    use crate::card::tests::decide;
    use crate::connection::tests::sign_and_act;
    use crate::db::tests::TempDir;
    use crate::guard::tests::{Counter, at, reopen};
    use crate::key::tests::TestDevice;
    use crate::message::Action;
    use crate::workspace::Origin;

    const TEXT: &str = "What is the weather in Paris?";

    fn ws(n: u8) -> WorkspaceId {
        WorkspaceId::from_bytes([n; 16])
    }

    /// A private workspace whose release of `TEXT` was approved.
    fn released(dir: &TempDir) -> (Guard<Counter>, TestDevice, CardId, ReleaseId) {
        let (mut guard, device, _) = ready(dir, true);
        let ask = submission(1, None, Operation::FlowRelease, RELEASE);
        let card = card_in(guard.submit_action(&ask, at(4)).unwrap());
        let Decision::Released { release } = decide(&mut guard, &device, card, true, 5).unwrap()
        else {
            panic!("not released");
        };
        (guard, device, card, release)
    }

    fn state(guard: &Guard<Counter>, id: ReleaseId) -> ReleaseState {
        guard.release(id).unwrap().unwrap().state
    }

    #[test]
    fn an_approved_release_creates_one_open_workspace_with_the_stored_text() {
        let dir = TempDir::new();
        let (mut guard, _, card, release) = released(&dir);
        let kept = guard.release(release).unwrap().unwrap();
        assert_eq!((kept.card, kept.state), (card, ReleaseState::Unused));

        assert_eq!(
            guard.use_release(release, ws(7), at(6)).as_deref(),
            Ok(TEXT)
        );
        assert_eq!(state(&guard, release), ReleaseState::Used(ws(7)));
        // The new workspace is open, and is not the private one's to use.
        let new = guard.workspace(ws(7)).unwrap().unwrap();
        assert_eq!((new.state, new.start), (State::Open, None));
        let start = crate::ids::StartId::from_bytes([7; 16]);
        guard.register_start(ws(7), start, at(6)).unwrap();
        assert!(guard.require_open(ws(7), start).is_ok());
        assert!(guard.require_private(ws(7), start).is_err());

        // The caller that got no answer asks again, also after a restart.
        assert_eq!(
            guard.use_release(release, ws(7), at(7)).as_deref(),
            Ok(TEXT)
        );
        drop(guard);
        let mut guard = reopen(&dir);
        assert_eq!(
            guard.use_release(release, ws(7), at(8)).as_deref(),
            Ok(TEXT)
        );
        // No second task from the same approval.
        assert_eq!(
            guard.use_release(release, ws(8), at(8)),
            Err(Denied::ReleaseUsed)
        );
        assert_eq!(guard.workspace(ws(8)), Ok(None));
        // The same approval again creates no second release either.
        assert_eq!(
            guard
                .db
                .conn
                .query_row("SELECT count(*) FROM releases", [], |row| row
                    .get::<_, i64>(0)),
            Ok(1)
        );

        let records = guard.log_after(0).unwrap();
        let texts: Vec<String> = records
            .iter()
            .map(|record| String::from_utf8(record.clone()).unwrap())
            .collect();
        assert!(texts.iter().any(|text| {
            text.contains("\"kind\":\"release-approved\"") && text.contains("/card-approve/v1")
        }));
        assert_eq!(
            texts
                .iter()
                .filter(|text| text.contains("\"kind\":\"release-used\""))
                .count(),
            1
        );
        // What was released is not in the record.
        assert!(texts.iter().all(|text| !text.contains("Paris")));
    }

    #[test]
    fn a_release_cannot_take_over_an_existing_workspace() {
        let dir = TempDir::new();
        let (mut guard, _, _, release) = released(&dir);
        // The private workspace itself, and one that was used before.
        guard
            .register_workspace(ws(5), Origin::User { private: true }, at(5))
            .unwrap();
        guard.delete_workspace(ws(5), at(5)).unwrap();
        for taken in [WS, ws(5)] {
            assert_eq!(
                guard.use_release(release, taken, at(6)),
                Err(Denied::KnownWorkspace)
            );
        }
        assert_eq!(state(&guard, release), ReleaseState::Unused);
        assert_eq!(guard.workspace(WS).unwrap().unwrap().state, State::Private);
        assert_eq!(
            guard.use_release(ReleaseId::from_bytes([9; 16]), ws(7), at(6)),
            Err(Denied::UnknownRelease)
        );
        assert_eq!(
            guard.use_release(release, ws(7), at(6)).as_deref(),
            Ok(TEXT)
        );
    }

    #[test]
    fn nothing_is_released_while_paused_or_after_the_private_task_is_deleted() {
        let dir = TempDir::new();
        let (mut guard, device, _, release) = released(&dir);
        let pause = guard.pause(at(6)).unwrap();
        assert_eq!(
            guard.use_release(release, ws(7), at(6)),
            Err(Denied::Paused)
        );
        assert_eq!(guard.workspace(ws(7)), Ok(None));
        sign_and_act(&mut guard, &device, Action::Resume { pause }, 7).unwrap();

        guard.end_start(WS, ST, at(8)).unwrap();
        guard.delete_workspace(WS, at(8)).unwrap();
        assert_eq!(state(&guard, release), ReleaseState::Void);
        assert_eq!(
            guard.use_release(release, ws(7), at(9)),
            Err(Denied::ReleaseUsed)
        );
        assert_eq!(guard.workspace(ws(7)), Ok(None));
        // Not past the guard's own code either.
        assert!(
            guard
                .db
                .conn
                .execute(
                    "UPDATE releases SET used_by = ?1, used_at = 1, void_at = NULL",
                    [WS.as_bytes().as_slice()]
                )
                .is_err()
        );
    }

    #[test]
    fn the_text_that_leaves_is_the_text_that_was_approved() {
        let dir = TempDir::new();
        let (mut guard, _, _, release) = released(&dir);
        guard
            .db
            .conn
            .execute(
                "UPDATE actions SET params = ?1",
                [br#"{"text":"Something else entirely."}"#.as_slice()],
            )
            .unwrap();
        assert_eq!(
            guard.use_release(release, ws(7), at(6)),
            Err(Denied::Storage)
        );
        assert_eq!(guard.workspace(ws(7)), Ok(None));
        assert_eq!(state(&guard, release), ReleaseState::Unused);
    }

    #[test]
    fn a_release_is_asked_and_approved_only_for_a_private_workspace() {
        let dir = TempDir::new();
        let (mut guard, device, _) = ready(&dir, true);
        // Rejected: no release.
        let ask = submission(1, None, Operation::FlowRelease, RELEASE);
        let card = card_in(guard.submit_action(&ask, at(4)).unwrap());
        assert_eq!(
            decide(&mut guard, &device, card, false, 5),
            Ok(Decision::Rejected)
        );
        assert_eq!(
            guard
                .db
                .conn
                .query_row("SELECT count(*) FROM releases", [], |row| row
                    .get::<_, i64>(0)),
            Ok(0)
        );
        // Text that is not a plain release never becomes a card.
        for params in [
            br#"{"file":"notes.txt","text":"x"}"#.as_slice(),
            br#"{"text":""}"#,
            br#"{"packages":["requests"]}"#,
        ] {
            let ask = submission(2, None, Operation::FlowRelease, params);
            assert_eq!(
                guard.submit_action(&ask, at(6)),
                Ok(crate::action::Verdict::Denied(
                    crate::action::Reason::BadParameters
                ))
            );
        }
    }
}
