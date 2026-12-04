//! Repeating scheduled tasks: the settings the user confirmed.
//!
//! A repeating task takes effect only with settings the user saw in full
//! and signed. `timer.create` and `timer.change` are asked like any other
//! action; the card shows the complete settings, and the approval stores
//! exactly those bytes here.
//!
//! - A new task gets an identifier from the guard and version 1.
//! - **A change names the version it was made from.** If the task has
//!   other settings by the time the user approves, the approval is refused
//!   and the card stays pending: the user was shown a change to settings
//!   that are no longer there. Each confirmed change is the next version.
//! - Whoever runs the task reads its settings from here, never from what
//!   an agent says they are.
//!
//! The settings are kept after the workspace that proposed them is
//! deleted: the task belongs to the user, not to that workspace.
//!
//! Not here yet: pausing and deleting a scheduled task (which need no
//! signature), resuming one (which does), the numbered events that tell the
//! core, checking that the connections named exist, and deleting the
//! settings' text when the user deletes the task.

use rusqlite::OptionalExtension;
use tovrel_ops::timer::Schedule;

use crate::action::Operation;
use crate::guard::{Denied, Entropy, Guard, Now};
use crate::ids::{CardId, TimerId};

/// A scheduled task as the guard has it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Timer {
    /// Its identifier.
    pub id: TimerId,
    /// How many times its settings were confirmed.
    pub version: u64,
    /// The confirmed settings, in canonical bytes.
    pub settings: Vec<u8>,
}

fn load(conn: &rusqlite::Connection, id: TimerId) -> Result<Option<Timer>, Denied> {
    let row: Option<(i64, Vec<u8>)> = conn
        .query_row(
            "SELECT version, settings FROM timers WHERE id = ?1",
            [id.as_bytes().as_slice()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    let Some((version, settings)) = row else {
        return Ok(None);
    };
    Ok(Some(Timer {
        id,
        version: u64::try_from(version).map_err(|_| Denied::Storage)?,
        settings,
    }))
}

/// Stores approved settings: a new task under `fresh`, or the next version
/// of the task a change names. Called where a card is approved, in that
/// transaction.
pub(crate) fn confirm(
    conn: &rusqlite::Connection,
    fresh: TimerId,
    operation: Operation,
    params: &[u8],
    card: CardId,
    now: Now,
) -> Result<(TimerId, u64), Denied> {
    let change = match operation {
        Operation::TimerCreate => false,
        Operation::TimerChange => true,
        Operation::MailFolders
        | Operation::MailSearch
        | Operation::MailRead
        | Operation::MailAttachment
        | Operation::MailMark
        | Operation::MailArchive
        | Operation::MailMove
        | Operation::MailTrash
        | Operation::MailOrganize
        | Operation::MailSend
        | Operation::MailSaveDraft
        | Operation::FlowRelease => return Err(Denied::Storage),
    };
    let schedule = Schedule::parse(params, change).map_err(|_| Denied::Storage)?;
    let Some(named) = schedule.change else {
        conn.execute(
            "INSERT INTO timers (id, version, settings, card, confirmed_at) \
             VALUES (?1, 1, ?2, ?3, ?4)",
            rusqlite::params![
                fresh.as_bytes().as_slice(),
                params,
                card.as_bytes().as_slice(),
                now.unix_seconds
            ],
        )?;
        return Ok((fresh, 1));
    };
    let id = TimerId::from_bytes(named.timer);
    let timer = load(conn, id)?.ok_or(Denied::UnknownTimer)?;
    if timer.version != named.version {
        return Err(Denied::ChangedTimer);
    }
    let next = timer.version.checked_add(1).ok_or(Denied::Unencodable)?;
    let changed = conn.execute(
        "UPDATE timers SET version = ?1, settings = ?2, card = ?3, confirmed_at = ?4 \
         WHERE id = ?5",
        rusqlite::params![
            i64::try_from(next).map_err(|_| Denied::Unencodable)?,
            params,
            card.as_bytes().as_slice(),
            now.unix_seconds,
            id.as_bytes().as_slice()
        ],
    )?;
    if changed != 1 {
        return Err(Denied::Storage);
    }
    Ok((id, next))
}

impl<E: Entropy> Guard<E> {
    /// A scheduled task with its confirmed settings, or `None`.
    pub fn timer(&self, id: TimerId) -> Result<Option<Timer>, Denied> {
        load(&self.db.conn, id)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
mod tests {
    use super::*;
    use crate::action::tests::{ST, TIMER, WS, card_in, ready, submission};
    use crate::action::{Reason, Verdict};
    use crate::card::Decision;
    use crate::card::tests::decide;
    use crate::db::tests::TempDir;
    use crate::guard::tests::{Counter, at};
    use crate::key::tests::TestDevice;

    /// Settings that change `timer` from `version`, with another time.
    fn change(timer: TimerId, version: u64, time: &str) -> Vec<u8> {
        format!(
            "{{\"connections\":[],\"missed\":\"run_once\",\"private\":false,\"repeat\":\"daily\",\"task\":\"Summarize the news.\",\"time\":\"{time}\",\"timer\":\"{timer}\",\"timezone\":\"UTC\",\"version\":{version}}}"
        )
        .into_bytes()
    }

    /// Submits and approves one card, honestly.
    fn approve(
        guard: &mut Guard<Counter>,
        device: &TestDevice,
        call: u8,
        operation: Operation,
        params: &[u8],
    ) -> Result<Decision, Denied> {
        let ask = submission(call, None, operation, params);
        let card = card_in(guard.submit_action(&ask, at(4)).unwrap());
        decide(guard, device, card, true, 5)
    }

    fn created(dir: &TempDir) -> (Guard<Counter>, TestDevice, TimerId) {
        // An open workspace: a scheduled task uses no account.
        let (mut guard, device, _) = ready(dir, false);
        let Decision::Scheduled { timer, version } =
            approve(&mut guard, &device, 1, Operation::TimerCreate, TIMER).unwrap()
        else {
            panic!("not scheduled");
        };
        assert_eq!(version, 1);
        (guard, device, timer)
    }

    #[test]
    fn approved_settings_are_stored_exactly_and_outlive_the_asking_workspace() {
        let dir = TempDir::new();
        let (mut guard, _, timer) = created(&dir);
        let kept = guard.timer(timer).unwrap().unwrap();
        assert_eq!((kept.version, kept.settings.as_slice()), (1, TIMER));

        guard.end_start(WS, ST, at(6)).unwrap();
        guard.delete_workspace(WS, at(6)).unwrap();
        assert_eq!(guard.timer(timer).unwrap().unwrap().settings, TIMER);
        assert_eq!(guard.timer(TimerId::from_bytes([9; 16])), Ok(None));

        let records = guard.log_after(0).unwrap();
        let record = records
            .iter()
            .map(|record| String::from_utf8(record.clone()).unwrap())
            .find(|text| text.contains("\"kind\":\"timer-confirmed\""))
            .unwrap();
        assert!(record.contains(&timer.to_string()));
        assert!(record.contains("\"version\":1"));
        assert!(!record.contains("Summarize"));
    }

    #[test]
    fn a_rejected_or_unapproved_schedule_does_not_exist() {
        let dir = TempDir::new();
        let (mut guard, device, _) = ready(&dir, false);
        let ask = submission(1, None, Operation::TimerCreate, TIMER);
        let card = card_in(guard.submit_action(&ask, at(4)).unwrap());
        let count = |guard: &Guard<Counter>| -> i64 {
            guard
                .db
                .conn
                .query_row("SELECT count(*) FROM timers", [], |row| row.get(0))
                .unwrap()
        };
        assert_eq!(count(&guard), 0);
        assert_eq!(
            decide(&mut guard, &device, card, false, 5),
            Ok(Decision::Rejected)
        );
        assert_eq!(count(&guard), 0);
        // Settings with a rule that isn't one of the fixed ones never
        // become a card.
        let cron = br#"{"connections":[],"missed":"run_once","private":false,"repeat":"0 8 * * *","task":"x","time":"08:00","timezone":"UTC"}"#;
        let ask = submission(2, None, Operation::TimerCreate, cron);
        assert_eq!(
            guard.submit_action(&ask, at(6)),
            Ok(Verdict::Denied(Reason::BadParameters))
        );
    }

    #[test]
    fn a_change_applies_only_to_the_version_it_was_made_from() {
        let dir = TempDir::new();
        let (mut guard, device, timer) = created(&dir);

        // Two changes are proposed from version 1.
        let nine = change(timer, 1, "09:00");
        let ten = change(timer, 1, "10:00");
        let ask = submission(2, None, Operation::TimerChange, &nine);
        let first = card_in(guard.submit_action(&ask, at(6)).unwrap());
        let ask = submission(3, None, Operation::TimerChange, &ten);
        let second = card_in(guard.submit_action(&ask, at(6)).unwrap());

        assert_eq!(
            decide(&mut guard, &device, first, true, 7),
            Ok(Decision::Scheduled { timer, version: 2 })
        );
        let kept = guard.timer(timer).unwrap().unwrap();
        assert_eq!((kept.version, kept.settings), (2, nine));
        // The other was made from settings that are gone: it is refused,
        // and can still be rejected.
        assert_eq!(
            decide(&mut guard, &device, second, true, 8),
            Err(Denied::ChangedTimer)
        );
        assert_eq!(guard.timer(timer).unwrap().unwrap().version, 2);
        assert_eq!(
            decide(&mut guard, &device, second, false, 8),
            Ok(Decision::Rejected)
        );

        // A change made from version 2 goes through.
        let eleven = change(timer, 2, "11:00");
        assert_eq!(
            approve(&mut guard, &device, 4, Operation::TimerChange, &eleven),
            Ok(Decision::Scheduled { timer, version: 3 })
        );
        // A change to a task that doesn't exist.
        let nowhere = change(TimerId::from_bytes([9; 16]), 1, "09:00");
        assert_eq!(
            approve(&mut guard, &device, 5, Operation::TimerChange, &nowhere),
            Err(Denied::UnknownTimer)
        );
        // The database keeps the versions in step too.
        assert!(
            guard
                .db
                .conn
                .execute("UPDATE timers SET settings = x'7b7d'", [])
                .is_err()
        );
    }

    #[test]
    fn settings_for_a_new_task_are_not_a_change_and_the_other_way_round() {
        let dir = TempDir::new();
        let (mut guard, _, timer) = created(&dir);
        let as_change = submission(2, None, Operation::TimerChange, TIMER);
        let changed = change(timer, 1, "09:00");
        let as_new = submission(3, None, Operation::TimerCreate, &changed);
        for ask in [as_change, as_new] {
            assert_eq!(
                guard.submit_action(&ask, at(6)),
                Ok(Verdict::Denied(Reason::BadParameters))
            );
        }
    }
}
