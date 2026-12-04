//! Workspaces: who they are, whether they run, and what they may reach.
//!
//! A workspace is the isolated computer of one task. The guard keeps, for
//! each one, its state and its current start:
//!
//! - **State moves one way only:** open, then switching, then private. An
//!   open workspace may use the internet and holds no private data. A
//!   private one may be given private data and has no internet. Switching is
//!   in between and has neither. Nothing moves a workspace back, and the
//!   database refuses it too.
//! - **An identifier is used once.** A deleted workspace's identifier is not
//!   given to another, and neither is a start's.
//! - **At most one start is current.** A stop names the start it stops, so a
//!   stop that arrives late, or twice, doesn't touch a later start. Ending a
//!   start here says nothing about whether the container has gone; the core
//!   confirms that with the launcher before it registers the next one.
//! - **A workspace's state at creation follows from where it comes from,**
//!   checked against the guard's own records, never from what an agent says
//!   about its parents.
//!
//! Becoming private: the guard first saves "switching" to disk, with a new
//! switch identifier. Then the network proxy, the model proxy and the core
//! each confirm that their outbound channels for this workspace are closed
//! and their handlers have finished. A confirmation counts only if it names
//! the workspace, the current start and the switch identifier. When all
//! three have confirmed, and that is on disk, the workspace is private. A
//! restart of the guard discards the confirmations it had: the workspace
//! stays in "switching" until all three confirm again.
//!
//! In this version the three confirming services are one process, so a
//! compromised one can confirm for all three. It could also use the internet
//! directly; the separation comes with the services being split.
//!
//! Code that hands out private data takes a [`Private`], and code that opens
//! a connection to the internet takes an [`Open`]. Both can only be made
//! here, from the database, for a workspace in that state with a current
//! start, while nothing is paused.
//!
//! Not here yet: workspaces created by a release permit, a schedule or a new
//! email; the checks a workspace depends on and what they do to grants; the
//! mark for "has used other private content".

use rusqlite::{Connection, OptionalExtension, TransactionBehavior};

use crate::guard::{Denied, Entropy, Guard, Now};
use crate::ids::{StartId, SwitchId, WorkspaceId};
use crate::log::{self, Entry};

/// What a workspace may reach.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum State {
    /// May use the internet through the network proxy; holds no private
    /// data.
    Open,
    /// On its way to private: no internet, and no private data yet.
    Switching,
    /// May be given private data; has no internet.
    Private,
}

impl State {
    fn code(self) -> i64 {
        match self {
            Self::Open => 0,
            Self::Switching => 1,
            Self::Private => 2,
        }
    }

    fn from_code(code: i64) -> Option<Self> {
        [Self::Open, Self::Switching, Self::Private]
            .into_iter()
            .find(|state| state.code() == code)
    }

    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Switching => "switching",
            Self::Private => "private",
        }
    }
}

/// Where a new workspace comes from. This decides its first state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    /// The user started a task and chose whether it is private. In this
    /// version the choice arrives through a service that could forge it.
    User {
        /// Whether the user chose a private task.
        private: bool,
    },
    /// A task that is open right now asked for an open subtask.
    OpenTask {
        /// The asking task's workspace.
        parent: WorkspaceId,
    },
    /// A private task asked for a subtask. It is always private.
    PrivateTask {
        /// The asking task's workspace.
        parent: WorkspaceId,
    },
}

impl Origin {
    fn code(self) -> i64 {
        match self {
            Self::User { .. } => 0,
            Self::OpenTask { .. } => 1,
            Self::PrivateTask { .. } => 2,
        }
    }

    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::User { .. } => "user",
            Self::OpenTask { .. } => "open-task",
            Self::PrivateTask { .. } => "private-task",
        }
    }

    pub(crate) fn parent(self) -> Option<WorkspaceId> {
        match self {
            Self::User { .. } => None,
            Self::OpenTask { parent } | Self::PrivateTask { parent } => Some(parent),
        }
    }
}

/// One of the three services that must confirm a switch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Party {
    /// The network proxy: connections closed, the workspace's socket gone.
    NetworkProxy,
    /// The model proxy: provider features that reach the internet stopped.
    ModelProxy,
    /// The core: its own channels for the workspace closed.
    Core,
}

impl Party {
    fn bit(self) -> u8 {
        match self {
            Self::NetworkProxy => 1,
            Self::ModelProxy => 2,
            Self::Core => 4,
        }
    }
}

const ALL_PARTIES: u8 = 7;

/// What the guard knows about a workspace.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Workspace {
    /// Its identifier.
    pub id: WorkspaceId,
    /// What it may reach.
    pub state: State,
    /// The workspace it was created from, if any.
    pub parent: Option<WorkspaceId>,
    /// Its current start, if it is running.
    pub start: Option<StartId>,
    /// The switch in progress, while it is switching.
    pub switch: Option<SwitchId>,
    /// Whether it has been deleted. Its identifier stays taken.
    pub deleted: bool,
}

/// Proof, made by the guard just now, that a workspace is private and
/// running under this start, and that nothing is paused. It can't be built
/// anywhere else, and it should be used at once: it is a reading of the
/// database, not a lease.
#[derive(Debug, PartialEq, Eq)]
pub struct Private {
    workspace: WorkspaceId,
    start: StartId,
}

/// Proof, made by the guard just now, that a workspace is open and running
/// under this start, and that nothing is paused. A caller that opens a
/// connection asks for it again right before sending data.
#[derive(Debug, PartialEq, Eq)]
pub struct Open {
    workspace: WorkspaceId,
    start: StartId,
}

impl Private {
    /// The workspace.
    pub fn workspace(&self) -> WorkspaceId {
        self.workspace
    }

    /// The start it was checked for.
    pub fn start(&self) -> StartId {
        self.start
    }
}

impl Open {
    /// The workspace.
    pub fn workspace(&self) -> WorkspaceId {
        self.workspace
    }

    /// The start it was checked for.
    pub fn start(&self) -> StartId {
        self.start
    }
}

fn id16<T>(bytes: Option<Vec<u8>>, make: fn([u8; 16]) -> T) -> Result<Option<T>, Denied> {
    bytes
        .map(|bytes| {
            <[u8; 16]>::try_from(bytes)
                .map(make)
                .map_err(|_| Denied::Storage)
        })
        .transpose()
}

struct Row {
    workspace: Workspace,
    confirmed: u8,
}

fn load(conn: &Connection, id: WorkspaceId) -> Result<Option<Row>, Denied> {
    let row = conn
        .query_row(
            "SELECT state, parent, start, switch, confirmed, deleted_at \
             FROM workspaces WHERE id = ?1",
            [id.as_bytes().as_slice()],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, Option<Vec<u8>>>(1)?,
                    row.get::<_, Option<Vec<u8>>>(2)?,
                    row.get::<_, Option<Vec<u8>>>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, Option<i64>>(5)?,
                ))
            },
        )
        .optional()?;
    let Some((state, parent, start, switch, confirmed, deleted_at)) = row else {
        return Ok(None);
    };
    Ok(Some(Row {
        workspace: Workspace {
            id,
            state: State::from_code(state).ok_or(Denied::Storage)?,
            parent: id16(parent, WorkspaceId::from_bytes)?,
            start: id16(start, StartId::from_bytes)?,
            switch: id16(switch, SwitchId::from_bytes)?,
            deleted: deleted_at.is_some(),
        },
        confirmed: u8::try_from(confirmed).map_err(|_| Denied::Storage)?,
    }))
}

/// A workspace that exists and has not been deleted.
fn live(conn: &Connection, id: WorkspaceId) -> Result<Row, Denied> {
    match load(conn, id)? {
        None => Err(Denied::UnknownWorkspace),
        Some(row) if row.workspace.deleted => Err(Denied::DeletedWorkspace),
        Some(row) => Ok(row),
    }
}

/// A workspace that exists, is not deleted, and is running under `start`.
pub(crate) fn current(
    conn: &Connection,
    id: WorkspaceId,
    start: StartId,
) -> Result<Workspace, Denied> {
    let row = live(conn, id)?;
    if row.workspace.start != Some(start) {
        return Err(Denied::WrongStart);
    }
    Ok(row.workspace)
}

/// The state of a workspace that exists and is not deleted.
pub(crate) fn live_state(conn: &Connection, id: WorkspaceId) -> Result<State, Denied> {
    Ok(live(conn, id)?.workspace.state)
}

/// The state of a workspace, or `None` if there is none or it is deleted.
pub(crate) fn state_if_live(conn: &Connection, id: WorkspaceId) -> Result<Option<State>, Denied> {
    Ok(match load(conn, id)? {
        Some(row) if !row.workspace.deleted => Some(row.workspace.state),
        Some(_) | None => None,
    })
}

pub(crate) fn paused(conn: &Connection) -> Result<bool, Denied> {
    let count: i64 = conn.query_row(
        "SELECT count(*) FROM pauses WHERE lifted_at IS NULL",
        [],
        |row| row.get(0),
    )?;
    Ok(count != 0)
}

impl<E: Entropy> Guard<E> {
    /// What the guard knows about a workspace.
    pub fn workspace(&self, id: WorkspaceId) -> Result<Option<Workspace>, Denied> {
        Ok(load(&self.db.conn, id)?.map(|row| row.workspace))
    }

    /// Registers a new workspace and returns its first state.
    pub fn register_workspace(
        &mut self,
        id: WorkspaceId,
        origin: Origin,
        now: Now,
    ) -> Result<State, Denied> {
        let tx = self
            .db
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if load(&tx, id)?.is_some() {
            // In any state, deleted included.
            return Err(Denied::KnownWorkspace);
        }
        let state = match origin {
            Origin::User { private: false } => State::Open,
            Origin::User { private: true } => State::Private,
            Origin::OpenTask { parent } => {
                // Open right now, by the guard's own record. A parent that
                // has begun to switch can't hand out open subtasks any more.
                match live(&tx, parent)?.workspace.state {
                    State::Open => State::Open,
                    State::Switching | State::Private => return Err(Denied::WrongState),
                }
            }
            Origin::PrivateTask { parent } => match live(&tx, parent)?.workspace.state {
                State::Private | State::Switching => State::Private,
                // An open task doesn't get a private subtask this way: the
                // subtask would be given private data on an open task's word.
                State::Open => return Err(Denied::WrongState),
            },
        };
        tx.execute(
            "INSERT INTO workspaces (id, state, origin, parent, confirmed, created_at) \
             VALUES (?1, ?2, ?3, ?4, 0, ?5)",
            rusqlite::params![
                id.as_bytes().as_slice(),
                state.code(),
                origin.code(),
                origin.parent().map(|parent| parent.as_bytes().to_vec()),
                now.unix_seconds
            ],
        )?;
        log::append(
            &tx,
            now.unix_seconds,
            &Entry::WorkspaceRegistered {
                workspace: id,
                state,
                origin,
            },
        )?;
        tx.commit()?;
        Ok(state)
    }

    /// Registers a new start. The workspace must have no current start, and
    /// the start's identifier must never have been used.
    pub fn register_start(
        &mut self,
        workspace: WorkspaceId,
        start: StartId,
        now: Now,
    ) -> Result<(), Denied> {
        let tx = self
            .db
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if live(&tx, workspace)?.workspace.start.is_some() {
            return Err(Denied::Running);
        }
        let used: i64 = tx.query_row(
            "SELECT count(*) FROM starts WHERE id = ?1",
            [start.as_bytes().as_slice()],
            |row| row.get(0),
        )?;
        if used != 0 {
            return Err(Denied::KnownStart);
        }
        tx.execute(
            "INSERT INTO starts (id, workspace, registered_at) VALUES (?1, ?2, ?3)",
            rusqlite::params![
                start.as_bytes().as_slice(),
                workspace.as_bytes().as_slice(),
                now.unix_seconds
            ],
        )?;
        // A new start begins with no confirmations: whatever was confirmed
        // was confirmed for the start before it.
        tx.execute(
            "UPDATE workspaces SET start = ?1, confirmed = 0 WHERE id = ?2",
            rusqlite::params![start.as_bytes().as_slice(), workspace.as_bytes().as_slice()],
        )?;
        log::append(
            &tx,
            now.unix_seconds,
            &Entry::StartRegistered { workspace, start },
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Ends a start, if it is the workspace's current one. Returns whether
    /// it was. A stop for a start that is no longer current changes nothing,
    /// so a late or repeated stop can't hit a later start. Needs no
    /// signature, and works while paused.
    pub fn end_start(
        &mut self,
        workspace: WorkspaceId,
        start: StartId,
        now: Now,
    ) -> Result<bool, Denied> {
        let tx = self
            .db
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let row = match load(&tx, workspace)? {
            None => return Err(Denied::UnknownWorkspace),
            Some(row) => row,
        };
        if row.workspace.start != Some(start) {
            return Ok(false);
        }
        tx.execute(
            "UPDATE workspaces SET start = NULL, confirmed = 0 WHERE id = ?1",
            [workspace.as_bytes().as_slice()],
        )?;
        tx.execute(
            "UPDATE starts SET ended_at = ?1 WHERE id = ?2",
            rusqlite::params![now.unix_seconds, start.as_bytes().as_slice()],
        )?;
        log::append(
            &tx,
            now.unix_seconds,
            &Entry::StartEnded { workspace, start },
        )?;
        // What this start uploaded and never put into an action goes.
        crate::attachment::drop_unsubmitted(&tx, workspace)?;
        tx.commit()?;
        self.uploads
            .retain(|_, upload| upload.workspace != workspace);
        Ok(true)
    }

    /// Marks a workspace deleted. It must not be running. Its identifier
    /// stays taken for good.
    pub fn delete_workspace(&mut self, workspace: WorkspaceId, now: Now) -> Result<(), Denied> {
        let tx = self
            .db
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if live(&tx, workspace)?.workspace.start.is_some() {
            return Err(Denied::Running);
        }
        tx.execute(
            "UPDATE workspaces SET deleted_at = ?1 WHERE id = ?2",
            rusqlite::params![now.unix_seconds, workspace.as_bytes().as_slice()],
        )?;
        // Its pending cards are withdrawn, and what its actions held is
        // deleted, in the same step.
        crate::action::clear_workspace(&tx, workspace, now)?;
        log::append(
            &tx,
            now.unix_seconds,
            &Entry::WorkspaceDeleted { workspace },
        )?;
        tx.commit()?;
        self.receipts
            .retain(|_, receipt| receipt.workspace != workspace);
        self.uploads
            .retain(|_, upload| upload.workspace != workspace);
        if !self.db.truncate_log() {
            return Err(Denied::NotCleared);
        }
        Ok(())
    }

    /// Starts moving a workspace to private and returns the identifier the
    /// confirmations must carry. "Switching" is on disk before this
    /// returns, and from then on the workspace is no longer open.
    ///
    /// Needs no signature: it only takes access away. On a workspace that is
    /// already switching it issues a new identifier, and confirmations given
    /// for the old one no longer count.
    pub fn begin_switch(&mut self, workspace: WorkspaceId, now: Now) -> Result<SwitchId, Denied> {
        let mut bytes = [0u8; 16];
        if !self.entropy.fill(&mut bytes) {
            return Err(Denied::NoEntropy);
        }
        let switch = SwitchId::from_bytes(bytes);
        let tx = self
            .db
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        match live(&tx, workspace)?.workspace.state {
            State::Open | State::Switching => {}
            State::Private => return Err(Denied::WrongState),
        }
        tx.execute(
            "UPDATE workspaces SET state = ?1, switch = ?2, confirmed = 0 WHERE id = ?3",
            rusqlite::params![
                State::Switching.code(),
                switch.as_bytes().as_slice(),
                workspace.as_bytes().as_slice()
            ],
        )?;
        log::append(
            &tx,
            now.unix_seconds,
            &Entry::SwitchBegan { workspace, switch },
        )?;
        tx.commit()?;
        Ok(switch)
    }

    /// Takes one service's confirmation that its channels for the workspace
    /// are closed. Returns the workspace's state afterwards: private once
    /// all three have confirmed, switching until then.
    ///
    /// A confirmation that doesn't name the workspace's current start and
    /// current switch is refused and changes nothing.
    pub fn confirm_switch(
        &mut self,
        workspace: WorkspaceId,
        start: Option<StartId>,
        switch: SwitchId,
        party: Party,
        now: Now,
    ) -> Result<State, Denied> {
        let tx = self
            .db
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let row = live(&tx, workspace)?;
        match row.workspace.state {
            State::Switching => {}
            State::Open | State::Private => return Err(Denied::WrongState),
        }
        if row.workspace.start != start {
            return Err(Denied::WrongStart);
        }
        if row.workspace.switch != Some(switch) {
            return Err(Denied::WrongSwitch);
        }
        let confirmed = row.confirmed | party.bit();
        if confirmed == ALL_PARTIES {
            tx.execute(
                "UPDATE workspaces SET state = ?1, switch = NULL, confirmed = 0 WHERE id = ?2",
                rusqlite::params![State::Private.code(), workspace.as_bytes().as_slice()],
            )?;
            log::append(
                &tx,
                now.unix_seconds,
                &Entry::BecamePrivate { workspace, switch },
            )?;
            tx.commit()?;
            Ok(State::Private)
        } else {
            tx.execute(
                "UPDATE workspaces SET confirmed = ?1 WHERE id = ?2",
                rusqlite::params![i64::from(confirmed), workspace.as_bytes().as_slice()],
            )?;
            tx.commit()?;
            Ok(State::Switching)
        }
    }

    /// Forgets every confirmation of a switch in progress. Called when the
    /// guard starts: what was confirmed before a restart was confirmed about
    /// handlers that may have restarted too.
    pub(crate) fn discard_confirmations(&mut self) -> Result<(), Denied> {
        self.db.conn.execute(
            "UPDATE workspaces SET confirmed = 0 WHERE confirmed <> 0",
            [],
        )?;
        Ok(())
    }

    fn running_in(
        &self,
        workspace: WorkspaceId,
        start: StartId,
        wanted: State,
    ) -> Result<(), Denied> {
        let row = live(&self.db.conn, workspace)?;
        if row.workspace.start != Some(start) {
            return Err(Denied::WrongStart);
        }
        if row.workspace.state != wanted {
            return Err(Denied::WrongState);
        }
        if paused(&self.db.conn)? {
            return Err(Denied::Paused);
        }
        Ok(())
    }

    /// Checks that a workspace is private and running under `start`, and
    /// that nothing is paused. Private data is handed out only against this.
    pub fn require_private(
        &self,
        workspace: WorkspaceId,
        start: StartId,
    ) -> Result<Private, Denied> {
        self.running_in(workspace, start, State::Private)?;
        Ok(Private { workspace, start })
    }

    /// Checks that a workspace is open and running under `start`, and that
    /// nothing is paused. A connection to the internet is opened only
    /// against this, and checked again before data is sent.
    pub fn require_open(&self, workspace: WorkspaceId, start: StartId) -> Result<Open, Denied> {
        self.running_in(workspace, start, State::Open)?;
        Ok(Open { workspace, start })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::db::tests::TempDir;
    use crate::guard::tests::{Counter, at, guard_in, reopen};
    use crate::key::tests::TestDevice;
    use crate::message::Action;

    fn ws(n: u8) -> WorkspaceId {
        WorkspaceId::from_bytes([n; 16])
    }

    fn st(n: u8) -> StartId {
        StartId::from_bytes([n; 16])
    }

    const USER_OPEN: Origin = Origin::User { private: false };
    const USER_PRIVATE: Origin = Origin::User { private: true };
    const PARTIES: [Party; 3] = [Party::NetworkProxy, Party::ModelProxy, Party::Core];

    /// An open workspace, running under start 1.
    fn open_running(guard: &mut Guard<Counter>, n: u8) {
        guard.register_workspace(ws(n), USER_OPEN, at(0)).unwrap();
        guard.register_start(ws(n), st(n), at(0)).unwrap();
    }

    fn switch_fully(guard: &mut Guard<Counter>, workspace: WorkspaceId, start: Option<StartId>) {
        let switch = guard.begin_switch(workspace, at(1)).unwrap();
        for party in PARTIES {
            guard
                .confirm_switch(workspace, start, switch, party, at(2))
                .unwrap();
        }
    }

    #[test]
    fn a_workspaces_first_state_follows_from_where_it_comes_from() {
        let dir = TempDir::new();
        let mut guard = guard_in(&dir, 1);
        assert_eq!(
            guard.register_workspace(ws(1), USER_OPEN, at(0)),
            Ok(State::Open)
        );
        assert_eq!(
            guard.register_workspace(ws(2), USER_PRIVATE, at(0)),
            Ok(State::Private)
        );

        // An open task gets open subtasks; a private one, private subtasks.
        let open_child = Origin::OpenTask { parent: ws(1) };
        let private_child = Origin::PrivateTask { parent: ws(2) };
        assert_eq!(
            guard.register_workspace(ws(3), open_child, at(0)),
            Ok(State::Open)
        );
        assert_eq!(
            guard.register_workspace(ws(4), private_child, at(0)),
            Ok(State::Private)
        );
        assert_eq!(guard.workspace(ws(3)).unwrap().unwrap().parent, Some(ws(1)));

        // A private task can't get an open subtask by naming itself as an
        // open parent, and an open task can't get a private one.
        assert_eq!(
            guard.register_workspace(ws(5), Origin::OpenTask { parent: ws(2) }, at(0)),
            Err(Denied::WrongState)
        );
        assert_eq!(
            guard.register_workspace(ws(5), Origin::PrivateTask { parent: ws(1) }, at(0)),
            Err(Denied::WrongState)
        );
        // A parent nobody registered, or one that was deleted.
        assert_eq!(
            guard.register_workspace(ws(5), Origin::OpenTask { parent: ws(99) }, at(0)),
            Err(Denied::UnknownWorkspace)
        );
        guard.delete_workspace(ws(1), at(1)).unwrap();
        assert_eq!(
            guard.register_workspace(ws(5), open_child, at(1)),
            Err(Denied::DeletedWorkspace)
        );
        assert_eq!(guard.workspace(ws(5)), Ok(None));
    }

    /// The moment a parent begins to switch, it can't hand out open
    /// subtasks any more; what it asks for from then on is private.
    #[test]
    fn a_switching_parent_gets_no_more_open_subtasks() {
        let dir = TempDir::new();
        let mut guard = guard_in(&dir, 1);
        open_running(&mut guard, 1);
        guard.begin_switch(ws(1), at(1)).unwrap();
        assert_eq!(
            guard.register_workspace(ws(2), Origin::OpenTask { parent: ws(1) }, at(2)),
            Err(Denied::WrongState)
        );
        assert_eq!(
            guard.register_workspace(ws(2), Origin::PrivateTask { parent: ws(1) }, at(2)),
            Ok(State::Private)
        );
    }

    #[test]
    fn an_identifier_is_used_once_even_after_deletion() {
        let dir = TempDir::new();
        let mut guard = guard_in(&dir, 1);
        guard
            .register_workspace(ws(1), USER_PRIVATE, at(0))
            .unwrap();
        assert_eq!(
            guard.register_workspace(ws(1), USER_OPEN, at(1)),
            Err(Denied::KnownWorkspace)
        );
        guard.delete_workspace(ws(1), at(2)).unwrap();
        // Deleted and registered again as open: that would be a private
        // workspace's identifier coming back open.
        assert_eq!(
            guard.register_workspace(ws(1), USER_OPEN, at(3)),
            Err(Denied::KnownWorkspace)
        );
        let kept = guard.workspace(ws(1)).unwrap().unwrap();
        assert!(kept.deleted);
        assert_eq!(kept.state, State::Private);
        // Nothing more can be done with it.
        assert_eq!(
            guard.register_start(ws(1), st(1), at(4)),
            Err(Denied::DeletedWorkspace)
        );
        assert_eq!(
            guard.begin_switch(ws(1), at(4)),
            Err(Denied::DeletedWorkspace)
        );
        assert_eq!(
            guard.delete_workspace(ws(1), at(4)),
            Err(Denied::DeletedWorkspace)
        );
        // Across a restart too.
        drop(guard);
        let mut guard = reopen(&dir);
        assert_eq!(
            guard.register_workspace(ws(1), USER_OPEN, at(5)),
            Err(Denied::KnownWorkspace)
        );
    }

    #[test]
    fn at_most_one_start_is_current_and_none_is_used_twice() {
        let dir = TempDir::new();
        let mut guard = guard_in(&dir, 1);
        guard.register_workspace(ws(1), USER_OPEN, at(0)).unwrap();
        guard.register_workspace(ws(2), USER_OPEN, at(0)).unwrap();
        guard.register_start(ws(1), st(1), at(1)).unwrap();
        assert_eq!(guard.workspace(ws(1)).unwrap().unwrap().start, Some(st(1)));

        assert_eq!(
            guard.register_start(ws(1), st(2), at(2)),
            Err(Denied::Running)
        );
        // The same start for another workspace.
        assert_eq!(
            guard.register_start(ws(2), st(1), at(2)),
            Err(Denied::KnownStart)
        );
        assert_eq!(guard.delete_workspace(ws(1), at(2)), Err(Denied::Running));

        assert_eq!(guard.end_start(ws(1), st(1), at(3)), Ok(true));
        assert_eq!(guard.workspace(ws(1)).unwrap().unwrap().start, None);
        // An ended start doesn't come back, for this workspace or another.
        assert_eq!(
            guard.register_start(ws(1), st(1), at(4)),
            Err(Denied::KnownStart)
        );
        assert_eq!(
            guard.register_start(ws(2), st(1), at(4)),
            Err(Denied::KnownStart)
        );
        guard.register_start(ws(1), st(2), at(4)).unwrap();
        assert_eq!(
            guard.register_start(ws(9), st(3), at(4)),
            Err(Denied::UnknownWorkspace)
        );
    }

    /// The same stop sent again, or arriving late, must not end a start
    /// that was registered afterwards.
    #[test]
    fn a_late_or_repeated_stop_does_not_touch_a_later_start() {
        let dir = TempDir::new();
        let mut guard = guard_in(&dir, 1);
        open_running(&mut guard, 1);
        assert_eq!(guard.end_start(ws(1), st(1), at(1)), Ok(true));
        guard.register_start(ws(1), st(2), at(2)).unwrap();

        for _ in 0..3 {
            assert_eq!(guard.end_start(ws(1), st(1), at(3)), Ok(false));
        }
        assert_eq!(guard.workspace(ws(1)).unwrap().unwrap().start, Some(st(2)));
        assert!(guard.require_open(ws(1), st(2)).is_ok());
        assert_eq!(
            guard.end_start(ws(9), st(1), at(3)),
            Err(Denied::UnknownWorkspace)
        );
    }

    #[test]
    fn a_workspace_becomes_private_only_when_all_three_have_confirmed() {
        let dir = TempDir::new();
        let mut guard = guard_in(&dir, 1);
        open_running(&mut guard, 1);
        assert!(guard.require_open(ws(1), st(1)).is_ok());

        let switch = guard.begin_switch(ws(1), at(1)).unwrap();
        // Neither open nor private from this moment.
        assert_eq!(guard.require_open(ws(1), st(1)), Err(Denied::WrongState));
        assert_eq!(guard.require_private(ws(1), st(1)), Err(Denied::WrongState));
        assert_eq!(
            guard.workspace(ws(1)).unwrap().unwrap().switch,
            Some(switch)
        );

        let start = Some(st(1));
        assert_eq!(
            guard.confirm_switch(ws(1), start, switch, Party::NetworkProxy, at(2)),
            Ok(State::Switching)
        );
        // The same service confirming again doesn't count for the others.
        assert_eq!(
            guard.confirm_switch(ws(1), start, switch, Party::NetworkProxy, at(2)),
            Ok(State::Switching)
        );
        assert_eq!(
            guard.confirm_switch(ws(1), start, switch, Party::Core, at(2)),
            Ok(State::Switching)
        );
        assert_eq!(guard.require_private(ws(1), st(1)), Err(Denied::WrongState));
        assert_eq!(
            guard.confirm_switch(ws(1), start, switch, Party::ModelProxy, at(3)),
            Ok(State::Private)
        );
        let private = guard.require_private(ws(1), st(1)).unwrap();
        assert_eq!((private.workspace(), private.start()), (ws(1), st(1)));
        assert_eq!(guard.require_open(ws(1), st(1)), Err(Denied::WrongState));
        assert_eq!(guard.workspace(ws(1)).unwrap().unwrap().switch, None);
    }

    #[test]
    fn confirmations_with_the_wrong_identifiers_change_nothing() {
        let dir = TempDir::new();
        let mut guard = guard_in(&dir, 1);
        open_running(&mut guard, 1);
        open_running(&mut guard, 2);
        let switch = guard.begin_switch(ws(1), at(1)).unwrap();
        let other = guard.begin_switch(ws(2), at(1)).unwrap();
        let start = Some(st(1));

        for party in PARTIES {
            // Another workspace's switch, another start, no start, another
            // workspace altogether, one that isn't switching.
            assert_eq!(
                guard.confirm_switch(ws(1), start, other, party, at(2)),
                Err(Denied::WrongSwitch)
            );
            assert_eq!(
                guard.confirm_switch(ws(1), Some(st(2)), switch, party, at(2)),
                Err(Denied::WrongStart)
            );
            assert_eq!(
                guard.confirm_switch(ws(1), None, switch, party, at(2)),
                Err(Denied::WrongStart)
            );
            assert_eq!(
                guard.confirm_switch(ws(9), start, switch, party, at(2)),
                Err(Denied::UnknownWorkspace)
            );
        }
        assert_eq!(
            guard.workspace(ws(1)).unwrap().unwrap().state,
            State::Switching
        );
        // None of those counted: all three are still needed.
        guard
            .confirm_switch(ws(1), start, switch, Party::Core, at(3))
            .unwrap();
        guard
            .confirm_switch(ws(1), start, switch, Party::ModelProxy, at(3))
            .unwrap();
        assert_eq!(
            guard.workspace(ws(1)).unwrap().unwrap().state,
            State::Switching
        );

        // An open workspace can't be "confirmed" into private.
        open_running(&mut guard, 3);
        assert_eq!(
            guard.confirm_switch(ws(3), Some(st(3)), switch, Party::Core, at(3)),
            Err(Denied::WrongState)
        );
    }

    /// Beginning again voids what was confirmed for the earlier attempt.
    #[test]
    fn a_new_switch_identifier_voids_earlier_confirmations() {
        let dir = TempDir::new();
        let mut guard = guard_in(&dir, 1);
        open_running(&mut guard, 1);
        let start = Some(st(1));
        let first = guard.begin_switch(ws(1), at(1)).unwrap();
        guard
            .confirm_switch(ws(1), start, first, Party::NetworkProxy, at(2))
            .unwrap();
        guard
            .confirm_switch(ws(1), start, first, Party::ModelProxy, at(2))
            .unwrap();

        let second = guard.begin_switch(ws(1), at(3)).unwrap();
        assert_ne!(first, second);
        // The third confirmation of the first attempt arrives late.
        assert_eq!(
            guard.confirm_switch(ws(1), start, first, Party::Core, at(4)),
            Err(Denied::WrongSwitch)
        );
        // And one alone for the second attempt is not enough.
        assert_eq!(
            guard.confirm_switch(ws(1), start, second, Party::Core, at(4)),
            Ok(State::Switching)
        );
    }

    /// Confirmations were given for one start. If that start ends and
    /// another begins, they are about the wrong container.
    #[test]
    fn a_new_start_needs_its_own_confirmations() {
        let dir = TempDir::new();
        let mut guard = guard_in(&dir, 1);
        open_running(&mut guard, 1);
        let switch = guard.begin_switch(ws(1), at(1)).unwrap();
        guard
            .confirm_switch(ws(1), Some(st(1)), switch, Party::NetworkProxy, at(2))
            .unwrap();
        guard
            .confirm_switch(ws(1), Some(st(1)), switch, Party::ModelProxy, at(2))
            .unwrap();
        guard.end_start(ws(1), st(1), at(3)).unwrap();
        guard.register_start(ws(1), st(2), at(4)).unwrap();

        assert_eq!(
            guard.confirm_switch(ws(1), Some(st(1)), switch, Party::Core, at(5)),
            Err(Denied::WrongStart)
        );
        assert_eq!(
            guard.confirm_switch(ws(1), Some(st(2)), switch, Party::Core, at(5)),
            Ok(State::Switching),
            "two confirmations for the old start were counted for the new one"
        );
    }

    #[test]
    fn a_restart_leaves_a_switch_unfinished_and_starts_the_count_again() {
        let dir = TempDir::new();
        let mut guard = guard_in(&dir, 1);
        open_running(&mut guard, 1);
        let switch = guard.begin_switch(ws(1), at(1)).unwrap();
        let start = Some(st(1));
        guard
            .confirm_switch(ws(1), start, switch, Party::NetworkProxy, at(2))
            .unwrap();
        guard
            .confirm_switch(ws(1), start, switch, Party::ModelProxy, at(2))
            .unwrap();
        drop(guard);

        let mut guard = reopen(&dir);
        let after = guard.workspace(ws(1)).unwrap().unwrap();
        assert_eq!(
            (after.state, after.switch),
            (State::Switching, Some(switch))
        );
        assert_eq!(
            guard.confirm_switch(ws(1), start, switch, Party::Core, at(3)),
            Ok(State::Switching),
            "confirmations from before the restart were counted"
        );
        // All three, again.
        guard
            .confirm_switch(ws(1), start, switch, Party::NetworkProxy, at(4))
            .unwrap();
        assert_eq!(
            guard.confirm_switch(ws(1), start, switch, Party::ModelProxy, at(4)),
            Ok(State::Private)
        );
        // And private stays private across a restart.
        drop(guard);
        assert_eq!(
            reopen(&dir).workspace(ws(1)).unwrap().unwrap().state,
            State::Private
        );
    }

    #[test]
    fn nothing_moves_a_workspace_back() {
        let dir = TempDir::new();
        let mut guard = guard_in(&dir, 1);
        open_running(&mut guard, 1);
        switch_fully(&mut guard, ws(1), Some(st(1)));
        assert_eq!(
            guard.workspace(ws(1)).unwrap().unwrap().state,
            State::Private
        );
        assert_eq!(guard.begin_switch(ws(1), at(3)), Err(Denied::WrongState));

        // Not even someone writing to the database with this connection:
        // the database itself refuses a lower state.
        for lower in [State::Switching, State::Open] {
            let attempt = guard.db.conn.execute(
                "UPDATE workspaces SET state = ?1 WHERE id = ?2",
                rusqlite::params![lower.code(), ws(1).as_bytes().as_slice()],
            );
            assert!(
                attempt.is_err(),
                "the database let a workspace go back to {lower:?}"
            );
        }
        guard.register_workspace(ws(2), USER_OPEN, at(4)).unwrap();
        guard.begin_switch(ws(2), at(4)).unwrap();
        let attempt = guard.db.conn.execute(
            "UPDATE workspaces SET state = 0 WHERE id = ?1",
            [ws(2).as_bytes().as_slice()],
        );
        assert!(attempt.is_err());
        assert_eq!(
            guard.workspace(ws(2)).unwrap().unwrap().state,
            State::Switching
        );
    }

    #[test]
    fn the_proofs_are_given_only_for_the_current_start_and_while_not_paused() {
        let dir = TempDir::new();
        let mut guard = guard_in(&dir, 1);
        let device = TestDevice::new(1);
        guard
            .enroll_from_terminal(device.key.as_bytes(), at(0))
            .unwrap();
        open_running(&mut guard, 1);
        guard
            .register_workspace(ws(2), USER_PRIVATE, at(0))
            .unwrap();
        guard.register_start(ws(2), st(2), at(0)).unwrap();

        assert!(guard.require_open(ws(1), st(1)).is_ok());
        assert!(guard.require_private(ws(2), st(2)).is_ok());
        // Each one's proof for the other kind.
        assert_eq!(guard.require_private(ws(1), st(1)), Err(Denied::WrongState));
        assert_eq!(guard.require_open(ws(2), st(2)), Err(Denied::WrongState));
        // Another workspace's start, a start never registered, no workspace.
        assert_eq!(guard.require_open(ws(1), st(2)), Err(Denied::WrongStart));
        assert_eq!(guard.require_private(ws(2), st(9)), Err(Denied::WrongStart));
        assert_eq!(
            guard.require_open(ws(9), st(1)),
            Err(Denied::UnknownWorkspace)
        );

        // Paused: nothing is handed out and nothing connects.
        let pause = guard.pause(at(1)).unwrap();
        assert_eq!(guard.require_open(ws(1), st(1)), Err(Denied::Paused));
        assert_eq!(guard.require_private(ws(2), st(2)), Err(Denied::Paused));
        // Stopping still works while paused.
        assert_eq!(guard.end_start(ws(1), st(1), at(2)), Ok(true));
        // Lifted with a signature, the running one is served again.
        let id = device.key.device_id();
        let action = Action::Resume { pause };
        let (nonce, bytes) = guard.request_nonce(id, action, at(3)).unwrap();
        guard
            .act(id, action, nonce, &device.sign(&bytes), at(3))
            .unwrap();
        assert!(guard.require_private(ws(2), st(2)).is_ok());
        // The stopped one is not, under its old start.
        assert_eq!(guard.require_open(ws(1), st(1)), Err(Denied::WrongStart));

        // Deleted.
        guard.end_start(ws(2), st(2), at(4)).unwrap();
        guard.delete_workspace(ws(2), at(4)).unwrap();
        assert_eq!(
            guard.require_private(ws(2), st(2)),
            Err(Denied::DeletedWorkspace)
        );
    }

    #[test]
    fn a_workspace_that_is_not_running_can_be_switched_too() {
        let dir = TempDir::new();
        let mut guard = guard_in(&dir, 1);
        guard.register_workspace(ws(1), USER_OPEN, at(0)).unwrap();
        switch_fully(&mut guard, ws(1), None);
        assert_eq!(
            guard.workspace(ws(1)).unwrap().unwrap().state,
            State::Private
        );
        // It gets no proof until it runs.
        assert_eq!(guard.require_private(ws(1), st(1)), Err(Denied::WrongStart));
        guard.register_start(ws(1), st(1), at(3)).unwrap();
        assert!(guard.require_private(ws(1), st(1)).is_ok());
    }

    #[test]
    fn every_change_of_state_is_recorded() {
        use tovrel_manifest::{Key, Value, decode};

        let dir = TempDir::new();
        let mut guard = guard_in(&dir, 1);
        open_running(&mut guard, 1);
        switch_fully(&mut guard, ws(1), Some(st(1)));
        guard.end_start(ws(1), st(1), at(3)).unwrap();
        guard.delete_workspace(ws(1), at(4)).unwrap();

        let records = guard.log_after(0).unwrap();
        assert!(log::verify(0, &log::GENESIS, &records).is_ok());
        let kinds: Vec<String> = records
            .iter()
            .map(|record| {
                let Ok(Value::Object(members)) = decode(record, 1) else {
                    return String::new();
                };
                match members.get(&Key::new("kind").unwrap()) {
                    Some(Value::Str(kind)) => kind.clone(),
                    _ => String::new(),
                }
            })
            .collect();
        assert_eq!(
            kinds,
            [
                "workspace-registered",
                "start-registered",
                "switch-began",
                "became-private",
                "start-ended",
                "workspace-deleted"
            ]
        );
        let first = String::from_utf8(records[0].clone()).unwrap();
        assert!(first.contains("\"state\":\"open\"") && first.contains("\"origin\":\"user\""));
    }

    #[test]
    fn a_change_that_cannot_be_recorded_does_not_happen() {
        let dir = TempDir::new();
        let mut guard = guard_in(&dir, 1);
        open_running(&mut guard, 1);
        let switch = guard.begin_switch(ws(1), at(1)).unwrap();
        for party in [Party::NetworkProxy, Party::ModelProxy] {
            guard
                .confirm_switch(ws(1), Some(st(1)), switch, party, at(2))
                .unwrap();
        }
        guard
            .db
            .conn
            .execute_batch(
                "CREATE TRIGGER log_full BEFORE INSERT ON log \
                 BEGIN SELECT RAISE(ABORT, 'full'); END;",
            )
            .unwrap();
        // The last confirmation would make it private; without a record it
        // stays where it was.
        assert_eq!(
            guard.confirm_switch(ws(1), Some(st(1)), switch, Party::Core, at(3)),
            Err(Denied::Storage)
        );
        assert_eq!(
            guard.workspace(ws(1)).unwrap().unwrap().state,
            State::Switching
        );
        assert_eq!(
            guard.register_workspace(ws(2), USER_PRIVATE, at(3)),
            Err(Denied::Storage)
        );
        assert_eq!(guard.workspace(ws(2)), Ok(None));
        assert_eq!(guard.end_start(ws(1), st(1), at(3)), Err(Denied::Storage));
        assert_eq!(guard.workspace(ws(1)).unwrap().unwrap().start, Some(st(1)));
    }
}
