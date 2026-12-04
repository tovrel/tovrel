//! Which host user and group IDs a workspace gets.
//!
//! Every workspace owns three consecutive host IDs that no other workspace and
//! no service uses, and that are never handed out again:
//!
//! | In the container | On the host | Used by |
//! | --- | --- | --- |
//! | 0 | first | gVisor startup and its file proxy; not root on the host |
//! | 1000 | first + 1 | the runner, the agent and background programs |
//! | 65534 | first + 2 | gVisor's low-privilege sandbox process |
//!
//! User IDs and group IDs use the same mapping. The installer chooses the
//! range and checks it against the system; this module only divides it up.

use core::fmt;

/// Host IDs per workspace. Three, because the container uses three accounts.
pub const IDS_PER_WORKSPACE: u32 = 3;

/// The container account that gVisor starts as.
pub const CONTAINER_ROOT: u32 = 0;
/// The container account that programs run as.
pub const CONTAINER_USER: u32 = 1000;
/// The container account of gVisor's sandbox process.
pub const CONTAINER_SANDBOX: u32 = 65534;

/// Host IDs that must never be inside a workspace range, whatever the
/// installer found free: root, the overflow ID `nobody`, and the two values
/// that mean "no ID" (`-1` as 16 and as 32 bits).
const SPECIAL_HOST_IDS: [u32; 4] = [0, 65534, 65535, u32::MAX];

/// Why a range was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RangeError {
    /// Too short for even one workspace.
    TooShort,
    /// Runs past the largest possible ID.
    Overflow,
    /// Contains an ID with a special meaning on Linux.
    ContainsSpecialId(u32),
}

impl fmt::Display for RangeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort => f.write_str("range is too short for one workspace"),
            Self::Overflow => f.write_str("range runs past the largest ID"),
            Self::ContainsSpecialId(id) => write!(f, "range contains the special ID {id}"),
        }
    }
}

impl core::error::Error for RangeError {}

/// A range of host IDs reserved for workspaces.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostIdRange {
    first: u32,
    len: u32,
}

impl HostIdRange {
    /// Accepts `len` IDs starting at `first`.
    pub fn new(first: u32, len: u32) -> Result<Self, RangeError> {
        if len < IDS_PER_WORKSPACE {
            return Err(RangeError::TooShort);
        }
        let last = first.checked_add(len - 1).ok_or(RangeError::Overflow)?;
        for special in SPECIAL_HOST_IDS {
            if (first..=last).contains(&special) {
                return Err(RangeError::ContainsSpecialId(special));
            }
        }
        Ok(Self { first, len })
    }

    /// The first ID of the range.
    pub fn first(&self) -> u32 {
        self.first
    }

    /// How many IDs the range has.
    #[allow(clippy::len_without_is_empty)]
    pub fn len(&self) -> u32 {
        self.len
    }

    /// How many workspaces the range can ever hold. IDs are not reused, so
    /// this counts deleted workspaces too.
    pub fn capacity(&self) -> u32 {
        self.len / IDS_PER_WORKSPACE
    }

    /// The IDs of the workspace in the given slot, or `None` when the range
    /// is used up. The caller must then refuse to create the workspace; it
    /// must not fall back to a slot that was used before.
    pub fn slot(&self, index: u32) -> Option<HostIds> {
        if index >= self.capacity() {
            return None;
        }
        let root = self
            .first
            .checked_add(index.checked_mul(IDS_PER_WORKSPACE)?)?;
        Some(HostIds {
            root,
            user: root.checked_add(1)?,
            sandbox: root.checked_add(2)?,
        })
    }
}

/// The three host IDs of one workspace.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostIds {
    root: u32,
    user: u32,
    sandbox: u32,
}

impl HostIds {
    /// The three IDs that start at `first`, without a range to check them
    /// against. Only for the mapping helper, whose parent took the IDs from
    /// a checked range; the special IDs are still refused.
    #[cfg(target_os = "linux")]
    pub(crate) fn from_first(first: u32) -> Option<Self> {
        HostIdRange::new(first, IDS_PER_WORKSPACE).ok()?.slot(0)
    }

    /// Host ID behind container ID 0. Also the group that owns the socket
    /// directories, because programs run with container group 0.
    pub fn root(&self) -> u32 {
        self.root
    }

    /// Host ID behind container ID 1000. A host service must see exactly this
    /// user ID on a connection from the workspace.
    pub fn user(&self) -> u32 {
        self.user
    }

    /// Host ID behind container ID 65534.
    pub fn sandbox(&self) -> u32 {
        self.sandbox
    }

    /// The text for `uid_map` and for `gid_map`: three lines of one ID each.
    /// Nothing else is mapped, so no other host ID is reachable.
    pub fn id_map(&self) -> String {
        format!(
            "{CONTAINER_ROOT} {} 1\n{CONTAINER_USER} {} 1\n{CONTAINER_SANDBOX} {} 1\n",
            self.root, self.user, self.sandbox
        )
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn slots_follow_the_design() {
        let range = HostIdRange::new(200_000, 9).unwrap();
        assert_eq!(range.capacity(), 3);
        let first = range.slot(0).unwrap();
        assert_eq!(
            (first.root(), first.user(), first.sandbox()),
            (200_000, 200_001, 200_002)
        );
        let last = range.slot(2).unwrap();
        assert_eq!(
            (last.root(), last.user(), last.sandbox()),
            (200_006, 200_007, 200_008)
        );
        assert_eq!(
            first.id_map(),
            "0 200000 1\n1000 200001 1\n65534 200002 1\n"
        );
    }

    #[test]
    fn a_used_up_range_gives_nothing() {
        let range = HostIdRange::new(200_000, 9).unwrap();
        assert_eq!(range.slot(3), None);
        assert_eq!(range.slot(u32::MAX), None);
        // Left-over IDs that don't make a full workspace are not handed out.
        let range = HostIdRange::new(200_000, 11).unwrap();
        assert_eq!(range.capacity(), 3);
        assert_eq!(range.slot(3), None);
    }

    #[test]
    fn no_two_slots_share_an_id_and_all_stay_inside() {
        let (first, len) = (1_879_048_192u32, 3_000u32);
        let range = HostIdRange::new(first, len).unwrap();
        let mut seen = HashSet::new();
        for index in 0..range.capacity() {
            let ids = range.slot(index).unwrap();
            for id in [ids.root(), ids.user(), ids.sandbox()] {
                assert!((first..first + len).contains(&id));
                assert!(seen.insert(id), "{id} handed out twice");
            }
        }
        assert_eq!(seen.len(), 3_000);
    }

    #[test]
    fn short_and_overflowing_ranges_are_refused() {
        for len in 0..IDS_PER_WORKSPACE {
            assert_eq!(HostIdRange::new(200_000, len), Err(RangeError::TooShort));
        }
        assert_eq!(HostIdRange::new(u32::MAX - 1, 3), Err(RangeError::Overflow));
        assert_eq!(
            HostIdRange::new(u32::MAX, u32::MAX),
            Err(RangeError::Overflow)
        );
    }

    #[test]
    fn special_ids_are_never_inside_a_range() {
        assert_eq!(
            HostIdRange::new(0, 3),
            Err(RangeError::ContainsSpecialId(0))
        );
        assert_eq!(
            HostIdRange::new(65_532, 3),
            Err(RangeError::ContainsSpecialId(65534))
        );
        assert_eq!(
            HostIdRange::new(65_535, 3),
            Err(RangeError::ContainsSpecialId(65535))
        );
        assert_eq!(
            HostIdRange::new(60_000, 100_000),
            Err(RangeError::ContainsSpecialId(65534))
        );
        // Ends exactly on the 32-bit "no ID" value, without overflowing.
        assert_eq!(
            HostIdRange::new(u32::MAX - 2, 3),
            Err(RangeError::ContainsSpecialId(u32::MAX))
        );
        // Right next to the special values is fine.
        assert!(HostIdRange::new(65_536, 3).is_ok());
        assert!(HostIdRange::new(u32::MAX - 3, 3).is_ok());
        assert!(HostIdRange::new(1, 65_533).is_ok());
    }

    #[test]
    fn the_last_slot_of_the_highest_range_does_not_overflow() {
        let range = HostIdRange::new(u32::MAX - 6, 6).unwrap();
        let ids = range.slot(1).unwrap();
        assert_eq!(ids.sandbox(), u32::MAX - 1);
        assert_eq!(range.slot(2), None);
    }
}
