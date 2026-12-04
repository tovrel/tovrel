//! Single-use numbers for signed actions.
//!
//! Before a device signs an action, the guard issues a nonce that is tied to
//! that device and to that exact action. The signature is accepted once, for
//! that device and action, while the nonce is alive.
//!
//! - Nonces live in memory only: a restart voids every one of them.
//! - Time is a monotonic clock, passed in as "time since the guard
//!   started", so changing the wall clock neither revives nor kills a nonce.
//! - How long a nonce lives is given by the caller. The right value has to
//!   come from watching real approvals on real devices; none is built in.
//! - A used or expired nonce is forgotten. Forgetting is safe because an
//!   unknown nonce is refused.

use std::collections::HashMap;
use std::time::Duration;

use crate::ids::{DeviceId, Nonce};
use crate::message::Action;

/// Why a nonce was not accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NonceError {
    /// Never issued, already used, voided by a restart, or forgotten after
    /// it expired.
    Unknown,
    /// Issued, but its time has passed.
    Expired,
    /// Issued to another device or for another action.
    Mismatch,
}

struct Issued {
    device: DeviceId,
    action: Action,
    expires: Duration,
}

/// The nonces that are alive.
pub struct NonceTable {
    lifetime: Duration,
    live: HashMap<Nonce, Issued>,
}

impl NonceTable {
    /// A table whose nonces live for `lifetime`.
    pub fn new(lifetime: Duration) -> Self {
        Self {
            lifetime,
            live: HashMap::new(),
        }
    }

    /// Records a new nonce for a device and an action. Expired ones are
    /// dropped on the way, so the table holds only what can still be used.
    pub fn issue(&mut self, nonce: Nonce, device: DeviceId, action: Action, now: Duration) {
        self.live.retain(|_, issued| issued.expires > now);
        self.live.insert(
            nonce,
            Issued {
                device,
                action,
                expires: now.saturating_add(self.lifetime),
            },
        );
    }

    /// Checks a nonce without using it up.
    pub fn check(
        &self,
        nonce: Nonce,
        device: DeviceId,
        action: Action,
        now: Duration,
    ) -> Result<(), NonceError> {
        let issued = self.live.get(&nonce).ok_or(NonceError::Unknown)?;
        if issued.expires <= now {
            return Err(NonceError::Expired);
        }
        if issued.device != device || issued.action != action {
            return Err(NonceError::Mismatch);
        }
        Ok(())
    }

    /// Whether a nonce is held (alive, or expired and not yet dropped).
    pub fn contains(&self, nonce: Nonce) -> bool {
        self.live.contains_key(&nonce)
    }

    /// Uses a nonce up. Call it only after [`NonceTable::check`] and the
    /// signature check have both passed, and before the action takes effect.
    pub fn consume(&mut self, nonce: Nonce) {
        self.live.remove(&nonce);
    }

    /// Voids every nonce issued to a device, for when it is revoked.
    pub fn void_device(&mut self, device: DeviceId) {
        self.live.retain(|_, issued| issued.device != device);
    }

    /// How many nonces are alive or not yet dropped.
    pub fn len(&self) -> usize {
        self.live.len()
    }

    /// Whether no nonce is held.
    pub fn is_empty(&self) -> bool {
        self.live.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIFE: Duration = Duration::from_secs(60);
    const T0: Duration = Duration::from_secs(1_000);

    fn device(n: u8) -> DeviceId {
        DeviceId::from_bytes([n; 32])
    }

    fn nonce(n: u8) -> Nonce {
        Nonce::from_bytes([n; 16])
    }

    const RESUME: Action = Action::Resume { pause: 1 };

    #[test]
    fn a_nonce_works_once_for_its_device_and_action() {
        let mut table = NonceTable::new(LIFE);
        table.issue(nonce(1), device(1), RESUME, T0);
        assert_eq!(table.check(nonce(1), device(1), RESUME, T0), Ok(()));
        // Checking doesn't use it up.
        assert_eq!(table.check(nonce(1), device(1), RESUME, T0), Ok(()));
        table.consume(nonce(1));
        assert_eq!(
            table.check(nonce(1), device(1), RESUME, T0),
            Err(NonceError::Unknown)
        );
        assert!(table.is_empty());
    }

    #[test]
    fn another_device_or_action_does_not_match() {
        let mut table = NonceTable::new(LIFE);
        table.issue(nonce(1), device(1), RESUME, T0);
        let mismatches = [
            (device(2), RESUME),
            (device(1), Action::Resume { pause: 2 }),
            (device(1), Action::RevokeDevice { target: device(1) }),
        ];
        for (who, what) in mismatches {
            assert_eq!(
                table.check(nonce(1), who, what, T0),
                Err(NonceError::Mismatch)
            );
        }
        // A failed attempt by someone else doesn't use it up.
        assert_eq!(table.check(nonce(1), device(1), RESUME, T0), Ok(()));
        assert_eq!(
            table.check(nonce(2), device(1), RESUME, T0),
            Err(NonceError::Unknown)
        );
    }

    #[test]
    fn a_nonce_expires_exactly_at_the_end_of_its_life() {
        let mut table = NonceTable::new(LIFE);
        table.issue(nonce(1), device(1), RESUME, T0);
        let last = T0 + LIFE - Duration::from_nanos(1);
        assert_eq!(table.check(nonce(1), device(1), RESUME, last), Ok(()));
        assert_eq!(
            table.check(nonce(1), device(1), RESUME, T0 + LIFE),
            Err(NonceError::Expired)
        );
        // Issuing another one later drops it for good.
        table.issue(nonce(2), device(1), RESUME, T0 + LIFE);
        assert_eq!(table.len(), 1);
        assert_eq!(
            table.check(nonce(1), device(1), RESUME, T0 + LIFE),
            Err(NonceError::Unknown)
        );
    }

    #[test]
    fn expired_nonces_do_not_pile_up() {
        let mut table = NonceTable::new(LIFE);
        for n in 0..200u8 {
            let now = T0 + LIFE * u32::from(n);
            table.issue(nonce(n), device(1), RESUME, now);
            assert!(table.len() <= 1, "{} held", table.len());
        }
    }

    #[test]
    fn revoking_a_device_voids_only_its_nonces() {
        let mut table = NonceTable::new(LIFE);
        table.issue(nonce(1), device(1), RESUME, T0);
        table.issue(nonce(2), device(2), RESUME, T0);
        table.void_device(device(1));
        assert_eq!(
            table.check(nonce(1), device(1), RESUME, T0),
            Err(NonceError::Unknown)
        );
        assert_eq!(table.check(nonce(2), device(2), RESUME, T0), Ok(()));
    }

    #[test]
    fn a_clock_near_its_end_does_not_wrap() {
        let mut table = NonceTable::new(LIFE);
        table.issue(nonce(1), device(1), RESUME, Duration::MAX);
        assert_eq!(
            table.check(nonce(1), device(1), RESUME, Duration::MAX),
            Err(NonceError::Expired)
        );
    }
}
