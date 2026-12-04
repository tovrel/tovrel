//! Adding a device with an existing device's signature.
//!
//! Once a device is on the roster, the terminal's link no longer adds
//! devices. A new device is added because a device that can sign agreed to
//! it. The steps that involve only the two devices (the QR code, the secret
//! in it, the six digits the user types) are the page's work; the guard's
//! part is:
//!
//! 1. The existing device presents the new device's request: its public
//!    key, a name, a random number, and the new device's own signature over
//!    those. The guard checks that signature first, so a key that can't sign
//!    never reaches the roster.
//! 2. The guard makes a salt, computes the commitment to the name, and
//!    issues a nonce for "add this key under this name commitment". It
//!    returns salt, nonce and the bytes to sign. The existing device's page
//!    recomputes the commitment from the name it shows.
//! 3. The existing device signs. The guard registers the new device, with
//!    the name and the salt it kept for this nonce.
//!
//! The signed bytes hold the new public key and the commitment, not the
//! name. So the record of who agreed can stay in the activity log after the
//! name has been deleted.
//!
//! The name can't be changed between the request and the signature: the
//! guard uses the name it stored with the nonce, not one sent along with the
//! signature.

use std::collections::BTreeMap;

use tovrel_brand::PRODUCT_ID;
use tovrel_manifest::{Key, Value, encode};

use crate::commit::{self, SALT_LEN};
use crate::guard::{Denied, Entropy, Guard, Now};
use crate::ids::{DeviceId, InstanceId, Nonce};
use crate::key::DeviceKey;
use crate::message::Action;

/// What a new device asks for, as the existing device passes it on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddRequest {
    /// The number the existing device put in its QR code.
    pub number: [u8; 16],
    /// The new device's public key.
    pub public_key: Vec<u8>,
    /// The name the user gave it.
    pub name: String,
    /// A random number the new device made.
    pub page_nonce: [u8; 16],
    /// The new device's own signature over all of the above.
    pub signature: Vec<u8>,
}

/// What the guard hands the existing device to sign.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddOffer {
    /// The action to sign for.
    pub action: Action,
    /// The nonce for it.
    pub nonce: Nonce,
    /// The salt of the name commitment in the action.
    pub salt: [u8; SALT_LEN],
    /// The bytes to sign.
    pub to_sign: Vec<u8>,
}

/// A name waiting for the signature that will register it.
pub(crate) struct PendingName {
    pub(crate) name: String,
    pub(crate) salt: [u8; SALT_LEN],
}

fn hex(bytes: &[u8]) -> String {
    use core::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// The content a new device signs with its own key.
pub(crate) fn request_content(
    instance: InstanceId,
    origin: &str,
    request: &AddRequest,
) -> Option<Vec<u8>> {
    let mut object = BTreeMap::new();
    let mut put = |key: &str, value: String| -> Option<()> {
        object.insert(Key::new(key)?, Value::Str(value));
        Some(())
    };
    put("purpose", format!("{PRODUCT_ID}/add/v1"))?;
    put("instance", instance.to_string())?;
    put("number", hex(&request.number))?;
    put("origin", origin.to_owned())?;
    put("public_key", hex(&request.public_key))?;
    put("name", request.name.clone())?;
    put("page_nonce", hex(&request.page_nonce))?;
    Some(encode(&Value::Object(object)))
}

impl<E: Entropy> Guard<E> {
    /// Step 1 and 2: checks a new device's request and offers the existing
    /// device something to sign.
    pub fn request_add_device(
        &mut self,
        signer: DeviceId,
        request: &AddRequest,
        now: Now,
    ) -> Result<AddOffer, Denied> {
        self.active_device(signer)?;
        let key = DeviceKey::from_bytes(&request.public_key).ok_or(Denied::BadKey)?;
        let covered = request_content(self.instance, &self.settings.console_origin, request)
            .ok_or(Denied::Unencodable)?;
        if !key.verify(&covered, &request.signature) {
            return Err(Denied::BadSignature);
        }
        let mut salt = [0u8; SALT_LEN];
        if !self.entropy.fill(&mut salt) {
            return Err(Denied::NoEntropy);
        }
        let action = Action::AddDevice {
            public_key: *key.as_bytes(),
            name_commitment: commit::device_name(&salt, &request.name)
                .ok_or(Denied::Unencodable)?,
        };
        let (nonce, to_sign) = self.issue(signer, action, now)?;
        // Names whose nonce is no longer alive are dropped here, so this
        // holds only what can still be signed for.
        self.pending_names
            .retain(|pending, _| self.nonces.contains(*pending));
        self.pending_names.insert(
            nonce,
            PendingName {
                name: request.name.clone(),
                salt,
            },
        );
        Ok(AddOffer {
            action,
            nonce,
            salt,
            to_sign,
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
mod tests {
    use super::*;
    use crate::db::tests::TempDir;
    use crate::guard::tests::{Counter, LIFE, ORIGIN, at, guard_in, reopen};
    use crate::key::tests::TestDevice;
    use crate::log;
    use crate::nonce::NonceError;

    /// What an honest new device sends.
    fn request_from(guard: &Guard<Counter>, device: &TestDevice, name: &str) -> AddRequest {
        let mut request = AddRequest {
            number: [0x77; 16],
            public_key: device.key.as_bytes().to_vec(),
            name: name.to_owned(),
            page_nonce: [0x5a; 16],
            signature: Vec::new(),
        };
        let covered = request_content(guard.instance(), ORIGIN, &request).unwrap();
        request.signature = device.sign(&covered);
        request
    }

    /// A guard with one paired device.
    fn paired(dir: &TempDir) -> (Guard<Counter>, TestDevice) {
        let mut guard = guard_in(dir, 1);
        let first = TestDevice::new(1);
        guard
            .enroll_from_terminal(first.key.as_bytes(), at(0))
            .unwrap();
        (guard, first)
    }

    /// The whole of the guard's part, done honestly.
    fn add(
        guard: &mut Guard<Counter>,
        existing: &TestDevice,
        new: &TestDevice,
        name: &str,
        seconds: u64,
    ) -> Result<(), Denied> {
        let signer = existing.key.device_id();
        let request = request_from(guard, new, name);
        let offer = guard.request_add_device(signer, &request, at(seconds))?;
        let signature = existing.sign(&offer.to_sign);
        guard.act(signer, offer.action, offer.nonce, &signature, at(seconds))
    }

    #[test]
    fn an_existing_device_adds_a_new_one() {
        let dir = TempDir::new();
        let (mut guard, first) = paired(&dir);
        let second = TestDevice::new(2);
        let signer = first.key.device_id();

        let request = request_from(&guard, &second, "Tablet");
        let offer = guard.request_add_device(signer, &request, at(1)).unwrap();
        // The page recomputes the commitment from the name it shows and the
        // salt it was given, and finds it in what it is asked to sign.
        let commitment = commit::device_name(&offer.salt, "Tablet").unwrap();
        assert_eq!(
            offer.action,
            Action::AddDevice {
                public_key: *second.key.as_bytes(),
                name_commitment: commitment
            }
        );
        let to_sign = String::from_utf8(offer.to_sign.clone()).unwrap();
        assert!(to_sign.contains(&hex(&commitment)));
        assert!(to_sign.contains(&hex(second.key.as_bytes())));
        assert!(
            !to_sign.contains("Tablet"),
            "the name itself is in the signed bytes"
        );

        let signature = first.sign(&offer.to_sign);
        assert_eq!(
            guard.act(signer, offer.action, offer.nonce, &signature, at(2)),
            Ok(())
        );
        let added = guard.device(second.key.device_id()).unwrap().unwrap();
        assert_eq!(
            (added.name.as_str(), added.added_by, added.revoked),
            ("Tablet", Some(signer), false)
        );

        // The new device can sign from now on, and the terminal stays shut.
        assert!(add(&mut guard, &second, &TestDevice::new(3), "Laptop", 3).is_ok());
        assert_eq!(guard.start_pairing(at(4)), Err(Denied::DevicesExist));
        // It survives a restart.
        drop(guard);
        assert!(
            reopen(&dir)
                .device(second.key.device_id())
                .unwrap()
                .is_some()
        );
    }

    /// The record of the agreement holds the commitment, never the name,
    /// and can be checked from the record alone.
    #[test]
    fn the_record_proves_the_agreement_without_holding_the_name() {
        let dir = TempDir::new();
        let (mut guard, first) = paired(&dir);
        let second = TestDevice::new(2);
        let name = "Dana's very recognisable tablet";
        add(&mut guard, &first, &second, name, 1).unwrap();

        let records = guard.log_after(0).unwrap();
        assert!(log::verify(0, &log::GENESIS, &records).is_ok());
        let record = String::from_utf8(records.last().unwrap().clone()).unwrap();
        assert!(record.contains("\"kind\":\"device-added\""), "{record}");
        assert!(record.contains(&second.key.device_id().to_string()));
        for all in &records {
            let text = String::from_utf8_lossy(all);
            assert!(!text.contains(name) && !text.contains("recognisable"));
        }
        // The signature in the record verifies against the signer's key
        // over the signed bytes in the record.
        use tovrel_manifest::{Key, Value, decode};
        let Value::Object(members) = decode(records.last().unwrap(), 1).unwrap() else {
            panic!("not an object")
        };
        let text = |key: &str| match members.get(&Key::new(key).unwrap()) {
            Some(Value::Str(text)) => text.clone(),
            other => panic!("{key}: {other:?}"),
        };
        let signature: [u8; 64] = crate::ids::parse_hex(&text("signature")).unwrap();
        assert!(first.key.verify(text("signed").as_bytes(), &signature));
    }

    #[test]
    fn the_same_name_gets_a_different_commitment_every_time() {
        let dir = TempDir::new();
        let (mut guard, first) = paired(&dir);
        let signer = first.key.device_id();
        let request = request_from(&guard, &TestDevice::new(2), "Tablet");
        let one = guard.request_add_device(signer, &request, at(1)).unwrap();
        let two = guard.request_add_device(signer, &request, at(1)).unwrap();
        assert_ne!(one.salt, two.salt);
        assert_ne!(one.action, two.action);
        assert_ne!(one.nonce, two.nonce);
    }

    /// A browser whose key can't sign is found out before anything is
    /// offered for signing.
    #[test]
    fn a_new_device_that_cannot_sign_is_refused_at_once() {
        let dir = TempDir::new();
        let (mut guard, first) = paired(&dir);
        let signer = first.key.device_id();
        let second = TestDevice::new(2);
        let honest = request_from(&guard, &second, "Tablet");

        let mut forged = honest.clone();
        forged.signature = TestDevice::new(9).sign(b"anything");
        assert_eq!(
            guard.request_add_device(signer, &forged, at(1)),
            Err(Denied::BadSignature)
        );
        // The relay swaps in another key, or another name, and keeps the
        // honest signature.
        let mut swapped = honest.clone();
        swapped.public_key = TestDevice::new(9).key.as_bytes().to_vec();
        assert_eq!(
            guard.request_add_device(signer, &swapped, at(1)),
            Err(Denied::BadSignature)
        );
        let mut renamed = honest.clone();
        renamed.name = "Tablet (mine)".to_owned();
        assert_eq!(
            guard.request_add_device(signer, &renamed, at(1)),
            Err(Denied::BadSignature)
        );
        let mut bad_key = honest.clone();
        bad_key.public_key = vec![4; 65];
        assert_eq!(
            guard.request_add_device(signer, &bad_key, at(1)),
            Err(Denied::BadKey)
        );
        assert!(guard.pending_names.is_empty());
    }

    #[test]
    fn only_a_device_that_can_sign_may_add_one() {
        let dir = TempDir::new();
        let (mut guard, first) = paired(&dir);
        let second = TestDevice::new(2);
        let stranger = TestDevice::new(9);
        let request = request_from(&guard, &second, "Tablet");

        // Not on the roster.
        assert_eq!(
            guard.request_add_device(stranger.key.device_id(), &request, at(1)),
            Err(Denied::UnknownDevice)
        );
        // On the roster, with an offer in hand, but the signature is the
        // stranger's, or the new device's own.
        let signer = first.key.device_id();
        let offer = guard.request_add_device(signer, &request, at(1)).unwrap();
        for wrong in [stranger.sign(&offer.to_sign), second.sign(&offer.to_sign)] {
            assert_eq!(
                guard.act(signer, offer.action, offer.nonce, &wrong, at(2)),
                Err(Denied::BadSignature)
            );
        }
        assert_eq!(guard.device(second.key.device_id()), Ok(None));
        // A plain nonce request can't stand in for the offer: the guard
        // would have no name to register.
        assert_eq!(
            guard.request_nonce(signer, offer.action, at(2)),
            Err(Denied::NeedsContent)
        );

        // A revoked device with an offer already in hand.
        add(&mut guard, &first, &second, "Tablet", 3).unwrap();
        let third_request = request_from(&guard, &TestDevice::new(3), "Laptop");
        let second_id = second.key.device_id();
        let offer = guard
            .request_add_device(second_id, &third_request, at(4))
            .unwrap();
        let ready = second.sign(&offer.to_sign);
        let (nonce, bytes) = guard
            .request_nonce(signer, Action::RevokeDevice { target: second_id }, at(5))
            .unwrap();
        guard
            .act(
                signer,
                Action::RevokeDevice { target: second_id },
                nonce,
                &first.sign(&bytes),
                at(5),
            )
            .unwrap();
        assert_eq!(
            guard.act(second_id, offer.action, offer.nonce, &ready, at(6)),
            Err(Denied::RevokedDevice)
        );
        assert_eq!(guard.device(TestDevice::new(3).key.device_id()), Ok(None));
    }

    #[test]
    fn an_agreement_adds_one_device_once() {
        let dir = TempDir::new();
        let (mut guard, first) = paired(&dir);
        let signer = first.key.device_id();
        let second = TestDevice::new(2);
        let request = request_from(&guard, &second, "Tablet");
        let offer = guard.request_add_device(signer, &request, at(1)).unwrap();
        let signature = first.sign(&offer.to_sign);
        assert_eq!(
            guard.act(signer, offer.action, offer.nonce, &signature, at(2)),
            Ok(())
        );
        let records = guard.log_after(0).unwrap().len();

        // Replayed, in either shape of the signature.
        for again in [signature.clone(), TestDevice::other_form(&signature)] {
            assert_eq!(
                guard.act(signer, offer.action, offer.nonce, &again, at(3)),
                Err(Denied::Nonce(NonceError::Unknown))
            );
        }
        // A fresh offer for a key that is already on the roster.
        assert_eq!(
            guard.request_add_device(signer, &request, at(3)),
            Err(Denied::KnownDevice)
        );
        // And for one that was revoked: it doesn't come back.
        let (nonce, bytes) = guard
            .request_nonce(
                signer,
                Action::RevokeDevice {
                    target: second.key.device_id(),
                },
                at(4),
            )
            .unwrap();
        let revoke = Action::RevokeDevice {
            target: second.key.device_id(),
        };
        guard
            .act(signer, revoke, nonce, &first.sign(&bytes), at(4))
            .unwrap();
        assert_eq!(
            guard.request_add_device(signer, &request, at(5)),
            Err(Denied::KnownDevice)
        );
        assert_eq!(guard.log_after(0).unwrap().len(), records + 1);
    }

    /// Two offers for the same key are both alive; the first one signed
    /// wins and the second finds the key taken.
    #[test]
    fn a_second_offer_for_the_same_key_finds_it_taken() {
        let dir = TempDir::new();
        let (mut guard, first) = paired(&dir);
        let signer = first.key.device_id();
        let second = TestDevice::new(2);
        let one = guard
            .request_add_device(signer, &request_from(&guard, &second, "Tablet"), at(1))
            .unwrap();
        let two = guard
            .request_add_device(signer, &request_from(&guard, &second, "Other name"), at(1))
            .unwrap();
        assert_eq!(
            guard.act(
                signer,
                one.action,
                one.nonce,
                &first.sign(&one.to_sign),
                at(2)
            ),
            Ok(())
        );
        assert_eq!(
            guard.act(
                signer,
                two.action,
                two.nonce,
                &first.sign(&two.to_sign),
                at(2)
            ),
            Err(Denied::KnownDevice)
        );
        assert_eq!(
            guard.device(second.key.device_id()).unwrap().unwrap().name,
            "Tablet"
        );
    }

    #[test]
    fn an_offer_dies_with_its_nonce_and_its_name_is_dropped() {
        let dir = TempDir::new();
        let (mut guard, first) = paired(&dir);
        let signer = first.key.device_id();
        let second = TestDevice::new(2);
        let request = request_from(&guard, &second, "Tablet");
        let offer = guard.request_add_device(signer, &request, at(1)).unwrap();
        let signature = first.sign(&offer.to_sign);
        let late = at(1 + LIFE.as_secs());
        assert_eq!(
            guard.act(signer, offer.action, offer.nonce, &signature, late),
            Err(Denied::Nonce(NonceError::Expired))
        );
        assert_eq!(guard.pending_names.len(), 1);
        // The next offer sweeps the dead one out.
        guard.request_add_device(signer, &request, late).unwrap();
        assert_eq!(guard.pending_names.len(), 1);
        assert!(!guard.pending_names.contains_key(&offer.nonce));

        // A restart voids offers too.
        let offer = guard.request_add_device(signer, &request, late).unwrap();
        let signature = first.sign(&offer.to_sign);
        drop(guard);
        let mut guard = reopen(&dir);
        assert_eq!(
            guard.act(signer, offer.action, offer.nonce, &signature, at(1)),
            Err(Denied::Nonce(NonceError::Unknown))
        );
        assert_eq!(guard.device(second.key.device_id()), Ok(None));
    }
}
