//! Pairing the first device.
//!
//! Root runs a command on the host terminal. The guard makes a pairing
//! number and a one-time secret `s`, and the command prints them in a link.
//! The page that opens the link never sends `s`. It sends:
//!
//! - the pairing number, its new public key, a name and a random number of
//!   its own;
//! - a proof: `HMAC(s, content)`, where the content is one canonical object
//!   holding all of the above together with the instance and the console's
//!   origin;
//! - its own signature over the same content, so that a key that can't
//!   actually sign is found out before it is put on the roster.
//!
//! The guard registers the device and answers with a receipt,
//! `HMAC(s, receipt content)`. Then it forgets `s`. The page shows success
//! only after checking the receipt.
//!
//! What follows from this:
//!
//! - Whoever relays the request has no `s`: it can't swap in its own key,
//!   and can't make up a receipt.
//! - **A failed attempt changes nothing.** The link stays good and `s` stays
//!   secret; there is no count of failures and nothing locks. A rule like
//!   "void after five failures" would let anyone who can guess the pairing
//!   number void the user's link.
//! - **A lost reply can be asked for again.** The guard keeps a digest of
//!   the request it honoured and the receipt it computed, until the link
//!   expires, and answers the same request with the same receipt without
//!   registering twice. The digest leaves the signature out: a browser's
//!   signature differs every time it signs.
//! - A link lives for a time given by the caller, on the monotonic clock,
//!   and not across a restart. A new link voids the one before it.
//!
//! In this version the page is served by the same process that relays the
//! request, so a compromised relay can read `s` out of the link. The receipt
//! still keeps an honest page from showing success when nothing was
//! registered.

use std::collections::BTreeMap;
use std::time::Duration;

use sha2::{Digest, Sha256};
use tovrel_brand::PRODUCT_ID;
use tovrel_manifest::{Key, Value, encode};

use crate::guard::{Denied, Entropy, Guard, Now};
use crate::ids::{DeviceId, InstanceId};
use crate::key::DeviceKey;
use crate::mac::{hmac_sha256, same};

/// What the terminal command prints as a link.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PairingLink {
    /// The pairing number. Random; it only tells requests apart.
    pub id: [u8; 16],
    /// The one-time secret. It goes into the link and is never sent back.
    pub secret: [u8; 16],
}

/// What a page sends to pair.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairRequest {
    /// The pairing number from the link.
    pub pairing: [u8; 16],
    /// The device's public key.
    pub public_key: Vec<u8>,
    /// The name the user gave the device. Shown as plain text only.
    pub name: String,
    /// A random number the page made.
    pub page_nonce: [u8; 16],
    /// `HMAC(s, content)`.
    pub proof: [u8; 32],
    /// The device's own signature over the content.
    pub signature: Vec<u8>,
}

/// The guard's answer to a successful pairing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Paired {
    /// The new device's identifier.
    pub device: DeviceId,
    /// `HMAC(s, receipt content)`, for the page to check.
    pub receipt: [u8; 32],
}

/// A link that is open, or was used and is kept for retries.
pub(crate) struct Open {
    id: [u8; 16],
    expires: Duration,
    state: State,
}

enum State {
    /// Not used yet.
    Waiting { secret: [u8; 16] },
    /// Used. The secret is gone; this is what a retry gets.
    Done { request: [u8; 32], paired: Paired },
}

fn hex(bytes: &[u8]) -> String {
    use core::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// The content the proof and the device's signature cover; with a device
/// identifier, the content the receipt covers.
fn content(
    instance: InstanceId,
    origin: &str,
    request: &PairRequest,
    receipt_for: Option<DeviceId>,
) -> Option<Vec<u8>> {
    let mut object = BTreeMap::new();
    let mut put = |key: &str, value: String| -> Option<()> {
        object.insert(Key::new(key)?, Value::Str(value));
        Some(())
    };
    let purpose = match receipt_for {
        None => "pair",
        Some(_) => "pair-receipt",
    };
    put("purpose", format!("{PRODUCT_ID}/{purpose}/v1"))?;
    put("instance", instance.to_string())?;
    put("pairing", hex(&request.pairing))?;
    put("origin", origin.to_owned())?;
    put("public_key", hex(&request.public_key))?;
    put("name", request.name.clone())?;
    put("page_nonce", hex(&request.page_nonce))?;
    if let Some(device) = receipt_for {
        put("device", device.to_string())?;
    }
    Some(encode(&Value::Object(object)))
}

impl<E: Entropy> Guard<E> {
    /// Opens a pairing link, for the host terminal. Only when no device on
    /// the roster can sign: the first device, or after every device was lost
    /// and revoked. A link opened earlier and not used is void from now on.
    pub fn start_pairing(&mut self, now: Now) -> Result<PairingLink, Denied> {
        if self.able_devices()? != 0 {
            return Err(Denied::DevicesExist);
        }
        let mut id = [0u8; 16];
        let mut secret = [0u8; 16];
        if !(self.entropy.fill(&mut id) && self.entropy.fill(&mut secret)) {
            return Err(Denied::NoEntropy);
        }
        self.pairing = Some(Open {
            id,
            expires: now.monotonic.saturating_add(self.settings.pairing_lifetime),
            state: State::Waiting { secret },
        });
        Ok(PairingLink { id, secret })
    }

    /// Handles a pairing request. See the module text.
    pub fn pair(&mut self, request: &PairRequest, now: Now) -> Result<Paired, Denied> {
        let (expires, waiting_secret, done) = match &self.pairing {
            Some(open) if open.id == request.pairing => match &open.state {
                State::Waiting { secret } => (open.expires, Some(*secret), None),
                State::Done { request, paired } => (open.expires, None, Some((*request, *paired))),
            },
            Some(_) | None => return Err(Denied::NoPairing),
        };
        if expires <= now.monotonic {
            // Gone for good, with whatever it held.
            self.pairing = None;
            return Err(Denied::NoPairing);
        }
        let key = DeviceKey::from_bytes(&request.public_key).ok_or(Denied::BadKey)?;
        let covered = content(self.instance, &self.settings.console_origin, request, None)
            .ok_or(Denied::Unencodable)?;
        let digest: [u8; 32] = Sha256::digest(&covered).into();

        if let Some((honoured, paired)) = done {
            // The same request again gets the same receipt. Anything else
            // on a used link is refused.
            return if same(&honoured, &digest) {
                Ok(paired)
            } else {
                Err(Denied::PairingUsed)
            };
        }
        let Some(secret) = waiting_secret else {
            return Err(Denied::NoPairing);
        };
        if !same(&hmac_sha256(&secret, &covered), &request.proof) {
            return Err(Denied::BadProof);
        }
        if !key.verify(&covered, &request.signature) {
            return Err(Denied::BadSignature);
        }

        let device = self.register_first(&key, &request.name, now)?;
        let receipt_content = content(
            self.instance,
            &self.settings.console_origin,
            request,
            Some(device),
        )
        .ok_or(Denied::Unencodable)?;
        let paired = Paired {
            device,
            receipt: hmac_sha256(&secret, &receipt_content),
        };
        // The secret is not kept past this point: the state that held it is
        // replaced. (Rust gives no guarantee that the old bytes are wiped
        // from memory; the guard also turns off memory dumps, elsewhere.)
        self.pairing = Some(Open {
            id: request.pairing,
            expires,
            state: State::Done {
                request: digest,
                paired,
            },
        });
        Ok(paired)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
pub(crate) mod tests {
    use super::*;
    use crate::key::tests::TestDevice;

    /// Builds what an honest page would send for `link`. With no device to
    /// sign with (an invalid key), proof and signature are left empty.
    pub(crate) fn request_for(
        instance: InstanceId,
        origin: &str,
        link: &PairingLink,
        public_key: &[u8],
        device: Option<&TestDevice>,
        name: &str,
    ) -> PairRequest {
        let mut request = PairRequest {
            pairing: link.id,
            public_key: public_key.to_vec(),
            name: name.to_owned(),
            page_nonce: [0x5a; 16],
            proof: [0; 32],
            signature: Vec::new(),
        };
        if let Some(device) = device {
            let covered = content(instance, origin, &request, None).unwrap();
            request.proof = hmac_sha256(&link.secret, &covered);
            request.signature = device.sign(&covered);
        }
        request
    }

    /// What the page computes to check a receipt.
    pub(crate) fn expected_receipt(
        instance: InstanceId,
        origin: &str,
        link: &PairingLink,
        request: &PairRequest,
        device: DeviceId,
    ) -> [u8; 32] {
        hmac_sha256(
            &link.secret,
            &content(instance, origin, request, Some(device)).unwrap(),
        )
    }

    #[test]
    fn the_covered_content_is_fixed_text() {
        let request = PairRequest {
            pairing: [1; 16],
            public_key: vec![4, 5],
            name: "手机 \"A\"".to_owned(),
            page_nonce: [2; 16],
            proof: [0; 32],
            signature: Vec::new(),
        };
        let instance = InstanceId::from_bytes([3; 16]);
        assert_eq!(
            String::from_utf8(content(instance, "https://c.example", &request, None).unwrap())
                .unwrap(),
            format!(
                "{{\"instance\":\"{}\",\"name\":\"手机 \\\"A\\\"\",\"origin\":\"https://c.example\",\"page_nonce\":\"{}\",\"pairing\":\"{}\",\"public_key\":\"0405\",\"purpose\":\"{PRODUCT_ID}/pair/v1\"}}",
                "03".repeat(16),
                "02".repeat(16),
                "01".repeat(16),
            )
        );
        // The receipt covers the same and the device, under its own purpose,
        // so a proof can never be passed off as a receipt.
        let receipt = content(
            instance,
            "https://c.example",
            &request,
            Some(DeviceId::from_bytes([9; 32])),
        )
        .unwrap();
        let receipt = String::from_utf8(receipt).unwrap();
        assert!(receipt.contains(&format!("\"purpose\":\"{PRODUCT_ID}/pair-receipt/v1\"")));
        assert!(receipt.contains(&format!("\"device\":\"{}\"", "09".repeat(32))));
    }

    use crate::db::tests::TempDir;
    use crate::guard::tests::{Counter, ORIGIN, PAIRING_LIFE, at, guard_in, reopen};
    use crate::log;

    /// A guard with an open link, the link, and an honest request for it.
    fn opened(dir: &TempDir, device: &TestDevice) -> (Guard<Counter>, PairingLink, PairRequest) {
        let mut guard = guard_in(dir, 1);
        let link = guard.start_pairing(at(0)).unwrap();
        let request = request_for(
            guard.instance(),
            ORIGIN,
            &link,
            device.key.as_bytes(),
            Some(device),
            "Phone",
        );
        (guard, link, request)
    }

    #[test]
    fn an_honest_pairing_registers_the_device_and_gives_a_receipt() {
        let dir = TempDir::new();
        let device = TestDevice::new(1);
        let (mut guard, link, request) = opened(&dir, &device);
        let paired = guard.pair(&request, at(1)).unwrap();

        assert_eq!(paired.device, device.key.device_id());
        // The page checks the receipt with the secret it kept.
        assert_eq!(
            paired.receipt,
            expected_receipt(guard.instance(), ORIGIN, &link, &request, paired.device)
        );
        assert_ne!(paired.receipt, request.proof);
        let on_roster = guard.device(paired.device).unwrap().unwrap();
        assert_eq!(
            (
                on_roster.name.as_str(),
                on_roster.added_by,
                on_roster.revoked
            ),
            ("Phone", None, false)
        );
        // Recorded, once.
        let records = guard.log_after(0).unwrap();
        assert_eq!(records.len(), 1);
        assert!(log::verify(0, &log::GENESIS, &records).is_ok());
        // With a device that can sign, the terminal opens no further link.
        assert_eq!(guard.start_pairing(at(2)), Err(Denied::DevicesExist));
    }

    /// Whoever relays the request has no `s`. It can put in its own key and
    /// sign with it, but it can't make the proof.
    #[test]
    fn a_swapped_key_is_refused_and_the_link_stays_good() {
        let dir = TempDir::new();
        let device = TestDevice::new(1);
        let (mut guard, _link, honest) = opened(&dir, &device);
        let attacker = TestDevice::new(9);

        // Its own key and signature, the honest proof.
        let mut swapped = honest.clone();
        swapped.public_key = attacker.key.as_bytes().to_vec();
        let covered = content(guard.instance(), ORIGIN, &swapped, None).unwrap();
        swapped.signature = attacker.sign(&covered);
        assert_eq!(guard.pair(&swapped, at(1)), Err(Denied::BadProof));
        // A proof made with a guessed secret.
        swapped.proof = hmac_sha256(&[0u8; 16], &covered);
        assert_eq!(guard.pair(&swapped, at(1)), Err(Denied::BadProof));
        assert_eq!(guard.device(attacker.key.device_id()), Ok(None));

        // Other changes to what the proof covers.
        let mut renamed = honest.clone();
        renamed.name = "Phone (really)".to_owned();
        assert_eq!(guard.pair(&renamed, at(1)), Err(Denied::BadProof));
        let mut other_nonce = honest.clone();
        other_nonce.page_nonce = [0; 16];
        assert_eq!(guard.pair(&other_nonce, at(1)), Err(Denied::BadProof));

        // None of that spoiled the link for the real page.
        assert!(guard.pair(&honest, at(2)).is_ok());
    }

    /// No count of failures, nothing locks: a stranger who knows or guesses
    /// the pairing number can't void the user's link.
    #[test]
    fn any_number_of_failed_attempts_leaves_the_link_good() {
        let dir = TempDir::new();
        let device = TestDevice::new(1);
        let (mut guard, link, honest) = opened(&dir, &device);
        for attempt in 0..200u8 {
            let mut bad = honest.clone();
            bad.proof = [attempt; 32];
            assert_eq!(guard.pair(&bad, at(1)), Err(Denied::BadProof));
            let mut wrong_number = honest.clone();
            wrong_number.pairing = [attempt; 16];
            if wrong_number.pairing != link.id {
                assert_eq!(guard.pair(&wrong_number, at(1)), Err(Denied::NoPairing));
            }
        }
        assert!(guard.pair(&honest, at(2)).is_ok());
    }

    #[test]
    fn a_proof_for_another_origin_or_instance_is_refused() {
        let dir = TempDir::new();
        let device = TestDevice::new(1);
        let (mut guard, link, _) = opened(&dir, &device);
        let key = device.key.as_bytes();
        let elsewhere = request_for(
            guard.instance(),
            "https://evil.example",
            &link,
            key,
            Some(&device),
            "Phone",
        );
        assert_eq!(guard.pair(&elsewhere, at(1)), Err(Denied::BadProof));
        let other_instance = request_for(
            InstanceId::from_bytes([2; 16]),
            ORIGIN,
            &link,
            key,
            Some(&device),
            "Phone",
        );
        assert_eq!(guard.pair(&other_instance, at(1)), Err(Denied::BadProof));
    }

    /// A browser whose stored private key doesn't match the public key it
    /// sends would be a device that can never sign. It is found out before
    /// it is registered, and the link is not used up.
    #[test]
    fn a_key_that_cannot_sign_is_not_registered() {
        let dir = TempDir::new();
        let device = TestDevice::new(1);
        let (mut guard, _link, honest) = opened(&dir, &device);
        let other = TestDevice::new(2);
        let covered = content(guard.instance(), ORIGIN, &honest, None).unwrap();

        let mut mismatched = honest.clone();
        mismatched.signature = other.sign(&covered);
        assert_eq!(guard.pair(&mismatched, at(1)), Err(Denied::BadSignature));
        let mut empty = honest.clone();
        empty.signature = Vec::new();
        assert_eq!(guard.pair(&empty, at(1)), Err(Denied::BadSignature));
        assert_eq!(guard.device(device.key.device_id()), Ok(None));
        assert!(guard.log_after(0).unwrap().is_empty());

        assert!(guard.pair(&honest, at(2)).is_ok());
    }

    #[test]
    fn a_key_in_any_other_form_is_refused() {
        let dir = TempDir::new();
        let device = TestDevice::new(1);
        let (mut guard, link, honest) = opened(&dir, &device);
        for bad_key in [vec![], vec![4u8; 65], device.key.as_bytes()[..64].to_vec()] {
            let request = request_for(guard.instance(), ORIGIN, &link, &bad_key, None, "Phone");
            assert_eq!(guard.pair(&request, at(1)), Err(Denied::BadKey));
        }
        assert!(guard.pair(&honest, at(2)).is_ok());
    }

    /// The reply was lost; the page sends the same request again, perhaps
    /// signed afresh. It gets the same receipt, and nothing is registered
    /// twice.
    #[test]
    fn the_same_request_again_gets_the_same_receipt() {
        let dir = TempDir::new();
        let device = TestDevice::new(1);
        let (mut guard, _link, request) = opened(&dir, &device);
        let first = guard.pair(&request, at(1)).unwrap();

        assert_eq!(guard.pair(&request, at(2)), Ok(first));
        let mut signed_again = request.clone();
        signed_again.signature = TestDevice::other_form(&request.signature);
        assert_ne!(signed_again.signature, request.signature);
        assert_eq!(guard.pair(&signed_again, at(3)), Ok(first));
        // Even a retry with no usable signature: the request is recognised
        // by its content, and the receipt is useless without the secret.
        signed_again.signature = Vec::new();
        assert_eq!(guard.pair(&signed_again, at(3)), Ok(first));
        assert_eq!(guard.log_after(0).unwrap().len(), 1);
    }

    #[test]
    fn a_used_link_registers_nothing_else() {
        let dir = TempDir::new();
        let device = TestDevice::new(1);
        let (mut guard, link, request) = opened(&dir, &device);
        guard.pair(&request, at(1)).unwrap();

        // Someone who has the link too (it was on a screen) and knows the
        // secret: a perfectly formed request for another device.
        let second = TestDevice::new(2);
        let other = request_for(
            guard.instance(),
            ORIGIN,
            &link,
            second.key.as_bytes(),
            Some(&second),
            "Tablet",
        );
        assert_eq!(guard.pair(&other, at(2)), Err(Denied::PairingUsed));
        assert_eq!(guard.device(second.key.device_id()), Ok(None));
        // The same device under another name is another request.
        let renamed = request_for(
            guard.instance(),
            ORIGIN,
            &link,
            device.key.as_bytes(),
            Some(&device),
            "Other",
        );
        assert_eq!(guard.pair(&renamed, at(2)), Err(Denied::PairingUsed));
        assert_eq!(
            guard.device(device.key.device_id()).unwrap().unwrap().name,
            "Phone"
        );
    }

    #[test]
    fn a_link_ends_with_its_time_a_newer_link_or_a_restart() {
        let device = TestDevice::new(1);

        // Time. Valid until just before the end, then gone.
        let dir = TempDir::new();
        let (mut guard, _link, request) = opened(&dir, &device);
        let end = at(PAIRING_LIFE.as_secs());
        assert_eq!(guard.pair(&request, end), Err(Denied::NoPairing));
        assert_eq!(
            guard.pair(&request, at(1)),
            Err(Denied::NoPairing),
            "an expired link came back"
        );

        // A newer link.
        let dir = TempDir::new();
        let (mut guard, old_link, old_request) = opened(&dir, &device);
        let new_link = guard.start_pairing(at(1)).unwrap();
        assert_ne!(old_link, new_link);
        assert_eq!(guard.pair(&old_request, at(2)), Err(Denied::NoPairing));
        // The old secret with the new number doesn't work either.
        let mut mixed = old_request.clone();
        mixed.pairing = new_link.id;
        assert_eq!(guard.pair(&mixed, at(2)), Err(Denied::BadProof));
        let fresh = request_for(
            guard.instance(),
            ORIGIN,
            &new_link,
            device.key.as_bytes(),
            Some(&device),
            "Phone",
        );
        assert!(guard.pair(&fresh, at(3)).is_ok());

        // A restart.
        let dir = TempDir::new();
        let (guard, _link, request) = opened(&dir, &device);
        drop(guard);
        let mut guard = reopen(&dir);
        assert_eq!(guard.pair(&request, at(1)), Err(Denied::NoPairing));
        assert_eq!(guard.device(device.key.device_id()), Ok(None));
    }

    #[test]
    fn a_name_is_kept_exactly_as_text() {
        let dir = TempDir::new();
        let device = TestDevice::new(1);
        let mut guard = guard_in(&dir, 1);
        let link = guard.start_pairing(at(0)).unwrap();
        let name = "阿明的 iPhone \u{202e}<b>\"x\"</b>\n";
        let request = request_for(
            guard.instance(),
            ORIGIN,
            &link,
            device.key.as_bytes(),
            Some(&device),
            name,
        );
        let paired = guard.pair(&request, at(1)).unwrap();
        // Stored as given; making it safe to show is the console's work.
        assert_eq!(guard.device(paired.device).unwrap().unwrap().name, name);
    }
}
