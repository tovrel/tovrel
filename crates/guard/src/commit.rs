//! Salted commitments.
//!
//! When a device agrees to something whose content may later be deleted (a
//! device's name, a connection's settings), its signature does not cover the
//! content itself but a commitment to it:
//!
//! `SHA-256` of the canonical encoding of an object with three members: the
//! purpose of this kind of commitment, a 32-byte random salt, and the
//! content.
//!
//! The signed bytes then hold only identifiers, choices and commitments, so
//! they and the signature can stay in the activity log for good and still
//! prove that the device agreed. The content and its salt are kept apart and
//! deleted together. With the salt gone, the commitment can't be used to
//! test guesses at the content, however short or predictable it was.
//!
//! What matters is that the salt is deleted, not merely that there is one:
//! a salt that stays next to the commitment lets anyone try candidates.
//!
//! The guard makes the salt and hands it out with the content; the page
//! computes the commitment again from what it actually shows, and signs only
//! if it gets the same value.

use std::collections::BTreeMap;

use sha2::{Digest, Sha256};
use tovrel_brand::PRODUCT_ID;
use tovrel_manifest::{Key, Value, encode};

/// Length of a salt: as long as the hash.
pub const SALT_LEN: usize = 32;

fn hex(bytes: &[u8]) -> String {
    use core::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// The commitment to `content` under `salt`, for one kind of content. Each
/// kind has its own purpose, so a commitment to a device name can't stand
/// in for one to anything else.
pub fn commitment(kind: &str, salt: &[u8; SALT_LEN], content: Value) -> Option<[u8; 32]> {
    let mut object = BTreeMap::new();
    object.insert(
        Key::new("purpose")?,
        Value::Str(format!("{PRODUCT_ID}/commit/{kind}/v1")),
    );
    object.insert(Key::new("salt")?, Value::Str(hex(salt)));
    object.insert(Key::new("content")?, content);
    Some(Sha256::digest(encode(&Value::Object(object))).into())
}

/// The commitment to a device's name.
pub fn device_name(salt: &[u8; SALT_LEN], name: &str) -> Option<[u8; 32]> {
    commitment("device-name", salt, Value::Str(name.to_owned()))
}

/// The commitment to a connection's kind and settings. `content` is the
/// object with those two members.
pub fn connection_config(salt: &[u8; SALT_LEN], content: Value) -> Option<[u8; 32]> {
    commitment("connection-config", salt, content)
}

/// The commitment to content that was checked for planted instructions.
/// The guard never has the content, only its SHA-256.
pub fn checked_content(salt: &[u8; SALT_LEN], content_hash: &[u8; 32]) -> Option<[u8; 32]> {
    commitment("check-content", salt, Value::Str(hex(content_hash)))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn a_commitment_is_the_hash_of_fixed_text() {
        let salt = [0x11; 32];
        let text = format!(
            "{{\"content\":\"Phone\",\"purpose\":\"{PRODUCT_ID}/commit/device-name/v1\",\"salt\":\"{}\"}}",
            "11".repeat(32)
        );
        let expected: [u8; 32] = Sha256::digest(text.as_bytes()).into();
        assert_eq!(device_name(&salt, "Phone"), Some(expected));
    }

    #[test]
    fn salt_content_and_kind_each_change_it() {
        let base = device_name(&[1; 32], "Phone").unwrap();
        assert_ne!(device_name(&[2; 32], "Phone").unwrap(), base);
        assert_ne!(device_name(&[1; 32], "Phone ").unwrap(), base);
        assert_ne!(
            commitment("other", &[1; 32], Value::Str("Phone".to_owned())).unwrap(),
            base
        );
        // Text that needs escaping, and text that doesn't, are both fine and
        // distinct.
        let odd = device_name(&[1; 32], "a\"b\\c\n").unwrap();
        assert_ne!(odd, device_name(&[1; 32], "a\"b\\c").unwrap());
    }

    /// Why the salt has to go when the content goes. A short, guessable
    /// content is found at once while the salt is known, and there is
    /// nothing to compare against once it isn't.
    #[test]
    fn with_the_salt_a_guessable_content_is_found_by_trying() {
        let salt = [7; 32];
        let secret = "Phone 17";
        let kept = device_name(&salt, secret).unwrap();
        let found = (0..100)
            .map(|n| format!("Phone {n}"))
            .find(|candidate| device_name(&salt, candidate) == Some(kept));
        assert_eq!(found.as_deref(), Some(secret));
        // Without the salt, every candidate needs a guess at 256 bits too;
        // the same candidates under any other salt find nothing.
        let found = (0..100)
            .map(|n| format!("Phone {n}"))
            .find(|candidate| device_name(&[8; 32], candidate) == Some(kept));
        assert_eq!(found, None);
    }
}
