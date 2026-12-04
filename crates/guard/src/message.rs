//! The bytes a device signs.
//!
//! The guard builds them itself, from its own records; it never parses or
//! signs-off on bytes somebody hands it. A signed message is an object in
//! the canonical encoding (`tovrel-manifest`) with exactly these members:
//!
//! - `purpose`: which action this is, with a version. Every action has its
//!   own purpose, so a signature for "disable" can't be presented as
//!   "enable";
//! - `instance`: this installation. A device paired with two installations
//!   signs different bytes for each;
//! - `device`: the device that signs;
//! - `nonce`: a single-use number issued by the guard;
//! - `body`: what the action is about. It names the object it acts on, and
//!   where the meaning depends on current state (which pause), that state.
//!
//! Only the actions that exist so far are here. Which actions sign what is
//! in the design's table. Where the content may be deleted later, the body
//! holds a salted commitment to it and never the content or a plain hash.

use std::collections::BTreeMap;

use tovrel_brand::PRODUCT_ID;
use tovrel_manifest::{Int, Key, Value, encode};

use crate::ids::{CardId, CheckId, ConnectionId, DeviceId, GrantId, InstanceId, Nonce};

fn hex(bytes: &[u8]) -> String {
    use core::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// An action a device can sign for. Each has its own purpose string.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Action {
    /// Revoke a device.
    RevokeDevice {
        /// The device to revoke.
        target: DeviceId,
    },
    /// Add a device.
    AddDevice {
        /// The new device's public key. It names the device; it is not a
        /// secret.
        public_key: [u8; 65],
        /// The salted commitment to the name the user gave it. The name
        /// itself is not signed.
        name_commitment: [u8; 32],
    },
    /// Lift a pause of everything.
    Resume {
        /// The number of the pause the user saw. A signature for one pause
        /// doesn't lift a later one.
        pause: u64,
    },
    /// Create a connection.
    CreateConnection {
        /// The identifier the guard chose for it.
        connection: ConnectionId,
        /// The salted commitment to its kind and settings.
        config: [u8; 32],
    },
    /// Enable a connection that was disabled.
    EnableConnection {
        /// The connection.
        connection: ConnectionId,
        /// The commitment to the configuration the user saw.
        config: [u8; 32],
    },
    /// Disable a connection.
    DisableConnection {
        /// The connection.
        connection: ConnectionId,
        /// The commitment to the configuration the user saw.
        config: [u8; 32],
    },
    /// Delete a connection.
    DeleteConnection {
        /// The connection.
        connection: ConnectionId,
        /// The commitment to the configuration the user saw.
        config: [u8; 32],
    },
    /// Confirm that a suspected injection was a false alarm.
    ConfirmFalseAlarm {
        /// The check.
        check: CheckId,
        /// The salted commitment to the content the user was shown.
        content: [u8; 32],
    },
    /// Let content count as checked although its check keeps failing.
    AllowFailedCheck {
        /// The check.
        check: CheckId,
        /// The salted commitment to the content the user was shown.
        content: [u8; 32],
    },
    /// Create a grant that an approved card offers.
    CreateGrant {
        /// The card.
        card: CardId,
        /// The SHA-256 of the card's manifest, which lists the offers.
        manifest: [u8; 32],
        /// Which of the offers.
        option: u64,
    },
    /// Narrow a reply grant to the mail that triggered each reply.
    NarrowGrant {
        /// The grant.
        grant: GrantId,
    },
    /// Revoke a grant.
    RevokeGrant {
        /// The grant.
        grant: GrantId,
    },
}

impl Action {
    /// The purpose string, with its version.
    pub fn purpose(&self) -> String {
        let name = match self {
            Self::RevokeDevice { .. } => "device-revoke",
            Self::AddDevice { .. } => "device-add",
            Self::Resume { .. } => "resume",
            Self::CreateConnection { .. } => "connection-create",
            Self::EnableConnection { .. } => "connection-enable",
            Self::DisableConnection { .. } => "connection-disable",
            Self::DeleteConnection { .. } => "connection-delete",
            Self::ConfirmFalseAlarm { .. } => "check-false-alarm",
            Self::AllowFailedCheck { .. } => "check-allow-failed",
            Self::CreateGrant { .. } => "grant-create",
            Self::NarrowGrant { .. } => "grant-narrow",
            Self::RevokeGrant { .. } => "grant-revoke",
        };
        format!("{PRODUCT_ID}/{name}/v1")
    }

    /// The action's own content.
    fn body(&self) -> Option<Value> {
        let mut body = BTreeMap::new();
        match *self {
            Self::RevokeDevice { target } => {
                body.insert(Key::new("target")?, Value::Str(target.to_string()));
            }
            Self::AddDevice {
                public_key,
                name_commitment,
            } => {
                body.insert(Key::new("public_key")?, Value::Str(hex(&public_key)));
                body.insert(
                    Key::new("name_commitment")?,
                    Value::Str(hex(&name_commitment)),
                );
            }
            Self::Resume { pause } => {
                body.insert(Key::new("pause")?, Value::Int(Int::new(pause)?));
                // The only scope so far. Resuming one task will be another
                // value here, not another shape.
                body.insert(Key::new("scope")?, Value::Str("all".to_owned()));
            }
            // The four differ only in their purpose.
            Self::CreateConnection { connection, config }
            | Self::EnableConnection { connection, config }
            | Self::DisableConnection { connection, config }
            | Self::DeleteConnection { connection, config } => {
                body.insert(Key::new("connection")?, Value::Str(connection.to_string()));
                body.insert(Key::new("config_commitment")?, Value::Str(hex(&config)));
            }
            Self::ConfirmFalseAlarm { check, content } => {
                body.insert(Key::new("check")?, Value::Str(check.to_string()));
                body.insert(Key::new("content_commitment")?, Value::Str(hex(&content)));
                // The result the user is overruling.
                body.insert(Key::new("result")?, Value::Str("suspected".to_owned()));
            }
            Self::AllowFailedCheck { check, content } => {
                body.insert(Key::new("check")?, Value::Str(check.to_string()));
                body.insert(Key::new("content_commitment")?, Value::Str(hex(&content)));
                body.insert(Key::new("result")?, Value::Str("failed".to_owned()));
            }
            Self::CreateGrant {
                card,
                manifest,
                option,
            } => {
                body.insert(Key::new("card")?, Value::Str(card.to_string()));
                body.insert(Key::new("manifest_sha256")?, Value::Str(hex(&manifest)));
                body.insert(Key::new("option")?, Value::Int(Int::new(option)?));
            }
            Self::NarrowGrant { grant } => {
                body.insert(Key::new("grant")?, Value::Str(grant.to_string()));
                body.insert(Key::new("scope")?, Value::Str("this_mail".to_owned()));
            }
            Self::RevokeGrant { grant } => {
                body.insert(Key::new("grant")?, Value::Str(grant.to_string()));
            }
        }
        Some(Value::Object(body))
    }

    /// The bytes a device signs for this action. `None` only if a number in
    /// the action is too large for the encoding, which the guard's own
    /// counters never are.
    pub fn signed_bytes(
        &self,
        instance: InstanceId,
        device: DeviceId,
        nonce: Nonce,
    ) -> Option<Vec<u8>> {
        let mut message = BTreeMap::new();
        message.insert(Key::new("purpose")?, Value::Str(self.purpose()));
        message.insert(Key::new("instance")?, Value::Str(instance.to_string()));
        message.insert(Key::new("device")?, Value::Str(device.to_string()));
        message.insert(Key::new("nonce")?, Value::Str(nonce.to_string()));
        message.insert(Key::new("body")?, self.body()?);
        Some(encode(&Value::Object(message)))
    }
}

/// The bytes a device signs to approve or to reject a card.
///
/// Approving and rejecting are two purposes. The body names the card, the
/// SHA-256 of the manifest the user was shown, and the decision. The nonce
/// is the card's own, from the manifest, not one requested for the
/// occasion: a card is decided once, and that uses the number up.
pub fn card_decision_bytes(
    approve: bool,
    card: CardId,
    manifest_hash: &[u8; 32],
    instance: InstanceId,
    device: DeviceId,
    nonce: Nonce,
) -> Option<Vec<u8>> {
    let (name, decision) = if approve {
        ("card-approve", "approve")
    } else {
        ("card-reject", "reject")
    };
    let mut body = BTreeMap::new();
    body.insert(Key::new("card")?, Value::Str(card.to_string()));
    body.insert(Key::new("manifest_sha256")?, Value::Str(hex(manifest_hash)));
    body.insert(Key::new("decision")?, Value::Str(decision.to_owned()));
    let mut message = BTreeMap::new();
    message.insert(
        Key::new("purpose")?,
        Value::Str(format!("{PRODUCT_ID}/{name}/v1")),
    );
    message.insert(Key::new("instance")?, Value::Str(instance.to_string()));
    message.insert(Key::new("device")?, Value::Str(device.to_string()));
    message.insert(Key::new("nonce")?, Value::Str(nonce.to_string()));
    message.insert(Key::new("body")?, Value::Object(body));
    Some(encode(&Value::Object(message)))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use tovrel_manifest::decode;

    fn bytes(action: Action) -> Vec<u8> {
        action
            .signed_bytes(
                InstanceId::from_bytes([0x11; 16]),
                DeviceId::from_bytes([0x22; 32]),
                Nonce::from_bytes([0x33; 16]),
            )
            .unwrap()
    }

    #[test]
    fn the_signed_bytes_are_fixed() {
        let action = Action::Resume { pause: 7 };
        assert_eq!(
            String::from_utf8(bytes(action)).unwrap(),
            format!(
                "{{\"body\":{{\"pause\":7,\"scope\":\"all\"}},\"device\":\"{}\",\"instance\":\"{}\",\"nonce\":\"{}\",\"purpose\":\"{PRODUCT_ID}/resume/v1\"}}",
                "22".repeat(32),
                "11".repeat(16),
                "33".repeat(16),
            )
        );
        let action = Action::RevokeDevice {
            target: DeviceId::from_bytes([0x44; 32]),
        };
        assert_eq!(
            String::from_utf8(bytes(action)).unwrap(),
            format!(
                "{{\"body\":{{\"target\":\"{}\"}},\"device\":\"{}\",\"instance\":\"{}\",\"nonce\":\"{}\",\"purpose\":\"{PRODUCT_ID}/device-revoke/v1\"}}",
                "44".repeat(32),
                "22".repeat(32),
                "11".repeat(16),
                "33".repeat(16),
            )
        );
    }

    #[test]
    fn the_bytes_are_canonical() {
        for action in [
            Action::Resume { pause: 0 },
            Action::Resume {
                pause: tovrel_manifest::MAX_INT,
            },
            Action::RevokeDevice {
                target: DeviceId::from_bytes([0; 32]),
            },
        ] {
            let encoded = bytes(action);
            assert!(decode(&encoded, 2).is_ok());
        }
        // A number the encoding can't hold gives no bytes at all, not a
        // truncated or rounded one.
        let too_large = Action::Resume {
            pause: tovrel_manifest::MAX_INT + 1,
        };
        assert!(
            too_large
                .signed_bytes(
                    InstanceId::from_bytes([0; 16]),
                    DeviceId::from_bytes([0; 32]),
                    Nonce::from_bytes([0; 16])
                )
                .is_none()
        );
    }

    /// Anything that differs in meaning differs in the bytes: the action,
    /// its object, the state it refers to, the instance, the device, the
    /// nonce.
    #[test]
    fn every_part_of_the_meaning_changes_the_bytes() {
        let instance = InstanceId::from_bytes([1; 16]);
        let device = DeviceId::from_bytes([2; 32]);
        let nonce = Nonce::from_bytes([3; 16]);
        let base = Action::Resume { pause: 1 };
        let reference = base.signed_bytes(instance, device, nonce).unwrap();
        let variants = [
            Action::Resume { pause: 2 }.signed_bytes(instance, device, nonce),
            Action::RevokeDevice { target: device }.signed_bytes(instance, device, nonce),
            base.signed_bytes(InstanceId::from_bytes([9; 16]), device, nonce),
            base.signed_bytes(instance, DeviceId::from_bytes([9; 32]), nonce),
            base.signed_bytes(instance, device, Nonce::from_bytes([9; 16])),
        ];
        let mut seen = std::collections::HashSet::from([reference]);
        for variant in variants {
            assert!(seen.insert(variant.unwrap()), "two meanings share bytes");
        }
    }

    #[test]
    fn each_action_has_its_own_purpose() {
        let revoke = Action::RevokeDevice {
            target: DeviceId::from_bytes([0; 32]),
        };
        let resume = Action::Resume { pause: 0 };
        assert_ne!(revoke.purpose(), resume.purpose());
        for purpose in [revoke.purpose(), resume.purpose()] {
            assert!(purpose.starts_with(&format!("{PRODUCT_ID}/")));
            assert!(purpose.ends_with("/v1"));
        }
    }

    /// The four changes to a connection carry the same body, so only the
    /// purpose keeps a signature for one from being a signature for another.
    #[test]
    fn the_changes_to_a_connection_differ_only_in_purpose_and_do_differ() {
        let connection = ConnectionId::from_bytes([0x44; 16]);
        let config = [0x55; 32];
        let actions = [
            Action::CreateConnection { connection, config },
            Action::EnableConnection { connection, config },
            Action::DisableConnection { connection, config },
            Action::DeleteConnection { connection, config },
        ];
        assert_eq!(
            String::from_utf8(bytes(Action::DisableConnection { connection, config })).unwrap(),
            format!(
                "{{\"body\":{{\"config_commitment\":\"{}\",\"connection\":\"{}\"}},\"device\":\"{}\",\"instance\":\"{}\",\"nonce\":\"{}\",\"purpose\":\"{PRODUCT_ID}/connection-disable/v1\"}}",
                "55".repeat(32),
                "44".repeat(16),
                "22".repeat(32),
                "11".repeat(16),
                "33".repeat(16),
            )
        );
        let mut purposes = std::collections::HashSet::new();
        let mut signed = std::collections::HashSet::new();
        for action in actions {
            assert!(purposes.insert(action.purpose()));
            assert!(signed.insert(bytes(action)));
        }
        // Another connection, or another configuration, is other bytes.
        let other = Action::DisableConnection {
            connection: ConnectionId::from_bytes([0x45; 16]),
            config,
        };
        assert!(signed.insert(bytes(other)));
        let other = Action::DisableConnection {
            connection,
            config: [0x56; 32],
        };
        assert!(signed.insert(bytes(other)));
    }
}
