//! Identifiers the guard hands out or derives.

use core::fmt;

use sha2::{Digest, Sha256};

fn write_hex(bytes: &[u8], f: &mut fmt::Formatter<'_>) -> fmt::Result {
    for byte in bytes {
        write!(f, "{byte:02x}")?;
    }
    Ok(())
}

/// Parses exactly `2 * N` lowercase hexadecimal digits.
pub(crate) fn parse_hex<const N: usize>(text: &str) -> Option<[u8; N]> {
    let (pairs, []) = text.as_bytes().as_chunks::<2>() else {
        return None;
    };
    if pairs.len() != N {
        return None;
    }
    let nibble = |digit: u8| match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        _ => None,
    };
    let mut out = [0u8; N];
    for (slot, [high, low]) in out.iter_mut().zip(pairs) {
        *slot = (nibble(*high)? << 4) | nibble(*low)?;
    }
    Some(out)
}

macro_rules! id_type {
    ($(#[$doc:meta])* $name:ident, $len:literal) => {
        $(#[$doc])*
        #[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $name([u8; $len]);

        impl $name {
            /// Wraps the bytes.
            pub const fn from_bytes(bytes: [u8; $len]) -> Self {
                Self(bytes)
            }

            /// The bytes.
            pub const fn as_bytes(&self) -> &[u8; $len] {
                &self.0
            }

            /// Parses lowercase hexadecimal digits of exactly the right
            /// length.
            pub fn from_hex(text: &str) -> Option<Self> {
                parse_hex(text).map(Self)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write_hex(&self.0, f)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, concat!(stringify!($name), "({})"), self)
            }
        }
    };
}

id_type!(
    /// Identifies this installation. A device signs it into every message,
    /// so a signature made for one instance means nothing to another, even
    /// when the same device key is paired with both.
    InstanceId,
    16
);
id_type!(
    /// Identifies a device: the SHA-256 of its public key in the one form
    /// the guard accepts (65 bytes, uncompressed).
    DeviceId,
    32
);
id_type!(
    /// A single-use number issued by the guard. Repeats are detected by
    /// this, never by comparing signatures.
    Nonce,
    16
);
id_type!(
    /// Identifies a workspace, the isolated computer of one task. Used once,
    /// also after the workspace is deleted.
    WorkspaceId,
    16
);
id_type!(
    /// Identifies one start of a workspace's container. New for every
    /// start, and used once.
    StartId,
    16
);
id_type!(
    /// Identifies one attempt to move a workspace to private. Confirmations
    /// count only for the attempt they name.
    SwitchId,
    16
);
id_type!(
    /// Identifies a connection: an account or service the installation uses.
    /// Used once, also after the connection is deleted.
    ConnectionId,
    16
);
id_type!(
    /// Identifies an action: one thing an agent asked to have done.
    ActionId,
    16
);
id_type!(
    /// Identifies one tool call. The host makes it; within a workspace it
    /// is not repeated.
    CallId,
    16
);
id_type!(
    /// Identifies an approval card.
    CardId,
    16
);
id_type!(
    /// Identifies a receipt for one read.
    ReceiptId,
    16
);
id_type!(
    /// Identifies an external operation: one approved action, to be carried
    /// out at most once.
    ExternalId,
    16
);
id_type!(
    /// Identifies a release: one approval for text to leave a private
    /// workspace, good for creating one open workspace.
    ReleaseId,
    16
);
id_type!(
    /// Identifies a repeating scheduled task.
    TimerId,
    16
);
id_type!(
    /// Identifies an uploaded attachment. Only the workspace that uploaded
    /// it can use it.
    AttachmentId,
    16
);
id_type!(
    /// Identifies a check of one piece of outside content for instructions
    /// planted in it.
    CheckId,
    16
);
id_type!(
    /// Identifies a snapshot: the checks a workspace depended on at the
    /// moment it saved something for others.
    SnapshotId,
    16
);
id_type!(
    /// Identifies a grant: a standing permission to act without asking.
    GrantId,
    16
);
id_type!(
    /// Identifies a mail. The host makes it; it stands for the connection,
    /// folder, `UIDVALIDITY`, UID and `Message-ID` of one mail, and the agent
    /// can't compose one.
    MailId,
    16
);

impl DeviceId {
    /// The identifier of the device with this public key.
    pub fn of_public_key(sec1_uncompressed: &[u8; 65]) -> Self {
        Self(Sha256::digest(sec1_uncompressed).into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers_print_and_parse_strictly() {
        let id = InstanceId::from_bytes([0xab; 16]);
        assert_eq!(id.to_string(), "ab".repeat(16));
        assert_eq!(InstanceId::from_hex(&id.to_string()), Some(id));
        assert_eq!(
            format!("{id:?}"),
            format!("InstanceId({})", "ab".repeat(16))
        );
        for bad in [
            "",
            &"ab".repeat(15),
            &"ab".repeat(17),
            &"AB".repeat(16),
            &"zz".repeat(16),
        ] {
            assert_eq!(InstanceId::from_hex(bad), None, "{bad:?}");
        }
        assert_eq!(
            DeviceId::from_hex(&"cd".repeat(32)).map(|d| *d.as_bytes()),
            Some([0xcd; 32])
        );
        assert_eq!(DeviceId::from_hex(&"cd".repeat(16)), None);
    }

    #[test]
    fn a_device_is_named_by_the_hash_of_its_key() {
        // SHA-256 of 65 zero bytes.
        let id = DeviceId::of_public_key(&[0u8; 65]);
        assert_eq!(
            id.to_string(),
            "98ce42deef51d40269d542f5314bef2c7468d401ad5d85168bfab4c0108f75f7"
        );
    }
}
