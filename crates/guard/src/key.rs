//! Device keys and signature checks.
//!
//! A device key is an ECDSA P-256 public key. A signature is exactly 64
//! bytes: `r`, then `s`, 32 bytes each, which is what browsers produce.
//!
//! - A public key has **one accepted form**: 65 bytes, uncompressed, a point
//!   on the curve. The same key written compressed would hash to a different
//!   device identifier, so no other form is read.
//! - A signature of any other length is rejected; no other encoding is
//!   tried.
//! - **Both the high and the low `s` are accepted.** Browsers produce either
//!   about half the time; a guard that took only one would turn down valid
//!   approvals at random. It also means anyone can turn a valid signature
//!   into a second valid one, which is why a repeat is detected by the nonce
//!   in the signed message and never by the signature's bytes.

use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};

use crate::ids::DeviceId;

/// Length of a device public key in its accepted form.
pub const PUBLIC_KEY_LEN: usize = 65;
/// Length of a signature.
pub const SIGNATURE_LEN: usize = 64;

/// A device's public key, already checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceKey {
    bytes: [u8; PUBLIC_KEY_LEN],
    key: VerifyingKey,
}

impl DeviceKey {
    /// Accepts a key only as 65 bytes that start with `0x04` and are a point
    /// on the curve.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let bytes = <[u8; PUBLIC_KEY_LEN]>::try_from(bytes).ok()?;
        let [0x04, ..] = bytes else {
            return None;
        };
        let key = VerifyingKey::from_sec1_bytes(&bytes).ok()?;
        Some(Self { bytes, key })
    }

    /// The key in its accepted form.
    pub fn as_bytes(&self) -> &[u8; PUBLIC_KEY_LEN] {
        &self.bytes
    }

    /// The identifier of the device that holds this key.
    pub fn device_id(&self) -> DeviceId {
        DeviceId::of_public_key(&self.bytes)
    }

    /// Whether `signature` is this device's signature over `message`
    /// (hashed with SHA-256). Any malformed input is simply "no".
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        if signature.len() != SIGNATURE_LEN {
            return false;
        }
        match Signature::from_slice(signature) {
            Ok(signature) => self.key.verify(message, &signature).is_ok(),
            Err(_) => false,
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
pub(crate) mod tests {
    use super::*;
    use p256::ecdsa::SigningKey;
    use p256::ecdsa::signature::Signer;

    /// A device for tests: a fixed private key, so nothing here is random.
    pub(crate) struct TestDevice {
        signing: SigningKey,
        pub(crate) key: DeviceKey,
    }

    impl TestDevice {
        pub(crate) fn new(seed: u8) -> Self {
            let signing = SigningKey::from_slice(&[seed; 32]).unwrap();
            let point = signing.verifying_key().to_sec1_point(false);
            let key = DeviceKey::from_bytes(point.as_bytes()).unwrap();
            Self { signing, key }
        }

        pub(crate) fn sign(&self, message: &[u8]) -> Vec<u8> {
            let signature: Signature = self.signing.sign(message);
            signature.to_bytes().to_vec()
        }

        /// The same signature with `s` replaced by `n - s`: different bytes,
        /// still valid. Anyone can compute it without the private key.
        pub(crate) fn other_form(signature: &[u8]) -> Vec<u8> {
            let signature = Signature::from_slice(signature).unwrap();
            let negated = -*signature.s();
            let other =
                Signature::from_scalars(signature.r().to_bytes(), negated.to_bytes()).unwrap();
            other.to_bytes().to_vec()
        }
    }

    #[test]
    fn a_signature_verifies_only_for_its_key_and_message() {
        let device = TestDevice::new(1);
        let signature = device.sign(b"message");
        assert_eq!(signature.len(), SIGNATURE_LEN);
        assert!(device.key.verify(b"message", &signature));
        assert!(!device.key.verify(b"messagf", &signature));
        assert!(!device.key.verify(b"", &signature));
        assert!(!TestDevice::new(2).key.verify(b"message", &signature));
    }

    #[test]
    fn both_forms_of_s_are_accepted_and_they_differ() {
        let device = TestDevice::new(3);
        let mut high = 0;
        for n in 0u8..40 {
            let message = [n; 8];
            let signature = device.sign(&message);
            let other = TestDevice::other_form(&signature);
            assert_ne!(signature, other);
            assert_eq!(signature[..32], other[..32], "r must not change");
            assert!(device.key.verify(&message, &signature));
            assert!(
                device.key.verify(&message, &other),
                "the other s was refused"
            );
            // One of the two is the high one; count where it was the
            // library's own output, to see both kinds really occur.
            if signature[32..] > other[32..] {
                high += 1;
            }
        }
        assert!(high > 0 && high < 40, "{high} of 40 were high");
    }

    #[test]
    fn signatures_of_any_other_shape_are_refused() {
        let device = TestDevice::new(4);
        let signature = device.sign(b"m");
        assert!(!device.key.verify(b"m", &signature[..63]));
        let mut longer = signature.clone();
        longer.push(0);
        assert!(!device.key.verify(b"m", &longer));
        assert!(!device.key.verify(b"m", &[]));
        assert!(!device.key.verify(b"m", &[0u8; 64]));
        assert!(!device.key.verify(b"m", &[0xff; 64]));
        // A DER encoding of the same signature is not accepted.
        let der = Signature::from_slice(&signature).unwrap().to_der();
        assert!(!device.key.verify(b"m", der.as_bytes()));
        // Every single-bit change makes it invalid.
        for bit in 0..SIGNATURE_LEN * 8 {
            let mut changed = signature.clone();
            changed[bit / 8] ^= 1 << (bit % 8);
            assert!(!device.key.verify(b"m", &changed), "bit {bit}");
        }
    }

    #[test]
    fn a_public_key_has_one_accepted_form() {
        let device = TestDevice::new(5);
        let bytes = *device.key.as_bytes();
        assert_eq!(bytes[0], 0x04);
        assert_eq!(
            DeviceKey::from_bytes(&bytes).unwrap().device_id(),
            device.key.device_id()
        );

        // The compressed form of the same key.
        let compressed = device.signing.verifying_key().to_sec1_point(true);
        assert_eq!(compressed.as_bytes().len(), 33);
        assert!(DeviceKey::from_bytes(compressed.as_bytes()).is_none());
        // Wrong lengths, wrong prefix, and a point that isn't on the curve.
        assert!(DeviceKey::from_bytes(&bytes[..64]).is_none());
        assert!(DeviceKey::from_bytes(&[bytes.as_slice(), &[0]].concat()).is_none());
        assert!(DeviceKey::from_bytes(&[]).is_none());
        let mut prefix = bytes;
        prefix[0] = 0x06;
        assert!(DeviceKey::from_bytes(&prefix).is_none());
        let mut off_curve = bytes;
        off_curve[64] ^= 1;
        assert!(DeviceKey::from_bytes(&off_curve).is_none());
        assert!(DeviceKey::from_bytes(&[0x04; 65]).is_none());
        let mut zero = [0u8; 65];
        zero[0] = 0x04;
        assert!(DeviceKey::from_bytes(&zero).is_none());
    }
}
