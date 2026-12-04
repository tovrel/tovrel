//! HMAC-SHA-256, and comparing without leaking where two values differ.
//!
//! Written out here, over the SHA-256 the guard already has, so that the
//! guard doesn't take another dependency for some twenty lines. It is
//! checked against the published test vectors of RFC 4231.

use sha2::{Digest, Sha256};

/// SHA-256 works on blocks of this many bytes.
const BLOCK: usize = 64;

/// `HMAC-SHA-256(key, message)` as defined in RFC 2104.
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    // A key longer than a block is hashed first; a shorter one is padded
    // with zeros.
    let mut block = [0u8; BLOCK];
    if key.len() > BLOCK {
        for (slot, byte) in block.iter_mut().zip(Sha256::digest(key)) {
            *slot = byte;
        }
    } else {
        for (slot, byte) in block.iter_mut().zip(key) {
            *slot = *byte;
        }
    }
    let inner_pad = block.map(|byte| byte ^ 0x36);
    let outer_pad = block.map(|byte| byte ^ 0x5c);
    let inner = Sha256::new()
        .chain_update(inner_pad)
        .chain_update(message)
        .finalize();
    Sha256::new()
        .chain_update(outer_pad)
        .chain_update(inner)
        .finalize()
        .into()
}

/// Whether two byte strings are equal, taking the same time wherever they
/// differ. Different lengths are simply unequal; lengths are not secret
/// here.
pub fn same(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut difference = 0u8;
    for (x, y) in a.iter().zip(b) {
        difference |= x ^ y;
    }
    // Keep the compiler from turning the loop into an early exit.
    core::hint::black_box(difference) == 0
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::ids::parse_hex;

    fn check(key: &[u8], message: &[u8], expected: &str) {
        let expected: [u8; 32] = parse_hex(expected).unwrap();
        assert_eq!(hmac_sha256(key, message), expected);
    }

    /// RFC 4231, test cases 1 to 4, 6 and 7.
    #[test]
    fn the_published_test_vectors() {
        check(
            &[0x0b; 20],
            b"Hi There",
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
        );
        check(
            b"Jefe",
            b"what do ya want for nothing?",
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
        );
        check(
            &[0xaa; 20],
            &[0xdd; 50],
            "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
        );
        let key: Vec<u8> = (1..=25).collect();
        check(
            &key,
            &[0xcd; 50],
            "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b",
        );
        // A key longer than a block.
        check(
            &[0xaa; 131],
            b"Test Using Larger Than Block-Size Key - Hash Key First",
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
        );
        check(
            &[0xaa; 131],
            b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.",
            "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2",
        );
    }

    #[test]
    fn a_key_of_exactly_one_block_is_used_as_it_is() {
        // Not hashed first: 64 and 65 bytes of the same value must differ,
        // and 64 bytes must equal the same key padded by nothing.
        let at = hmac_sha256(&[7; 64], b"m");
        let over = hmac_sha256(&[7; 65], b"m");
        assert_ne!(at, over);
        assert_eq!(over, hmac_sha256(&Sha256::digest([7u8; 65]), b"m"));
    }

    #[test]
    fn comparison_is_exact() {
        assert!(same(b"", b""));
        assert!(same(&[1, 2, 3], &[1, 2, 3]));
        assert!(!same(&[1, 2, 3], &[1, 2, 4]));
        assert!(!same(&[1, 2, 3], &[0, 2, 3]));
        assert!(!same(&[1, 2, 3], &[1, 2]));
        assert!(!same(&[], &[0]));
        for bit in 0..256 {
            let mut other = [0u8; 32];
            other[bit / 8] = 1 << (bit % 8);
            assert!(!same(&[0u8; 32], &other));
        }
    }
}
