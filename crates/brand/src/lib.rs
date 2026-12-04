//! The one place where the product name is written down.
//!
//! Every other crate takes the name from here, so that a rename is one change.
//! Package names and system account names are the only exceptions.
//!
//! This crate must stay free of dependencies, secrets and logic: the workspace
//! launcher and the untrusted agent loop both link it.

/// The name shown to people.
pub const PRODUCT_NAME: &str = "Tovrel";

/// The name used in paths, systemd unit names and other identifiers.
///
/// Lowercase ASCII letters only, so it is safe in a unit name and can't be
/// read by systemd as an extra slice level.
pub const PRODUCT_ID: &str = "tovrel";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn id_is_lowercase_ascii_letters() {
        assert!(!PRODUCT_ID.is_empty());
        assert!(PRODUCT_ID.bytes().all(|b| b.is_ascii_lowercase()));
    }

    #[test]
    fn id_matches_name() {
        assert_eq!(PRODUCT_NAME.to_ascii_lowercase(), PRODUCT_ID);
    }
}
