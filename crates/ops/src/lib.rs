//! The parameters of operations.
//!
//! The guard decides about an action from its parameters, and a connector
//! later builds a request from the same bytes. Both use this crate, so the
//! two can't read one set of bytes in two ways.
//!
//! Parameters arrive as an object in the canonical encoding
//! (`tovrel-manifest`). Each operation has a fixed set of keys: an unknown
//! key, a missing one or a value of the wrong type is a rejection. A value
//! has one accepted writing, so equal meaning gives equal bytes and the
//! same fingerprint.
//!
//! So far only sending a mail and saving a draft are here ([`mail`]).

#![forbid(unsafe_code)]

pub mod mail;
