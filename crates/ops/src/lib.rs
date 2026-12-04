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
//! Here so far: sending a mail and saving a draft ([`mail`]), releasing
//! text from a private workspace ([`flow`]), and the settings of a repeating
//! scheduled task ([`timer`]).

#![forbid(unsafe_code)]

pub mod flow;
pub mod mail;
pub mod timer;

/// Why parameters were refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParamError {
    /// Not the canonical writing of an object with exactly the expected
    /// keys and types.
    Shape,
    /// An address is not a plain `local@domain` in the accepted form.
    Address,
    /// No address in `to`, `cc` or `bcc`.
    NoRecipient,
    /// The subject has a line break, a control character or a character
    /// that changes the direction of text.
    Subject,
    /// The body has a carriage return.
    Body,
    /// `in_reply_to` is not a `Message-ID` in the accepted form.
    MessageId,
    /// The text to release is empty.
    Text,
    /// A setting of a scheduled task is not in its accepted writing.
    Schedule,
}
