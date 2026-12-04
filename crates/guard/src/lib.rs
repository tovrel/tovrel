//! The guard.
//!
//! The guard decides whether something may be done, asks a person when it
//! must, and makes sure that what is then done is what the person agreed
//! to. It parses no outside content, uses no network, holds no account
//! secret and calls no model.
//!
//! This crate is at its beginning. What exists:
//!
//! - `key`: device public keys and signature checks (ECDSA P-256, 64-byte
//!   signatures, both forms of `s`);
//! - `message`: the bytes a device signs, built by the guard itself;
//! - `nonce`: single-use numbers, in memory, on a monotonic clock;
//! - `db`: the guard's SQLite database and its settings;
//! - `log`: the activity log, a chain of records written with each decision;
//! - `pairing`: the first device, through a link from the host terminal;
//! - `commit`: salted commitments, for content that may be deleted later;
//! - `add`: adding a device with an existing device's signature;
//! - `guard`: the device roster, revoking a device, pausing without a
//!   signature and resuming with one;
//! - `workspace`: workspaces, their starts, and the one-way move from open
//!   to private;
//! - `connection`: connections, their states, and creating, enabling,
//!   disabling and deleting one with a device's signature;
//! - `action`: the table of operations, an action's fingerprint, the
//!   verdict on a submitted action, and receipts for reads;
//! - `card`: what a card shows (its manifest), and approving or rejecting
//!   one with a device's signature;
//! - `external`: external operations, each started at most once;
//! - `release`: releases, each good for creating one open workspace;
//! - `schedule`: the confirmed settings of repeating scheduled tasks;
//! - `attachment`: files stored before the action that sends them;
//! - `grant`: reply grants, new mail and the workspace made for each, and
//!   replying without asking;
//! - `check`: which outside content a workspace depends on, whether it
//!   has been checked, and so whether the workspace may use grants.
//!
//! Not here yet: grants for organizing mail, attachments, grants, sign-in, changing a connection or entering its secret, the rest of the activity log (content, retention, the file), the
//! small separate store for pausing when the disk is full, and any interface
//! to other services.

#![forbid(unsafe_code)]

pub mod action;
pub mod add;
pub mod attachment;
pub mod card;
pub mod check;
pub mod commit;
pub mod connection;
pub mod db;
pub mod external;
pub mod grant;
pub mod guard;
pub mod ids;
pub mod key;
pub mod log;
pub mod mac;
pub mod message;
pub mod nonce;
pub mod pairing;
pub mod release;
pub mod schedule;
pub mod workspace;
