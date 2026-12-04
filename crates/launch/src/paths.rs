//! Checks on paths, in one place.
//!
//! The launcher builds its own paths from fixed roots and hexadecimal
//! identifiers, so these checks should never fail. They exist so that a
//! mistake elsewhere can't turn into a different mount, a different flag or
//! a socket nobody can connect to.

use core::fmt;

/// Longest socket path that works, in bytes. Linux keeps a socket path in 108
/// bytes including the terminating zero, and gVisor refuses to connect once a
/// path reaches 108 bytes.
pub const SOCKET_PATH_MAX: usize = 107;

/// Why a socket path was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SocketPathError {
    /// Not an absolute path.
    NotAbsolute,
    /// Contains a zero byte, which would cut the path short.
    ZeroByte,
    /// Longer than [`SOCKET_PATH_MAX`].
    TooLong,
}

impl fmt::Display for SocketPathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotAbsolute => "socket path is not absolute",
            Self::ZeroByte => "socket path contains a zero byte",
            Self::TooLong => "socket path is too long",
        })
    }
}

impl core::error::Error for SocketPathError {}

/// Checks a full socket path before it is used. Identifiers are never
/// shortened to make a path fit; a path that is too long is refused.
pub fn check_socket_path(path: &[u8]) -> Result<(), SocketPathError> {
    if path.first() != Some(&b'/') {
        return Err(SocketPathError::NotAbsolute);
    }
    if path.contains(&0) {
        return Err(SocketPathError::ZeroByte);
    }
    if path.len() > SOCKET_PATH_MAX {
        return Err(SocketPathError::TooLong);
    }
    Ok(())
}

/// Why a layout was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LayoutError {
    /// A path isn't absolute.
    NotAbsolute,
    /// A path contains a control character.
    ControlCharacter,
    /// A path contains `..` or an empty or `.` component.
    NotPlain,
    /// A path contains a character that the `runsc` command line or a mount
    /// option list could read as a separator.
    Separator,
}

impl core::fmt::Display for LayoutError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::NotAbsolute => "path is not absolute",
            Self::ControlCharacter => "path contains a control character",
            Self::NotPlain => "path is not in plain form",
            Self::Separator => "path contains a separator character",
        })
    }
}

impl core::error::Error for LayoutError {}

/// The launcher's own paths are hexadecimal identifiers under fixed roots,
/// so this check should never fail. It is here so that a mistake elsewhere
/// can't turn into a different mount or flag.
pub fn check_path(path: &str) -> Result<(), LayoutError> {
    let Some(rest) = path.strip_prefix('/') else {
        return Err(LayoutError::NotAbsolute);
    };
    if path.chars().any(char::is_control) {
        return Err(LayoutError::ControlCharacter);
    }
    if path.contains([',', '=', ' ', '"', '\\']) {
        return Err(LayoutError::Separator);
    }
    if rest
        .split('/')
        .any(|part| part.is_empty() || part == "." || part == "..")
    {
        return Err(LayoutError::NotPlain);
    }
    Ok(())
}
