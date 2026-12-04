//! Names the launcher builds itself: systemd units and socket paths.
//!
//! A caller never supplies a unit name or a path. It supplies identifiers, and
//! the names are built here from those and from fixed text.

use tovrel_brand::PRODUCT_ID;
use tovrel_launch_wire::{StartId, WorkspaceId};

pub use crate::paths::{SOCKET_PATH_MAX, SocketPathError, check_socket_path};

/// The slice that holds everything the product runs.
pub fn product_slice() -> String {
    format!("{PRODUCT_ID}.slice")
}

/// The slice that holds all workspaces.
pub fn workspaces_slice() -> String {
    format!("{PRODUCT_ID}-ws.slice")
}

/// The slice of one workspace. Every start of the workspace runs inside it,
/// so "is an old container still there" is a question about this slice.
pub fn workspace_slice(workspace: WorkspaceId) -> String {
    format!("{PRODUCT_ID}-ws-{workspace}.slice")
}

/// The service of one start. New for every start, never reused.
pub fn start_unit(workspace: WorkspaceId, start: StartId) -> String {
    format!("{PRODUCT_ID}-ws-{workspace}-{start}.service")
}

/// Where the launcher listens for requests. systemd holds the socket and
/// starts one launcher process per connection.
pub fn launcher_socket() -> String {
    format!("/run/{PRODUCT_ID}/launch.sock")
}

/// Where a workspace finds the host socket.
pub fn container_host_socket() -> String {
    format!("/run/{PRODUCT_ID}/host/s")
}

/// Where an open workspace finds the network socket.
pub fn container_net_socket() -> String {
    format!("/run/{PRODUCT_ID}/net/s")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids() -> (WorkspaceId, StartId) {
        (
            WorkspaceId::from_bytes([0xab; 16]),
            StartId::from_bytes([0x01; 16]),
        )
    }

    /// systemd reads each `-` in a slice name as one more level.
    fn levels(slice: &str) -> usize {
        slice.trim_end_matches(".slice").split('-').count()
    }

    #[test]
    fn slices_nest_as_designed() {
        let (workspace, _) = ids();
        assert_eq!(levels(&product_slice()), 1);
        assert_eq!(levels(&workspaces_slice()), 2);
        let slice = workspace_slice(workspace);
        assert_eq!(levels(&slice), 3);
        assert!(slice.starts_with(workspaces_slice().trim_end_matches(".slice")));
    }

    #[test]
    fn the_unit_name_holds_both_full_identifiers() {
        let (workspace, start) = ids();
        let unit = start_unit(workspace, start);
        assert_eq!(
            unit,
            format!(
                "{PRODUCT_ID}-ws-{}-{}.service",
                "ab".repeat(16),
                "01".repeat(16)
            )
        );
        // systemd's limit for a unit name is 255 bytes.
        assert!(unit.len() <= 255);
    }

    #[test]
    fn different_starts_get_different_units() {
        let (workspace, start) = ids();
        let other = StartId::from_bytes([0x02; 16]);
        assert_ne!(start_unit(workspace, start), start_unit(workspace, other));
    }

    #[test]
    fn container_socket_paths_are_short_and_valid() {
        for path in [container_host_socket(), container_net_socket()] {
            assert_eq!(check_socket_path(path.as_bytes()), Ok(()));
        }
    }

    #[test]
    fn socket_path_length_is_checked_at_the_edge() {
        let fits = format!("/{}", "a".repeat(SOCKET_PATH_MAX - 1));
        assert_eq!(fits.len(), 107);
        assert_eq!(check_socket_path(fits.as_bytes()), Ok(()));
        let too_long = format!("{fits}a");
        assert_eq!(
            check_socket_path(too_long.as_bytes()),
            Err(SocketPathError::TooLong)
        );
    }

    #[test]
    fn bad_socket_paths_are_refused() {
        assert_eq!(check_socket_path(b""), Err(SocketPathError::NotAbsolute));
        assert_eq!(
            check_socket_path(b"run/s"),
            Err(SocketPathError::NotAbsolute)
        );
        // A leading zero byte would be an abstract socket.
        assert_eq!(
            check_socket_path(b"\0run/s"),
            Err(SocketPathError::NotAbsolute)
        );
        assert_eq!(
            check_socket_path(b"/run/s\0/x"),
            Err(SocketPathError::ZeroByte)
        );
    }
}
