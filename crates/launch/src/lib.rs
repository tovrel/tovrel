//! The workspace launcher.
//!
//! The launcher is a separate root executable that accepts only the fixed
//! requests in `tovrel-launch-wire`. Its operations (create, prepare, start,
//! stop) and the supervisor that systemd runs for each start are in `ops`,
//! built from the other modules. What is still missing is the front door:
//! nothing reads a request from a socket yet, so [`answer`] refuses
//! everything.
//!
//! The modules fall into three groups. The grouping matters for who may call
//! what, and when:
//!
//! - **Rules and formats, no side effects.** `ids`, `names`, `paths`,
//!   `record`, `config` (apart from loading the file), `spec`, `procs`. They
//!   can be called anywhere, at any time, and are tested on every platform.
//! - **The system, one concern each.** `store` (records on disk), `lock`,
//!   `cgroup` (reads the kernel's view; `kill_and_confirm` kills), `prepare`
//!   (creates directories owned by other accounts; root only), `privdrop`
//!   (changes the calling process for good; single-threaded, root, once).
//!   After `privdrop::drop_host_root` the process is no longer root on the
//!   host: it can't write records or directories any more, and must only
//!   start `runsc`, drop its remaining capabilities and wait.
//! - **Joining them.** `ops`: the order of the steps lives there and nowhere
//!   else.

pub mod cgroup;
pub mod config;
pub mod ids;
pub mod lock;
pub mod names;
#[cfg(target_os = "linux")]
pub mod ops;
pub mod paths;
#[cfg(target_os = "linux")]
pub mod prepare;
#[cfg(target_os = "linux")]
pub mod privdrop;
pub mod procs;
pub mod record;
pub mod spec;
pub mod store;

use tovrel_launch_wire::{Response, decode};

/// Answers one request frame.
///
/// Nothing is carried out yet, so every well-formed request is refused. The
/// refusal is the safe default while the operations are being built.
pub fn answer(frame: &[u8]) -> Response {
    match decode(frame) {
        Ok(_) => Response::Unsupported,
        Err(_) => Response::Malformed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tovrel_launch_wire::{Request, WorkspaceId};

    #[test]
    fn nothing_is_carried_out_yet() {
        let frame = Request::Delete {
            workspace: WorkspaceId::from_bytes([7; 16]),
        }
        .encode();
        assert_eq!(answer(&frame), Response::Unsupported);
        assert_eq!(answer(&Request::List.encode()), Response::Unsupported);
    }

    #[test]
    fn malformed_input_is_reported_as_such() {
        assert_eq!(answer(&[]), Response::Malformed);
        assert_eq!(answer(&[0; 56]), Response::Malformed);
        assert_eq!(answer(&[0xff; 4096]), Response::Malformed);
    }
}
