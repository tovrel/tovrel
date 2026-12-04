//! The launcher's front door: one request per connection.
//!
//! systemd holds the listening socket and starts one launcher process for
//! each connection, with the connection as its standard input. The process
//! answers one request and exits, so a request can't leave anything behind
//! in the launcher for the next one to find.
//!
//! In order:
//!
//! 1. Ask the kernel who is at the other end. Only the core's account may
//!    ask. The socket's file mode already says so, but that is another
//!    service's setting (systemd's), and this check doesn't rely on it.
//! 2. Read exactly one request, with a limit on the whole read. A caller
//!    that sends part of a request and stops gets `Malformed` when the limit
//!    passes, not a process that waits for ever.
//! 3. Carry it out with the operations in `ops`, which make their own
//!    checks; the caller is treated as possibly compromised.
//! 4. Reply with one of the fixed answers. Why something was refused goes to
//!    standard error (the journal), not to the caller.
//!
//! The task kind in a prepare request is accepted and not used yet: it is to
//! choose between two resource templates, and those don't exist.

use std::io::{self, Read, Write};
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use rustix::net::sockopt::socket_peercred;
use tovrel_launch_wire::{REQUEST_LEN, Request, Response, StartState, WorkspaceId, decode};

use crate::cgroup::StopOutcome;
use crate::config::Config;
use crate::ops::{Launcher, OpError};
use crate::record::StartOutcome;
use crate::store::StoreError;

/// The argument that makes the executable answer one request on its
/// standard input.
pub const SERVE_ARG: &str = "serve";

/// Reads one whole request, giving up when `limit` has passed in total, not
/// per read: a caller can't keep the process alive by sending a byte at a
/// time.
fn read_request(stream: &mut UnixStream, limit: Duration) -> io::Result<[u8; REQUEST_LEN]> {
    let deadline = Instant::now() + limit;
    let mut frame = [0u8; REQUEST_LEN];
    let mut filled = 0usize;
    while let Some(rest) = frame.get_mut(filled..).filter(|rest| !rest.is_empty()) {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        stream.set_read_timeout(Some(left))?;
        match stream.read(rest) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(count) => filled += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(frame)
}

fn answer_for(result: Result<(), OpError>) -> Response {
    match result {
        Ok(()) => Response::Done,
        Err(error) => {
            eprintln!("launcher: {error}");
            match error {
                OpError::Refused(_) | OpError::Store(StoreError::Exists) => Response::Refused,
                OpError::Config(_)
                | OpError::Store(_)
                | OpError::Prepare(_)
                | OpError::Lock(_)
                | OpError::Cgroup(_)
                | OpError::Layout(_)
                | OpError::Drop(_)
                | OpError::Quota(_)
                | OpError::Violation(_)
                | OpError::Io(_) => Response::Failed,
            }
        }
    }
}

/// Carries out one decoded request. For a list request, the identifiers that
/// follow the reply are put into `following`.
fn carry_out(request: Request, following: &mut Vec<WorkspaceId>) -> Response {
    let launcher = match Launcher::open() {
        Ok(launcher) => launcher,
        Err(error) => return answer_for(Err(error)),
    };
    match request {
        Request::Create { workspace, image } => {
            answer_for(launcher.create(workspace, image).map(|_| ()))
        }
        Request::Prepare {
            workspace,
            start,
            net_socket_dir,
            kind: _,
        } => answer_for(
            launcher
                .prepare(workspace, start, net_socket_dir)
                .map(|_| ()),
        ),
        Request::Start { workspace, start } => {
            answer_for(launcher.start(workspace, start).map(|_| ()))
        }
        Request::Stop { workspace, start } => match launcher.stop(workspace, start) {
            Ok(StopOutcome::Stopped) => Response::Done,
            Ok(StopOutcome::Unconfirmed) => Response::Unconfirmed,
            Err(error) => answer_for(Err(error)),
        },
        Request::Query { workspace, start } => match launcher.query(workspace, start) {
            Ok((outcome, running)) => Response::Status {
                state: match outcome {
                    StartOutcome::Prepared => StartState::Prepared,
                    StartOutcome::Started => StartState::Started,
                    StartOutcome::Stopped => StartState::Stopped,
                    StartOutcome::Failed => StartState::Failed,
                    StartOutcome::StopUnconfirmed => StartState::StopUnconfirmed,
                },
                running,
            },
            Err(error) => answer_for(Err(error)),
        },
        Request::List => match launcher.list_running() {
            Ok(running) => match u16::try_from(running.len()) {
                Ok(count) => {
                    following.extend(running);
                    Response::List { count }
                }
                // More than a list reply can announce.
                Err(_) => Response::Failed,
            },
            Err(error) => answer_for(Err(error)),
        },
        Request::SetImage { workspace, image } => answer_for(launcher.set_image(workspace, image)),
        Request::Delete { workspace } => answer_for(launcher.delete(workspace)),
        Request::SetDiskLimit {
            workspace,
            bytes,
            files,
        } => answer_for(launcher.set_disk_limit(workspace, bytes, files)),
    }
}

fn serve(stream: &mut UnixStream, following: &mut Vec<WorkspaceId>) -> io::Result<Response> {
    // Fails if standard input isn't a socket: then nobody is asking.
    let peer = socket_peercred(&*stream)?;
    let config = match Config::load() {
        Ok(config) => config,
        Err(error) => {
            eprintln!("launcher: {error}");
            return Ok(Response::Failed);
        }
    };
    let limit = Duration::from_millis(u64::from(config.request_timeout_ms));
    stream.set_write_timeout(Some(limit))?;
    if peer.uid.as_raw() != config.core_uid {
        eprintln!("launcher: request from account {}", peer.uid.as_raw());
        return Ok(Response::Forbidden);
    }
    let frame = match read_request(stream, limit) {
        Ok(frame) => frame,
        Err(error) => {
            eprintln!("launcher: request not read: {}", error.kind());
            return Ok(Response::Malformed);
        }
    };
    Ok(match decode(&frame) {
        Ok(request) => carry_out(request, following),
        Err(error) => {
            eprintln!("launcher: {error}");
            Response::Malformed
        }
    })
}

/// Answers the one request on standard input and returns the exit code:
/// 0 when the request was carried out, 1 otherwise.
pub fn serve_main() -> u8 {
    // A second handle on the connection; the standard library's own
    // standard input is buffered and has no timeouts.
    let Ok(owned) = io::stdin().as_fd().try_clone_to_owned() else {
        return 1;
    };
    let mut stream = UnixStream::from(owned);
    let mut following = Vec::new();
    match serve(&mut stream, &mut following) {
        Ok(response) => {
            let mut reply = response.encode().to_vec();
            for workspace in &following {
                reply.extend_from_slice(workspace.as_bytes());
            }
            let sent = stream.write_all(&reply);
            let carried_out = matches!(
                response,
                Response::Done | Response::Status { .. } | Response::List { .. }
            );
            u8::from(!(sent.is_ok() && carried_out))
        }
        Err(error) => {
            eprintln!("launcher: {}", error.kind());
            1
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use tovrel_launch_wire::WorkspaceId;

    #[test]
    fn a_whole_request_is_read_even_in_pieces() {
        let (mut ours, mut theirs) = UnixStream::pair().unwrap();
        let frame = Request::Delete {
            workspace: WorkspaceId::from_bytes([7; 16]),
        }
        .encode();
        let writer = std::thread::spawn(move || {
            for piece in frame.chunks(5) {
                theirs.write_all(piece).unwrap();
                std::thread::sleep(Duration::from_millis(5));
            }
            theirs
        });
        assert_eq!(
            read_request(&mut ours, Duration::from_secs(20)).unwrap(),
            frame
        );
        drop(writer.join().unwrap());
    }

    #[test]
    fn a_request_that_stops_part_way_times_out() {
        let (mut ours, mut theirs) = UnixStream::pair().unwrap();
        theirs.write_all(&[0u8; 10]).unwrap();
        let began = Instant::now();
        let error = read_request(&mut ours, Duration::from_millis(200)).unwrap_err();
        assert!(matches!(
            error.kind(),
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
        ));
        assert!(began.elapsed() >= Duration::from_millis(200));
        assert!(began.elapsed() < Duration::from_secs(5));
        drop(theirs);
    }

    /// One byte every little while must not keep the read going past the
    /// limit: the limit is on the whole request.
    #[test]
    fn a_slow_drip_does_not_extend_the_limit() {
        let (mut ours, mut theirs) = UnixStream::pair().unwrap();
        let writer = std::thread::spawn(move || {
            for _ in 0..40 {
                if theirs.write_all(&[0]).is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        });
        let began = Instant::now();
        assert!(read_request(&mut ours, Duration::from_millis(300)).is_err());
        assert!(began.elapsed() < Duration::from_millis(1_500));
        drop(ours);
        writer.join().unwrap();
    }

    #[test]
    fn a_closed_connection_is_an_error_not_a_request() {
        let (mut ours, mut theirs) = UnixStream::pair().unwrap();
        theirs.write_all(&[1u8; 55]).unwrap();
        drop(theirs);
        let error = read_request(&mut ours, Duration::from_secs(5)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn only_a_refusal_by_rule_is_reported_as_refused() {
        assert_eq!(answer_for(Ok(())), Response::Done);
        assert_eq!(answer_for(Err(OpError::Refused("x"))), Response::Refused);
        assert_eq!(
            answer_for(Err(OpError::Store(StoreError::Exists))),
            Response::Refused
        );
        assert_eq!(
            answer_for(Err(OpError::Store(StoreError::Inconsistent))),
            Response::Failed
        );
        assert_eq!(
            answer_for(Err(OpError::Io(io::ErrorKind::TimedOut))),
            Response::Failed
        );
    }
}
