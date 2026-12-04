//! Sends one request to the launcher's socket and prints the reply. A
//! development aid and a helper for the end-to-end test: it plays the part
//! of the core, which doesn't exist yet, so run it as the core's account.
//!
//! Usage:
//!   launch_client create  <workspace> <image>
//!   launch_client prepare <workspace> <start> open|private
//!   launch_client start   <workspace> <start>
//!   launch_client stop    <workspace> <start>
//!   launch_client delete  <workspace>
//!   launch_client query   <workspace> <start>
//!   launch_client set-image <workspace> <image>
//!   launch_client set-disk-limit <workspace> <bytes> <files>
//!   launch_client list
//!   launch_client zeros             56 zero bytes, which are not a request
//!   launch_client partial           ten bytes of a request, then nothing

use std::process::ExitCode;

#[cfg(not(unix))]
fn main() -> ExitCode {
    eprintln!("launch_client: Unix only");
    ExitCode::FAILURE
}

#[cfg(unix)]
fn main() -> ExitCode {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    use std::time::Duration;
    use tovrel_launch::names::launcher_socket;
    use tovrel_launch_wire::{
        ImageId, REQUEST_LEN, RESPONSE_LEN, Request, Response, StartId, TaskKind, WorkspaceId, send,
    };

    // Longer than any wait the launcher itself may be configured with here.
    let timeout = Duration::from_secs(60);
    let socket = launcher_socket();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();

    let raw = |bytes: &[u8]| -> std::io::Result<Option<Response>> {
        let mut stream = UnixStream::connect(&socket)?;
        stream.set_read_timeout(Some(timeout))?;
        stream.write_all(bytes)?;
        let mut reply = [0u8; RESPONSE_LEN];
        stream.read_exact(&mut reply)?;
        Ok(Response::decode(&reply))
    };
    let ws = |text: &str| WorkspaceId::from_hex(text);
    let st = |text: &str| StartId::from_hex(text);
    let request = match args.as_slice() {
        ["create", workspace, image] => ws(workspace)
            .zip(ImageId::from_hex(image))
            .map(|(workspace, image)| Request::Create { workspace, image }),
        ["prepare", workspace, start, kind @ ("open" | "private")] => ws(workspace)
            .zip(st(start))
            .map(|(workspace, start)| Request::Prepare {
                workspace,
                start,
                net_socket_dir: *kind == "open",
                kind: TaskKind::User,
            }),
        ["start", workspace, start] => ws(workspace)
            .zip(st(start))
            .map(|(workspace, start)| Request::Start { workspace, start }),
        ["stop", workspace, start] => ws(workspace)
            .zip(st(start))
            .map(|(workspace, start)| Request::Stop { workspace, start }),
        ["delete", workspace] => ws(workspace).map(|workspace| Request::Delete { workspace }),
        ["set-disk-limit", workspace, bytes, files] => ws(workspace)
            .zip(bytes.parse().ok())
            .zip(files.parse().ok())
            .map(|((workspace, bytes), files)| Request::SetDiskLimit {
                workspace,
                bytes,
                files,
            }),
        ["query", workspace, start] => ws(workspace)
            .zip(st(start))
            .map(|(workspace, start)| Request::Query { workspace, start }),
        ["set-image", workspace, image] => ws(workspace)
            .zip(ImageId::from_hex(image))
            .map(|(workspace, image)| Request::SetImage { workspace, image }),
        ["zeros"] | ["partial"] | ["list"] => None,
        _ => {
            eprintln!(
                "usage: launch_client create|prepare|start|stop|delete|query|set-image|list|zeros|partial ..."
            );
            return ExitCode::FAILURE;
        }
    };
    if args.as_slice() == ["list"] {
        // One line: the reply, then the identifiers in the order they came.
        match tovrel_launch_wire::list(std::path::Path::new(&socket), timeout) {
            Ok(Ok(workspaces)) => {
                let ids: Vec<String> = workspaces.iter().map(ToString::to_string).collect();
                println!("List {}", ids.join(" "));
            }
            Ok(Err(response)) => println!("{response:?}"),
            Err(error) => println!("error: {}", error.kind()),
        }
        return ExitCode::SUCCESS;
    }
    let reply = match (args.as_slice(), request) {
        (["zeros"], _) => raw(&[0u8; REQUEST_LEN]),
        (["partial"], _) => raw(&[0u8; 10]),
        (_, Some(request)) => send(std::path::Path::new(&socket), &request, timeout).map(Some),
        (_, None) => {
            eprintln!("launch_client: malformed identifier");
            return ExitCode::FAILURE;
        }
    };
    match reply {
        Ok(Some(response)) => println!("{response:?}"),
        Ok(None) => println!("unreadable reply"),
        Err(error) => println!("error: {}", error.kind()),
    }
    ExitCode::SUCCESS
}
