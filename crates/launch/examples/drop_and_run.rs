//! Gives up host root with the launcher's own code, then runs a program as a
//! child and waits for it. Development aid only, for trying the steps against
//! a real gVisor: it takes the host ID and the program from the command line,
//! which the launcher itself never does.
//!
//! Usage (as root, from a systemd unit): drop_and_run <first-host-id> -- <program> [args...]

use std::process::ExitCode;

#[cfg(not(target_os = "linux"))]
fn main() -> ExitCode {
    eprintln!("drop_and_run: Linux only");
    ExitCode::FAILURE
}

#[cfg(target_os = "linux")]
fn main() -> ExitCode {
    use std::process::Command;
    use tovrel_launch::ids::{HostIdRange, IDS_PER_WORKSPACE};
    use tovrel_launch::privdrop::{MAP_HELPER_ARG, drop_host_root, map_helper};

    let args: Vec<String> = std::env::args().skip(1).collect();
    if let [only] = args.as_slice()
        && only == MAP_HELPER_ARG
    {
        return match map_helper() {
            Ok(()) => ExitCode::SUCCESS,
            Err(_) => ExitCode::FAILURE,
        };
    }
    let [first, dashes, program, rest @ ..] = args.as_slice() else {
        eprintln!("usage: drop_and_run <first-host-id> -- <program> [args...]");
        return ExitCode::FAILURE;
    };
    let ids = first
        .parse()
        .ok()
        .and_then(|first| HostIdRange::new(first, IDS_PER_WORKSPACE).ok())
        .and_then(|range| range.slot(0));
    let (Some(ids), "--") = (ids, dashes.as_str()) else {
        eprintln!("drop_and_run: bad host ID or missing --");
        return ExitCode::FAILURE;
    };
    if let Err(error) = drop_host_root(&ids) {
        eprintln!("drop_and_run: {error}");
        return ExitCode::FAILURE;
    }
    println!("drop_and_run: host root given up, checks passed");
    // A child that this process waits for; never `exec`.
    match Command::new(program).args(rest).status() {
        Ok(status) => ExitCode::from(
            status
                .code()
                .and_then(|c| u8::try_from(c).ok())
                .unwrap_or(1),
        ),
        Err(error) => {
            eprintln!("drop_and_run: {error}");
            ExitCode::FAILURE
        }
    }
}
