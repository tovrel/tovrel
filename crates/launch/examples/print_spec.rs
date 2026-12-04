//! Prints the fixed container settings for hand-picked directories, so that
//! they can be tried against a real gVisor. Development aid only: it takes
//! paths from the command line, which the launcher itself never does.
//!
//! Usage: print_spec config|args <image-root> <files> <tmp> <host-socket-dir>
//!        <net-socket-dir or -> <runner-dir> <state-dir> <bundle-dir>

use std::process::ExitCode;

use tovrel_launch::spec::{Layout, oci_config, runsc_args};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [
        what,
        image_root,
        files,
        tmp,
        host,
        net,
        runner,
        state,
        bundle,
    ] = args.as_slice()
    else {
        eprintln!("usage: print_spec config|args <8 directories>");
        return ExitCode::FAILURE;
    };
    let layout = Layout {
        image_root,
        files,
        tmp,
        host_socket_dir: host,
        net_socket_dir: (net != "-").then_some(net.as_str()),
        runner_dir: runner,
        state_dir: state,
        bundle_dir: bundle,
    };
    let result = match what.as_str() {
        "config" => oci_config(&layout),
        "args" => runsc_args(&layout).map(|args| args.join("\n") + "\n"),
        _ => {
            eprintln!("first argument must be config or args");
            return ExitCode::FAILURE;
        }
    };
    match result {
        Ok(text) => {
            print!("{text}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}
