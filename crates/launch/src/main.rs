//! The root workspace launcher.
//!
//! It does not read requests yet: that needs a peer check and a timeout on
//! the socket, and neither exists so far. Run without the arguments below, it
//! says so and fails.
//!
//! It has two internal modes, both started by the launcher's own code and
//! never from a request:
//!
//! - `supervise <workspace> <start>`: what systemd runs for one start of a
//!   workspace. Everything else it needs comes from root's configuration and
//!   the launcher's records.
//! - `map-helper`: the short-lived helper of a supervisor that is giving up
//!   host root. It takes no other argument.

use std::process::ExitCode;

fn main() -> ExitCode {
    #[cfg(target_os = "linux")]
    {
        use tovrel_launch::ops::{SUPERVISE_ARG, supervise_main};
        use tovrel_launch::privdrop::{MAP_HELPER_ARG, map_helper};

        let args: Vec<String> = std::env::args().skip(1).collect();
        match args
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .as_slice()
        {
            [mode] if *mode == MAP_HELPER_ARG => {
                return match map_helper() {
                    Ok(()) => ExitCode::SUCCESS,
                    Err(_) => ExitCode::FAILURE,
                };
            }
            [mode, workspace, start] if *mode == SUPERVISE_ARG => {
                return ExitCode::from(supervise_main(workspace, start));
            }
            _ => {}
        }
    }
    eprintln!(
        "{} workspace launcher: not implemented yet",
        tovrel_brand::PRODUCT_NAME
    );
    ExitCode::FAILURE
}
