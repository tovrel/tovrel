//! The root workspace launcher.
//!
//! It has four modes, chosen by its arguments. None of them takes a path,
//! a command or an account from the command line:
//!
//! - `serve`: what systemd runs for each connection to the launcher's
//!   socket, with the connection as standard input. It answers one request
//!   and exits.
//! - `supervise <workspace> <start>`: what systemd runs for one start of a
//!   workspace. Everything else it needs comes from root's configuration and
//!   the launcher's records.
//! - `map-helper`: the short-lived helper of a process that is giving up
//!   host root.
//! - `clean-helper <workspace>`: started by a delete request; empties the
//!   workspace's own directories after giving up host root.
//!
//! Run any other way, it does nothing and fails.

use std::process::ExitCode;

fn main() -> ExitCode {
    #[cfg(target_os = "linux")]
    {
        use tovrel_launch::ops::{CLEAN_HELPER_ARG, SUPERVISE_ARG, clean_main, supervise_main};
        use tovrel_launch::privdrop::{MAP_HELPER_ARG, map_helper};
        use tovrel_launch::serve::{SERVE_ARG, serve_main};

        let args: Vec<String> = std::env::args().skip(1).collect();
        match args
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .as_slice()
        {
            [mode] if *mode == SERVE_ARG => return ExitCode::from(serve_main()),
            [mode] if *mode == MAP_HELPER_ARG => {
                return match map_helper() {
                    Ok(()) => ExitCode::SUCCESS,
                    Err(_) => ExitCode::FAILURE,
                };
            }
            [mode, workspace] if *mode == CLEAN_HELPER_ARG => {
                return ExitCode::from(clean_main(workspace));
            }
            [mode, workspace, start] if *mode == SUPERVISE_ARG => {
                return ExitCode::from(supervise_main(workspace, start));
            }
            _ => {}
        }
    }
    eprintln!(
        "{} workspace launcher: started by systemd only",
        tovrel_brand::PRODUCT_NAME
    );
    ExitCode::FAILURE
}
