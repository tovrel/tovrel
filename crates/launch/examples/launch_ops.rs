//! Calls the launcher's operations from a terminal, as root. Development aid
//! only: it stands in for the request socket, which doesn't exist yet. It
//! uses root's configuration in its fixed place, like the launcher.
//!
//! Usage:
//!   launch_ops init                               create an empty record store (the installer's job)
//!   launch_ops create  <workspace> <image>
//!   launch_ops prepare <workspace> <start> open|private
//!   launch_ops start   <workspace> <start>
//!   launch_ops stop    <workspace> <start>
//!   launch_ops show    <workspace>

use std::process::ExitCode;

#[cfg(not(target_os = "linux"))]
fn main() -> ExitCode {
    eprintln!("launch_ops: Linux only");
    ExitCode::FAILURE
}

#[cfg(target_os = "linux")]
fn main() -> ExitCode {
    use tovrel_launch::config::Config;
    use tovrel_launch::ops::Launcher;
    use tovrel_launch::store::Store;
    use tovrel_launch_wire::{ImageId, StartId, WorkspaceId};

    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();

    let run = || -> Result<String, Box<dyn std::error::Error>> {
        let ws = |text: &str| WorkspaceId::from_hex(text).ok_or("bad workspace");
        let st = |text: &str| StartId::from_hex(text).ok_or("bad start");
        Ok(match args.as_slice() {
            ["init"] => {
                let config = Config::load()?;
                let dir = std::path::Path::new(&config.record_dir);
                Store::initialize_empty(dir)?;
                std::fs::create_dir(dir.join("locks"))?;
                "store initialised".to_owned()
            }
            ["create", workspace, image] => {
                let image = ImageId::from_hex(image).ok_or("bad image")?;
                let record = Launcher::open()?.create(ws(workspace)?, image)?;
                format!(
                    "created: slot {} host IDs from {}",
                    record.slot, record.host_id_first
                )
            }
            ["prepare", workspace, start, kind @ ("open" | "private")] => {
                let dirs =
                    Launcher::open()?.prepare(ws(workspace)?, st(start)?, *kind == "open")?;
                format!("prepared: {}", dirs.start.display())
            }
            ["start", workspace, start] => {
                let count = Launcher::open()?.start(ws(workspace)?, st(start)?)?;
                format!("started: {count} processes checked")
            }
            ["stop", workspace, start] => {
                let outcome = Launcher::open()?.stop(ws(workspace)?, st(start)?)?;
                format!("stop: {outcome:?}")
            }
            ["show", workspace] => {
                let config = Config::load()?;
                let store = Store::open(&config.record_dir, config.range, config.project_id_first)?;
                store.load(ws(workspace)?)?.encode()
            }
            _ => return Err("usage: launch_ops init|create|prepare|start|stop|show ...".into()),
        })
    };
    match run() {
        Ok(text) => {
            println!("{}", text.trim_end());
            ExitCode::SUCCESS
        }
        Err(error) => {
            println!("FAILED: {error}");
            ExitCode::FAILURE
        }
    }
}
