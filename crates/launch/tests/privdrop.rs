//! Gives up host root for real and looks at the result from the host's side.
//!
//! This test has its own `main` (no test harness), because the code under
//! test requires a single-threaded process. It needs root on Linux; without
//! it, it says so and passes without testing anything. Run it as root only on
//! a throwaway machine.
//!
//! The process plays three parts, chosen by its first argument:
//! - no argument: the checker. Still root, it starts children and inspects
//!   them through `/proc`, as a host service would.
//! - `child`: gives up root, reports, and waits to be inspected.
//! - `map-helper`: the mapping helper the child starts.

use std::process::ExitCode;

#[cfg(not(target_os = "linux"))]
fn main() -> ExitCode {
    println!("privdrop: skipped, this test is for Linux");
    ExitCode::SUCCESS
}

#[cfg(target_os = "linux")]
fn main() -> ExitCode {
    linux::main()
}

#[cfg(target_os = "linux")]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod linux {
    use std::fs;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::os::unix::fs::MetadataExt;
    use std::process::{Child, Command, ExitCode, Stdio};

    use tovrel_launch::ids::{HostIdRange, HostIds};
    use tovrel_launch::privdrop::{
        DropError, MAP_HELPER_ARG, drop_host_root, kept_capability_mask, map_helper,
    };
    use tovrel_launch::procs::{Violation, check, parse_status};

    const FIRST: u32 = 200_000;

    fn ids() -> HostIds {
        HostIdRange::new(FIRST, 30).unwrap().slot(4).unwrap()
    }

    pub fn main() -> ExitCode {
        let args: Vec<String> = std::env::args().skip(1).collect();
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        match args.as_slice() {
            [arg] if *arg == MAP_HELPER_ARG => match map_helper() {
                Ok(()) => ExitCode::SUCCESS,
                Err(_) => ExitCode::FAILURE,
            },
            ["child", mode] => child(mode),
            // Arguments from `cargo test` (filters, --include-ignored) are
            // not for this test.
            _ => checker(),
        }
    }

    /// Runs in a fresh process: drops root, prints one line, then waits
    /// until its standard input closes so that the checker can inspect it.
    fn child(mode: &str) -> ExitCode {
        if mode == "threaded" {
            // A second thread that stays alive makes the process
            // multi-threaded; the drop must refuse.
            std::thread::spawn(|| std::thread::sleep(std::time::Duration::from_secs(60)));
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        match drop_host_root(&ids()) {
            Ok(()) => {
                // What the dropped process can do. It is user 0 of its own
                // namespace, yet none of this may work.
                let read_shadow = fs::read("/etc/shadow").is_ok();
                let write_etc = fs::write("/etc/privdrop-test-must-not-exist", "x").is_ok();
                println!("dropped read_shadow={read_shadow} write_etc={write_etc}");
            }
            Err(error) => println!("failed {error:?}"),
        }
        std::io::stdout().flush().unwrap();
        let mut rest = Vec::new();
        let _ = std::io::stdin().read_to_end(&mut rest);
        ExitCode::SUCCESS
    }

    fn spawn_child(mode: &str, with_host_groups: bool) -> (Child, String) {
        let exe = std::env::current_exe().unwrap();
        let mut command = if with_host_groups {
            // Start it the way a careless service would: carrying host
            // groups. `setpriv` is part of util-linux.
            let mut c = Command::new("setpriv");
            c.args(["--groups", "0,1,4", "--"]).arg(exe);
            c
        } else {
            Command::new(exe)
        };
        let mut child = command
            .args(["child", mode])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut line = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        (child, line.trim().to_owned())
    }

    fn status_of(pid: u32) -> String {
        fs::read_to_string(format!("/proc/{pid}/status")).unwrap()
    }

    fn field(status: &str, key: &str) -> String {
        status
            .lines()
            .find_map(|line| line.strip_prefix(key))
            .map(|v| v.split_ascii_whitespace().collect::<Vec<_>>().join(" "))
            .unwrap()
    }

    fn finish(mut child: Child) {
        drop(child.stdin.take());
        child.wait().unwrap();
    }

    fn checker() -> ExitCode {
        if fs::metadata("/proc/self").map(|m| m.uid()).ok() != Some(0) {
            println!("privdrop: skipped, needs root (nothing was tested)");
            return ExitCode::SUCCESS;
        }
        let mut passed = 0;

        // Control: without the drop, a process started with host groups
        // really has them, and is host root. Otherwise the next case would
        // prove nothing.
        {
            let out = Command::new("setpriv")
                .args(["--groups", "0,1,4", "--", "grep", "-E", "^(Uid|Groups):"])
                .arg("/proc/self/status")
                .output()
                .expect("setpriv is needed for this test");
            let text = String::from_utf8_lossy(&out.stdout);
            assert_eq!(field(&text, "Groups:"), "0 1 4", "control: {text}");
            assert_eq!(field(&text, "Uid:"), "0 0 0 0", "control: {text}");
            passed += 1;
        }

        // The real thing, started with host groups.
        {
            let (child, line) = spawn_child("normal", true);
            assert_eq!(line, "dropped read_shadow=false write_etc=false");
            assert!(!fs::exists("/etc/privdrop-test-must-not-exist").unwrap());

            // From the host: every ID is the workspace's first ID, there is
            // no supplementary group, and privileges can't be gained.
            let status = status_of(child.id());
            let seen = parse_status(&status).unwrap();
            let w = ids();
            assert_eq!(seen.uids, [w.root(); 4], "{status}");
            assert_eq!(seen.gids, [w.root(); 4], "{status}");
            assert!(seen.groups.is_empty(), "{status}");
            assert!(seen.no_new_privs, "{status}");
            assert_eq!(check(&seen, &w), Ok(()));
            // Against a neighbouring workspace's IDs the same process fails.
            let neighbour = HostIdRange::new(FIRST, 30).unwrap().slot(5).unwrap();
            assert_eq!(
                check(&seen, &neighbour),
                Err(Violation::ForeignUser(w.root()))
            );

            assert_eq!(field(&status, "Threads:"), "1");
            assert_eq!(
                u64::from_str_radix(&field(&status, "CapBnd:"), 16).unwrap(),
                kept_capability_mask()
            );
            // A different user namespace from the host's.
            let own_ns = fs::read_link("/proc/self/ns/user").unwrap();
            let child_ns = fs::read_link(format!("/proc/{}/ns/user", child.id())).unwrap();
            assert_ne!(own_ns, child_ns);
            // The mappings as the host sees them: three single IDs.
            for map in ["uid_map", "gid_map"] {
                let text = fs::read_to_string(format!("/proc/{}/{map}", child.id())).unwrap();
                let lines: Vec<String> = text
                    .lines()
                    .map(|l| l.split_ascii_whitespace().collect::<Vec<_>>().join(" "))
                    .collect();
                assert_eq!(
                    lines,
                    [
                        format!("0 {} 1", w.root()),
                        format!("1000 {} 1", w.user()),
                        format!("65534 {} 1", w.sandbox()),
                    ]
                );
            }
            let setgroups = fs::read_to_string(format!("/proc/{}/setgroups", child.id())).unwrap();
            assert_eq!(setgroups.trim(), "deny");
            // No helper is left behind.
            let children = fs::read_to_string(format!("/proc/{0}/task/{0}/children", child.id()))
                .unwrap_or_default();
            assert_eq!(children.trim(), "", "a helper is still running");
            finish(child);
            passed += 1;
        }

        // A multi-threaded process must be refused before anything changes.
        {
            let (child, line) = spawn_child("threaded", false);
            assert_eq!(line, format!("failed {:?}", DropError::NotSingleThreaded));
            let status = status_of(child.id());
            // Still exactly as it was: nothing half-done.
            assert_eq!(field(&status, "Uid:"), "0 0 0 0");
            assert_eq!(
                fs::read_link(format!("/proc/{}/ns/user", child.id())).unwrap(),
                fs::read_link("/proc/self/ns/user").unwrap()
            );
            finish(child);
            passed += 1;
        }

        // The helper on its own: wrong input must make it fail without
        // writing a mapping for its parent (this process, which must stay
        // root in the host's namespace).
        for bad in [
            "",
            "200012",
            "200012\n\n",
            "+200012\n",
            "0\n",
            "65534\n",
            "x\n",
            "99999999999\n",
        ] {
            let mut helper = Command::new(std::env::current_exe().unwrap())
                .arg(MAP_HELPER_ARG)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            helper
                .stdin
                .take()
                .unwrap()
                .write_all(bad.as_bytes())
                .unwrap();
            let output = helper.wait_with_output().unwrap();
            assert!(!output.status.success(), "helper accepted {bad:?}");
            assert_eq!(output.stdout, b"", "helper answered ok for {bad:?}");
        }
        // Well-formed input, but the parent isn't in a new user namespace:
        // the kernel refuses, and the helper must report failure.
        {
            let mut helper = Command::new(std::env::current_exe().unwrap())
                .arg(MAP_HELPER_ARG)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            helper.stdin.take().unwrap().write_all(b"200012\n").unwrap();
            let output = helper.wait_with_output().unwrap();
            assert!(!output.status.success());
            assert_eq!(output.stdout, b"");
            assert_eq!(field(&status_of(std::process::id()), "Uid:"), "0 0 0 0");
            passed += 1;
        }

        println!("privdrop: {passed} cases passed");
        ExitCode::SUCCESS
    }
}
