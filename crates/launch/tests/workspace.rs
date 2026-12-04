//! Starts a real workspace: systemd runs the launcher's supervisor, which
//! gives up root and starts gVisor; a program runs in the container and
//! writes a file; the workspace is stopped and started again.
//!
//! Ignored by default. It needs root, systemd, a static busybox at
//! `/usr/bin/busybox`, and an unpacked gVisor release whose directory is
//! given in `TOVREL_TEST_GVISOR`. It writes the launcher's configuration file
//! in `/etc` (and refuses to run if one is already there), so run it only on
//! a throwaway machine:
//!
//! ```text
//! TOVREL_TEST_GVISOR=/path/to/gvisor cargo test -p tovrel-launch --test workspace -- --ignored
//! ```
//!
//! The waits in the configuration it writes are test values.

#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use tovrel_launch::cgroup::StopOutcome;
use tovrel_launch::config::{Config, config_path};
use tovrel_launch::ids::HostIdRange;
use tovrel_launch::names;
use tovrel_launch::ops::{Launcher, OpError};
use tovrel_launch::record::StartOutcome;
use tovrel_launch::store::Store;
use tovrel_launch_wire::{ImageId, StartId, WorkspaceId};

const FIRST_ID: u32 = 210_000;

/// Everything the test creates, removed again when it ends, also on failure.
struct Machine {
    dir: PathBuf,
    etc: PathBuf,
    workspace: WorkspaceId,
}

impl Drop for Machine {
    fn drop(&mut self) {
        // The workspace's slice with everything in it, then the two parent
        // slices that systemd created for it (they are empty by then).
        for slice in [
            names::workspace_slice(self.workspace),
            names::workspaces_slice(),
            names::product_slice(),
        ] {
            let _ = Command::new("systemctl").args(["stop", &slice]).status();
        }
        let _ = fs::remove_dir_all(&self.dir);
        let _ = fs::remove_dir_all(&self.etc);
    }
}

fn mode(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn wait_for(what: &str, mut ready: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !ready() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn refused(result: Result<impl std::fmt::Debug, OpError>) -> &'static str {
    match result {
        Err(OpError::Refused(why)) => why,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

#[test]
#[ignore = "needs root, systemd and gVisor on a throwaway Linux machine"]
fn a_workspace_starts_runs_a_program_stops_and_starts_again() {
    assert_eq!(
        fs::metadata("/proc/self").unwrap().uid(),
        0,
        "must run as root"
    );
    let gvisor = std::env::var("TOVREL_TEST_GVISOR")
        .expect("set TOVREL_TEST_GVISOR to an unpacked gVisor release");
    let etc = Path::new(&config_path()).parent().unwrap().to_path_buf();
    assert!(
        !etc.exists(),
        "{} exists; this test only runs where the product isn't installed",
        etc.display()
    );

    let pid = std::process::id();
    let dir = PathBuf::from(format!("/var/tmp/le{pid}"));
    let mut seed = [0u8; 16];
    seed[..4].copy_from_slice(&pid.to_be_bytes());
    let workspace = WorkspaceId::from_bytes(seed);
    let image = ImageId::from_bytes([0xb2; 16]);
    let start = |n: u8| StartId::from_bytes([n; 16]);
    let _ = fs::remove_dir_all(&dir);
    let machine = Machine {
        dir: dir.clone(),
        etc: etc.clone(),
        workspace,
    };

    // What an installer would have put in place.
    for sub in ["records", "run", "data", "runner", "bin"] {
        fs::create_dir_all(dir.join(sub)).unwrap();
    }
    mode(&dir, 0o755);
    mode(&dir.join("records"), 0o700);
    mode(&dir.join("run"), 0o711);
    mode(&dir.join("data"), 0o711);
    let rootfs = dir.join("images").join(image.to_string()).join("rootfs");
    for mount_point in [
        "proc",
        "dev",
        "sys",
        "work",
        "tmp",
        "run/tovrel/bin",
        "run/tovrel/host",
        "run/tovrel/net",
    ] {
        fs::create_dir_all(rootfs.join(mount_point)).unwrap();
    }
    fs::write(
        rootfs.parent().unwrap().join("sha256"),
        format!("{}\n", "ab".repeat(32)),
    )
    .unwrap();
    // The first program in the container: a script run by a static busybox
    // that sits next to it. It leaves a mark in the workspace's files and
    // then stays, as the real one would.
    fs::copy("/usr/bin/busybox", dir.join("runner/busybox")).expect("a static busybox is needed");
    fs::write(
        dir.join("runner/init"),
        "#!/run/tovrel/bin/busybox sh\n\
         /run/tovrel/bin/busybox id -u >> /work/log\n\
         exec /run/tovrel/bin/busybox sleep 100000\n",
    )
    .unwrap();
    mode(&dir.join("runner/busybox"), 0o755);
    mode(&dir.join("runner/init"), 0o755);
    let launcher_exe = dir.join("bin/launch");
    fs::copy(env!("CARGO_BIN_EXE_tovrel-launch"), &launcher_exe).unwrap();
    mode(&launcher_exe, 0o755);

    let text = |p: PathBuf| p.to_str().unwrap().to_owned();
    let config = Config {
        range: HostIdRange::new(FIRST_ID, 300).unwrap(),
        project_id_first: 5_000,
        core_uid: 65_501,
        network_proxy_uid: 65_502,
        record_dir: text(dir.join("records")),
        run_root: text(dir.join("run")),
        data_root: text(dir.join("data")),
        image_root: text(dir.join("images")),
        runner_dir: text(dir.join("runner")),
        gvisor_dir: gvisor,
        launcher: text(launcher_exe),
        // Test values, not product numbers.
        start_recheck_ms: 1_000,
        start_check_ms: 10_000,
        stop_wait_ms: 10_000,
    };
    fs::create_dir(&etc).unwrap();
    fs::write(config_path(), config.encode()).unwrap();
    mode(Path::new(&config_path()), 0o644);
    Store::initialize_empty(&dir.join("records")).unwrap();
    fs::create_dir(dir.join("records/locks")).unwrap();

    let launcher = Launcher::open().unwrap();
    let outcome = |l: &Launcher| l.record(workspace).unwrap().last_start.unwrap().outcome;
    let log = dir
        .join("data")
        .join(workspace.to_string())
        .join("files/log");
    let slice = Path::new("/sys/fs/cgroup")
        .join(names::product_slice())
        .join(names::workspaces_slice())
        .join(names::workspace_slice(workspace));
    let unit_cgroup = |s: StartId| slice.join(names::start_unit(workspace, s));

    // Create, and only once.
    let record = launcher.create(workspace, image).unwrap();
    let ids = config.range.slot(record.slot).unwrap();
    assert!(launcher.create(workspace, image).is_err());

    // Nothing starts that wasn't prepared.
    assert_eq!(
        refused(launcher.start(workspace, start(1))),
        "not the workspace's current start"
    );

    // First start, open workspace.
    launcher.prepare(workspace, start(1), true).unwrap();
    let checked = launcher.start(workspace, start(1)).unwrap();
    assert!(checked >= 3, "only {checked} processes were checked");
    assert_eq!(outcome(&launcher), StartOutcome::Started);
    // The program in the container ran as container user 1000 and its file
    // belongs, on the host, to the workspace's second ID.
    wait_for("the container's file", || {
        fs::read_to_string(&log).is_ok_and(|text| text == "1000\n")
    });
    let owner = fs::metadata(&log).unwrap();
    assert_eq!((owner.uid(), owner.gid()), (ids.user(), ids.root()));
    // No process of the start is host root.
    for pid in fs::read_to_string(unit_cgroup(start(1)).join("cgroup.procs"))
        .unwrap()
        .lines()
    {
        if let Ok(status) = fs::read_to_string(format!("/proc/{pid}/status")) {
            let uid_line = status
                .lines()
                .find(|l| l.starts_with("Uid:"))
                .unwrap()
                .to_owned();
            assert!(
                !uid_line
                    .split_ascii_whitespace()
                    .skip(1)
                    .any(|uid| uid == "0"),
                "{uid_line}"
            );
        }
    }

    // While it runs: no second start, and not the same one again.
    assert_eq!(
        refused(launcher.prepare(workspace, start(2), true)),
        "the previous start has not been stopped"
    );
    assert_eq!(
        refused(launcher.start(workspace, start(1))),
        "start is not in the prepared state"
    );
    // A second supervisor started behind the launcher's back refuses, and
    // the container that runs is still the only one.
    let behind = Command::new("systemd-run")
        .args(["--quiet", "--collect", "--wait"])
        .arg(format!("--slice={}", names::workspace_slice(workspace)))
        .arg(&config.launcher)
        .args(["supervise", &workspace.to_string(), &start(1).to_string()])
        .status()
        .unwrap();
    assert!(!behind.success());
    assert!(unit_cgroup(start(1)).join("cgroup.procs").exists());

    // Stop: recorded only once the kernel shows the cgroup empty.
    assert_eq!(launcher.stop(workspace, start(1)), Ok(StopOutcome::Stopped));
    assert_eq!(outcome(&launcher), StartOutcome::Stopped);
    let left = fs::read_to_string(unit_cgroup(start(1)).join("cgroup.procs")).unwrap_or_default();
    assert_eq!(left, "", "processes are left after a confirmed stop");
    assert_eq!(
        refused(launcher.start(workspace, start(1))),
        "start is not in the prepared state"
    );

    // A new start, private this time. The files are still there.
    let dirs = launcher.prepare(workspace, start(3), false).unwrap();
    assert!(dirs.net.is_none() && !dirs.start.join("net").exists());
    launcher.start(workspace, start(3)).unwrap();
    wait_for("the second mark", || {
        fs::read_to_string(&log).unwrap() == "1000\n1000\n"
    });
    assert_eq!(launcher.stop(workspace, start(3)), Ok(StopOutcome::Stopped));

    // Settings changed after they were written: the supervisor refuses, and
    // the start is recorded as failed with nothing left running.
    let dirs = launcher.prepare(workspace, start(4), false).unwrap();
    let settings = dirs.bundle.join("config.json");
    let changed = fs::read_to_string(&settings)
        .unwrap()
        .replace("\"readonly\":true", "\"readonly\":false");
    fs::write(&settings, changed).unwrap();
    assert_eq!(
        refused(launcher.start(workspace, start(4))),
        "the supervisor ended before the container came up"
    );
    assert_eq!(outcome(&launcher), StartOutcome::Failed);
    assert_eq!(fs::read_to_string(&log).unwrap(), "1000\n1000\n");

    // A stray process in the workspace's slice: the supervisor holds the
    // lock, looks again for the configured time, and refuses.
    Command::new("systemd-run")
        .args(["--quiet", "--collect"])
        .arg(format!("--slice={}", names::workspace_slice(workspace)))
        .args(["sleep", "600"])
        .status()
        .unwrap();
    launcher.prepare(workspace, start(5), false).unwrap();
    let began = Instant::now();
    assert!(launcher.start(workspace, start(5)).is_err());
    assert!(began.elapsed() >= Duration::from_millis(u64::from(config.start_recheck_ms)));
    assert_eq!(outcome(&launcher), StartOutcome::Failed);
    assert_eq!(fs::read_to_string(&log).unwrap(), "1000\n1000\n");

    drop(machine);
    assert!(!etc.exists() && !dir.exists());
}
