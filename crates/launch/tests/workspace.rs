//! Starts a real workspace through the launcher's front door.
//!
//! A client running as the core's account sends requests to the launcher's
//! socket. systemd starts one launcher process per connection; for a start
//! it runs the launcher's supervisor, which gives up root and starts gVisor.
//! A program runs in the container and writes a file; the workspace is
//! stopped and started again. Requests that must be turned away are sent
//! too.
//!
//! Ignored by default. It needs root, systemd, `setpriv`, a static busybox
//! at `/usr/bin/busybox`, and an unpacked gVisor release whose directory is
//! given in `TOVREL_TEST_GVISOR`. For its duration it writes the launcher's
//! configuration under `/etc`, two unit files under `/run/systemd/system`
//! and the socket under `/run`; it refuses to run if any of them is already
//! there. Run it only on a throwaway machine:
//!
//! ```text
//! TOVREL_TEST_GVISOR=/path/to/gvisor cargo test -p tovrel-launch --test workspace -- --ignored
//! ```
//!
//! The waits in the configuration it writes are test values.

#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt, lchown, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use tovrel_brand::PRODUCT_ID;
use tovrel_launch::config::{Config, config_path};
use tovrel_launch::ids::HostIdRange;
use tovrel_launch::names;
use tovrel_launch::ops::Launcher;
use tovrel_launch::quota::Usage;
use tovrel_launch::record::{StartOutcome, WorkspaceState};
use tovrel_launch::store::Store;
use tovrel_launch_wire::{ImageId, StartId, WorkspaceId};

const FIRST_ID: u32 = 210_000;
const MIB: u64 = 1 << 20;
/// Stand-ins for the two service accounts. systemd only hands a socket to
/// a group that exists, so these are accounts every Linux system has
/// (`daemon` and `bin`) rather than made-up numbers; the test creates no
/// account.
const CORE: u32 = 1;
const NETWORK_PROXY: u32 = 2;
const UNIT_DIR: &str = "/run/systemd/system";

fn socket_unit() -> String {
    format!("{PRODUCT_ID}-launch.socket")
}

fn service_unit() -> String {
    format!("{PRODUCT_ID}-launch@.service")
}

/// Everything the test creates, removed again when it ends, also on failure.
struct Machine {
    dir: PathBuf,
    etc: PathBuf,
    socket_dir: PathBuf,
    workspace: WorkspaceId,
}

impl Drop for Machine {
    fn drop(&mut self) {
        let systemctl = |args: &[&str]| {
            let _ = Command::new("systemctl")
                .args(args)
                .stderr(std::process::Stdio::null())
                .status();
        };
        systemctl(&["stop", &socket_unit()]);
        systemctl(&["reset-failed", &socket_unit()]);
        systemctl(&["stop", &format!("{PRODUCT_ID}-launch@*.service")]);
        // The workspace's slice with everything in it, then the two parent
        // slices that systemd created for it (they are empty by then).
        systemctl(&["stop", &names::workspace_slice(self.workspace)]);
        systemctl(&["stop", &names::workspaces_slice()]);
        systemctl(&["stop", &names::product_slice()]);
        for unit in [socket_unit(), service_unit()] {
            let _ = fs::remove_file(Path::new(UNIT_DIR).join(unit));
        }
        systemctl(&["daemon-reload"]);
        let _ = Command::new("umount")
            .arg(self.dir.join("data"))
            .stderr(std::process::Stdio::null())
            .status();
        let _ = fs::remove_dir_all(&self.dir);
        let _ = fs::remove_dir_all(&self.etc);
        let _ = fs::remove_dir_all(&self.socket_dir);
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
    let socket = PathBuf::from(names::launcher_socket());
    let socket_dir = socket.parent().unwrap().to_path_buf();
    for taken in [
        etc.clone(),
        socket_dir.clone(),
        Path::new(UNIT_DIR).join(socket_unit()),
        Path::new(UNIT_DIR).join(service_unit()),
    ] {
        assert!(
            !taken.exists(),
            "{} exists; this test only runs where the product isn't installed",
            taken.display()
        );
    }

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
        socket_dir: socket_dir.clone(),
        workspace,
    };

    // What an installer would have put in place.
    for sub in ["records", "run", "data", "runner", "bin"] {
        fs::create_dir_all(dir.join(sub)).unwrap();
    }
    mode(&dir, 0o755);
    mode(&dir.join("records"), 0o700);
    mode(&dir.join("run"), 0o711);
    // The reserved space for workspaces: a small XFS filesystem in a file,
    // mounted with project quotas. `-K` as the design requires for a file.
    let image_file = dir.join("space.img");
    let run = |program: &str, args: &[&str]| {
        let status = Command::new(program).args(args).status().unwrap();
        assert!(status.success(), "{program} {args:?}");
    };
    let data = dir.join("data");
    run("truncate", &["-s", "512M", image_file.to_str().unwrap()]);
    run("mkfs.xfs", &["-q", "-K", image_file.to_str().unwrap()]);
    run(
        "mount",
        &[
            "-o",
            "loop,prjquota",
            image_file.to_str().unwrap(),
            data.to_str().unwrap(),
        ],
    );
    mode(&data, 0o711);
    // Two installed images: only mount points and a digest each.
    let other_image = ImageId::from_bytes([0xc3; 16]);
    for (installed, digest) in [(image, "ab"), (other_image, "cd")] {
        let rootfs = dir
            .join("images")
            .join(installed.to_string())
            .join("rootfs");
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
            format!("{}\n", digest.repeat(32)),
        )
        .unwrap();
    }
    // The first program in the container: a script run by a static busybox
    // that sits next to it. It leaves a mark in the workspace's files, then
    // tries to create 300 files and write 32 MiB, far more than it will be
    // (with `touch`, not a redirection: a failed redirection on `:` ends a
    // POSIX shell, and the script must go on after it hits the limit)
    // allowed, and then stays, as the real one would.
    fs::copy("/usr/bin/busybox", dir.join("runner/busybox")).expect("a static busybox is needed");
    fs::write(
        dir.join("runner/init"),
        "#!/run/tovrel/bin/busybox sh\n\
         B=/run/tovrel/bin/busybox\n\
         $B rm -f /work/big /work/f*\n\
         $B id -u >> /work/log\n\
         : > /work/big\n\
         i=0; while [ $i -lt 300 ]; do $B touch /work/f$i; i=$((i+1)); done 2>/dev/null\n\
         $B dd if=/dev/zero of=/work/big bs=1024k count=32 conv=notrunc 2>/dev/null\n\
         exec $B sleep 100000\n",
    )
    .unwrap();
    mode(&dir.join("runner/busybox"), 0o755);
    mode(&dir.join("runner/init"), 0o755);
    let built = Path::new(env!("CARGO_BIN_EXE_tovrel-launch"));
    let launcher_exe = dir.join("bin/launch");
    let client = dir.join("bin/client");
    fs::copy(built, &launcher_exe).unwrap();
    fs::copy(
        built.parent().unwrap().join("examples/launch_client"),
        &client,
    )
    .expect("the launch_client example is built together with the tests");
    mode(&launcher_exe, 0o755);
    mode(&client, 0o755);

    let text = |p: PathBuf| p.to_str().unwrap().to_owned();
    let config = Config {
        range: HostIdRange::new(FIRST_ID, 300).unwrap(),
        project_id_first: 5_000,
        disk_total_bytes: 64 * MIB,
        disk_total_files: 10_000,
        core_uid: CORE,
        network_proxy_uid: NETWORK_PROXY,
        record_dir: text(dir.join("records")),
        run_root: text(dir.join("run")),
        data_root: text(dir.join("data")),
        image_root: text(dir.join("images")),
        runner_dir: text(dir.join("runner")),
        gvisor_dir: gvisor,
        launcher: text(launcher_exe.clone()),
        // Test values, not product numbers.
        request_timeout_ms: 1_000,
        start_recheck_ms: 1_000,
        start_check_ms: 10_000,
        stop_wait_ms: 10_000,
    };
    fs::create_dir(&etc).unwrap();
    fs::write(config_path(), config.encode()).unwrap();
    mode(Path::new(&config_path()), 0o644);
    Store::initialize_empty(&dir.join("records")).unwrap();
    fs::create_dir(dir.join("records/locks")).unwrap();

    // The socket: systemd listens, only the core's group may connect, and
    // every connection gets its own launcher process with the connection as
    // its standard input. A request that is turned away ends its process
    // with a failure, and systemd would keep every such unit around for
    // good; `CollectMode` makes it drop them.
    fs::write(
        Path::new(UNIT_DIR).join(socket_unit()),
        format!(
            "[Socket]\nListenStream={}\nAccept=yes\nSocketUser=root\nSocketGroup={CORE}\nSocketMode=0660\n",
            socket.display()
        ),
    )
    .unwrap();
    fs::write(
        Path::new(UNIT_DIR).join(service_unit()),
        format!(
            "[Unit]\nCollectMode=inactive-or-failed\n[Service]\nExecStart={} serve\nStandardInput=socket\nStandardOutput=journal\nStandardError=journal\n",
            launcher_exe.display()
        ),
    )
    .unwrap();
    for args in [vec!["daemon-reload"], vec!["start", &socket_unit()]] {
        assert!(
            Command::new("systemctl")
                .args(&args)
                .status()
                .unwrap()
                .success(),
            "{args:?}"
        );
    }

    // One request, sent by a process running as the given account.
    let ask_as = |uid: u32, args: &[&str]| -> String {
        let mut command = Command::new("setpriv");
        let id = uid.to_string();
        command
            .args(["--reuid", &id, "--regid", &id, "--clear-groups", "--"])
            .arg(&client)
            .args(args);
        let output = command.output().expect("setpriv is needed for this test");
        String::from_utf8_lossy(&output.stdout).trim().to_owned()
    };
    let ws_text = workspace.to_string();
    let ask = |verb: &str, s: Option<StartId>, extra: Option<&str>| -> String {
        let start_text = s.map(|s| s.to_string());
        let mut args = vec![verb, ws_text.as_str()];
        args.extend(start_text.as_deref());
        args.extend(extra);
        ask_as(CORE, &args)
    };

    let launcher = Launcher::open().unwrap();
    let outcome = |l: &Launcher| l.record(workspace).unwrap().last_start.unwrap().outcome;
    let log = dir.join("data").join(&ws_text).join("files/log");
    let slice = Path::new("/sys/fs/cgroup")
        .join(names::product_slice())
        .join(names::workspaces_slice())
        .join(names::workspace_slice(workspace));
    let unit_cgroup = |s: StartId| slice.join(names::start_unit(workspace, s));
    let start_dir = |s: StartId| dir.join("run").join(&ws_text).join(s.to_string());

    // Who may ask. Root is not the core: the check is on the account, not on
    // being able to open the socket. Another service can't even connect.
    assert_eq!(
        ask_as(0, &["create", &ws_text, &image.to_string()]),
        "Forbidden"
    );
    assert!(
        launcher.record(workspace).is_err(),
        "a forbidden request was carried out"
    );
    assert_eq!(
        ask_as(NETWORK_PROXY, &["create", &ws_text, &image.to_string()]),
        "error: permission denied"
    );

    // What isn't a request.
    assert_eq!(ask_as(CORE, &["zeros"]), "Malformed");
    let began = Instant::now();
    assert_eq!(ask_as(CORE, &["partial"]), "Malformed");
    let waited = began.elapsed();
    assert!(
        waited >= Duration::from_millis(u64::from(config.request_timeout_ms))
            && waited < Duration::from_secs(8),
        "an unfinished request was answered after {waited:?}"
    );
    // A workspace nobody made.
    assert_eq!(ask_as(CORE, &["delete", &ws_text]), "Failed");
    assert_eq!(
        ask_as(CORE, &["set-disk-limit", &ws_text, "8388608", "100"]),
        "Failed"
    );

    // Create, and only once.
    assert_eq!(ask("create", None, Some(&image.to_string())), "Done");
    let record = launcher.record(workspace).unwrap();
    let ids = config.range.slot(record.slot).unwrap();
    assert_eq!(ask("create", None, Some(&image.to_string())), "Refused");

    // Nothing runs yet, and only the core may ask what does.
    assert_eq!(ask_as(CORE, &["list"]), "List");
    assert_eq!(ask_as(0, &["list"]), "Forbidden");
    assert_eq!(ask("query", Some(start(1)), None), "Refused");

    // Nothing starts that wasn't prepared.
    assert_eq!(ask("start", Some(start(1)), None), "Refused");

    // The new tree carries the workspace's project ID before anything has
    // run in it, and has no limit yet. Without a limit nothing is prepared.
    assert_eq!(
        launcher.disk_usage(workspace).unwrap(),
        Usage {
            bytes_used: 0,
            bytes_limit: 0,
            files_used: 3,
            files_limit: 0
        }
    );
    assert_eq!(ask("prepare", Some(start(1)), Some("open")), "Refused");
    let limit = |bytes: u64, files: u64| {
        ask_as(
            CORE,
            &[
                "set-disk-limit",
                &ws_text,
                &bytes.to_string(),
                &files.to_string(),
            ],
        )
    };
    // Above the configured total, not a whole number of blocks, zero, and
    // from the wrong account: all turned away, and nothing is recorded.
    assert_eq!(limit(config.disk_total_bytes + 4096, 100), "Refused");
    assert_eq!(limit(8 * MIB, config.disk_total_files + 1), "Refused");
    assert_eq!(limit(8 * MIB + 1, 100), "Refused");
    assert_eq!(limit(0, 100), "Refused");
    assert_eq!(limit(8 * MIB, 0), "Refused");
    assert_eq!(
        ask_as(0, &["set-disk-limit", &ws_text, "8388608", "100"]),
        "Forbidden"
    );
    assert_eq!(launcher.record(workspace).unwrap().disk_bytes, 0);
    assert_eq!(launcher.disk_usage(workspace).unwrap().bytes_limit, 0);
    assert_eq!(limit(8 * MIB, 100), "Done");
    let limited = launcher.record(workspace).unwrap();
    assert_eq!((limited.disk_bytes, limited.disk_files), (8 * MIB, 100));
    let enforced = launcher.disk_usage(workspace).unwrap();
    assert_eq!((enforced.bytes_limit, enforced.files_limit), (8 * MIB, 100));

    // First start, open workspace.
    assert_eq!(ask("prepare", Some(start(1)), Some("open")), "Done");
    assert_eq!(ask("start", Some(start(1)), None), "Done");
    assert_eq!(outcome(&launcher), StartOutcome::Started);
    // The program in the container ran as container user 1000 and its file
    // belongs, on the host, to the workspace's second ID.
    wait_for("the container's file", || {
        fs::read_to_string(&log).is_ok_and(|text| text == "1000\n")
    });
    let owner = fs::metadata(&log).unwrap();
    assert_eq!((owner.uid(), owner.gid()), (ids.user(), ids.root()));
    // The program asked for 300 files and 32 MiB. The kernel stopped it at
    // the workspace's limits, wherever in its tree it wrote.
    let files_dir = dir.join("data").join(&ws_text).join("files");
    let mut last = None;
    wait_for("the container to hit its limits", || {
        // Settled: the same usage twice in a row, with something written.
        let now = launcher.disk_usage(workspace).unwrap();
        let settled = last == Some(now) && now.bytes_used > MIB;
        last = Some(now);
        std::thread::sleep(Duration::from_millis(150));
        settled
    });
    let used = launcher.disk_usage(workspace).unwrap();
    assert!(used.bytes_used <= 8 * MIB, "{used:?}");
    assert!(
        used.bytes_used >= 7 * MIB,
        "the limit was not reached: {used:?}"
    );
    assert_eq!(used.files_used, 100, "{used:?}");
    let big = fs::metadata(files_dir.join("big"))
        .map(|m| m.len())
        .unwrap_or(0);
    assert!(big > 0 && big <= 8 * MIB, "big is {big} bytes");
    assert!(fs::read_dir(&files_dir).unwrap().count() < 100);
    // The limit can be raised while the workspace runs.
    assert_eq!(limit(16 * MIB, 200), "Done");
    assert_eq!(
        launcher.disk_usage(workspace).unwrap().bytes_limit,
        16 * MIB
    );
    // No process of the start is host root, and there are several.
    let pids = fs::read_to_string(unit_cgroup(start(1)).join("cgroup.procs")).unwrap();
    assert!(pids.lines().count() >= 3, "{pids}");
    for pid in pids.lines() {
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

    // What the launcher says about it, from its record and from the kernel.
    assert_eq!(
        ask("query", Some(start(1)), None),
        "Status { state: Started, running: true }"
    );
    assert_eq!(ask_as(CORE, &["list"]), format!("List {ws_text}"));
    // A start the workspace never had is not answered for.
    assert_eq!(ask("query", Some(start(9)), None), "Refused");

    // While it runs: no other image, no second start, and not the same one
    // again.
    assert_eq!(
        ask("set-image", None, Some(&other_image.to_string())),
        "Refused"
    );
    assert_eq!(launcher.record(workspace).unwrap().image, image);
    assert_eq!(ask("prepare", Some(start(2)), Some("open")), "Refused");
    assert_eq!(ask("start", Some(start(1)), None), "Refused");
    // A second supervisor started behind the launcher's back refuses, and
    // the container that runs is still there.
    let behind = Command::new("systemd-run")
        .args(["--quiet", "--collect", "--wait"])
        .arg(format!("--slice={}", names::workspace_slice(workspace)))
        .arg(&config.launcher)
        .args(["supervise", &ws_text, &start(1).to_string()])
        .status()
        .unwrap();
    assert!(!behind.success());
    assert!(unit_cgroup(start(1)).join("cgroup.procs").exists());

    // Stop: answered and recorded only once the kernel shows the cgroup
    // empty.
    assert_eq!(ask("stop", Some(start(1)), None), "Done");
    assert_eq!(outcome(&launcher), StartOutcome::Stopped);
    let left = fs::read_to_string(unit_cgroup(start(1)).join("cgroup.procs")).unwrap_or_default();
    assert_eq!(left, "", "processes are left after a confirmed stop");
    assert_eq!(ask("start", Some(start(1)), None), "Refused");
    assert_eq!(
        ask("query", Some(start(1)), None),
        "Status { state: Stopped, running: false }"
    );
    assert_eq!(ask_as(CORE, &["list"]), "List");

    // Stopped: now the image may change, but only to an installed one.
    let missing = ImageId::from_bytes([0xee; 16]);
    assert_eq!(
        ask("set-image", None, Some(&missing.to_string())),
        "Refused"
    );
    assert_eq!(launcher.record(workspace).unwrap().image, image);
    assert_eq!(
        ask("set-image", None, Some(&other_image.to_string())),
        "Done"
    );
    let changed = launcher.record(workspace).unwrap();
    assert_eq!(
        (changed.image, changed.image_sha256),
        (other_image, [0xcd; 32])
    );
    // The workspace keeps its IDs and its files.
    assert_eq!(
        (changed.slot, changed.host_id_first),
        (record.slot, record.host_id_first)
    );

    // A new start, private this time, from the other image. The files are
    // still there.
    assert_eq!(ask("prepare", Some(start(3)), Some("private")), "Done");
    assert!(start_dir(start(3)).join("host").exists() && !start_dir(start(3)).join("net").exists());
    let settings = fs::read_to_string(start_dir(start(3)).join("bundle/config.json")).unwrap();
    assert!(settings.contains(&other_image.to_string()) && !settings.contains(&image.to_string()));
    assert_eq!(ask("start", Some(start(3)), None), "Done");
    wait_for("the second mark", || {
        fs::read_to_string(&log).unwrap() == "1000\n1000\n"
    });
    assert_eq!(ask("stop", Some(start(3)), None), "Done");

    // Settings changed after they were written: the supervisor refuses, and
    // the start is recorded as failed with nothing left running.
    assert_eq!(ask("prepare", Some(start(4)), Some("private")), "Done");
    let settings = start_dir(start(4)).join("bundle/config.json");
    let changed = fs::read_to_string(&settings)
        .unwrap()
        .replace("\"readonly\":true", "\"readonly\":false");
    fs::write(&settings, changed).unwrap();
    assert_eq!(ask("start", Some(start(4)), None), "Refused");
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
    assert_eq!(ask("prepare", Some(start(5)), Some("private")), "Done");
    let began = Instant::now();
    assert_eq!(ask("start", Some(start(5)), None), "Refused");
    assert!(began.elapsed() >= Duration::from_millis(u64::from(config.start_recheck_ms)));
    assert_eq!(outcome(&launcher), StartOutcome::Failed);
    assert_eq!(fs::read_to_string(&log).unwrap(), "1000\n1000\n");

    // Deleting. First what a hostile workspace might leave in its files: a
    // directory tree closed even to its owner, and links that point outside,
    // at a directory and at a file that must both survive.
    let files = dir.join("data").join(&ws_text).join("files");
    let canary_dir = dir.join("canary");
    fs::create_dir(&canary_dir).unwrap();
    fs::write(canary_dir.join("keep"), "still here").unwrap();
    let closed = files.join("closed");
    fs::create_dir_all(closed.join("deeper")).unwrap();
    fs::write(closed.join("deeper/file"), "x").unwrap();
    symlink(&canary_dir, files.join("link-to-dir")).unwrap();
    symlink(canary_dir.join("keep"), closed.join("deeper/link-to-file")).unwrap();
    symlink("/etc", files.join("link-to-etc")).unwrap();
    for path in [
        closed.join("deeper/file"),
        closed.join("deeper/link-to-file"),
        closed.join("deeper"),
        closed.clone(),
        files.join("link-to-dir"),
        files.join("link-to-etc"),
    ] {
        lchown(&path, Some(ids.user()), Some(ids.root())).unwrap();
    }
    mode(&closed.join("deeper"), 0o000);
    mode(&closed, 0o000);
    let lock_file = dir.join("records/locks").join(format!("{ws_text}.lock"));
    let etc_entries = fs::read_dir("/etc").unwrap().count();

    // Not while something of the workspace runs: the stray process is still
    // in its slice.
    assert_eq!(ask_as(CORE, &["delete", &ws_text]), "Refused");
    assert!(files.exists() && lock_file.exists());
    assert_eq!(
        launcher.record(workspace).unwrap().state,
        WorkspaceState::Usable
    );
    assert!(
        Command::new("systemctl")
            .args(["stop", &names::workspace_slice(workspace)])
            .status()
            .unwrap()
            .success()
    );
    // Root may not ask for it either.
    assert_eq!(ask_as(0, &["delete", &ws_text]), "Forbidden");
    assert!(files.exists());

    assert_eq!(ask_as(CORE, &["delete", &ws_text]), "Done");
    assert_eq!(
        launcher.record(workspace).unwrap().state,
        WorkspaceState::Deleted
    );
    assert!(!dir.join("data").join(&ws_text).exists(), "files are left");
    assert!(
        !dir.join("run").join(&ws_text).exists(),
        "start directories are left"
    );
    assert!(!lock_file.exists(), "the lock file is left");
    // Its project has nothing left and no limit.
    assert_eq!(
        launcher.disk_usage(workspace).unwrap(),
        Usage {
            bytes_used: 0,
            bytes_limit: 0,
            files_used: 0,
            files_limit: 0
        }
    );
    // What the links pointed at was not touched.
    assert_eq!(
        fs::read_to_string(canary_dir.join("keep")).unwrap(),
        "still here"
    );
    assert_eq!(fs::read_dir("/etc").unwrap().count(), etc_entries);
    // Deleted is final: the record stays, so the identifier and its host IDs
    // are never given out again, and nothing can be done with it.
    let kept = launcher.record(workspace).unwrap();
    assert_eq!(
        (kept.slot, kept.host_id_first),
        (record.slot, record.host_id_first)
    );
    assert_eq!(ask("create", None, Some(&image.to_string())), "Refused");
    assert_eq!(ask("prepare", Some(start(6)), Some("private")), "Refused");
    assert_eq!(ask("set-image", None, Some(&image.to_string())), "Refused");
    assert_eq!(ask_as(CORE, &["delete", &ws_text]), "Done");
    // The next workspace gets the next IDs.
    let mut next_seed = seed;
    next_seed[15] = 1;
    let next = WorkspaceId::from_bytes(next_seed);
    assert_eq!(
        ask_as(CORE, &["create", &next.to_string(), &image.to_string()]),
        "Done"
    );
    assert_eq!(launcher.record(next).unwrap().slot, record.slot + 1);
    assert_eq!(ask_as(CORE, &["delete", &next.to_string()]), "Done");

    drop(machine);
    assert!(!etc.exists() && !dir.exists() && !socket_dir.exists());
}
