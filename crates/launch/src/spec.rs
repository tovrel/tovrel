//! The fixed container settings.
//!
//! Every workspace gets the same settings. The only things that vary are
//! host paths the launcher built itself and whether the workspace has a
//! network socket directory. A caller can't choose a command, a mount, an
//! account, a permission, an environment variable or a gVisor option: none
//! of them is an input here.
//!
//! What the template fixes:
//!
//! - programs run as container user 1000 with primary group 0, no
//!   supplementary groups, no capabilities, and can't gain privileges;
//! - the root filesystem is read-only;
//! - the sandbox has no network of its own (`network=none`); an open
//!   workspace reaches the network only through a host socket;
//! - gVisor's file proxy does the file access (`directfs=false`), host
//!   sockets can be connected to but not created (`host-uds=open`), no
//!   overlay, and gVisor doesn't manage cgroups (systemd does).
//!
//! Places inside the container that the design doesn't name yet are
//! constants below, marked as provisional. `/dev/shm` with a size limit is
//! not mounted yet: its size has to come from a measurement.

use core::fmt::Write as _;

use tovrel_brand::PRODUCT_ID;

use crate::ids::CONTAINER_USER;
pub use crate::paths::LayoutError;
use crate::paths::check_path;

/// Where the workspace's files appear in the container. Provisional.
pub const CONTAINER_FILES: &str = "/work";
/// The home directory of the container user, inside the workspace's files so
/// that tools, settings and caches persist. Provisional.
pub const CONTAINER_HOME: &str = "/work/home";
/// The temporary directory: a directory of the workspace, not memory.
pub const CONTAINER_TMP: &str = "/tmp";

/// The primary group of the container user. It must be 0: the socket
/// directories belong to the host group behind container group 0, and a
/// supplementary group doesn't get through gVisor's check.
const CONTAINER_GROUP: u32 = 0;

/// The container ID given to `runsc`. One container per sandbox, and the
/// state directory is per start, so a fixed name can't collide.
const CONTAINER_ID: &str = "ws";

/// Host paths for one start. The launcher builds every one of them from its
/// own records and fixed roots; none comes from a request.
#[derive(Clone, Copy, Debug)]
pub struct Layout<'a> {
    /// The installed image's root filesystem (read-only in the container).
    pub image_root: &'a str,
    /// The workspace's files.
    pub files: &'a str,
    /// The workspace's temporary directory.
    pub tmp: &'a str,
    /// The directory with the host socket of this start.
    pub host_socket_dir: &'a str,
    /// The directory with the network socket; only for an open workspace.
    pub net_socket_dir: Option<&'a str>,
    /// The runner programs of the installed version (read-only).
    pub runner_dir: &'a str,
    /// gVisor's state directory for this start.
    pub state_dir: &'a str,
    /// The directory that holds the generated `config.json`.
    pub bundle_dir: &'a str,
}

impl Layout<'_> {
    fn check(&self) -> Result<(), LayoutError> {
        let paths = [
            Some(self.image_root),
            Some(self.files),
            Some(self.tmp),
            Some(self.host_socket_dir),
            self.net_socket_dir,
            Some(self.runner_dir),
            Some(self.state_dir),
            Some(self.bundle_dir),
        ];
        paths.into_iter().flatten().try_for_each(check_path)
    }
}

/// Where the runner programs appear in the container. Provisional.
pub fn container_runner_dir() -> String {
    format!("/run/{PRODUCT_ID}/bin")
}

/// The first program in the container. Provisional name.
pub fn container_init() -> String {
    format!("{}/init", container_runner_dir())
}

fn container_socket_dir(kind: &str) -> String {
    format!("/run/{PRODUCT_ID}/{kind}")
}

/// The arguments for `runsc`, without the program itself.
pub fn runsc_args(layout: &Layout<'_>) -> Result<Vec<String>, LayoutError> {
    layout.check()?;
    Ok(vec![
        format!("--root={}", layout.state_dir),
        "--platform=systrap".to_owned(),
        "--network=none".to_owned(),
        "--directfs=false".to_owned(),
        "--host-uds=open".to_owned(),
        "--overlay2=none".to_owned(),
        "--ignore-cgroups".to_owned(),
        "run".to_owned(),
        format!("--bundle={}", layout.bundle_dir),
        CONTAINER_ID.to_owned(),
    ])
}

/// A JSON value, just enough for the container settings.
enum Json {
    Str(String),
    Num(u32),
    Bool(bool),
    Array(Vec<Json>),
    Object(Vec<(&'static str, Json)>),
}

fn s(text: &str) -> Json {
    Json::Str(text.to_owned())
}

fn strings<const N: usize>(items: [&str; N]) -> Json {
    Json::Array(items.into_iter().map(s).collect())
}

impl Json {
    fn write(&self, out: &mut String) {
        match self {
            Self::Str(text) => write_string(text, out),
            Self::Num(number) => {
                let _ = write!(out, "{number}");
            }
            Self::Bool(value) => out.push_str(if *value { "true" } else { "false" }),
            Self::Array(items) => {
                out.push('[');
                for (index, item) in items.iter().enumerate() {
                    if index > 0 {
                        out.push(',');
                    }
                    item.write(out);
                }
                out.push(']');
            }
            Self::Object(members) => {
                out.push('{');
                for (index, (key, value)) in members.iter().enumerate() {
                    if index > 0 {
                        out.push(',');
                    }
                    write_string(key, out);
                    out.push(':');
                    value.write(out);
                }
                out.push('}');
            }
        }
    }
}

fn write_string(text: &str, out: &mut String) {
    out.push('"');
    for character in text.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            other if other < '\u{20}' => {
                let _ = write!(out, "\\u{:04x}", u32::from(other));
            }
            other => out.push(other),
        }
    }
    out.push('"');
}

fn bind<const N: usize>(destination: &str, source: &str, options: [&str; N]) -> Json {
    Json::Object(vec![
        ("destination", s(destination)),
        ("type", s("bind")),
        ("source", s(source)),
        ("options", strings(options)),
    ])
}

/// The text of `config.json` for one start.
pub fn oci_config(layout: &Layout<'_>) -> Result<String, LayoutError> {
    layout.check()?;

    let no_capabilities = || Json::Array(Vec::new());
    let process = Json::Object(vec![
        ("terminal", Json::Bool(false)),
        (
            "user",
            Json::Object(vec![
                ("uid", Json::Num(CONTAINER_USER)),
                ("gid", Json::Num(CONTAINER_GROUP)),
            ]),
        ),
        ("args", Json::Array(vec![Json::Str(container_init())])),
        (
            "env",
            Json::Array(vec![
                s("PATH=/usr/local/bin:/usr/bin:/bin"),
                Json::Str(format!("HOME={CONTAINER_HOME}")),
                Json::Str(format!("TMPDIR={CONTAINER_TMP}")),
                s("LANG=C.UTF-8"),
            ]),
        ),
        ("cwd", s(CONTAINER_FILES)),
        (
            "capabilities",
            Json::Object(vec![
                ("bounding", no_capabilities()),
                ("effective", no_capabilities()),
                ("inheritable", no_capabilities()),
                ("permitted", no_capabilities()),
                ("ambient", no_capabilities()),
            ]),
        ),
        ("noNewPrivileges", Json::Bool(true)),
    ]);

    let mut mounts = vec![
        Json::Object(vec![
            ("destination", s("/proc")),
            ("type", s("proc")),
            ("source", s("proc")),
        ]),
        Json::Object(vec![
            ("destination", s("/dev")),
            ("type", s("tmpfs")),
            ("source", s("tmpfs")),
        ]),
        Json::Object(vec![
            ("destination", s("/sys")),
            ("type", s("sysfs")),
            ("source", s("sysfs")),
            ("options", strings(["nosuid", "noexec", "nodev", "ro"])),
        ]),
        // The workspace's own files: programs may run from here, but there
        // are no setuid programs and no device files.
        bind(
            CONTAINER_FILES,
            layout.files,
            ["rbind", "rw", "nosuid", "nodev"],
        ),
        bind(
            CONTAINER_TMP,
            layout.tmp,
            ["rbind", "rw", "nosuid", "nodev"],
        ),
        bind(
            &container_runner_dir(),
            layout.runner_dir,
            ["rbind", "ro", "nosuid", "nodev"],
        ),
        // Writable only in the sense that connecting to a socket needs write
        // access to it; the directory's own mode keeps the workspace from
        // creating, deleting or replacing anything.
        bind(
            &container_socket_dir("host"),
            layout.host_socket_dir,
            ["rbind", "rw", "nosuid", "nodev", "noexec"],
        ),
    ];
    if let Some(net) = layout.net_socket_dir {
        mounts.push(bind(
            &container_socket_dir("net"),
            net,
            ["rbind", "rw", "nosuid", "nodev", "noexec"],
        ));
    }

    let namespace = |kind: &str| Json::Object(vec![("type", s(kind))]);
    let config = Json::Object(vec![
        ("ociVersion", s("1.0.0")),
        ("process", process),
        (
            "root",
            Json::Object(vec![
                ("path", s(layout.image_root)),
                ("readonly", Json::Bool(true)),
            ]),
        ),
        ("hostname", s("workspace")),
        ("mounts", Json::Array(mounts)),
        (
            "linux",
            Json::Object(vec![(
                "namespaces",
                Json::Array(vec![
                    namespace("pid"),
                    namespace("network"),
                    namespace("ipc"),
                    namespace("uts"),
                    namespace("mount"),
                ]),
            )]),
        ),
    ]);

    let mut out = String::new();
    config.write(&mut out);
    out.push('\n');
    Ok(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn layout() -> Layout<'static> {
        Layout {
            image_root: "/srv/images/aa/rootfs",
            files: "/srv/ws/bb/files",
            tmp: "/srv/ws/bb/tmp",
            host_socket_dir: "/run/x/bb/cc/host",
            net_socket_dir: Some("/run/x/bb/cc/net"),
            runner_dir: "/opt/x/runner",
            state_dir: "/run/x/bb/cc/state",
            bundle_dir: "/run/x/bb/cc/bundle",
        }
    }

    #[test]
    fn the_settings_are_exactly_the_template() {
        let expected = concat!(
            r#"{"ociVersion":"1.0.0","#,
            r#""process":{"terminal":false,"user":{"uid":1000,"gid":0},"#,
            r#""args":["/run/tovrel/bin/init"],"#,
            r#""env":["PATH=/usr/local/bin:/usr/bin:/bin","HOME=/work/home","TMPDIR=/tmp","LANG=C.UTF-8"],"#,
            r#""cwd":"/work","#,
            r#""capabilities":{"bounding":[],"effective":[],"inheritable":[],"permitted":[],"ambient":[]},"#,
            r#""noNewPrivileges":true},"#,
            r#""root":{"path":"/srv/images/aa/rootfs","readonly":true},"#,
            r#""hostname":"workspace","#,
            r#""mounts":["#,
            r#"{"destination":"/proc","type":"proc","source":"proc"},"#,
            r#"{"destination":"/dev","type":"tmpfs","source":"tmpfs"},"#,
            r#"{"destination":"/sys","type":"sysfs","source":"sysfs","options":["nosuid","noexec","nodev","ro"]},"#,
            r#"{"destination":"/work","type":"bind","source":"/srv/ws/bb/files","options":["rbind","rw","nosuid","nodev"]},"#,
            r#"{"destination":"/tmp","type":"bind","source":"/srv/ws/bb/tmp","options":["rbind","rw","nosuid","nodev"]},"#,
            r#"{"destination":"/run/tovrel/bin","type":"bind","source":"/opt/x/runner","options":["rbind","ro","nosuid","nodev"]},"#,
            r#"{"destination":"/run/tovrel/host","type":"bind","source":"/run/x/bb/cc/host","options":["rbind","rw","nosuid","nodev","noexec"]},"#,
            r#"{"destination":"/run/tovrel/net","type":"bind","source":"/run/x/bb/cc/net","options":["rbind","rw","nosuid","nodev","noexec"]}],"#,
            r#""linux":{"namespaces":[{"type":"pid"},{"type":"network"},{"type":"ipc"},{"type":"uts"},{"type":"mount"}]}}"#,
            "\n"
        );
        assert_eq!(oci_config(&layout()).unwrap(), expected);
    }

    #[test]
    fn a_private_workspace_has_no_network_socket_mount() {
        let private = Layout {
            net_socket_dir: None,
            ..layout()
        };
        let config = oci_config(&private).unwrap();
        assert!(!config.contains("/net"));
        assert!(config.contains(r#""destination":"/run/tovrel/host""#));
        // Nothing else differs.
        let open = oci_config(&layout()).unwrap();
        let net_mount = concat!(
            r#",{"destination":"/run/tovrel/net","type":"bind","source":"/run/x/bb/cc/net","#,
            r#""options":["rbind","rw","nosuid","nodev","noexec"]}"#
        );
        assert_eq!(open.replace(net_mount, ""), config);
    }

    #[test]
    fn the_container_socket_paths_match_the_names_module() {
        let config = oci_config(&layout()).unwrap();
        for socket in [
            crate::names::container_host_socket(),
            crate::names::container_net_socket(),
        ] {
            let dir = socket.strip_suffix("/s").unwrap();
            assert!(
                config.contains(&format!(r#""destination":"{dir}""#)),
                "{dir}"
            );
        }
    }

    #[test]
    fn the_gvisor_options_are_fixed() {
        assert_eq!(
            runsc_args(&layout()).unwrap(),
            [
                "--root=/run/x/bb/cc/state",
                "--platform=systrap",
                "--network=none",
                "--directfs=false",
                "--host-uds=open",
                "--overlay2=none",
                "--ignore-cgroups",
                "run",
                "--bundle=/run/x/bb/cc/bundle",
                "ws",
            ]
        );
    }

    /// The launcher builds its own paths, but if a bad one ever got here it
    /// must not become another mount, option or flag.
    #[test]
    fn odd_paths_are_refused() {
        let cases = [
            ("relative/path", LayoutError::NotAbsolute),
            ("", LayoutError::NotAbsolute),
            ("/a/../etc", LayoutError::NotPlain),
            ("/a/./b", LayoutError::NotPlain),
            ("/a//b", LayoutError::NotPlain),
            ("/a/", LayoutError::NotPlain),
            ("/", LayoutError::NotPlain),
            ("/a\n/b", LayoutError::ControlCharacter),
            ("/a\0b", LayoutError::ControlCharacter),
            ("/a,ro", LayoutError::Separator),
            ("/a b", LayoutError::Separator),
            ("/a=b", LayoutError::Separator),
            ("/a\"b", LayoutError::Separator),
            ("/a\\b", LayoutError::Separator),
        ];
        for (path, expected) in cases {
            let fields: [fn(&mut Layout<'static>, &'static str); 8] = [
                |l, p| l.image_root = p,
                |l, p| l.files = p,
                |l, p| l.tmp = p,
                |l, p| l.host_socket_dir = p,
                |l, p| l.net_socket_dir = Some(p),
                |l, p| l.runner_dir = p,
                |l, p| l.state_dir = p,
                |l, p| l.bundle_dir = p,
            ];
            for set in fields {
                let mut bad = layout();
                set(&mut bad, path);
                assert_eq!(oci_config(&bad).unwrap_err(), expected, "{path:?}");
                assert_eq!(runsc_args(&bad).unwrap_err(), expected, "{path:?}");
            }
        }
    }

    #[test]
    fn strings_are_escaped() {
        let mut out = String::new();
        write_string("a\"b\\c\u{1}\n", &mut out);
        assert_eq!(out, r#""a\"b\\c\u0001\u000a""#);
    }
}
