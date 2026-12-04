//! Root's configuration for the launcher.
//!
//! One short text file that the installer writes and only root can change.
//! It says which host IDs workspaces may use, which accounts the services
//! run as, and where things are. No request can override any of it.
//!
//! Like a record, it has one valid spelling: what is read is written again
//! and must give the same bytes, so a stray space or an unknown line is an
//! error and not something to guess about.
//!
//! The waits are here because they have no measured value yet. Whoever
//! writes the file must take them from a test on the machine's kind, and a
//! test configuration must say that its values are test values.

use core::fmt;

use tovrel_brand::PRODUCT_ID;

use crate::ids::{HostIdRange, RangeError};
use crate::paths::{LayoutError, check_path};

/// Upper bound on the configuration file, in bytes. Seven paths of at most
/// 255 bytes and a dozen short lines stay well under it.
pub const MAX_CONFIG_LEN: usize = 4096;

/// Longest path accepted, in bytes: the usual limit for one file name. It
/// only keeps the file under [`MAX_CONFIG_LEN`].
const MAX_PATH_LEN: usize = 255;

const FORMAT: &str = "1";

/// Where the configuration file is. Fixed; never taken from a request, an
/// argument or the environment.
pub fn config_path() -> String {
    format!("/etc/{PRODUCT_ID}/launch.conf")
}

/// Root's configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// The host IDs reserved for workspaces.
    pub range: HostIdRange,
    /// The first XFS project ID reserved for workspaces.
    pub project_id_first: u32,
    /// The most disk space one workspace may be given, in bytes: the
    /// total the user reserved for workspaces.
    pub disk_total_bytes: u64,
    /// The most files and directories one workspace may be given.
    pub disk_total_files: u64,
    /// The account of the service that creates the host socket.
    pub core_uid: u32,
    /// The account of the service that creates the network socket.
    pub network_proxy_uid: u32,
    /// The launcher's records. Only root can enter.
    pub record_dir: String,
    /// Where the directories of each start go.
    pub run_root: String,
    /// Where workspace files go: the reserved space. It must be the mount
    /// point of an XFS filesystem with project quotas.
    pub data_root: String,
    /// The installed images.
    pub image_root: String,
    /// The runner programs of the installed version.
    pub runner_dir: String,
    /// The gVisor files of the installed version.
    pub gvisor_dir: String,
    /// The launcher executable itself, as systemd is to start it.
    pub launcher: String,
    /// How long the launcher waits for a request to arrive in full, and for
    /// its reply to be taken, before it gives up on the connection, in
    /// milliseconds.
    pub request_timeout_ms: u32,
    /// How long a supervisor that holds the lock keeps looking for other
    /// processes in the workspace's slice to go away before it refuses, in
    /// milliseconds.
    pub start_recheck_ms: u32,
    /// How long the launcher waits, after asking systemd to start a
    /// workspace, for every process of the start to pass the checks before
    /// it stops the start as failed, in milliseconds.
    pub start_check_ms: u32,
    /// How long a stop waits for the cgroup to empty before it reports "not
    /// confirmed", in milliseconds.
    pub stop_wait_ms: u32,
}

/// Why a configuration was not accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigError {
    /// Longer than [`MAX_CONFIG_LEN`].
    TooLong,
    /// Not text.
    NotText,
    /// A line is missing, extra, out of order or misspelled.
    Layout,
    /// A value can't be read.
    Value,
    /// The host ID range is not acceptable.
    Range(RangeError),
    /// A path is not acceptable.
    Path(LayoutError),
    /// A service account is root or inside the workspace range, or the two
    /// are the same account.
    Account,
    /// Readable, but not written the one valid way.
    NotCanonical,
    /// The file is missing, not a regular file, not root's, or writable by
    /// others.
    File,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLong => f.write_str("configuration is too long"),
            Self::NotText => f.write_str("configuration is not text"),
            Self::Layout => f.write_str("configuration has an unexpected line"),
            Self::Value => f.write_str("configuration has an unreadable value"),
            Self::Range(error) => write!(f, "{error}"),
            Self::Path(error) => write!(f, "{error}"),
            Self::Account => f.write_str("a service account is not acceptable"),
            Self::NotCanonical => f.write_str("configuration is not in its one valid form"),
            Self::File => f.write_str("configuration file is missing or not root's alone"),
        }
    }
}

impl core::error::Error for ConfigError {}

impl Config {
    /// The one valid text form.
    pub fn encode(&self) -> String {
        format!(
            "format={FORMAT}\n\
             host_id_first={}\n\
             host_id_count={}\n\
             project_id_first={}\n\
             disk_total_bytes={}\n\
             disk_total_files={}\n\
             core_uid={}\n\
             network_proxy_uid={}\n\
             record_dir={}\n\
             run_root={}\n\
             data_root={}\n\
             image_root={}\n\
             runner_dir={}\n\
             gvisor_dir={}\n\
             launcher={}\n\
             request_timeout_ms={}\n\
             start_recheck_ms={}\n\
             start_check_ms={}\n\
             stop_wait_ms={}\n",
            self.range.first(),
            self.range.len(),
            self.project_id_first,
            self.disk_total_bytes,
            self.disk_total_files,
            self.core_uid,
            self.network_proxy_uid,
            self.record_dir,
            self.run_root,
            self.data_root,
            self.image_root,
            self.runner_dir,
            self.gvisor_dir,
            self.launcher,
            self.request_timeout_ms,
            self.start_recheck_ms,
            self.start_check_ms,
            self.stop_wait_ms,
        )
    }

    /// Reads a configuration. Anything but the one valid form is an error.
    pub fn parse(bytes: &[u8]) -> Result<Self, ConfigError> {
        if bytes.len() > MAX_CONFIG_LEN {
            return Err(ConfigError::TooLong);
        }
        let text = core::str::from_utf8(bytes).map_err(|_| ConfigError::NotText)?;
        let mut lines = text.split('\n');
        let mut field = |key: &str| {
            lines
                .next()
                .and_then(|line| line.strip_prefix(key))
                .and_then(|rest| rest.strip_prefix('='))
                .ok_or(ConfigError::Layout)
        };
        let number = |text: &str| text.parse::<u32>().map_err(|_| ConfigError::Value);
        let path = |text: &str| {
            if text.len() > MAX_PATH_LEN {
                return Err(ConfigError::Path(LayoutError::NotPlain));
            }
            check_path(text).map_err(ConfigError::Path)?;
            Ok(text.to_owned())
        };

        if field("format")? != FORMAT {
            return Err(ConfigError::Layout);
        }
        let first = number(field("host_id_first")?)?;
        let count = number(field("host_id_count")?)?;
        let range = HostIdRange::new(first, count).map_err(ConfigError::Range)?;
        let config = Self {
            range,
            project_id_first: number(field("project_id_first")?)?,
            disk_total_bytes: field("disk_total_bytes")?
                .parse()
                .map_err(|_| ConfigError::Value)?,
            disk_total_files: field("disk_total_files")?
                .parse()
                .map_err(|_| ConfigError::Value)?,
            core_uid: number(field("core_uid")?)?,
            network_proxy_uid: number(field("network_proxy_uid")?)?,
            record_dir: path(field("record_dir")?)?,
            run_root: path(field("run_root")?)?,
            data_root: path(field("data_root")?)?,
            image_root: path(field("image_root")?)?,
            runner_dir: path(field("runner_dir")?)?,
            gvisor_dir: path(field("gvisor_dir")?)?,
            launcher: path(field("launcher")?)?,
            request_timeout_ms: number(field("request_timeout_ms")?)?,
            start_recheck_ms: number(field("start_recheck_ms")?)?,
            start_check_ms: number(field("start_check_ms")?)?,
            stop_wait_ms: number(field("stop_wait_ms")?)?,
        };
        if lines.next() != Some("") || lines.next().is_some() {
            return Err(ConfigError::Layout);
        }
        // A service must not be root, must not be an account a workspace
        // could be given, and the two services must be told apart.
        let services = [config.core_uid, config.network_proxy_uid];
        let in_range = |uid: u32| {
            uid.checked_sub(range.first())
                .is_some_and(|offset| offset < range.len())
        };
        if services.contains(&0)
            || services.into_iter().any(in_range)
            || config.core_uid == config.network_proxy_uid
        {
            return Err(ConfigError::Account);
        }
        if config.encode().as_bytes() != bytes {
            return Err(ConfigError::NotCanonical);
        }
        Ok(config)
    }

    /// Reads the configuration from its fixed place. The file must be a
    /// regular file that belongs to root and that nobody else can write.
    #[cfg(unix)]
    pub fn load() -> Result<Self, ConfigError> {
        Self::load_from(std::path::Path::new(&config_path()))
    }

    #[cfg(unix)]
    pub(crate) fn load_from(path: &std::path::Path) -> Result<Self, ConfigError> {
        use std::io::Read;
        use std::os::unix::fs::MetadataExt;

        let file = std::fs::File::open(path).map_err(|_| ConfigError::File)?;
        let metadata = file.metadata().map_err(|_| ConfigError::File)?;
        if !metadata.is_file() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
            return Err(ConfigError::File);
        }
        let mut bytes = Vec::new();
        file.take(MAX_CONFIG_LEN as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| ConfigError::File)?;
        Self::parse(&bytes)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn sample() -> Config {
        Config {
            range: HostIdRange::new(200_000, 3_000).unwrap(),
            project_id_first: 5_000,
            disk_total_bytes: 1 << 40,
            disk_total_files: 10_000_000,
            core_uid: 990,
            network_proxy_uid: 991,
            record_dir: "/var/lib/x/launch".to_owned(),
            run_root: "/run/x/ws".to_owned(),
            data_root: "/srv/x/ws".to_owned(),
            image_root: "/opt/x/images".to_owned(),
            runner_dir: "/opt/x/runner".to_owned(),
            gvisor_dir: "/opt/x/gvisor".to_owned(),
            launcher: "/opt/x/bin/launch".to_owned(),
            request_timeout_ms: 3_000,
            start_recheck_ms: 2_000,
            start_check_ms: 5_000,
            stop_wait_ms: 10_000,
        }
    }

    #[test]
    fn the_text_form_round_trips() {
        let text = sample().encode();
        assert!(text.starts_with("format=1\nhost_id_first=200000\nhost_id_count=3000\n"));
        assert!(text.ends_with("start_recheck_ms=2000\nstart_check_ms=5000\nstop_wait_ms=10000\n"));
        assert_eq!(Config::parse(text.as_bytes()), Ok(sample()));
    }

    #[test]
    fn other_spellings_and_layouts_are_rejected() {
        let good = sample().encode();
        for (from, to) in [
            ("core_uid=990", "core_uid=+990"),
            ("core_uid=990", "core_uid=0990"),
            ("core_uid=990", "core_uid= 990"),
            ("core_uid=990", "core_uid=990 "),
            ("core_uid=990", "core_uid=-1"),
            ("core_uid=990", "core_uid="),
            ("core_uid=990", "Core_uid=990"),
            ("core_uid=990\n", ""),
            ("core_uid=990\n", "core_uid=990\ncore_uid=990\n"),
            ("core_uid=990\n", "core_uid=990\nunknown=1\n"),
            ("format=1", "format=2"),
            ("\nrun_root=", "\r\nrun_root="),
            ("stop_wait_ms=10000\n", "stop_wait_ms=10000"),
            ("stop_wait_ms=10000\n", "stop_wait_ms=10000\n\n"),
            ("stop_wait_ms=10000", "stop_wait_ms=4294967296"),
        ] {
            let bad = good.replacen(from, to, 1);
            assert_ne!(bad, good, "{from:?} not found");
            assert!(Config::parse(bad.as_bytes()).is_err(), "{to:?} accepted");
        }
        for len in 0..good.len() {
            assert!(
                Config::parse(&good.as_bytes()[..len]).is_err(),
                "length {len}"
            );
        }
    }

    #[test]
    fn paths_must_be_plain_and_absolute() {
        let good = sample().encode();
        for bad_path in [
            "relative", "/a/../b", "/a//b", "/a/", "/a b", "/a,b", "/a=b", "",
        ] {
            for key in [
                "record_dir",
                "run_root",
                "data_root",
                "image_root",
                "runner_dir",
                "gvisor_dir",
                "launcher",
            ] {
                let line = good
                    .lines()
                    .find(|l| l.starts_with(&format!("{key}=")))
                    .unwrap();
                let bad = good.replacen(line, &format!("{key}={bad_path}"), 1);
                assert!(
                    matches!(Config::parse(bad.as_bytes()), Err(ConfigError::Path(_))),
                    "{key}={bad_path:?}"
                );
            }
        }
        let long = format!("/{}", "a".repeat(MAX_PATH_LEN));
        let bad = good.replacen("/run/x/ws", &long, 1);
        assert!(Config::parse(bad.as_bytes()).is_err());
    }

    #[test]
    fn service_accounts_must_be_distinct_ordinary_accounts() {
        let good = sample().encode();
        for (core, proxy) in [
            (0, 991),
            (990, 0),
            (990, 990),
            (200_000, 991),
            (990, 200_001),
            (202_999, 991),
        ] {
            let bad = good
                .replacen("core_uid=990", &format!("core_uid={core}"), 1)
                .replacen(
                    "network_proxy_uid=991",
                    &format!("network_proxy_uid={proxy}"),
                    1,
                );
            assert_eq!(
                Config::parse(bad.as_bytes()),
                Err(ConfigError::Account),
                "{core} {proxy}"
            );
        }
        // Right next to the range is fine.
        let next = good.replacen("core_uid=990", "core_uid=203000", 1);
        assert!(Config::parse(next.as_bytes()).is_ok());
    }

    #[test]
    fn a_bad_host_id_range_is_rejected() {
        let good = sample().encode();
        for (first, count) in [
            (0, 3_000),
            (65_000, 3_000),
            (200_000, 2),
            (4_294_967_000u32, 3_000),
        ] {
            let bad = good
                .replacen("host_id_first=200000", &format!("host_id_first={first}"), 1)
                .replacen("host_id_count=3000", &format!("host_id_count={count}"), 1);
            assert!(
                matches!(Config::parse(bad.as_bytes()), Err(ConfigError::Range(_))),
                "{first} {count}"
            );
        }
    }

    #[test]
    fn the_file_is_in_a_fixed_place() {
        assert_eq!(config_path(), format!("/etc/{PRODUCT_ID}/launch.conf"));
    }

    #[cfg(unix)]
    #[test]
    #[ignore = "needs root on Linux"]
    fn only_roots_closed_file_is_loaded() {
        use std::os::unix::fs::{PermissionsExt, chown};
        let path = std::path::PathBuf::from(format!("/tmp/launch-conf-{}", std::process::id()));
        std::fs::write(&path, sample().encode()).unwrap();
        let set =
            |mode| std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();

        set(0o644);
        assert_eq!(Config::load_from(&path), Ok(sample()));
        set(0o600);
        assert_eq!(Config::load_from(&path), Ok(sample()));
        for open_mode in [0o664, 0o646, 0o666] {
            set(open_mode);
            assert_eq!(
                Config::load_from(&path),
                Err(ConfigError::File),
                "{open_mode:o}"
            );
        }
        set(0o644);
        chown(&path, Some(990), None).unwrap();
        assert_eq!(Config::load_from(&path), Err(ConfigError::File));
        std::fs::remove_file(&path).unwrap();
        assert_eq!(Config::load_from(&path), Err(ConfigError::File));
        std::fs::create_dir(&path).unwrap();
        assert_eq!(Config::load_from(&path), Err(ConfigError::File));
        std::fs::remove_dir(&path).unwrap();
    }
}
