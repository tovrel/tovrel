//! What the launcher remembers about one workspace, and its exact text form.
//!
//! A record is a short text file in a directory only root can enter. It has
//! one valid spelling: [`Record::parse`] writes what it read again and rejects
//! the input unless the bytes are identical. A record that is missing,
//! damaged or half-written is an error; nothing here builds a replacement that
//! merely looks right.

use core::fmt;

use tovrel_launch_wire::{ImageId, StartId, WorkspaceId};

/// Upper bound on the size of a record file, in bytes. The longest record the
/// encoder can produce is under 420 bytes (every number at its widest); the
/// bound only has to be above that. A test checks it.
pub const MAX_RECORD_LEN: usize = 512;

const FORMAT: &str = "1";

/// Whether a workspace can be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkspaceState {
    /// It can be started.
    Usable,
    /// Deletion has begun and hasn't been confirmed.
    Deleting,
    /// Deleted. The record stays, so its IDs are never used again.
    Deleted,
}

/// What is known about the most recent start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartOutcome {
    /// Its directories were prepared; the container wasn't started.
    Prepared,
    /// The container started and passed the checks.
    Started,
    /// The container stopped, and its cgroup was seen empty.
    Stopped,
    /// The start failed.
    Failed,
    /// A stop was requested, but the cgroup hasn't been seen empty. The
    /// workspace must not be started again while this stands.
    StopUnconfirmed,
}

/// The most recent start of a workspace.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LastStart {
    /// Which start.
    pub start: StartId,
    /// Whether the workspace was open at this start, and so has a network
    /// socket directory. A private workspace has none.
    pub open: bool,
    /// When this entry was written, in seconds since the Unix epoch.
    pub unix_seconds: u64,
    /// What is known about it.
    pub outcome: StartOutcome,
}

/// The launcher's record of one workspace.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Record {
    /// The workspace.
    pub workspace: WorkspaceId,
    /// Whether it can be used.
    pub state: WorkspaceState,
    /// Its position in the host ID range. Never reused.
    pub slot: u32,
    /// Its first host ID (container ID 0). The other two follow it.
    pub host_id_first: u32,
    /// Its XFS project quota ID. Never reused.
    pub project_id: u32,
    /// Its installed image.
    pub image: ImageId,
    /// SHA-256 of that image, as recorded when the image was chosen.
    pub image_sha256: [u8; 32],
    /// The limit on the workspace's disk space, in bytes. 0 until one is
    /// set; a workspace without a limit isn't started.
    pub disk_bytes: u64,
    /// The limit on the number of files and directories. 0 until set.
    pub disk_files: u64,
    /// The most recent start, if there was one.
    pub last_start: Option<LastStart>,
}

/// Why a record was not accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordError {
    /// Longer than [`MAX_RECORD_LEN`].
    TooLong,
    /// Not text.
    NotText,
    /// A line is missing, extra, out of order or misspelled.
    Layout,
    /// A value can't be read.
    Value,
    /// Readable, but not written the one valid way.
    NotCanonical,
}

impl fmt::Display for RecordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TooLong => "record is too long",
            Self::NotText => "record is not text",
            Self::Layout => "record has an unexpected line",
            Self::Value => "record has an unreadable value",
            Self::NotCanonical => "record is not in its one valid form",
        })
    }
}

impl core::error::Error for RecordError {}

struct Hex<'a>(&'a [u8]);

impl fmt::Display for Hex<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

fn parse_hex<const N: usize>(text: &str) -> Option<[u8; N]> {
    let (pairs, []) = text.as_bytes().as_chunks::<2>() else {
        return None;
    };
    if pairs.len() != N {
        return None;
    }
    let mut out = [0u8; N];
    for (slot, [high, low]) in out.iter_mut().zip(pairs) {
        *slot = (nibble(*high)? << 4) | nibble(*low)?;
    }
    Some(out)
}

fn nibble(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        _ => None,
    }
}

impl WorkspaceState {
    fn as_str(self) -> &'static str {
        match self {
            Self::Usable => "usable",
            Self::Deleting => "deleting",
            Self::Deleted => "deleted",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        [Self::Usable, Self::Deleting, Self::Deleted]
            .into_iter()
            .find(|state| state.as_str() == text)
    }
}

impl StartOutcome {
    fn as_str(self) -> &'static str {
        match self {
            Self::Prepared => "prepared",
            Self::Started => "started",
            Self::Stopped => "stopped",
            Self::Failed => "failed",
            Self::StopUnconfirmed => "stop-unconfirmed",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        [
            Self::Prepared,
            Self::Started,
            Self::Stopped,
            Self::Failed,
            Self::StopUnconfirmed,
        ]
        .into_iter()
        .find(|outcome| outcome.as_str() == text)
    }
}

impl Record {
    /// The one valid text form of this record.
    pub fn encode(&self) -> String {
        let last_start = match self.last_start {
            None => "none".to_owned(),
            Some(last) => format!(
                "{},{},{},{}",
                last.start,
                if last.open { "open" } else { "private" },
                last.unix_seconds,
                last.outcome.as_str()
            ),
        };
        format!(
            "format={FORMAT}\n\
             workspace={}\n\
             state={}\n\
             slot={}\n\
             host_id_first={}\n\
             project_id={}\n\
             image={}\n\
             image_sha256={}\n\
             disk_bytes={}\n\
             disk_files={}\n\
             last_start={last_start}\n",
            self.workspace,
            self.state.as_str(),
            self.slot,
            self.host_id_first,
            self.project_id,
            self.image,
            Hex(&self.image_sha256),
            self.disk_bytes,
            self.disk_files,
        )
    }

    /// Reads a record. Anything but the one valid form of a record is an
    /// error.
    pub fn parse(bytes: &[u8]) -> Result<Self, RecordError> {
        if bytes.len() > MAX_RECORD_LEN {
            return Err(RecordError::TooLong);
        }
        let text = core::str::from_utf8(bytes).map_err(|_| RecordError::NotText)?;
        let mut lines = text.split('\n');
        let mut field = |key: &str| next_field(&mut lines, key);

        if field("format")? != FORMAT {
            return Err(RecordError::Layout);
        }
        let workspace = WorkspaceId::from_hex(field("workspace")?).ok_or(RecordError::Value)?;
        let state = WorkspaceState::parse(field("state")?).ok_or(RecordError::Value)?;
        let slot = number(field("slot")?)?;
        let host_id_first = number(field("host_id_first")?)?;
        let project_id = number(field("project_id")?)?;
        let image = ImageId::from_hex(field("image")?).ok_or(RecordError::Value)?;
        let image_sha256 = parse_hex(field("image_sha256")?).ok_or(RecordError::Value)?;
        let disk_bytes = number(field("disk_bytes")?)?;
        let disk_files = number(field("disk_files")?)?;
        let last_start = match field("last_start")? {
            "none" => None,
            value => {
                let mut parts = value.split(',');
                let mut part = || parts.next().ok_or(RecordError::Value);
                let last = LastStart {
                    start: StartId::from_hex(part()?).ok_or(RecordError::Value)?,
                    open: match part()? {
                        "open" => true,
                        "private" => false,
                        _ => return Err(RecordError::Value),
                    },
                    unix_seconds: number(part()?)?,
                    outcome: StartOutcome::parse(part()?).ok_or(RecordError::Value)?,
                };
                if parts.next().is_some() {
                    return Err(RecordError::Value);
                }
                Some(last)
            }
        };
        // The text ends with a line break, so one empty piece remains.
        if lines.next() != Some("") || lines.next().is_some() {
            return Err(RecordError::Layout);
        }

        let record = Self {
            workspace,
            state,
            slot,
            host_id_first,
            project_id,
            image,
            image_sha256,
            disk_bytes,
            disk_files,
            last_start,
        };
        // Catches every other spelling: "+7", "007", spaces, upper case.
        if record.encode().as_bytes() != bytes {
            return Err(RecordError::NotCanonical);
        }
        Ok(record)
    }
}

/// The value of the next line, which must be `key=value`.
fn next_field<'a>(
    lines: &mut core::str::Split<'a, char>,
    key: &str,
) -> Result<&'a str, RecordError> {
    lines
        .next()
        .and_then(|line| line.strip_prefix(key))
        .and_then(|rest| rest.strip_prefix('='))
        .ok_or(RecordError::Layout)
}

fn number<T: core::str::FromStr>(text: &str) -> Result<T, RecordError> {
    text.parse().map_err(|_| RecordError::Value)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn sample() -> Record {
        Record {
            workspace: WorkspaceId::from_bytes([0x11; 16]),
            state: WorkspaceState::Usable,
            slot: 7,
            host_id_first: 200_021,
            project_id: 5_007,
            image: ImageId::from_bytes([0x22; 16]),
            image_sha256: [0x33; 32],
            disk_bytes: 8_388_608,
            disk_files: 1_000,
            last_start: Some(LastStart {
                start: StartId::from_bytes([0x44; 16]),
                open: true,
                unix_seconds: 1_796_256_000,
                outcome: StartOutcome::Stopped,
            }),
        }
    }

    #[test]
    fn the_text_form_is_fixed() {
        assert_eq!(
            sample().encode(),
            format!(
                "format=1\nworkspace={}\nstate=usable\nslot=7\nhost_id_first=200021\n\
                 project_id=5007\nimage={}\nimage_sha256={}\ndisk_bytes=8388608\ndisk_files=1000\nlast_start={},open,1796256000,stopped\n",
                "11".repeat(16),
                "22".repeat(16),
                "33".repeat(32),
                "44".repeat(16),
            )
        );
    }

    #[test]
    fn every_state_and_outcome_round_trips() {
        let states = [
            WorkspaceState::Usable,
            WorkspaceState::Deleting,
            WorkspaceState::Deleted,
        ];
        let outcomes = [
            None,
            Some(StartOutcome::Prepared),
            Some(StartOutcome::Started),
            Some(StartOutcome::Stopped),
            Some(StartOutcome::Failed),
            Some(StartOutcome::StopUnconfirmed),
        ];
        for state in states {
            for outcome in outcomes {
                let record = Record {
                    state,
                    last_start: outcome.map(|outcome| LastStart {
                        outcome,
                        ..sample().last_start.unwrap()
                    }),
                    ..sample()
                };
                assert_eq!(Record::parse(record.encode().as_bytes()), Ok(record));
            }
        }
    }

    #[test]
    fn the_longest_record_fits_the_bound() {
        let record = Record {
            state: WorkspaceState::Deleting,
            slot: u32::MAX,
            host_id_first: u32::MAX,
            project_id: u32::MAX,
            disk_bytes: u64::MAX,
            disk_files: u64::MAX,
            last_start: Some(LastStart {
                start: StartId::from_bytes([0xff; 16]),
                open: false,
                unix_seconds: u64::MAX,
                outcome: StartOutcome::StopUnconfirmed,
            }),
            ..sample()
        };
        let text = record.encode();
        assert!(text.len() < 420, "{}", text.len());
        assert!(text.len() <= MAX_RECORD_LEN);
        assert_eq!(Record::parse(text.as_bytes()), Ok(record));
    }

    #[test]
    fn other_spellings_are_rejected() {
        let good = sample().encode();
        for (from, to) in [
            ("slot=7", "slot=+7"),
            ("slot=7", "slot=07"),
            ("slot=7", "slot= 7"),
            ("slot=7", "slot=7 "),
            ("slot=7", "slot=-7"),
            ("slot=7", "slot=4294967296"),
            ("slot=7", "slot="),
            ("slot=7", "slot=seven"),
            ("state=usable", "state=Usable"),
            ("state=usable", "state=running"),
            ("format=1", "format=2"),
            ("format=1", "format=01"),
            ("stopped", "stop_unconfirmed"),
            (",stopped", ",stopped,"),
            (",stopped", ",stopped,extra"),
            ("1796256000,", ""),
            (",open,", ",Open,"),
            (",open,", ",net,"),
            (",open,", ","),
            (",open,", ",open,open,"),
            ("\nstate=", "\r\nstate="),
            ("workspace=11", "workspace=1G"),
            ("workspace=11", "Workspace=11"),
            ("image_sha256=33", "image_sha256=3"),
            ("disk_bytes=8388608", "disk_bytes=8388608.0"),
            ("disk_bytes=8388608", "disk_bytes=8M"),
            ("disk_files=1000", "disk_files=-1"),
            ("disk_files=1000", "disk_files=18446744073709551616"),
        ] {
            let bad = good.replacen(from, to, 1);
            assert_ne!(bad, good, "{from:?} not found");
            assert!(Record::parse(bad.as_bytes()).is_err(), "{to:?} accepted");
        }
    }

    #[test]
    fn missing_extra_and_reordered_lines_are_rejected() {
        let good = sample().encode();
        let lines: Vec<&str> = good.lines().collect();
        // Each line removed.
        for skip in 0..lines.len() {
            let mut text = String::new();
            for (index, line) in lines.iter().enumerate() {
                if index != skip {
                    text.push_str(line);
                    text.push('\n');
                }
            }
            assert!(
                Record::parse(text.as_bytes()).is_err(),
                "without line {skip}"
            );
        }
        // Each pair of neighbours swapped.
        for first in 0..lines.len() - 1 {
            let mut swapped = lines.clone();
            swapped.swap(first, first + 1);
            let text = swapped.join("\n") + "\n";
            assert!(Record::parse(text.as_bytes()).is_err(), "swapped {first}");
        }
        // Anything before, after or in place of the final line break.
        assert!(Record::parse(format!("{good}\n").as_bytes()).is_err());
        assert!(Record::parse(format!("{good}state=deleted\n").as_bytes()).is_err());
        assert!(Record::parse(format!("\n{good}").as_bytes()).is_err());
        assert!(Record::parse(good.trim_end().as_bytes()).is_err());
        assert!(Record::parse(b"").is_err());
    }

    /// A record cut short at any point, as after a crash that ignored the
    /// write order, is never read as a record.
    #[test]
    fn every_truncation_is_rejected() {
        let good = sample().encode();
        for len in 0..good.len() {
            assert!(
                Record::parse(&good.as_bytes()[..len]).is_err(),
                "length {len}"
            );
        }
    }

    #[test]
    fn single_byte_changes_never_alias() {
        let record = sample();
        let good = record.encode().into_bytes();
        for index in 0..good.len() {
            for flip in [0x01u8, 0x20, 0x80] {
                let mut bytes = good.clone();
                bytes[index] ^= flip;
                if let Ok(other) = Record::parse(&bytes) {
                    assert_ne!(other, record);
                    assert_eq!(other.encode().into_bytes(), bytes);
                }
            }
        }
    }

    #[test]
    fn oversized_and_binary_input_is_rejected() {
        assert_eq!(
            Record::parse(&vec![b'a'; MAX_RECORD_LEN + 1]),
            Err(RecordError::TooLong)
        );
        assert_eq!(Record::parse(&[0xff, 0xfe]), Err(RecordError::NotText));
        assert!(Record::parse(&[0; 64]).is_err());
    }
}
