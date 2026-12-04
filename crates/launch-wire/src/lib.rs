//! The fixed requests the workspace launcher accepts, and nothing else.
//!
//! The launcher runs as root, so its input format is deliberately rigid:
//!
//! - every request is exactly [`REQUEST_LEN`] bytes, and every reply exactly
//!   [`RESPONSE_LEN`] bytes;
//! - a request can name a workspace, a start, an installed image, a task kind
//!   and a disk limit. It has no room for a command, path, mount, account,
//!   permission, environment variable or sandbox option;
//! - each request has one valid encoding. [`decode`] encodes what it parsed
//!   again and rejects the input unless the bytes are identical, so a field a
//!   request doesn't use can't carry anything.
//!
//! The caller (the core) is treated as possibly compromised. Nothing here is a
//! permission decision: the launcher still checks who is connected and what
//! its own records say.

use core::fmt;

/// Length in bytes of every request.
pub const REQUEST_LEN: usize = 56;

/// Length in bytes of every reply.
pub const RESPONSE_LEN: usize = 8;

const REQUEST_MAGIC: [u8; 4] = *b"LRQ1";
const RESPONSE_MAGIC: [u8; 4] = *b"LRS1";

const OP_CREATE: u8 = 1;
const OP_PREPARE: u8 = 2;
const OP_START: u8 = 3;
const OP_STOP: u8 = 4;
const OP_QUERY: u8 = 5;
const OP_LIST: u8 = 6;
const OP_SET_IMAGE: u8 = 7;
const OP_SET_DISK_LIMIT: u8 = 8;
const OP_DELETE: u8 = 9;

const KIND_NONE: u8 = 0;
const KIND_USER: u8 = 1;
const KIND_BACKGROUND: u8 = 2;

macro_rules! id_type {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $name([u8; 16]);

        impl $name {
            /// Wraps 16 bytes.
            pub const fn from_bytes(bytes: [u8; 16]) -> Self {
                Self(bytes)
            }

            /// The 16 bytes.
            pub const fn as_bytes(&self) -> &[u8; 16] {
                &self.0
            }

            /// Parses exactly 32 lowercase hexadecimal digits.
            pub fn from_hex(text: &str) -> Option<Self> {
                parse_hex(text).map(Self)
            }
        }

        /// 32 lowercase hexadecimal digits, with no `-`, so the value can be
        /// part of a systemd unit name without adding a slice level.
        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                for byte in self.0 {
                    write!(f, "{byte:02x}")?;
                }
                Ok(())
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, concat!(stringify!($name), "({})"), self)
            }
        }
    };
}

id_type!(
    /// Identifies a workspace: a 128-bit random number.
    WorkspaceId
);
id_type!(
    /// Identifies one start of a workspace: a 128-bit random number, new for
    /// every start.
    StartId
);
id_type!(
    /// Identifies an installed image. Never a path or an address.
    ImageId
);

fn parse_hex(text: &str) -> Option<[u8; 16]> {
    let digits = text.as_bytes();
    if digits.len() != 32 {
        return None;
    }
    let (pairs, []) = digits.as_chunks::<2>() else {
        return None;
    };
    let mut out = [0u8; 16];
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

/// Who a task runs for. It selects one of two fixed resource templates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TaskKind {
    /// A task the user is working on.
    User,
    /// A background task.
    Background,
}

/// A request to the launcher.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Request {
    /// Create a workspace from an installed image.
    Create {
        /// The new workspace.
        workspace: WorkspaceId,
        /// The installed image it uses.
        image: ImageId,
    },
    /// Prepare the socket directories for one start.
    Prepare {
        /// The workspace.
        workspace: WorkspaceId,
        /// The new start.
        start: StartId,
        /// Whether to prepare a directory for the network socket.
        net_socket_dir: bool,
        /// Who the task runs for.
        kind: TaskKind,
    },
    /// Start a prepared workspace.
    Start {
        /// The workspace.
        workspace: WorkspaceId,
        /// The prepared start.
        start: StartId,
    },
    /// Stop one start of a workspace.
    Stop {
        /// The workspace.
        workspace: WorkspaceId,
        /// The start to stop.
        start: StartId,
    },
    /// Ask about one start of a workspace.
    Query {
        /// The workspace.
        workspace: WorkspaceId,
        /// The start.
        start: StartId,
    },
    /// List running containers and what each workspace uses.
    List,
    /// Give a stopped workspace another installed image.
    SetImage {
        /// The workspace.
        workspace: WorkspaceId,
        /// The installed image.
        image: ImageId,
    },
    /// Change a workspace's disk limits.
    SetDiskLimit {
        /// The workspace.
        workspace: WorkspaceId,
        /// New limit on disk space, in bytes.
        bytes: u64,
        /// New limit on the number of files.
        files: u64,
    },
    /// Delete a stopped workspace.
    Delete {
        /// The workspace.
        workspace: WorkspaceId,
    },
}

/// Why a request was not decoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeError {
    /// Not exactly the fixed length.
    Length,
    /// Doesn't start with the expected marker.
    Magic,
    /// Not one of the fixed operations.
    UnknownOperation,
    /// A yes/no field holds something other than 0 or 1.
    Flag,
    /// The task kind isn't one of the fixed values.
    Kind,
    /// Parsed, but encoding the result gives different bytes: a field this
    /// operation doesn't use isn't zero.
    NotCanonical,
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Length => "wrong length",
            Self::Magic => "wrong marker",
            Self::UnknownOperation => "unknown operation",
            Self::Flag => "invalid flag",
            Self::Kind => "invalid task kind",
            Self::NotCanonical => "unused field is not zero",
        })
    }
}

impl core::error::Error for DecodeError {}

/// The fields of a frame, in the order they are written.
struct Fields {
    op: u8,
    flag: u8,
    kind: u8,
    first: [u8; 16],
    second: [u8; 16],
    a: u64,
    b: u64,
}

impl Fields {
    fn new(op: u8) -> Self {
        Self {
            op,
            flag: 0,
            kind: KIND_NONE,
            first: [0; 16],
            second: [0; 16],
            a: 0,
            b: 0,
        }
    }

    fn to_bytes(&self) -> [u8; REQUEST_LEN] {
        let a = self.a.to_be_bytes();
        let b = self.b.to_be_bytes();
        // 4 + 1 + 1 + 1 + 1 (reserved) + 16 + 16 + 8 + 8 = REQUEST_LEN.
        let parts: [&[u8]; 9] = [
            &REQUEST_MAGIC,
            &[self.op],
            &[self.flag],
            &[self.kind],
            &[0],
            &self.first,
            &self.second,
            &a,
            &b,
        ];
        fill(parts.iter().flat_map(|part| part.iter().copied()))
    }
}

/// Fills a fixed-size array from an iterator; missing bytes stay zero.
fn fill<const N: usize>(bytes: impl Iterator<Item = u8>) -> [u8; N] {
    let mut out = [0u8; N];
    for (slot, byte) in out.iter_mut().zip(bytes) {
        *slot = byte;
    }
    out
}

struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn take<const N: usize>(&mut self) -> Result<[u8; N], DecodeError> {
        let (head, rest) = self.0.split_first_chunk::<N>().ok_or(DecodeError::Length)?;
        self.0 = rest;
        Ok(*head)
    }
}

impl Request {
    /// The one valid encoding of this request.
    pub fn encode(&self) -> [u8; REQUEST_LEN] {
        let fields = match *self {
            Self::Create { workspace, image } => Fields {
                first: workspace.0,
                second: image.0,
                ..Fields::new(OP_CREATE)
            },
            Self::Prepare {
                workspace,
                start,
                net_socket_dir,
                kind,
            } => Fields {
                flag: u8::from(net_socket_dir),
                kind: match kind {
                    TaskKind::User => KIND_USER,
                    TaskKind::Background => KIND_BACKGROUND,
                },
                first: workspace.0,
                second: start.0,
                ..Fields::new(OP_PREPARE)
            },
            Self::Start { workspace, start } => Fields {
                first: workspace.0,
                second: start.0,
                ..Fields::new(OP_START)
            },
            Self::Stop { workspace, start } => Fields {
                first: workspace.0,
                second: start.0,
                ..Fields::new(OP_STOP)
            },
            Self::Query { workspace, start } => Fields {
                first: workspace.0,
                second: start.0,
                ..Fields::new(OP_QUERY)
            },
            Self::List => Fields::new(OP_LIST),
            Self::SetImage { workspace, image } => Fields {
                first: workspace.0,
                second: image.0,
                ..Fields::new(OP_SET_IMAGE)
            },
            Self::SetDiskLimit {
                workspace,
                bytes,
                files,
            } => Fields {
                first: workspace.0,
                a: bytes,
                b: files,
                ..Fields::new(OP_SET_DISK_LIMIT)
            },
            Self::Delete { workspace } => Fields {
                first: workspace.0,
                ..Fields::new(OP_DELETE)
            },
        };
        fields.to_bytes()
    }
}

/// Decodes a request. Any input that isn't the one valid encoding of a
/// request is rejected.
pub fn decode(bytes: &[u8]) -> Result<Request, DecodeError> {
    if bytes.len() != REQUEST_LEN {
        return Err(DecodeError::Length);
    }
    let mut reader = Reader(bytes);
    if reader.take::<4>()? != REQUEST_MAGIC {
        return Err(DecodeError::Magic);
    }
    let [op] = reader.take()?;
    let [flag] = reader.take()?;
    let [kind] = reader.take()?;
    let [_reserved] = reader.take::<1>()?;
    let first = reader.take::<16>()?;
    let second = reader.take::<16>()?;
    let a = u64::from_be_bytes(reader.take()?);
    let b = u64::from_be_bytes(reader.take()?);

    let workspace = WorkspaceId(first);
    let request = match op {
        OP_CREATE => Request::Create {
            workspace,
            image: ImageId(second),
        },
        OP_PREPARE => Request::Prepare {
            workspace,
            start: StartId(second),
            net_socket_dir: match flag {
                0 => false,
                1 => true,
                _ => return Err(DecodeError::Flag),
            },
            kind: match kind {
                KIND_USER => TaskKind::User,
                KIND_BACKGROUND => TaskKind::Background,
                _ => return Err(DecodeError::Kind),
            },
        },
        OP_START => Request::Start {
            workspace,
            start: StartId(second),
        },
        OP_STOP => Request::Stop {
            workspace,
            start: StartId(second),
        },
        OP_QUERY => Request::Query {
            workspace,
            start: StartId(second),
        },
        OP_LIST => Request::List,
        OP_SET_IMAGE => Request::SetImage {
            workspace,
            image: ImageId(second),
        },
        OP_SET_DISK_LIMIT => Request::SetDiskLimit {
            workspace,
            bytes: a,
            files: b,
        },
        OP_DELETE => Request::Delete { workspace },
        _ => return Err(DecodeError::UnknownOperation),
    };

    // Everything the operation doesn't use must be zero. Comparing the whole
    // frame catches that without a per-operation list that could go stale.
    if request.encode().as_slice() != bytes {
        return Err(DecodeError::NotCanonical);
    }
    Ok(request)
}

/// What the launcher knows about one start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartState {
    /// Its directories were prepared; it was not started.
    Prepared,
    /// It started and passed the launcher's checks.
    Started,
    /// It was stopped, and the kernel showed no process left.
    Stopped,
    /// It failed to start.
    Failed,
    /// A stop was sent and could not be confirmed.
    StopUnconfirmed,
}

/// The launcher's reply.
///
/// Every reply is one fixed frame. A [`Response::List`] frame is followed by
/// as many 16-byte workspace identifiers as it announces.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Response {
    /// The request was carried out.
    Done,
    /// The request could not be decoded.
    Malformed,
    /// The launcher doesn't carry out this operation.
    Unsupported,
    /// The caller is not the account that may ask.
    Forbidden,
    /// The request doesn't fit the state of the workspace, or a check
    /// refused it. Nothing was left running because of it.
    Refused,
    /// The operation was tried and failed. Nothing may be assumed about how
    /// far it got; ask again with a stop if a start is in doubt.
    Failed,
    /// A stop was sent, but the kernel still showed processes when the wait
    /// ended. The workspace must be treated as possibly running.
    Unconfirmed,
    /// The answer to a query about one start.
    Status {
        /// What the launcher recorded.
        state: StartState,
        /// Whether the kernel shows a process in the start's cgroup right
        /// now. This, not `state`, says whether something is running.
        running: bool,
    },
    /// The answer to a list request: how many workspaces have a process
    /// right now. Their identifiers follow the frame.
    List {
        /// The number of identifiers that follow.
        count: u16,
    },
}

const CODE_DONE: u8 = 0;
const CODE_MALFORMED: u8 = 1;
const CODE_UNSUPPORTED: u8 = 2;
const CODE_FORBIDDEN: u8 = 3;
const CODE_REFUSED: u8 = 4;
const CODE_FAILED: u8 = 5;
const CODE_UNCONFIRMED: u8 = 6;
const CODE_STATUS: u8 = 7;
const CODE_LIST: u8 = 8;

const STATES: [(u8, StartState); 5] = [
    (1, StartState::Prepared),
    (2, StartState::Started),
    (3, StartState::Stopped),
    (4, StartState::Failed),
    (5, StartState::StopUnconfirmed),
];

impl Response {
    /// The one valid encoding of this reply.
    pub fn encode(&self) -> [u8; RESPONSE_LEN] {
        let (code, a, b) = match *self {
            Self::Done => (CODE_DONE, 0, 0),
            Self::Malformed => (CODE_MALFORMED, 0, 0),
            Self::Unsupported => (CODE_UNSUPPORTED, 0, 0),
            Self::Forbidden => (CODE_FORBIDDEN, 0, 0),
            Self::Refused => (CODE_REFUSED, 0, 0),
            Self::Failed => (CODE_FAILED, 0, 0),
            Self::Unconfirmed => (CODE_UNCONFIRMED, 0, 0),
            Self::Status { state, running } => {
                let byte = STATES
                    .iter()
                    .find(|(_, known)| *known == state)
                    .map_or(0, |(byte, _)| *byte);
                (CODE_STATUS, byte, u8::from(running))
            }
            Self::List { count } => {
                let [high, low] = count.to_be_bytes();
                (CODE_LIST, high, low)
            }
        };
        fill(RESPONSE_MAGIC.into_iter().chain([code, a, b]))
    }

    /// Decodes a reply. Anything unexpected is `None`, and the caller must
    /// treat that as a failure, never as success.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let frame = <[u8; RESPONSE_LEN]>::try_from(bytes).ok()?;
        let [b'L', b'R', b'S', b'1', code, a, b, 0] = frame else {
            return None;
        };
        let response = match (code, a, b) {
            (CODE_DONE, 0, 0) => Self::Done,
            (CODE_MALFORMED, 0, 0) => Self::Malformed,
            (CODE_UNSUPPORTED, 0, 0) => Self::Unsupported,
            (CODE_FORBIDDEN, 0, 0) => Self::Forbidden,
            (CODE_REFUSED, 0, 0) => Self::Refused,
            (CODE_FAILED, 0, 0) => Self::Failed,
            (CODE_UNCONFIRMED, 0, 0) => Self::Unconfirmed,
            (CODE_STATUS, state, running @ (0 | 1)) => Self::Status {
                state: STATES
                    .iter()
                    .find(|(byte, _)| *byte == state)
                    .map(|(_, state)| *state)?,
                running: running == 1,
            },
            (CODE_LIST, high, low) => Self::List {
                count: u16::from_be_bytes([high, low]),
            },
            _ => return None,
        };
        Some(response)
    }
}

/// Sends one request to the launcher's socket and reads its reply.
///
/// One connection carries one request. `timeout` bounds each read and write;
/// a start waits for the container to come up and be checked, so give it
/// more than the launcher's own wait. A reply that can't be read is an
/// error, never a success.
#[cfg(unix)]
pub fn send(
    socket: &std::path::Path,
    request: &Request,
    timeout: core::time::Duration,
) -> std::io::Result<Response> {
    use std::io::{Read, Write};

    let mut stream = std::os::unix::net::UnixStream::connect(socket)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    stream.write_all(&request.encode())?;
    let mut reply = [0u8; RESPONSE_LEN];
    stream.read_exact(&mut reply)?;
    Response::decode(&reply)
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "unreadable reply"))
}

/// Asks the launcher which workspaces have a process right now.
///
/// Any reply other than a list is returned as the error value, so that a
/// refusal can't be mistaken for "nothing is running".
#[cfg(unix)]
pub fn list(
    socket: &std::path::Path,
    timeout: core::time::Duration,
) -> std::io::Result<Result<Vec<WorkspaceId>, Response>> {
    use std::io::{Read, Write};

    let mut stream = std::os::unix::net::UnixStream::connect(socket)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    stream.write_all(&Request::List.encode())?;
    let mut reply = [0u8; RESPONSE_LEN];
    stream.read_exact(&mut reply)?;
    let unreadable = || std::io::Error::new(std::io::ErrorKind::InvalidData, "unreadable reply");
    let count = match Response::decode(&reply).ok_or_else(unreadable)? {
        Response::List { count } => count,
        other @ (Response::Done
        | Response::Malformed
        | Response::Unsupported
        | Response::Forbidden
        | Response::Refused
        | Response::Failed
        | Response::Unconfirmed
        | Response::Status { .. }) => return Ok(Err(other)),
    };
    let mut workspaces = Vec::with_capacity(usize::from(count));
    for _ in 0..count {
        let mut id = [0u8; 16];
        stream.read_exact(&mut id)?;
        workspaces.push(WorkspaceId::from_bytes(id));
    }
    // Nothing may follow the announced identifiers.
    let mut extra = [0u8; 1];
    match stream.read(&mut extra)? {
        0 => Ok(Ok(workspaces)),
        _ => Err(unreadable()),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
mod tests {
    use super::*;

    fn ws(seed: u8) -> WorkspaceId {
        WorkspaceId::from_bytes(core::array::from_fn(|i| seed.wrapping_add(i as u8)))
    }

    fn start(seed: u8) -> StartId {
        StartId::from_bytes(core::array::from_fn(|i| {
            seed.wrapping_mul(3).wrapping_add(i as u8)
        }))
    }

    fn image(seed: u8) -> ImageId {
        ImageId::from_bytes(core::array::from_fn(|i| seed ^ (i as u8)))
    }

    fn samples() -> Vec<Request> {
        vec![
            Request::Create {
                workspace: ws(1),
                image: image(2),
            },
            Request::Prepare {
                workspace: ws(3),
                start: start(4),
                net_socket_dir: true,
                kind: TaskKind::User,
            },
            Request::Prepare {
                workspace: ws(5),
                start: start(6),
                net_socket_dir: false,
                kind: TaskKind::Background,
            },
            Request::Start {
                workspace: ws(7),
                start: start(8),
            },
            Request::Stop {
                workspace: ws(9),
                start: start(10),
            },
            Request::Query {
                workspace: ws(11),
                start: start(12),
            },
            Request::List,
            Request::SetImage {
                workspace: ws(13),
                image: image(14),
            },
            Request::SetDiskLimit {
                workspace: ws(15),
                bytes: u64::MAX,
                files: 1,
            },
            Request::SetDiskLimit {
                workspace: ws(16),
                bytes: 0,
                files: 0,
            },
            Request::Delete { workspace: ws(17) },
            // All-zero and all-one identifiers are still just identifiers.
            Request::Start {
                workspace: WorkspaceId::from_bytes([0; 16]),
                start: StartId::from_bytes([0xff; 16]),
            },
        ]
    }

    /// A small deterministic generator, so the tests need no dependency.
    struct XorShift(u64);

    impl XorShift {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        fn fill(&mut self, out: &mut [u8]) {
            for chunk in out.chunks_mut(8) {
                let word = self.next().to_le_bytes();
                chunk.copy_from_slice(&word[..chunk.len()]);
            }
        }
    }

    #[test]
    fn layout_adds_up() {
        let frame = Request::List.encode();
        assert_eq!(&frame[..4], b"LRQ1");
        assert_eq!(frame[4], OP_LIST);
        assert!(frame[5..].iter().all(|&b| b == 0));

        let frame = Request::SetDiskLimit {
            workspace: ws(1),
            bytes: 2,
            files: 3,
        }
        .encode();
        // The last field must land at the very end of the frame.
        assert_eq!(&frame[40..48], &2u64.to_be_bytes());
        assert_eq!(&frame[48..56], &3u64.to_be_bytes());
    }

    #[test]
    fn every_request_round_trips() {
        for request in samples() {
            assert_eq!(decode(&request.encode()), Ok(request));
        }
    }

    #[test]
    fn different_requests_encode_differently() {
        let frames: Vec<_> = samples().iter().map(Request::encode).collect();
        for (i, a) in frames.iter().enumerate() {
            for b in &frames[i + 1..] {
                assert_ne!(a, b);
            }
        }
    }

    #[test]
    fn wrong_lengths_are_rejected() {
        let frame = Request::Delete { workspace: ws(1) }.encode();
        for len in 0..REQUEST_LEN {
            assert_eq!(decode(&frame[..len]), Err(DecodeError::Length));
        }
        let mut long = frame.to_vec();
        long.push(0);
        assert_eq!(decode(&long), Err(DecodeError::Length));
        assert_eq!(decode(&vec![0; 1 << 20]), Err(DecodeError::Length));
    }

    #[test]
    fn wrong_marker_and_operation_are_rejected() {
        let mut frame = Request::List.encode();
        frame[0] ^= 1;
        assert_eq!(decode(&frame), Err(DecodeError::Magic));

        for op in 0..=u8::MAX {
            let mut frame = Request::List.encode();
            frame[4] = op;
            let known = (OP_CREATE..=OP_DELETE).contains(&op);
            match decode(&frame) {
                Err(DecodeError::UnknownOperation) => assert!(!known),
                // A known operation with all-zero fields: either valid, or
                // rejected for a field (Prepare needs a task kind).
                Ok(_) | Err(DecodeError::Kind) => assert!(known),
                other => panic!("op {op}: {other:?}"),
            }
        }
    }

    #[test]
    fn flag_and_kind_take_only_fixed_values() {
        let base = Request::Prepare {
            workspace: ws(1),
            start: start(2),
            net_socket_dir: false,
            kind: TaskKind::User,
        }
        .encode();
        for value in 2..=u8::MAX {
            let mut frame = base;
            frame[5] = value;
            assert_eq!(decode(&frame), Err(DecodeError::Flag));
        }
        for value in (0..=u8::MAX).filter(|v| ![KIND_USER, KIND_BACKGROUND].contains(v)) {
            let mut frame = base;
            frame[6] = value;
            assert_eq!(decode(&frame), Err(DecodeError::Kind));
        }
    }

    #[test]
    fn unused_fields_can_carry_nothing() {
        // A Delete names only a workspace. Any other byte set must fail.
        let base = Request::Delete { workspace: ws(1) }.encode();
        for index in (5..8).chain(24..REQUEST_LEN) {
            let mut frame = base;
            frame[index] = 1;
            assert_eq!(
                decode(&frame),
                Err(DecodeError::NotCanonical),
                "byte {index}"
            );
        }
        // The reserved byte is unused by every operation.
        for request in samples() {
            let mut frame = request.encode();
            frame[7] = 0x80;
            assert_eq!(decode(&frame), Err(DecodeError::NotCanonical));
        }
    }

    /// Flipping any one bit of a valid frame gives either a rejection or a
    /// different request whose encoding is exactly the flipped frame. There is
    /// no second spelling of the same request.
    #[test]
    fn single_bit_flips_never_alias() {
        for request in samples() {
            let base = request.encode();
            for bit in 0..REQUEST_LEN * 8 {
                let mut frame = base;
                frame[bit / 8] ^= 1 << (bit % 8);
                if let Ok(other) = decode(&frame) {
                    assert_ne!(other, request);
                    assert_eq!(other.encode(), frame);
                }
            }
        }
    }

    #[test]
    fn random_input_never_panics_and_never_aliases() {
        let mut rng = XorShift(0x9e37_79b9_7f4a_7c15);
        let mut accepted = 0u32;
        for round in 0..200_000u32 {
            let mut frame = [0u8; REQUEST_LEN];
            rng.fill(&mut frame);
            // Half the rounds get a valid header, so the fields are exercised.
            if round % 2 == 0 {
                frame[..4].copy_from_slice(&REQUEST_MAGIC);
                frame[4] = (rng.next() % 12) as u8;
                frame[5] = (rng.next() % 3) as u8;
                frame[6] = (rng.next() % 4) as u8;
                frame[7] = 0;
                // Most operations leave some fields unused; zero a random
                // choice of them so that valid frames turn up as well.
                let zero = rng.next();
                if zero & 1 != 0 {
                    frame[24..40].fill(0);
                }
                if zero & 2 != 0 {
                    frame[40..].fill(0);
                }
            }
            if let Ok(request) = decode(&frame) {
                assert_eq!(request.encode(), frame);
                accepted += 1;
            }
            // Random lengths, too.
            let len = (rng.next() % 96) as usize;
            let mut bytes = vec![0u8; len];
            rng.fill(&mut bytes);
            if len != REQUEST_LEN {
                assert_eq!(decode(&bytes), Err(DecodeError::Length));
            }
        }
        // Some rounds must be accepted and most rejected; otherwise this test
        // isn't reaching the field checks.
        assert!(accepted > 1_000, "only {accepted} accepted");
        assert!(accepted < 100_000, "{accepted} accepted");
    }

    #[test]
    fn identifiers_print_as_32_lowercase_hex_digits() {
        let id = WorkspaceId::from_bytes([
            0x00, 0x01, 0x0a, 0x10, 0x7f, 0x80, 0xab, 0xcd, 0xef, 0xff, 0x12, 0x34, 0x56, 0x78,
            0x9a, 0xbc,
        ]);
        let text = id.to_string();
        assert_eq!(text, "00010a107f80abcdefff123456789abc");
        assert_eq!(WorkspaceId::from_hex(&text), Some(id));
        assert_eq!(format!("{id:?}"), format!("WorkspaceId({text})"));
    }

    #[test]
    fn identifier_text_is_strict() {
        let good = "00010a107f80abcdefff123456789abc";
        assert!(StartId::from_hex(good).is_some());
        for bad in [
            "",
            "00010a107f80abcdefff123456789ab",
            "00010a107f80abcdefff123456789abc0",
            "00010A107F80ABCDEFFF123456789ABC",
            "00010a10-7f80abcdefff123456789abc",
            "00010a107f80abcdefff123456789ab\n",
            " 0010a107f80abcdefff123456789abc",
            "+0010a107f80abcdefff123456789abc",
            "0x010a107f80abcdefff123456789abc",
            "００010a107f80abcdefff12345678",
        ] {
            assert_eq!(StartId::from_hex(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn responses_round_trip_and_reject_everything_else() {
        let plain = [
            Response::Done,
            Response::Malformed,
            Response::Unsupported,
            Response::Forbidden,
            Response::Refused,
            Response::Failed,
            Response::Unconfirmed,
        ];
        for (index, response) in plain.into_iter().enumerate() {
            assert_eq!(Response::decode(&response.encode()), Some(response));
            // Every reply has its own code; only the first one means success.
            assert_eq!(response.encode()[4], index as u8);
            assert_eq!(response.encode()[5..], [0, 0, 0]);
        }
        assert_eq!(Response::Done.encode(), *b"LRS1\0\0\0\0");

        let mut with_data = vec![
            Response::List { count: 0 },
            Response::List { count: 1 },
            Response::List { count: 0x1234 },
            Response::List { count: u16::MAX },
        ];
        for (_, state) in STATES {
            for running in [false, true] {
                with_data.push(Response::Status { state, running });
            }
        }
        let mut seen = std::collections::HashSet::new();
        for response in with_data {
            assert_eq!(Response::decode(&response.encode()), Some(response));
            assert!(
                seen.insert(response.encode()),
                "{response:?} shares an encoding"
            );
        }

        // Every possible frame either fails or decodes to something whose
        // encoding is that very frame.
        for code in 0..=u8::MAX {
            for a in 0..=u8::MAX {
                for b in [0u8, 1, 2, 0x80, 0xff] {
                    for reserved in [0u8, 1] {
                        let frame = [b'L', b'R', b'S', b'1', code, a, b, reserved];
                        if let Some(response) = Response::decode(&frame) {
                            assert_eq!(response.encode(), frame);
                        }
                    }
                }
            }
        }
        // A plain reply can't carry data.
        for code in 0..=CODE_UNCONFIRMED {
            assert_eq!(
                Response::decode(&[b'L', b'R', b'S', b'1', code, 1, 0, 0]),
                None
            );
            assert_eq!(
                Response::decode(&[b'L', b'R', b'S', b'1', code, 0, 1, 0]),
                None
            );
        }
        assert_eq!(
            Response::decode(&[b'L', b'R', b'S', b'1', CODE_STATUS, 0, 0, 0]),
            None
        );
        assert_eq!(
            Response::decode(&[b'L', b'R', b'S', b'1', CODE_STATUS, 6, 0, 0]),
            None
        );
        assert_eq!(
            Response::decode(&[b'L', b'R', b'S', b'1', CODE_STATUS, 1, 2, 0]),
            None
        );

        let base = Response::Done.encode();
        for bit in 0..RESPONSE_LEN * 8 {
            let mut frame = base;
            frame[bit / 8] ^= 1 << (bit % 8);
            // A damaged reply must never read as success.
            assert_ne!(Response::decode(&frame), Some(Response::Done));
        }
        assert_eq!(Response::decode(&base[..7]), None);
        assert_eq!(Response::decode(&[]), None);
    }
}
