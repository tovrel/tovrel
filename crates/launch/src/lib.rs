//! The workspace launcher.
//!
//! The launcher is a separate root executable that accepts only the fixed
//! requests in `tovrel-launch-wire`. Its operations (create, prepare, start,
//! stop) and the supervisor that systemd runs for each start are in `ops`,
//! built from the other modules. `serve` is the front door: systemd starts
//! one launcher process per connection, and it answers one request.
//!
//! The modules fall into three groups. The grouping matters for who may call
//! what, and when:
//!
//! - **Rules and formats, no side effects.** `ids`, `names`, `paths`,
//!   `record`, `config` (apart from loading the file), `spec`, `procs`. They
//!   can be called anywhere, at any time, and are tested on every platform.
//! - **The system, one concern each.** `store` (records on disk), `lock`,
//!   `cgroup` (reads the kernel's view; `kill_and_confirm` kills), `quota`
//!   (disk limits, through the XFS tools), `prepare`
//!   (creates directories owned by other accounts; root only), `privdrop`
//!   (changes the calling process for good; single-threaded, root, once).
//!   After `privdrop::drop_host_root` the process is no longer root on the
//!   host: it can't write records or directories any more, and must only
//!   start `runsc`, drop its remaining capabilities and wait.
//! - **Joining them.** `ops`: the order of the steps lives there and nowhere
//!   else. `serve` reads a request, checks who sent it, and calls `ops`.

pub mod cgroup;
pub mod config;
pub mod ids;
pub mod lock;
pub mod names;
#[cfg(target_os = "linux")]
pub mod ops;
pub mod paths;
#[cfg(target_os = "linux")]
pub mod prepare;
#[cfg(target_os = "linux")]
pub mod privdrop;
pub mod procs;
pub mod quota;
pub mod record;
#[cfg(target_os = "linux")]
pub mod serve;
pub mod spec;
pub mod store;
