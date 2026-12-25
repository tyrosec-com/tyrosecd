//! Core of the agent: event model, hashes, diff/patch, snapshot cache,
//! redaction, policy (incl. fixed local blocklist) and processing.
//!
//! Spike state: deliberately simple, but already in the later crate structure.

/// Log line to stderr that never panics. `eprintln!` panics when the write fails – e.g. when systemd-journald (our
/// stderr) is stopped – and the agent is built with `panic = "abort"`: stopping journald used to crash the agent
/// (purple-team test 2026-12-02). Lost log lines are acceptable, a dead agent is not.
#[macro_export]
macro_rules! elog {
    ($($t:tt)*) => {{
        use std::io::Write as _;
        let _ = writeln!(std::io::stderr(), $($t)*);
    }};
}

pub mod state;
pub mod cmd;
pub mod trust;
pub mod container;
pub mod content;
pub mod debounce;
pub mod deploy;
pub mod pkgverify;
pub mod pkgwindow;
pub mod diff;
pub mod event;
pub mod hash;
pub mod policy;
pub mod procinfo;
pub mod proctable;
pub mod session;
pub mod processor;
pub mod redact;
pub mod rootfs;
pub mod fsutil;
pub mod safemode;
pub mod guard;
pub mod heal;
pub mod chain;
pub mod chainwire;
pub mod kernelsrc;
pub mod kmod;
pub mod supervise;
pub mod sink;

pub use event::{Backend, Event, Op, RawEvent};
pub use policy::{ContentMode, Policy};
pub use processor::Processor;

/// Current time in nanoseconds since the epoch.
pub fn now_ns() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0)
}
