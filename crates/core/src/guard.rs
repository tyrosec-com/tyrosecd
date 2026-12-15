//! Panic isolation (0.9.12).
//!
//! The release build unwinds on panic (`panic = "unwind"`), but only code that runs inside [`isolated`] may survive a
//! panic: that is reserved for parsers of untrusted data (YARA/boreal on foreign files, the web-shell content check,
//! one access-log line). A panic there drops only that one item and is counted ([`PANICS`], sent with the heartbeat).
//!
//! Everywhere else a panic still ends the whole agent, exactly as with `panic = "abort"` before: the hook installed by
//! [`install_hook`] writes "last words" (thread, location, message) to a file and aborts the process; systemd starts it
//! again and the next start reports the last words to the central server. This matters for threads that hold kernel
//! state – e.g. the decoy watch answers fanotify permission requests: if that thread died quietly while the agent kept
//! running, every access to a decoy file would wait forever. Aborting lets the kernel release them.

use std::cell::{Cell, RefCell};
use std::sync::atomic::{AtomicU64, Ordering};

/// Panics caught by [`isolated`] since the start (item skipped, agent kept running)
pub static PANICS: AtomicU64 = AtomicU64::new(0);

thread_local! {
    /// > 0 while this thread runs inside `isolated`
    static DEPTH: Cell<u32> = const { Cell::new(0) };
    /// location and message of the last isolated panic of this thread (filled by the hook)
    static LAST: RefCell<String> = const { RefCell::new(String::new()) };
}

/// Does the current thread run inside [`isolated`]?
pub fn in_isolation() -> bool {
    DEPTH.with(|d| d.get() > 0)
}

/// Run `f` on behalf of another thread: a panic is caught (the hook stays quiet) and returned as text; the caller raises it
/// again in its own context, where `isolated` or the abort hook decide as usual.
pub fn catching<R>(f: impl FnOnce() -> R) -> Result<R, String> {
    DEPTH.with(|d| d.set(d.get() + 1));
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
    DEPTH.with(|d| d.set(d.get().saturating_sub(1)));
    match r {
        Ok(v) => Ok(v),
        Err(payload) => {
            let msg = LAST.with(|l| std::mem::take(&mut *l.borrow_mut()));
            let msg = if msg.is_empty() { payload_text(payload.as_ref()) } else { msg };
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || drop(payload)));
            Err(msg)
        }
    }
}

/// Run `f`; if it panics, count it, log it (rate limited) and return `None` instead of ending the agent.
/// Only for processing of a single untrusted item – the closure must not leave shared state half-changed.
pub fn isolated<R>(what: &str, f: impl FnOnce() -> R) -> Option<R> {
    DEPTH.with(|d| d.set(d.get() + 1));
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
    DEPTH.with(|d| d.set(d.get().saturating_sub(1)));
    match r {
        Ok(v) => Some(v),
        Err(payload) => {
            let n = PANICS.fetch_add(1, Ordering::Relaxed) + 1;
            let mut msg = LAST.with(|l| std::mem::take(&mut *l.borrow_mut()));
            if msg.is_empty() {
                msg = payload_text(payload.as_ref());
            }
            // dropping a panic payload can itself panic in theory – never let that escape
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || drop(payload)));
            if n <= 20 || n.is_power_of_two() {
                crate::elog!("[tyrosecd] internal error while processing {what} – item skipped ({msg}); {n} so far");
            }
            None
        }
    }
}

fn payload_text(p: &(dyn std::any::Any + Send)) -> String {
    if let Some(s) = p.downcast_ref::<&str>() {
        s.to_string()
    } else if let Some(s) = p.downcast_ref::<String>() {
        s.clone()
    } else {
        "panic".into()
    }
}

/// Install the process-wide panic hook. `last_words`: file for the message of a fatal panic (read at the next start
/// by [`take_last_words`]).
pub fn install_hook(last_words: Option<String>) {
    std::panic::set_hook(Box::new(move |info| {
        let loc = info.location().map(|l| format!("{}:{}", l.file(), l.line())).unwrap_or_default();
        let msg: String = payload_text(info.payload()).chars().take(400).collect();
        if in_isolation() {
            // caught by `isolated`, which logs it once with what was being processed
            LAST.with(|l| *l.borrow_mut() = format!("{msg} at {loc}"));
            return;
        }
        let thread = std::thread::current().name().unwrap_or("unnamed").to_string();
        let text = format!("panic in thread {thread} at {loc}: {msg}");
        crate::elog!("[tyrosecd] {text} – terminating (systemd starts the agent again)");
        if let Some(p) = &last_words {
            let _ = std::fs::write(p, &text);
        }
        std::process::abort();
    }));
}

/// Last words of a fatal panic of the previous run (and remove them)
pub fn take_last_words(path: &str) -> Option<String> {
    let s = std::fs::read_to_string(path).ok()?;
    let _ = std::fs::remove_file(path);
    let s: String = s.trim().chars().take(1000).collect();
    (!s.is_empty()).then_some(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn panic_inside_isolation_drops_only_the_item() {
        let before = PANICS.load(Ordering::Relaxed);
        let mut done = Vec::new();
        for i in 0..5u32 {
            let r = isolated("test item", || {
                if i == 2 {
                    panic!("parser bug on item {i}");
                }
                i * 10
            });
            if let Some(v) = r {
                done.push(v);
            }
        }
        assert_eq!(done, vec![0, 10, 30, 40], "only the panicking item is dropped");
        assert!(PANICS.load(Ordering::Relaxed) > before, "counted");
        assert!(!in_isolation(), "depth restored after the panic");
        // slicing panic like in real parsers (byte index inside a UTF-8 character)
        let s = String::from("\u{e9}\u{20ac}x");
        assert_eq!(isolated("utf8", || s[..1].len()), None);
    }

    #[test]
    fn nested_isolation_keeps_depth() {
        let r = isolated("outer", || {
            assert!(in_isolation());
            let inner = isolated("inner", || -> u8 { panic!("inner") });
            assert!(in_isolation(), "still inside the outer scope");
            inner
        });
        assert_eq!(r, Some(None));
        assert!(!in_isolation());
    }

    #[test]
    fn last_words_are_read_once() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("last_words").to_string_lossy().into_owned();
        assert_eq!(take_last_words(&p), None);
        std::fs::write(&p, "panic in thread x at a.rs:1: boom\n").unwrap();
        assert_eq!(take_last_words(&p).as_deref(), Some("panic in thread x at a.rs:1: boom"));
        assert_eq!(take_last_words(&p), None, "removed after reading");
    }
}
