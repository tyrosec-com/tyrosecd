//! Safe mode (plan 2026-11-28 "active defence", section 1): if the central server has not answered for `safe_after`
//! (default 10 minutes), or an admin switched it on locally (`tyrosecd safe-mode on`), **every active rule is switched
//! off** – execution guard, held processes, isolation, IP blocks, SSH approval. Nobody can lose access to their
//! server because the central server is down.
//!
//! The components ask [`active`] before every intervention and register a hook that is called on every change
//! ([`on_change`]); the watcher thread ([`watch`]) evaluates the state every few seconds.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

/// Default time without an answer from the central server until safe mode
pub const DEFAULT_AFTER: Duration = Duration::from_secs(600);

static LAST_OK: AtomicU64 = AtomicU64::new(0);
static AFTER_S: AtomicU64 = AtomicU64::new(600);
static ACTIVE: AtomicBool = AtomicBool::new(false);
static DATA_DIR: OnceLock<String> = OnceLock::new();
type Hook = Box<dyn Fn(bool) + Send + Sync>;
static HOOKS: Mutex<Vec<Hook>> = Mutex::new(Vec::new());

fn now_s() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Set up once at start: data directory (flag file and log) and the time until safe mode (5–60 min)
pub fn init(data_dir: &str, after: Duration) {
    let _ = DATA_DIR.set(data_dir.to_string());
    AFTER_S.store(after.as_secs().clamp(300, 3600), Ordering::Relaxed);
    // the agent just started: count from now (a restart during an outage starts a new waiting period)
    LAST_OK.store(now_s(), Ordering::Relaxed);
}

/// The central server answered (heartbeat, delivery)
pub fn central_ok() {
    LAST_OK.store(now_s(), Ordering::Relaxed);
}

/// Seconds since the last answer of the central server
pub fn silent_s() -> u64 {
    now_s().saturating_sub(LAST_OK.load(Ordering::Relaxed))
}

/// Flag file of the local switch (`tyrosecd safe-mode on`)
pub fn flag_path(data_dir: &str) -> String {
    format!("{}/safe-mode", data_dir.trim_end_matches('/'))
}

/// Switched on locally by an admin?
pub fn forced() -> bool {
    DATA_DIR.get().is_some_and(|d| std::path::Path::new(&flag_path(d)).exists())
}

/// Safe mode active (last evaluated state)
pub fn active() -> bool {
    ACTIVE.load(Ordering::Relaxed)
}

/// Decision without side effects: forced locally, or central server silent for longer than `after`
pub fn should_be_active(forced: bool, silent: u64, after: u64) -> bool {
    forced || silent >= after
}

/// Called on every change with the new state (true = safe mode on → switch off all interventions)
pub fn on_change(f: impl Fn(bool) + Send + Sync + 'static) {
    HOOKS.lock().unwrap_or_else(|e| e.into_inner()).push(Box::new(f));
}

fn log_line(msg: &str) {
    let Some(d) = DATA_DIR.get() else { return };
    use std::io::Write;
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(format!("{}/safe-mode.log", d.trim_end_matches('/'))) {
        let _ = writeln!(f, "{} {msg}", now_s());
    }
}

/// Evaluate once; on a change call the hooks. Returns `Some(new state)` on a change.
pub fn evaluate() -> Option<bool> {
    let want = should_be_active(forced(), silent_s(), AFTER_S.load(Ordering::Relaxed));
    if ACTIVE.swap(want, Ordering::SeqCst) == want {
        return None;
    }
    let why = if forced() { "switched on locally" } else if want { "central server not reachable" } else { "central server reachable again" };
    log_line(&format!("safe mode {} ({why})", if want { "ON" } else { "OFF" }));
    for h in HOOKS.lock().unwrap_or_else(|e| e.into_inner()).iter() {
        h(want);
    }
    Some(want)
}

/// Watcher thread: evaluates every 5 s until `stop`
pub fn watch(stop: &'static AtomicBool, report: impl Fn(bool, &str) + Send + 'static) {
    std::thread::Builder::new()
        .name("safe-mode".into())
        .spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                if let Some(on) = evaluate() {
                    let why = if forced() { "switched on locally" } else if on { "central server not reachable" } else { "central server reachable again" };
                    report(on, why);
                }
                std::thread::sleep(Duration::from_secs(5));
            }
        })
        .ok();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decision() {
        assert!(!should_be_active(false, 0, 600));
        assert!(!should_be_active(false, 599, 600));
        assert!(should_be_active(false, 600, 600));
        assert!(should_be_active(true, 0, 600), "local switch always wins");
    }

    #[test]
    fn evaluate_calls_hooks_once_per_change() {
        let d = std::env::temp_dir().join(format!("tyrosd-safe-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        init(d.to_str().unwrap(), DEFAULT_AFTER);
        static SEEN: AtomicU64 = AtomicU64::new(0);
        on_change(|on| {
            SEEN.fetch_add(if on { 1 } else { 100 }, Ordering::SeqCst);
        });
        assert_eq!(evaluate(), None, "starts off");
        std::fs::write(flag_path(d.to_str().unwrap()), b"").unwrap();
        assert_eq!(evaluate(), Some(true));
        assert_eq!(evaluate(), None, "no second call");
        std::fs::remove_file(flag_path(d.to_str().unwrap())).unwrap();
        assert_eq!(evaluate(), Some(false));
        assert_eq!(SEEN.load(Ordering::SeqCst), 101);
        assert!(std::fs::read_to_string(d.join("safe-mode.log")).unwrap().contains("safe mode ON"));
        let _ = std::fs::remove_dir_all(d);
    }
}
