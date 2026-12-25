//! M1 – execution guard (plan 2026-11-28 "active defence"): no program start from temporary and upload folders.
//!
//! Trial mode (default, read only): every start is allowed, a start that *would* be blocked is reported
//! (`exec_guard`, the central server keeps it as a trial-run hit). Enforcing only when **all** of these hold:
//! local key (`sudo tyrosecd actions enable exec_guard`), central policy `exec_guard = enforce` (operator switch +
//! customer setting) and no safe mode. Safe mode removes every mark.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use tyrosd_source_fanotify::execguard::{is_program, ExecGuard};

static GUARD: OnceLock<Arc<ExecGuard>> = OnceLock::new();
/// enforcing wanted by the central policy (combined with the local key and safe mode)
static POLICY_ENFORCE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static LOCAL_KEY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Temporary folders (always) and upload folders below the webroots
const TMP: &[&str] = &["/tmp", "/var/tmp", "/dev/shm"];
const UPLOADS: &[&str] = &["wp-content/uploads", "pub/media", "public/media", "media", "sites/default/files", "storage/app/public", "public/uploads", "uploads"];
const MAX_MARKS: usize = 5000;

/// Folders to watch: temporary folders and upload folders with their sub-folders (depth ≤ 6, at most 1000 per
/// folder, 5000 in total)
pub fn targets(webroots: &[String]) -> Vec<String> {
    let mut tops: Vec<String> = TMP.iter().filter(|d| std::path::Path::new(d).is_dir()).map(|d| d.to_string()).collect();
    // the webroot list is condensed to top folders (/var/www instead of /var/www/site) – so look for upload folders
    // in the webroot and one or two levels below it (test report F7)
    for b in bases(webroots) {
        for u in UPLOADS {
            let p = format!("{}/{u}", b.trim_end_matches('/'));
            if std::fs::symlink_metadata(&p).is_ok_and(|m| m.is_dir()) {
                tops.push(p);
            }
        }
    }
    tops.sort();
    tops.dedup();
    expand(&tops)
}

/// Webroots and their real sub-folders down to depth 2 (at most 2000) – candidates for upload folders
fn bases(webroots: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack: Vec<(String, usize)> = webroots.iter().map(|w| (w.trim_end_matches('/').to_string(), 0)).collect();
    while let Some((d, depth)) = stack.pop() {
        if out.len() >= 2000 {
            break;
        }
        if depth < 2 {
            if let Ok(rd) = std::fs::read_dir(&d) {
                for e in rd.flatten() {
                    let name = e.file_name();
                    let name = name.to_string_lossy();
                    // real folders only; skip hidden ones and the upload/vendor folders themselves
                    if e.file_type().is_ok_and(|t| t.is_dir()) && !name.starts_with('.') && !matches!(name.as_ref(), "node_modules" | "vendor" | "wp-content" | "wp-includes" | "wp-admin") {
                        stack.push((e.path().to_string_lossy().into_owned(), depth + 1));
                    }
                }
            }
        }
        out.push(d);
    }
    out
}

/// Folders with their sub-folders (real folders only, no symlinks)
pub fn expand(tops: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for t in tops {
        let mut n = 0;
        let mut stack = vec![(t.clone(), 0usize)];
        while let Some((d, depth)) = stack.pop() {
            if n >= 1000 || out.len() >= MAX_MARKS {
                break;
            }
            if depth < 6 {
                if let Ok(rd) = std::fs::read_dir(&d) {
                    for e in rd.flatten() {
                        // real folders only (no symlinks – never mark a folder somewhere else in the system)
                        if e.file_type().is_ok_and(|t| t.is_dir()) {
                            stack.push((e.path().to_string_lossy().into_owned(), depth + 1));
                        }
                    }
                }
            }
            out.push(d);
            n += 1;
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Verdict for a start from a watched folder: None = fine (exception), Some(severity) = would be / is blocked
pub fn verdict(p: &tyrosd_core::procinfo::ProcInfo, path: &str) -> Option<&'static str> {
    if p.pkg || tyrosd_core::trust::appimage_for(path, Some(p.pid)) || tyrosd_core::trust::own_descendant(p.pid, 16) {
        return None;
    }
    let web = p.chain.iter().any(|c| c.starts_with("php") || matches!(c.as_str(), "apache2" | "httpd" | "nginx" | "lsphp" | "frankenphp" | "litespeed"));
    // admin working interactively (installer from /tmp in an SSH session) – unless the chain goes through the web server
    let login = p.chain.iter().any(|c| matches!(c.as_str(), "sshd" | "sshd-session" | "login" | "su" | "sudo"));
    if login && !web {
        return None;
    }
    if !is_program(path) {
        return None;
    }
    Some(if web { "critical" } else { "high" })
}

/// Event loop ended by itself (read error): marks removed, nothing waits any more
static STOPPED: AtomicBool = AtomicBool::new(false);

/// Watchdog check: no guard running, or its event loop passed within the last 20 s
fn alive() -> bool {
    STOPPED.load(Ordering::Relaxed) || GUARD.get().is_none_or(|g| {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
        now - g.alive.load(Ordering::Relaxed) < 20
    })
}

fn enforcing() -> bool {
    POLICY_ENFORCE.load(Ordering::Relaxed) && LOCAL_KEY.load(Ordering::Relaxed) && !tyrosd_core::safemode::active()
}

/// Apply the central policy (`exec_guard`: off | shadow | enforce) and the local key
pub fn apply_policy(mode: &str, local_key: bool) {
    POLICY_ENFORCE.store(mode == "enforce", Ordering::Relaxed);
    LOCAL_KEY.store(local_key, Ordering::Relaxed);
    if let Some(g) = GUARD.get() {
        g.enforce.store(enforcing(), Ordering::Relaxed);
    }
}

/// Safe mode: on → remove every mark (nothing is asked any more); off → marks are set again by the next rescan
pub fn on_safe_mode(_data_dir: &str, on: bool) {
    if let Some(g) = GUARD.get() {
        g.enforce.store(enforcing(), Ordering::Relaxed);
        if on {
            g.unwatch_all();
        }
    }
}

/// Start the guard: marks (re-scanned every 30 s, new folders), event loop, reports via `emit(detection)`
pub fn start(webroots: impl Fn() -> Vec<String> + Send + 'static, emit: impl Fn(tyrosd_proto::Detection) + Send + 'static) -> Result<(), String> {
    let g = Arc::new(ExecGuard::new().map_err(|e| format!("{e:#}"))?);
    let _ = GUARD.set(g.clone());
    crate::actions::SAFE_HOOKS.lock().unwrap_or_else(|e| e.into_inner()).push(on_safe_mode);
    {
        let g = g.clone();
        std::thread::Builder::new()
            .name("exec-guard-marks".into())
            .spawn(move || loop {
                if !tyrosd_core::safemode::active() {
                    for d in targets(&webroots()) {
                        let _ = g.watch(&d);
                    }
                }
                std::thread::sleep(Duration::from_secs(30));
            })
            .map_err(|e| e.to_string())?;
    }
    // Watchdog (test report F8): if the event loop hangs (deadlock, stuck lookup), program starts from the watched
    // folders would wait with it. Then end the agent – the kernel releases every waiting start when the group closes,
    // systemd starts the agent again (Restart=on-failure). Internal on purpose: a WatchdogSec= in the unit would stay
    // after a rollback to an older version without the ping and stop that version for good.
    std::thread::Builder::new()
        .name("exec-guard-watchdog".into())
        .spawn(|| loop {
            std::thread::sleep(Duration::from_secs(5));
            if !alive() {
                tyrosd_core::elog!("[tyrosecd] Execution guard does not answer for 20 s – agent exits so the kernel releases waiting program starts");
                std::process::exit(70);
            }
        })
        .map_err(|e| e.to_string())?;
    let seen: Mutex<HashMap<String, Instant>> = Mutex::new(HashMap::new());
    std::thread::Builder::new()
        .name("exec-guard".into())
        .spawn(move || {
            let gg = g.clone();
            let r = g.run(|path, pid, enforce| {
                let p = tyrosd_core::procinfo::lookup(pid);
                let Some(sev) = verdict(&p, path) else { return false };
                // report each program at most every 10 minutes
                let mut s = seen.lock().unwrap_or_else(|e| e.into_inner());
                let fresh = !s.get(path).is_some_and(|t| t.elapsed() < Duration::from_secs(600));
                if fresh {
                    if s.len() > 2000 {
                        s.retain(|_, t| t.elapsed() < Duration::from_secs(600));
                    }
                    s.insert(path.to_string(), Instant::now());
                    let dir = path.rsplit_once('/').map(|(d, _)| d).unwrap_or("/");
                    let chain = p.chain.join(" ← ");
                    emit(tyrosd_proto::Detection {
                        rule: "exec_guard".into(),
                        severity: sev.into(),
                        title: if enforce { format!("Program start blocked: {path}") } else { format!("Program start would be blocked (trial run): {path}") },
                        detail: format!(
                            "{path}\nFolder: {dir}\nProcess chain: {chain}\n{}",
                            if enforce { "Programs must not be started from temporary or upload folders – the start was prevented." } else { "Programs must not be started from temporary or upload folders. Trial run: the start was allowed and is only recorded." }
                        ),
                        pid: pid.max(0) as u32,
                        exe: path.to_string(),
                        proc_chain: p.chain.clone(),
                        key: path.to_string(),
                        chain: String::new(),
                    });
                }
                enforce
            });
            // loop ended (read error): remove the marks so nothing waits, the watchdog then leaves the agent running
            gg.unwatch_all();
            STOPPED.store(true, Ordering::Relaxed);
            if let Err(e) = r {
                tyrosd_core::elog!("[tyrosecd] Execution guard stopped: {e:#}");
            }
        })
        .map_err(|e| e.to_string())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targets_include_tmp_and_uploads_without_symlinks() {
        let d = std::env::temp_dir().join(format!("tyrosd-eg-{}", std::process::id()));
        std::fs::create_dir_all(d.join("site/wp-content/uploads/2026/11")).unwrap();
        std::fs::create_dir_all(d.join("elsewhere")).unwrap();
        std::os::unix::fs::symlink(d.join("elsewhere"), d.join("site/wp-content/uploads/link")).unwrap();
        let t = expand(&[d.join("site/wp-content/uploads").to_string_lossy().into_owned()]);
        let up = d.join("site/wp-content/uploads").to_string_lossy().into_owned();
        assert!(t.contains(&up) && t.contains(&format!("{up}/2026/11")));
        assert!(!t.iter().any(|x| x.ends_with("/link") || x.contains("elsewhere")), "symlinked folder not followed");
        assert!(targets(&[]).iter().any(|x| x == "/tmp"));
        // F7: webroot condensed to the parent folder (/var/www instead of /var/www/site)
        std::fs::create_dir_all(d.join("a/b/public/uploads")).unwrap();
        let t = targets(&[d.to_string_lossy().into_owned()]);
        assert!(t.contains(&format!("{up}/2026/11")), "site below the webroot: {t:?}");
        assert!(t.iter().any(|x| x.ends_with("a/b/public/uploads")), "two levels below");
        assert!(!t.iter().any(|x| x.ends_with("/link")), "symlink not followed");
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn verdict_rules() {
        let f = std::env::temp_dir().join(format!("tyrosd-eg-bin-{}", std::process::id()));
        std::fs::write(&f, b"\x7fELF....").unwrap();
        let path = f.to_string_lossy().into_owned();
        let info = |chain: &[&str], pkg: bool| tyrosd_core::procinfo::ProcInfo { pid: 999_999, chain: chain.iter().map(|s| s.to_string()).collect(), pkg, ..Default::default() };
        assert_eq!(verdict(&info(&["x", "sh", "php-fpm8.3"], false), &path), Some("critical"), "started from the web server");
        assert_eq!(verdict(&info(&["x", "sh", "cron"], false), &path), Some("high"));
        assert_eq!(verdict(&info(&["x", "bash", "sshd"], false), &path), None, "admin in an SSH session");
        assert_eq!(verdict(&info(&["x", "bash", "sshd", "php"], false), &path), Some("critical"), "login does not excuse a web chain");
        assert_eq!(verdict(&info(&["x", "dpkg"], true), &path), None, "package management");
        std::fs::write(&f, b"just data").unwrap();
        assert_eq!(verdict(&info(&["x", "cron"], false), &path), None, "not a program");
        let _ = std::fs::remove_file(f);
    }
}
