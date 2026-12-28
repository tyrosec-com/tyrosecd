//! Processing of a (debounced) event: policy → read content →
//! hash → diff against base → patch verification → event.
//!
//! State (hashes, metadata, diff base) lives in `State` (embedded
//! database), not in RAM. Real-time monitoring and scan share this state.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::content;
use crate::diff;
use crate::event::{Backend, Event, FileMeta, Op};
use crate::hash::{self, Algo};
use crate::policy::{ContentMode, Policy};
use crate::procinfo::{self, ProcInfo};
use crate::redact;
use crate::sink::Sink;
#[cfg(test)]
use crate::sink::JsonlSink;
use crate::state::{hash_from_hex, Entry, State};

/// Temp directories in which short-lived files are common
pub fn is_temp_path(p: &str) -> bool {
    ["/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/"].iter().any(|d| p.starts_with(d))
}

pub struct Processor {
    pub policy: Arc<Policy>,
    pub state: Arc<State>,
    pub sink: Box<dyn Sink>,
    pub algo: Algo,
    /// Write the (truncated) diff text into the event – spike only.
    pub emit_diff: bool,
    /// Apply the patch after creating it and check the hash (like the ingest).
    pub verify_patch: bool,
    pub stats: Mutex<Stats>,
    /// Event rate per directory (automatic downgrade, main plan 5)
    hot: Mutex<HashMap<String, Hot>>,
    /// downgraded directories → (end of the downgrade, wall-clock “since”); then rescan
    /// (catch up on skipped files). Files unknown to the state that did not change since “since” are only recorded
    /// (`prime_if_older`, 0.9.8)
    hot_rescan: Mutex<HashMap<String, (Instant, SystemTime)>>,
    /// package installs collected per folder instead of one message per file (0.9.6)
    pkg_summary: Mutex<PkgSummary>,
    /// Deploy window (marker file), optional
    pub deploy: Option<crate::deploy::DeployWindow>,
    /// Package update window for events without a process (inotify)
    pub pkg_window: crate::pkgwindow::PkgWindow,
    /// Large files (> `LARGE_FILE`): last full hash per path – at most once per `LARGE_REHASH`
    large_hashed: Mutex<HashMap<String, Instant>>,
    /// Sees every real-time create/modify/rename **before** the hot-directory throttle (ransomware detection,
    /// 0.9.3): a folder flooded on purpose must not hide mass renames. Light event: no hashes, no content.
    pub watch: Option<Box<dyn Sink>>,
    /// 0.9.15 (V4-01): writes of PHP files into ignored cache folders (`policy::cache_code`) – a local check only, the
    /// event is never transmitted. Light event like `watch`.
    pub cache_code: Option<Box<dyn Sink>>,
    /// Throw-away browser profiles (0.9.15): counted per kind instead of one event per file
    browser: Mutex<HashMap<&'static str, (u64, Instant)>>,
}

/// Light event for `watch`/`cache_code`: who changed which path – no hashes, no content
fn light_event(inp: &Input, note: Option<String>) -> Event {
    Event {
        ts_ns: inp.ts_ns,
        first_ts_ns: inp.first_ts_ns,
        backend: inp.backend,
        op: inp.op,
        path: inp.path.clone(),
        old_path: inp.old_path.clone(),
        pid: inp.proc.as_ref().map(|p| p.pid),
        exe: inp.proc.as_ref().and_then(|p| p.exe.clone()),
        comm: inp.proc.as_ref().and_then(|p| p.comm.clone()),
        proc_chain: inp.proc.as_ref().map(|p| p.chain.clone()).unwrap_or_default(),
        mode: None,
        base_hash: None,
        new_hash: None,
        diff_lines: None,
        diff_bytes: None,
        meta: None,
        note,
        diff: None,
        patch: None,
        content: None,
        stored_hash: None,
    }
}

/// Throw-away browser profiles and browser downloads of test tools (0.9.15). Real-world case: a Playwright watchdog (cron → node
/// → chrome-headless every 5 min) wrote ≈ 64,000 file events in 3 days into `/tmp/playwright_chromiumdev_profile-*` –
/// part of the load peaks. Returns the kind (shown in the summary) for a path **inside** such a folder.
pub fn browser_profile_kind(path: &str) -> Option<&'static str> {
    const TMP: &[(&str, &str)] = &[("/tmp/playwright_", "/tmp/playwright_*"), ("/tmp/puppeteer_", "/tmp/puppeteer_*"), ("/tmp/.org.chromium.", "/tmp/.org.chromium.*")];
    for (prefix, kind) in TMP {
        // the folder itself is created by the test tool; only entries below it count
        if path.strip_prefix(prefix).and_then(|r| r.split_once('/')).is_some_and(|(dir, rest)| !dir.is_empty() && !rest.is_empty()) {
            return Some(kind);
        }
    }
    let home_rest = path.strip_prefix("/root/").or_else(|| path.strip_prefix("/home/").and_then(|r| r.split_once('/')).map(|(_, r)| r))?;
    for (cache, kind) in [(".cache/ms-playwright/", "~/.cache/ms-playwright"), (".cache/puppeteer/", "~/.cache/puppeteer")] {
        if home_rest.strip_prefix(cache).is_some_and(|r| !r.is_empty()) {
            return Some(kind);
        }
    }
    None
}

/// A browser process (Chromium/Chrome incl. headless shell, Firefox) that does not run from a temp folder
fn is_browser(p: Option<&ProcInfo>) -> bool {
    const BROWSERS: &[&str] = &["chrome", "chromium", "chromium-browse", "chrome-headless", "headless_shell", "chrome_crashpad", "firefox",
        "firefox-bin", "firefox-esr", "Web Content", "Isolated Web Co", "WebExtensions"];
    let Some(p) = p else { return false };
    let comm = p.comm.as_deref().or(p.chain.first().map(String::as_str)).unwrap_or("");
    // Chromium helpers re-executed via /proc/self/exe show up as "exe": only below a browser
    let browser = BROWSERS.contains(&comm) || (comm == "exe" && p.chain.iter().take(4).any(|c| BROWSERS.contains(&c.as_str())));
    browser && !p.exe.as_deref().is_some_and(|e| is_temp_path(e) || e.starts_with("/var/tmp/"))
}

/// Files above this size are re-hashed at most once per `LARGE_REHASH` (data check 29.11.2026: on one server the agent
/// hashed growing logs of up to 1.3 GB thousands of times a day – 48 % CPU). In between only metadata is reported.
pub const LARGE_FILE: u64 = 64 << 20;
pub const LARGE_REHASH: std::time::Duration = std::time::Duration::from_secs(3600);
/// Throw-away browser profiles: one summary per kind at most this often
pub const BROWSER_SUMMARY_EVERY: Duration = Duration::from_secs(3600);

struct Hot {
    window_start: Instant,
    count: u32,
    /// of these, in the current window: from the verified package manager (`ProcInfo::pkg`)
    /// or via the package update window
    pm: u32,
    pkg_window: u32,
    until: Option<Instant>,
    skipped: u64,
}

/// More events per minute in a directory → only process code files for `HOT_HOLD`.
pub const HOT_PER_MIN: u32 = 200;
pub const HOT_HOLD: Duration = Duration::from_secs(600);
/// Safety margin before a downgrade/spill for the re-check: files changed after `since` minus this margin are still
/// checked as new (0.9.8)
pub const RESCAN_MARGIN: Duration = Duration::from_secs(120);

/// Wall-clock start of the period a re-check must cover: the earlier of now and the event time, minus `RESCAN_MARGIN`
/// (an event from a backlog may be older than the moment it is processed).
fn rescan_since(ev_ts_ns: i64) -> SystemTime {
    let now = SystemTime::now();
    let ev = if ev_ts_ns > 0 { UNIX_EPOCH + Duration::from_nanos(ev_ts_ns as u64) } else { now };
    now.min(ev).checked_sub(RESCAN_MARGIN).unwrap_or(UNIX_EPOCH)
}

/// Remember a directory for a re-check. `replace_due`: the due time is replaced (downgrade extended); `since` only ever
/// moves back so the whole throttled period stays covered.
fn schedule_rescan(m: &mut HashMap<String, (Instant, SystemTime)>, dir: String, due: Instant, since: SystemTime, replace_due: bool) {
    if let Some(e) = m.get_mut(&dir) {
        if replace_due {
            e.0 = due;
        }
        e.1 = e.1.min(since);
    } else if m.len() < 1000 {
        m.insert(dir, (due, since));
    }
}

/// Unix nanoseconds of a wall-clock time (for comparisons with `FileMeta` timestamps).
pub fn unix_ns(t: SystemTime) -> i64 {
    t.duration_since(UNIX_EPOCH).map(|d| d.as_nanos() as i64).unwrap_or(0)
}

enum HotState {
    Normal,
    Skip,
    /// (directory, events/min, package marker for the aggregate event)
    JustDowngraded(String, u32, Option<&'static str>),
}

/// Origin of a write access with respect to package management (determined as for individual events)
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum PkgOrigin {
    /// Process or ancestor is a verified package manager (executable, not the name)
    Pm,
    /// without a live process mapping, within the package update window in time (`PkgWindow::applies`)
    Window,
    None,
}

/// Files that are never downgraded (executable code, webshell/skimmer carriers).
/// Also PHP control files (`.user.ini` → auto_prepend_file), SSH keys and templates (Twig/Smarty/Latte
/// execute code) – otherwise a directory could be deliberately made “hot” to hide them.
/// Next.js build output (`…/.next/server/…`, `…/.next/static/…`) → root `…/.next`. A build replaces
/// thousands of files there at once (real case on developer servers: ≈ 70 % of all events). During a
/// build the whole root counts as *one* hot directory – code files are then only counted as well
/// (one aggregate report
/// per build, no rescan); outside of builds every change is checked individually as before.
pub fn build_root(path: &str) -> Option<String> {
    let i = path.find("/.next/")?;
    let rest = &path[i + 7..];
    (rest.starts_with("server/") || rest.starts_with("static/")).then(|| path[..i + 6].to_string())
}

/// Versioned shared library (`libx.so.1`, `libx.so.1.2.3`, `ld-linux-x86-64.so.2`): loaded exactly like `.so`
/// and therefore code (0.9.8). Only the file name counts, not directory names.
pub fn is_versioned_lib(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    name.to_ascii_lowercase().find(".so.").is_some_and(|i| i > 0)
}

pub fn is_code(path: &str) -> bool {
    let l = path.to_ascii_lowercase();
    if is_versioned_lib(&l) {
        return true;
    }
    const EXT: &[&str] = &[".php", ".phtml", ".phar", ".php5", ".php7", ".pht", ".inc", ".js", ".mjs", ".html", ".htm", ".sh", ".py", ".pl", ".rb", ".cgi", ".so", ".htaccess", ".service", ".timer",
        ".user.ini", "/php.ini", "/authorized_keys", "/authorized_keys2", ".twig", ".tpl", ".latte", ".blade.php", ".ejs", ".hbs", ".mustache", ".jinja", ".j2", ".erb", ".ctp", ".volt"];
    if EXT.iter().any(|e| l.ends_with(e)) {
        return true;
    }
    use std::os::unix::fs::PermissionsExt;
    std::fs::symlink_metadata(path).map(|m| m.permissions().mode() & 0o111 != 0).unwrap_or(false)
}

#[derive(Default, Debug, serde::Serialize)]
pub struct Stats {
    pub events: u64,
    pub diffs: u64,
    pub no_base: u64,
    pub verify_failed: u64,
    pub bytes_read: u64,
    pub cache_full: u64,
    pub hot_skipped: u64,
    /// short-lived temp files (created and gone right away), not reported
    pub temp_gone: u64,
    /// events in throw-away browser profiles, only counted (0.9.15)
    pub browser_profile: u64,
}

pub struct Input {
    pub ts_ns: i64,
    pub first_ts_ns: i64,
    pub backend: Backend,
    pub op: Op,
    pub path: String,
    pub old_path: Option<String>,
    pub proc: Option<ProcInfo>,
    pub note: Option<String>,
    /// Do not report WRITE_NOCHANGE (scan: only timestamps changed)
    pub quiet_nochange: bool,
}

/// Content read from a file
struct Content {
    raw: [u8; 32],
    raw_hex: String,
    /// (hash, stored possibly masked version) – only for text in mode full/redacted
    stored: Option<([u8; 32], Vec<u8>)>,
    /// Masking changed something
    masked: bool,
}

fn hx(h: &[u8; 32]) -> String {
    hex::encode(h)
}

impl Processor {
    pub fn new(policy: Arc<Policy>, state: Arc<State>, sink: Box<dyn Sink>, algo: Algo) -> Processor {
        Processor { policy, state, sink, algo, emit_diff: false, verify_patch: true, stats: Mutex::new(Stats::default()), hot: Mutex::new(HashMap::new()), hot_rescan: Mutex::new(HashMap::new()), pkg_summary: Mutex::new(PkgSummary::default()), deploy: None, pkg_window: Default::default(), large_hashed: Mutex::new(HashMap::new()), watch: None, cache_code: None, browser: Mutex::new(HashMap::new()) }
    }

    /// Event in a throw-away browser profile that is only counted (0.9.15). Guard rails (rule review RB-5 – folder
    /// names can be chosen by anyone): never code files (extension or executable bit, also as the rename source), never
    /// program starts or scans; creating/changing/renaming only by a browser process (not running from a temp folder);
    /// deleting non-code files by anyone (the test tool removes the profile). Program starts from these folders stay
    /// fully monitored (exec events never get here).
    fn browser_profile_event(&self, inp: &Input) -> Option<&'static str> {
        if inp.backend == Backend::Scan {
            return None;
        }
        let kind = browser_profile_kind(&inp.path)?;
        if is_code(&inp.path) || inp.old_path.as_deref().is_some_and(|o| is_code(o) || browser_profile_kind(o).is_none()) {
            return None;
        }
        match inp.op {
            Op::Delete => Some(kind),
            Op::Create | Op::Modify | Op::Rename | Op::Attrib | Op::WriteNochange if is_browser(inp.proc.as_ref()) => Some(kind),
            _ => None,
        }
    }

    /// Summaries of throw-away browser profiles: one event per kind and hour at most (or at once with `force`)
    fn flush_browser(&self, force: bool) {
        let due: Vec<(&'static str, u64)> = {
            let mut m = self.browser.lock().unwrap_or_else(|e| e.into_inner());
            let keys: Vec<&'static str> = m.iter().filter(|(_, (_, t))| force || t.elapsed() >= BROWSER_SUMMARY_EVERY).map(|(k, _)| *k).collect();
            keys.into_iter().filter_map(|k| m.remove(k).map(|(n, _)| (k, n))).collect()
        };
        for (kind, n) in due {
            self.finish(Event {
                ts_ns: crate::now_ns(),
                first_ts_ns: crate::now_ns(),
                backend: Backend::Fanotify,
                op: Op::Overflow,
                path: kind.to_string(),
                old_path: None,
                pid: None,
                exe: None,
                comm: None,
                proc_chain: Vec::new(),
                mode: Some("meta".into()),
                base_hash: None,
                new_hash: None,
                diff_lines: Some(n.min(u32::MAX as u64) as u32),
                diff_bytes: None,
                meta: None,
                note: Some(format!("hot_dir_downgraded,browser_profile,events={n}")),
                diff: None,
                patch: None,
                content: None,
                stored_hash: None,
            });
        }
    }

    /// Event the debouncer could not hold individually (limit reached, 0.9.6): feed the ransomware watch right away
    /// (mass encryption is exactly when the limit is hit) and remember the folder for a targeted re-scan in 60 s.
    pub fn spill(&self, ev: &crate::event::RawEvent) {
        if let Some(w) = self.watch.as_ref() {
            if ev.backend != Backend::Scan && matches!(ev.op, Op::Create | Op::Modify | Op::Rename | Op::Delete) {
                let pm = procinfo::is_package_manager(ev.proc.as_ref());
                w.emit(&Event {
                    ts_ns: ev.ts_ns,
                    first_ts_ns: ev.ts_ns,
                    backend: ev.backend,
                    op: ev.op,
                    path: ev.path.clone(),
                    old_path: ev.old_path.clone(),
                    pid: ev.proc.as_ref().map(|p| p.pid),
                    exe: ev.proc.as_ref().and_then(|p| p.exe.clone()),
                    comm: ev.proc.as_ref().and_then(|p| p.comm.clone()),
                    proc_chain: ev.proc.as_ref().map(|p| p.chain.clone()).unwrap_or_default(),
                    mode: None,
                    base_hash: None,
                    new_hash: None,
                    diff_lines: None,
                    diff_bytes: None,
                    meta: None,
                    note: pm.then(|| "pkg".to_string()),
                    diff: None,
                    patch: None,
                    content: None,
                    stored_hash: None,
                });
            }
        }
        let dir = match ev.path.rsplit_once('/') {
            Some(("", _)) | None => return,
            Some((d, _)) => d.to_string(),
        };
        let mut r = self.hot_rescan.lock().unwrap();
        // an existing (possibly later) due time is kept; `since` moves back to cover this event as well
        schedule_rescan(&mut r, dir, Instant::now() + Duration::from_secs(60), rescan_since(ev.ts_ns), false);
    }

    /// Directories whose downgrade has expired and which should now be rescanned (once per downgrade), each with the
    /// wall-clock time from which changes must be checked (`since`, see `rescan_since`).
    pub fn take_due_rescans(&self) -> Vec<(String, SystemTime)> {
        let now = Instant::now();
        let mut m = self.hot_rescan.lock().unwrap();
        let due: Vec<String> = m.iter().filter(|(_, (u, _))| *u <= now).map(|(d, _)| d.clone()).collect();
        let mut out = Vec::with_capacity(due.len());
        for d in due {
            if let Some((_, since)) = m.remove(&d) {
                out.push((d, since));
            }
        }
        out.sort();
        out
    }

    /// Remember the raw hash for the restore check (SHA-256 only, content-monitored files only)
    fn remember(&self, path: &str, mode: ContentMode, raw: &[u8; 32]) {
        if self.algo == Algo::Sha256 && mode >= ContentMode::Redacted {
            self.state.remember(path, raw);
        }
    }

    /// Record a baseline for a path, without an event (agent start).
    pub fn prime(&self, path: &str) {
        self.prime_inner(path, None);
    }

    /// Re-check after a downgrade/spill (0.9.8): a path unknown to the state is recorded silently – exactly what the
    /// first scan would have done – only if neither its ctime nor its mtime reaches `since_ns` and it did not change
    /// while being read. Returns false if the file must be checked (and reported) as new instead: a file written or
    /// replaced during the throttled period always has a ctime at/after `since_ns` (moving ctime back needs root and a
    /// clock change; tampered system files are still found by the package hash comparison).
    pub fn prime_if_older(&self, path: &str, since_ns: i64) -> bool {
        self.prime_inner(path, Some(since_ns))
    }

    fn prime_inner(&self, path: &str, since_ns: Option<i64>) -> bool {
        let mode = self.policy.mode_for(path);
        if mode < ContentMode::Hash {
            return since_ns.is_none();
        }
        let Some(meta) = FileMeta::from_path(path) else { return since_ns.is_none() };
        if since_ns.is_some_and(|s| meta.ctime_ns >= s || meta.mtime_ns >= s) {
            return false;
        }
        // unchanged while it was read (a write in between changes ctime; a swap changes the inode)
        let steady = || {
            since_ns.is_none()
                || FileMeta::from_path(path)
                    .is_some_and(|n| n.ctime_ns == meta.ctime_ns && n.mtime_ns == meta.mtime_ns && n.ino == meta.ino && n.size == meta.size)
        };
        if meta.mode & libc::S_IFMT == libc::S_IFLNK {
            // Symlinks: remember the target as “content”, otherwise every scan reports them again
            let Some(t) = link_target(path) else { return since_ns.is_none() };
            if !steady() {
                return false;
            }
            self.state.put(path, Entry { hash: link_hash(&t), stored: None, meta });
            return true;
        }
        if meta.mode & libc::S_IFMT != libc::S_IFREG {
            return since_ns.is_none();
        }
        let Some(c) = self.read_content(path, mode, &meta) else { return since_ns.is_none() };
        if !steady() {
            return false;
        }
        let stored = c.stored.as_ref().and_then(|(h, d)| {
            if self.state.blob_put(h, d) {
                Some(*h)
            } else {
                self.stats.lock().unwrap().cache_full += 1;
                None
            }
        });
        self.remember(path, mode, &c.raw);
        self.state.put(path, Entry { hash: c.raw, stored, meta });
        true
    }

    fn hot_check(&self, path: &str, origin: PkgOrigin, ev_ts_ns: i64) -> HotState {
        let build = build_root(path);
        let dir = match (&build, path.rfind('/')) {
            (Some(b), _) => b.clone(),
            (None, Some(0)) => "/".to_string(),
            (None, Some(i)) => path[..i].to_string(),
            (None, None) => return HotState::Normal,
        };
        let now = Instant::now();
        let mut h = self.hot.lock().unwrap();
        if h.len() > 10_000 {
            h.retain(|_, v| v.until.is_some_and(|u| u > now));
        }
        let e = h.entry(dir.clone()).or_insert(Hot { window_start: now, count: 0, pm: 0, pkg_window: 0, until: None, skipped: 0 });
        if let Some(u) = e.until {
            if u > now {
                drop(h);
                if build.is_none() && is_code(path) {
                    return HotState::Normal;
                }
                self.stats.lock().unwrap().hot_skipped += 1;
                if let Some(e) = self.hot.lock().unwrap().get_mut(&dir) {
                    e.skipped += 1;
                }
                return HotState::Skip;
            }
            e.until = None;
            e.window_start = now;
            e.count = 0;
            e.pm = 0;
            e.pkg_window = 0;
        }
        if now.duration_since(e.window_start) > Duration::from_secs(60) {
            e.window_start = now;
            e.count = 0;
            e.pm = 0;
            e.pkg_window = 0;
        }
        e.count += 1;
        match origin {
            PkgOrigin::Pm => e.pm += 1,
            PkgOrigin::Window => e.pkg_window += 1,
            PkgOrigin::None => {}
        }
        if e.count > HOT_PER_MIN {
            e.until = Some(now + HOT_HOLD);
            let n = e.count;
            // Package marker only if **all** counted write accesses of the window came from package management
            // (a single foreign writer – e.g. a webshell writing in the middle of an apt run – removes it)
            let pkg = if e.pm == n {
                Some("pkg")
            } else if e.pm + e.pkg_window == n {
                Some("pkg,pkg_window")
            } else {
                None
            };
            drop(h);
            // not “/” (that would be a full scan; the periodic reconciliation covers it)
            // do not rescan build output (would re-report every newly built file individually)
            if dir != "/" && build.is_none() {
                let mut r = self.hot_rescan.lock().unwrap();
                schedule_rescan(&mut r, dir.clone(), now + HOT_HOLD, rescan_since(ev_ts_ns), true);
            }
            return HotState::JustDowngraded(dir, n, pkg);
        }
        HotState::Normal
    }

    /// Known state of a path.
    pub fn entry(&self, path: &str) -> Option<Entry> {
        self.state.get(path)
    }

    /// The path – or, for temporary names of package management (`x.dpkg-new`, rpm `x;1a2b3c4d`), its target –
    /// is known in the local
    /// state (for the package update window: under /lib/systemd only replacing known files counts)
    /// Event without a live process that arrives late (re-scan after an overflow, backlog): did the file change while
    /// a verified package manager was active? Compared via the file's ctime (0.9.6).
    fn late_pkg_change(&self, inp: &Input) -> bool {
        use std::os::unix::fs::MetadataExt;
        let late = inp.backend == Backend::Scan || inp.proc.as_ref().map_or(true, |p| p.gone);
        if !late || !matches!(inp.op, Op::Create | Op::Modify | Op::Rename | Op::Attrib) {
            return false;
        }
        let Ok(m) = std::fs::symlink_metadata(&inp.path) else { return false };
        let ctime = std::time::UNIX_EPOCH + Duration::from_secs(m.ctime().max(0) as u64);
        self.pkg_window.applied_at(&inp.path, self.known_or_pkg_temp(&inp.path), inp.proc.as_ref(), ctime)
    }

    fn known_or_pkg_temp(&self, path: &str) -> bool {
        if !(path.starts_with("/lib/systemd/") || path.starts_with("/usr/lib/systemd/")) {
            return true; // only relevant there – saves the state lookup
        }
        self.state.get(path).is_some() || crate::pkgwindow::pkg_temp_target(path).is_some_and(|t| self.state.get(t).is_some())
    }

    /// Number of known paths.
    pub fn known(&self) -> u64 {
        self.state.count()
    }

    fn read_content(&self, path: &str, mode: ContentMode, meta: &FileMeta) -> Option<Content> {
        if mode >= ContentMode::Redacted && meta.size <= self.policy.diff_limit_bytes {
            // O_NOFOLLOW + fstat; inode must match the metadata just read (otherwise swapped → do not read)
            let (data, ino) = content::read_limited_ino(path, self.policy.diff_limit_bytes).ok()??;
            if ino != meta.ino {
                return None;
            }
            self.stats.lock().unwrap().bytes_read += data.len() as u64;
            let raw_hex = hash::hash_bytes(self.algo, &data);
            let raw = hash_from_hex(&raw_hex);
            if !content::is_text(&data) {
                return Some(Content { raw, raw_hex, stored: None, masked: false });
            }
            // Default “masked” for all uploaded texts (security review H6); “full” without masking only
            // if the local policy explicitly disables it (redact_full = false)
            let (stored, masked) = if mode == ContentMode::Redacted || self.policy.redact_full {
                let r = redact::redact_path(path, &data);
                let m = r != data;
                (r, m)
            } else {
                (data, false)
            };
            let sh = hash_from_hex(&hash::hash_bytes(self.algo, &stored));
            Some(Content { raw, raw_hex, stored: Some((sh, stored)), masked })
        } else if mode >= ContentMode::Hash {
            if meta.size > LARGE_FILE && !self.large_due(path) {
                return None; // large file hashed recently: metadata only
            }
            let (h, n, ino) = hash::hash_file_nofollow(self.algo, path).ok()?;
            if ino != meta.ino {
                return None;
            }
            self.stats.lock().unwrap().bytes_read += n;
            Some(Content { raw: hash_from_hex(&h), raw_hex: h, stored: None, masked: false })
        } else {
            None
        }
    }

    /// Large file due for a full hash? Records the time when it is (bounded map, oldest entries dropped).
    fn large_due(&self, path: &str) -> bool {
        let mut m = self.large_hashed.lock().unwrap();
        if m.get(path).is_some_and(|t| t.elapsed() < LARGE_REHASH) {
            return false;
        }
        if m.len() >= 10_000 {
            m.retain(|_, t| t.elapsed() < LARGE_REHASH);
        }
        m.insert(path.to_string(), Instant::now());
        true
    }

    /// Returns true if an event was reported.
    pub fn process(&self, mut inp: Input) -> bool {
        // Process unknown when the file event was read (exited, and the proc connector thread had not yet recorded
        // its start – race in bursts of short-lived processes, ruhe test 26.11.: mkinitramfs `cp` storms): by now
        // the process memory usually knows it
        if let Some(p) = inp.proc.as_mut() {
            if p.gone && p.comm.is_none() {
                if let Some(r) = procinfo::late_recall(p.pid) {
                    *p = r;
                }
            }
        }
        // 0.9.13: the agent's own self-update seen without a process (inotify, scan after the restart)
        if inp.proc.is_none() {
            inp.proc = procinfo::own_update_writer(&inp.path);
        }
        if inp.op == Op::Exec {
            return self.exec(inp);
        }
        let mode = self.policy.mode_for(&inp.path);
        if mode == ContentMode::Ignore {
            // 0.9.15 (V4-01): PHP written into an ignored cache folder goes to the local check only (never transmitted)
            if let Some(c) = self.cache_code.as_ref() {
                if inp.backend != Backend::Scan && matches!(inp.op, Op::Create | Op::Modify | Op::Rename) && crate::policy::cache_code(&inp.path) {
                    let pkg = procinfo::is_package_manager(inp.proc.as_ref());
                    c.emit(&light_event(&inp, pkg.then(|| "pkg".to_string())));
                }
            }
            return false;
        }
        // Device files, pipes, sockets have no content that could be monitored
        // (otherwise every “> /dev/null” would be a MODIFY)
        if is_special(&inp.path) {
            return false;
        }
        // Hot directories (sessions, caches): only code files in real time,
        // the rest comes via the next scan. The scan itself is never throttled.
        // Origin with respect to package management – the same check as for individual events (below), also for the
        // aggregate event
        let origin = if procinfo::is_package_manager(inp.proc.as_ref()) {
            PkgOrigin::Pm
        } else if self.pkg_window.applies(&inp.path, self.known_or_pkg_temp(&inp.path), inp.proc.as_ref()) || self.late_pkg_change(&inp) {
            PkgOrigin::Window
        } else {
            PkgOrigin::None
        };
        if origin == PkgOrigin::Pm {
            self.pkg_window.saw_pm(); // keeps the package update window open (also for throttled events)
        }
        if let Some(w) = self.watch.as_ref() {
            if inp.backend != Backend::Scan && matches!(inp.op, Op::Create | Op::Modify | Op::Rename | Op::Delete) {
                w.emit(&light_event(&inp, (origin == PkgOrigin::Pm).then(|| "pkg".to_string())));
            }
        }
        // throw-away browser profiles: counted only (the ransomware watch above has seen the event already)
        if let Some(kind) = self.browser_profile_event(&inp) {
            // a deleted profile file the state knows (from a scan) must not come back as a deletion in the next scan
            if inp.op == Op::Delete && self.state.get(&inp.path).is_some() {
                self.state.remove(&inp.path);
            }
            self.stats.lock().unwrap().browser_profile += 1;
            self.browser.lock().unwrap_or_else(|e| e.into_inner()).entry(kind).or_insert((0, Instant::now())).0 += 1;
            return false;
        }
        if inp.backend != Backend::Scan && inp.op != Op::Overflow {
            match self.hot_check(&inp.path, origin, inp.first_ts_ns) {
                HotState::Normal => {}
                HotState::Skip => return false,
                HotState::JustDowngraded(dir, n, pkg) => {
                    let mut note = format!("hot_dir_downgraded,events_per_min={n},hold_s={}", HOT_HOLD.as_secs());
                    if dir.ends_with("/.next") {
                        note.push_str(",build_output");
                    }
                    if let Some(p) = pkg {
                        note.push(',');
                        note.push_str(p);
                    }
                    self.finish(Event {
                        ts_ns: crate::now_ns(),
                        first_ts_ns: inp.first_ts_ns,
                        backend: inp.backend,
                        op: Op::Overflow,
                        path: dir,
                        old_path: None,
                        pid: inp.proc.as_ref().map(|p| p.pid),
                        exe: inp.proc.as_ref().and_then(|p| p.exe.clone()),
                        comm: inp.proc.as_ref().and_then(|p| p.comm.clone()),
                        proc_chain: inp.proc.as_ref().map(|p| p.chain.clone()).unwrap_or_default(),
                        mode: Some("meta".into()),
                        base_hash: None,
                        new_hash: None,
                        diff_lines: None,
                        diff_bytes: None,
                        meta: None,
                        note: Some(note),
                        diff: None,
                        patch: None,
                        content: None,
                        stored_hash: None,
                    });
                    return true;
                }
            }
        }
        let mut ev = Event {
            ts_ns: crate::now_ns(),
            first_ts_ns: inp.first_ts_ns,
            backend: inp.backend,
            op: inp.op,
            path: inp.path.clone(),
            old_path: inp.old_path.clone(),
            pid: inp.proc.as_ref().map(|p| p.pid),
            exe: inp.proc.as_ref().and_then(|p| p.exe.clone()),
            comm: inp.proc.as_ref().and_then(|p| p.comm.clone()),
            proc_chain: inp.proc.as_ref().map(|p| p.chain.clone()).unwrap_or_default(),
            mode: Some(mode.as_str().to_string()),
            base_hash: None,
            new_hash: None,
            diff_lines: None,
            diff_bytes: None,
            meta: None,
            note: inp.note.clone(),
            diff: None,
            patch: None,
            content: None,
            stored_hash: None,
        };
        let mut notes: Vec<String> = ev.note.take().into_iter().collect();
        if inp.proc.as_ref().is_some_and(|p| p.gone) {
            notes.push("proc_gone".into());
        }
        if origin == PkgOrigin::Pm {
            // executable verified (root-owned package program), not just the name
            notes.push("pkg".into());
        } else if origin == PkgOrigin::Window || (inp.op == Op::Overflow && self.pkg_window.active()) {
            // without (complete) process mapping: temporal correlation with dpkg/rpm/apk activity – also with
            // fanotify, because short-lived dpkg helpers (mv, tzdata.postinst) have often already exited at evaluation time
            // and the rescan after a queue overflow has no process at all (test run: apt-get upgrade).
            // Tampered programs are still detected: comparison with the official package hashes (refcheck).
            // Since H5 only without a live process mapping, only for a real package manager, never for persistence paths.
            notes.push("pkg".into());
            notes.push("pkg_window".into());
        }
        if let Some(l) = self.deploy.as_ref().and_then(|d| d.label_for(&inp.path)) {
            notes.push(format!("deploy:{l}"));
        }
        let prev = self.state.get(&inp.path);

        let Some(meta) = FileMeta::from_path(&inp.path) else {
            // File does not exist (any more)
            // Short-lived temp files (mktemp, curl, package managers, databases): created and already gone, never
            // seen before – not a finding, just noise (real case: thousands per hour). If the process itself starts from
            // a temp directory, it is still reported.
            // likewise the deletion of a never-reported temp file
            if matches!(inp.op, Op::Create | Op::Modify | Op::Attrib | Op::Delete)
                && prev.is_none()
                && is_temp_path(&inp.path)
                && !inp.proc.as_ref().and_then(|p| p.exe.as_deref()).is_some_and(is_temp_path)
            {
                self.stats.lock().unwrap().temp_gone += 1;
                return false;
            }
            if inp.op != Op::Delete && inp.op != Op::Overflow {
                notes.push(format!("gone_after_{:?}", inp.op).to_lowercase());
            }
            if inp.op != Op::Overflow {
                ev.op = Op::Delete;
            }
            ev.base_hash = prev.as_ref().and_then(|p| p.stored.as_ref().map(hx));
            if prev.is_some() {
                self.state.remove(&inp.path);
            }
            ev.note = join(notes);
            if origin == PkgOrigin::Pm && self.collect_pkg(&ev) {
                return true;
            }
            self.finish(ev);
            return true;
        };
        if ev.op == Op::Delete {
            // File was deleted and recreated (temp+rename pattern)
            ev.op = Op::Modify;
            notes.push("recreated".into());
        }
        let is_reg = meta.mode & libc::S_IFMT == libc::S_IFREG;
        let is_link = meta.mode & libc::S_IFMT == libc::S_IFLNK;
        // Empty, non-executable new file in a temp directory (mktemp): neither report nor record. If it
        // gets content and persists, it arrives with the write as a new file; if it is deleted right away,
        // that is dropped too (real case: a monitoring cron job with mktemp + curl, ~30 000 reports a day).
        if ev.op == Op::Create
            && prev.is_none()
            && is_reg
            && meta.size == 0
            && meta.mode & 0o111 == 0
            && is_temp_path(&inp.path)
            && !inp.proc.as_ref().and_then(|p| p.exe.as_deref()).is_some_and(is_temp_path)
        {
            self.stats.lock().unwrap().temp_gone += 1;
            return false;
        }

        if is_link {
            if let Some(t) = link_target(&inp.path) {
                let h = link_hash(&t);
                let unchanged = prev.as_ref().is_some_and(|p| p.hash == h);
                if unchanged && matches!(ev.op, Op::Modify | Op::Create | Op::Rename) {
                    ev.op = Op::WriteNochange;
                }
                notes.push(format!("symlink -> {t}"));
                ev.new_hash = Some(hx(&h));
                self.state.put(&inp.path, Entry { hash: h, stored: None, meta: meta.clone() });
            }
        } else if is_reg && mode >= ContentMode::Hash {
            if let Some(c) = self.read_content(&inp.path, mode, &meta) {
                let unchanged = prev.as_ref().is_some_and(|p| p.hash == c.raw);
                if unchanged && matches!(ev.op, Op::Modify | Op::Create | Op::Rename) {
                    let meta_changed = prev.as_ref().is_some_and(|p| !same_attrs(&p.meta, &meta));
                    ev.op = if meta_changed { Op::Attrib } else { Op::WriteNochange };
                }
                let mut stored_hash = prev.as_ref().and_then(|p| p.stored);
                if let Some((sh, data)) = &c.stored {
                    let base = prev.as_ref().and_then(|p| p.stored);
                    ev.base_hash = base.as_ref().map(hx);
                    if base.as_ref() == Some(sh) && !unchanged && prev.is_some() {
                        // Only masked values (e.g. password) changed: report, without the value
                        notes.push("secret_value_changed".into());
                    }
                    if base.as_ref() != Some(sh) {
                        match base.and_then(|b| self.state.blob_get(&b)) {
                            Some(base_data) => {
                                let d = diff::make_patch(&base_data, data);
                                ev.diff_lines = Some(d.changed_lines);
                                ev.diff_bytes = Some(d.patch.len() as u32);
                                self.stats.lock().unwrap().diffs += 1;
                                if self.verify_patch {
                                    let ok = diff::apply_patch(&base_data, &d.patch)
                                        .map(|r| hash_from_hex(&hash::hash_bytes(self.algo, &r)) == *sh)
                                        .unwrap_or(false);
                                    if !ok {
                                        notes.push("patch_verify_failed".into());
                                        self.stats.lock().unwrap().verify_failed += 1;
                                    }
                                }
                                if self.emit_diff {
                                    ev.diff = Some(String::from_utf8_lossy(&d.patch).chars().take(4000).collect());
                                }
                                ev.patch = Some(d.patch);
                            }
                            None => {
                                notes.push("no_base".into());
                                self.stats.lock().unwrap().no_base += 1;
                                if self.emit_diff {
                                    ev.diff = Some(String::from_utf8_lossy(data).chars().take(4000).collect());
                                }
                                ev.content = Some(data.clone());
                            }
                        }
                        if self.state.blob_put(sh, data) {
                            stored_hash = Some(*sh);
                        } else {
                            // Budget exhausted: no base for the next diff
                            // (in the product: request the base from the central server)
                            notes.push("cache_full".into());
                            self.stats.lock().unwrap().cache_full += 1;
                            stored_hash = None;
                        }
                    }
                    if mode == ContentMode::Redacted || c.masked {
                        notes.push("redacted".into());
                    }
                    ev.stored_hash = Some(hx(sh));
                } else {
                    stored_hash = None;
                    if mode >= ContentMode::Redacted {
                        notes.push("binary_or_large".into());
                    }
                }
                ev.new_hash = Some(c.raw_hex.clone());
                self.remember(&inp.path, mode, &c.raw);
                self.state.put(&inp.path, Entry { hash: c.raw, stored: stored_hash, meta: meta.clone() });
            }
        } else if let Some(p) = &prev {
            if ev.op == Op::Modify && same_attrs(&p.meta, &meta) && p.meta.size == meta.size {
                ev.op = Op::WriteNochange;
            }
        }
        if meta.is_suid_sgid() {
            notes.push("suid_sgid".into());
        }
        if meta.caps.is_some() {
            notes.push("file_caps".into());
        }
        // 0.9.22 F4: file in a freshly created Docker/Podman image layer (pull/build) – the central server reports
        // `container_layer_new` (info) instead of `binary_changed`; only a stat of the layer dir, only below overlay roots
        if matches!(ev.op, Op::Create | Op::Modify | Op::Rename) && crate::container::in_new_image_layer(&inp.path) {
            notes.push("layer_new".into());
        }
        // without a verified package process or update window: compare a new/changed system file with the package
        // database
        // (e.g. only found by the periodic scan after an automatic update)
        if is_reg
            && matches!(ev.op, Op::Create | Op::Modify | Op::Rename)
            && !notes.iter().any(|n| n == "pkg")
            && crate::pkgverify::in_scope(&inp.path)
            && crate::pkgverify::from_package(&inp.path)
        {
            notes.push("pkg".into());
            notes.push("pkg_verified".into());
        }
        ev.meta = Some(meta);
        ev.note = join(notes);
        if ev.op == Op::WriteNochange && (inp.quiet_nochange || !crate::policy::Policy::nochange_relevant(&inp.path)) {
            return false; // state is updated, no event (only timestamps or a non-critical file)
        }
        if origin == PkgOrigin::Pm && self.collect_pkg(&ev) {
            return true;
        }
        self.finish(ev);
        true
    }

    /// Trial run “real-time protection”: report program start (with checksum of the executable), state stays
    /// untouched
    fn exec(&self, inp: Input) -> bool {
        const MAX_HASH: u64 = 64 << 20;
        let meta = FileMeta::from_path(&inp.path);
        let hash = meta
            .as_ref()
            .filter(|m| m.mode & libc::S_IFMT == libc::S_IFREG && m.size <= MAX_HASH)
            .and_then(|_| hash::hash_file_nofollow(Algo::Sha256, &inp.path).ok())
            .map(|(h, _, _)| h);
        // started by verified package management (dpkg-preconfigure runs tzdata.config from /tmp during
        // unattended-upgrades): mark it, real-time protection would never block that
        let note = if procinfo::is_package_manager(inp.proc.as_ref()) {
            Some(inp.note.map_or_else(|| "pkg".to_string(), |n| format!("{n},pkg")))
        } else {
            inp.note
        };
        self.finish(Event {
            ts_ns: inp.ts_ns,
            first_ts_ns: inp.first_ts_ns,
            backend: inp.backend,
            op: Op::Exec,
            path: inp.path,
            old_path: None,
            pid: inp.proc.as_ref().map(|p| p.pid),
            exe: inp.proc.as_ref().and_then(|p| p.exe.clone()),
            comm: inp.proc.as_ref().and_then(|p| p.comm.clone()),
            proc_chain: inp.proc.as_ref().map(|p| p.chain.clone()).unwrap_or_default(),
            mode: Some("meta".into()),
            base_hash: None,
            new_hash: hash,
            diff_lines: None,
            diff_bytes: None,
            meta,
            note,
            diff: None,
            patch: None,
            content: None,
            stored_hash: None,
        });
        true
    }

    /// Package installation by a verified package manager (0.9.6): the state (hashes) is already updated; instead of one
    /// message per file the change is counted per folder and sent as one summary (`flush_pkg_summary`). Kernel headers
    /// alone are ~30 000 files – they used to fill the backlog and delay real detections by minutes.
    /// Never for critical paths (/etc, persistence, code/scripts, temp folders) or deploys: those stay individual events.
    fn collect_pkg(&self, ev: &Event) -> bool {
        if crate::debounce::critical(&ev.path) || crate::pkgwindow::is_persistence(&ev.path) || ev.op == Op::Overflow
            || ev.note.as_deref().is_some_and(|n| n.contains("deploy:"))
        {
            return false;
        }
        let mut s = self.pkg_summary.lock().unwrap_or_else(|e| e.into_inner());
        s.add(&ev.path);
        true
    }

    /// Send the collected package summaries once the installation is quiet for 10 s (or after 60 s at the latest).
    /// Called regularly by the monitor; `force` on shutdown.
    pub fn flush_pkg_summary(&self, force: bool) {
        self.flush_browser(force);
        let groups = {
            let mut s = self.pkg_summary.lock().unwrap_or_else(|e| e.into_inner());
            if !s.due(force) {
                return;
            }
            std::mem::take(&mut *s).groups
        };
        let now = crate::now_ns();
        for (dir, (n, samples)) in groups {
            self.finish(Event {
                ts_ns: now,
                first_ts_ns: now,
                backend: Backend::Fanotify,
                op: Op::Modify,
                path: dir,
                old_path: None,
                pid: None,
                exe: None,
                comm: None,
                proc_chain: Vec::new(),
                mode: None,
                base_hash: None,
                new_hash: None,
                diff_lines: Some(n),
                diff_bytes: None,
                meta: None,
                note: Some(format!("pkg,pkg_summary,files={n}{}", if samples.is_empty() { String::new() } else { format!(",e.g.={}", samples.join("|")) })),
                diff: None,
                patch: None,
                content: None,
                stored_hash: None,
            });
        }
    }

    fn finish(&self, ev: Event) {
        self.stats.lock().unwrap().events += 1;
        self.sink.emit(&ev);
    }
}

/// Package changes collected per folder (first three path components, e.g. /usr/src/linux-headers-6.8.0-51)
#[derive(Default)]
struct PkgSummary {
    groups: HashMap<String, (u32, Vec<String>)>,
    first: Option<Instant>,
    last: Option<Instant>,
}

impl PkgSummary {
    const MAX_GROUPS: usize = 200;

    fn add(&mut self, path: &str) {
        let now = Instant::now();
        self.first.get_or_insert(now);
        self.last = Some(now);
        let parts: Vec<&str> = path.trim_start_matches('/').splitn(4, '/').collect();
        let mut dir = format!("/{}", parts[..parts.len().saturating_sub(1).clamp(1, 3)].join("/"));
        if !self.groups.contains_key(&dir) && self.groups.len() >= Self::MAX_GROUPS {
            dir = "/".into();
        }
        let e = self.groups.entry(dir).or_default();
        e.0 += 1;
        if e.1.len() < 3 {
            e.1.push(path.rsplit('/').next().unwrap_or(path).chars().take(80).collect());
        }
    }

    fn due(&self, force: bool) -> bool {
        !self.groups.is_empty()
            && (force
                || self.last.is_some_and(|t| t.elapsed() >= Duration::from_secs(10))
                || self.first.is_some_and(|t| t.elapsed() >= Duration::from_secs(60)))
    }
}

fn same_attrs(a: &FileMeta, b: &FileMeta) -> bool {
    a.mode == b.mode && a.uid == b.uid && a.gid == b.gid && a.caps == b.caps
}

fn join(v: Vec<String>) -> Option<String> {
    if v.is_empty() {
        None
    } else {
        Some(v.join(","))
    }
}

fn link_target(path: &str) -> Option<String> {
    std::fs::read_link(path).ok().map(|t| t.to_string_lossy().into_owned())
}

/// “Hash” of a symlink = hash of its target.
fn link_hash(target: &str) -> [u8; 32] {
    hash_from_hex(&hash::hash_bytes(Algo::Sha256, format!("link:{target}").as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkg_summary_groups_by_folder() {
        let mut s = PkgSummary::default();
        for i in 0..500 {
            s.add(&format!("/usr/src/linux-headers-6.8.0-51/include/linux/f{i}.h"));
        }
        s.add("/usr/bin/gcc");
        s.add("/opt/tool");
        assert_eq!(s.groups["/usr/src/linux-headers-6.8.0-51"].0, 500);
        assert_eq!(s.groups["/usr/src/linux-headers-6.8.0-51"].1.len(), 3, "at most 3 examples");
        assert_eq!(s.groups["/usr/bin"].0, 1);
        assert_eq!(s.groups["/opt"].0, 1);
        assert!(!s.due(false), "installation still running");
        assert!(s.due(true));
        // bounded number of groups
        let mut s = PkgSummary::default();
        for i in 0..1000 {
            s.add(&format!("/usr/share/p{i}/x/y"));
        }
        assert!(s.groups.len() <= PkgSummary::MAX_GROUPS + 1);
    }

    fn input(path: &str) -> Input {
        Input {
            ts_ns: 0,
            first_ts_ns: 0,
            backend: Backend::Fanotify,
            op: Op::Modify,
            path: path.into(),
            old_path: None,
            proc: None,
            note: None,
            quiet_nochange: false,
        }
    }

    #[test]
    fn large_files_are_rehashed_at_most_hourly() {
        let dir = tempfile::tempdir().unwrap();
        let st = State::open(&dir.path().join("s.redb").to_string_lossy(), 4, 1 << 20).unwrap();
        let sink = JsonlSink::open(Some(&dir.path().join("e.jsonl").to_string_lossy())).unwrap();
        let p = Processor::new(Arc::new(Policy::default_policy()), st, Box::new(sink), Algo::Sha256);
        let big = dir.path().join("big.log");
        std::fs::File::create(&big).unwrap().set_len(LARGE_FILE + 1).unwrap(); // sparse: fast to create
        let path = big.to_string_lossy().to_string();
        let meta = FileMeta::from_path(&path).unwrap();
        assert!(p.read_content(&path, ContentMode::Hash, &meta).is_some(), "first time: full hash");
        assert!(p.read_content(&path, ContentMode::Hash, &meta).is_none(), "within the hour: metadata only");
        let small = dir.path().join("small.log");
        std::fs::write(&small, b"x").unwrap();
        let sp = small.to_string_lossy().to_string();
        let sm = FileMeta::from_path(&sp).unwrap();
        assert!(p.read_content(&sp, ContentMode::Hash, &sm).is_some() && p.read_content(&sp, ContentMode::Hash, &sm).is_some(), "small files always");
    }

    #[test]
    fn hot_dir_is_downgraded_but_code_is_not() {
        let dir = tempfile::tempdir().unwrap();
        let st = State::open(&dir.path().join("s.redb").to_string_lossy(), 4, 1 << 20).unwrap();
        let sink = JsonlSink::open(Some(&dir.path().join("e.jsonl").to_string_lossy())).unwrap();
        let p = Processor::new(Arc::new(Policy::default_policy()), st, Box::new(sink), Algo::Sha256);
        let mut emitted = 0;
        for i in 0..300 {
            if p.process(input(&format!("/srv/hot/item_{i}"))) {
                emitted += 1;
            }
        }
        // 200 normal + 1 downgrade report, silent afterwards
        assert_eq!(emitted, HOT_PER_MIN as usize + 1);
        assert!(p.stats.lock().unwrap().hot_skipped >= 99);
        // Code file in the same directory is still processed
        assert!(p.process(input("/srv/hot/shell.php")));
        let log = std::fs::read_to_string(dir.path().join("e.jsonl")).unwrap();
        assert!(log.contains("hot_dir_downgraded"));
        // PHP control file, SSH keys and templates count as code
        for f in [".user.ini", "authorized_keys", "shop.twig", "header.tpl"] {
            assert!(p.process(input(&format!("/srv/hot/{f}"))), "{f}");
        }
        // Rescan of the directory is scheduled (due after the downgrade ends)
        assert!(p.take_due_rescans().is_empty());
        p.hot_rescan.lock().unwrap().values_mut().for_each(|u| u.0 = Instant::now());
        let due = p.take_due_rescans();
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].0, "/srv/hot");
        assert!(p.take_due_rescans().is_empty(), "only once");
    }

    #[test]
    fn next_build_is_one_hot_dir_without_rescan() {
        assert_eq!(build_root("/users/www/app/.next/server/chunks/ssr/a.js").as_deref(), Some("/users/www/app/.next"));
        assert_eq!(build_root("/users/www/app/.next/static/chunks/b.js").as_deref(), Some("/users/www/app/.next"));
        assert_eq!(build_root("/users/www/app/.next/BUILD_ID"), None);
        assert_eq!(build_root("/users/www/app/public/x.js"), None);
        let dir = tempfile::tempdir().unwrap();
        let st = State::open(&dir.path().join("s.redb").to_string_lossy(), 4, 1 << 20).unwrap();
        let evs = Arc::new(Mutex::new(Vec::new()));
        let p = Processor::new(Arc::new(Policy::default_policy()), st, Box::new(Collect(evs.clone())), Algo::Sha256);
        // a build writes .js files (code) into many subdirectories
        let mut emitted = 0;
        for i in 0..600 {
            let sub = ["server/app", "server/chunks/ssr", "static/chunks", "static/css"][i % 4];
            if p.process(input(&format!("/srv/app/.next/{sub}/f{i}.js"))) {
                emitted += 1;
            }
        }
        assert_eq!(emitted, HOT_PER_MIN as usize + 1, "200 individually + 1 summary report, then silent – also for code");
        let evs = evs.lock().unwrap();
        let hot: Vec<_> = evs.iter().filter(|e| e.note.as_deref().is_some_and(|n| n.starts_with("hot_dir_downgraded"))).collect();
        assert_eq!(hot.len(), 1);
        assert_eq!(hot[0].path, "/srv/app/.next");
        assert!(hot[0].note.as_deref().unwrap().contains("build_output"));
        // no rescan of the build output
        p.hot_rescan.lock().unwrap().values_mut().for_each(|u| u.0 = Instant::now());
        assert!(p.take_due_rescans().is_empty());
        // Code outside the build output in the same project is still reported individually
        drop(evs);
        assert!(p.process(input("/srv/app/public/shell.php")));
    }

    struct Collect(Arc<Mutex<Vec<Event>>>);
    impl Sink for Collect {
        fn emit(&self, e: &Event) {
            self.0.lock().unwrap().push(e.clone());
        }
    }

    /// 0.9.15 (V4-01): PHP in an ignored cache folder reaches the local check, never the transmission; other ignored
    /// files reach neither
    #[test]
    fn cache_code_goes_to_local_check_only() {
        let dir = tempfile::tempdir().unwrap();
        let st = State::open(&dir.path().join("s.redb").to_string_lossy(), 4, 1 << 20).unwrap();
        let sent = Arc::new(Mutex::new(Vec::new()));
        let local = Arc::new(Mutex::new(Vec::new()));
        let mut p = Processor::new(Arc::new(Policy::default_policy()), st, Box::new(Collect(sent.clone())), Algo::Sha256);
        p.cache_code = Some(Box::new(Collect(local.clone())));
        for path in ["/var/www/shop/var/cache/prod_x/twig/ab/x.php", "/var/www/wp/wp-content/cache/page/x.php", "/var/www/shop/var/cache/prod_x/pools/x.cache",
            "/var/log/nginx/x.php.log"] {
            assert!(!p.process(input(path)), "{path}");
        }
        let mut scan = input("/var/www/shop/var/cache/prod_x/y.php");
        scan.backend = Backend::Scan;
        p.process(scan);
        assert!(sent.lock().unwrap().is_empty(), "nothing transmitted");
        let l: Vec<String> = local.lock().unwrap().iter().map(|e| e.path.clone()).collect();
        assert_eq!(l, vec!["/var/www/shop/var/cache/prod_x/twig/ab/x.php", "/var/www/wp/wp-content/cache/page/x.php"]);
        assert!(crate::policy::cache_code("/srv/app/var/cache/dev/Container.PHP") && !crate::policy::cache_code("/srv/app/var/cache/x.js"));
    }

    /// Throw-away browser profiles (0.9.15): only counted, with the RB-5 guard rails
    #[test]
    fn browser_profiles_are_summarized_with_guard_rails() {
        assert_eq!(browser_profile_kind("/tmp/playwright_chromiumdev_profile-AbC123/Default/Preferences"), Some("/tmp/playwright_*"));
        assert_eq!(browser_profile_kind("/tmp/puppeteer_dev_chrome_profile-W6xvAi/Default/History"), Some("/tmp/puppeteer_*"));
        assert_eq!(browser_profile_kind("/tmp/.org.chromium.Chromium.x1Y2z3/SingletonCookie"), Some("/tmp/.org.chromium.*"));
        assert_eq!(browser_profile_kind("/root/.cache/ms-playwright/chromium-1091/INSTALLATION_COMPLETE"), Some("~/.cache/ms-playwright"));
        assert_eq!(browser_profile_kind("/home/dev/.cache/puppeteer/chrome/x"), Some("~/.cache/puppeteer"));
        for p in ["/tmp/playwright_x", "/tmp/playwright_/x", "/tmp/playwright-transform-cache-0/a", "/tmp/evil/playwright_x/a",
            "/home/dev/.cache/other/x", "/home/.cache/ms-playwright/x", "/var/www/tmp/playwright_x/a"] {
            assert_eq!(browser_profile_kind(p), None, "{p}");
        }

        let dir = tempfile::tempdir().unwrap();
        let st = State::open(&dir.path().join("s.redb").to_string_lossy(), 4, 1 << 20).unwrap();
        let evs = Arc::new(Mutex::new(Vec::new()));
        let p = Processor::new(Arc::new(Policy::default_policy()), st, Box::new(Collect(evs.clone())), Algo::Sha256);
        let browser = Some(ProcInfo { pid: 9, comm: Some("chrome-headless".into()), exe: Some("/root/.cache/ms-playwright/chromium_headless_shell-1169/chrome-linux/headless_shell".into()),
            chain: vec!["chrome-headless".into(), "node".into(), "cron".into()], ..Default::default() });
        let node = Some(ProcInfo { pid: 8, comm: Some("node".into()), exe: Some("/usr/bin/node".into()), chain: vec!["node".into(), "cron".into()], ..Default::default() });
        let fake = Some(ProcInfo { pid: 7, comm: Some("chrome".into()), exe: Some("/tmp/chrome".into()), chain: vec!["chrome".into(), "bash".into()], ..Default::default() });
        let prof = "/tmp/playwright_chromiumdev_profile-AbC123/Default";
        let ev = |path: &str, op: Op, proc: &Option<ProcInfo>| Input { op, proc: proc.clone(), ..input(path) };
        // counted: browser writes profile files, anyone deletes non-code files
        assert!(p.browser_profile_event(&ev(&format!("{prof}/Preferences"), Op::Create, &browser)).is_some());
        assert!(p.browser_profile_event(&ev(&format!("{prof}/Cookies-journal"), Op::Modify, &browser)).is_some());
        assert!(p.browser_profile_event(&ev(&format!("{prof}/Preferences"), Op::Delete, &node)).is_some());
        // full events: code files, other writers, a "chrome" from /tmp, scans, renames from outside, program starts
        assert!(p.browser_profile_event(&ev(&format!("{prof}/payload.sh"), Op::Create, &browser)).is_none());
        assert!(p.browser_profile_event(&ev(&format!("{prof}/libx.so.1"), Op::Delete, &node)).is_none());
        assert!(p.browser_profile_event(&ev(&format!("{prof}/Preferences"), Op::Create, &node)).is_none());
        assert!(p.browser_profile_event(&ev(&format!("{prof}/Preferences"), Op::Create, &fake)).is_none());
        assert!(p.browser_profile_event(&ev(&format!("{prof}/Preferences"), Op::Create, &None)).is_none());
        assert!(p.browser_profile_event(&Input { backend: Backend::Scan, ..ev(&format!("{prof}/Preferences"), Op::Create, &browser) }).is_none());
        assert!(p.browser_profile_event(&Input { old_path: Some("/tmp/x.bin".into()), ..ev(&format!("{prof}/x.bin"), Op::Rename, &browser) }).is_none());
        assert!(p.browser_profile_event(&ev(&format!("{prof}/x"), Op::Exec, &browser)).is_none());

        // processing: 50 events → nothing individually, one summary on flush
        for i in 0..50 {
            p.process(ev(&format!("{prof}/Cache_{i}"), Op::Create, &browser));
        }
        assert!(evs.lock().unwrap().is_empty());
        p.flush_pkg_summary(false);
        assert!(evs.lock().unwrap().is_empty(), "summary at most hourly");
        p.flush_pkg_summary(true);
        let e = evs.lock().unwrap();
        assert_eq!(e.len(), 1);
        assert_eq!((e[0].op, e[0].path.as_str(), e[0].diff_lines), (Op::Overflow, "/tmp/playwright_*", Some(50)));
        assert!(e[0].note.as_deref().unwrap().contains("browser_profile"));
        assert_eq!(p.stats.lock().unwrap().browser_profile, 50);
    }

    /// Re-check after a downgrade remembers the wall-clock start of the throttled period; a later spill in the same
    /// directory can only move it back (0.9.8)
    #[test]
    fn hot_rescan_records_since() {
        let dir = tempfile::tempdir().unwrap();
        let st = State::open(&dir.path().join("s.redb").to_string_lossy(), 4, 1 << 20).unwrap();
        let p = Processor::new(Arc::new(Policy::default_policy()), st, Box::new(Collect(Arc::new(Mutex::new(Vec::new())))), Algo::Sha256);
        for i in 0..300 {
            p.process(input(&format!("/srv/hot/item_{i}")));
        }
        let expect = SystemTime::now() - RESCAN_MARGIN;
        let since = p.hot_rescan.lock().unwrap()["/srv/hot"].1;
        let diff = since.duration_since(expect).unwrap_or_else(|e| e.duration());
        assert!(diff < Duration::from_secs(5), "since ≈ now − 120 s");
        // spill with an older event (backlog): since moves back, the due time stays
        let due_before = p.hot_rescan.lock().unwrap()["/srv/hot"].0;
        let old_ts = crate::now_ns() - 1000 * 1_000_000_000;
        p.spill(&crate::event::RawEvent { ts_ns: old_ts, backend: Backend::Fanotify, op: Op::Modify, path: "/srv/hot/x".into(), old_path: None, proc: None, note: None });
        let (due_after, since2) = p.hot_rescan.lock().unwrap()["/srv/hot"];
        assert_eq!(due_after, due_before);
        assert!(since2 < since && since2 <= UNIX_EPOCH + Duration::from_nanos(old_ts as u64) - RESCAN_MARGIN);
        // a newer spill does not move it forward
        p.spill(&crate::event::RawEvent { ts_ns: crate::now_ns(), backend: Backend::Fanotify, op: Op::Modify, path: "/srv/hot/y".into(), old_path: None, proc: None, note: None });
        assert_eq!(p.hot_rescan.lock().unwrap()["/srv/hot"].1, since2);
        // spill in a new folder: 60 s, own since
        p.spill(&crate::event::RawEvent { ts_ns: crate::now_ns(), backend: Backend::Fanotify, op: Op::Modify, path: "/srv/other/z".into(), old_path: None, proc: None, note: None });
        p.hot_rescan.lock().unwrap().values_mut().for_each(|u| u.0 = Instant::now());
        let due = p.take_due_rescans();
        assert_eq!(due.iter().map(|d| d.0.as_str()).collect::<Vec<_>>(), vec!["/srv/hot", "/srv/other"]);
        assert_eq!(due[0].1, since2);
    }

    /// Versioned shared libraries are code: never skipped in a hot directory (0.9.8)
    #[test]
    fn versioned_lib_is_code() {
        for l in ["/usr/lib/x86_64-linux-gnu/libevil.so.1", "/usr/lib/x86_64-linux-gnu/libstdc++.so.6.0.33", "/lib64/ld-linux-x86-64.so.2"] {
            assert!(is_code(l), "{l}");
            assert!(crate::debounce::critical(l), "{l}");
        }
        assert!(!is_versioned_lib("/srv/x.so.d/readme.txt"), "directory names do not count");
        assert!(!is_versioned_lib("/srv/.so.1"));
        let dir = tempfile::tempdir().unwrap();
        let st = State::open(&dir.path().join("s.redb").to_string_lossy(), 4, 1 << 20).unwrap();
        let p = Processor::new(Arc::new(Policy::default_policy()), st, Box::new(Collect(Arc::new(Mutex::new(Vec::new())))), Algo::Sha256);
        for i in 0..300 {
            p.process(input(&format!("/srv/hot/item_{i}")));
        }
        let skipped = p.stats.lock().unwrap().hot_skipped;
        let foreign = ProcInfo { pid: 4242, exe: Some("/usr/bin/php-fpm".into()), comm: Some("php-fpm".into()), chain: vec!["php-fpm".into()], gone: false, pkg: false };
        assert!(p.process(Input { proc: Some(foreign), ..input("/srv/hot/libevil.so.1") }), "processed in real time");
        assert_eq!(p.stats.lock().unwrap().hot_skipped, skipped);
    }

    /// Re-check primes only unknown files that did not change since `since`
    #[test]
    fn prime_if_older_only_for_unchanged_files() {
        let dir = tempfile::tempdir().unwrap();
        let st = State::open(&dir.path().join("s.redb").to_string_lossy(), 4, 1 << 20).unwrap();
        let p = Processor::new(Arc::new(Policy::default_policy()), st, Box::new(Collect(Arc::new(Mutex::new(Vec::new())))), Algo::Sha256);
        let f = dir.path().join("lib.so.1");
        std::fs::write(&f, b"x").unwrap();
        let path = f.to_string_lossy().to_string();
        assert!(!p.prime_if_older(&path, crate::now_ns() - 10_000_000_000), "changed after since");
        assert!(p.entry(&path).is_none());
        assert!(p.prime_if_older(&path, crate::now_ns() + 10_000_000_000));
        assert!(p.entry(&path).is_some());
    }

    /// The watch hook (ransomware detection) sees every event, also after the directory was throttled
    #[test]
    fn watch_sees_events_past_the_hot_throttle() {
        let dir = tempfile::tempdir().unwrap();
        let st = State::open(&dir.path().join("s.redb").to_string_lossy(), 4, 1 << 20).unwrap();
        let sink = JsonlSink::open(Some(&dir.path().join("e.jsonl").to_string_lossy())).unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let mut p = Processor::new(Arc::new(Policy::default_policy()), st, Box::new(sink), Algo::Sha256);
        p.watch = Some(Box::new(Collect(seen.clone())));
        for i in 0..300 {
            p.process(Input { op: Op::Rename, old_path: Some(format!("/srv/hot/item_{i}")), ..input(&format!("/srv/hot/item_{i}.lockd")) });
        }
        assert_eq!(seen.lock().unwrap().len(), 300);
        assert!(p.stats.lock().unwrap().hot_skipped >= 99, "the throttle itself stays");
    }

    /// Aggregate event “hot directory” carries `pkg` only if all write accesses came from the **verified**
    /// package manager
    #[test]
    fn hot_dir_event_carries_verified_pkg_marker() {
        let proc = |name: &str, pkg: bool| ProcInfo { pid: 4242, exe: Some(format!("/usr/bin/{name}")), comm: Some(name.into()), chain: vec![name.into()], gone: false, pkg };
        let run = |writer: &dyn Fn(usize) -> Option<ProcInfo>| -> Option<String> {
            let dir = tempfile::tempdir().unwrap();
            let st = State::open(&dir.path().join("s.redb").to_string_lossy(), 4, 1 << 20).unwrap();
            let evs = Arc::new(Mutex::new(Vec::new()));
            let p = Processor::new(Arc::new(Policy::default_policy()), st, Box::new(Collect(evs.clone())), Algo::Sha256);
            for i in 0..(HOT_PER_MIN as usize + 5) {
                p.process(Input { proc: writer(i), ..input(&format!("/srv/hot/item_{i}")) });
            }
            let evs = evs.lock().unwrap();
            let hot: Vec<_> = evs.iter().filter(|e| e.note.as_deref().is_some_and(|n| n.starts_with("hot_dir_downgraded"))).collect();
            assert_eq!(hot.len(), 1);
            hot[0].note.clone()
        };
        let has_pkg = |n: &Option<String>| n.as_deref().unwrap().split(',').any(|x| x == "pkg");
        // real (verified) dpkg
        let n = run(&|_| Some(proc("dpkg", true)));
        assert!(has_pkg(&n), "{n:?}");
        assert!(!n.as_deref().unwrap().contains("pkg_window"));
        // Webshell calls itself “dpkg” – the name alone does not count
        assert!(!has_pkg(&run(&|_| Some(proc("dpkg", false)))));
        // a foreign writer in the same window (last access, which triggers the downgrade) removes the marker
        assert!(!has_pkg(&run(&|i| Some(proc(if i == HOT_PER_MIN as usize { "php-fpm" } else { "dpkg" }, i != HOT_PER_MIN as usize)))));
        // … likewise in the middle
        assert!(!has_pkg(&run(&|i| Some(proc("dpkg", i != 17)))));
        // without a process and without a package update window: no marker
        assert!(!has_pkg(&run(&|_| None)));
    }

    /// Process unknown when the file event was read, recorded by the proc connector shortly after: the event gets
    /// name and chain from the process memory
    #[test]
    fn late_process_attribution_from_memory() {
        let dir = tempfile::tempdir().unwrap();
        let st = State::open(&dir.path().join("s.redb").to_string_lossy(), 4, 1 << 20).unwrap();
        let evs = Arc::new(Mutex::new(Vec::new()));
        let p = Processor::new(Arc::new(Policy::default_policy()), st, Box::new(Collect(evs.clone())), Algo::Sha256);
        crate::proctable::set_active(true);
        crate::proctable::insert(crate::proctable::Entry { pid: 950_002, ppid: 950_001, comm: "mkinitramfs".into(), ..Default::default() });
        crate::proctable::insert(crate::proctable::Entry { pid: 950_003, ppid: 950_002, comm: "cp".into(), exe: "/usr/bin/cp".into(), ..Default::default() });
        crate::proctable::on_exit(950_003);
        let gone = ProcInfo { pid: 950_003, gone: true, ..Default::default() };
        let f = dir.path().join("x.conf");
        std::fs::write(&f, b"a").unwrap();
        p.process(Input { proc: Some(gone), ..input(&f.to_string_lossy()) });
        let evs = evs.lock().unwrap();
        let e = evs.last().expect("event");
        assert_eq!(e.comm.as_deref(), Some("cp"));
        assert_eq!(e.proc_chain, vec!["cp".to_string(), "mkinitramfs".to_string()]);
    }

    /// Program start by verified package management carries `pkg` (trial run real-time protection)
    #[test]
    fn exec_by_package_manager_is_marked() {
        let dir = tempfile::tempdir().unwrap();
        let st = State::open(&dir.path().join("s.redb").to_string_lossy(), 4, 1 << 20).unwrap();
        let evs = Arc::new(Mutex::new(Vec::new()));
        let p = Processor::new(Arc::new(Policy::default_policy()), st, Box::new(Collect(evs.clone())), Algo::Sha256);
        let proc = |pkg: bool| ProcInfo { pid: 4243, exe: Some("/usr/bin/perl".into()), comm: Some("dpkg-preconfigu".into()),
            chain: vec!["dpkg-preconfigu".into(), "unattended-upgr".into()], gone: false, pkg };
        for pkg in [true, false] {
            p.process(Input { op: Op::Exec, proc: Some(proc(pkg)), note: Some("exec_shadow,exec_dir:/tmp".into()), ..input("/tmp/tzdata.config.x") });
        }
        let evs = evs.lock().unwrap();
        assert_eq!(evs[0].note.as_deref(), Some("exec_shadow,exec_dir:/tmp,pkg"));
        assert_eq!(evs[1].note.as_deref(), Some("exec_shadow,exec_dir:/tmp"), "name alone does not count");
    }

    #[test]
    fn full_text_is_masked_and_hash_remembered() {
        let dir = tempfile::tempdir().unwrap();
        let st = State::open(&dir.path().join("s.redb").to_string_lossy(), 4, 1 << 20).unwrap();
        let root = dir.path().join("app");
        std::fs::create_dir_all(&root).unwrap();
        let glob = format!("{}/**", root.display());
        let out = Arc::new(Mutex::new(Vec::new()));
        let p = Processor::new(Arc::new(Policy::new(&[(glob, ContentMode::Full)])), st.clone(), Box::new(Collect(out.clone())), Algo::Sha256);
        let f = root.join("config.yml");
        let raw = b"name: shop\napi_token: geheim-123 456\n";
        std::fs::write(&f, raw).unwrap();
        let path = f.to_string_lossy().into_owned();
        assert!(p.process(Input { op: Op::Create, ..input(&path) }));
        let ev = out.lock().unwrap().pop().unwrap();
        let c = String::from_utf8(ev.content.unwrap()).unwrap();
        assert!(!c.contains("geheim") && c.contains("name: shop"), "{c}");
        assert!(ev.note.unwrap_or_default().contains("redacted"));
        // Raw hash (not the masked one) is remembered for the restore
        let h = hash_from_hex(&hash::hash_bytes(Algo::Sha256, raw));
        assert!(st.seen_hash(&path, &h));
        // Symlink is never read as content
        let l = root.join("link.yml");
        std::os::unix::fs::symlink("/etc/hostname", &l).unwrap();
        assert!(p.process(Input { op: Op::Create, ..input(&l.to_string_lossy()) }));
        assert!(out.lock().unwrap().pop().unwrap().content.is_none());
    }
    /// A1 (F2): a diff base made with the old redaction rules must never leave the host as a patch after an update
    #[test]
    fn old_base_is_not_used_after_a_rule_change() {
        let dir = tempfile::tempdir().unwrap();
        let sp = dir.path().join("s.redb").to_string_lossy().into_owned();
        let root = dir.path().join("app");
        std::fs::create_dir_all(&root).unwrap();
        let f = root.join("conf.yml");
        let path = f.to_string_lossy().into_owned();
        let old = b"name: shop
legacy_line: kanarie-plain-77
";
        {
            let st = State::open(&sp, 4, 1 << 20).unwrap();
            let h = hash_from_hex(&hash::hash_bytes(Algo::Sha256, old));
            assert!(st.blob_put(&h, old));
            let meta = FileMeta { size: old.len() as u64, mode: 0o100644, uid: 0, gid: 0, ino: 1, mtime_ns: 1, ctime_ns: 1, caps: None };
            st.put(&path, Entry { hash: h, stored: Some(h), meta });
            st.flush(true).unwrap();
            st.test_set_rules_version(1);
        }
        let st = State::open(&sp, 4, 1 << 20).unwrap();
        let glob = format!("{}/**", root.display());
        let out = Arc::new(Mutex::new(Vec::new()));
        let p = Processor::new(Arc::new(Policy::new(&[(glob, ContentMode::Full)])), st, Box::new(Collect(out.clone())), Algo::Sha256);
        std::fs::write(&f, b"name: shop
new: 1
").unwrap();
        assert!(p.process(input(&path)));
        let ev = out.lock().unwrap().pop().unwrap();
        assert!(ev.patch.is_none(), "no patch against the old base");
        assert!(ev.note.clone().unwrap_or_default().contains("no_base"), "{:?}", ev.note);
        assert_eq!(String::from_utf8(ev.content.clone().unwrap()).unwrap(), "name: shop
new: 1
");
        assert!(!ev.diff.clone().unwrap_or_default().contains("kanarie-plain-77"));
        // the next change is a normal diff again (base is new)
        std::fs::write(&f, b"name: shop
new: 2
").unwrap();
        assert!(p.process(input(&path)));
        let ev = out.lock().unwrap().pop().unwrap();
        assert!(ev.patch.is_some() && ev.content.is_none());
    }
    #[test]
    fn short_lived_temp_files_not_reported() {
        assert!(is_temp_path("/tmp/tmp.abc123"));
        assert!(is_temp_path("/dev/shm/x"));
        assert!(!is_temp_path("/tmpfoo/x"));
        assert!(!is_temp_path("/var/www/tmp/x"));
        let dir = tempfile::tempdir().unwrap();
        let st = State::open(&dir.path().join("s.redb").to_string_lossy(), 4, 1 << 20).unwrap();
        let sink = JsonlSink::open(Some(&dir.path().join("e.jsonl").to_string_lossy())).unwrap();
        let p = Processor::new(Arc::new(Policy::default_policy()), st, Box::new(sink), Algo::Sha256);
        let mut i = input("/tmp/tyrosec-test-gone-0815");
        i.op = Op::Create;
        assert!(!p.process(i));
        assert_eq!(p.stats.lock().unwrap().temp_gone, 1);
        // outside of temp directories “created and gone again” remains a report
        let mut i = input("/var/www/tyrosec-test-gone-0815.php");
        i.op = Op::Create;
        assert!(p.process(i));
        // mktemp + curl: create empty file, write to it, delete it – nothing to report
        let tmp = tempfile::Builder::new().prefix("tmp.").tempfile_in("/tmp").unwrap();
        let path = tmp.path().to_string_lossy().into_owned();
        let mut c = input(&path);
        c.op = Op::Create;
        assert!(!p.process(c), "empty, not executable: do not report");
        std::fs::write(&path, b"<html>ok</html>").unwrap();
        drop(tmp); // deleted before the write is processed
        let mut m = input(&path);
        m.op = Op::Modify;
        assert!(!p.process(m), "never reported and already gone");
        let mut d = input(&path);
        d.op = Op::Delete;
        assert!(!p.process(d), "deletion of a never reported temp file");
        // executable empty file in /tmp stays visible
        let x = tempfile::Builder::new().prefix("tmp.").tempfile_in("/tmp").unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(x.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut e = input(&x.path().to_string_lossy());
        e.op = Op::Create;
        assert!(p.process(e), "executable: report");
    }
}

/// Character/block device, FIFO or socket (does not follow symlinks; deleted paths → false).
pub fn is_special(path: &str) -> bool {
    use std::os::unix::fs::FileTypeExt;
    match std::fs::symlink_metadata(path) {
        Ok(m) => {
            let t = m.file_type();
            t.is_char_device() || t.is_block_device() || t.is_fifo() || t.is_socket()
        }
        Err(_) => false,
    }
}

#[cfg(test)]
mod special_tests {
    #[test]
    fn dev_null_is_special() {
        assert!(super::is_special("/dev/null"));
        assert!(!super::is_special("/etc/hostname"));
        assert!(!super::is_special("/does/not/exist"));
    }

}
