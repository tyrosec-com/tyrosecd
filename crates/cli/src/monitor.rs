//! Monitoring: start the backend (fanotify → inotify), initial scan, periodic
//! and overflow scans, orderly shutdown. Shared by `watch` and `run`.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;
use tyrosd_core::debounce::Debouncer;
use tyrosd_core::supervise::{Beat, Exit};
use tyrosd_core::Processor;
use tyrosd_source_scan::ScanConfig;

pub static STOP: AtomicBool = AtomicBool::new(false);

/// Sender of the stop signal (0.9.4 "last words"): PID and user, 0/-1 = unknown
pub static SIG_PID: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);
pub static SIG_UID: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(-1);

extern "C" fn on_signal(_: libc::c_int, info: *mut libc::siginfo_t, _: *mut libc::c_void) {
    // SAFETY: only reads the kernel-provided siginfo and stores atomics (async-signal-safe)
    unsafe {
        if !info.is_null() {
            SIG_PID.store((*info).si_pid(), Ordering::Relaxed);
            SIG_UID.store((*info).si_uid() as i64, Ordering::Relaxed);
        }
    }
    STOP.store(true, Ordering::Relaxed);
}

pub fn install_signal_handler() {
    // SAFETY: the handler only reads siginfo and sets atomics.
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = on_signal as *const () as libc::sighandler_t;
        sa.sa_flags = libc::SA_SIGINFO;
        libc::sigemptyset(&mut sa.sa_mask);
        libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut());
        libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut());
    }
}

/// SSH client address of a process or its parents (environment `SSH_CONNECTION`/`SSH_CLIENT`, while they still run)
fn ssh_origin(mut pid: i32) -> Option<String> {
    for _ in 0..8 {
        if pid <= 1 {
            return None;
        }
        if let Ok(env) = std::fs::read(format!("/proc/{pid}/environ")) {
            for v in env.split(|b| *b == 0) {
                let v = String::from_utf8_lossy(v);
                if let Some(x) = v.strip_prefix("SSH_CONNECTION=").or_else(|| v.strip_prefix("SSH_CLIENT=")) {
                    return x.split_whitespace().next().map(String::from);
                }
            }
        }
        pid = tyrosd_core::proctable::read(pid).map(|e| e.ppid).unwrap_or(0);
    }
    None
}

/// "Trusted chain: systemctl ← needrestart ← unattended-upgr" for a live process (exited links end the chain: fail open, no line)
fn trusted_chain_line(pid: i32) -> Option<String> {
    if pid <= 1 {
        return None;
    }
    trusted_chain_text(&tyrosd_detect::proc::trusted_chain(pid as u32, 8))
}

fn trusted_chain_text(chain: &[String]) -> Option<String> {
    if chain.len() < 2 {
        return None;
    }
    // the separator must not be producible by a process name
    let clean = |c: &String| c.chars().filter(|c| c.is_ascii_graphic()).take(32).collect::<String>();
    Some(format!("\nTrusted chain: {}", chain.iter().take(8).map(clean).collect::<Vec<_>>().join(" ← ")))
}

/// "Last words" for the stop report: who stopped the agent. A signal from systemd (PID 1) means `systemctl stop`
/// – then the matching command from the process memory of the last 30 seconds is named.
pub fn stopped_by() -> String {
    let pid = SIG_PID.load(Ordering::Relaxed);
    let who = |e: &tyrosd_core::proctable::Entry| {
        let chain = tyrosd_core::proctable::chain(e.pid, 6);
        let mut s = format!("\nStopped by: {} (PID {}, uid {})", e.cmdline.chars().take(160).collect::<String>(), e.pid,
            e.uid.map(|u| u.to_string()).unwrap_or_else(|| "?".into()));
        if chain.len() > 1 {
            s.push_str(&format!("\nProcess chain: {}", chain.join(" ← ")));
        }
        // 0.9.22 F3: the same chain with names vouched for by the program file (`?name` = not a system program of that name) –
        // the central server relaxes a needrestart/package-manager restart only on this line, never on the plain names above
        if let Some(t) = trusted_chain_line(e.pid) {
            s.push_str(&t);
        }
        if let Some(ip) = ssh_origin(e.pid) {
            s.push_str(&format!("\nSSH session from {ip}"));
        }
        s
    };
    if pid > 1 {
        let e = tyrosd_core::proctable::read(pid).or_else(|| tyrosd_core::proctable::recall(pid));
        return e.map(|e| who(&e)).unwrap_or_else(|| format!("\nStopped by: PID {pid} (already ended), uid {}", SIG_UID.load(Ordering::Relaxed)));
    }
    if pid == 1 {
        let recent = tyrosd_core::proctable::recent(Duration::from_secs(30));
        let own = std::process::id() as i32;
        let hit = recent.iter().find(|e| stop_command(e, own));
        let mut s = match hit {
            Some(e) => who(e),
            None => "\nStopped by: systemd (no matching command found – e.g. shutdown or a timer)".into(),
        };
        // 0.9.15: a stop that is part of a shutdown/reboot is no suspicious stop – say so, the central server rates it
        if let Some(why) = shutdown_reason(&recent, own) {
            s.push_str(&format!("\nSystem: shutting down ({why})"));
        }
        // 0.9.19: a stop by systemd while package/log maintenance runs (nightly logrotate, needrestart after an update,
        // unattended-upgrades) is named, so the central server can say "scheduled restart" instead of a bare stop
        if let Some(m) = maintenance_command(&recent, own) {
            // the name comes from the process table and can be forged: informational only, never a reason to lower a rating
            s.push_str(&format!("\nMaintenance (informational, from the process name, can be forged): {m}"));
        }
        return s;
    }
    String::new()
}

/// systemctl verbs that only read – the agent's own unit check runs `systemctl show tyrosecd.service …`
const SYSTEMCTL_READ: &[&str] = &["show", "status", "is-active", "is-enabled", "is-failed", "is-system-running", "cat", "list-units",
    "list-unit-files", "list-jobs", "list-dependencies", "list-timers", "--version", "get-default", "help"];

/// First non-option argument of a command line (`systemctl --no-pager stop x` → `stop`)
fn verb(cmdline: &str) -> &str {
    cmdline.split_whitespace().skip(1).find(|a| !a.starts_with('-')).unwrap_or("")
}

/// Could this process have stopped the agent? Never the agent's own helpers (children of `own`, read-only systemctl
/// calls such as the unit check – real-world case 08.12.2026: "Stopped by: systemctl show tyrosecd.service …" on a reboot).
pub fn stop_command(e: &tyrosd_core::proctable::Entry, own: i32) -> bool {
    if e.ppid == own || e.pid == own {
        return false;
    }
    let c = e.cmdline.to_ascii_lowercase();
    let named = c.contains("tyrosecd");
    match e.comm.as_str() {
        "systemctl" => named && !SYSTEMCTL_READ.contains(&verb(&c)),
        "service" | "rc-service" => named && !matches!(c.split_whitespace().last(), Some("status")),
        "kill" | "pkill" | "killall" => true,
        _ => false,
    }
}

/// Targets whose start means the system goes down
const SHUTDOWN_TARGETS: &[&str] = &["reboot.target", "poweroff.target", "halt.target", "kexec.target", "shutdown.target", "soft-reboot.target"];

/// Shutdown/reboot command among the recent processes → description
pub fn shutdown_command(recent: &[tyrosd_core::proctable::Entry], own: i32) -> Option<String> {
    recent.iter().filter(|e| e.ppid != own && e.pid != own).find_map(|e| {
        let c = e.cmdline.to_ascii_lowercase();
        let v = verb(&c);
        let hit = match e.comm.as_str() {
            "reboot" | "poweroff" | "halt" | "shutdown" => true,
            "systemctl" => matches!(v, "reboot" | "poweroff" | "halt" | "kexec" | "soft-reboot") || (v == "isolate" && SHUTDOWN_TARGETS.iter().any(|t| c.contains(t))),
            "init" | "telinit" => matches!(v, "0" | "6"),
            _ => false,
        };
        hit.then(|| e.cmdline.chars().take(120).collect())
    })
}

/// Programs whose run explains a restart of a service by systemd (nightly timers, updates)
const MAINTENANCE_COMMS: &[&str] = &["logrotate", "needrestart", "unattended-upgr", "apt", "apt-get", "dpkg", "dnf", "yum", "zypper",
    "packagekitd", "anacron", "apt.systemd.dai"];

/// Maintenance process among the recent processes (never the agent itself) -> short description. Informational only:
/// it does not change who/what stopped the agent, the central server decides what to make of it.
pub fn maintenance_command(recent: &[tyrosd_core::proctable::Entry], own: i32) -> Option<String> {
    recent
        .iter()
        .filter(|e| e.ppid != own && e.pid != own)
        .find(|e| MAINTENANCE_COMMS.contains(&e.comm.as_str()))
        .map(|e| {
            // only the program (no arguments: they can carry secrets such as proxy passwords), printable characters only
            let prog: String = e.cmdline.split_whitespace().next().unwrap_or("").chars().filter(|c| c.is_ascii_graphic()).take(80).collect();
            format!("{} ({prog})", e.comm.chars().filter(|c| c.is_ascii_graphic()).take(40).collect::<String>())
        })
}

/// Is the system shutting down or rebooting? Shutdown command seen, scheduled shutdown, or systemd runs a shutdown
/// job / reports "stopping". Only called once when the agent stops (systemctl with a short time limit).
fn shutdown_reason(recent: &[tyrosd_core::proctable::Entry], own: i32) -> Option<String> {
    if let Some(c) = shutdown_command(recent, own) {
        return Some(c);
    }
    if std::path::Path::new("/run/systemd/shutdown/scheduled").exists() {
        return Some("scheduled shutdown".into());
    }
    let sc = |args: &[&str]| {
        tyrosd_core::cmd::output(std::process::Command::new("systemctl").args(args), Duration::from_secs(3), 64 * 1024).map(|o| o.text())
    };
    if let Some(jobs) = sc(&["list-jobs", "--no-legend", "--no-pager"]) {
        if let Some(t) = SHUTDOWN_TARGETS.iter().find(|t| jobs.split_whitespace().any(|w| w == **t)) {
            return Some(format!("systemd job {t}"));
        }
    }
    sc(&["is-system-running"]).filter(|s| s.trim() == "stopping").map(|_| "systemd state stopping".into())
}

pub fn log(msg: impl AsRef<str>) {
    tyrosd_core::elog!("[tyrosecd] {}", msg.as_ref());
}

/// Run a real-time sensor under the supervisor (0.9.12): restarted after an error with backoff; every restart asks for
/// the overflow re-check, so changes made while the sensor was down are not missed. `ticks`: the sensor ticks while
/// idle (progress watchdog applies).
fn supervised(name: &'static str, ticks: bool, rescan: &mpsc::Sender<&'static str>, mut run: impl FnMut(&Beat) -> Result<(), Exit>) {
    let beat = tyrosd_core::supervise::register(name, ticks);
    let mut runs = 0u32;
    let r = tyrosd_core::supervise::supervise(&beat, &STOP, |b| {
        runs += 1;
        if runs > 1 {
            let _ = rescan.send("overflow");
        }
        run(b)
    });
    if let Some(e) = r {
        log(format!("{name} not available: {e}"));
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum BackendChoice {
    Auto,
    Fanotify,
    Inotify,
    None,
}

pub struct MonitorOpts {
    pub backend: BackendChoice,
    pub roots: Vec<String>,
    pub scan: ScanConfig,
    pub scan_interval: Duration,
    pub start_scan: bool,
    pub debounce: Duration,
    pub unlimited_queue: bool,
}

#[allow(dead_code)] // trigger(): for manual scans (later a command interface)
pub struct Monitor {
    pub backend: &'static str,
    rescan_rx: mpsc::Receiver<&'static str>,
    rescan_tx: mpsc::Sender<&'static str>,
    opts: MonitorOpts,
    proc: Arc<Processor>,
}

impl Monitor {
    /// Starts the real-time backend (before the scan, so nothing is lost).
    pub fn start(proc: Arc<Processor>, opts: MonitorOpts) -> Result<Monitor> {
        let deb = Debouncer::new(proc.clone(), opts.debounce, Duration::from_secs(2));
        let (rescan_tx, rescan_rx) = mpsc::channel::<&'static str>();
        let mut chosen = "none";
        let b = opts.backend;
        if b == BackendChoice::Auto || b == BackendChoice::Fanotify {
            match tyrosd_source_fanotify::FanotifySource::raise_queue_limit(131_072) {
                Some((a, n)) if a != n => log(format!("fanotify queue: {a} → {n} events")),
                Some((a, _)) => log(format!("fanotify queue: {a} events")),
                None => {}
            }
            match tyrosd_source_fanotify::FanotifySource::new(&opts.roots, proc.policy.clone(), opts.unlimited_queue) {
                Ok(src) => {
                    for m in &src.marks {
                        log(format!("fanotify mark {} ({}): {}", m.path, m.fstype, m.error.clone().unwrap_or_else(|| "ok".into())));
                    }
                    log(format!("fanotify: {} directories pre-resolved", src.prewarmed));
                    chosen = "fanotify";
                    // Hybrid: file systems that fanotify cannot mark (e.g. /dev/shm on kernel < 5.12)
                    // are handled by inotify – only these, limited to their file system, same processing chain
                    let failed: Vec<String> = src.marks.iter().filter(|m| !m.ok).map(|m| m.path.clone()).collect();
                    if !failed.is_empty() {
                        match tyrosd_source_inotify::InotifySource::new(&failed, proc.policy.clone(), true) {
                            Ok(isrc) => {
                                log(format!("Hybrid: inotify takes over {} ({} watches), fanotify marking not possible there", failed.join(", "), isrc.stats.watches));
                                let d = deb.clone();
                                let tx = rescan_tx.clone();
                                let pol = proc.policy.clone();
                                std::thread::Builder::new().name("inotify-hybrid".into()).spawn(move || {
                                    let mut first = Some(isrc);
                                    supervised("inotify_hybrid", false, &tx, |_| {
                                        let src = match first.take() {
                                            Some(s) => s,
                                            None => tyrosd_source_inotify::InotifySource::new(&failed, pol.clone(), true).map_err(|e| Exit::Failed(format!("{e:#}")))?,
                                        };
                                        src.run(d.clone(), || {
                                            let _ = tx.send("overflow");
                                        })
                                        .map_err(|e| Exit::Failed(format!("{e:#}")))
                                    });
                                })?;
                            }
                            Err(e) => log(format!("Hybrid: inotify not possible for {}: {e:#}", failed.join(", "))),
                        }
                    }
                    let d = deb.clone();
                    let tx = rescan_tx.clone();
                    let (roots, pol, unlimited) = (opts.roots.clone(), proc.policy.clone(), opts.unlimited_queue);
                    std::thread::Builder::new().name("fanotify".into()).spawn(move || {
                        // 0.9.12: a read error no longer ends real-time monitoring until the next agent restart – a new
                        // fanotify group is set up (with backoff) and the gap is covered by the overflow re-check
                        let mut first = Some(src);
                        supervised("fanotify", true, &tx, |beat| {
                            let src = match first.take() {
                                Some(s) => s,
                                None => tyrosd_source_fanotify::FanotifySource::new(&roots, pol.clone(), unlimited).map_err(|e| Exit::Failed(format!("{e:#}")))?,
                            };
                            src.run(
                                d.clone(),
                                || {
                                    let _ = tx.send("overflow");
                                },
                                || beat.tick(),
                            )
                            .map_err(|e| Exit::Failed(format!("{e:#}")))
                        });
                    })?;
                }
                Err(e) if b == BackendChoice::Auto => log(format!("fanotify not available ({e:#}) → inotify")),
                Err(e) => return Err(e),
            }
        }
        // Trial run "real-time protection": only report program starts from /tmp, /dev/shm, upload folders
        // (prevent nothing)
        match tyrosd_source_fanotify::exec::ExecWatch::new() {
            Ok(w) => {
                log(format!("Program starts (protection trial run): {}", w.marked.join(", ")));
                let d = deb.clone();
                let tx = rescan_tx.clone();
                std::thread::Builder::new().name("exec-watch".into()).spawn(move || {
                    let mut first = Some(w);
                    supervised("exec_watch", true, &tx, |beat| {
                        let w = match first.take() {
                            Some(w) => w,
                            None => tyrosd_source_fanotify::exec::ExecWatch::new().map_err(|e| Exit::Failed(format!("{e:#}")))?,
                        };
                        w.run(d.clone(), || beat.tick()).map_err(|e| Exit::Failed(format!("{e:#}")))
                    });
                })?;
            }
            Err(e) => log(format!("Program starts (protection trial run) not available: {e:#}")),
        }
        if chosen == "none" && (b == BackendChoice::Auto || b == BackendChoice::Inotify) {
            let t = Instant::now();
            let src = tyrosd_source_inotify::InotifySource::new(&opts.roots, proc.policy.clone(), false)?;
            log(format!(
                "inotify: {} watches in {:.1} s (limit {} → {}, errors {}, without watch due to cap {})",
                src.stats.watches,
                t.elapsed().as_secs_f64(),
                src.stats.limit_before,
                src.stats.limit_after,
                src.stats.add_errors,
                src.stats.capped
            ));
            chosen = "inotify";
            let d = deb.clone();
            let tx = rescan_tx.clone();
            let (roots, pol) = (opts.roots.clone(), proc.policy.clone());
            std::thread::Builder::new().name("inotify".into()).spawn(move || {
                let mut first = Some(src);
                supervised("inotify", false, &tx, |_| {
                    let src = match first.take() {
                        Some(s) => s,
                        None => tyrosd_source_inotify::InotifySource::new(&roots, pol.clone(), false).map_err(|e| Exit::Failed(format!("{e:#}")))?,
                    };
                    src.run(d.clone(), || {
                        let _ = tx.send("overflow");
                    })
                    .map_err(|e| Exit::Failed(format!("{e:#}")))
                });
            })?;
        }
        if chosen == "none" {
            log("no real-time backend – reconciliation scans only");
        }
        if opts.start_scan {
            let _ = rescan_tx.send("start");
        }
        Ok(Monitor { backend: chosen, rescan_rx, rescan_tx, opts, proc })
    }

    /// Trigger a scan from outside.
    #[allow(dead_code)]
    pub fn trigger(&self, reason: &'static str) {
        let _ = self.rescan_tx.send(reason);
    }

    /// Main loop until STOP. Afterwards persist the state.
    pub fn run_until_stop(self) -> Result<()> {
        let mut last_scan = Instant::now() - Duration::from_secs(3600);
        let mut scans_done = 0u32;
        // Webroots after overflow: earliest overflow not yet re-checked (Unix seconds) and last run
        let mut webroot_since: Option<i64> = None;
        let mut last_webroot = Instant::now() - Duration::from_secs(3600);
        let mut webroot_job: Option<WebrootRescan> = None;
        let started = Instant::now();
        // paced background scan of the remaining roots (0.9.15): when due, what, last start, running
        let mut rest_due: Option<Instant> = None;
        let mut pending_rest: Option<ScanConfig> = None;
        let mut last_rest = Instant::now() - REST_GAP;
        let rest_running = Arc::new(AtomicBool::new(false));
        loop {
            if self.start_rest(&mut rest_due, &mut pending_rest, &rest_running) {
                last_rest = Instant::now();
            }
            if STOP.load(Ordering::Relaxed) {
                // pending summaries (package installs, browser profiles) go out with the stop
                self.proc.flush_pkg_summary(true);
                // Persist state incl. real-time events (the initial scan afterwards only finds real gaps)
                match tyrosd_source_scan::save_state(&self.proc, scans_done > 0 || self.proc.state.is_complete()) {
                    Ok(n) => log(format!("State saved ({n} B)")),
                    Err(e) => log(format!("State not saved: {e:#}")),
                }
                log(format!("Stop · statistics {}", serde_json::to_string(&*self.proc.stats.lock().unwrap())?));
                return Ok(());
            }
            // package installs: one summary per folder once the installation is quiet (0.9.6)
            self.proc.flush_pkg_summary(false);
            let reason = match self.rescan_rx.recv_timeout(Duration::from_millis(500)) {
                Ok(r) => r,
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    // Downgrade of a hot folder ended: catch up on files skipped there via a re-scan
                    // (only after the first complete capture – a partial scan must not finalize the baseline)
                    let due = if self.proc.state.is_complete() { self.proc.take_due_rescans() } else { Vec::new() };
                    let due: Vec<_> = due.into_iter().filter(|(d, _)| std::path::Path::new(d).is_dir()).collect();
                    if !due.is_empty() {
                        log(format!("Re-scan after downgrade: {}", due.iter().map(|(d, _)| d.as_str()).collect::<Vec<_>>().join(", ")));
                        for (dir, since) in due {
                            let cfg = rescan_cfg(&self.opts.scan, dir, since);
                            match scan_guarded(&cfg, &self.proc) {
                                Ok(r) => log(format!("Re-scan done ({}): {}", cfg.roots[0], serde_json::to_string(&r)?)),
                                Err(e) => log(format!("Re-scan error ({}): {e:#}", cfg.roots[0])),
                            }
                        }
                        continue;
                    }
                    // Re-check webroots after an overflow – at most every 10 min, covers the period since the first
                    // still open overflow (the default locations are covered by the reconciliation scan)
                    if webroot_job.is_none() {
                        if let Some(since) = webroot_since.filter(|_| last_webroot.elapsed() >= WEBROOT_RESCAN_EVERY) {
                            webroot_since = None;
                            webroot_job = Some(WebrootRescan::new(since - 120, crate::decoy::webroots()));
                            last_webroot = Instant::now() - WEBROOT_STEP_PAUSE;
                        }
                    }
                    // in stages: at most WEBROOT_STEP_BUDGET at a time, then a WEBROOT_STEP_PAUSE pause
                    if webroot_job.is_some() && last_webroot.elapsed() >= WEBROOT_STEP_PAUSE {
                        let job = webroot_job.as_mut().unwrap();
                        let done = job.step(&self.proc, WEBROOT_STEP_BUDGET);
                        last_webroot = Instant::now();
                        if done {
                            let (r, since) = (job.summary(), job.since());
                            webroot_job = None;
                            log(format!("Web root re-check after overflow: {r}"));
                            // Result to the central server (attached to the open overflow alert, no separate alert)
                            if let Some(sp) = REPORT_SPOOL.get() {
                                let _ = sp.push(tyrosd_core::now_ns(), tyrosd_proto::envelope::Body::Detection(tyrosd_proto::Detection {
                                    rule: "overflow_rescan".into(), severity: "info".into(), title: "Re-check of the web roots after overflow".into(),
                                    detail: r, key: format!("overflow_rescan|{since}"), ..Default::default()
                                }));
                            }
                        }
                        continue;
                    }
                    if last_scan.elapsed() >= self.opts.scan_interval {
                        "interval"
                    } else {
                        continue;
                    }
                }
                Err(_) => return Ok(()),
            };
            if reason == "overflow" {
                if started.elapsed() < WEBROOT_START_GRACE {
                    log("Overflow shortly after startup – web roots are not re-checked");
                } else {
                    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
                    webroot_since.get_or_insert(now);
                }
            }
            // Overflow rescans at most every 5 min, measured from the END of the last scan (0.9.6): under permanent load the
            // old 30 s from the start meant scanning without a break while the event backlog kept growing
            if reason == "overflow" && last_scan.elapsed() < OVERFLOW_RESCAN_GAP {
                continue;
            }
            // First capture (baseline): everything at once as before. Afterwards (0.9.15): the security-relevant roots
            // right away, the rest paced in the background – coalesced to at most one run per REST_GAP after overflows
            if !self.proc.state.is_complete() {
                log(format!("Scan ({reason}) …"));
                // also after an overflow: no `unknown_since` here – see `rescan_cfg`
                match scan_guarded(&self.opts.scan, &self.proc) {
                    Ok(r) => {
                        // an aborted baseline (stop/restart during the first scan) must not count as a finished one:
                        // otherwise the stop path marks the state complete and the next start reports every file that was
                        // not yet captured as new (0.9.16 regression found in the lab: critical `agent_tampered`)
                        if !r.aborted {
                            scans_done += 1;
                        }
                        log(format!("Scan done: {}", serde_json::to_string(&r)?))
                    }
                    Err(e) => log(format!("Scan error: {e:#}")),
                }
            } else {
                let (prio, rest) = split_scan(&self.opts.scan, &home_dirs());
                log(format!("Scan ({reason}, priority roots) …"));
                for c in &prio {
                    match scan_guarded(c, &self.proc) {
                        Ok(r) => log(format!("Scan done ({}): {}", c.roots.join(" "), serde_json::to_string(&r)?)),
                        Err(e) => log(format!("Scan error ({}): {e:#}", c.roots.join(" "))),
                    }
                }
                scans_done += 1;
                if let Some(rest) = rest {
                    let at = if reason == "overflow" { (last_rest + REST_GAP).max(Instant::now()) } else { Instant::now() };
                    let at = rest_due.take().map_or(at, |d| d.min(at));
                    rest_due = Some(at);
                    pending_rest = Some(rest);
                }
            }
            last_scan = Instant::now();
        }
    }

    /// Start the paced background scan of the remaining roots when it is due and none is running
    fn start_rest(&self, rest_due: &mut Option<Instant>, pending: &mut Option<ScanConfig>, running: &Arc<AtomicBool>) -> bool {
        if !rest_due.is_some_and(|d| d <= Instant::now()) || running.load(Ordering::Relaxed) || STOP.load(Ordering::Relaxed) {
            return false;
        }
        let Some(cfg) = pending.take() else {
            *rest_due = None;
            return false;
        };
        *rest_due = None;
        running.store(true, Ordering::Relaxed);
        let (proc, run) = (self.proc.clone(), running.clone());
        log(format!("Scan (remaining roots, paced to {} % of a core) …", REST_DUTY_PCT));
        let spawned = std::thread::Builder::new().name("scan-rest".into()).spawn(move || {
            match tyrosd_source_scan::scan(&cfg, &proc) {
                Ok(r) => log(format!("Scan done (remaining roots): {}", serde_json::to_string(&r).unwrap_or_default())),
                Err(e) => log(format!("Scan error (remaining roots): {e:#}")),
            }
            run.store(false, Ordering::Relaxed);
        });
        if spawned.is_err() {
            running.store(false, Ordering::Relaxed);
        }
        true
    }
}


/// How long a running scan may take to end after STOP before the monitor loop gives up on it (0.9.16)
const SCAN_STOP_GRACE: Duration = Duration::from_secs(10);

/// Runs a scan so that it can never hold up the stop: the walk runs in its own thread with the stop flag set (ends between
/// two entries); if a single file-system call hangs (dead NFS/FUSE mount), the loop waits at most `SCAN_STOP_GRACE` after
/// STOP, then leaves the thread behind. An abandoned scan reports no deletions and never completes the baseline.
fn scan_guarded(cfg: &ScanConfig, proc: &Arc<Processor>) -> Result<tyrosd_source_scan::ScanReport> {
    let mut cfg = cfg.clone();
    if cfg.pace.stop.is_none() {
        cfg.pace.stop = Some(&STOP);
    }
    let (tx, rx) = mpsc::channel();
    let p = proc.clone();
    std::thread::Builder::new().name("scan".into()).spawn(move || {
        let _ = tx.send(tyrosd_source_scan::scan(&cfg, &p));
    })?;
    let mut stop_seen: Option<Instant> = None;
    loop {
        match rx.recv_timeout(Duration::from_millis(500)) {
            Ok(r) => return r,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if STOP.load(Ordering::Relaxed) {
                    let t = *stop_seen.get_or_insert_with(Instant::now);
                    if t.elapsed() >= SCAN_STOP_GRACE {
                        anyhow::bail!("scan abandoned at stop (file-system call did not return)");
                    }
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => anyhow::bail!("scan thread ended without result"),
        }
    }
}

/// Roots re-checked right after an overflow or a restart, unpaced (rule review RB-5: an overflow – possibly provoked on
/// purpose – must not hide a change in these places until the next full scan): configuration, cron, system programs and
/// units, `/usr/local`, boot, temp folders. Webroots have their own re-check (`WebrootRescan`); home directories are
/// looked at on their top level (shell profiles) and in `.ssh`.
const PRIORITY_ROOTS: &[&str] = &["/etc", "/var/spool/cron", "/usr/local", "/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/lib/systemd/system",
    "/lib/systemd/system", "/boot", "/tmp", "/var/tmp", "/dev/shm"];
/// The remaining roots after overflows at most this often
const REST_GAP: Duration = Duration::from_secs(3600);
/// Share of a core the background scan of the remaining roots may use
const REST_DUTY_PCT: u8 = 25;

/// Home directories (for their top level and `.ssh` in the priority scan), at most 200
fn home_dirs() -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir("/home")
        .map(|rd| rd.flatten().filter(|e| e.file_type().is_ok_and(|t| t.is_dir())).map(|e| e.path().to_string_lossy().into_owned()).collect())
        .unwrap_or_default();
    v.sort();
    v.truncate(200);
    v.insert(0, "/root".into());
    v
}

/// Split a full scan into the priority part (unpaced; full roots plus a depth-1 look at home directories without
/// deletions) and the remaining roots (paced in the background, abortable). Priority roots below a configured root
/// (e.g. root "/") are taken as well, so the split never loses them.
pub fn split_scan(base: &ScanConfig, homes: &[String]) -> (Vec<ScanConfig>, Option<ScanConfig>) {
    let norm = |r: &str| if r == "/" { "/".to_string() } else { r.trim_end_matches('/').to_string() };
    let roots: Vec<String> = base.roots.iter().map(|r| norm(r)).collect();
    let covers = |p: &str| roots.iter().any(|r| r == "/" || p == r || p.starts_with(&format!("{r}/")));
    // real directories only: a symlinked /bin (merged /usr) would be walked a second time under other names
    let exists = |p: &str| std::fs::symlink_metadata(p).is_ok_and(|m| m.is_dir());
    let mut full: Vec<String> = PRIORITY_ROOTS.iter().filter(|p| covers(p) && (roots.iter().any(|r| r == *p) || exists(p))).map(|p| p.to_string()).collect();
    let mut top: Vec<String> = Vec::new();
    for h in homes.iter().filter(|h| covers(h)) {
        top.push(h.clone());
        let ssh = format!("{h}/.ssh");
        if exists(&ssh) {
            full.push(ssh);
        }
    }
    let rest: Vec<String> = roots.iter().filter(|r| !PRIORITY_ROOTS.contains(&r.as_str())).cloned().collect();
    let mut prio = Vec::new();
    if !full.is_empty() {
        prio.push(ScanConfig { roots: full, ..base.clone() });
    }
    if !top.is_empty() {
        prio.push(ScanConfig { roots: top, max_depth: Some(1), pace: tyrosd_source_scan::Pace { deletes: false, ..Default::default() }, ..base.clone() });
    }
    let rest = (!rest.is_empty()).then(|| ScanConfig {
        roots: rest,
        threads: 1,
        pace: tyrosd_source_scan::Pace { duty_pct: Some(REST_DUTY_PCT), stop: Some(&STOP), deletes: true },
        ..base.clone()
    });
    (prio, rest)
}

/// Configuration for the re-check of one directory after a downgrade or a debouncer spill (0.9.8): only the directory
/// level itself (the downgrade is per parent directory; subdirectories have their own entries), events marked
/// `hot_rescan`. Directories outside the configured scan roots were never part of the baseline – there, unknown files
/// whose ctime/mtime predate `since` are recorded silently instead of being reported as new (otherwise every
/// pre-existing library in e.g. /usr/lib/x86_64-linux-gnu was reported after a package installation). Inside the scan
/// roots the baseline is complete, so an unknown file there is always a missed event and stays reported.
///
/// The full re-scan after a queue overflow deliberately keeps reporting every unknown file: it only walks the scan
/// roots (complete baseline), where an unknown old file means an event was missed, not a baseline gap.
pub fn rescan_cfg(base: &ScanConfig, dir: String, since: std::time::SystemTime) -> ScanConfig {
    let covered = base.roots.iter().any(|r| {
        let r = r.trim_end_matches('/');
        r.is_empty() || dir == r || dir.starts_with(&format!("{r}/"))
    });
    ScanConfig {
        roots: vec![dir],
        unknown_since: (!covered).then_some(since),
        max_depth: Some(1),
        note: Some("hot_rescan".into()),
        ..base.clone()
    }
}

/// Spool for messages to the central server (set by main at startup)
pub static REPORT_SPOOL: std::sync::OnceLock<Arc<tyrosd_transport::Spool>> = std::sync::OnceLock::new();

/// Full re-scan after an overflow at most this often (measured from the end of the previous scan)
const OVERFLOW_RESCAN_GAP: Duration = Duration::from_secs(300);
/// Re-check webroots after an overflow at most this often
const WEBROOT_RESCAN_EVERY: Duration = Duration::from_secs(600);
/// pass on at most this many changed files per re-check
const WEBROOT_RESCAN_MAX_FILES: usize = 20_000;
/// one stage of the re-check takes at most this long, then a pause (real-world case: 2.5 million files, 133 s at a time)
pub const WEBROOT_STEP_BUDGET: Duration = Duration::from_secs(45);
pub const WEBROOT_STEP_PAUSE: Duration = Duration::from_secs(60);
/// Overflows this soon after startup (restart spike, initial scan) do not trigger a re-check of the webroots
pub const WEBROOT_START_GRACE: Duration = Duration::from_secs(180);

/// Re-check of the webroots after an overflow: files changed since `since` (ctime – also
/// renames/mode changes) go into normal processing (check, webshell/YARA scan). Reads metadata only; content
/// only for changed files. Runs in stages (`step` with a time budget) and resumes at the last checked path.
/// Closes the gap when the kernel drops events under load and the reconciliation scan does not cover webroots
/// outside the default locations.
pub struct WebrootRescan {
    since: i64,
    roots: Vec<String>,
    idx: usize,
    checkpoint: Option<std::path::PathBuf>,
    seen: usize,
    changed: usize,
    steps: u32,
    ms: u128,
}

impl WebrootRescan {
    pub fn new(since: i64, mut roots: Vec<String>) -> Self {
        roots.sort();
        roots.dedup();
        WebrootRescan { since, roots, idx: 0, checkpoint: None, seen: 0, changed: 0, steps: 0, ms: 0 }
    }

    /// One stage; returns true when all webroots are done.
    pub fn step(&mut self, proc: &Processor, budget: Duration) -> bool {
        use std::os::unix::fs::MetadataExt;
        let t = Instant::now();
        self.steps += 1;
        while self.idx < self.roots.len() {
            let root = self.roots[self.idx].clone();
            let mut it = walkdir::WalkDir::new(&root).follow_links(false).same_file_system(true).sort_by_file_name().into_iter();
            let mut last: Option<std::path::PathBuf> = None;
            let mut n = 0usize;
            while let Some(entry) = it.next() {
                let Ok(e) = entry else { continue };
                let path = e.path();
                // resume: skip everything up to and including the checkpoint (whole folder if the checkpoint is not
                // inside it)
                if let Some(cp) = &self.checkpoint {
                    if path <= cp.as_path() {
                        if e.file_type().is_dir() && !cp.starts_with(path) {
                            it.skip_current_dir();
                        }
                        continue;
                    }
                }
                n += 1;
                if n % 256 == 0 && t.elapsed() >= budget {
                    if let Some(l) = last {
                        self.checkpoint = Some(l);
                        self.ms += t.elapsed().as_millis();
                        return false;
                    }
                }
                let p = path.to_string_lossy();
                if e.file_type().is_dir() {
                    let name = e.file_name().to_string_lossy();
                    if matches!(name.as_ref(), "node_modules" | ".git" | ".cache") || proc.policy.mode_for(&p) == tyrosd_core::policy::ContentMode::Ignore {
                        it.skip_current_dir();
                    }
                    last = Some(path.to_path_buf());
                    continue;
                }
                last = Some(path.to_path_buf());
                if !e.file_type().is_file() {
                    continue;
                }
                self.seen += 1;
                let Ok(m) = e.metadata() else { continue };
                if m.ctime() < self.since || proc.policy.mode_for(&p) == tyrosd_core::policy::ContentMode::Ignore {
                    continue;
                }
                self.changed += 1;
                proc.process(tyrosd_core::processor::Input {
                    ts_ns: tyrosd_core::now_ns(),
                    first_ts_ns: tyrosd_core::now_ns(),
                    backend: tyrosd_core::event::Backend::Scan,
                    op: tyrosd_core::event::Op::Modify,
                    path: p.into_owned(),
                    old_path: None,
                    proc: None,
                    note: Some("overflow_rescan".into()),
                    quiet_nochange: true,
                });
                if self.changed >= WEBROOT_RESCAN_MAX_FILES {
                    self.idx = self.roots.len();
                    break;
                }
            }
            self.checkpoint = None;
            self.idx += 1;
        }
        self.ms += t.elapsed().as_millis();
        true
    }

    pub fn summary(&self) -> String {
        format!(
            "{} web roots, {} files checked, {} changed since the overflow ({} ms in {} step{})",
            self.roots.len(),
            self.seen,
            self.changed,
            self.ms,
            self.steps,
            if self.steps == 1 { "" } else { "s" }
        )
    }

    pub fn since(&self) -> i64 {
        self.since
    }
}

#[cfg(test)]
mod rescan_tests {
    use super::*;

    #[test]
    fn rescan_runs_in_steps_and_resumes_without_gaps_or_repeats() {
        let base = std::env::temp_dir().join(format!("tyrosd-rescan-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let root = base.join("www");
        for d in ["a", "b/c", "b/d", "e"] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        let mut files = 0;
        for (d, k) in [("a", 300), ("b/c", 300), ("b/d", 10), ("e", 300)] {
            for i in 0..k {
                std::fs::write(root.join(d).join(format!("f{i:04}.txt")), b"x").unwrap();
                files += 1;
            }
        }
        let st = tyrosd_core::state::State::open(&base.join("s.redb").to_string_lossy(), 4, 1 << 20).unwrap();
        let sink = tyrosd_core::sink::JsonlSink::open(Some(&base.join("e.jsonl").to_string_lossy())).unwrap();
        let proc = Processor::new(Arc::new(tyrosd_core::policy::Policy::default_policy()), st, Box::new(sink), tyrosd_core::hash::Algo::Sha256);
        let mut r = WebrootRescan::new(0, vec![root.to_string_lossy().into_owned()]);
        let mut steps = 0;
        while !r.step(&proc, Duration::ZERO) {
            steps += 1;
            assert!(steps < 50, "no progress");
        }
        assert!(steps >= 2, "in steps ({steps})");
        assert_eq!((r.seen, r.changed), (files, files), "each file exactly once");
        assert!(r.summary().contains("steps"));
        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn rescan_cfg_primes_only_outside_the_scan_roots() {
        let base = ScanConfig {
            roots: vec!["/etc".into(), "/usr/bin".into(), "/usr/lib/systemd/system/".into()],
            threads: 1,
            rate_mb_s: None,
            low_prio: true,
            one_fs: false,
            full_hash: false,
            unknown_since: None,
            max_depth: None,
            note: None,
            pace: Default::default(),
        };
        let since = std::time::SystemTime::now();
        let c = rescan_cfg(&base, "/usr/lib/x86_64-linux-gnu".into(), since);
        assert_eq!(c.roots, vec!["/usr/lib/x86_64-linux-gnu".to_string()]);
        assert_eq!((c.unknown_since, c.max_depth, c.note.as_deref()), (Some(since), Some(1), Some("hot_rescan")));
        assert!(c.low_prio, "other settings kept");
        for d in ["/etc", "/etc/ssl/certs", "/usr/bin", "/usr/lib/systemd/system"] {
            assert_eq!(rescan_cfg(&base, d.into(), since).unknown_since, None, "{d}");
        }
        assert!(rescan_cfg(&base, "/etcx".into(), since).unknown_since.is_some(), "prefix only at a path boundary");
        let all = ScanConfig { roots: vec!["/".into()], ..base };
        assert_eq!(rescan_cfg(&all, "/usr/lib/x86_64-linux-gnu".into(), since).unknown_since, None);
    }

    /// 0.9.15 / RB-5: after an overflow the security-relevant roots are always checked at once, only the rest is paced
    #[test]
    fn overflow_scan_split_keeps_security_roots_unpaced() {
        let base = ScanConfig {
            roots: ["/etc", "/root", "/home", "/var/www", "/srv", "/var/spool/cron", "/usr/local", "/opt", "/tmp", "/usr/bin"].iter().map(|s| s.to_string()).collect(),
            threads: 4,
            rate_mb_s: None,
            low_prio: true,
            one_fs: false,
            full_hash: false,
            unknown_since: None,
            max_depth: None,
            note: None,
            pace: Default::default(),
        };
        let homes = vec!["/root".to_string(), "/home/dev".to_string()];
        let (prio, rest) = split_scan(&base, &homes);
        let full = &prio[0];
        for r in ["/etc", "/var/spool/cron", "/usr/local", "/tmp", "/usr/bin"] {
            assert!(full.roots.contains(&r.to_string()), "{r}: {:?}", full.roots);
        }
        assert!(full.pace.duty_pct.is_none() && full.pace.stop.is_none() && full.threads == 4, "priority part unpaced");
        let top = &prio[1];
        assert_eq!(top.roots, homes);
        assert_eq!(top.max_depth, Some(1));
        assert!(!top.pace.deletes, "a depth-1 look must not report deeper files as deleted");
        let rest = rest.unwrap();
        assert_eq!(rest.roots, vec!["/root", "/home", "/var/www", "/srv", "/opt"]);
        assert_eq!((rest.threads, rest.pace.duty_pct, rest.pace.deletes), (1, Some(REST_DUTY_PCT), true));
        assert!(rest.pace.stop.is_some());
        assert_eq!(rest.note, None, "the rest reports like a normal scan");

        // root "/" (all): priority roots below it are still taken first (only existing real directories)
        let all = ScanConfig { roots: vec!["/".into()], ..base.clone() };
        let (prio, rest) = split_scan(&all, &[]);
        assert!(prio.first().map_or(true, |c| c.roots.iter().all(|r| PRIORITY_ROOTS.contains(&r.as_str()))));
        assert_eq!(rest.unwrap().roots, vec!["/"]);

        // only priority roots configured: nothing left for the background
        let small = ScanConfig { roots: vec!["/etc".into()], ..base };
        let (prio, rest) = split_scan(&small, &homes);
        assert_eq!(prio.len(), 1);
        assert!(rest.is_none());
    }
}

#[cfg(test)]
mod stop_tests {
    use super::*;
    use tyrosd_core::proctable::Entry;

    fn e(pid: i32, ppid: i32, comm: &str, cmdline: &str) -> Entry {
        Entry { pid, ppid, comm: comm.into(), cmdline: cmdline.into(), ..Default::default() }
    }

    /// Real-world case 08.12.2026: the agent's own unit check was named as the one who stopped it
    #[test]
    fn own_and_read_only_calls_never_stopped_the_agent() {
        let own = 4242;
        assert!(!stop_command(&e(5000, own, "systemctl", "systemctl show tyrosecd.service -p MemoryHigh -p MemoryMax"), own));
        assert!(!stop_command(&e(5001, 77, "systemctl", "systemctl show tyrosecd.service -p MemoryHigh"), own), "read-only verb");
        assert!(!stop_command(&e(5002, 77, "systemctl", "systemctl --no-pager status tyrosecd"), own));
        assert!(!stop_command(&e(5003, 77, "service", "service tyrosecd status"), own));
        assert!(!stop_command(&e(5004, 77, "systemctl", "systemctl restart nginx"), own));
        assert!(stop_command(&e(5005, 77, "systemctl", "systemctl stop tyrosecd"), own));
        assert!(stop_command(&e(5006, 77, "systemctl", "systemctl --now disable tyrosecd.service"), own));
        assert!(stop_command(&e(5007, 77, "service", "service tyrosecd stop"), own));
        assert!(stop_command(&e(5008, 77, "pkill", "pkill -f tyro"), own));
        assert!(!stop_command(&e(5009, own, "kill", "kill -0 1"), own), "own child");
    }

    #[test]
    fn maintenance_is_named_but_not_for_own_children() {
        let own = 4242;
        assert_eq!(maintenance_command(&[e(1, 0, "bash", "-bash")], own), None);
        assert_eq!(
            maintenance_command(&[e(2, 1, "logrotate", "/usr/sbin/logrotate /etc/logrotate.conf")], own).as_deref(),
            Some("logrotate (/usr/sbin/logrotate)")
        );
        assert!(maintenance_command(&[e(3, 1, "needrestart", "needrestart -r a")], own).is_some());
        assert_eq!(maintenance_command(&[e(4, own, "apt", "apt update")], own), None, "never the agent itself");
    }

    /// 0.9.22 F3: the stop report carries a chain whose names are vouched for by the program file; a forged name is `?name`
    #[test]
    fn trusted_chain_line_marks_forged_names() {
        use tyrosd_detect::proc::{trusted_names, Link};
        let l = |comm: &str, exe: &str, cmd: &str| Link { comm: comm.into(), exe: exe.into(), cmdline: cmd.into() };
        let sys = |p: &str| p.starts_with("/usr/bin/") || p.starts_with("/usr/sbin/") || p.starts_with("/bin/");
        // the real maintenance run: systemctl <- needrestart (perl script) <- unattended-upgr (python script)
        let real = vec![
            l("systemctl", "/usr/bin/systemctl", "systemctl restart tyrosecd.service"),
            l("needrestart", "/usr/bin/perl", "/usr/bin/perl /usr/sbin/needrestart -r a"),
            l("unattended-upgr", "/usr/bin/python3.12", "/usr/bin/python3 /usr/bin/unattended-upgrade"),
        ];
        let t = trusted_chain_text(&trusted_names(&real, &sys)).unwrap();
        assert_eq!(t, "\nTrusted chain: systemctl ← needrestart ← unattended-upgr");
        // a copy of bash in /tmp named needrestart: not a system program, so `?needrestart`
        let fake = vec![
            l("systemctl", "/usr/bin/systemctl", "systemctl restart tyrosecd.service"),
            l("needrestart", "/tmp/needrestart", "/tmp/needrestart"),
            l("unattended-upgr", "/tmp/x/unattended-upgr", "./unattended-upgr"),
        ];
        let t = trusted_chain_text(&trusted_names(&fake, &sys)).unwrap();
        assert_eq!(t, "\nTrusted chain: systemctl ← ?needrestart ← ?unattended-upgr");
        // a perl one-liner under the script name does not vouch either
        let inline = vec![l("systemctl", "/usr/bin/systemctl", "x"), l("needrestart", "/usr/bin/perl", "perl -e system('x')")];
        assert_eq!(trusted_chain_text(&trusted_names(&inline, &sys)).unwrap(), "\nTrusted chain: systemctl ← ?needrestart");
        // exited process / separator tricks
        assert_eq!(trusted_chain_text(&["systemctl".to_string()]), None);
        let t = trusted_chain_text(&["a ← b".to_string(), "x".to_string()]).unwrap();
        assert_eq!(t.matches('←').count(), 1, "{t}");
    }

    #[test]
    fn shutdown_commands() {
        let own = 4242;
        let none = vec![e(1, 0, "systemctl", "systemctl show tyrosecd.service"), e(2, 1, "bash", "-bash")];
        assert_eq!(shutdown_command(&none, own), None);
        for (comm, cmd) in [("reboot", "reboot"), ("shutdown", "shutdown -r now"), ("systemctl", "systemctl reboot"),
            ("systemctl", "/bin/systemctl --force poweroff"), ("systemctl", "systemctl isolate reboot.target"), ("init", "init 6")] {
            assert!(shutdown_command(&[e(10, 9, comm, cmd)], own).is_some(), "{cmd}");
        }
        assert_eq!(shutdown_command(&[e(10, 9, "systemctl", "systemctl isolate multi-user.target")], own), None);
        assert_eq!(shutdown_command(&[e(10, 9, "init", "init 3")], own), None);
        assert_eq!(shutdown_command(&[e(10, own, "systemctl", "systemctl reboot")], own), None, "never the agent itself");
    }
}
