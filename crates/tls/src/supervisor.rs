//! Parent side (inside the agent): starts the helper child only when a person switched the observer on, watches it,
//! keeps the shadow log, applies the restart policy. Everything fails open: whatever goes wrong here, the agent and the
//! web server go on; the worst case is "no TLS view".

use crate::budget::Backoff;
use crate::config;
use crate::support;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

const SHADOW_FILE: &str = "tls-shadow.jsonl";
const STATE_FILE: &str = "tls-state.json";
const BACKOFF_FILE: &str = "tls-backoff.json";
const SHADOW_MAX: u64 = 1 << 20;
const LINE_MAX: usize = 16 * 1024;

static STATE: OnceLock<Mutex<Option<serde_json::Value>>> = OnceLock::new();

// ---- findings for the central server (0.9.21, A4) -------------------------------------------------------------------------------------
//
// A finding leaves the host only when the central policy of this server is on AND the operator confirmed the notice there (`tls.ack`); a
// local `shadow` switch alone never sends anything (that is what its notice says). What is handed over is a short subset of the finding:
// rule, method, path without query, source address, status. Never the excerpt (`snippet`), the match hash, the host name, headers or bodies.
// The central server files every one of them as a trial hit (`rule_shadow`), never as an alarm.

/// findings that wait for the sender of the agent (bounded; the oldest are dropped)
const OUT_MAX: usize = 200;
/// at most this many findings an hour leave the host (the helper already reports one attack once a minute)
pub const SEND_PER_HOUR: u32 = 120;

#[derive(Default)]
struct Outbox {
    q: std::collections::VecDeque<serde_json::Value>,
    hour: i64,
    n: u32,
    /// held back: not allowed to send, over the hourly ceiling, or queue full
    dropped: u64,
    sent: u64,
}

static OUTBOX: Mutex<Option<Outbox>> = Mutex::new(None);

/// Findings may leave the host: the central policy is on, the notice was confirmed THERE and the confirmed text is the one that names the
/// sending (`ack_version`), no kill switch - and the person who runs this server confirmed that same text LOCALLY (`local_text`, the
/// `text_version` of `tls-mode.json`). A confirmation of the old text ("nothing is sent") never counts for sending. Pure.
pub fn send_allowed(c: Option<&config::Central>, local_text: u32) -> bool {
    local_text >= config::SEND_TEXT_VERSION && c.is_some_and(|c| c.enabled && c.ack && c.ack_version >= config::SEND_TEXT_VERSION && !c.disable)
}

/// `send_allowed` with the stored local switch: the observer must be on locally (`shadow`/`auto`) and the text confirmed there
pub fn sending_now(data_dir: &str) -> bool {
    let m = config::read(data_dir);
    m.on() && send_allowed(config::central().as_ref(), m.text_version)
}

/// The state of the observer for the inventory (`tls_state`) with the field `findings_sent`: true only while the helper runs AND findings may
/// leave the host. A central server shows "no data" for an observer that does not say so (an older agent, or no confirmation).
pub fn inventory_state(data_dir: &str) -> Option<serde_json::Value> {
    let mut s = current_state()?;
    let running = s.get("running").and_then(|r| r.as_bool()).unwrap_or(false);
    if let Some(o) = s.as_object_mut() {
        o.insert("findings_sent".into(), (running && sending_now(data_dir)).into());
    }
    Some(s)
}

fn field(v: &serde_json::Value, k: &str, max: usize) -> String {
    v.get(k).and_then(|x| x.as_str()).unwrap_or("").chars().filter(|c| !c.is_control()).take(max).collect()
}

/// The subset of a finding that may leave the host (`None` = not sendable: no usable rule name)
pub fn outgoing(f: &serde_json::Value) -> Option<serde_json::Value> {
    let rule = field(f, "rule", 64);
    // the grammar of the central server (`tls.<target>.<kind>`, each part `[a-z0-9_]` and 1 to 24 characters): anything else would be filed there
    // as an unknown rule, which becomes a real alarm once the trial is over
    let mut parts = rule.strip_prefix("tls.")?.split('.');
    let ok = |x: Option<&str>| x.is_some_and(|x| !x.is_empty() && x.len() <= 24 && x.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'));
    if !(ok(parts.next()) && ok(parts.next()) && parts.next().is_none()) {
        return None;
    }
    Some(serde_json::json!({
        "rule": rule,
        "target": field(f, "target", 40),
        "method": field(f, "method", 8),
        "path": safe_path(&field(f, "path", 400)),
        "ip": field(f, "ip", 64),
        "status": f.get("status").and_then(|x| x.as_u64()).filter(|s| (100..600).contains(s)),
        "ts": f.get("ts").and_then(|x| x.as_i64()).unwrap_or(0),
    }))
}


/// File name endings that stay readable in a path (`wp-login.php`, `app.js`)
const PATH_EXT: &[&str] = &["php", "phtml", "html", "htm", "js", "css", "json", "xml", "txt", "ico", "png", "jpg", "jpeg", "gif", "svg", "webp", "woff", "woff2", "map", "asp", "aspx", "jsp", "do", "action", "cgi", "pl", "py", "env", "git", "htaccess", "htpasswd", "svn", "sql", "bak", "zip", "gz", "tar", "yml", "yaml", "ini", "conf", "log"];

/// The path of a finding for the central server (N2): query and fragment are cut, and only structure stays readable - a segment of plain
/// words (`[A-Za-z_-]`, up to 24 characters) or a file name of such a word with a known ending. Everything else (digits, codes, tokens, e-mail
/// addresses, `anna.meier`, percent codes) becomes `*`. A user name written as a plain word still stays: that cannot be told from a
/// folder name, and the notice says so.
pub fn safe_path(p: &str) -> String {
    let base: String = p.chars().take(400).collect::<String>().split(['?', '#', ';']).next().unwrap_or("").to_string();
    let word = |s: &str| !s.is_empty() && s.len() <= 24 && s.bytes().all(|b| b.is_ascii_alphabetic() || b == b'_' || b == b'-');
    let seg = |s: &str| -> String {
        if s.is_empty() || word(s) {
            return s.to_string();
        }
        if let Some((stem, ext)) = s.rsplit_once('.') {
            if (stem.is_empty() || word(stem)) && PATH_EXT.contains(&ext.to_ascii_lowercase().as_str()) {
                return s.to_string();
            }
        }
        "*".to_string()
    };
    let out: String = base.split('/').map(seg).collect::<Vec<_>>().join("/");
    out.chars().take(200).collect()
}

fn queue_finding(f: &serde_json::Value, allowed: bool, now: i64) {
    let Ok(mut g) = OUTBOX.lock() else { return };
    let o = g.get_or_insert_with(Outbox::default);
    if now - o.hour >= 3600 {
        o.hour = now;
        o.n = 0;
    }
    let Some(out) = outgoing(f) else { return };
    if !allowed || o.n >= SEND_PER_HOUR {
        o.dropped += 1;
        return;
    }
    if o.q.len() >= OUT_MAX {
        o.q.pop_front();
        o.dropped += 1;
    }
    o.n += 1;
    o.q.push_back(out);
}

/// What waits to be sent (the sender thread of the agent calls this every few seconds). `allowed` = the permission is checked AGAIN now
/// (`sending_now`): where it was withdrawn (central `ack`/`enabled` taken back, kill switch, local switch off, helper stopped) the
/// queue is emptied and counted as held back, nothing goes out.
pub fn take_findings(allowed: bool) -> Vec<serde_json::Value> {
    OUTBOX
        .lock()
        .ok()
        .and_then(|mut g| {
            g.as_mut().map(|o| {
                let v: Vec<_> = o.q.drain(..).collect();
                if allowed {
                    o.sent += v.len() as u64;
                    v
                } else {
                    o.dropped += v.len() as u64;
                    Vec::new()
                }
            })
        })
        .unwrap_or_default()
}

/// The permission is gone (helper ended, switch off): the queue is emptied
pub fn clear_findings() {
    let _ = take_findings(false);
}

/// (sent, held back)
pub fn send_stats() -> (u64, u64) {
    OUTBOX.lock().ok().and_then(|g| g.as_ref().map(|o| (o.sent, o.dropped))).unwrap_or((0, 0))
}

/// the newest state for the inventory (`tls_state`), `None` while the observer was never switched on
pub fn current_state() -> Option<serde_json::Value> {
    STATE.get().and_then(|m| m.lock().ok().and_then(|g| g.clone()))
}

fn set_state(data_dir: &str, v: serde_json::Value) {
    if let Some(m) = STATE.get() {
        if let Ok(mut g) = m.lock() {
            *g = Some(v.clone());
        }
    }
    let p = Path::new(data_dir).join(STATE_FILE);
    let tmp = p.with_extension("tmp");
    if config::write_private(&tmp, v.to_string().as_bytes()).is_ok() {
        let _ = std::fs::rename(tmp, p);
    }
}

fn append_shadow(data_dir: &str, v: &serde_json::Value) {
    let p: PathBuf = Path::new(data_dir).join(SHADOW_FILE);
    if std::fs::metadata(&p).map(|m| m.len() > SHADOW_MAX).unwrap_or(false) {
        let _ = std::fs::rename(&p, p.with_extension("jsonl.1"));
    }
    use std::os::unix::fs::OpenOptionsExt;
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).mode(0o600).open(&p) {
        let _ = writeln!(f, "{v}");
    }
}

/// Start the supervisor thread (cheap while the observer is off: one small file read every 30 s)
pub fn start(data_dir: String) {
    if std::env::var("TYROSD_TLS").is_ok_and(|v| v == "0" || v == "off") {
        return;
    }
    let _ = STATE.set(Mutex::new(None));
    let _ = std::thread::Builder::new().name("tls-supervisor".into()).stack_size(512 * 1024).spawn(move || {
        let _ = tyrosd_ebpf_guard(|| supervise(&data_dir));
    });
}

fn tyrosd_ebpf_guard<F: FnOnce()>(f: F) -> bool {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).is_ok()
}

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// Supervisor loop (runs in the agent thread; `tyrosecd tls supervise` runs it in the foreground for tests).
/// Poll time: 30 s, `TYROSD_TLS_POLL_SECS` shortens it for lab tests.
pub fn supervise(data_dir: &str) {
    let poll: u64 = crate::lab_env("TYROSD_TLS_POLL_SECS").and_then(|v| v.parse().ok()).unwrap_or(30).clamp(1, 600);
    let _ = STATE.set(Mutex::new(None));
    let mut backoff: Backoff = std::fs::read_to_string(Path::new(data_dir).join(BACKOFF_FILE)).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
    let mut last_off_written = false;
    let mut seen_since = 0i64;
    let started = now();
    let mut told_restart = false;
    let mut last_reset = 0i64;
    loop {
        std::thread::sleep(Duration::from_secs(poll));
        let mode = config::read(data_dir);
        if !mode.on() {
            if !last_off_written && current_state().is_some() {
                set_state(data_dir, serde_json::json!({"mode":"off","running":false}));
                last_off_written = true;
            }
            continue;
        }
        last_off_written = false;
        // `tyrosecd tls enable` (a new switch time) after the last stop: whoever switches it on again by hand wants a new try now, not
        // after the pause of an earlier stop (typically the missing systemd drop-in, written by that very command)
        if mode.since != seen_since {
            seen_since = mode.since;
            // at most once an hour: a job that runs `tyrosecd tls enable --yes` all the time must not lift the daily limit again and again
            if may_reset(&backoff.stops, mode.since, now(), last_reset) {
                last_reset = now();
                backoff = Backoff::default();
                let _ = std::fs::remove_file(Path::new(data_dir).join(BACKOFF_FILE));
            }
        }
        if let Err(why) = gate_now(&mode) {
            set_state(data_dir, serde_json::json!({"mode":mode.mode,"running":false,"blocked":format!("policy: {why}")}));
            continue;
        }
        if let Err(why) = config::precondition(data_dir) {
            set_state(data_dir, serde_json::json!({"mode":"shadow","running":false,"blocked":why}));
            continue;
        }
        let scan = support::scan(Path::new("/"));
        if scan.targets.is_empty() {
            set_state(data_dir, serde_json::json!({"mode":"shadow","running":false,"blocked":"no supported web server found","unsupported":scan.unsupported}));
            continue;
        }
        // the systemd drop-in for bpf/perf_event_open (written by `tyrosecd tls enable` or `ebpf enable`) came AFTER this service process started:
        // the unit that runs us still filters the calls, the helper would fail and the pause of a stop would follow. Wait for the restart instead
        // (no stop is counted: the restart starts the helper at once).
        if restart_needed(tyrosd_ebpf::unit::written_secs(""), started, tyrosd_ebpf::unit::runs_under_systemd("")) {
            if !told_restart {
                told_restart = true;
                eprintln!("tyrosecd: TLS observer waits for a restart of the service: the systemd drop-in ebpf.conf (bpf, perf_event_open) is newer than this process - run: systemctl daemon-reload && systemctl restart tyrosecd");
            }
            set_state(data_dir, serde_json::json!({"mode":"shadow","running":false,"blocked":"restart needed: systemctl daemon-reload && systemctl restart tyrosecd (the systemd drop-in ebpf.conf is newer than the running service)"}));
            continue;
        }
        match backoff.wait(now()) {
            None => {
                set_state(data_dir, serde_json::json!({"mode":"shadow","running":false,"blocked":"stopped too often today; switch it on again by hand (tyrosecd tls enable)","stops":backoff.stops}));
                continue;
            }
            Some(w) if w > 0 => {
                set_state(data_dir, serde_json::json!({"mode":"shadow","running":false,"blocked":format!("pause after a stop, {w} s left")}));
                continue;
            }
            _ => {}
        }
        let why = run_helper(data_dir, &mode, &scan);
        // switched off or withdrawn: what still waits in the queue does not go out
        if why == "switched_off" || why == "central_disabled" {
            clear_findings();
        }
        // one line in the journal for every stop (never a silent pause): the reason and where to look
        if why != "switched_off" && why != "central_disabled" {
            let hint = if tyrosd_ebpf::unit::has_unit("") && !tyrosd_ebpf::unit::present("") {
                " - the service unit has no drop-in for bpf/perf_event_open: run `tyrosecd ebpf enable` (or `tyrosecd tls enable --yes` again), then systemctl daemon-reload && systemctl restart tyrosecd"
            } else {
                ""
            };
            eprintln!("tyrosecd: TLS observer helper stopped ({why}){hint}; the next try follows after a pause (details: tyrosecd tls status)");
        }
        // a stop by hand is no failure: only crashes, budget trips and the like count toward the daily limit
        if why != "switched_off" && why != "central_disabled" {
            backoff.note_stop(now());
        }
        let bp = Path::new(data_dir).join(BACKOFF_FILE);
        let _ = std::fs::write(&bp, serde_json::to_vec(&backoff).unwrap_or_default());
        // owner only (0.9.20 review N3)
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&bp, std::fs::Permissions::from_mode(0o600));
        }
        set_state(data_dir, serde_json::json!({"mode":"shadow","running":false,"last_stop":{"why":why,"at":now()}}));
    }
}

/// A new `tyrosecd tls enable` after the last stop lifts the pause, at most once an hour (`last_reset`)
fn may_reset(stops: &[i64], since: i64, now: i64, last_reset: i64) -> bool {
    !stops.is_empty() && stops.iter().all(|t| *t <= since) && now - last_reset >= 3600
}

/// The drop-in is newer than this process AND the process is the systemd service (a hand start, a container or a lab run is not filtered by
/// the unit: nothing to wait for)
fn restart_needed(dropin_written: Option<i64>, started: i64, under_systemd: bool) -> bool {
    under_systemd && dropin_written.is_some_and(|w| w > started)
}

/// Why a helper that left without a message of its own ended: exit code, or the signal. SIGSYS (31) is the system call filter of the
/// service unit refusing `bpf`/`perf_event_open` (the drop-in of `tyrosecd ebpf enable` is missing or not loaded yet).
fn exit_reason(status: &std::process::ExitStatus) -> String {
    use std::os::unix::process::ExitStatusExt;
    match (status.code(), status.signal()) {
        (Some(c), _) => format!("exit:{c}"),
        (None, Some(31)) => "killed:SIGSYS (system call filter of the service unit? check: tyrosecd ebpf status; the drop-in is written by tyrosecd ebpf enable or tyrosecd tls enable, then systemctl daemon-reload && systemctl restart tyrosecd)".into(),
        (None, Some(s)) => format!("killed:signal {s}"),
        (None, None) => "exit:-1".into(),
    }
}

/// Local key + central policy (see `config::gate`); the mail check only runs where it matters (mode `auto`)
fn gate_now(mode: &config::Mode) -> Result<(), &'static str> {
    let mail = mode.mode == "auto" && !config::mail_services(Path::new("/")).is_empty();
    config::gate(mode, config::central().as_ref(), mail)
}

/// Run one helper until it ends or the switch goes off; returns the reason
fn run_helper(data_dir: &str, mode: &config::Mode, scan: &support::Scan) -> String {
    let Ok(exe) = std::env::current_exe() else { return "no_exe".into() };
    let mut cmd = Command::new(exe);
    cmd.arg("tls").arg("helper");
    if mode.include_uri {
        cmd.arg("--include-uri");
    }
    let proxies: Vec<String> = config::trusted_proxies(data_dir).into_iter().filter(|p| crate::pipeline::Cidr::parse(p).is_some()).collect();
    if !proxies.is_empty() {
        cmd.env("TYROSD_TLS_PROXIES", proxies.join(","));
    }
    cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());
    unsafe {
        use std::os::unix::process::CommandExt;
        cmd.pre_exec(|| {
            // the helper dies with the agent, never dumps memory, and is the first to be killed under memory pressure
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
            libc::prctl(libc::PR_SET_DUMPABLE, 0);
            libc::setpriority(libc::PRIO_PROCESS, 0, 10);
            if let Ok(mut f) = std::fs::OpenOptions::new().write(true).open("/proc/self/oom_score_adj") {
                let _ = f.write_all(b"500");
            }
            Ok(())
        });
    }
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => return format!("spawn_failed:{}", e.kind() as u32),
    };
    let stdout = child.stdout.take().unwrap();
    let state = Arc::new(Mutex::new(serde_json::json!({"mode":"shadow","running":true,"since":now(),"targets":scan.targets,"unsupported":scan.unsupported})));
    let dd = data_dir.to_string();
    let st2 = state.clone();
    let reader = std::thread::spawn(move || {
        let mut r = BufReader::new(stdout);
        let mut buf = String::new();
        let mut last_why = String::new();
        loop {
            buf.clear();
            // bounded line: the child is our own process but its output is still treated as data
            let n = match r.by_ref().take(LINE_MAX as u64 + 1).read_line(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            if n > LINE_MAX {
                break;
            }
            let Ok(v) = serde_json::from_str::<serde_json::Value>(buf.trim()) else { continue };
            match v.get("t").and_then(|t| t.as_str()) {
                Some("finding") => {
                    let mut f = v.clone();
                    f["shadow"] = true.into();
                    append_shadow(&dd, &f);
                    queue_finding(&v, sending_now(&dd), now());
                    if let Ok(mut s) = st2.lock() {
                        let n = s["findings_shadow"].as_u64().unwrap_or(0) + 1;
                        s["findings_shadow"] = n.into();
                    }
                }
                Some("stats") => {
                    if let Ok(mut s) = st2.lock() {
                        s["stats"] = v.clone();
                        set_state(&dd, s.clone());
                    }
                }
                Some("attach") => {
                    if let Ok(mut s) = st2.lock() {
                        s["attach"] = v["attached"].clone();
                    }
                }
                Some("hello") => {
                    if let Ok(mut s) = st2.lock() {
                        s["hello"] = v.clone();
                        set_state(&dd, s.clone());
                    }
                }
                Some("stop") => {
                    last_why = v["why"].as_str().unwrap_or("?").to_string();
                    // a load that failed names its reason (kernel too old, BPF refused): shown, not retried in a hurry
                    if let Some(d) = v["detail"].as_str() {
                        last_why = format!("{last_why}: {}", d.chars().take(200).collect::<String>());
                    }
                }
                Some("blind") => {
                    // a window in which the sensor could not look at everything: findings of that time are a lower bound, so the
                    // shadow log says so (the absence of a finding there is no all-clear) and the state counts the windows
                    append_shadow(&dd, &v);
                    if let Ok(mut s) = st2.lock() {
                        let n = s["blind_windows"].as_u64().unwrap_or(0) + 1;
                        s["blind_windows"] = n.into();
                        s["last_blind"] = v.clone();
                    }
                }
                Some("throttle") => {
                    if let Ok(mut s) = st2.lock() {
                        s["throttle"] = v["level"].clone();
                    }
                }
                _ => {}
            }
        }
        last_why
    });
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let why = reader.join().unwrap_or_default();
                return if why.is_empty() { exit_reason(&status) } else { why };
            }
            Ok(None) => {}
            Err(_) => return "wait_failed".into(),
        }
        std::thread::sleep(Duration::from_secs(2));
        // switch off by hand (or the kill variable): stop the helper at once, the kernel unloads the probes
        let mode = config::read(data_dir);
        if !mode.on() {
            let _ = child.kill();
            let _ = child.wait();
            let _ = reader.join();
            return "switched_off".into();
        }
        // the central server can stop it at any time (heartbeat policy), also where the local key says `shadow`
        if gate_now(&mode).is_err() {
            let _ = child.kill();
            let _ = child.wait();
            let _ = reader.join();
            return "central_disabled".into();
        }
        let _ = started;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shadow_file_is_rotated_and_private() {
        let d = tempfile::tempdir().unwrap();
        let dd = d.path().to_str().unwrap();
        let big = serde_json::json!({"x": "y".repeat(2000)});
        for _ in 0..700 {
            append_shadow(dd, &big);
        }
        assert!(d.path().join("tls-shadow.jsonl.1").exists());
        assert!(std::fs::metadata(d.path().join("tls-shadow.jsonl")).unwrap().len() <= SHADOW_MAX + 4000);
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(d.path().join("tls-shadow.jsonl")).unwrap().permissions().mode() & 0o777, 0o600);
    }

    #[test]
    fn the_pause_is_lifted_by_a_new_enable_at_most_once_an_hour() {
        assert!(may_reset(&[100, 200], 300, 10_000, 0), "stops older than the new enable");
        assert!(!may_reset(&[100, 500], 300, 10_000, 0), "a stop after the enable stays");
        assert!(!may_reset(&[], 300, 10_000, 0), "nothing to lift");
        assert!(!may_reset(&[100], 300, 10_000 + 3599, 10_000), "the second enable within the hour: pause stays");
        assert!(may_reset(&[100], 300, 10_000 + 3600, 10_000), "after the hour again");
    }

    #[test]
    fn restart_is_only_awaited_under_systemd() {
        assert!(restart_needed(Some(200), 100, true));
        assert!(!restart_needed(Some(200), 100, false), "hand start or container: nothing filters");
        assert!(!restart_needed(Some(50), 100, true), "drop-in older than the process");
        assert!(!restart_needed(None, 100, true));
    }

    #[test]
    fn a_helper_that_ends_without_a_message_names_exit_or_signal() {
        let run = |c: &str| Command::new("sh").arg("-c").arg(c).status().unwrap();
        assert_eq!(exit_reason(&run("exit 3")), "exit:3");
        assert!(exit_reason(&run("kill -SYS $$")).starts_with("killed:SIGSYS"));
        assert_eq!(exit_reason(&run("kill -TERM $$")), "killed:signal 15");
    }
}

#[cfg(test)]
mod send_tests {
    use crate::config::TEST_POLICY as POLICY_LOCK;
    static QUEUE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    use super::*;
    use serde_json::json;

    fn finding() -> serde_json::Value {
        json!({"t":"finding","rule":"tls.body.sqli","kind":"sqli","target":"body","snippet":"id=1 UNION SELECT <x>","match_hash":"ab12","host":"shop.example","method":"POST","path":"/order","ip":"203.0.113.9","status":200,"ts":5,"hash":"h"})
    }

    #[test]
    fn only_the_central_notice_lets_findings_out() {
        let c = |e, a, d, v| Some(config::Central { enabled: e, ack: a, mail_ack: false, disable: d, ack_version: v });
        let v2 = config::TEXT_VERSION;
        assert!(send_allowed(c(true, true, false, 2).as_ref(), v2));
        assert!(!send_allowed(c(true, false, false, 2).as_ref(), v2), "no notice");
        assert!(!send_allowed(c(false, true, false, 2).as_ref(), v2), "central off");
        assert!(!send_allowed(c(true, true, true, 2).as_ref(), v2), "kill switch");
        assert!(!send_allowed(None, v2), "a local `shadow` switch alone sends nothing");
    }

    /// H1: a confirmation of the old text ("nothing is sent") - locally or centrally - never lets findings out
    #[test]
    fn an_old_confirmation_does_not_cover_sending() {
        let c = |v| Some(config::Central { enabled: true, ack: true, mail_ack: false, disable: false, ack_version: v });
        assert!(!send_allowed(c(2).as_ref(), 1), "local text version 1");
        assert!(!send_allowed(c(2).as_ref(), 0), "never confirmed locally");
        assert!(!send_allowed(c(1).as_ref(), 2), "central ack of the old text");
        assert!(!send_allowed(c(0).as_ref(), 2));
        assert!(send_allowed(c(2).as_ref(), 2));
        assert!(send_allowed(c(3).as_ref(), 3), "later versions include it");
        assert_eq!(config::TEXT_VERSION, 2, "the notice that names the sending is version 2");
    }

    /// the stored switch of 0.9.20 (text_version 1) stays quiet after the update; only a new `tls enable --yes` (version 2) plus the central
    /// notice of version 2 opens the way
    #[test]
    fn the_stored_switch_of_the_old_text_does_not_send() {
        let _g = POLICY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let d = tempfile::tempdir().unwrap();
        let dd = d.path().to_str().unwrap();
        let lab_off = std::env::var("TYROSD_TLS").is_ok_and(|v| v == "0" || v == "off");
        config::set_central(&json!({"tls": {"enabled": true, "ack": true, "ack_version": 2}}));
        config::write(dd, &config::Mode { mode: "shadow".into(), since: 1, text_version: 1, ..Default::default() }).unwrap();
        assert!(!sending_now(dd));
        config::write(dd, &config::Mode { mode: "shadow".into(), since: 2, text_version: 2, ..Default::default() }).unwrap();
        assert_eq!(sending_now(dd), !lab_off);
        // a central server of 0.9.20 says nothing about the version: the old text
        config::set_central(&json!({"tls": {"enabled": true, "ack": true}}));
        assert!(!sending_now(dd));
        // M5: the inventory says "findings_sent" only while the helper runs and sending is allowed
        config::set_central(&json!({"tls": {"enabled": true, "ack": true, "ack_version": 2}}));
        let _ = STATE.set(Mutex::new(None));
        set_state(dd, json!({"mode": "shadow", "running": true}));
        let v = inventory_state(dd).unwrap();
        assert_eq!(v["findings_sent"], json!(!lab_off));
        set_state(dd, json!({"mode": "shadow", "running": false}));
        assert_eq!(inventory_state(dd).unwrap()["findings_sent"], json!(false));
        config::write(dd, &config::Mode { mode: "shadow".into(), since: 3, text_version: 1, ..Default::default() }).unwrap();
        set_state(dd, json!({"mode": "shadow", "running": true}));
        assert_eq!(inventory_state(dd).unwrap()["findings_sent"], json!(false), "running, but the old text: nothing is sent");
        config::set_central(&json!({}));
    }

    /// N1: the permission is checked again when the queue is emptied
    #[test]
    fn a_withdrawn_permission_empties_the_queue() {
        let _g = QUEUE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        *OUTBOX.lock().unwrap() = None;
        for i in 0..5 {
            queue_finding(&finding(), true, 10_000 + i);
        }
        assert!(take_findings(false).is_empty(), "withdrawn: nothing leaves");
        assert!(take_findings(true).is_empty(), "and the queue is empty, not postponed");
        let held = send_stats().1;
        assert!(held >= 5, "{held}");
        queue_finding(&finding(), true, 10_100);
        clear_findings();
        assert!(take_findings(true).is_empty());
    }


    /// N2: only plain words and known file endings stay in the path
    #[test]
    fn the_path_keeps_only_structure() {
        assert_eq!(safe_path("/search.php?q=1&token=abc"), "/search.php");
        assert_eq!(safe_path("/reset/482913"), "/reset/*");
        assert_eq!(safe_path("/verify/482913/confirm"), "/verify/*/confirm");
        assert_eq!(safe_path("/profil/anna.meier"), "/profil/*");
        assert_eq!(safe_path("/u/max.mustermann@example.org/mail"), "/u/*/mail");
        assert_eq!(safe_path("/wp-admin/admin-ajax.php"), "/wp-admin/admin-ajax.php");
        assert_eq!(safe_path("/api/v1/orders;jsessionid=ABC"), "/api/*/orders");
        assert_eq!(safe_path("/a%20b/%2e%2e/etc"), "/*/*/etc");
        assert_eq!(safe_path("/x/0123456789abcdef0123456789abcdef"), "/x/*");
        assert_eq!(safe_path("/.env"), "/.env");
        assert_eq!(safe_path(""), "");
        assert!(safe_path(&"/aaaa".repeat(200)).len() <= 200);
        let mut f = finding();
        f["path"] = json!("/reset/482913?token=zz");
        assert_eq!(outgoing(&f).unwrap()["path"], "/reset/*");
    }

    /// N2: the central grammar `tls.<target>.<kind>`, each part [a-z0-9_] and 1..24 characters
    #[test]
    fn the_rule_name_follows_the_central_grammar() {
        let mut f = finding();
        for ok in ["tls.body.sqli", "tls.a.b", "tls.cookie_x.cmd_1"] {
            f["rule"] = json!(ok);
            assert!(outgoing(&f).is_some(), "{ok}");
        }
        for bad in ["tls.a.b.c", "tls.body", "tls.", "tls..x", "tls.x.", "tls.Body.sqli", "tls.body.sql-i", &format!("tls.{}.x", "a".repeat(25)), &format!("tls.x.{}", "b".repeat(25))] {
            f["rule"] = json!(bad);
            assert!(outgoing(&f).is_none(), "{bad}");
        }
    }

    #[test]
    fn the_outgoing_subset_has_no_excerpt_hash_or_host() {
        let o = outgoing(&finding()).unwrap();
        let t = o.to_string();
        for bad in ["UNION", "snippet", "match_hash", "shop.example", "ab12", "\"hash\""] {
            assert!(!t.contains(bad), "{bad}: {t}");
        }
        assert_eq!(o["rule"], "tls.body.sqli");
        assert_eq!(o["method"], "POST");
        assert_eq!(o["ip"], "203.0.113.9");
        let mut bad = finding();
        bad["rule"] = json!("tls.Body.sqli
");
        assert!(outgoing(&bad).is_none());
        bad["rule"] = json!("web_probes");
        assert!(outgoing(&bad).is_none());
    }

    #[test]
    fn the_queue_is_bounded_and_the_hour_has_a_ceiling() {
        let _g = QUEUE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        *OUTBOX.lock().unwrap() = None;
        queue_finding(&finding(), false, 1_000);
        assert!(take_findings(true).is_empty(), "not allowed: nothing is queued");
        for i in 0..(SEND_PER_HOUR + 30) {
            queue_finding(&finding(), true, 2_000 + i as i64);
        }
        let v = take_findings(true);
        assert!(v.len() <= OUT_MAX && v.len() as u32 == SEND_PER_HOUR, "{}", v.len());
        // next hour: allowed again
        queue_finding(&finding(), true, 2_000 + 3_700);
        assert_eq!(take_findings(true).len(), 1);
        assert!(send_stats().1 >= 31);
    }
}
