//! Process memory: what the proc connector reported about processes (fork, exec, exit), kept for a short time after
//! the process has exited. Short-lived processes (a shell started by a web shell, `sh -c` from cron, dpkg helpers) are
//! often gone before their file events or their start are evaluated – reading /proc then yields nothing.
//!
//! Fed by the proc connector thread (`tyrosd-detect`), which reads the cheap values (comm, exe, cmdline, uid, ppid)
//! immediately on exec. Read only; nothing is changed on the system.
//!
//! Correctness with reused PIDs: every fork/exec replaces the entry of that PID, so while no kernel messages are lost
//! the entry always describes the latest process with this PID. Where the start time is known, it is compared too.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// How long an exited process stays in memory
pub const KEEP_AFTER_EXIT: Duration = Duration::from_secs(120);
/// Hard upper bound of entries (memory: well below 10 MB)
pub const MAX_ENTRIES: usize = 20_000;
const MAX_CMDLINE: usize = 1024;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Entry {
    pub pid: i32,
    pub ppid: i32,
    /// start time (field 22 of /proc/<pid>/stat) if it could be read
    pub start: Option<u64>,
    pub comm: String,
    pub exe: String,
    pub cmdline: String,
    pub uid: Option<u32>,
    /// effective user (status `Uid:` field 2) – root via SUID or a successful exploit
    pub euid: Option<u32>,
    /// set on exit
    pub exited: Option<Instant>,
    /// `LD_PRELOAD`/`LD_AUDIT` from the environment at the start, as `NAME='value'` (0.9.8) – no other variable is kept
    pub preload: String,
    /// 0.9.21: kernel audit session id (`/proc/<pid>/sessionid`; 0 = none or not read: only read while the session model is on)
    pub ses: u32,
    /// 0.9.21: audit login uid (`loginuid`), valid only with `ses != 0`
    pub auid: u32,
}

#[derive(Default)]
struct Table {
    map: HashMap<i32, (Entry, Instant)>,
}

impl Table {
    fn put(&mut self, e: Entry) {
        prune(self);
        self.map.insert(e.pid, (e, Instant::now()));
    }
}

static TABLE: Mutex<Option<Table>> = Mutex::new(None);
static ACTIVE: AtomicBool = AtomicBool::new(false);
/// kernel messages lost (sequence gaps, ENOBUFS)
pub static LOST: AtomicU64 = AtomicU64::new(0);
/// lookups of exited processes answered from memory
pub static RECALLED: AtomicU64 = AtomicU64::new(0);

/// The proc connector feeds the table (set by the listener once subscribed)
pub fn set_active(on: bool) {
    ACTIVE.store(on, Ordering::Relaxed);
}

pub fn active() -> bool {
    ACTIVE.load(Ordering::Relaxed)
}

fn with<R>(f: impl FnOnce(&mut Table) -> R) -> R {
    let mut g = TABLE.lock().unwrap_or_else(|e| e.into_inner());
    f(g.get_or_insert_with(Table::default))
}

fn prune(t: &mut Table) {
    if t.map.len() < MAX_ENTRIES {
        return;
    }
    t.map.retain(|_, (e, _)| e.exited.is_none_or(|x| x.elapsed() < KEEP_AFTER_EXIT));
    if t.map.len() >= MAX_ENTRIES {
        // still full (fork storm): drop the oldest tenth, exited ones first
        let mut v: Vec<(i32, bool, Instant)> = t.map.iter().map(|(p, (e, at))| (*p, e.exited.is_none(), *at)).collect();
        v.sort_by_key(|(_, running, at)| (*running, *at));
        for (p, _, _) in v.into_iter().take(MAX_ENTRIES / 10) {
            t.map.remove(&p);
        }
    }
}

pub fn insert(e: Entry) {
    with(|t| t.put(e));
}

/// fork: the child inherits name, program and command line of the parent until it calls exec
pub fn on_fork(parent: i32, child: i32) {
    with(|t| {
        prune(t);
        let base = t.map.get(&parent).map(|(e, _)| e.clone());
        let e = match base {
            Some(p) => Entry { pid: child, ppid: parent, start: None, exited: None, ..p },
            None => Entry { pid: child, ppid: parent, ..Default::default() },
        };
        t.map.insert(child, (e, Instant::now()));
    });
}

/// UID change reported by the kernel (setuid & co.): new real and effective user; returns the previous ones
/// (real, effective) if the process is known
pub fn on_uid(pid: i32, ruid: u32, euid: u32) -> Option<(Option<u32>, Option<u32>)> {
    with(|t| {
        let (e, _) = t.map.get_mut(&pid)?;
        let prev = (e.uid, e.euid);
        e.uid = Some(ruid);
        e.euid = Some(euid);
        Some(prev)
    })
}

/// effective user of a running process
pub fn euid(pid: i32) -> Option<u32> {
    let s = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    s.lines().find(|l| l.starts_with("Uid:"))?.split_whitespace().nth(2)?.parse().ok()
}

/// exec: read the cheap values right now (the process may be gone in a few milliseconds)
/// Program starts seen and those whose command line could not be read in time (0.9.7: measured instead of estimated)
pub static EXEC_TOTAL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
pub static EXEC_NO_CMDLINE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
/// Program starts not evaluated because the detection thread was behind (queue full); here since 0.9.12 so the
/// heartbeat can send it
pub static EXEC_QUEUE_FULL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Of those without command line: the process was already gone when the agent read it (race with a short-lived
/// process, typical on small or busy hosts because the agent runs at the lowest priority). The rest of
/// `EXEC_NO_CMDLINE` is alive without command line (kernel threads, zombies, programs that clear their argv).
pub static EXEC_GONE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub fn on_exec(pid: i32) -> Entry {
    EXEC_TOTAL.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let read_ok = read(pid);
    let gone = read_ok.is_none();
    let mut e = read_ok.unwrap_or_else(|| {
        EXEC_GONE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        // already exited: keep what fork told us (parent), mark the program as unknown
        with(|t| t.map.get(&pid).map(|(e, _)| Entry { exe: String::new(), cmdline: String::new(), ..e.clone() }))
            .unwrap_or(Entry { pid, ..Default::default() })
    });
    // 0.9.20: optional kernel sensor (eBPF, only when switched on): compares with this source and, in live mode, fills
    // in a process that was already gone when it was read (no effect while the sensor is off)
    if let Some(k) = crate::kernelsrc::old_exec(pid, gone, !e.cmdline.is_empty()) {
        e = Entry { ppid: if e.ppid > 0 { e.ppid } else { k.ppid }, ses: e.ses, auid: e.auid, ..k };
    }
    if e.cmdline.is_empty() {
        EXEC_NO_CMDLINE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
    insert(e.clone());
    // 0.9.21: SSH session model (one atomic load while it is off)
    crate::session::on_exec(&e);
    e
}

/// Live mode of the kernel sensor (0.9.20): the proc connector found the process already gone and left the table entry
/// empty (no program, no command line); the kernel's event, which arrives a moment later, fills it in. Only an empty
/// entry of the same parent is touched - never one that was read from /proc, and not one of another process that got the
/// PID since. Returns whether the entry was filled.
pub fn fill_gone(k: Entry) -> bool {
    with(|t| {
        let Some((cur, at)) = t.map.get_mut(&k.pid) else { return false };
        if !(cur.exe.is_empty() && cur.cmdline.is_empty()) || cur.start.is_some() || (cur.ppid > 0 && k.ppid > 0 && cur.ppid != k.ppid) || at.elapsed() > Duration::from_secs(10) {
            return false;
        }
        cur.comm = k.comm;
        cur.exe = k.exe;
        cur.cmdline = k.cmdline;
        cur.uid = k.uid;
        cur.euid = k.euid;
        if cur.ppid <= 0 {
            cur.ppid = k.ppid;
        }
        if cur.exited.is_none() {
            cur.exited = k.exited;
        }
        true
    })
}

pub fn on_exit(pid: i32) {
    with(|t| {
        if let Some((e, _)) = t.map.get_mut(&pid) {
            e.exited = Some(Instant::now());
        }
    });
    crate::session::on_exit(pid);
}

/// Without exit messages (agent in its own PID namespace, `execns`): mark entries whose process no longer runs (gone
/// from /proc or another start time under the PID) as exited. Returns how many were marked.
pub fn sweep_exited() -> usize {
    let alive: Vec<(i32, Option<u64>)> = with(|t| t.map.values().filter(|(e, _)| e.exited.is_none()).map(|(e, _)| (e.pid, e.start)).collect());
    let gone: Vec<i32> = alive.into_iter().filter(|(pid, start)| !runs(*pid, *start)).map(|(pid, _)| pid).collect();
    for pid in &gone {
        on_exit(*pid);
    }
    gone.len()
}

/// Does a process with this PID (and, if known, this start time) run?
fn runs(pid: i32, start: Option<u64>) -> bool {
    let Ok(s) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else { return false };
    let now = s.rfind(')').and_then(|r| s.get(r + 2..)).and_then(|r| r.split_whitespace().nth(19)).and_then(|x| x.parse::<u64>().ok());
    start.is_none() || now == start
}

/// Entry for a PID. `start_now`: start time of the process currently running under this PID (None = no process)
/// – an entry with a different known start time belongs to an earlier process and is not returned.
pub fn get(pid: i32, start_now: Option<u64>) -> Option<Entry> {
    with(|t| {
        let (e, _) = t.map.get(&pid)?;
        if e.exited.is_some_and(|x| x.elapsed() >= KEEP_AFTER_EXIT) {
            return None;
        }
        if let (Some(a), Some(b)) = (e.start, start_now) {
            if a != b {
                return None;
            }
        }
        if e.comm.is_empty() && e.exe.is_empty() {
            return None;
        }
        Some(e.clone())
    })
}

/// Lookup of a process that is no longer in /proc (counts as "recalled")
pub fn recall(pid: i32) -> Option<Entry> {
    let r = get(pid, None)?;
    RECALLED.fetch_add(1, Ordering::Relaxed);
    Some(r)
}

/// Names of the parent chain starting at `pid`, from memory (for parents that have already exited)
pub fn chain(pid: i32, depth: usize) -> Vec<String> {
    with(|t| {
        let mut out = Vec::new();
        let mut cur = pid;
        for _ in 0..depth {
            let Some((e, _)) = t.map.get(&cur) else { break };
            if e.comm.is_empty() {
                break;
            }
            out.push(e.comm.clone());
            if e.ppid <= 1 || e.ppid == cur {
                break;
            }
            cur = e.ppid;
        }
        out
    })
}

/// Processes the kernel reported as running (no exit seen) for at least `min_age` – candidates for the cross-check
/// against the /proc listing (hidden processes)
pub fn running(min_age: Duration) -> Vec<i32> {
    with(|t| t.map.iter().filter(|(_, (e, at))| e.exited.is_none() && at.elapsed() >= min_age).map(|(p, _)| *p).collect())
}

/// Processes started within `within` (newest first) – e.g. the `systemctl stop` that made systemd stop the agent
pub fn recent(within: Duration) -> Vec<Entry> {
    let mut v: Vec<(Instant, Entry)> = with(|t| t.map.values().filter(|(_, at)| at.elapsed() <= within).map(|(e, at)| (*at, e.clone())).collect());
    v.sort_by(|a, b| b.0.cmp(&a.0));
    v.into_iter().map(|(_, e)| e).collect()
}

pub fn len() -> usize {
    with(|t| t.map.len())
}

/// Read comm, exe, cmdline, uid, ppid and start time of a running process (None if it is gone)
pub fn read(pid: i32) -> Option<Entry> {
    // command line first: it disappears first when a short-lived process ends (0.9.7 – before, stat/exe were read first
    // and short commands like `auditctl -D` were often gone by the time the command line was read)
    let cmdline_raw = std::fs::read(format!("/proc/{pid}/cmdline")).ok();
    // environment right after it (0.9.8): only the preload variables are kept
    let preload = read_head(&format!("/proc/{pid}/environ"), 64 << 10).map(|b| preload_vars(&b)).unwrap_or_default();
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let (l, r) = (stat.find('(')?, stat.rfind(')')?);
    let comm = stat[l + 1..r].to_string();
    let rest: Vec<&str> = stat.get(r + 2..)?.split_whitespace().collect();
    let ppid = rest.get(1)?.parse().ok()?;
    let start = rest.get(19).and_then(|s| s.parse().ok());
    let exe = std::fs::read_link(format!("/proc/{pid}/exe")).map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
    let cmdline = cmdline_raw
        .map(|b| {
            let b = &b[..b.len().min(4096)];
            b.split(|c| *c == 0).filter(|s| !s.is_empty()).map(|s| String::from_utf8_lossy(s).into_owned()).collect::<Vec<_>>().join(" ")
        })
        .unwrap_or_default();
    let ids: Vec<u32> = std::fs::read_to_string(format!("/proc/{pid}/status"))
        .ok()
        .and_then(|s| s.lines().find(|l| l.starts_with("Uid:")).map(|l| l.split_whitespace().skip(1).filter_map(|x| x.parse().ok()).collect()))
        .unwrap_or_default();
    // 0.9.21: audit session of the process (two small reads), only while the SSH session model is on
    let (ses, auid) = if crate::session::active() { crate::session::audit_ids(pid) } else { (0, 0) };
    Some(Entry { pid, ppid, start, comm, exe, cmdline: cmdline.chars().take(MAX_CMDLINE).collect(), uid: ids.first().copied(), euid: ids.get(1).copied(), exited: None, preload, ses, auid })
}

/// First `max` bytes of a file
fn read_head(path: &str, max: u64) -> Option<Vec<u8>> {
    use std::io::Read;
    let mut b = Vec::new();
    std::fs::File::open(path).ok()?.take(max).read_to_end(&mut b).ok()?;
    Some(b)
}

/// `LD_PRELOAD`/`LD_AUDIT` from an environment block (`NAME=value\0…`) as `NAME='value' …`; every other variable is
/// dropped (environments hold passwords and tokens)
pub fn preload_vars(environ: &[u8]) -> String {
    environ
        .split(|b| *b == 0)
        .filter_map(|kv| {
            let name = ["LD_PRELOAD", "LD_AUDIT"].into_iter().find(|n| kv.starts_with(n.as_bytes()) && kv.get(n.len()) == Some(&b'='))?;
            let v = String::from_utf8_lossy(&kv[name.len() + 1..]).replace('\'', "");
            (!v.trim().is_empty()).then(|| format!("{name}='{}'", v.chars().take(512).collect::<String>()))
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// After lost kernel messages: take up all running processes that are not yet known (at most every 30 s)
pub fn resync() -> usize {
    static LAST: Mutex<Option<Instant>> = Mutex::new(None);
    {
        let mut g = LAST.lock().unwrap_or_else(|e| e.into_inner());
        if g.is_some_and(|t| t.elapsed() < Duration::from_secs(30)) {
            return 0;
        }
        *g = Some(Instant::now());
    }
    let Ok(rd) = std::fs::read_dir("/proc") else { return 0 };
    let mut n = 0;
    for d in rd.flatten() {
        let Some(pid) = d.file_name().to_str().and_then(|s| s.parse::<i32>().ok()) else { continue };
        let known = with(|t| t.map.get(&pid).is_some_and(|(e, _)| e.exited.is_none() && !e.comm.is_empty()));
        if !known {
            if let Some(e) = read(pid) {
                insert(e);
                n += 1;
            }
        }
    }
    n
}

#[cfg(test)]
mod tests {
    use super::*;

    // tests share the global table: unique PID ranges per test
    fn e(pid: i32, ppid: i32, comm: &str, start: Option<u64>) -> Entry {
        Entry { pid, ppid, start, comm: comm.into(), exe: format!("/usr/bin/{comm}"), cmdline: comm.into(), uid: Some(33), euid: Some(33), exited: None, preload: String::new(), ..Default::default() }
    }

    #[test]
    fn only_preload_variables_are_kept() {
        let env = b"PATH=/usr/bin\0DB_PASSWORD=secret\0LD_PRELOAD=/tmp/x.so\0LD_AUDIT=\0LD_PRELOAD_X=1\0LD_LIBRARY_PATH=/opt/lib\0";
        assert_eq!(preload_vars(env), "LD_PRELOAD='/tmp/x.so'");
        assert_eq!(preload_vars(b"LD_AUDIT=/dev/shm/a'b.so\0LD_PRELOAD=libjemalloc.so.2"), "LD_AUDIT='/dev/shm/ab.so' LD_PRELOAD='libjemalloc.so.2'");
        assert_eq!(preload_vars(b""), "");
        // the agent's own environment can be read and has no preload
        let own = read(std::process::id() as i32).unwrap();
        assert!(!own.preload.contains("PATH"));
    }

    #[test]
    fn exited_process_is_recalled_with_chain() {
        insert(e(910_001, 910_000, "php-fpm8.3", Some(10)));
        insert(e(910_000, 1, "php-fpm8.3", Some(5)));
        on_fork(910_001, 910_002);
        // child inherits the parent's name until exec
        assert_eq!(get(910_002, None).unwrap().comm, "php-fpm8.3");
        insert(e(910_002, 910_001, "sh", Some(20)));
        on_exit(910_002);
        on_exit(910_001);
        let r = recall(910_002).unwrap();
        assert_eq!(r.comm, "sh");
        assert_eq!(chain(910_002, 6), vec!["sh", "php-fpm8.3", "php-fpm8.3"]);
    }

    #[test]
    fn reused_pid_is_not_confused() {
        insert(e(920_001, 1, "old", Some(100)));
        // another process with a different start time runs under the PID
        assert!(get(920_001, Some(200)).is_none());
        assert!(get(920_001, Some(100)).is_some());
        // a new fork replaces the entry
        insert(e(920_000, 1, "cron", Some(1)));
        on_fork(920_000, 920_001);
        assert_eq!(get(920_001, None).unwrap().comm, "cron");
    }

    #[test]
    fn uid_change_returns_previous_effective_user() {
        insert(e(960_001, 1, "php-fpm8.3", None));
        assert_eq!(on_uid(960_001, 0, 0), Some((Some(33), Some(33))));
        assert_eq!(get(960_001, None).unwrap().euid, Some(0));
        assert_eq!(get(960_001, None).unwrap().uid, Some(0));
        assert_eq!(on_uid(960_999, 0, 0), None, "unknown process");
    }

    #[test]
    fn expired_entries_are_not_returned() {
        let mut x = e(930_001, 1, "gone", None);
        x.exited = Some(Instant::now() - KEEP_AFTER_EXIT - Duration::from_secs(1));
        insert(x);
        assert!(get(930_001, None).is_none());
    }

    #[test]
    fn unknown_fork_without_name_is_not_returned() {
        on_fork(940_000, 940_001);
        assert!(get(940_001, None).is_none());
    }

    #[test]
    fn bounded_size() {
        // fill beyond the limit (own table, the global one is shared by the tests): never more than MAX_ENTRIES,
        // running processes survive while exited ones can be dropped
        let mut t = Table::default();
        t.put(e(5, 1, "init-child", None));
        for i in 0..(MAX_ENTRIES as i32 + 500) {
            let mut x = e(1_000_000 + i, 1, "w", None);
            x.exited = Some(Instant::now());
            t.put(x);
        }
        assert!(t.map.len() <= MAX_ENTRIES);
        assert!(t.map.contains_key(&5));
    }

    #[test]
    fn sweep_marks_ended_processes() {
        // PIDs above the kernel limit (4194304) never run; the test process itself runs
        insert(e(2_000_000_001, 1, "gone", Some(1)));
        let me = read(std::process::id() as i32).unwrap();
        let mut other = me.clone();
        other.start = me.start.map(|s| s + 1); // same PID, other start time: an earlier process
        insert(e(2_000_000_002, 1, "x", None));
        sweep_exited();
        assert!(with(|t| t.map[&2_000_000_001].0.exited.is_some()));
        assert!(with(|t| t.map[&2_000_000_002].0.exited.is_some()));
        assert!(runs(me.pid, me.start));
        assert!(!runs(other.pid, other.start));
        assert!(runs(me.pid, None));
    }

    #[test]
    fn reads_own_process() {
        let me = read(std::process::id() as i32).unwrap();
        assert!(!me.comm.is_empty() && me.start.is_some() && me.uid.is_some() && me.euid.is_some());
        assert_eq!(euid(std::process::id() as i32), me.euid);
    }
}
