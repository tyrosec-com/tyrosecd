//! M2 – hold processes (plan 2026-11-28 "active defence"): a suspicious process and its children are **frozen**
//! (`SIGSTOP`), not killed – evidence stays, a false alarm is undone with one click (`SIGCONT`).
//!
//! Actions from the central server (local key `procs`): `proc_hold` (params `{"pid": …, "exe": …}`), `proc_release`
//! and `proc_kill` (params `{"of": <id of the hold action>}`). Never: PID 1, the agent, sshd, systemd, package
//! management, the master process of web server / PHP-FPM / databases. Held processes are kept in
//! `held.json`; safe mode (central server unreachable for 10 min or local switch) releases all of them.
//!
//! 0.9.12: a hold ends on its own – after `hold_minutes` from the action (default 30, at most 24 h) the processes are
//! continued, unless the central server released or killed them before. A false alarm therefore never freezes a
//! service for good. Also protected now: container runtimes, virtual machines, mail servers, fail2ban, kernel threads.

use std::sync::Mutex;

use tyrosd_proto as pb;

static LOCK: Mutex<()> = Mutex::new(());

/// Programs that are never held (system, remote access, the agent itself, package management; since 0.9.12 also
/// container runtimes, mail servers and fail2ban)
const PROTECTED: &[&str] = &[
    "systemd", "init", "sshd", "sshd-session", "sshd-auth", "tyrosecd", "dpkg", "apt", "apt-get", "dnf", "yum", "rpm", "zypper", "apk", "journald",
    "systemd-journal", "dbus-daemon", "containerd", "dockerd", "agetty", "login", "cron", "crond", "runc", "crun", "conmon", "exim", "exim4",
    "dovecot", "fail2ban-server",
];
/// Name prefixes that are never held (the kernel cuts process names to 15 characters): containerd-shim-runc-v2,
/// qemu-system-x86_64, qemu-kvm
const PROTECTED_PREFIX: &[&str] = &["containerd-shim", "qemu"];

/// Default and longest hold (minutes) – afterwards the processes are continued automatically
pub const HOLD_DEFAULT_MIN: u64 = 30;
pub const HOLD_MAX_MIN: u64 = 24 * 60;

fn stat_of(pid: i32) -> Option<(i32, u64, String)> {
    let s = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let (l, r) = (s.find('(')?, s.rfind(')')?);
    let comm = s[l + 1..r].to_string();
    let rest: Vec<&str> = s.get(r + 2..)?.split_whitespace().collect();
    Some((rest.get(1)?.parse().ok()?, rest.get(19)?.parse().ok()?, comm))
}

fn cmdline(pid: i32) -> String {
    std::fs::read(format!("/proc/{pid}/cmdline")).map(|b| String::from_utf8_lossy(&b).replace('\0', " ")).unwrap_or_default()
}

/// Master/parent processes of services (only their workers or children may be held)
pub fn is_master(comm: &str, cmd: &str) -> bool {
    let c = cmd.to_ascii_lowercase();
    // Apache workers share the name with their parent; the parent is protected via ppid 1 in `protected_pid`
    c.contains("master process") || c.starts_with("php-fpm: master") || matches!(comm, "mysqld" | "mariadbd" | "postgres" | "redis-server")
}

/// May this process be held?
pub fn protected_pid(pid: i32) -> Option<String> {
    if pid <= 2 || pid == std::process::id() as i32 {
        return Some("system process or the agent itself".into());
    }
    let (ppid, _, comm) = stat_of(pid)?;
    let cmd = cmdline(pid);
    let exe = std::fs::read_link(format!("/proc/{pid}/exe")).map(|x| x.to_string_lossy().into_owned()).ok();
    protected(&comm, &cmd, exe.as_deref(), ppid)
}

/// Protection rules on the values of one process (`exe` = None: no program file, e.g. a kernel thread)
pub fn protected(comm: &str, cmd: &str, exe: Option<&str>, ppid: i32) -> Option<String> {
    // kernel threads: children of kthreadd (PID 2), no program file and no command line
    if ppid == 2 || (exe.is_none() && cmd.trim().is_empty()) {
        return Some(format!("{comm} is a kernel thread"));
    }
    if PROTECTED.contains(&comm) || PROTECTED_PREFIX.iter().any(|p| comm.starts_with(p)) {
        return Some(format!("{comm} is never held"));
    }
    // fail2ban runs as a Python script (process name may be python3)
    if cmd.contains("fail2ban-server") {
        return Some("fail2ban is never held".into());
    }
    // the Postfix main process is called "master" (other programs use that name as well – only Postfix's)
    if comm == "master" && exe.is_some_and(|e| e.contains("/postfix/")) {
        return Some("the Postfix main process is never held".into());
    }
    if is_master(comm, cmd) || (ppid == 1 && matches!(comm, "apache2" | "httpd" | "nginx" | "lsphp" | "litespeed" | "frankenphp")) {
        return Some(format!("{comm} is the main process of a service – only its children can be held"));
    }
    None
}

/// Process and all descendants (from /proc) with their start time
pub fn tree(root: i32) -> Vec<(i32, u64)> {
    let mut parent: Vec<(i32, i32, u64)> = Vec::new();
    if let Ok(rd) = std::fs::read_dir("/proc") {
        for e in rd.flatten() {
            if let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<i32>().ok()) {
                if let Some((pp, st, _)) = stat_of(pid) {
                    parent.push((pid, pp, st));
                }
            }
        }
    }
    let mut out: Vec<(i32, u64)> = parent.iter().filter(|(p, _, _)| *p == root).map(|(p, _, s)| (*p, *s)).collect();
    let mut i = 0;
    while i < out.len() && out.len() < 500 {
        let cur = out[i].0;
        for (p, pp, s) in &parent {
            if *pp == cur && !out.iter().any(|(x, _)| x == p) {
                out.push((*p, *s));
            }
        }
        i += 1;
    }
    out
}

/// Signal exactly this process (pidfd: no mix-up with a reused PID); start time checked before
fn signal(pid: i32, start: u64, sig: i32) -> bool {
    if stat_of(pid).map(|(_, s, _)| s) != Some(start) {
        return false; // exited or PID reused
    }
    // SAFETY: plain system calls with checked results
    unsafe {
        let fd = libc::syscall(libc::SYS_pidfd_open, pid, 0) as i32;
        if fd >= 0 {
            let r = libc::syscall(libc::SYS_pidfd_send_signal, fd, sig, std::ptr::null::<libc::siginfo_t>(), 0);
            libc::close(fd);
            return r == 0;
        }
        libc::kill(pid, sig) == 0
    }
}

fn store(data_dir: &str) -> String {
    format!("{}/held.json", data_dir.trim_end_matches('/'))
}

fn load(data_dir: &str) -> Vec<serde_json::Value> {
    std::fs::read_to_string(store(data_dir)).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

/// Write held.json atomically (0.9.12): temp file, sync, rename – an interrupted write never leaves a half file that
/// would forget the held processes
fn save(data_dir: &str, v: &[serde_json::Value]) {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let target = store(data_dir);
    let tmp = format!("{target}.{}.tmp", std::process::id());
    let ok = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp)
        .and_then(|mut f| f.write_all(serde_json::Value::Array(v.to_vec()).to_string().as_bytes()).and_then(|_| f.sync_all()))
        .and_then(|_| std::fs::rename(&tmp, &target));
    if ok.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
}

/// Hold time from the action parameters (`hold_minutes`), default 30 min, at most 24 h
fn hold_minutes(p: &serde_json::Value) -> u64 {
    match p["hold_minutes"].as_u64() {
        Some(m) if m > 0 => m.min(HOLD_MAX_MIN),
        _ => HOLD_DEFAULT_MIN,
    }
}

/// Continue holds whose time is over (called every 15 s). → one message per ended hold
pub fn expire(data_dir: &str, now: i64) -> Vec<String> {
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let all = load(data_dir);
    if all.is_empty() {
        return Vec::new();
    }
    let (due, keep): (Vec<_>, Vec<_>) = all.into_iter().partition(|h| {
        // holds of older versions have no end: 30 min after their start
        let until = h["until"].as_i64().unwrap_or_else(|| h["since"].as_i64().unwrap_or(0) + HOLD_DEFAULT_MIN as i64 * 60);
        until <= now
    });
    if due.is_empty() {
        return Vec::new();
    }
    save(data_dir, &keep);
    due.iter()
        .map(|h| {
            let n: usize = h["pids"].as_array().into_iter().flatten().filter_map(|x| Some((x[0].as_i64()?, x[1].as_u64()?))).map(|(pid, st)| signal(pid as i32, st, libc::SIGCONT) as usize).sum();
            format!(
                "Hold #{} ended after its hold time: {} continued ({n} process(es)) – it was neither released nor killed in time",
                h["id"].as_u64().unwrap_or(0),
                h["exe"].as_str().unwrap_or("?")
            )
        })
        .collect()
}

/// `proc_hold`: freeze the process (its program must still match) and its children
pub fn hold(a: &pb::Action, data_dir: &str) -> Result<String, String> {
    let p: serde_json::Value = serde_json::from_str(&a.params).unwrap_or_default();
    let pid = p["pid"].as_i64().ok_or("process number missing")? as i32;
    let exe = p["exe"].as_str().unwrap_or("");
    if let Some(why) = protected_pid(pid) {
        return Err(format!("Not held: {why}"));
    }
    let now_exe = std::fs::read_link(format!("/proc/{pid}/exe")).map(|x| x.to_string_lossy().into_owned()).map_err(|_| "Process no longer exists".to_string())?;
    if !exe.is_empty() && now_exe.trim_end_matches(" (deleted)") != exe.trim_end_matches(" (deleted)") {
        return Err(format!("Process number now belongs to another program ({now_exe}) – not held"));
    }
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let t: Vec<(i32, u64)> = tree(pid).into_iter().filter(|(p, _)| protected_pid(*p).is_none()).collect();
    if t.is_empty() {
        return Err("Process no longer exists".into());
    }
    let held: Vec<(i32, u64)> = t.iter().copied().filter(|(p, s)| signal(*p, *s, libc::SIGSTOP)).collect();
    if held.is_empty() {
        // e.g. without CAP_KILL (drop-in from before 0.9.0) – never report success (test report F9)
        return Err(format!("Could not freeze {now_exe} (PID {pid}) – no permission to signal it (run \"sudo tyrosecd actions enable procs\" again) or it has exited"));
    }
    let mut all = load(data_dir);
    let since = tyrosd_core::now_ns() / 1_000_000_000;
    let minutes = hold_minutes(&p);
    all.push(serde_json::json!({ "id": a.id, "exe": now_exe, "pids": held, "since": since, "until": since + minutes as i64 * 60 }));
    save(data_dir, &all);
    let missed = t.len() - held.len();
    Ok(format!(
        "Process held: {now_exe} (PID {pid}) and {} child process(es) frozen{} – continue, kill or quarantine in the control center; continued automatically after {minutes} min",
        held.len().saturating_sub(1),
        if missed > 0 { format!(" ({missed} could not be frozen)") } else { String::new() }
    ))
}

fn finish(a: &pb::Action, data_dir: &str, sig: i32) -> Result<String, String> {
    let p: serde_json::Value = serde_json::from_str(&a.params).unwrap_or_default();
    let of = p["of"].as_u64().ok_or("reference to the hold missing")?;
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut all = load(data_dir);
    let Some(pos) = all.iter().position(|h| h["id"].as_u64() == Some(of)) else { return Err("This hold is no longer active".into()) };
    let h = all.remove(pos);
    let mut n = 0;
    for x in h["pids"].as_array().into_iter().flatten() {
        if let (Some(pid), Some(st)) = (x[0].as_i64(), x[1].as_u64()) {
            if sig == libc::SIGKILL {
                // a stopped process must be continued after SIGKILL? no – SIGKILL works on stopped processes
                n += signal(pid as i32, st, libc::SIGKILL) as usize;
            } else {
                n += signal(pid as i32, st, libc::SIGCONT) as usize;
            }
        }
    }
    save(data_dir, &all);
    let exe = h["exe"].as_str().unwrap_or("?");
    Ok(if sig == libc::SIGKILL { format!("Held process killed: {exe} ({n} process(es))") } else { format!("Held process continued: {exe} ({n} process(es))") })
}

pub fn release(a: &pb::Action, data_dir: &str) -> Result<String, String> {
    finish(a, data_dir, libc::SIGCONT)
}

pub fn kill(a: &pb::Action, data_dir: &str) -> Result<String, String> {
    finish(a, data_dir, libc::SIGKILL)
}

/// Safe mode on → continue every held process (nobody may be left with a frozen service)
pub fn on_safe_mode(data_dir: &str, on: bool) {
    if !on {
        return;
    }
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    for h in load(data_dir) {
        for x in h["pids"].as_array().into_iter().flatten() {
            if let (Some(pid), Some(st)) = (x[0].as_i64(), x[1].as_u64()) {
                signal(pid as i32, st, libc::SIGCONT);
            }
        }
    }
    save(data_dir, &[]);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protection_rules() {
        assert!(protected_pid(1).is_some());
        assert!(protected_pid(std::process::id() as i32).is_some());
        assert!(is_master("php-fpm8.3", "php-fpm: master process (/etc/php/8.3/fpm/php-fpm.conf)"));
        assert!(is_master("nginx", "nginx: master process /usr/sbin/nginx"));
        assert!(!is_master("php-fpm8.3", "php-fpm: pool www"));
        assert!(is_master("mysqld", ""));
    }

    #[test]
    fn more_protected_processes() {
        let none = |comm: &str, cmd: &str, exe: &str, ppid: i32| protected(comm, cmd, Some(exe), ppid);
        // kernel threads: child of kthreadd, or neither program file nor command line
        assert!(protected("kworker/0:1", "", None, 2).is_some());
        assert!(protected("ksoftirqd/0", "", None, 2).is_some());
        assert!(protected("weird", "", None, 1234).is_some());
        assert!(protected_pid(2).is_some());
        for (comm, cmd, exe) in [
            ("containerd-shim", "/usr/bin/containerd-shim-runc-v2 -namespace moby", "/usr/bin/containerd-shim-runc-v2"),
            ("runc", "runc init", "/usr/bin/runc"),
            ("qemu-system-x86", "qemu-system-x86_64 -m 2048", "/usr/bin/qemu-system-x86_64"),
            ("qemu-kvm", "/usr/libexec/qemu-kvm -name vm1", "/usr/libexec/qemu-kvm"),
            ("master", "/usr/lib/postfix/sbin/master -w", "/usr/lib/postfix/sbin/master"),
            ("master", "/usr/libexec/postfix/master -w", "/usr/libexec/postfix/master"),
            ("exim4", "/usr/sbin/exim4 -bd -q30m", "/usr/sbin/exim4"),
            ("dovecot", "/usr/sbin/dovecot -F", "/usr/sbin/dovecot"),
            ("fail2ban-server", "/usr/bin/python3 /usr/bin/fail2ban-server -xf start", "/usr/bin/python3.12"),
            ("python3", "/usr/bin/python3 /usr/bin/fail2ban-server -xf start", "/usr/bin/python3.12"),
        ] {
            assert!(none(comm, cmd, exe, 1).is_some(), "{comm}");
        }
        // still holdable: ordinary programs, an unrelated "master", a shell started by the web server
        assert!(none("master", "./master --port 9000", "/opt/game/master", 1234).is_none());
        assert!(none("python3", "python3 /tmp/x.py", "/usr/bin/python3.12", 1234).is_none());
        assert!(none("sh", "sh -c id", "/usr/bin/dash", 4321).is_none());
        assert!(none("xmrig", "", "/tmp/.x/xmrig (deleted)", 4321).is_none(), "a program file but empty command line is no kernel thread");
    }

    #[test]
    fn hold_time_from_the_action() {
        assert_eq!(hold_minutes(&serde_json::json!({})), 30);
        assert_eq!(hold_minutes(&serde_json::json!({ "hold_minutes": 0 })), 30);
        assert_eq!(hold_minutes(&serde_json::json!({ "hold_minutes": 90 })), 90);
        assert_eq!(hold_minutes(&serde_json::json!({ "hold_minutes": 999999 })), HOLD_MAX_MIN);
        assert_eq!(hold_minutes(&serde_json::json!({ "hold_minutes": "x" })), 30);
    }

    #[test]
    fn held_processes_continue_after_their_hold_time() {
        let dir = std::env::temp_dir().join(format!("tyrosd-procs-exp-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let dd = dir.to_string_lossy().into_owned();
        let mut c = std::process::Command::new("sleep").arg("30").spawn().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(200));
        let pid = c.id() as i32;
        let exe = std::fs::read_link(format!("/proc/{pid}/exe")).unwrap().to_string_lossy().into_owned();
        let a = pb::Action { id: 41, kind: "proc_hold".into(), params: serde_json::json!({ "pid": pid, "exe": exe, "hold_minutes": 5 }).to_string(), ..Default::default() };
        let m = hold(&a, &dd).unwrap();
        assert!(m.contains("after 5 min"), "{m}");
        let stopped = || std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap().contains(") T ");
        assert!(stopped());
        let h = &load(&dd)[0];
        let (since, until) = (h["since"].as_i64().unwrap(), h["until"].as_i64().unwrap());
        assert_eq!(until - since, 300);
        // before the end nothing happens
        assert!(expire(&dd, until - 1).is_empty());
        assert!(stopped());
        // at the end: continued and removed
        let msgs = expire(&dd, until);
        assert_eq!(msgs.len(), 1);
        assert!(msgs[0].starts_with("Hold #41 ended"), "{}", msgs[0]);
        assert!(!stopped(), "continued");
        assert!(load(&dd).is_empty());
        // hold written by an older version (no "until"): 30 min after "since"
        save(&dd, &[serde_json::json!({ "id": 1, "exe": "/x", "pids": [], "since": 1000 })]);
        assert!(expire(&dd, 1000 + 30 * 60 - 1).is_empty());
        assert_eq!(expire(&dd, 1000 + 30 * 60).len(), 1);
        // atomic write: no temp file left behind
        assert!(std::fs::read_dir(&dir).unwrap().flatten().all(|e| !e.file_name().to_string_lossy().ends_with(".tmp")));
        let _ = c.kill();
        let _ = c.wait();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn hold_continue_and_kill_a_child_tree() {
        let dir = std::env::temp_dir().join(format!("tyrosd-procs-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let dd = dir.to_string_lossy().into_owned();
        // sh with a sleeping child
        let mut c = std::process::Command::new("sh").args(["-c", "sleep 30 & sleep 30"]).spawn().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(300));
        let pid = c.id() as i32;
        let exe = std::fs::read_link(format!("/proc/{pid}/exe")).unwrap().to_string_lossy().into_owned();
        let a = pb::Action { id: 5, kind: "proc_hold".into(), params: serde_json::json!({ "pid": pid, "exe": exe }).to_string(), ..Default::default() };
        let m = hold(&a, &dd).unwrap();
        assert!(m.contains("Process held"), "{m}");
        let state = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
        assert!(state.contains(") T "), "stopped: {state}");
        assert!(tree(pid).len() >= 2, "children found");
        // wrong program → refused
        let bad = pb::Action { params: serde_json::json!({ "pid": pid, "exe": "/usr/bin/other" }).to_string(), ..a.clone() };
        assert!(hold(&bad, &dd).is_err());
        release(&pb::Action { id: 6, kind: "proc_release".into(), params: r#"{"of":5}"#.into(), ..Default::default() }, &dd).unwrap();
        let state = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
        assert!(!state.contains(") T "), "continued: {state}");
        hold(&pb::Action { id: 7, ..a }, &dd).unwrap();
        on_safe_mode(&dd, true);
        assert!(!std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap().contains(") T "), "safe mode continues");
        assert!(load(&dd).is_empty());
        let _ = c.kill();
        let _ = c.wait();
        let _ = std::fs::remove_dir_all(dir);
    }
}
