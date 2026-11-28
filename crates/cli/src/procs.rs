//! M2 – hold processes (plan 2026-11-28 "active defence"): a suspicious process and its children are **frozen**
//! (`SIGSTOP`), not killed – evidence stays, a false alarm is undone with one click (`SIGCONT`).
//!
//! Actions from the central server (local key `procs`): `proc_hold` (params `{"pid": …, "exe": …}`), `proc_release`
//! and `proc_kill` (params `{"of": <id of the hold action>}`). Never: PID 1, the agent, sshd, systemd, package
//! management, the master process of web server / PHP-FPM / databases. Held processes are kept in
//! `held.json`; safe mode (central server unreachable for 10 min or local switch) releases all of them.

use std::sync::Mutex;

use tyrosd_proto as pb;

static LOCK: Mutex<()> = Mutex::new(());

/// Programs that are never held (system, remote access, the agent itself, package management)
const PROTECTED: &[&str] = &[
    "systemd", "init", "sshd", "sshd-session", "sshd-auth", "tyrosecd", "dpkg", "apt", "apt-get", "dnf", "yum", "rpm", "zypper", "apk", "journald",
    "systemd-journal", "dbus-daemon", "containerd", "dockerd", "agetty", "login", "cron", "crond",
];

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
    if pid <= 1 || pid == std::process::id() as i32 {
        return Some("system process or the agent itself".into());
    }
    let (ppid, _, comm) = stat_of(pid)?;
    let cmd = cmdline(pid);
    if PROTECTED.contains(&comm.as_str()) {
        return Some(format!("{comm} is never held"));
    }
    if is_master(&comm, &cmd) || (ppid == 1 && matches!(comm.as_str(), "apache2" | "httpd" | "nginx" | "lsphp" | "litespeed" | "frankenphp")) {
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

fn save(data_dir: &str, v: &[serde_json::Value]) {
    let _ = std::fs::write(store(data_dir), serde_json::Value::Array(v.to_vec()).to_string());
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
    all.push(serde_json::json!({ "id": a.id, "exe": now_exe, "pids": held, "since": tyrosd_core::now_ns() / 1_000_000_000 }));
    save(data_dir, &all);
    let missed = t.len() - held.len();
    Ok(format!(
        "Process held: {now_exe} (PID {pid}) and {} child process(es) frozen{} – continue, kill or quarantine in the control center",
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
