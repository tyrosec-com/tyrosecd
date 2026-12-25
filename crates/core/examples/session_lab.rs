//! Lab driver for the SSH session model (development and release gate only; the agent never runs this).
//!
//! It stands in for the three feeds of the agent in a lab host (WSL/Linux, root, the sshd under test visible in this PID namespace, for a
//! container `--pid=host`): the auth thread (it notices the sshd monitor `sshd: <user> [priv]` and calls `note_login`), the process table
//! (it reads every new process from /proc and calls `proctable::on_exec` - the audit session id is read there by the real code) and the file
//! sink (`--watch FILE` lines are turned into `on_file` calls by the lab script). Everything else is the real session code.
//!
//!   session_lab --secs N [--mode full|notable] [--no-audit]
//!
//! Output: one JSON line per login update / report / end on stdout.

use std::collections::HashSet;
use std::time::{Duration, Instant};
use tyrosd_core::session::{self, Out};

fn arg(a: &[String], n: &str) -> Option<String> {
    a.iter().position(|x| x == n).and_then(|i| a.get(i + 1).cloned())
}

fn pids() -> Vec<i32> {
    std::fs::read_dir("/proc").map(|rd| rd.flatten().filter_map(|e| e.file_name().to_string_lossy().parse().ok()).collect()).unwrap_or_default()
}

fn cmdline(pid: i32) -> String {
    std::fs::read(format!("/proc/{pid}/cmdline")).map(|b| String::from_utf8_lossy(&b).replace('\0', " ").trim().to_string()).unwrap_or_default()
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let secs: u64 = arg(&a, "--secs").and_then(|s| s.parse().ok()).unwrap_or(30);
    session::set_central(&arg(&a, "--mode").unwrap_or_else(|| "full".into()));
    session::set_local(true);
    let mut seen: HashSet<i32> = pids().into_iter().collect();
    let mut logins: HashSet<i32> = HashSet::new();
    let mut alive: HashSet<i32> = seen.clone();
    let start = Instant::now();
    let mut step = 0u64;
    // a program that execs in place (`bash -c 'a; b'` runs its last command without a fork) keeps its pid: noticed by the changed command line
    let mut cmds: std::collections::HashMap<i32, String> = std::collections::HashMap::new();
    let mut last_tick = Instant::now();
    // 0.9.21 (B2): `--login-delay-ms N` delivers the login to the model N ms late (the journal can be that late: a fast script is then already running)
    let delay = Duration::from_millis(arg(&a, "--login-delay-ms").and_then(|s| s.parse().ok()).unwrap_or(0));
    let mut late: Vec<(Instant, i32, String)> = Vec::new();
    // the sshd monitors that exist at the start belong to earlier logins: ignored
    for p in &seen {
        let c = cmdline(*p);
        if c.starts_with("sshd") && c.contains(" [priv]") {
            logins.insert(*p);
        }
    }
    while start.elapsed() < Duration::from_secs(secs) {
        let now: Vec<i32> = pids();
        let nowset: HashSet<i32> = now.iter().copied().collect();
        // the auth thread: the title of a new sshd monitor changes after the fork ("sshd: [accepted]" -> "sshd: user [priv]"), so look at every sshd
        for p in &now {
            if !logins.contains(p) && !std::fs::read_to_string(format!("/proc/{p}/stat")).is_ok_and(|st| st.rfind(')').and_then(|r| st.get(r + 2..)).and_then(|x| x.split_whitespace().nth(1).and_then(|n| n.parse::<i32>().ok())).is_some_and(|pp| logins.contains(&pp)))
                && std::fs::read_to_string(format!("/proc/{p}/comm")).is_ok_and(|c| c.starts_with("sshd")) {
                let c = cmdline(*p);
                if c.starts_with("sshd") && c.contains(" [priv]") && logins.insert(*p) {
                    let user = c.split_whitespace().nth(1).unwrap_or("").to_string();
                    late.push((Instant::now(), *p, user));
                }
            }
        }
        let (due, wait): (Vec<_>, Vec<_>) = late.drain(..).partition(|(t, _, _)| t.elapsed() >= delay);
        late = wait;
        for (_, p, user) in due {
            session::note_login(p, &user, "127.0.0.1", "publickey", 22);
        }
        for p in &now {
            if seen.insert(*p) {
                let c = cmdline(*p);
                if c.starts_with("sshd") {
                    continue;
                }
                // the process table: a program start
                if let Some(e) = tyrosd_core::proctable::read(*p) {
                    tyrosd_core::proctable::on_fork(e.ppid, *p);
                    let e = tyrosd_core::proctable::on_exec(*p);
                    let _ = e;
                }
            }
        }
        for p in &now {
            let c = cmdline(*p);
            if let Some(old) = cmds.get(p) {
                if old.split_whitespace().next() != c.split_whitespace().next() && !c.starts_with("sshd") && !c.is_empty() {
                    let _ = tyrosd_core::proctable::on_exec(*p);
                }
            }
            cmds.insert(*p, c);
        }
        cmds.retain(|p, _| nowset.contains(p));
        for p in alive.iter() {
            if !nowset.contains(p) {
                tyrosd_core::proctable::on_exit(*p);
            }
        }
        alive = nowset;
        if last_tick.elapsed() >= Duration::from_millis(250) {
            last_tick = Instant::now();
            step += 1;
            if std::env::var("LAB_DEBUG").is_ok() {
                for p in &logins {
                    eprintln!("scan {p}: {:?}", session::scan_session_process(*p));
                    for q in pids() {
                        if let Ok(st) = std::fs::read_to_string(format!("/proc/{q}/stat")) {
                            if st.contains(&format!(" {p} ")) {
                                eprintln!("  maybe child {q}: stat={} cmd={:?}", &st[..st.len().min(60)], cmdline(q));
                            }
                        }
                    }
                }
            }
            for o in session::tick(step) {
                let v = match o {
                    Out::Login(l) => serde_json::json!({"login": {"user": l.user, "session_pid": l.session_pid, "ses": l.ses, "auid": l.auid, "tty": l.tty, "count": l.count,
                        "close_ts_ns": l.close_ts_ns, "end_reason": l.end_reason, "boot_id": l.boot_id}}),
                    Out::Report(r) => serde_json::json!({"report": {"ses": r.ses, "auid": r.auid, "tty": r.tty, "login_pid": r.login_pid, "match": r.r#match, "conf": r.conf, "final": r.r#final,
                        "dropped": r.dropped, "complete": r.actions_complete, "src_user": r.src_user, "start": r.start_ts_ns, "end": r.end_ts_ns,
                        "actions": r.actions.iter().map(|x| serde_json::json!({"kind": x.kind, "pid": x.pid, "prog": x.prog, "cmd": x.cmd, "sub": x.sub, "target": x.target, "flags": x.flags})).collect::<Vec<_>>()}}),
                };
                println!("{v}");
            }
        }
        std::thread::sleep(Duration::from_millis(40));
    }
}
