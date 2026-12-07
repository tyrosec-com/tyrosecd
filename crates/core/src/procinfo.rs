//! Process attribution via /proc (fanotify only provides the PID).
//! Must be read immediately on the raw event, otherwise short-lived processes
//! are gone (main plan 26.1).

use serde::Serialize;

#[derive(Serialize, Clone, Debug, Default)]
pub struct ProcInfo {
    pub pid: i32,
    pub exe: Option<String>,
    pub comm: Option<String>,
    /// comm names of the parent chain, starting with the process itself.
    pub chain: Vec<String>,
    pub gone: bool,
    /// Process or ancestor is a **verified** package manager (executable, not just the name – see `trust`).
    /// Must be determined on the raw event while the processes still exist.
    #[serde(skip)]
    pub pkg: bool,
}

fn comm(pid: i32) -> Option<String> {
    std::fs::read_to_string(format!("/proc/{pid}/comm")).ok().map(|s| s.trim_end().to_string())
}

pub fn ppid(pid: i32) -> Option<i32> {
    let s = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // Field 2 (comm) may contain spaces/parentheses → parse after the last ')'
    let rest = &s[s.rfind(')')? + 2..];
    rest.split_whitespace().nth(1)?.parse().ok()
}

pub fn exe(pid: i32) -> Option<String> {
    std::fs::read_link(format!("/proc/{pid}/exe")).ok().map(|p| p.to_string_lossy().into_owned())
}

/// Start time of a process (field 22 in /proc/<pid>/stat) – distinguishes a reused PID
fn start_time(pid: i32) -> Option<u64> {
    let s = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    s[s.rfind(')')? + 2..].split_whitespace().nth(19)?.parse().ok()
}

/// Short-term memory of verified package management processes: apt starts dozens of very short-lived dpkg processes.
/// If one has exited before its (delayed) events are processed, it still counts as verified –
/// but only within `PKG_MEMORY` and only if the PID has not meanwhile been taken by another process
/// (test run on a fresh VM: libtinfo/libtic “outside of a package update”, dpkg already exited).
const PKG_MEMORY: std::time::Duration = std::time::Duration::from_secs(60);
static PKG_SEEN: std::sync::Mutex<Option<std::collections::HashMap<i32, (Option<u64>, std::time::Instant, ProcInfo)>>> = std::sync::Mutex::new(None);

fn remember_pkg(info: &ProcInfo, start: Option<u64>) {
    let mut g = PKG_SEEN.lock().unwrap();
    let m = g.get_or_insert_with(Default::default);
    if m.len() > 4096 {
        m.retain(|_, (_, t, _)| t.elapsed() < PKG_MEMORY);
    }
    m.insert(info.pid, (start, std::time::Instant::now(), info.clone()));
}

/// verified package management process with this PID, seen recently, and the PID not reassigned since
fn recall_pkg(pid: i32, start_now: Option<u64>) -> Option<ProcInfo> {
    let g = PKG_SEEN.lock().unwrap();
    let (start, t, info) = g.as_ref()?.get(&pid)?;
    if t.elapsed() >= PKG_MEMORY {
        return None;
    }
    // if another process (different start time) already runs under the PID, the memory does not apply
    if start_now.is_some() && start_now != *start {
        return None;
    }
    let mut i = info.clone();
    i.gone = start_now.is_none();
    Some(i)
}

/// Exited process from the process memory: name, program and chain as reported at exec, marked as gone.
/// Never counts as package management (that needs the verified executable while it runs).
fn remembered(pid: i32) -> Option<ProcInfo> {
    let e = crate::proctable::recall(pid)?;
    let chain = crate::proctable::chain(pid, 8);
    Some(ProcInfo { pid, exe: (!e.exe.is_empty()).then_some(e.exe), comm: Some(e.comm), chain, gone: true, pkg: false })
}

/// Second look into the process memory for a process that was unknown at read time (see `Processor::process`)
pub fn late_recall(pid: i32) -> Option<ProcInfo> {
    if pid <= 0 || !crate::proctable::active() {
        return None;
    }
    remembered(pid)
}

pub fn lookup(pid: i32) -> ProcInfo {
    let start = start_time(pid);
    let mut info = ProcInfo { pid, ..Default::default() };
    info.comm = comm(pid);
    info.exe = exe(pid);
    if info.comm.is_none() {
        // already exited: recently verified as package management? Otherwise the process memory (proc connector)
        return recall_pkg(pid, None).or_else(|| remembered(pid)).unwrap_or(ProcInfo { gone: true, ..info });
    }
    let mut cur = pid;
    for _ in 0..8 {
        match comm(cur) {
            None if cur != pid => {
                // parent already exited (e.g. the shell a web shell started): rest of the chain from memory
                let rest = crate::proctable::chain(cur, 8 - info.chain.len().min(8));
                info.chain.extend(rest);
                break;
            }
            Some(c) => {
                // expensive check (exe, owner) only for names from the list
                if !info.pkg && crate::trust::PACKAGE_MANAGERS.contains(&c.as_str()) && crate::trust::verified_program(cur, &c) {
                    info.pkg = true;
                }
                info.chain.push(c)
            }
            None => break,
        }
        match ppid(cur) {
            Some(p) if p > 1 => cur = p,
            _ => break,
        }
    }
    if info.pkg {
        remember_pkg(&info, start);
        return info;
    }
    // exited during the check (or PID reassigned): chain/check incomplete → treat as “exited”
    // (then the package update window applies), otherwise an incompletely read dpkg would be known as unverified
    let now = start_time(pid);
    if now.is_none() || now != start {
        return recall_pkg(pid, None).or_else(|| remembered(pid)).unwrap_or(ProcInfo { gone: true, ..info });
    }
    // still running, not verified – maybe verified just before (e.g. chain briefly unreadable)
    recall_pkg(pid, start).unwrap_or(info)
}

#[cfg(test)]
mod pkg_memory_tests {
    use super::*;

    #[test]
    fn verified_pkg_is_remembered_only_for_same_process() {
        let info = ProcInfo { pid: 999_001, comm: Some("dpkg".into()), chain: vec!["dpkg".into(), "apt-get".into()], pkg: true, ..Default::default() };
        remember_pkg(&info, Some(4242));
        // exited: still counts as verified, marked as “exited”
        let r = recall_pkg(999_001, None).unwrap();
        assert!(r.pkg && r.gone && r.chain == info.chain);
        // the same process is still running
        assert!(recall_pkg(999_001, Some(4242)).is_some_and(|r| r.pkg && !r.gone));
        // PID reassigned meanwhile → no memory
        assert!(recall_pkg(999_001, Some(9999)).is_none());
        // unknown PID
        assert!(recall_pkg(999_002, None).is_none());
    }

    #[test]
    fn vanished_process_counts_as_gone() {
        // does not exist: exited, no chain, not verified
        let r = lookup(i32::MAX - 7);
        assert!(r.gone && !r.pkg && r.chain.is_empty());
        // own process: running, start time readable
        assert!(start_time(std::process::id() as i32).is_some());
    }
}

/// 0.9.13: the agent's own self-update. File events without a process (inotify hosts, the scan after the restart) on
/// the agent's program files are attributed to the agent itself, so the central server does not report its own update
/// as `agent_tampered` (fanotify never reports the agent's own writes). `applying` = the update thread is writing right
/// now (set by the agent just before `update::apply`); `restarted` = first minutes after a restart with an unconfirmed
/// update marker – then the program file only counts if it is the very program that runs (`same_inode`).
static SELF_UPDATE: std::sync::Mutex<Option<(String, std::time::Instant, bool)>> = std::sync::Mutex::new(None);

/// How long a self-update window stays open
pub const SELF_UPDATE_WINDOW: std::time::Duration = std::time::Duration::from_secs(600);

/// Open the self-update window: `dir` = folder of the agent program, `applying` see `SELF_UPDATE`
pub fn note_self_update(dir: &str, applying: bool) {
    *SELF_UPDATE.lock().unwrap_or_else(|e| e.into_inner()) = Some((dir.trim_end_matches('/').to_string(), std::time::Instant::now(), applying));
}

/// Close the self-update window (update rejected)
pub fn end_self_update() {
    *SELF_UPDATE.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

/// Pure decision (tested): is `path` one of the program files the self-update writes, inside an open window?
/// After the restart (`!applying`) the agent writes none of these files any more: `.new`/`.prev` only count if they
/// were changed before the window opened or are gone (`before_open`) – a live change of the rollback copy during the
/// window is someone else's (review 07.12.2026)
pub fn own_update_path(path: &str, dir: &str, applying: bool, same_inode: impl Fn() -> bool, before_open: impl Fn() -> bool) -> bool {
    let Some(name) = path.strip_prefix(dir).and_then(|r| r.strip_prefix('/')) else { return false };
    match name {
        "tyrosecd.new" | "tyrosecd.prev" => applying || before_open(),
        "tyrosecd" => applying || same_inode(),
        _ => false,
    }
}

/// The agent itself as writer of a self-update file event without a process, else None
pub fn own_update_writer(path: &str) -> Option<ProcInfo> {
    // cheap check first: this runs for every event without a process
    if !(path.ends_with("/tyrosecd") || path.ends_with("/tyrosecd.new") || path.ends_with("/tyrosecd.prev")) {
        return None;
    }
    let (dir, since, applying) = SELF_UPDATE.lock().unwrap_or_else(|e| e.into_inner()).clone()?;
    if since.elapsed() > SELF_UPDATE_WINDOW {
        return None;
    }
    let same_inode = || {
        use std::os::unix::fs::MetadataExt;
        match (std::fs::metadata(path), std::fs::metadata("/proc/self/exe")) {
            (Ok(a), Ok(b)) => a.dev() == b.dev() && a.ino() == b.ino(),
            _ => false,
        }
    };
    // changed (ctime) no later than the window opened, or gone (the scan reports the renamed `.new` as deleted)
    let before_open = || {
        use std::os::unix::fs::MetadataExt;
        let opened = std::time::SystemTime::now().checked_sub(since.elapsed()).and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok());
        match (std::fs::symlink_metadata(path), opened) {
            (Err(_), _) => true,
            (Ok(m), Some(o)) => m.ctime() <= o.as_secs() as i64,
            (Ok(_), None) => false,
        }
    };
    if !own_update_path(path, &dir, applying, same_inode, before_open) {
        return None;
    }
    let exe = std::env::current_exe().ok().map(|p| p.to_string_lossy().trim_end_matches(" (deleted)").to_string());
    Some(ProcInfo { pid: std::process::id() as i32, exe, comm: Some("tyrosecd".into()), chain: vec!["tyrosecd".into()], gone: false, pkg: false })
}

/// Does the process (or an ancestor) belong to a package manager? Only via the verified executable
/// (`ProcInfo::pkg`), never via the name (security review H4: symlink “dpkg” → bash).
pub fn is_package_manager(p: Option<&ProcInfo>) -> bool {
    p.is_some_and(|p| p.pkg)
}

#[cfg(test)]
mod self_update_tests {
    use super::own_update_path;

    #[test]
    fn only_the_update_files_inside_the_window() {
        let d = "/opt/tyrosecd/bin";
        // while the update thread writes: new, previous and the program itself
        for p in ["/opt/tyrosecd/bin/tyrosecd.new", "/opt/tyrosecd/bin/tyrosecd.prev", "/opt/tyrosecd/bin/tyrosecd"] {
            assert!(own_update_path(p, d, true, || false, || false), "{p}");
        }
        // after the restart: the program file only if it is the running program
        assert!(own_update_path("/opt/tyrosecd/bin/tyrosecd", d, false, || true, || false));
        assert!(!own_update_path("/opt/tyrosecd/bin/tyrosecd", d, false, || false, || true), "replaced by someone else");
        assert!(own_update_path("/opt/tyrosecd/bin/tyrosecd.prev", d, false, || false, || true), "changed before the restart");
        // after the restart nobody but an intruder changes the rollback copy or a new program
        assert!(!own_update_path("/opt/tyrosecd/bin/tyrosecd.prev", d, false, || true, || false), "changed inside the window");
        assert!(!own_update_path("/opt/tyrosecd/bin/tyrosecd.new", d, false, || true, || false));
        // other agent files stay strict (configuration, unit, other names)
        for p in ["/etc/tyrosecd/agent.toml", "/opt/tyrosecd/bin/tyrosecd2", "/opt/tyrosecd/bin/x/tyrosecd", "/opt/tyrosecd/binx/tyrosecd.new",
            "/etc/systemd/system/tyrosecd.service"] {
            assert!(!own_update_path(p, d, true, || true, || true), "{p}");
        }
    }
}
