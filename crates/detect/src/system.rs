//! Package B (plan 2026-11-27): traces and hiding – read only, checked every 30 s.
//! - E3 log tampering: security logs deleted, truncated or replaced without a rotation (logrotate leaves a freshly
//!   rotated sibling such as `auth.log.1`)
//! - E4 hidden processes: a mount over `/proc/<pid>`; a process the kernel reported (fork/exec, no exit) that still
//!   exists but is missing from the `/proc` listing (userland rootkit)
//! - E5 kernel modules: kernel taint flags for out-of-tree/unsigned modules newly set; module loaded that is not
//!   part of the installed kernel's module tree

use std::collections::{HashMap, HashSet};
use std::os::unix::fs::{DirEntryExt, MetadataExt};

/// Logs whose disappearance or shrinking is a classic trace of an intruder
pub const LOGS: &[&str] = &[
    "/var/log/auth.log", "/var/log/secure", "/var/log/syslog", "/var/log/messages", "/var/log/wtmp", "/var/log/btmp",
    "/var/log/lastlog", "/var/log/faillog", "/var/log/audit/audit.log",
];

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct LogState {
    pub ino: u64,
    pub size: u64,
    /// the first 4 KiB are only zero bytes (0.9.7: log overwritten in place with zeros, same size – `dd if=/dev/zero`)
    pub zero_head: bool,
}

/// The first 4 KiB of a non-empty file are all zero bytes
fn zero_head(path: &str, size: u64) -> bool {
    if size == 0 {
        return false;
    }
    let Ok(mut f) = std::fs::File::open(path) else { return false };
    let mut buf = [0u8; 4096];
    let n = std::io::Read::read(&mut f, &mut buf).unwrap_or(0);
    n > 0 && buf[..n].iter().all(|b| *b == 0)
}

/// Snapshot of one log: own state + rotated siblings (`auth.log.1`, `auth.log-20261127.gz` …) with their inode
#[derive(Clone, Debug, Default, PartialEq)]
pub struct LogSnap {
    pub state: Option<LogState>,
    pub siblings: HashMap<String, u64>,
}

pub fn snap(path: &str) -> LogSnap {
    let state = std::fs::metadata(path).ok().filter(|m| m.is_file()).map(|m| LogState { ino: m.ino(), size: m.size(), zero_head: zero_head(path, m.size()) });
    let (dir, name) = path.rsplit_once('/').unwrap_or(("/", path));
    let siblings = std::fs::read_dir(dir)
        .map(|rd| {
            rd.flatten()
                .filter_map(|e| Some((e.file_name().to_str()?.to_string(), e.ino())))
                .filter(|(n, _)| n != name && n.starts_with(name) && n[name.len()..].starts_with(['.', '-']))
                .collect()
        })
        .unwrap_or_default();
    LogSnap { state, siblings }
}

/// Verdict for one log between two snapshots (None = fine). A new or renewed rotated sibling (new name or new
/// inode under a known name – `rotate 1`, copytruncate) means logrotate or savelog did its job – then deleting,
/// shrinking or replacing is normal. Only deleting a sibling does not count as a rotation.
pub fn log_verdict(prev: &LogSnap, now: &LogSnap) -> Option<&'static str> {
    let rotated = now.siblings.iter().any(|(n, i)| prev.siblings.get(n) != Some(i));
    let (Some(p), now_state) = (prev.state, now.state) else { return None };
    if rotated {
        return None;
    }
    match now_state {
        None => Some("deleted"),
        Some(n) if n.ino != p.ino && n.size < p.size => Some("replaced by a smaller file"),
        Some(n) if n.ino == p.ino && n.size < p.size => Some(if n.size == 0 { "emptied" } else { "shortened" }),
        Some(n) if n.zero_head && !p.zero_head => Some("overwritten with zeros"),
        _ => None,
    }
}

/// E4a: mounts whose target is a process directory in /proc (hides that process from ps/top)
pub fn proc_mounts(mountinfo: &str) -> Vec<String> {
    mountinfo
        .lines()
        .filter_map(|l| l.split_whitespace().nth(4))
        .filter(|t| t.strip_prefix("/proc/").is_some_and(|r| !r.is_empty() && r.split('/').next().is_some_and(|p| p.chars().all(|c| c.is_ascii_digit()))))
        .map(String::from)
        .collect()
}

/// E4b: processes the kernel reported that exist (signal 0 succeeds) but are missing from the /proc listing.
/// Thread ids are not listed in /proc either – so the number must still be a process of its own (Tgid = PID).
pub fn hidden_pids(candidates: &[i32], listed: &HashSet<i32>) -> Vec<i32> {
    candidates
        .iter()
        .copied()
        .filter(|p| *p > 1 && !listed.contains(p))
        // SAFETY: kill with signal 0 only checks existence/permission, sends nothing
        .filter(|p| unsafe { libc::kill(*p, 0) } == 0)
        .filter(|p| tgid(*p) == Some(*p))
        .collect()
}

fn tgid(pid: i32) -> Option<i32> {
    let s = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    s.lines().find(|l| l.starts_with("Tgid:"))?.split_whitespace().nth(1)?.parse().ok()
}

pub fn proc_listing() -> HashSet<i32> {
    std::fs::read_dir("/proc")
        .map(|rd| rd.flatten().filter_map(|e| e.file_name().to_str().and_then(|s| s.parse().ok())).collect())
        .unwrap_or_default()
}

/// E5: kernel taint bits for out-of-tree (O = 4096) and unsigned (E = 8192) modules
pub const TAINT_OOT: u64 = 1 << 12;
pub const TAINT_UNSIGNED: u64 = 1 << 13;

pub fn taint() -> u64 {
    std::fs::read_to_string("/proc/sys/kernel/tainted").ok().and_then(|s| s.trim().parse().ok()).unwrap_or(0)
}

pub fn modules() -> HashSet<String> {
    std::fs::read_to_string("/proc/modules")
        .map(|s| s.lines().filter_map(|l| l.split_whitespace().next().map(String::from)).collect())
        .unwrap_or_default()
}

/// Module names of the installed kernel's tree (/lib/modules/<release>/**.ko*), `-` and `_` treated alike
pub fn module_tree() -> HashSet<String> {
    let rel = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    let mut out = HashSet::new();
    let mut stack = vec![std::path::PathBuf::from(format!("/lib/modules/{}", rel.trim()))];
    let mut n = 0;
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else { continue };
        for e in rd.flatten() {
            n += 1;
            if n > 200_000 {
                return out;
            }
            let p = e.path();
            if e.file_type().is_ok_and(|t| t.is_dir()) {
                stack.push(p);
            } else if let Some(name) = p.file_name().and_then(|f| f.to_str()) {
                if let Some(base) = name.split(".ko").next().filter(|_| name.contains(".ko")) {
                    out.insert(base.replace('-', "_"));
                }
            }
        }
    }
    out
}

/// State between two rounds of the system watch
#[derive(Default)]
pub struct Watch {
    pub logs: HashMap<String, LogSnap>,
    pub taint: Option<u64>,
    pub modules: Option<HashSet<String>>,
    tree: Option<HashSet<String>>,
    /// suspicion of a hidden process must hold in two rounds (avoids races with exiting processes)
    pub hidden_seen: HashSet<i32>,
    /// 0.9.7 effect checks: audit rule count/enabled, firewall rule count, active security services (A6: `svc`)
    pub audit: Option<(usize, bool)>,
    pub fw_rules: Option<usize>,
    fw_low_once: bool,
    /// B7: last seen SELinux mode (`Some(true)` enforcing) and "permissive seen once" (confirmed in the next round)
    selinux_enforcing: Option<bool>,
    selinux_low_once: bool,
    svc: SvcTrack,
    /// B5.1: size of the mail queue (measured every 5 min in a thread of its own)
    mailq: crate::mailq::Tracker,
    /// USB mass storage devices seen so far (0.9.7, usb2shell CVE-2026-98232); None until the first round
    pub usb: Option<HashSet<String>>,
}

/// One finding of the system watch: (rule, severity, title, detail, key)
pub type Finding = (&'static str, &'static str, String, String, String);

/// Findings about a state that lasts – reported again in every round while it exists (a mount over /proc/<pid>, a
/// hidden process) – are deduplicated by the caller. All other findings describe an event (a log deleted or emptied,
/// auditing switched off, a module loaded, a service stopped) and are reported every time (0.9.8: deleting a log that
/// had been emptied 40 minutes before was swallowed by the 6-hour deduplication).
pub fn lasting_state(rule: &str) -> bool {
    matches!(rule, "proc_hidden_mount" | "process_hidden" | "mail_queue_large")
}

impl Watch {
    pub fn round(&mut self, candidates: &[i32]) -> Vec<Finding> {
        let mut out = Vec::new();
        // E3
        for l in LOGS {
            let now = snap(l);
            if let Some(prev) = self.logs.get(*l) {
                if let Some(what) = log_verdict(prev, &now) {
                    out.push(("log_tampered", "high", format!("Security log {what}: {l}"),
                        format!("{l} was {what} without a log rotation – intruders often wipe their traces this way\nSize before: {} bytes",
                            prev.state.map(|s| s.size).unwrap_or(0)), l.to_string()));
                }
            }
            self.logs.insert(l.to_string(), now);
        }
        // E4a
        // mounts of the host (PID 1) – the agent's own mount namespace (systemd hardening) does not see them all
        // (test 28.11.2026: a bind mount over /proc/<pid> on the host was missed with /proc/self/mountinfo)
        if let Ok(mi) = std::fs::read_to_string("/proc/1/mountinfo").or_else(|_| std::fs::read_to_string("/proc/self/mountinfo")) {
            for t in proc_mounts(&mi) {
                out.push(("proc_hidden_mount", "critical", format!("Process hidden by a mount over {t}"),
                    format!("Something is mounted over {t} – the process with this number no longer shows up in ps/top. A known technique to hide malware."), t));
            }
        }
        // E4b
        let listed = proc_listing();
        let hidden = hidden_pids(candidates, &listed);
        for p in &hidden {
            if self.hidden_seen.contains(p) {
                let e = tyrosd_core::proctable::get(*p, None);
                let (comm, exe) = e.map(|e| (e.comm, e.exe)).unwrap_or_default();
                out.push(("process_hidden", "critical", format!("Hidden process: {comm} (PID {p})"),
                    format!("PID {p} exists according to the kernel but is missing from the /proc listing – typical of a rootkit that hides processes\nProgram: {exe}"),
                    format!("{p}|{exe}")));
            }
        }
        self.hidden_seen = hidden.into_iter().collect();
        // E5
        let t = taint();
        if let Some(prev) = self.taint {
            let new = t & !prev & (TAINT_OOT | TAINT_UNSIGNED);
            if new != 0 {
                let kind = if new & TAINT_UNSIGNED != 0 { "unsigned" } else { "out-of-tree" };
                out.push(("kernel_module_tainted", "high", format!("Kernel module loaded: {kind}"),
                    format!("The kernel now reports an {kind} module (taint {prev} → {t}). Legitimate for DKMS drivers (e.g. after a driver update), otherwise typical of a kernel rootkit."),
                    format!("taint|{t}")));
            }
        }
        self.taint = Some(t);
        out.extend(self.fast_round());
        out.extend(self.effect_round());
        out
    }

    /// Every 5 s (0.9.7): newly loaded kernel modules. `insmod x.ko; sleep 5; rmmod x` was missed by the 30-s round.
    pub fn fast_round(&mut self) -> Vec<Finding> {
        let mut out = Vec::new();
        // USB mass storage attached (physical, passed through to a VM, emulated): on a server this is rare – and the way
        // in for kernel flaws in the USB storage drivers (usb2shell). Devices present at agent start are the baseline.
        let usb = usb_storage_devices(std::path::Path::new("/sys/bus/usb/devices"));
        if let Some(prev) = &self.usb {
            for (id, desc) in &usb {
                if !prev.contains(id) {
                    out.push(("usb_storage_connected", "high", format!("USB storage device connected: {desc}"),
                        format!("A USB mass storage device was connected ({desc}, {id}). On a server this is unusual – USB storage drivers have had serious kernel flaws (e.g. usb2shell, CVE-2026-98232: root code execution just by plugging in a prepared device)."),
                        id.clone()));
                }
            }
        }
        self.usb = Some(usb.into_iter().map(|(id, _)| id).collect());
        let mods = modules();
        // first round: modules already loaded before the agent started are checked too
        let empty = HashSet::new();
        let prev = self.modules.as_ref().unwrap_or(&empty);
        let fresh: Vec<&String> = mods.difference(prev).collect();
        if !fresh.is_empty() {
            let tree = self.tree.get_or_insert_with(module_tree);
            // module tree of the running kernel missing or incomplete (kernel updated, old tree removed): no verdict
            let usable = tree.len() >= 100;
            for m in fresh {
                if usable && !tree.contains(&m.replace('-', "_")) {
                    out.push(("kernel_module_unknown", "high", format!("Kernel module loaded that is not part of the kernel: {m}"),
                        format!("Module {m} was loaded and is not in /lib/modules of the running kernel – legitimate for DKMS drivers, otherwise typical of a kernel rootkit."),
                        m.clone()));
                }
            }
        }
        self.modules = Some(mods);
        out
    }

    /// Every 30 s (0.9.7): effects instead of commands – short commands like `auditctl -D` end before their command
    /// line can be read, their effect stays. Each finding needs the bad state in two rounds in a row (a firewall
    /// manager rebuilding its rules, a service restart are not reported).
    fn effect_round(&mut self) -> Vec<Finding> {
        let mut out = Vec::new();
        if let Some(now) = audit_state() {
            if let Some((rules, enabled)) = self.audit {
                if rules > 0 && now.0 == 0 {
                    out.push(("audit_disabled", "high", "Audit rules deleted".to_string(),
                        format!("All {rules} audit rules are gone (auditctl -D or similar) – intruders switch off auditing before they act."), "rules".to_string()));
                }
                if enabled && !now.1 {
                    out.push(("audit_disabled", "high", "Auditing switched off".to_string(),
                        "The kernel audit system was switched off (auditctl -e 0) – intruders switch off auditing before they act.".to_string(), "enabled".to_string()));
                }
            }
            self.audit = Some(now);
        }
        if let Some(n) = firewall_rule_count() {
            let prev = self.fw_rules.unwrap_or(0);
            let collapsed = prev >= 20 && n * 10 <= prev;
            if collapsed && self.fw_low_once {
                out.push(("firewall_flushed", "high", "Firewall rules flushed".to_string(),
                    format!("The firewall rule set shrank from {prev} to {n} lines and stayed that way – the server is now open to all connections."), format!("{prev}")));
                self.fw_rules = Some(n);
                self.fw_low_once = false;
            } else if collapsed {
                self.fw_low_once = true; // confirm in the next round (keeps the old count as reference)
            } else {
                self.fw_rules = Some(n);
                self.fw_low_once = false;
            }
        }
        // B7: SELinux switched from enforcing to permissive (`setenforce 0`, often a short command that ends before it can
        // be read): one tiny read, state in two rounds; unreadable or missing file = no statement
        if selinux_step(&mut self.selinux_enforcing, &mut self.selinux_low_once, selinux_enforce()) {
            out.push(("security_service_stopped", "high", "Security service stopped: selinux".to_string(),
                "SELinux was enforcing and is now permissive (setenforce 0 or a changed boot setting) – it only logs violations now and protects nothing.".to_string(), "selinux".to_string()));
        }
        // A6: states instead of yes/no; a failed or timed-out systemctl means "unknown", never "everything stopped"
        let states = security_states(self.svc.prev_active());
        for s in self.svc.step(states) {
            let sev = match crate::guards::find(&s).map(|g| g.tier) {
                Some(crate::guards::Tier::Medium) => "medium",
                _ => "high",
            };
            out.push(("security_service_stopped", sev, format!("Security service stopped: {s}"),
                format!("{s} was running and has stayed stopped – logging or protection on this server is reduced."), s.clone()));
        }
        // B5.1: mail queue (the measurement runs in a thread of its own; this call only takes its result)
        out.extend(self.mailq.poll());
        out
    }
}

/// State of one guard in one round
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Active,
    /// activating, reloading, deactivating: a restart or package update in progress
    Transitional,
    /// inactive, failed, unknown, not installed
    Down,
}

/// A service in a transitional state for more rounds than this counts as stopped (10 rounds = 5 minutes)
pub const TRANSITION_MAX: u32 = 10;

/// Memory of the guard check between two rounds: who was active, who stopped (to be confirmed), who is in transition
#[derive(Default)]
pub struct SvcTrack {
    prev: Option<HashSet<String>>,
    once: HashSet<String>,
    trans: HashMap<String, u32>,
}

impl SvcTrack {
    /// Guards that were active in the last round (None before the first round)
    pub fn prev_active(&self) -> Option<&HashSet<String>> {
        self.prev.as_ref()
    }

    /// One round. `None` = state unknown (systemctl failed or timed out): the round is skipped, nothing changes.
    /// Returns the ids to report: active in an earlier round, down in two rounds in a row (restarts by logrotate or a
    /// package update do not count), reported once. A transitional state counts as running for `TRANSITION_MAX` rounds.
    pub fn step(&mut self, now: Option<HashMap<&'static str, State>>) -> Vec<String> {
        let Some(now) = now else { return Vec::new() };
        let mut active: HashSet<String> = HashSet::new();
        for (id, st) in &now {
            match st {
                State::Active => {
                    self.trans.remove(*id);
                    active.insert(id.to_string());
                }
                State::Transitional => {
                    let n = self.trans.entry(id.to_string()).or_insert(0);
                    *n += 1;
                    // only what ran before stays "running"; something that is just starting is not (yet) active
                    if *n <= TRANSITION_MAX && self.prev.as_ref().is_some_and(|p| p.contains(*id)) {
                        active.insert(id.to_string());
                    }
                }
                State::Down => {
                    self.trans.remove(*id);
                }
            }
        }
        self.trans.retain(|id, _| now.get(id.as_str()) == Some(&State::Transitional));
        let mut report = Vec::new();
        if let Some(prev) = &self.prev {
            let gone: HashSet<String> = prev.difference(&active).cloned().collect();
            report = gone.intersection(&self.once).cloned().collect();
            report.sort();
            // reported once; still to be confirmed: the newly stopped ones
            self.once = gone.into_iter().filter(|s| !report.contains(s)).collect();
        }
        // remember what runs now, plus services whose stop is still to be confirmed
        let mut keep = active;
        keep.extend(self.once.iter().cloned());
        self.prev = Some(keep);
        report
    }
}

/// Parse the output of `systemctl is-active <units…>` (one line per unit, in the given order). A guard with several units
/// is `Active` if one is active, else `Transitional` if one is. Fewer lines than units (cut or broken output) → None.
pub fn parse_states(out: &str, units: &[(String, &'static str)]) -> Option<HashMap<&'static str, State>> {
    let lines: Vec<&str> = out.lines().collect();
    if lines.len() < units.len() {
        return None;
    }
    let mut m: HashMap<&'static str, State> = HashMap::new();
    for ((_, id), l) in units.iter().zip(&lines) {
        let st = match l.trim() {
            "active" => State::Active,
            "activating" | "reloading" | "deactivating" | "refreshing" => State::Transitional,
            _ => State::Down,
        };
        let e = m.entry(*id).or_insert(State::Down);
        let rank = |s: State| match s { State::Active => 2, State::Transitional => 1, State::Down => 0 };
        if rank(st) > rank(*e) {
            *e = st;
        }
    }
    Some(m)
}

/// Names of running processes (comm, 15 characters) – for scripts (python, perl, shell) also the first two arguments'
/// base names. Only reads `<root>/<pid>/comm` and the first 2 KiB of `cmdline`, at most 50,000 entries.
pub fn process_names(root: &std::path::Path) -> HashSet<String> {
    use std::io::Read;
    let mut out = HashSet::new();
    let Ok(rd) = std::fs::read_dir(root) else { return out };
    let cut = |s: &str| s.chars().take(15).collect::<String>();
    for e in rd.flatten().take(50_000) {
        let name = e.file_name();
        if !name.to_str().is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())) {
            continue;
        }
        let Ok(comm) = std::fs::read_to_string(e.path().join("comm")) else { continue };
        let comm = comm.trim().to_string();
        let script = comm.starts_with("python") || comm.starts_with("perl") || matches!(comm.as_str(), "sh" | "bash" | "dash" | "ruby");
        if script {
            if let Ok(f) = std::fs::File::open(e.path().join("cmdline")) {
                let mut buf = Vec::new();
                let _ = f.take(2048).read_to_end(&mut buf);
                for a in buf.split(|b| *b == 0).skip(1).take(2) {
                    let a = String::from_utf8_lossy(a);
                    if let Some(b) = a.rsplit('/').next().filter(|b| !b.starts_with('-') && !b.is_empty()) {
                        out.insert(cut(b));
                    }
                }
            }
        }
        out.insert(cut(&comm));
    }
    out
}

/// Does a process of this guard run? (`script` guards are also found by the script name in the command line)
pub fn guard_running(g: &crate::guards::Guard, procs: &HashSet<String>) -> bool {
    g.procs.iter().any(|p| procs.contains(&p.chars().take(15).collect::<String>()))
}

/// States of all watched guards. With systemd: one `systemctl is-active` (time limit, output limit); a guard whose
/// unit is down but was active before is checked against the process list (service started by hand outside systemd).
/// Without systemd (Alpine/OpenRC, Devuan, sysvinit): process list only. `None` = unknown (systemctl failed/hung).
pub fn security_states(prev: Option<&HashSet<String>>) -> Option<HashMap<&'static str, State>> {
    let units = crate::guards::watch_units();
    if std::path::Path::new("/run/systemd/system").is_dir() {
        let mut cmd = std::process::Command::new("systemctl");
        cmd.arg("is-active");
        for (u, _) in units {
            cmd.arg(u);
        }
        // is-active prints one line per unit in the given order (exit code ≠ 0 if any is inactive – read anyway)
        let o = tyrosd_core::cmd::output(&mut cmd, std::time::Duration::from_secs(10), 64 << 10)?;
        let mut st = parse_states(&o.text(), units)?;
        let suspects: Vec<&'static crate::guards::Guard> = crate::guards::GUARDS
            .iter()
            .filter(|g| g.watch && !g.procs.is_empty() && st.get(g.id) == Some(&State::Down) && prev.is_some_and(|p| p.contains(g.id)))
            .collect();
        if !suspects.is_empty() {
            let procs = process_names(std::path::Path::new("/proc"));
            for g in suspects {
                if guard_running(g, &procs) {
                    st.insert(g.id, State::Active);
                }
            }
        }
        return Some(st);
    }
    let procs = process_names(std::path::Path::new("/proc"));
    if procs.is_empty() {
        return None; // process list unreadable: unknown, not "everything stopped"
    }
    Some(crate::guards::GUARDS.iter().filter(|g| g.watch && !g.procs.is_empty()).map(|g| (g.id, if guard_running(g, &procs) { State::Active } else { State::Down })).collect())
}

/// USB devices with a mass storage interface (class 08): (id = bus port path + vendor:product + serial, description)
pub fn usb_storage_devices(root: &std::path::Path) -> Vec<(String, String)> {
    let Ok(rd) = std::fs::read_dir(root) else { return Vec::new() };
    let rd_s = |p: std::path::PathBuf| std::fs::read_to_string(p).map(|s| s.trim().to_string()).unwrap_or_default();
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        // interface entries look like "1-1.2:1.0"
        let Some((dev, _)) = name.split_once(':') else { continue };
        if rd_s(e.path().join("bInterfaceClass")) != "08" || !seen.insert(dev.to_string()) {
            continue;
        }
        let d = root.join(dev);
        let (vid, pid) = (rd_s(d.join("idVendor")), rd_s(d.join("idProduct")));
        let id = format!("{dev}|{vid}:{pid}|{}", rd_s(d.join("serial")));
        let label = [rd_s(d.join("manufacturer")), rd_s(d.join("product"))].iter().filter(|x| !x.is_empty()).cloned().collect::<Vec<_>>().join(" ");
        let desc = if label.is_empty() { format!("{vid}:{pid}") } else { format!("{} ({vid}:{pid})", label.chars().take(60).collect::<String>()) };
        out.push((id, desc));
    }
    out
}

/// SELinux mode from `/sys/fs/selinux/enforce` (`Some(true)` enforcing, `Some(false)` permissive); `None`: not there,
/// not a regular file or unreadable. Reads at most 8 bytes, never starts `getenforce`.
fn selinux_enforce() -> Option<bool> {
    use std::io::Read;
    let p = "/sys/fs/selinux/enforce";
    if !std::fs::metadata(p).ok()?.is_file() {
        return None;
    }
    let mut buf = Vec::new();
    std::fs::File::open(p).ok()?.take(8).read_to_end(&mut buf).ok()?;
    match String::from_utf8_lossy(&buf).trim() {
        "1" => Some(true),
        "0" => Some(false),
        _ => None,
    }
}

/// One round of the SELinux watch: `true` once, when enforcing was seen before and permissive in two rounds in a row.
/// A system that starts permissive (or never was enforcing) reports nothing; back to enforcing resets.
pub fn selinux_step(prev: &mut Option<bool>, low_once: &mut bool, now: Option<bool>) -> bool {
    match now {
        None => false,
        Some(true) => {
            *prev = Some(true);
            *low_once = false;
            false
        }
        Some(false) => {
            if *prev != Some(true) {
                *prev = Some(false);
                *low_once = false;
                false
            } else if *low_once {
                *prev = Some(false);
                *low_once = false;
                true
            } else {
                *low_once = true;
                false
            }
        }
    }
}

/// Audit status: (number of rules, enabled) – None if auditctl is not installed or does not answer
fn audit_state() -> Option<(usize, bool)> {
    let ctl = ["/usr/sbin/auditctl", "/sbin/auditctl"].into_iter().find(|p| std::path::Path::new(p).exists())?;
    let t = std::time::Duration::from_secs(10);
    let status = tyrosd_core::cmd::text(std::process::Command::new(ctl).arg("-s"), t, 64 << 10)?;
    let enabled = status.lines().any(|l| l.trim().starts_with("enabled") && l.split_whitespace().nth(1).is_some_and(|v| v != "0"));
    let list = tyrosd_core::cmd::text(std::process::Command::new(ctl).arg("-l"), t, 4 << 20)?;
    let rules = list.lines().filter(|l| l.starts_with('-')).count();
    Some((rules, enabled))
}

/// Number of firewall rule lines (nftables, else iptables) – None without a firewall tool
fn firewall_rule_count() -> Option<usize> {
    let t = std::time::Duration::from_secs(15);
    for (exe, args) in [("/usr/sbin/nft", &["list", "ruleset"][..]), ("/sbin/nft", &["list", "ruleset"][..])] {
        if std::path::Path::new(exe).exists() {
            if let Some(s) = tyrosd_core::cmd::text(std::process::Command::new(exe).args(args), t, 16 << 20) {
                return Some(s.lines().filter(|l| { let l = l.trim(); !l.is_empty() && l != "}" && !l.starts_with('#') }).count());
            }
        }
    }
    for exe in ["/usr/sbin/iptables-save", "/sbin/iptables-save"] {
        if std::path::Path::new(exe).exists() {
            if let Some(s) = tyrosd_core::cmd::text(&mut std::process::Command::new(exe), t, 16 << 20) {
                return Some(s.lines().filter(|l| l.starts_with('-')).count());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selinux_watch_needs_two_rounds_after_enforcing() {
        let (mut prev, mut once) = (None, false);
        let mut run = |now: Option<bool>| selinux_step(&mut prev, &mut once, now);
        // starts permissive / missing: never reports
        assert!(!run(Some(false)) && !run(Some(false)) && !run(None));
        // enforcing, then permissive: second round reports once, not again
        assert!(!run(Some(true)));
        assert!(!run(Some(false)), "first round only remembered");
        assert!(run(Some(false)), "confirmed");
        assert!(!run(Some(false)) && !run(Some(false)), "reported once");
        // short permissive blip (setenforce 0 / 1 within a round) is not reported; unreadable state changes nothing
        assert!(!run(Some(true)));
        assert!(!run(Some(false)));
        assert!(!run(None));
        assert!(!run(Some(true)));
        assert!(!run(Some(false)), "counter was reset");
        assert!(run(Some(false)));
    }

    fn s(ino: u64, size: u64, sib: &[(&str, u64)]) -> LogSnap {
        LogSnap { state: Some(LogState { ino, size, zero_head: false }), siblings: sib.iter().map(|(n, i)| (n.to_string(), *i)).collect() }
    }

    #[test]
    fn log_tampering_vs_rotation() {
        let before = s(1, 5000, &[("auth.log.1", 7)]);
        assert_eq!(log_verdict(&before, &s(1, 0, &[("auth.log.1", 7)])), Some("emptied"));
        assert_eq!(log_verdict(&before, &s(1, 1200, &[("auth.log.1", 7)])), Some("shortened"));
        assert_eq!(log_verdict(&before, &LogSnap { state: None, siblings: before.siblings.clone() }), Some("deleted"));
        assert_eq!(log_verdict(&before, &s(2, 10, &[("auth.log.1", 7)])), Some("replaced by a smaller file"));
        // deleting the rotated copy as well is no rotation
        assert_eq!(log_verdict(&before, &s(1, 0, &[])), Some("emptied"));
        // rotation: new sibling, renewed sibling (rotate 1: old file becomes auth.log.1), copytruncate, dateext
        assert_eq!(log_verdict(&before, &s(2, 0, &[("auth.log.1", 8), ("auth.log.2.gz", 7)])), None);
        assert_eq!(log_verdict(&before, &s(2, 0, &[("auth.log.1", 1)])), None);
        assert_eq!(log_verdict(&before, &s(1, 0, &[("auth.log.1", 9)])), None);
        assert_eq!(log_verdict(&before, &s(1, 0, &[("auth.log.1", 7), ("auth.log-20261127", 9)])), None);
        // growing, unchanged, never existed: fine
        assert_eq!(log_verdict(&before, &s(1, 6000, &[("auth.log.1", 7)])), None);
        assert_eq!(log_verdict(&LogSnap::default(), &LogSnap::default()), None);
        // overwritten in place with zeros (same inode, same size): T1485 `dd if=/dev/zero of=/var/log/syslog`
        let mut z = s(1, 5000, &[("auth.log.1", 7)]);
        z.state.as_mut().unwrap().zero_head = true;
        assert_eq!(log_verdict(&before, &z), Some("overwritten with zeros"));
        assert_eq!(log_verdict(&z, &z), None, "reported once, not again while it stays zero");
        // emptied, then deleted later: two separate events, both reported (no 6-hour deduplication for events)
        let emptied = s(1, 0, &[("auth.log.1", 7)]);
        assert_eq!(log_verdict(&before, &emptied), Some("emptied"));
        assert_eq!(log_verdict(&emptied, &LogSnap { state: None, siblings: emptied.siblings.clone() }), Some("deleted"));
        assert!(!lasting_state("log_tampered") && !lasting_state("audit_disabled") && lasting_state("process_hidden") && lasting_state("proc_hidden_mount"));
        let f = std::env::temp_dir().join(format!("zh-{}", std::process::id()));
        std::fs::write(&f, vec![0u8; 8000]).unwrap();
        assert!(zero_head(f.to_str().unwrap(), 8000));
        std::fs::write(&f, b"Dec  2 sshd[1]: ok").unwrap();
        assert!(!zero_head(f.to_str().unwrap(), 18) && !zero_head(f.to_str().unwrap(), 0));
        std::fs::remove_file(&f).ok();
    }

    #[test]
    fn usb_storage_found_by_interface_class() {
        let root = std::env::temp_dir().join(format!("usb-{}", std::process::id()));
        let w = |p: &str, v: &str| {
            let f = root.join(p);
            std::fs::create_dir_all(f.parent().unwrap()).unwrap();
            std::fs::write(f, v).unwrap();
        };
        w("1-1/idVendor", "0781
");
        w("1-1/idProduct", "5581
");
        w("1-1/product", "Ultra
");
        w("1-1/manufacturer", "SanDisk
");
        w("1-1:1.0/bInterfaceClass", "08
");
        w("1-2/idVendor", "046d
");
        w("1-2/idProduct", "c52b
");
        w("1-2:1.0/bInterfaceClass", "03
"); // keyboard/mouse (HID): not storage
        let v = usb_storage_devices(&root);
        assert_eq!(v.len(), 1);
        assert!(v[0].0.starts_with("1-1|0781:5581") && v[0].1 == "SanDisk Ultra (0781:5581)", "{v:?}");
        assert!(usb_storage_devices(std::path::Path::new("/nonexistent")).is_empty());
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn mounts_over_proc_pids() {
        let mi = "22 1 0:5 / /proc rw - proc proc rw\n90 22 0:40 / /proc/1234 rw - tmpfs tmpfs rw\n91 22 0:41 / /proc/sys/fs/binfmt_misc rw - x x rw\n";
        assert_eq!(proc_mounts(mi), vec!["/proc/1234".to_string()]);
    }

    #[test]
    fn hidden_only_when_alive_and_unlisted() {
        let me = std::process::id() as i32;
        let listed = proc_listing();
        assert!(listed.contains(&me));
        assert!(hidden_pids(&[me], &listed).is_empty(), "listed");
        let mut without: HashSet<i32> = listed.clone();
        without.remove(&me);
        assert_eq!(hidden_pids(&[me], &without), vec![me], "alive but unlisted");
        assert!(hidden_pids(&[i32::MAX - 3], &without).is_empty(), "not alive");
    }

    fn st(v: &[(&'static str, State)]) -> Option<HashMap<&'static str, State>> {
        Some(v.iter().copied().collect())
    }

    #[test]
    fn service_stop_needs_two_rounds() {
        use State::*;
        let mut t = SvcTrack::default();
        assert!(t.step(st(&[("auditd", Active), ("ufw", Down)])).is_empty(), "baseline");
        assert!(t.step(st(&[("auditd", Down), ("ufw", Down)])).is_empty(), "first round down: wait");
        assert_eq!(t.step(st(&[("auditd", Down), ("ufw", Down)])), vec!["auditd".to_string()], "second round: report");
        assert!(t.step(st(&[("auditd", Down)])).is_empty(), "once, not again");
        assert!(t.step(st(&[("auditd", Down)])).is_empty());
        // runs again and fails again: a new event
        assert!(t.step(st(&[("auditd", Active)])).is_empty());
        assert!(t.step(st(&[("auditd", Down)])).is_empty());
        assert_eq!(t.step(st(&[("auditd", Down)])), vec!["auditd".to_string()]);
    }

    #[test]
    fn service_restart_and_never_installed_are_silent() {
        use State::*;
        let mut t = SvcTrack::default();
        t.step(st(&[("rsyslog", Active), ("osqueryd", Down)]));
        // restart by logrotate: down in one round, up in the next
        assert!(t.step(st(&[("rsyslog", Down), ("osqueryd", Down)])).is_empty());
        assert!(t.step(st(&[("rsyslog", Active), ("osqueryd", Down)])).is_empty());
        assert!(t.step(st(&[("rsyslog", Active), ("osqueryd", Down)])).is_empty());
        // never active: never reported, however long it is down
        for _ in 0..5 {
            assert!(t.step(st(&[("rsyslog", Active), ("osqueryd", Down)])).is_empty());
        }
        // 3 restarts in a row
        for _ in 0..3 {
            assert!(t.step(st(&[("rsyslog", Down)])).is_empty());
            assert!(t.step(st(&[("rsyslog", Active)])).is_empty());
        }
    }

    #[test]
    fn service_transition_counts_as_running_for_ten_rounds() {
        use State::*;
        let mut t = SvcTrack::default();
        t.step(st(&[("clamav-daemon", Active)]));
        for i in 0..TRANSITION_MAX {
            assert!(t.step(st(&[("clamav-daemon", Transitional)])).is_empty(), "round {i}");
        }
        // 11th transitional round: treated as down, then confirmed in the next one
        assert!(t.step(st(&[("clamav-daemon", Transitional)])).is_empty());
        assert_eq!(t.step(st(&[("clamav-daemon", Transitional)])), vec!["clamav-daemon".to_string()]);
        assert!(t.step(st(&[("clamav-daemon", Transitional)])).is_empty(), "once");
        // transition that ends well resets the counter
        let mut t = SvcTrack::default();
        t.step(st(&[("auditd", Active)]));
        for _ in 0..8 {
            t.step(st(&[("auditd", Transitional)]));
        }
        t.step(st(&[("auditd", Active)]));
        for _ in 0..8 {
            assert!(t.step(st(&[("auditd", Transitional)])).is_empty());
        }
        // starting up (never active before) and failing: not a stop
        let mut t = SvcTrack::default();
        t.step(st(&[("falco", Down)]));
        assert!(t.step(st(&[("falco", Transitional)])).is_empty());
        assert!(t.step(st(&[("falco", Down)])).is_empty());
        assert!(t.step(st(&[("falco", Down)])).is_empty());
    }

    #[test]
    fn systemctl_timeout_skips_the_round() {
        use State::*;
        let mut t = SvcTrack::default();
        t.step(st(&[("auditd", Active), ("fail2ban", Active)]));
        assert!(t.step(st(&[("auditd", Down), ("fail2ban", Active)])).is_empty());
        // unknown rounds change nothing – neither confirm nor forget
        for _ in 0..4 {
            assert!(t.step(None).is_empty());
        }
        assert_eq!(t.step(st(&[("auditd", Down), ("fail2ban", Active)])), vec!["auditd".to_string()]);
        // a hanging systemctl at the start must not report everything as stopped afterwards
        let mut t = SvcTrack::default();
        assert!(t.step(None).is_empty());
        assert!(t.step(st(&[("auditd", Active)])).is_empty(), "baseline after the unknown round");
    }

    #[test]
    fn unit_variants_of_one_guard() {
        use State::*;
        let units = crate::guards::watch_units();
        let out: String = units.iter().map(|(u, _)| if u == "clamd@scan.service" { "active\n" } else { "inactive\n" }).collect();
        let m = parse_states(&out, units).unwrap();
        assert_eq!(m["clamav-daemon"], Active, "RHEL: only clamd@scan runs");
        assert_eq!(m["auditd"], Down);
        // a rename of the unit by an update is no stop: clamav-daemon first, clamd@scan later
        let mut t = SvcTrack::default();
        t.step(Some(parse_states(&units.iter().map(|(u, _)| if u == "clamav-daemon.service" { "active\n" } else { "inactive\n" }).collect::<String>(), units).unwrap()));
        for _ in 0..3 {
            assert!(t.step(Some(parse_states(&out, units).unwrap())).is_empty());
        }
        // all transitional words
        for (w, s) in [("activating", Transitional), ("reloading", Transitional), ("deactivating", Transitional), ("failed", Down), ("inactive", Down), ("unknown", Down), ("", Down)] {
            let o: String = units.iter().map(|(u, _)| if u == "auditd.service" { format!("{w}\n") } else { "inactive\n".to_string() }).collect();
            assert_eq!(parse_states(&o, units).unwrap()["auditd"], s, "{w}");
        }
        // cut or broken output (fewer lines than units): unknown
        assert!(parse_states("active\nactive\n", units).is_none());
        assert!(parse_states("", units).is_none());
    }

    #[test]
    fn process_fallback_reads_comm_and_script_names() {
        let root = std::env::temp_dir().join(format!("a6proc-{}", std::process::id()));
        let w = |p: &str, v: &str| {
            let f = root.join(p);
            std::fs::create_dir_all(f.parent().unwrap()).unwrap();
            std::fs::write(f, v).unwrap();
        };
        w("100/comm", "clamd\n");
        w("200/comm", "python3\n");
        w("200/cmdline", "/usr/bin/python3\0/usr/bin/fail2ban-server\0-xf\0start\0");
        w("300/comm", "qualys-cloud-a\n");
        w("self/comm", "x\n"); // not a pid
        w("400/comm", "nginx\n");
        w("500/comm", "systemd-journal\n"); // the kernel cuts comm at 15 characters
        let p = process_names(&root);
        let run = |id: &str| guard_running(crate::guards::find(id).unwrap(), &p);
        assert!(run("clamav-daemon") && run("fail2ban") && run("qualys-cloud-agent") && run("systemd-journald"),"{p:?}");
        assert!(!run("auditd") && !run("osqueryd") && !run("rsyslog"));
        assert!(!p.contains("x"));
        assert!(process_names(std::path::Path::new("/nonexistent/proc")).is_empty());
        std::fs::remove_dir_all(&root).ok();
        // the real /proc contains at least this test process
        assert!(!process_names(std::path::Path::new("/proc")).is_empty());
    }

    #[test]
    fn watch_round_baseline_then_quiet() {
        let mut w = Watch::default();
        let first = w.round(&[]);
        assert!(first.iter().all(|f| f.0 != "log_tampered" && f.0 != "kernel_module_tainted" && f.0 != "process_hidden"), "first round sets the baseline: {first:?}");
        assert!(w.taint.is_some() && w.modules.is_some());
    }
}
