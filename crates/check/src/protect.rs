//! Plan B7 "state check instead of stop detection only": installed protection that is not effective.
//!
//! ClamAV signatures that are not updated, AIDE without reference database or schedule, SELinux that was loosened at
//! run time (or is not enforcing), AppArmor that is installed but not active. Only reads (lstat, small files, `/proc`,
//! `/sys`); never starts `freshclam`, `aide`, `getenforce` or `aa-status`, never talks to a service. Network and FUSE
//! file systems are not touched (no hang). Silence is the default: a missing file, an unknown format or a container
//! means "no statement", so Alpine, Arch and Debian without SELinux/AppArmor stay quiet. Only vendors' software that is
//! already installed is judged – nothing is recommended to be installed. Hardening category, never an alert; the `fail2ban`
//! part of B7 lives in the inventory (`host.rs`) because the control center needs the SSH data there.

use std::io::Read;
use std::path::Path;
use std::time::SystemTime;

use crate::{Category, Ctx, Severity};

const CONF_MAX: u64 = 64 * 1024;
const SYS_MAX: u64 = 256 * 1024;
const DAY: u64 = 86_400;

/// One finding before it is added to the report (testable without a `Ctx`)
#[derive(Debug, Clone, PartialEq)]
pub struct Hit {
    pub cat: Category,
    pub sev: Severity,
    pub check: &'static str,
    pub title: String,
    pub path: String,
    pub detail: String,
}

fn hit(sev: Severity, check: &'static str, title: impl Into<String>, path: impl Into<String>, detail: &str) -> Hit {
    Hit { cat: Category::Hardening, sev, check, title: title.into(), path: path.into(), detail: detail.to_string() }
}

/// Read a small regular file. `len_check`: reject files above the cap by their size (regular files); files in `/sys` and
/// `/proc` report size 0 or 4096 and are cut after `cap` bytes instead. Never opens FIFOs, sockets or devices.
fn read_capped(path: &str, cap: u64, len_check: bool) -> Result<String, std::io::ErrorKind> {
    let m = std::fs::metadata(path).map_err(|e| e.kind())?;
    if !m.is_file() || (len_check && m.len() > cap) {
        return Err(std::io::ErrorKind::InvalidInput);
    }
    let f = std::fs::File::open(path).map_err(|e| e.kind())?;
    let mut s = Vec::new();
    f.take(cap).read_to_end(&mut s).map_err(|e| e.kind())?;
    Ok(String::from_utf8_lossy(&s).into_owned())
}

fn read_small(path: &str) -> Option<String> {
    read_capped(path, CONF_MAX, true).ok()
}

fn is_dir(path: &str) -> bool {
    std::fs::metadata(path).map(|m| m.is_dir()).unwrap_or(false)
}

fn exists(path: &str) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}

/// Is `path` below a network or FUSE file system (per `/proc/self/mountinfo` text)? Such paths are never touched.
pub fn network_fs(mountinfo: &str, path: &str) -> bool {
    let mut best: Option<(usize, bool)> = None;
    for l in mountinfo.lines() {
        let Some((pre, post)) = l.split_once(" - ") else { continue };
        let mp = pre.split_whitespace().nth(4).unwrap_or("");
        let fstype = post.split_whitespace().next().unwrap_or("");
        let mp = mp.replace("\\040", " ");
        let under = mp == "/" || path == mp || path.starts_with(&format!("{}/", mp.trim_end_matches('/')));
        if !under {
            continue;
        }
        let net = fstype.starts_with("nfs")
            || fstype.starts_with("fuse")
            || matches!(fstype, "cifs" | "smb3" | "smbfs" | "ceph" | "glusterfs" | "9p" | "afs" | "lustre" | "ncpfs" | "davfs" | "autofs");
        if best.map_or(true, |(l, _)| mp.len() >= l) {
            best = Some((mp.len(), net));
        }
    }
    best.map(|(_, n)| n).unwrap_or(false)
}

/// Running in a container (Docker, Podman, LXC, systemd-nspawn, Kubernetes): MAC/kernel facts then belong to the host
pub fn in_container(root: &str) -> bool {
    if ["/.dockerenv", "/run/.containerenv", "/run/systemd/container"].iter().any(|p| exists(&format!("{root}{p}"))) {
        return true;
    }
    if let Ok(env) = std::fs::read(format!("{root}/proc/1/environ")) {
        if env.split(|b| *b == 0).any(|kv| kv.starts_with(b"container=")) {
            return true;
        }
    }
    if let Some(cg) = read_capped(&format!("{root}/proc/1/cgroup"), 16 * 1024, false).ok() {
        if cg.lines().any(|l| l.contains("/docker/") || l.contains("/lxc/") || l.contains("/kubepods") || l.contains("/libpod-")) {
            return true;
        }
    }
    false
}

// ---------------------------------------------------------------- ClamAV

/// `DatabaseDirectory <path>` from a ClamAV configuration text
fn clam_db_dir(conf: &str) -> Option<String> {
    for l in conf.lines() {
        let l = l.trim();
        let mut it = l.splitn(2, char::is_whitespace);
        if it.next().map(|k| k.eq_ignore_ascii_case("DatabaseDirectory")) == Some(true) {
            let v = it.next().unwrap_or("").trim().trim_matches('"').trim_end_matches('/');
            if v.starts_with('/') && !v.contains("..") && v.len() > 1 {
                return Some(v.to_string());
            }
        }
    }
    None
}

fn clamd_running(root: &str) -> bool {
    let Ok(rd) = std::fs::read_dir(format!("{root}/proc")) else { return false };
    for e in rd.flatten().take(20_000) {
        if !e.file_name().to_string_lossy().bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        if let Ok(c) = std::fs::read_to_string(e.path().join("comm")) {
            if c.trim() == "clamd" {
                return true;
            }
        }
    }
    false
}

/// Severity for the age of the ClamAV `daily` signature file (days)
pub fn clam_grade(age_days: u64, clamd: bool) -> Option<Severity> {
    match age_days {
        d if d >= 30 && clamd => Some(Severity::Medium),
        d if d >= 7 => Some(Severity::Low),
        _ => None,
    }
}

pub fn clamav(root: &str, now: SystemTime, mountinfo: &str) -> Vec<Hit> {
    let mut dirs: Vec<String> = Vec::new();
    for c in ["/etc/clamav/freshclam.conf", "/etc/freshclam.conf", "/etc/clamav/clamd.conf", "/etc/clamd.d/scan.conf", "/etc/clamd.conf"] {
        if let Some(d) = read_small(&format!("{root}{c}")).as_deref().and_then(clam_db_dir) {
            if !dirs.contains(&d) {
                dirs.push(d);
            }
        }
    }
    if dirs.is_empty() {
        dirs = vec!["/var/lib/clamav".into(), "/usr/local/share/clamav".into()];
    }
    let mut out = Vec::new();
    let mut clamd: Option<bool> = None;
    for d in dirs {
        let dir = format!("{root}{d}");
        if network_fs(mountinfo, &dir) {
            continue;
        }
        // newest modification time of daily.cvd / daily.cld (ClamAV turns the cvd into an incremental cld)
        let mut newest: Option<SystemTime> = None;
        for f in ["daily.cvd", "daily.cld"] {
            let Ok(m) = std::fs::symlink_metadata(format!("{dir}/{f}")) else { continue };
            if !m.file_type().is_file() {
                continue;
            }
            if let Ok(t) = m.modified() {
                if newest.map_or(true, |n| t > n) {
                    newest = Some(t);
                }
            }
        }
        let Some(t) = newest else { continue };
        // from the future: the clock is wrong, no statement
        let Ok(age) = now.duration_since(t) else { continue };
        let days = age.as_secs() / DAY;
        let running = *clamd.get_or_insert_with(|| clamd_running(root));
        let Some(sev) = clam_grade(days, running) else { continue };
        out.push(hit(
            sev,
            "clamav_signatures_old",
            format!("ClamAV signatures are {days} days old"),
            d,
            "The virus signatures of ClamAV were not updated for a long time, so new malware is not recognized. The update service (freshclam) is probably switched off or blocked.\nFix: start the updater ('systemctl enable --now clamav-freshclam'), check that the server may reach the ClamAV mirrors and that the disk is not full; very old ClamAV versions are rejected by the mirrors and must be updated.",
        ));
    }
    out
}

// ---------------------------------------------------------------- AIDE

fn aide_installed(root: &str) -> bool {
    ["/usr/bin/aide", "/usr/sbin/aide", "/usr/local/bin/aide", "/usr/local/sbin/aide"].iter().any(|p| exists(&format!("{root}{p}")))
}

/// Resolve `@@define`/`@@{VAR}` of a small AIDE configuration and return the database files named by `database`/`database_in`
/// (`None` entry: a path that cannot be resolved – then nothing is claimed)
fn aide_db_paths(conf: &str) -> Vec<Option<String>> {
    let mut vars: Vec<(String, String)> = Vec::new();
    let mut out = Vec::new();
    for l in conf.lines() {
        let l = l.trim();
        if l.starts_with('#') {
            continue;
        }
        if let Some(r) = l.strip_prefix("@@define") {
            let mut it = r.split_whitespace();
            if let (Some(k), Some(v)) = (it.next(), it.next()) {
                vars.push((k.to_string(), v.to_string()));
            }
            continue;
        }
        let Some((k, v)) = l.split_once('=') else { continue };
        let k = k.trim();
        if k != "database" && k != "database_in" {
            continue;
        }
        let mut v = v.trim().trim_start_matches("file:").to_string();
        for (n, val) in &vars {
            v = v.replace(&format!("@@{{{n}}}"), val);
        }
        out.push(if v.starts_with('/') && !v.contains("@@") { Some(v) } else { None });
    }
    out
}

fn mentions_aide(text: &str) -> bool {
    text.lines().filter(|l| !l.trim_start().starts_with('#')).any(|l| {
        l.split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-').any(|w| w == "aide" || w == "dailyaidecheck" || w == "aideinit")
    })
}

/// Is AIDE run automatically? `None`: could not be decided (unreadable) – then nothing is claimed.
fn aide_scheduled(root: &str) -> Option<bool> {
    let mut undecided = false;
    // systemd timers: enabled link or own unit with "aide" in the name
    for dir in ["/etc/systemd/system/timers.target.wants", "/etc/systemd/system"] {
        if let Ok(rd) = std::fs::read_dir(format!("{root}{dir}")) {
            for e in rd.flatten().take(2000) {
                let n = e.file_name().to_string_lossy().to_lowercase();
                if n.contains("aide") && (n.ends_with(".timer") || n.ends_with(".service")) {
                    return Some(true);
                }
            }
        }
    }
    // cron: name or content
    for dir in ["/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly", "/etc/periodic/daily", "/etc/periodic/weekly", "/etc/periodic/15min", "/etc/periodic/hourly"] {
        let Ok(rd) = std::fs::read_dir(format!("{root}{dir}")) else { continue };
        for e in rd.flatten().take(400) {
            let n = e.file_name().to_string_lossy().to_lowercase();
            if n.contains("aide") {
                return Some(true);
            }
            let p = e.path().to_string_lossy().into_owned();
            match read_capped(&p, CONF_MAX, true) {
                Ok(t) if mentions_aide(&t) => return Some(true),
                Ok(_) => {}
                Err(std::io::ErrorKind::InvalidInput) => {} // directory, large file, special file: not a script of ours
                Err(_) => undecided = true,
            }
        }
    }
    for f in ["/etc/crontab", "/etc/anacrontab", "/var/spool/cron/root", "/var/spool/cron/crontabs/root", "/etc/crontabs/root"] {
        let p = format!("{root}{f}");
        if !exists(&p) {
            continue;
        }
        match read_capped(&p, CONF_MAX, true) {
            Ok(t) if mentions_aide(&t) => return Some(true),
            Ok(_) => {}
            Err(_) => undecided = true,
        }
    }
    if undecided {
        None
    } else {
        Some(false)
    }
}

pub fn aide(root: &str, mountinfo: &str) -> Vec<Hit> {
    let mut out = Vec::new();
    if !aide_installed(root) {
        return out;
    }
    // database
    let mut files: Vec<Option<String>> = Vec::new();
    for c in ["/etc/aide/aide.conf", "/etc/aide.conf"] {
        if let Some(t) = read_small(&format!("{root}{c}")) {
            files.extend(aide_db_paths(&t));
        }
    }
    let unresolved = files.iter().any(|f| f.is_none());
    let mut dirs: Vec<String> = vec!["/var/lib/aide".into()];
    let mut named: Vec<String> = Vec::new();
    for f in files.iter().flatten() {
        if let Some((d, _)) = f.rsplit_once('/') {
            if !d.is_empty() && !dirs.contains(&d.to_string()) {
                dirs.push(d.to_string());
            }
        }
        named.push(f.clone());
    }
    let mut have_db = false;
    let mut skipped_net = false;
    for d in &dirs {
        let dir = format!("{root}{d}");
        if network_fs(mountinfo, &dir) {
            skipped_net = true;
            continue;
        }
        if let Ok(rd) = std::fs::read_dir(&dir) {
            for e in rd.flatten().take(200) {
                let n = e.file_name().to_string_lossy().into_owned();
                if n.starts_with("aide.db") && !n.contains(".new") && e.file_type().map(|t| t.is_file()).unwrap_or(false) {
                    have_db = true;
                }
            }
        }
    }
    for n in &named {
        if !network_fs(mountinfo, &format!("{root}{n}")) && std::fs::metadata(format!("{root}{n}")).map(|m| m.is_file()).unwrap_or(false) {
            have_db = true;
        }
    }
    if !have_db && !unresolved && !skipped_net {
        out.push(hit(
            Severity::Info,
            "aide_no_database",
            "AIDE has no reference database",
            "/var/lib/aide",
            "AIDE is installed, but no database exists, so it cannot compare anything.\nFix: create the database ('aideinit' on Debian/Ubuntu, 'aide --init' and copy aide.db.new.gz to aide.db.gz on RHEL) and let it run regularly.",
        ));
    }
    if aide_scheduled(root) == Some(false) {
        out.push(hit(
            Severity::Info,
            "aide_no_schedule",
            "AIDE is never run automatically",
            "/etc/cron.daily",
            "AIDE is installed, but no timer or cron job starts it, so changes are only found when somebody runs it by hand.\nFix: enable the daily check (Debian/Ubuntu: 'systemctl enable --now dailyaidecheck.timer'; otherwise add a cron job or timer for 'aide --check') and send its output by mail.",
        ));
    }
    out
}

// ---------------------------------------------------------------- SELinux

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Enforce {
    Enforcing,
    Permissive,
    /// `/sys/fs/selinux/enforce` does not exist: SELinux is off (boot parameter, disabled) or the kernel has none
    Absent,
    /// not readable (sandbox, permission) – no statement
    Unknown,
}

fn selinux_config(conf: &str) -> Option<String> {
    for l in conf.lines() {
        let l = l.trim();
        if l.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = l.split_once('=') {
            if k.trim().eq_ignore_ascii_case("SELINUX") {
                return Some(v.trim().trim_matches('"').to_lowercase());
            }
        }
    }
    None
}

/// Pure judgement: configured mode (`SELINUX=` text) against the running state
pub fn selinux_judge(config: Option<&str>, run: Enforce) -> Option<Hit> {
    let cfg = config?;
    if !matches!(cfg, "enforcing" | "permissive" | "disabled") || run == Enforce::Unknown {
        return None;
    }
    match (cfg, run) {
        ("enforcing", Enforce::Permissive) => Some(hit(
            Severity::Medium,
            "selinux_relaxed",
            "SELinux was set to permissive at run time",
            "/etc/selinux/config",
            "The configuration says 'enforcing', but SELinux currently only logs violations ('setenforce 0'). This is often left behind after troubleshooting - or done by an attacker.\nFix: if nobody did it on purpose, set it back with 'setenforce 1' and check '/var/log/audit/audit.log' for denials of your services before.",
        )),
        ("enforcing", Enforce::Absent) => Some(hit(
            Severity::Low,
            "selinux_relaxed",
            "SELinux is configured as enforcing but not active",
            "/etc/selinux/config",
            "The configuration says 'enforcing', but the kernel runs without SELinux (boot parameter 'selinux=0' or SELinux not built in).\nFix: remove 'selinux=0' from the kernel command line, or set SELINUX=disabled if it is switched off on purpose.",
        )),

        (_, Enforce::Enforcing) => None,
        (c, _) => Some(hit(
            Severity::Info,
            "selinux_not_enforcing",
            if c == "disabled" || run == Enforce::Absent { "SELinux is switched off" } else { "SELinux is not enforcing (permissive)" },
            "/etc/selinux/config",
            "SELinux is installed but does not block anything. Many servers run this way on purpose.\nIf you want it: change step by step - first 'permissive' and check the log with 'audit2why', switching from 'disabled' to 'enforcing' needs a relabel ('touch /.autorelabel' and a reboot). Do not just set 'enforcing' on a running production server.",
        )),
    }
}

fn selinux_run(root: &str) -> Enforce {
    match read_capped(&format!("{root}/sys/fs/selinux/enforce"), 16, false) {
        Ok(s) => match s.trim() {
            "1" => Enforce::Enforcing,
            "0" => Enforce::Permissive,
            _ => Enforce::Unknown,
        },
        Err(std::io::ErrorKind::NotFound) => Enforce::Absent,
        Err(_) => Enforce::Unknown,
    }
}

pub fn selinux(root: &str) -> Option<Hit> {
    let conf = read_small(&format!("{root}/etc/selinux/config"))?;
    // cPanel needs SELinux switched off: no hint there
    if exists(&format!("{root}/usr/local/cpanel/version")) {
        return None;
    }
    selinux_judge(selinux_config(&conf).as_deref(), selinux_run(root))
}

// ---------------------------------------------------------------- AppArmor

/// Pure judgement: `module` = content of `/sys/module/apparmor/parameters/enabled`, `profiles` = number of loaded profiles
/// (`None`: list not readable)
pub fn apparmor_judge(module: Option<&str>, profiles: Option<usize>) -> Option<Hit> {
    match module?.trim() {
        "N" | "n" => Some(hit(
            Severity::Info,
            "apparmor_inactive",
            "AppArmor is installed but not active in the kernel",
            "/etc/apparmor.d",
            "The AppArmor profiles exist on this server, but the kernel does not enforce them.\nFix (optional): enable it with the kernel parameters 'apparmor=1 security=apparmor' and reboot, or remove the package if you do not want it.",
        )),
        "Y" | "y" if profiles == Some(0) => Some(hit(
            Severity::Low,
            "apparmor_no_profiles",
            "AppArmor is active but no profile is loaded",
            "/etc/apparmor.d",
            "AppArmor is enabled in the kernel, but no profile is loaded, so it protects nothing. The 'apparmor' service is probably stopped or disabled.\nFix: 'systemctl enable --now apparmor' and check 'aa-status'.",
        )),
        _ => None,
    }
}

pub fn apparmor(root: &str) -> Option<Hit> {
    if !is_dir(&format!("{root}/etc/apparmor.d")) {
        return None;
    }
    let module = read_capped(&format!("{root}/sys/module/apparmor/parameters/enabled"), 16, false).ok();
    let profiles = read_capped(&format!("{root}/sys/kernel/security/apparmor/profiles"), SYS_MAX, false)
        .ok()
        .map(|s| s.lines().filter(|l| !l.trim().is_empty()).count());
    apparmor_judge(module.as_deref(), profiles)
}

// ---------------------------------------------------------------- Docker socket rights (B8)

/// Pure judgement of a socket: `mode` = permission bits, `uid`/`gid` owner, `group` = name of the group (`None`: unknown)
pub fn socket_judge(path: &str, mode: u32, uid: u32, gid: u32, group: Option<&str>) -> Option<Hit> {
    let perms = mode & 0o777;
    let what = if path.contains("podman") { "Podman" } else if path.contains("containerd") { "containerd" } else { "Docker" };
    let mk = |sev, why: &str| Hit {
        cat: Category::Exposure,
        sev,
        check: "docker_socket_access",
        title: format!("{what} control socket is open to more users than needed: {path} ({perms:04o})"),
        path: path.to_string(),
        detail: format!("{why}\nWhoever can write to this socket controls the container engine and with it the whole server (a container with the host disk mounted is root). Only root and a small, trusted admin group should have access.\nFix: 'chmod 660 {path}' and set the group to your admin group ('docker' or 'root'); if a service recreates the socket, change the 'SocketMode=' and 'SocketGroup=' of its socket unit instead."),
    };
    if perms & 0o006 != 0 {
        return Some(mk(Severity::High, "The socket is readable or writable by every user of the server (others have access)."));
    }
    if uid != 0 {
        return Some(mk(Severity::Medium, &format!("The socket belongs to the user with the number {uid}, not to root.")));
    }
    if perms & 0o070 != 0 {
        if let Some(g) = group {
            if !matches!(g, "root" | "docker" | "podman" | "containerd" | "wheel" | "sudo") && gid != 0 {
                return Some(mk(Severity::Medium, &format!("The socket is writable by the group '{g}', which is not a dedicated admin group.")));
            }
        }
    }
    None
}

pub fn docker_socket(root: &str) -> Vec<Hit> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let mut out = Vec::new();
    let groups = read_small(&format!("{root}/etc/group")).unwrap_or_default();
    for p in ["/run/docker.sock", "/run/podman/podman.sock", "/run/containerd/containerd.sock"] {
        // lstat only: never open or connect; only real sockets count
        let Ok(m) = std::fs::symlink_metadata(format!("{root}{p}")) else { continue };
        if !m.file_type().is_socket() {
            continue;
        }
        let gid = m.gid();
        let name = groups.lines().find_map(|l| {
            let mut f = l.split(':');
            let (n, _, id) = (f.next()?, f.next()?, f.next()?);
            (id.parse::<u32>().ok()? == gid).then(|| n.to_string())
        });
        out.extend(socket_judge(p, m.mode(), m.uid(), gid, name.as_deref()));
    }
    out
}

// ---------------------------------------------------------------- entry

/// All findings of the protection state for the system at `root` (empty string: the running system)
pub fn collect(root: &str, now: SystemTime) -> Vec<Hit> {
    let mountinfo = read_capped(&format!("{root}/proc/self/mountinfo"), 512 * 1024, false).unwrap_or_default();
    let mut v = clamav(root, now, &mountinfo);
    v.extend(aide(root, &mountinfo));
    if !in_container(root) {
        v.extend(docker_socket(root));
        v.extend(selinux(root));
        v.extend(apparmor(root));
    }
    v
}

pub fn check(ctx: &mut Ctx) {
    // run-time facts (/sys, /proc) only exist for the running system
    if ctx.cfg.sysroot != "/" || !Path::new("/proc/self").exists() {
        return;
    }
    for h in collect("", SystemTime::now()) {
        ctx.add(h.sev, h.cat, h.check, h.title, Some(h.path), Some(h.detail));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn put(root: &Path, rel: &str, text: &str) -> std::path::PathBuf {
        let p = root.join(rel.trim_start_matches('/'));
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, text).unwrap();
        p
    }

    fn aged(root: &Path, rel: &str, days: u64) {
        let p = put(root, rel, "x");
        std::fs::File::options().write(true).open(&p).unwrap().set_modified(SystemTime::now() - Duration::from_secs(days * DAY)).unwrap();
    }

    fn r(d: &tempfile::TempDir) -> String {
        d.path().to_str().unwrap().to_string()
    }

    fn checks(h: &[Hit]) -> Vec<(Severity, &'static str)> {
        h.iter().map(|h| (h.sev, h.check)).collect()
    }

    // ---- ClamAV
    #[test]
    fn clamav_age() {
        let now = SystemTime::now();
        let d = tempfile::tempdir().unwrap();
        aged(d.path(), "/var/lib/clamav/daily.cld", 10);
        assert_eq!(checks(&clamav(&r(&d), now, "")), vec![(Severity::Low, "clamav_signatures_old")]);
        // 40 days without clamd process: low; with clamd: medium
        let d = tempfile::tempdir().unwrap();
        aged(d.path(), "/var/lib/clamav/daily.cvd", 40);
        assert_eq!(checks(&clamav(&r(&d), now, "")), vec![(Severity::Low, "clamav_signatures_old")]);
        put(d.path(), "/proc/77/comm", "clamd\n");
        let h = clamav(&r(&d), now, "");
        assert_eq!(checks(&h), vec![(Severity::Medium, "clamav_signatures_old")]);
        assert!(h[0].title.starts_with("ClamAV signatures are 39 days") || h[0].title.starts_with("ClamAV signatures are 40 days"), "{}", h[0].title);
        assert_eq!(h[0].path, "/var/lib/clamav");
        assert_eq!(clam_grade(6, true), None);
        assert_eq!(clam_grade(7, true), Some(Severity::Low));
        assert_eq!(clam_grade(29, true), Some(Severity::Low));
        assert_eq!(clam_grade(30, false), Some(Severity::Low));
    }

    #[test]
    fn clamav_quiet_cases() {
        let now = SystemTime::now();
        let d = tempfile::tempdir().unwrap();
        aged(d.path(), "/var/lib/clamav/daily.cld", 2);
        assert!(clamav(&r(&d), now, "").is_empty(), "fresh");
        let d = tempfile::tempdir().unwrap();
        aged(d.path(), "/var/lib/clamav/main.cvd", 400);
        assert!(clamav(&r(&d), now, "").is_empty(), "only main.cvd");
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("var/lib/clamav")).unwrap();
        assert!(clamav(&r(&d), now, "").is_empty(), "empty folder");
        let d = tempfile::tempdir().unwrap();
        assert!(clamav(&r(&d), now, "").is_empty(), "not installed");
        // file from the future: wrong clock
        let d = tempfile::tempdir().unwrap();
        let p = put(d.path(), "/var/lib/clamav/daily.cld", "x");
        std::fs::File::options().write(true).open(&p).unwrap().set_modified(now + Duration::from_secs(5 * DAY)).unwrap();
        assert!(clamav(&r(&d), now, "").is_empty());
        // both files: the newer one counts (cvd old, cld fresh)
        let d = tempfile::tempdir().unwrap();
        aged(d.path(), "/var/lib/clamav/daily.cvd", 100);
        aged(d.path(), "/var/lib/clamav/daily.cld", 1);
        assert!(clamav(&r(&d), now, "").is_empty());
    }

    #[test]
    fn clamav_configured_dir_and_network_fs() {
        let now = SystemTime::now();
        let d = tempfile::tempdir().unwrap();
        put(d.path(), "/etc/clamav/freshclam.conf", "# x\nDatabaseDirectory /srv/clam\nDatabaseMirror db.local.clamav.net\n");
        aged(d.path(), "/srv/clam/daily.cld", 12);
        // the default dir is stale too, but the configured one wins (no double finding)
        aged(d.path(), "/var/lib/clamav/daily.cld", 300);
        let h = clamav(&r(&d), now, "");
        assert_eq!(h.len(), 1);
        assert_eq!(h[0].path, "/srv/clam");
        // the same dir on NFS: not touched
        let root = r(&d);
        let mi = format!("30 22 0:40 / {root}/srv/clam rw,relatime - nfs4 server:/export rw\n22 1 8:1 / / rw - ext4 /dev/sda1 rw\n");
        assert!(clamav(&root, now, &mi).is_empty());
        // path traversal in the configuration is ignored
        assert_eq!(clam_db_dir("DatabaseDirectory /var/../etc"), None);
        assert_eq!(clam_db_dir("DatabaseDirectory relative"), None);
    }

    #[test]
    fn network_fs_detection() {
        let mi = "22 1 8:1 / / rw - ext4 /dev/sda1 rw\n40 22 0:40 / /mnt/share rw - cifs //srv/x rw\n41 22 0:41 / /data rw - fuse.sshfs u@h:/ rw\n42 22 0:42 / /var/lib/clamav rw - ext4 /dev/sdb1 rw\n";
        assert!(network_fs(mi, "/mnt/share/a"));
        assert!(network_fs(mi, "/data"));
        assert!(!network_fs(mi, "/var/lib/clamav/daily.cld"));
        assert!(!network_fs(mi, "/var/lib/aide"));
        assert!(!network_fs(mi, "/mnt/sharex"), "prefix is not a parent");
        assert!(!network_fs("", "/x"));
    }

    // ---- AIDE
    fn aide_base(d: &tempfile::TempDir) {
        put(d.path(), "/usr/bin/aide", "");
    }

    #[test]
    fn aide_states() {
        let d = tempfile::tempdir().unwrap();
        assert!(aide(&r(&d), "").is_empty(), "not installed");
        aide_base(&d);
        // nothing initialized, no schedule
        assert_eq!(checks(&aide(&r(&d), "")), vec![(Severity::Info, "aide_no_database"), (Severity::Info, "aide_no_schedule")]);
        // database + cron.daily file: quiet
        put(d.path(), "/var/lib/aide/aide.db.gz", "x");
        put(d.path(), "/etc/cron.daily/aide", "#!/bin/sh\n");
        assert!(aide(&r(&d), "").is_empty());
        // database + only a timer link (Debian)
        let d = tempfile::tempdir().unwrap();
        aide_base(&d);
        put(d.path(), "/var/lib/aide/aide.db", "x");
        put(d.path(), "/etc/systemd/system/timers.target.wants/dailyaidecheck.timer", "");
        assert!(aide(&r(&d), "").is_empty());
        // database, but nothing runs it
        let d = tempfile::tempdir().unwrap();
        aide_base(&d);
        put(d.path(), "/var/lib/aide/aide.db.gz", "x");
        put(d.path(), "/etc/cron.daily/logrotate", "#!/bin/sh\n");
        assert_eq!(checks(&aide(&r(&d), "")), vec![(Severity::Info, "aide_no_schedule")]);
        // cron line in /etc/crontab
        put(d.path(), "/etc/crontab", "# m h\n0 4 * * * root /usr/bin/aide --check | mail root\n");
        assert!(aide(&r(&d), "").is_empty());
        // a comment mentioning aide is not a schedule
        let d = tempfile::tempdir().unwrap();
        aide_base(&d);
        put(d.path(), "/var/lib/aide/aide.db.gz", "x");
        put(d.path(), "/etc/crontab", "# todo: aide\n");
        assert_eq!(checks(&aide(&r(&d), "")), vec![(Severity::Info, "aide_no_schedule")]);
    }

    #[test]
    fn aide_db_not_adopted_and_custom_path() {
        let d = tempfile::tempdir().unwrap();
        aide_base(&d);
        put(d.path(), "/var/lib/aide/aide.db.new.gz", "x");
        put(d.path(), "/etc/cron.d/aide", "");
        assert_eq!(checks(&aide(&r(&d), "")), vec![(Severity::Info, "aide_no_database")], "only the new, not adopted database");
        // database configured elsewhere (variable resolved)
        let d = tempfile::tempdir().unwrap();
        aide_base(&d);
        put(d.path(), "/etc/aide.conf", "@@define DBDIR /srv/aide\ndatabase_in=file:@@{DBDIR}/aide.db.gz\n");
        put(d.path(), "/srv/aide/aide.db.gz", "x");
        put(d.path(), "/etc/cron.d/aide", "");
        assert!(aide(&r(&d), "").is_empty());
        // unresolvable variable: no claim about the database
        let d = tempfile::tempdir().unwrap();
        aide_base(&d);
        put(d.path(), "/etc/aide.conf", "database_in=file:@@{UNKNOWN}/aide.db.gz\n");
        put(d.path(), "/etc/cron.d/aide", "");
        assert!(aide(&r(&d), "").is_empty());
        assert_eq!(aide_db_paths("database=file:/var/lib/aide/aide.db\n# database=x\n"), vec![Some("/var/lib/aide/aide.db".to_string())]);
    }

    // ---- SELinux
    #[test]
    fn selinux_cases() {
        use Enforce::*;
        let sev = |c: Option<&str>, e| selinux_judge(c, e).map(|h| (h.sev, h.check));
        assert_eq!(sev(Some("enforcing"), Permissive), Some((Severity::Medium, "selinux_relaxed")));
        assert_eq!(sev(Some("enforcing"), Absent), Some((Severity::Low, "selinux_relaxed")));
        assert_eq!(sev(Some("enforcing"), Enforcing), None);
        assert_eq!(sev(Some("disabled"), Absent), Some((Severity::Info, "selinux_not_enforcing")));
        assert_eq!(sev(Some("permissive"), Permissive), Some((Severity::Info, "selinux_not_enforcing")));
        assert_eq!(sev(Some("permissive"), Enforcing), None, "stricter than configured");
        assert_eq!(sev(Some("enforcing"), Unknown), None);
        assert_eq!(sev(Some("targeted"), Permissive), None, "garbage value");
        assert_eq!(sev(None, Permissive), None);
        assert_eq!(selinux_config("# c\nSELINUX=Enforcing\nSELINUXTYPE=targeted\n").as_deref(), Some("enforcing"));
    }

    #[test]
    fn selinux_from_files() {
        let d = tempfile::tempdir().unwrap();
        assert!(selinux(&r(&d)).is_none(), "Debian/Alpine/Arch: no /etc/selinux/config");
        put(d.path(), "/etc/selinux/config", "SELINUX=enforcing\n");
        put(d.path(), "/sys/fs/selinux/enforce", "0");
        assert_eq!(selinux(&r(&d)).map(|h| h.sev), Some(Severity::Medium));
        put(d.path(), "/sys/fs/selinux/enforce", "1");
        assert!(selinux(&r(&d)).is_none());
        // cPanel marker: quiet even if switched off
        put(d.path(), "/etc/selinux/config", "SELINUX=disabled\n");
        std::fs::remove_file(d.path().join("sys/fs/selinux/enforce")).unwrap();
        assert_eq!(selinux(&r(&d)).map(|h| h.sev), Some(Severity::Info));
        put(d.path(), "/usr/local/cpanel/version", "11.1");
        assert!(selinux(&r(&d)).is_none());
    }

    // ---- AppArmor
    #[test]
    fn apparmor_cases() {
        let sev = |m: Option<&str>, p| apparmor_judge(m, p).map(|h| (h.sev, h.check));
        assert_eq!(sev(Some("N\n"), Some(0)), Some((Severity::Info, "apparmor_inactive")));
        assert_eq!(sev(Some("Y\n"), Some(0)), Some((Severity::Low, "apparmor_no_profiles")));
        assert_eq!(sev(Some("Y\n"), Some(12)), None);
        assert_eq!(sev(Some("Y\n"), None), None, "list unreadable");
        assert_eq!(sev(None, Some(0)), None, "kernel without the module");
    }

    #[test]
    fn apparmor_from_files() {
        let d = tempfile::tempdir().unwrap();
        // Arch/Alpine/RHEL: no /etc/apparmor.d
        put(d.path(), "/sys/module/apparmor/parameters/enabled", "N\n");
        assert!(apparmor(&r(&d)).is_none());
        std::fs::create_dir_all(d.path().join("etc/apparmor.d")).unwrap();
        assert_eq!(apparmor(&r(&d)).map(|h| h.check), Some("apparmor_inactive"));
        put(d.path(), "/sys/module/apparmor/parameters/enabled", "Y\n");
        put(d.path(), "/sys/kernel/security/apparmor/profiles", "");
        assert_eq!(apparmor(&r(&d)).map(|h| h.check), Some("apparmor_no_profiles"));
        put(d.path(), "/sys/kernel/security/apparmor/profiles", "docker-default (enforce)\n/usr/sbin/ntpd (enforce)\n");
        assert!(apparmor(&r(&d)).is_none());
    }

    #[test]
    fn docker_socket_rights() {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::fs::MetadataExt;
        let sev = |m: u32, uid: u32, gid: u32, g: Option<&str>| socket_judge("/run/docker.sock", m, uid, gid, g).map(|h| h.sev);
        assert_eq!(sev(0o140666, 0, 0, Some("root")), Some(Severity::High));
        assert_eq!(sev(0o140662, 0, 0, Some("root")), Some(Severity::High), "others may write");
        assert_eq!(sev(0o140660, 0, 100, Some("users")), Some(Severity::Medium));
        assert_eq!(sev(0o140660, 0, 33, Some("www-data")), Some(Severity::Medium));
        assert_eq!(sev(0o140660, 1000, 999, Some("docker")), Some(Severity::Medium), "owner is not root");
        assert_eq!(sev(0o140660, 0, 999, Some("docker")), None);
        assert_eq!(sev(0o140600, 0, 0, Some("root")), None);
        assert_eq!(sev(0o140660, 0, 999, None), None, "group unknown: no statement");
        assert_eq!(sev(0o140660, 0, 5, Some("podman")), None);
        // real sockets in a temporary root
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("run")).unwrap();
        let sock = d.path().join("run/docker.sock");
        let _l = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o666)).unwrap();
        let h = docker_socket(&r(&d));
        assert_eq!(checks(&h), vec![(Severity::High, "docker_socket_access")]);
        assert_eq!(h[0].cat, Category::Exposure);
        assert!(h[0].title.contains("0666") && h[0].path == "/run/docker.sock", "{:?}", h[0]);
        std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o660)).unwrap();
        // group of the test user is whatever it is; /etc/group of the temp root names it "users"
        let gid = std::fs::symlink_metadata(&sock).unwrap().gid();
        put(d.path(), "/etc/group", &format!("users:x:{gid}:\n"));
        let uid = std::fs::symlink_metadata(&sock).unwrap().uid();
        let h = docker_socket(&r(&d));
        if uid == 0 && gid != 0 {
            assert_eq!(checks(&h), vec![(Severity::Medium, "docker_socket_access")]);
        }
        std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o600)).unwrap();
        if uid == 0 {
            assert!(docker_socket(&r(&d)).is_empty());
        }
        // a regular file or a missing socket is never judged
        let d2 = tempfile::tempdir().unwrap();
        put(d2.path(), "/run/docker.sock", "x");
        std::fs::set_permissions(d2.path().join("run/docker.sock"), std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(docker_socket(&r(&d2)).is_empty());
        assert!(docker_socket("/does/not/exist").is_empty());
    }

    #[test]
    fn container_is_quiet() {
        let d = tempfile::tempdir().unwrap();
        put(d.path(), "/etc/selinux/config", "SELINUX=enforcing\n");
        put(d.path(), "/sys/fs/selinux/enforce", "0");
        std::fs::create_dir_all(d.path().join("etc/apparmor.d")).unwrap();
        put(d.path(), "/sys/module/apparmor/parameters/enabled", "N\n");
        assert_eq!(collect(&r(&d), SystemTime::now()).len(), 2);
        put(d.path(), "/.dockerenv", "");
        assert!(collect(&r(&d), SystemTime::now()).is_empty());
        let d2 = tempfile::tempdir().unwrap();
        put(d2.path(), "/proc/1/cgroup", "0::/\n12:memory:/lxc/web1\n");
        assert!(in_container(&r(&d2)));
        let d3 = tempfile::tempdir().unwrap();
        assert!(!in_container(&r(&d3)));
    }

    /// the running system (a build container, a dev machine …): must not take noticeable time, never panic
    #[test]
    fn running_system_is_fast() {
        let t = std::time::Instant::now();
        let h = collect("", SystemTime::now());
        let ms = t.elapsed().as_millis();
        eprintln!("protect::collect auf dem laufenden System: {ms} ms, {} Funde: {:?}", h.len(), h.iter().map(|h| h.check).collect::<Vec<_>>());
        assert!(ms < 1000, "{ms} ms");
    }

    #[test]
    fn nothing_on_an_empty_system() {
        // Alpine minimal / Arch / Debian without any of the tools: no line at all
        let d = tempfile::tempdir().unwrap();
        assert!(collect(&r(&d), SystemTime::now()).is_empty());
        assert!(collect("/does/not/exist", SystemTime::now()).is_empty());
    }
}
