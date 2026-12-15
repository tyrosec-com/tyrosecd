//! Programs that run as root but can be changed by another account (plan 0.9.16, point 3).
//!
//! A root cron job, a systemd unit without `User=`, rc.local or a folder in root's PATH that another user may write to
//! turns that user into root at the next run: a web shell running as www-data only has to change the script the
//! root cron job starts (typical: `php artisan schedule:run` in root's crontab while the application belongs to the
//! web user).
//!
//! Read only and cheap: configuration files are parsed and the targets are checked with `stat` – no process is
//! started, nothing is changed, at most `MAX_TARGETS` paths and `MAX_FINDINGS` findings. ACLs are not evaluated.
//! Commands that switch the user (`sudo -u`, `runuser -u`, `su user -c`, `setpriv --reuid`, `User=` in the unit)
//! are skipped: they do not run as root.

use std::collections::{HashMap, HashSet};
use std::os::unix::fs::MetadataExt;

use crate::{Category, Ctx, Severity};

const MAX_TARGETS: usize = 2000;
const MAX_FINDINGS: usize = 50;
const MAX_FILE: u64 = 256 * 1024;
/// Accounts of web servers: write access for them means "web shell → root"
const WEB_USERS: &[&str] = &["www-data", "apache", "nginx", "wwwrun", "http", "lighttpd", "caddy", "nobody", "httpd"];
const INTERPRETERS: &[&str] = &["sh", "bash", "dash", "zsh", "ksh", "perl", "node", "nodejs", "ruby", "python", "python2", "python3", "php"];
/// systemd's default PATH for services (and root's usual PATH)
const DEFAULT_PATH: &[&str] = &["/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"];

/// Accounts and groups of the checked system
#[derive(Default)]
pub struct Accounts {
    users: HashMap<u32, (String, u32)>,
    groups: HashMap<u32, (String, Vec<String>)>,
}

impl Accounts {
    pub fn parse(passwd: &str, group: &str) -> Accounts {
        let mut a = Accounts::default();
        for l in passwd.lines() {
            let f: Vec<&str> = l.split(':').collect();
            if let (Some(n), Some(uid), Some(gid)) = (f.first(), f.get(2).and_then(|x| x.parse().ok()), f.get(3).and_then(|x| x.parse().ok())) {
                a.users.insert(uid, (n.to_string(), gid));
            }
        }
        for l in group.lines() {
            let f: Vec<&str> = l.split(':').collect();
            if let (Some(n), Some(gid)) = (f.first(), f.get(2).and_then(|x| x.parse().ok())) {
                let members = f.get(3).map(|m| m.split(',').map(str::trim).filter(|x| !x.is_empty()).map(String::from).collect()).unwrap_or_default();
                a.groups.insert(gid, (n.to_string(), members));
            }
        }
        a
    }
    fn user(&self, uid: u32) -> String {
        self.users.get(&uid).map(|u| u.0.clone()).unwrap_or_else(|| format!("uid {uid}"))
    }
    /// Members of a group: listed members plus accounts with it as primary group
    fn members(&self, gid: u32) -> Vec<String> {
        let mut m: Vec<String> = self.groups.get(&gid).map(|g| g.1.clone()).unwrap_or_default();
        m.extend(self.users.values().filter(|(_, g)| *g == gid).map(|(n, _)| n.clone()));
        m.sort();
        m.dedup();
        m.retain(|n| n != "root");
        m
    }
    fn group(&self, gid: u32) -> String {
        self.groups.get(&gid).map(|g| g.0.clone()).unwrap_or_else(|| format!("gid {gid}"))
    }
}

/// Who besides root may write to an inode (owner, group with members, everyone) – empty: only root
#[derive(Debug, PartialEq, Clone)]
pub struct Writers {
    pub everyone: bool,
    pub names: Vec<String>,
}

impl Writers {
    fn web(&self) -> bool {
        self.everyone || self.names.iter().any(|n| WEB_USERS.contains(&n.as_str()))
    }
    fn label(&self) -> String {
        if self.everyone {
            "everyone".into()
        } else {
            self.names.join(", ")
        }
    }
}

/// Evaluate owner/mode of one inode. `dir`: sticky folders protect other users' entries, only the owner counts.
pub fn writers(uid: u32, gid: u32, mode: u32, dir: bool, acc: &Accounts) -> Option<Writers> {
    let sticky = dir && mode & 0o1000 != 0;
    let mut names = Vec::new();
    if uid != 0 {
        names.push(acc.user(uid));
    }
    if !sticky && mode & 0o020 != 0 && gid != 0 {
        let m = acc.members(gid);
        if !m.is_empty() {
            names.push(format!("group {} ({})", acc.group(gid), m.join(", ")));
            names.extend(m.into_iter().filter(|n| WEB_USERS.contains(&n.as_str())));
        }
    }
    let everyone = !sticky && mode & 0o002 != 0;
    names.dedup();
    (everyone || !names.is_empty()).then_some(Writers { everyone, names })
}

/// One program root runs, with its source (file:line or unit)
#[derive(Debug, PartialEq, Clone)]
pub struct Target {
    pub path: String,
    pub source: String,
}

fn unquote(s: &str) -> &str {
    s.trim_matches(|c| c == '"' || c == '\'')
}

fn base(p: &str) -> &str {
    p.rsplit('/').next().unwrap_or(p)
}

fn is_interpreter(p: &str) -> bool {
    let b = base(p);
    INTERPRETERS.contains(&b) || b.strip_prefix("python").or_else(|| b.strip_prefix("php")).is_some_and(|v| v.chars().all(|c| c.is_ascii_digit() || c == '.'))
}

/// Split a shell command line into simple commands (`&&`, `||`, `;`, `|`) – quotes are respected roughly
fn segments(cmd: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let (mut sq, mut dq) = (false, false);
    let b: Vec<char> = cmd.chars().collect();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        match c {
            '\'' if !dq => sq = !sq,
            '"' if !sq => dq = !dq,
            ';' | '|' | '&' if !sq && !dq => {
                if !cur.trim().is_empty() {
                    out.push(cur.trim().to_string());
                }
                cur.clear();
                while i + 1 < b.len() && matches!(b[i + 1], '|' | '&') {
                    i += 1;
                }
                i += 1;
                continue;
            }
            _ => {}
        }
        cur.push(c);
        i += 1;
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

/// Words of a simple command, quotes kept together (no expansion)
fn words(seg: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let (mut sq, mut dq) = (false, false);
    for c in seg.chars() {
        match c {
            '\'' if !dq => sq = !sq,
            '"' if !sq => dq = !dq,
            c if c.is_whitespace() && !sq && !dq => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
                continue;
            }
            _ => {}
        }
        cur.push(c);
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Paths a root command line executes (program, script of an interpreter, run-parts folder). `None`: the command
/// switches to another user – not a root target.
pub fn command_targets(cmd: &str) -> Option<Vec<String>> {
    let mut out = Vec::new();
    let mut cwd: Option<String> = None;
    for seg in segments(cmd) {
        let w = words(&seg);
        let mut i = 0;
        // environment assignments and harmless wrappers
        while i < w.len() {
            let x = unquote(&w[i]);
            if x.contains('=') && !x.starts_with('/') && !x.starts_with('-') {
                i += 1;
            } else if matches!(base(x), "env" | "nice" | "ionice" | "nohup" | "exec" | "command" | "time" | "chronic" | "flock" | "timeout") {
                i += 1;
                // options and their values (flock FILE, timeout DURATION, ionice -c3)
                while i < w.len() && (w[i].starts_with('-') || (matches!(base(x), "flock" | "timeout") && !w[i].starts_with('/') && i + 1 < w.len())) {
                    i += 1;
                }
                if base(x) == "flock" && i < w.len() && w[i].starts_with('/') && i + 1 < w.len() {
                    i += 1; // lock file
                }
            } else {
                break;
            }
        }
        let Some(prog) = w.get(i).map(|x| unquote(x).to_string()) else { continue };
        let rest: Vec<String> = w[i + 1..].iter().map(|x| unquote(x).to_string()).collect();
        let pb = base(&prog);
        if pb == "cd" {
            cwd = rest.first().filter(|d| d.starts_with('/')).cloned();
            continue;
        }
        // user switch: not root
        let has = |o: &str| rest.iter().any(|r| r == o || r.starts_with(&format!("{o}=")));
        match pb {
            "sudo" | "runuser" | "doas" if has("-u") || has("--user") => return None,
            "su" if rest.iter().any(|r| !r.starts_with('-') && r != "root") => return None,
            "setpriv" if has("--reuid") => return None,
            "chpst" if has("-u") => return None,
            "su-exec" | "gosu" | "setuidgid" | "s6-setuidgid" => return None,
            _ => {}
        }
        if matches!(pb, "sudo" | "doas") {
            // sudo without -u runs the rest as root
            let inner: Vec<&str> = rest.iter().map(String::as_str).skip_while(|r| r.starts_with('-')).collect();
            if let Some(t) = command_targets(&inner.join(" ")) {
                out.extend(t);
            }
            continue;
        }
        if prog.starts_with('/') {
            out.push(prog.clone());
        }
        if pb == "run-parts" {
            if let Some(d) = rest.iter().find(|r| r.starts_with('/')) {
                out.push(format!("{}/", d.trim_end_matches('/')));
            }
            continue;
        }
        if is_interpreter(&prog) {
            let mut j = 0;
            while j < rest.len() && rest[j].starts_with('-') {
                // sh -c '…': one level deep
                if rest[j] == "-c" {
                    if let Some(inner) = rest.get(j + 1).and_then(|c| command_targets(c)) {
                        out.extend(inner);
                    }
                    j = rest.len();
                    break;
                }
                j += 1;
            }
            if let Some(script) = rest.get(j) {
                if script.starts_with('/') {
                    out.push(script.clone());
                } else if let Some(d) = &cwd {
                    if !script.contains('$') && !script.is_empty() {
                        out.push(format!("{}/{}", d.trim_end_matches('/'), script.trim_start_matches("./")));
                    }
                }
            }
        }
    }
    out.retain(|p| !p.contains('$') && !p.contains('`') && !p.starts_with("/proc/") && !p.starts_with("/dev/"));
    out.dedup();
    Some(out)
}

fn read(ctx: &Ctx, p: &str) -> String {
    let path = ctx.p(p);
    match std::fs::metadata(&path) {
        Ok(m) if m.is_file() && m.len() <= MAX_FILE => std::fs::read_to_string(&path).unwrap_or_default(),
        _ => String::new(),
    }
}

fn list(ctx: &Ctx, dir: &str) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(ctx.p(dir))
        .map(|rd| rd.flatten().take(500).map(|e| format!("{}/{}", dir.trim_end_matches('/'), e.file_name().to_string_lossy())).collect())
        .unwrap_or_default();
    v.sort();
    v
}

/// Commands from a crontab. `system`: with user field (/etc/crontab, cron.d) – only root lines count.
pub fn cron_commands(text: &str, system: bool) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    for (n, l) in text.lines().enumerate() {
        let t = l.trim();
        if t.is_empty() || t.starts_with('#') || t.split_whitespace().next().is_some_and(|w| w.contains('=') && !w.starts_with('@')) {
            continue;
        }
        let w: Vec<&str> = t.split_whitespace().collect();
        let time_fields = if w.first().is_some_and(|x| x.starts_with('@')) { 1 } else { 5 };
        let skip = time_fields + usize::from(system);
        if w.len() <= skip {
            continue;
        }
        if system && w[time_fields] != "root" {
            continue;
        }
        // rest of the original line after the skipped fields (keeps quoting)
        let mut rest = t;
        for _ in 0..skip {
            rest = rest.trim_start();
            rest = &rest[rest.find(char::is_whitespace).unwrap_or(rest.len())..];
        }
        out.push((n + 1, rest.trim().to_string()));
    }
    out
}

/// `PATH=` assignments of a shell file / crontab / environment (absolute folders only)
pub fn path_dirs(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for l in text.lines() {
        let t = l.trim().trim_start_matches("export ").trim();
        let Some(v) = t.strip_prefix("PATH=") else { continue };
        for d in unquote(v.split_whitespace().next().unwrap_or("")).split(':') {
            if d.starts_with('/') && !d.contains('$') {
                out.push(d.trim_end_matches('/').to_string());
            }
        }
    }
    out
}

/// Exec lines of a unit (with its drop-ins) unless it runs as another user
pub fn unit_commands(texts: &[String]) -> Option<Vec<String>> {
    let mut cmds = Vec::new();
    let mut user: Option<String> = None;
    let mut dynamic = false;
    for t in texts {
        let joined = t.replace("\\\n", " ");
        for l in joined.lines() {
            let l = l.trim();
            if let Some(v) = l.strip_prefix("User=") {
                user = Some(v.trim().to_string());
            } else if l.starts_with("DynamicUser=") {
                dynamic = matches!(l[12..].trim(), "yes" | "true" | "1" | "on");
            } else if let Some((k, v)) = l.split_once('=') {
                if matches!(k.trim(), "ExecStart" | "ExecStartPre" | "ExecStartPost" | "ExecStop" | "ExecStopPost" | "ExecReload" | "ExecCondition") {
                    let v = v.trim().trim_start_matches(['-', '@', ':', '+', '!']);
                    if !v.is_empty() {
                        cmds.push(v.to_string());
                    }
                }
            }
        }
    }
    if dynamic || user.as_deref().is_some_and(|u| !u.is_empty() && u != "root" && u != "0") {
        return None;
    }
    Some(cmds)
}

/// All root targets on the checked system
pub fn targets(ctx: &Ctx) -> (Vec<Target>, Vec<Target>) {
    let mut t: Vec<Target> = Vec::new();
    let add = |paths: Vec<String>, source: String, t: &mut Vec<Target>| {
        for p in paths {
            t.push(Target { path: p, source: source.clone() });
        }
    };
    // crontabs
    let mut tabs: Vec<(String, bool)> = vec![("/var/spool/cron/crontabs/root".into(), false), ("/var/spool/cron/root".into(), false), ("/etc/crontab".into(), true)];
    tabs.extend(list(ctx, "/etc/cron.d").into_iter().map(|f| (f, true)));
    let mut path_list: Vec<Target> = DEFAULT_PATH.iter().map(|d| Target { path: d.to_string(), source: "systemd default PATH".into() }).collect();
    for (f, system) in &tabs {
        let text = read(ctx, f);
        for d in path_dirs(&text) {
            path_list.push(Target { path: d, source: f.clone() });
        }
        for (n, c) in cron_commands(&text, *system) {
            if let Some(p) = command_targets(&c) {
                add(p, format!("{f}:{n}"), &mut t);
            }
        }
        // the crontab file itself
        t.push(Target { path: f.clone(), source: "crontab".into() });
    }
    let ana = read(ctx, "/etc/anacrontab");
    for (n, l) in ana.lines().enumerate() {
        let w: Vec<&str> = l.split_whitespace().collect();
        if w.len() >= 4 && !l.trim_start().starts_with('#') && !w[0].contains('=') {
            if let Some(p) = command_targets(&w[3..].join(" ")) {
                add(p, format!("/etc/anacrontab:{}", n + 1), &mut t);
            }
        }
    }
    for d in ["/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly"] {
        t.push(Target { path: format!("{d}/"), source: "run-parts".into() });
    }
    // systemd units without User=
    for dir in ["/etc/systemd/system", "/usr/local/lib/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system"] {
        for f in list(ctx, dir).into_iter().filter(|f| f.ends_with(".service")) {
            let Ok(lm) = std::fs::symlink_metadata(ctx.p(&f)) else { continue };
            if lm.file_type().is_symlink() {
                continue; // masked units and aliases: the real file is listed elsewhere
            }
            let mut texts = vec![read(ctx, &f)];
            for d in [format!("{f}.d"), format!("/etc/systemd/system/{}.d", base(&f))] {
                for c in list(ctx, &d).into_iter().filter(|c| c.ends_with(".conf")) {
                    texts.push(read(ctx, &c));
                }
            }
            if let Some(cmds) = unit_commands(&texts) {
                for c in cmds {
                    if let Some(p) = command_targets(&c) {
                        add(p, f.clone(), &mut t);
                    }
                }
                // unit file itself: only where admins and installers put their own units
                if dir == "/etc/systemd/system" || dir == "/usr/local/lib/systemd/system" {
                    t.push(Target { path: f.clone(), source: "systemd unit".into() });
                }
            }
        }
    }
    for f in ["/etc/rc.local", "/etc/rc.d/rc.local"] {
        t.push(Target { path: f.into(), source: "rc.local".into() });
    }
    for f in list(ctx, "/etc/init.d") {
        t.push(Target { path: f, source: "init.d".into() });
    }
    // root's PATH from login files
    let mut profiles = vec!["/etc/environment".to_string(), "/etc/profile".into(), "/root/.bashrc".into(), "/root/.profile".into(), "/root/.bash_profile".into()];
    profiles.extend(list(ctx, "/etc/profile.d").into_iter().filter(|f| f.ends_with(".sh")));
    for f in profiles {
        for d in path_dirs(&read(ctx, &f)) {
            path_list.push(Target { path: d, source: f.clone() });
        }
    }
    let mut seen = HashSet::new();
    t.retain(|x| seen.insert(x.path.clone()));
    let mut seen = HashSet::new();
    path_list.retain(|x| seen.insert(x.path.clone()));
    t.truncate(MAX_TARGETS);
    (t, path_list)
}

#[derive(Debug, PartialEq)]
pub struct Hit {
    pub check: &'static str,
    pub severity: Severity,
    pub path: String,
    pub source: String,
    pub what: String,
    pub writers: Writers,
}

/// Check one target: the file (or folder for run-parts/PATH) and every parent folder up to /
fn check_target(ctx: &Ctx, t: &Target, acc: &Accounts, folder: bool, cache: &mut HashMap<String, Option<Writers>>) -> Option<(String, String, Writers)> {
    let rel = t.path.trim_end_matches('/');
    let rel = if rel.is_empty() { "/" } else { rel };
    let stat = |p: &str, cache: &mut HashMap<String, Option<Writers>>| -> Option<Option<Writers>> {
        if let Some(w) = cache.get(p) {
            return Some(w.clone());
        }
        let m = std::fs::metadata(ctx.p(p)).ok()?;
        let w = writers(m.uid(), m.gid(), m.mode(), m.is_dir(), acc);
        cache.insert(p.to_string(), w.clone());
        Some(w)
    };
    // the target itself
    match stat(rel, cache) {
        Some(Some(w)) => return Some((rel.to_string(), if folder { "folder".into() } else { "file".into() }, w)),
        Some(None) => {}
        None => {
            // missing: whoever may create it in the folder controls what root runs
            // (the sticky bit does not help here: it only protects existing entries, anyone may create the file)
            let parent = rel.rsplit_once('/').map(|(d, _)| if d.is_empty() { "/" } else { d }).unwrap_or("/");
            let m = std::fs::metadata(ctx.p(parent)).ok()?;
            return writers(m.uid(), m.gid(), m.mode() & !0o1000, false, acc).map(|w| (rel.to_string(), format!("missing program, folder {parent} writable"), w));
        }
    }
    // parent folders
    let mut cur = rel.to_string();
    while let Some((d, _)) = cur.rsplit_once('/') {
        let d = if d.is_empty() { "/" } else { d };
        if let Some(Some(w)) = stat(d, cache) {
            return Some((d.to_string(), "parent folder".into(), w));
        }
        if d == "/" {
            break;
        }
        cur = d.to_string();
    }
    None
}

pub fn hits(ctx: &Ctx) -> Vec<Hit> {
    let acc = Accounts::parse(&read(ctx, "/etc/passwd"), &read(ctx, "/etc/group"));
    let (targets, path_dirs) = targets(ctx);
    let mut cache = HashMap::new();
    let mut out = Vec::new();
    let mut flagged = HashSet::new();
    for t in &targets {
        let folder = t.path.ends_with('/');
        if let Some((p, what, w)) = check_target(ctx, t, &acc, folder, &mut cache) {
            if !flagged.insert(p.clone()) {
                continue;
            }
            let severity = if w.web() { Severity::High } else { Severity::Medium };
            out.push(Hit { check: "root_exec_writable", severity, path: p, source: t.source.clone(), what, writers: w });
        }
        if out.len() >= MAX_FINDINGS {
            return out;
        }
    }
    for t in &path_dirs {
        if let Some((p, what, w)) = check_target(ctx, &Target { path: format!("{}/", t.path), source: t.source.clone() }, &acc, true, &mut cache) {
            if what.starts_with("missing") || !flagged.insert(p.clone()) {
                continue;
            }
            out.push(Hit { check: "root_path_writable", severity: Severity::High, path: p, source: t.source.clone(), what, writers: w });
        }
        if out.len() >= MAX_FINDINGS {
            break;
        }
    }
    out
}

pub fn check(ctx: &mut Ctx) {
    let hits = hits(ctx);
    ctx.stat("root_exec_findings", hits.len());
    for h in hits {
        let fix = if h.what.starts_with("missing") {
            "create the program owned by root (chmod go-w) or remove the job; make the folder writable only by root".to_string()
        } else {
            format!("chown root:root {} && chmod go-w {} – or run the job as that user (crontab -u <user>, User= in the unit)", h.path, h.path)
        };
        let title = if h.check == "root_path_writable" {
            format!("Folder in root's PATH writable by {}: {}", h.writers.label(), h.path)
        } else {
            format!("Program run as root writable by {}: {}", h.writers.label(), h.path)
        };
        ctx.add(h.severity, Category::Persistence, h.check, title, Some(h.path.clone()), Some(format!("{} ({}); started by {}. Fix: {fix}", h.path, h.what, h.source)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn commands() {
        assert_eq!(command_targets("cd /var/www/app && php artisan schedule:run >> /dev/null 2>&1").unwrap(), vec!["/var/www/app/artisan"]);
        assert_eq!(command_targets("/usr/bin/php /var/www/app/artisan queue:work").unwrap(), vec!["/usr/bin/php", "/var/www/app/artisan"]);
        assert_eq!(command_targets("test -x /usr/sbin/anacron || ( cd / && run-parts --report /etc/cron.daily )").unwrap(), vec!["/etc/cron.daily/"]);
        assert!(command_targets("sudo -u www-data php /var/www/x/artisan schedule:run").is_none());
        assert!(command_targets("su deploy -c '/home/deploy/x.sh'").is_none());
        assert!(command_targets("runuser -u app -- /opt/app/run").is_none());
        assert_eq!(command_targets("sudo /opt/tools/backup.sh").unwrap(), vec!["/opt/tools/backup.sh"]);
        assert_eq!(command_targets("FOO=1 /bin/sh -c '/srv/jobs/run.sh --x'").unwrap(), vec!["/bin/sh", "/srv/jobs/run.sh"]);
        assert_eq!(command_targets("flock -n /tmp/l /opt/x/job").unwrap(), vec!["/opt/x/job"]);
        assert_eq!(command_targets("/usr/bin/python3 -u /opt/svc/main.py").unwrap(), vec!["/usr/bin/python3", "/opt/svc/main.py"]);
        assert!(command_targets("$HOME/bin/x").unwrap().is_empty());
        assert_eq!(cron_commands("SHELL=/bin/sh\n17 * * * * root cd / && run-parts --report /etc/cron.hourly\n*/5 * * * * www-data php /x\n@reboot root /opt/a\n", true),
            vec![(2, "cd / && run-parts --report /etc/cron.hourly".to_string()), (4, "/opt/a".to_string())]);
        assert_eq!(cron_commands("* * * * * cd /var/www/app && php artisan schedule:run\n", false), vec![(1, "cd /var/www/app && php artisan schedule:run".to_string())]);
        assert_eq!(path_dirs("export PATH=\"/usr/local/lab-bin:$PATH:/opt/x/\"\nPATH=/usr/bin\n"), vec!["/usr/local/lab-bin", "/opt/x", "/usr/bin"]);
        assert!(unit_commands(&["[Service]\nUser=deploy\nExecStart=/home/deploy/bin/svc\n".into()]).is_none());
        assert!(unit_commands(&["[Service]\nDynamicUser=yes\nExecStart=/x\n".into()]).is_none());
        assert_eq!(unit_commands(&["[Service]\nExecStart=-/home/deploy/bin/svc --a\n".into(), "[Service]\nUser=root\n".into()]).unwrap(), vec!["/home/deploy/bin/svc --a"]);
        // User= set in a drop-in
        assert!(unit_commands(&["[Service]\nExecStart=/x\n".into(), "[Service]\nUser=app\n".into()]).is_none());
    }

    #[test]
    fn writer_rules() {
        let acc = Accounts::parse("root:x:0:0::/root:/bin/bash\nwww-data:x:33:33::/var/www:/usr/sbin/nologin\ndeploy:x:1000:1000::/home/deploy:/bin/bash\n",
            "root:x:0:\nstaff:x:50:\nwww-data:x:33:\nadm:x:4:deploy\n");
        assert_eq!(writers(0, 0, 0o100755, false, &acc), None);
        assert_eq!(writers(33, 33, 0o100644, false, &acc).unwrap().names, vec!["www-data"]);
        assert!(writers(0, 0, 0o100777, false, &acc).unwrap().everyone);
        assert_eq!(writers(0, 50, 0o42775, true, &acc), None, "empty staff group (old Debian /usr/local)");
        assert!(writers(0, 4, 0o100664, false, &acc).unwrap().names[0].contains("adm (deploy)"));
        assert_eq!(writers(0, 0, 0o41777, true, &acc), None, "sticky /tmp");
        assert_eq!(writers(1000, 0, 0o41777, true, &acc).unwrap().names, vec!["deploy"], "owner of a sticky folder can still replace entries");
    }

    struct Root(std::path::PathBuf);
    impl Root {
        fn new() -> Root {
            let d = std::env::temp_dir().join(format!("tyro-rootexec-{}-{}", std::process::id(), rand_suffix()));
            std::fs::create_dir_all(&d).unwrap();
            Root(d)
        }
        fn p(&self, rel: &str) -> std::path::PathBuf {
            self.0.join(rel.trim_start_matches('/'))
        }
        fn file(&self, rel: &str, content: &str, mode: u32) {
            let p = self.p(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, content).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        }
        fn dir(&self, rel: &str, mode: u32) {
            let p = self.p(rel);
            std::fs::create_dir_all(&p).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        }
    }
    impl Drop for Root {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    fn rand_suffix() -> u64 {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.subsec_nanos() as u64).unwrap_or(0)
    }

    /// Test files belong to the build user (root in the build container) – so only mode-based cases are checked here;
    /// owner-based cases are covered by `writer_rules` and in the lab (v16-re-*)
    #[test]
    fn whole_system_by_mode() {
        if unsafe { libc::geteuid() } != 0 {
            return; // ownership semantics need root (build container)
        }
        let r = Root::new();
        let root = r.0.to_str().unwrap().to_string();
        for d in ["/", "/etc", "/usr", "/usr/bin", "/opt", "/var", "/var/www", "/srv"] {
            r.dir(d, 0o755);
        }
        r.file("/etc/passwd", "root:x:0:0::/root:/bin/bash\nwww-data:x:33:33::/var/www:/usr/sbin/nologin\n", 0o644);
        r.file("/etc/group", "root:x:0:\nwww-data:x:33:\n", 0o644);
        r.file("/usr/bin/php", "", 0o755);
        r.file("/opt/tools/backup.sh", "#!/bin/sh\n", 0o777); // o+w
        r.file("/opt/ok/job.sh", "#!/bin/sh\n", 0o755);
        r.dir("/srv/jobs", 0o777); // missing script in an everyone-writable folder
        r.file("/etc/cron.d/lab", "* * * * * root /opt/tools/backup.sh\n* * * * * root /opt/ok/job.sh\n* * * * * root /srv/jobs/run.sh\n* * * * * www-data /opt/tools/other.sh\n", 0o644);
        r.dir("/usr/local/lab-bin", 0o777);
        r.file("/etc/environment", "PATH=\"/usr/local/lab-bin:/usr/bin\"\n", 0o644);
        r.dir("/tmp", 0o1777);
        r.file("/etc/systemd/system/x.service", "[Service]\nExecStart=/tmp/x\n", 0o644);
        let cfg = crate::CheckConfig { sysroot: root.clone(), ..Default::default() };
        let ctx = Ctx { cfg, report: Default::default(), pkgs: crate::pkg::PackageDb::load("/nonexistent-root"), verified: Default::default() };
        let h = hits(&ctx);
        let found: Vec<(&str, &str)> = h.iter().map(|x| (x.check, x.path.as_str())).collect();
        assert!(found.contains(&("root_exec_writable", "/opt/tools/backup.sh")), "{found:?}");
        assert!(found.contains(&("root_exec_writable", "/srv/jobs/run.sh")), "{found:?}");
        assert!(found.contains(&("root_exec_writable", "/tmp/x")), "missing program in sticky /tmp: anyone may create it {found:?}");
        assert!(found.contains(&("root_path_writable", "/usr/local/lab-bin")), "{found:?}");
        assert!(!found.iter().any(|(_, p)| p.contains("/opt/ok")), "{found:?}");
        assert!(h.iter().all(|x| x.severity == Severity::High), "everyone-writable → high");
    }
}

/// Zero line on a real system: `cargo test -p tyrosd-check rootexec_on_this_system -- --ignored --nocapture`
#[cfg(test)]
mod baseline {
    #[test]
    #[ignore]
    fn rootexec_on_this_system() {
        let ctx = crate::Ctx { cfg: Default::default(), report: Default::default(), pkgs: crate::pkg::PackageDb::load("/nonexistent-root"), verified: Default::default() };
        let (t, p) = super::targets(&ctx);
        println!("targets {} path dirs {}", t.len(), p.len());
        for h in super::hits(&ctx) {
            println!("HIT {:?} {} {} ({}) by {}", h.severity, h.check, h.path, h.what, h.writers.label());
        }
    }
}
