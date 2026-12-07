//! E8 (plan 2026-11-27, package D): reading of credential files – `/etc/shadow`, `/etc/gshadow` and private SSH
//! keys (`~/.ssh/id_*`); since 0.9.8 also the sudo rules (`/etc/sudoers`, `/etc/sudoers.d/*` – who may become root
//! without a password is among the first things an intruder looks up). Plain open notifications (`FAN_OPEN`), never a permission request: logins must never wait
//! for the agent. Read only, nothing is prevented.
//!
//! Many programs read these files on purpose (login, sudo, cron, backups). Besides a fixed list, the agent learns per
//! file class which programs read them: during the first 7 days silently, afterwards a program that never did is
//! reported once (and learned).

use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Silent learning phase after the first start
pub const LEARN_S: i64 = 7 * 86400;
const MAX_SEEN: usize = 2000;

/// Programs that read the password database or SSH keys as part of their job
const AUTH: &[&str] = &[
    "sshd", "sshd-session", "sshd-auth", "unix_chkpwd", "unix_update", "sudo", "su", "login", "passwd", "chage", "chpasswd", "chfn", "chsh",
    "useradd", "usermod", "userdel", "groupadd", "groupmod", "groupdel", "gpasswd", "newusers", "pwck", "grpck", "pwconv", "pwunconv",
    "grpconv", "grpunconv", "vipw", "vigr", "cron", "crond", "atd", "polkitd", "polkit-agent-helper-1", "pkexec", "systemd", "systemd-logind",
    "systemd-userdbd", "systemd-homed", "dovecot", "auth", "saslauthd", "vsftpd", "proftpd", "pure-ftpd", "cockpit-session", "sssd", "nscd",
    "faillock", "doas", "run0", "accounts-daemon", "ssh", "scp", "sftp", "ssh-add", "ssh-agent", "ssh-keygen", "ssh-copy-id", "tyrosecd",
    "visudo", "sudoedit", "sudoreplay", "cvtsudoers", "sudo-rs", "sudo_logsrvd",
];

pub fn routine(comm: &str, exe: &str) -> bool {
    let base = exe.rsplit('/').next().unwrap_or(exe);
    AUTH.iter().any(|a| *a == comm || *a == base) || crate::decoy::routine_reader(comm)
}

/// Text tools that cron.daily scripts use on the password database (Debian/Ubuntu `passwd` job: `cmp` against the backup
/// in /var/backups; audit scripts with `awk` …)
const TEXT_TOOLS: &[&str] = &["cmp", "diff", "awk", "gawk", "mawk", "nawk", "md5sum", "sha1sum", "sha256sum", "sha512sum", "cp"];

/// What to do with a reader that is not routine (0.9.13)
#[derive(Debug, PartialEq)]
pub enum Verdict {
    /// learn the program (and report it once after the learning phase of its file class)
    Note,
    /// learn the program without ever reporting it
    LearnSilently,
    /// neither learn nor report
    Ignore,
}

/// 0.9.13 (live: `cmp ← passwd ← run-parts ← sh ← cron` reading /etc/gshadow, and a reader named "9"):
/// - no program path (process gone and not in the process memory, kernel thread): the name alone is no stable identity –
///   a changing name would be "new" again and again – so neither learn nor report;
/// - a text tool started by cron/anacron/run-parts without a web server in the chain is a maintenance job: learn silently.
///   A web chain is never silent.
pub fn verdict(comm: &str, exe: &str, chain: &[String]) -> Verdict {
    if exe.is_empty() {
        return Verdict::Ignore;
    }
    let base = exe.rsplit('/').next().unwrap_or(exe);
    let web = chain.iter().skip(1).any(|c| c.starts_with("php") || matches!(c.as_str(), "apache2" | "httpd" | "nginx" | "lsphp" | "frankenphp" | "uwsgi" | "gunicorn" | "node"));
    let cron = chain.iter().skip(1).any(|c| matches!(c.as_str(), "cron" | "crond" | "anacron" | "run-parts"));
    // by the program only: a link named `cp` to /usr/bin/python3 has a system path and the name of a tool, and silent
    // learning would keep python quiet for this file class for good (review 07.12.2026)
    let _ = comm;
    let tool = TEXT_TOOLS.contains(&base);
    let system = ["/usr/bin/", "/bin/", "/usr/sbin/", "/sbin/"].iter().any(|d| exe.starts_with(d));
    if tool && system && cron && !web {
        return Verdict::LearnSilently;
    }
    Verdict::Note
}

/// Token and credential files of developer tools (N5, plan 2026-11-30): npm worms (Shai-Hulud) and malicious packages
/// steal exactly these. Relative to a home folder.
pub const TOKEN_FILES: &[&str] = &[".npmrc", ".aws/credentials", ".git-credentials", ".docker/config.json", ".config/gh/hosts.yml"];

/// File class for the learned profile and the report
pub fn class(path: &str) -> &'static str {
    if path == "/etc/sudoers" || path.starts_with("/etc/sudoers.d/") {
        "sudoers"
    } else if path.starts_with("/etc/") {
        "shadow"
    } else if path.contains("/.ssh/") {
        "ssh_key"
    } else {
        "token"
    }
}

/// Files to watch: password databases, sudo rules and private SSH keys of root and the users in /home
pub fn targets() -> Vec<String> {
    let mut v: Vec<String> = ["/etc/shadow", "/etc/gshadow", "/etc/sudoers"].iter().filter(|p| std::path::Path::new(p).is_file()).map(|p| p.to_string()).collect();
    // sudo reads every file in sudoers.d without a dot and without a trailing ~ (regular files only, no symlinks)
    if let Ok(rd) = std::fs::read_dir("/etc/sudoers.d") {
        for e in rd.flatten().take(100) {
            let n = e.file_name().to_string_lossy().into_owned();
            if !n.contains('.') && !n.ends_with('~') && e.file_type().is_ok_and(|t| t.is_file()) {
                v.push(e.path().to_string_lossy().into_owned());
            }
        }
    }
    let mut homes = vec![std::path::PathBuf::from("/root")];
    if let Ok(rd) = std::fs::read_dir("/home") {
        homes.extend(rd.flatten().take(500).map(|e| e.path()));
    }
    for h in homes {
        for t in TOKEN_FILES {
            let f = h.join(t);
            // regular files only (no symlinks)
            if std::fs::symlink_metadata(&f).is_ok_and(|m| m.file_type().is_file()) {
                v.push(f.to_string_lossy().into_owned());
            }
        }
        let Ok(rd) = std::fs::read_dir(h.join(".ssh")) else { continue };
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            // regular files only (no symlinks – never follow a user's link to a root file)
            if n.starts_with("id_") && !n.ends_with(".pub") && e.file_type().is_ok_and(|t| t.is_file()) {
                v.push(e.path().to_string_lossy().into_owned());
            }
        }
        if v.len() >= 500 {
            break;
        }
    }
    v
}

/// Learned readers per file class ("class|program"), persisted in the data directory
pub struct Profile {
    path: String,
    since: i64,
    seen: Vec<String>,
    /// start of the learning phase per file class – a class added by an update (tokens, 0.9.3) learns on its own
    classes: std::collections::BTreeMap<String, i64>,
}

impl Profile {
    pub fn load(path: &str, now: i64) -> Profile {
        let v: serde_json::Value = std::fs::read_to_string(path).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
        let since = v["since"].as_i64().unwrap_or(now);
        let seen = v["seen"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default();
        let mut classes: std::collections::BTreeMap<String, i64> =
            v["classes"].as_object().map(|o| o.iter().filter_map(|(k, x)| x.as_i64().map(|t| (k.clone(), t))).collect()).unwrap_or_default();
        // classes of agents before 0.9.3 started with the profile
        for c in ["shadow", "ssh_key"] {
            classes.entry(c.to_string()).or_insert(since);
        }
        let p = Profile { path: path.to_string(), since, seen, classes };
        if v.is_null() {
            p.save();
        }
        p
    }

    fn save(&self) {
        let _ = std::fs::write(&self.path, serde_json::json!({ "since": self.since, "seen": self.seen, "classes": self.classes }).to_string());
    }

    pub fn learning(&self, now: i64) -> bool {
        now - self.since < LEARN_S
    }

    /// Remember a reader without reporting it (0.9.13: cron maintenance jobs, see `verdict`)
    pub fn learn(&mut self, key: &str) {
        if !self.seen.iter().any(|s| s == key) && self.seen.len() < MAX_SEEN {
            self.seen.push(key.to_string());
            self.save();
        }
    }

    /// Record a reader; true = report it (unknown program after the learning phase of its file class)
    pub fn note(&mut self, key: &str, now: i64) -> bool {
        if self.seen.iter().any(|s| s == key) {
            return false;
        }
        let class = key.split('|').next().unwrap_or("").to_string();
        let start = match self.classes.get(&class) {
            Some(t) => *t,
            None => {
                self.classes.insert(class, now);
                self.save();
                now
            }
        };
        if now - start < LEARN_S {
            if self.seen.len() < MAX_SEEN {
                self.seen.push(key.to_string());
                self.save();
            }
            return false;
        }
        if self.seen.len() < MAX_SEEN {
            self.seen.push(key.to_string());
            self.save();
        }
        !self.learning(now)
    }
}

/// Start the watch: `emit(path, pid, info)` for every read by a program that is neither routine nor known.
/// The files are marked again every minute (passwd & co. replace /etc/shadow by a new file).
pub fn start(data_dir: &str, emit: impl Fn(String, tyrosd_core::procinfo::ProcInfo) + Send + 'static) -> Result<usize, String> {
    let w = Arc::new(tyrosd_source_fanotify::decoy::DecoyWatch::notify_only().map_err(|e| format!("{e:#}"))?);
    let files = targets();
    let n = files.iter().filter(|f| w.watch(f).is_ok()).count();
    if n == 0 {
        return Err("no credential files found".into());
    }
    {
        let w = w.clone();
        std::thread::Builder::new()
            .name("cred-remark".into())
            .spawn(move || loop {
                std::thread::sleep(Duration::from_secs(60));
                for f in targets() {
                    let _ = w.watch(&f);
                }
            })
            .map_err(|e| e.to_string())?;
    }
    let profile = Mutex::new(Profile::load(&format!("{data_dir}/credaccess.json"), now_s()));
    std::thread::Builder::new()
        .name("cred-watch".into())
        .spawn(move || {
            let on_read = |path: String, pid: i32| {
                let p = tyrosd_core::procinfo::lookup(pid);
                let comm = p.comm.clone().unwrap_or_default();
                let exe = p.exe.clone().unwrap_or_default();
                // package management (verified), own process, routine programs: never
                if p.pkg || routine(&comm, &exe) {
                    return;
                }
                let key = format!("{}|{exe}", class(&path));
                let mut prof = profile.lock().unwrap_or_else(|e| e.into_inner());
                match verdict(&comm, &exe, &p.chain) {
                    Verdict::Ignore => {}
                    Verdict::LearnSilently => prof.learn(&key),
                    Verdict::Note => {
                        if prof.note(&key, now_s()) {
                            drop(prof);
                            emit(path, p);
                        }
                    }
                }
            };
            // 0.9.12: restarted after a read error (before, the watch ended for good); same group and marks
            let beat = tyrosd_core::supervise::register("credential_watch", true);
            let r = tyrosd_core::supervise::supervise(&beat, &crate::monitor::STOP, |beat| {
                w.run(on_read, || beat.tick()).map_err(|e| tyrosd_core::supervise::Exit::Failed(format!("{e:#}")))
            });
            if let Some(e) = r {
                crate::monitor::log(format!("Credential file watch ended: {e}"));
            }
        })
        .map_err(|e| e.to_string())?;
    Ok(n)
}

fn now_s() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routine_readers() {
        assert!(routine("unix_chkpwd", "/usr/sbin/unix_chkpwd"));
        assert!(routine("sshd-session", "/usr/lib/openssh/sshd-session"));
        assert!(routine("borg", "/usr/bin/borg"));
        assert!(!routine("cat", "/usr/bin/cat"));
        assert!(!routine("python3", "/usr/bin/python3.12"));
        assert_eq!(class("/etc/shadow"), "shadow");
        assert_eq!(class("/root/.ssh/id_ed25519"), "ssh_key");
        assert_eq!(class("/home/dev/.npmrc"), "token");
        assert_eq!(class("/root/.aws/credentials"), "token");
        assert_eq!(class("/etc/sudoers"), "sudoers");
        assert_eq!(class("/etc/sudoers.d/90-cloud-init-users"), "sudoers");
        assert!(routine("visudo", "/usr/sbin/visudo") && routine("sudo", "/usr/bin/sudo"));
    }

    #[test]
    fn profile_learns_silently_then_reports_new_programs_once() {
        let dir = std::env::temp_dir().join(format!("tyrosd-cred-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("p.json").to_string_lossy().into_owned();
        let t0 = 1_800_000_000;
        let mut p = Profile::load(&f, t0);
        assert!(!p.note("shadow|/usr/bin/perl", t0 + 3600), "learning phase");
        let later = t0 + LEARN_S + 1;
        let mut p2 = Profile::load(&f, later);
        assert!(!p2.learning(later));
        assert!(!p2.note("shadow|/usr/bin/perl", later), "learned before");
        assert!(p2.note("shadow|/usr/bin/cat", later), "new program after learning");
        assert!(!p2.note("shadow|/usr/bin/cat", later), "only once");
        drop(p);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn readers_without_program_or_from_cron_jobs() {
        let ch = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        // live 07.12.2026: Debian/Ubuntu cron.daily `passwd` job compares the password database with its backup
        assert_eq!(verdict("cmp", "/usr/bin/cmp", &ch(&["cmp", "passwd", "run-parts", "sh", "cron"])), Verdict::LearnSilently);
        assert_eq!(verdict("awk", "/usr/bin/mawk", &ch(&["awk", "sh", "anacron"])), Verdict::LearnSilently);
        // live: reader named "9" without a program path
        assert_eq!(verdict("9", "", &ch(&["9", "bash"])), Verdict::Ignore);
        // still reported: interactive or unknown readers, web chains, tools outside system folders, no cron
        assert_eq!(verdict("cat", "/usr/bin/cat", &ch(&["cat", "bash", "sshd"])), Verdict::Note);
        assert_eq!(verdict("cat", "/usr/bin/cat", &ch(&["cat", "sh", "php-fpm8.3", "cron"])), Verdict::Note, "web chain");
        assert_eq!(verdict("awk", "/tmp/.x/awk", &ch(&["awk", "sh", "cron"])), Verdict::Note, "not a system tool");
        assert_eq!(verdict("python3", "/usr/bin/python3.12", &ch(&["python3", "sh", "cron"])), Verdict::Note, "not a text tool");
        assert_eq!(verdict("cmp", "/usr/bin/cmp", &ch(&["cmp"])), Verdict::Note, "no cron ancestor");
        assert_eq!(verdict("cp", "/usr/bin/python3.12", &ch(&["cp", "sh", "cron"])), Verdict::Note, "link named cp to python");
        // silent learning stores the program without a report, also after the learning phase
        let dir = std::env::temp_dir().join(format!("tyrosd-cred-cron-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("p.json").to_string_lossy().into_owned();
        let t0 = 1_800_000_000;
        let mut p = Profile::load(&f, t0);
        let later = t0 + LEARN_S + 1;
        p.learn("shadow|/usr/bin/cmp");
        assert!(!p.note("shadow|/usr/bin/cmp", later), "learned silently");
        assert!(p.note("shadow|/usr/bin/cat", later), "others still reported");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn new_class_learns_on_its_own() {
        let dir = std::env::temp_dir().join(format!("tyrosd-cred-cls-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("p.json").to_string_lossy().into_owned();
        // profile of an older agent: learning long over, no "classes"
        let t0 = 1_800_000_000;
        std::fs::write(&f, serde_json::json!({"since": t0, "seen": ["shadow|/usr/bin/x"]}).to_string()).unwrap();
        let now = t0 + 30 * 86400;
        let mut p = Profile::load(&f, now);
        assert!(p.note("shadow|/usr/bin/perl", now), "old class: reported");
        assert!(!p.note("token|/usr/bin/node", now), "new class: learns first");
        let mut p = Profile::load(&f, now + LEARN_S + 1);
        assert!(!p.note("token|/usr/bin/node", now + LEARN_S + 1), "learned");
        assert!(p.note("token|/tmp/x/stealer", now + LEARN_S + 1));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
