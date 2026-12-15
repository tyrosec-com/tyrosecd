//! Plan A3: permissions and owners of the core account and configuration files (`/etc/passwd`, `shadow`, `group`,
//! `gshadow`, `sudoers` + `sudoers.d`, `sshd_config` + `sshd_config.d`, the folders around them).
//!
//! Only "too open" is reported, never "too strict": `/etc/shadow` with `0640 root:shadow` (Debian, Ubuntu, SUSE, Alpine),
//! `0000` (RHEL family) and `0600` (Arch) are all valid, so no distribution detection is needed for the rating.
//!
//! Host safety: **metadata only** – `symlink_metadata`, `read_link` and `lgetxattr` (no open, no follow, no `chmod`/`chown`).
//! A file is never opened, so FIFOs, devices and hanging mounts cannot block the check and the agent's own
//! credential-access detection is not triggered. The only content read is `/etc/group` (to learn the gid of `shadow`) and
//! `/proc/self/uid_map`, both through `read_meta_text`.

use std::os::unix::fs::MetadataExt;

use crate::exposure::Hit;
use crate::{Category, Ctx, Severity};

/// Entries looked at in `/etc/sudoers.d` and `/etc/ssh/sshd_config.d`
const MAX_SUDOERS_D: usize = 200;
const MAX_SSHD_D: usize = 100;

/// Targets of a symbolic link that mean "a place where users can write"
const USER_PLACES: &[&str] = &["/tmp", "/var/tmp", "/dev/shm", "/home", "/var/www", "/srv", "/mnt", "/media", "/run/user"];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Class {
    /// write access = root at once (passwd, group, shadow, sudoers)
    A,
    /// sshd configuration and folders
    B,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Fix {
    Shadow,
    Passwd,
    Sudoers,
    Sshd,
    Opasswd,
    Dir,
}

struct Item {
    path: String,
    class: Class,
    /// password hashes: also checked for "readable"
    secret: bool,
    dir: bool,
    fix: Fix,
}

/// Evaluation parameters (production: root = uid 0/gid 0; tests inject other values)
pub struct Env {
    /// expected owner; `None`: owner is not rated (user namespace with mapped ids)
    pub owner_uid: Option<u32>,
    /// the group that counts as "root group"
    pub root_gid: u32,
}

impl Env {
    pub fn host(uid_map: Option<&str>) -> Env {
        Env { owner_uid: if identity_uid_map(uid_map) { Some(0) } else { None }, root_gid: 0 }
    }
}

/// `true` if there is no user namespace with remapped ids (no `uid_map` at all = old kernel = identity)
pub fn identity_uid_map(text: Option<&str>) -> bool {
    let Some(t) = text else { return true };
    let lines: Vec<Vec<&str>> = t.lines().map(|l| l.split_whitespace().collect::<Vec<_>>()).filter(|f| !f.is_empty()).collect();
    if lines.is_empty() {
        return true;
    }
    lines.len() == 1 && lines[0].len() == 3 && lines[0][0] == "0" && lines[0][1] == "0" && lines[0][2].parse::<u64>().is_ok_and(|n| n >= 4_294_967_295)
}

/// The single place of this module that reads file content (system files without secrets: `/etc/group`, `uid_map`)
fn read_meta_text(path: &str) -> Option<String> {
    std::fs::read_to_string(path).ok().filter(|t| t.len() < 1_000_000)
}

/// gid of the group `shadow` (from the group file text)
pub fn shadow_gid(group_text: &str) -> Option<u32> {
    group_text.lines().find_map(|l| {
        let f: Vec<&str> = l.split(':').collect();
        (f.first() == Some(&"shadow")).then(|| f.get(2)?.parse().ok()).flatten()
    })
}

fn has_acl(path: &str) -> bool {
    let Ok(c) = std::ffi::CString::new(path) else { return false };
    // size query only: no content, no open; any error (no xattr support, old kernel) = no ACL
    unsafe { libc::lgetxattr(c.as_ptr(), c"system.posix_acl_access".as_ptr(), std::ptr::null_mut(), 0) > 0 }
}

fn names_of(dir: &str, max: usize) -> Vec<String> {
    let Ok(rd) = std::fs::read_dir(dir) else { return Vec::new() };
    let mut v: Vec<String> = rd.flatten().take(max * 2).map(|e| e.file_name().to_string_lossy().into_owned()).collect();
    v.sort();
    v.truncate(max);
    v
}

fn items(prefix: &str) -> Vec<Item> {
    let mut v = Vec::new();
    let mut f = |path: &str, class, secret, dir, fix| v.push(Item { path: path.to_string(), class, secret, dir, fix });
    f("/etc/passwd", Class::A, false, false, Fix::Passwd);
    f("/etc/group", Class::A, false, false, Fix::Passwd);
    for p in ["/etc/shadow", "/etc/gshadow", "/etc/shadow-", "/etc/gshadow-"] {
        f(p, Class::A, true, false, Fix::Shadow);
    }
    f("/etc/security/opasswd", Class::A, true, false, Fix::Opasswd);
    f("/etc/sudoers", Class::A, false, false, Fix::Sudoers);
    f("/etc/ssh/sshd_config", Class::B, false, false, Fix::Sshd);
    for d in ["/etc", "/etc/sudoers.d", "/etc/ssh", "/etc/ssh/sshd_config.d"] {
        f(d, Class::B, false, true, Fix::Dir);
    }
    // sudo ignores names with a dot or a trailing `~`; only the rest counts (rules.rs: identity_changed)
    for n in names_of(&format!("{prefix}/etc/sudoers.d"), MAX_SUDOERS_D) {
        if !n.contains('.') && !n.ends_with('~') {
            f(&format!("/etc/sudoers.d/{n}"), Class::A, false, false, Fix::Sudoers);
        }
    }
    for n in names_of(&format!("{prefix}/etc/ssh/sshd_config.d"), MAX_SSHD_D) {
        if n.ends_with(".conf") {
            f(&format!("/etc/ssh/sshd_config.d/{n}"), Class::B, false, false, Fix::Sshd);
        }
    }
    v
}

fn mode_fix(it: &Item, path: &str, shadow: Option<u32>) -> String {
    let q = crate::secrets::quote(path);
    let s = match it.fix {
        Fix::Shadow if shadow.is_some() => format!("chown root:shadow {q} && chmod 0640 {q}"),
        Fix::Shadow => format!("chown root:root {q} && chmod 0000 {q}  (RHEL family: 0000; check the expected values of your distribution, e.g. rpm -V setup)"),
        Fix::Passwd => format!("chown root:root {q} && chmod 0644 {q}"),
        Fix::Sudoers => format!("chown root:root {q} && chmod 0440 {q}, then visudo -c"),
        Fix::Sshd => format!("chown root:root {q} && chmod 0644 {q}  (RHEL family: 0600), then sshd -t"),
        Fix::Opasswd => format!("chown root:root {q} && chmod 0600 {q}"),
        Fix::Dir => format!("chmod go-w {q}  (and chown root:root {q} if the owner is wrong)"),
    };
    format!("Fix: {s}\nIf the file was writable, check its content (pwck -r, grpck -r, visudo -c) and the change history; for password hash files change the passwords. Do not run chmod -R on /etc.")
}

struct Reason {
    sev: Severity,
    title: &'static str,
    text: String,
}

/// Pure evaluation of one entry from its metadata
fn evaluate(it: &Item, mode: u32, uid: u32, gid: u32, acl: bool, env: &Env, shadow: Option<u32>) -> Vec<Hit> {
    let kind = if it.dir { "folder" } else { "file" };
    let base = format!("Mode {:04o}, owner uid {uid}, group gid {gid}{}", mode & 0o7777, if acl { "\nACL present - check the effective rights with getfacl" } else { "" });
    let mut w: Vec<Reason> = Vec::new();
    if mode & 0o002 != 0 {
        let sev = if it.class == Class::A && !it.dir { Severity::Critical } else { Severity::High };
        w.push(Reason { sev, title: "writable by other users", text: "Writable for: all users. Anyone on the server can change the file (accounts, privileges, remote access).".into() });
    }
    if !acl && mode & 0o020 != 0 {
        if gid != env.root_gid {
            w.push(Reason { sev: Severity::High, title: "writable by a group", text: format!("Writable for: group gid {gid} (not the root group).") });
        } else {
            w.push(Reason { sev: Severity::Medium, title: "writable by the root group", text: "Writable for: the root group (members of the root group only).".into() });
        }
    }
    if let Some(root) = env.owner_uid {
        if uid != root {
            w.push(Reason { sev: Severity::High, title: "owned by a non-root user", text: format!("Owner: uid {uid} (expected {root}). The owner can change the {kind} at will.") });
        }
    }
    if !it.dir && mode & 0o7000 != 0 {
        w.push(Reason { sev: Severity::High, title: "with setuid/setgid/sticky bit", text: "A setuid, setgid or sticky bit does not belong on this file.".into() });
    }
    let mut out = Vec::new();
    if let Some(top) = w.iter().max_by_key(|r| r.sev) {
        let text = w.iter().map(|r| r.text.clone()).collect::<Vec<_>>().join("\n");
        out.push(Hit {
            check: "account_file_writable",
            severity: top.sev,
            title: format!("Account {kind} {}: {}", top.title, it.path),
            path: Some(it.path.clone()),
            detail: format!("{base}\n{text}\n{}", mode_fix(it, &it.path, shadow)),
        });
    }
    if it.secret {
        let mut sev = None;
        let mut text = String::new();
        if mode & 0o004 != 0 {
            sev = Some(Severity::High);
            text = "Readable for: all users. Password hashes can be copied and cracked offline.".into();
        } else if !acl && mode & 0o040 != 0 && gid != env.root_gid && Some(gid) != shadow {
            sev = Some(Severity::Medium);
            text = format!("Readable for: group gid {gid}, which is neither the root group nor the group shadow.");
        }
        if let Some(sev) = sev {
            out.push(Hit {
                check: "account_file_readable",
                severity: sev,
                title: format!("Password hash file readable by other users: {}", it.path),
                path: Some(it.path.clone()),
                detail: format!("{base}\n{text}\n{}", mode_fix(it, &it.path, shadow)),
            });
        }
    }
    out
}

/// Textual rating of a symbolic link: only a target in a user-writable place is a finding
fn symlink_hit(it: &Item, target: &str) -> Option<Hit> {
    let t = target.trim();
    let hit = USER_PLACES.iter().any(|p| t == *p || t.strip_prefix(p).is_some_and(|r| r.starts_with('/')));
    hit.then(|| Hit {
        check: "account_file_writable",
        severity: Severity::High,
        title: format!("Account file is a symbolic link into a user-writable place: {}", it.path),
        path: Some(it.path.clone()),
        detail: format!("Symbolic link to {t}\nThe target lies where users can write. Whoever controls the target controls the account file.\nFix: restore the file (chown root:root, correct mode) and remove the link; then check the content with pwck -r / grpck -r / visudo -c."),
    })
}

/// Scan below `prefix` ("" = real system). Returns findings and statistics.
pub fn scan(prefix: &str, env: &Env) -> (Vec<Hit>, Vec<(&'static str, usize)>) {
    let prefix = prefix.trim_end_matches('/');
    let shadow = read_meta_text(&format!("{prefix}/etc/group")).and_then(|t| shadow_gid(&t));
    let (mut checked, mut acls) = (0usize, 0usize);
    let mut hits = Vec::new();
    for it in items(prefix) {
        let abs = format!("{prefix}{}", it.path);
        let Ok(m) = std::fs::symlink_metadata(&abs) else { continue };
        let ft = m.file_type();
        if ft.is_symlink() {
            checked += 1;
            if let Ok(t) = std::fs::read_link(&abs) {
                hits.extend(symlink_hit(&it, &t.to_string_lossy()));
            }
            continue;
        }
        // FIFOs, devices, sockets and wrong types are skipped (never opened anyway)
        if it.dir != ft.is_dir() || (!it.dir && !ft.is_file()) {
            continue;
        }
        checked += 1;
        let acl = has_acl(&abs);
        if acl {
            acls += 1;
        }
        hits.extend(evaluate(&it, m.mode(), m.uid(), m.gid(), acl, env, shadow));
    }
    hits.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.path.cmp(&b.path)));
    let n = hits.len();
    (hits, vec![("account_files_checked", checked), ("account_files_with_acl", acls), ("account_findings", n)])
}

pub fn check(ctx: &mut Ctx) {
    let pre = ctx.cfg.sysroot.trim_end_matches('/').to_string();
    let real = pre.is_empty();
    let env = if real { Env::host(read_meta_text("/proc/self/uid_map").as_deref()) } else { Env { owner_uid: None, root_gid: 0 } };
    let p2 = pre.clone();
    let first = crate::secrets::run_timed(8, move || scan(&p2, &env));
    let Some((mut hits, mut stats)) = first else {
        ctx.stat("account_files_timeout", 1);
        return;
    };
    // package scripts and useradd set modes for a moment: look again once after a short pause (findings only)
    if real && !hits.is_empty() {
        std::thread::sleep(std::time::Duration::from_secs(3));
        let env = Env::host(read_meta_text("/proc/self/uid_map").as_deref());
        if let Some((again, st2)) = crate::secrets::run_timed(5, move || scan("", &env)) {
            let first: Vec<(&str, Option<String>)> = hits.iter().map(|h| (h.check, h.path.clone())).collect();
            hits = again.into_iter().filter(|a| first.iter().any(|(c, p)| *c == a.check && *p == a.path)).collect();
            stats = st2;
            if let Some(s) = stats.iter_mut().find(|(k, _)| *k == "account_findings") {
                s.1 = hits.len();
            }
        }
    }
    for h in hits {
        let path = h.path.map(|p| format!("{pre}{p}"));
        ctx.add(h.severity, Category::Exposure, h.check, h.title, path, Some(h.detail));
    }
    for (k, v) in stats {
        ctx.stat(k, v);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    struct T {
        d: tempfile::TempDir,
        uid: u32,
        gid: u32,
    }
    impl T {
        fn new() -> T {
            let d = tempfile::tempdir().unwrap();
            let m = std::fs::metadata(d.path()).unwrap();
            let t = T { d, uid: m.uid(), gid: m.gid() };
            t.dir("/etc", 0o755);
            t
        }
        fn p(&self, rel: &str) -> std::path::PathBuf {
            self.d.path().join(rel.trim_start_matches('/'))
        }
        fn dir(&self, rel: &str, mode: u32) {
            std::fs::create_dir_all(self.p(rel)).unwrap();
            std::fs::set_permissions(self.p(rel), std::fs::Permissions::from_mode(mode)).unwrap();
        }
        fn file(&self, rel: &str, mode: u32) {
            let p = self.p(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            let _ = std::fs::remove_file(&p);
            std::fs::write(&p, "root:$6$canary-hash-do-not-leak:19000:0:99999:7:::\n").unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        }
        /// the test user plays root (uid and root group); group `shadow` = `shadow_gid`
        fn env(&self) -> Env {
            Env { owner_uid: Some(self.uid), root_gid: self.gid }
        }
        /// root group is some other gid: the files' group counts as a foreign group
        fn env_foreign_group(&self) -> Env {
            Env { owner_uid: Some(self.uid), root_gid: self.gid.wrapping_add(7777) }
        }
        fn run(&self, env: &Env) -> Vec<(&'static str, String, Severity)> {
            scan(&self.d.path().to_string_lossy(), env).0.into_iter().map(|h| (h.check, h.path.unwrap_or_default(), h.severity)).collect()
        }
        fn hits(&self, env: &Env) -> Vec<Hit> {
            scan(&self.d.path().to_string_lossy(), env).0
        }
    }

    #[test]
    fn valid_distribution_modes_give_no_finding() {
        let t = T::new();
        t.file("/etc/passwd", 0o644);
        t.file("/etc/group", 0o644);
        t.file("/etc/gshadow", 0o640);
        t.file("/etc/shadow-", 0o640);
        t.file("/etc/sudoers", 0o440);
        t.dir("/etc/sudoers.d", 0o750);
        t.file("/etc/sudoers.d/90-cloud-init-users", 0o440);
        t.file("/etc/sudoers.d/README", 0o644);
        t.file("/etc/sudoers.d/x.dpkg-new", 0o666);
        t.file("/etc/sudoers.d/old~", 0o666);
        t.dir("/etc/ssh", 0o755);
        t.file("/etc/ssh/sshd_config", 0o644);
        t.dir("/etc/ssh/sshd_config.d", 0o755);
        t.file("/etc/ssh/sshd_config.d/10-hardening.conf", 0o600);
        t.file("/etc/ssh/sshd_config.d/notes.txt", 0o666);
        for mode in [0o000, 0o600] {
            t.file("/etc/shadow", mode);
            assert!(t.run(&t.env()).is_empty(), "shadow {mode:o}: {:?}", t.run(&t.env()));
        }
        // 0640 with group shadow (this test group is the group shadow)
        t.file("/etc/shadow", 0o640);
        t.file("/etc/group", 0o644);
        std::fs::write(t.p("/etc/group"), format!("root:x:0:\nshadow:x:{}:\n", t.gid)).unwrap();
        assert!(t.run(&t.env_foreign_group()).is_empty(), "{:?}", t.run(&t.env_foreign_group()));
        t.file("/etc/ssh/sshd_config", 0o600);
        assert!(t.run(&t.env()).is_empty());
    }

    #[test]
    fn missing_files_are_skipped_silently() {
        let t = T::new();
        let (h, st) = scan(&t.d.path().to_string_lossy(), &t.env());
        assert!(h.is_empty());
        // only /etc itself exists
        assert_eq!(st[0], ("account_files_checked", 1));
        let empty = tempfile::tempdir().unwrap();
        let (h, st) = scan(&empty.path().to_string_lossy(), &t.env());
        assert!(h.is_empty() && st[0].1 == 0);
    }

    #[test]
    fn passwd_world_writable_is_critical() {
        let t = T::new();
        t.file("/etc/passwd", 0o666);
        let r = t.run(&t.env());
        assert_eq!(r, vec![("account_file_writable", "/etc/passwd".to_string(), Severity::Critical)]);
        let h = t.hits(&t.env());
        assert!(h[0].detail.contains("chmod 0644") && h[0].detail.contains("pwck -r") && h[0].detail.contains("Do not run chmod -R"));
        assert!(h[0].title.starts_with("Account file writable by other users"));
    }

    #[test]
    fn shadow_world_readable_is_high_readable_not_writable() {
        let t = T::new();
        t.file("/etc/shadow", 0o644);
        let r = t.run(&t.env());
        assert_eq!(r, vec![("account_file_readable", "/etc/shadow".to_string(), Severity::High)]);
        // without a group shadow the hint is the RHEL variant, with one the Debian variant
        assert!(t.hits(&t.env())[0].detail.contains("chmod 0000"));
        std::fs::write(t.p("/etc/group"), format!("shadow:x:{}:\n", t.gid)).unwrap();
        assert!(t.hits(&t.env())[0].detail.contains("chown root:shadow"));
    }

    #[test]
    fn shadow_in_foreign_group_is_medium_and_group_write_is_high() {
        let t = T::new();
        t.file("/etc/shadow", 0o640);
        // gid is "staff" for this evaluation: not root group, no group shadow
        assert_eq!(t.run(&t.env_foreign_group()), vec![("account_file_readable", "/etc/shadow".to_string(), Severity::Medium)]);
        t.file("/etc/shadow", 0o660);
        std::fs::write(t.p("/etc/group"), format!("shadow:x:{}:\n", t.gid)).unwrap();
        let r = t.run(&t.env_foreign_group());
        assert_eq!(r, vec![("account_file_writable", "/etc/shadow".to_string(), Severity::High)]);
    }

    #[test]
    fn root_group_write_is_medium_only() {
        let t = T::new();
        t.file("/etc/sudoers", 0o664);
        assert_eq!(t.run(&t.env()), vec![("account_file_writable", "/etc/sudoers".to_string(), Severity::Medium)]);
    }

    #[test]
    fn sudoers_d_world_writable_and_foreign_owner() {
        let t = T::new();
        t.dir("/etc/sudoers.d", 0o750);
        t.file("/etc/sudoers.d/evil", 0o666);
        t.file("/etc/sudoers.d/ok", 0o440);
        let r = t.run(&t.env());
        assert_eq!(r, vec![("account_file_writable", "/etc/sudoers.d/evil".to_string(), Severity::Critical)]);
        // owner is not "root" (the test user is the owner, expected root is another uid)
        let env = Env { owner_uid: Some(t.uid.wrapping_add(1)), root_gid: t.gid };
        let r: Vec<_> = t.hits(&env).into_iter().filter(|h| h.path.as_deref() == Some("/etc/sudoers.d/ok")).collect();
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].severity, Severity::High);
        assert!(r[0].title.contains("owned by a non-root user"));
    }

    #[test]
    fn owner_is_not_rated_in_a_user_namespace() {
        let t = T::new();
        t.file("/etc/sudoers", 0o440);
        let env = Env { owner_uid: None, root_gid: t.gid };
        assert!(t.run(&env).is_empty());
        assert!(identity_uid_map(None));
        assert!(identity_uid_map(Some("         0          0 4294967295\n")));
        assert!(!identity_uid_map(Some("         0       1000          1\n")));
        assert!(!identity_uid_map(Some("0 100000 65536\n")));
        assert!(!identity_uid_map(Some("0 0 1\n1 1 5\n")));
        assert!(identity_uid_map(Some("")));
        assert!(Env::host(Some("0 100000 65536")).owner_uid.is_none());
        assert_eq!(Env::host(Some("0 0 4294967295")).owner_uid, Some(0));
    }

    #[test]
    fn sshd_config_d_and_folders() {
        let t = T::new();
        t.dir("/etc/ssh", 0o777);
        t.dir("/etc/ssh/sshd_config.d", 0o755);
        t.file("/etc/ssh/sshd_config.d/x.conf", 0o666);
        let mut r = t.run(&t.env());
        r.sort();
        assert_eq!(
            r,
            vec![
                ("account_file_writable", "/etc/ssh".to_string(), Severity::High),
                ("account_file_writable", "/etc/ssh/sshd_config.d/x.conf".to_string(), Severity::High),
            ]
        );
        assert!(t.hits(&t.env()).iter().any(|h| h.title.contains("folder") && h.detail.contains("chmod go-w")));
    }

    #[test]
    fn etc_with_sticky_bit_and_o_w_is_still_a_finding() {
        let t = T::new();
        t.dir("/etc", 0o1777);
        assert_eq!(t.run(&t.env()), vec![("account_file_writable", "/etc".to_string(), Severity::High)]);
        t.dir("/etc", 0o755);
        assert!(t.run(&t.env()).is_empty());
    }

    #[test]
    fn setuid_on_account_file_is_high() {
        let t = T::new();
        t.file("/etc/passwd", 0o4644);
        let r = t.hits(&t.env());
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].severity, Severity::High);
        assert!(r[0].title.contains("setuid"));
    }

    #[test]
    fn symlinks_are_judged_by_their_text_only() {
        let t = T::new();
        let l = |name: &str, target: &str| {
            let _ = std::fs::remove_file(t.p(name));
            std::os::unix::fs::symlink(target, t.p(name)).unwrap();
        };
        l("/etc/passwd", "/tmp/p");
        l("/etc/shadow", "/etc/static/shadow");
        l("/etc/group", "/usr/etc/group");
        l("/etc/gshadow", "relative/gshadow");
        let r = t.run(&t.env());
        assert_eq!(r, vec![("account_file_writable", "/etc/passwd".to_string(), Severity::High)]);
        assert!(t.hits(&t.env())[0].title.contains("symbolic link into a user-writable place"));
        l("/etc/passwd", "/home/x/passwd");
        assert_eq!(t.run(&t.env()).len(), 1);
        l("/etc/passwd", "/tmpfoo/passwd");
        assert!(t.run(&t.env()).is_empty());
        // dangling link to a user place is a finding as well, the target is never touched
        l("/etc/passwd", "/var/tmp/does-not-exist");
        assert_eq!(t.run(&t.env()).len(), 1);
    }

    #[test]
    fn fifo_and_wrong_types_are_skipped_never_opened() {
        let t = T::new();
        let c = std::ffi::CString::new(t.p("/etc/passwd").to_string_lossy().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o666) }, 0);
        // a folder where a file is expected
        t.dir("/etc/group", 0o777);
        assert!(t.run(&t.env()).is_empty());
    }

    #[test]
    fn acl_hides_group_bits_but_not_other_bits() {
        // st_mode of a file with ACL shows the mask at the group place: `has_acl` is checked on the real file system;
        // the pure evaluation is tested directly
        let it = Item { path: "/etc/sudoers".into(), class: Class::A, secret: false, dir: false, fix: Fix::Sudoers };
        let env = Env { owner_uid: Some(0), root_gid: 0 };
        assert!(evaluate(&it, 0o470, 0, 0, true, &env, None).is_empty());
        assert!(evaluate(&it, 0o460, 0, 5, true, &env, None).is_empty());
        let r = evaluate(&it, 0o662, 0, 5, true, &env, None);
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].severity, Severity::Critical);
        assert!(r[0].detail.contains("ACL present"));
        let sh = Item { path: "/etc/shadow".into(), class: Class::A, secret: true, dir: false, fix: Fix::Shadow };
        assert!(evaluate(&sh, 0o640, 0, 77, true, &env, None).is_empty());
        assert_eq!(evaluate(&sh, 0o640, 0, 77, false, &env, None).len(), 1);
    }

    #[test]
    fn real_acl_is_counted_if_the_file_system_supports_it() {
        // only possible if setfacl exists in the test container; otherwise the case is covered by `acl_hides_group_bits…`
        let t = T::new();
        t.file("/etc/shadow", 0o640);
        let out = std::process::Command::new("setfacl").args(["-m", "u:nobody:r"]).arg(t.p("/etc/shadow")).status();
        if out.is_ok_and(|s| s.success()) {
            let (_, st) = scan(&t.d.path().to_string_lossy(), &t.env_foreign_group());
            assert_eq!(st[1], ("account_files_with_acl", 1));
        }
    }

    #[test]
    fn file_content_never_reaches_a_finding() {
        let t = T::new();
        t.file("/etc/shadow", 0o666);
        t.file("/etc/passwd", 0o666);
        for h in t.hits(&t.env()) {
            assert!(!h.detail.contains("canary") && !h.title.contains("canary"), "{h:?}");
        }
    }

    #[test]
    fn module_never_opens_files() {
        let src = include_str!("acctfiles.rs");
        let prod = src.split("#[cfg(test)]").next().unwrap();
        for bad in ["File::open", "OpenOptions", "std::fs::read(", "fs::File"] {
            assert!(!prod.contains(bad), "{bad}");
        }
        // `read_to_string` exactly once (in `read_meta_text`, for /etc/group and uid_map)
        assert_eq!(prod.matches("read_to_string(").count(), 1);
    }

    #[test]
    fn shadow_gid_parse() {
        assert_eq!(shadow_gid("root:x:0:\nshadow:x:42:\n"), Some(42));
        assert_eq!(shadow_gid("root:x:0:\nshadowers:x:42:\n"), None);
        assert_eq!(shadow_gid("shadow:x:abc:\n"), None);
        assert_eq!(shadow_gid(""), None);
    }

    #[test]
    fn opasswd_and_backups_are_secret_files() {
        let t = T::new();
        t.file("/etc/security/opasswd", 0o644);
        t.file("/etc/gshadow-", 0o604);
        let mut r = t.run(&t.env());
        r.sort();
        assert_eq!(
            r,
            vec![
                ("account_file_readable", "/etc/gshadow-".to_string(), Severity::High),
                ("account_file_readable", "/etc/security/opasswd".to_string(), Severity::High),
            ]
        );
    }

    #[test]
    fn many_sudoers_entries_are_capped() {
        let t = T::new();
        t.dir("/etc/sudoers.d", 0o750);
        for i in 0..(MAX_SUDOERS_D + 50) {
            std::fs::write(t.p(&format!("/etc/sudoers.d/f{i:04}")), "").unwrap();
            std::fs::set_permissions(t.p(&format!("/etc/sudoers.d/f{i:04}")), std::fs::Permissions::from_mode(0o440)).unwrap();
        }
        let (_, st) = scan(&t.d.path().to_string_lossy(), &t.env());
        // /etc, /etc/sudoers.d and at most MAX entries
        assert!(st[0].1 <= MAX_SUDOERS_D + 2, "{st:?}");
    }

    /// Zero line on a real system (run in distribution images: `cargo test -- --ignored real_system`)
    #[test]
    #[ignore]
    fn real_system_baseline_has_no_finding() {
        let env = Env::host(read_meta_text("/proc/self/uid_map").as_deref());
        let (h, st) = scan("", &env);
        eprintln!("stats {st:?}");
        for x in &h {
            eprintln!("FINDING {:?} {} {}", x.severity, x.title, x.detail.lines().next().unwrap_or(""));
        }
        assert!(h.is_empty());
        assert!(st[0].1 >= 4, "too few files found: {st:?}");
    }
}
