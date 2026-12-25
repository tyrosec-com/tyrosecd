//! 0.9.19 (server audit 17.12.2026): web folders that every account on the server may write to.
//!
//! A web root (or the folder that holds several web roots, e.g. `/users/www` with mode 0777) that is writable for everyone lets
//! any other account - another website on a shared server that was taken over, a developer account, a service - plant a
//! web shell or change a script that a root cron job starts. The plain `chmod 777` is a common "quick fix" for upload
//! problems. This is a hardening finding (category hardening, never an alert): "world-writable web folder" with the command
//! to fix it.
//!
//! Metadata only: `stat` of the web roots and of their parent folders (no listing, nothing is opened or changed). Sticky
//! folders (`1777`, like `/tmp`) are skipped: there other users cannot replace or delete foreign entries. At most
//! `MAX_FINDINGS` findings, parents up to `PARENT_LEVELS` levels above a web root.

use std::collections::HashSet;
use std::os::unix::fs::MetadataExt;

use crate::{Category, Ctx, Severity};

const MAX_FINDINGS: usize = 30;
const PARENT_LEVELS: usize = 3;
/// Folders that are meant to be writable for everyone (with the sticky bit) and never a web root parent worth a finding
const SYSTEM_TMP: &[&str] = &["/tmp", "/var/tmp", "/dev/shm", "/run/lock", "/var/lock"];

/// What is wrong with one folder: `None` = fine. `mode` = st_mode of the folder.
pub fn world_writable(mode: u32) -> bool {
    mode & 0o002 != 0 && mode & 0o1000 == 0
}

pub fn check(ctx: &mut Ctx) {
    let pre = ctx.cfg.sysroot.trim_end_matches('/').to_string();
    let mut seen: HashSet<String> = HashSet::new();
    let mut hits: Vec<(String, bool, u32)> = Vec::new(); // (folder, is a web root itself, mode)
    let mut sticky: Vec<(String, u32)> = Vec::new();
    for w in ctx.cfg.webroots.clone().into_iter().take(500) {
        let root = w.strip_prefix(&pre).unwrap_or(&w).trim_end_matches('/').to_string();
        if root.is_empty() || SYSTEM_TMP.iter().any(|t| root == *t || root.starts_with(&format!("{t}/"))) {
            continue;
        }
        let mut cur = root.clone();
        for level in 0..=PARENT_LEVELS {
            if cur.is_empty() || cur == "/" || SYSTEM_TMP.contains(&cur.as_str()) {
                break;
            }
            if seen.insert(cur.clone()) {
                // `metadata` follows a link to the folder, like the web server does
                if let Ok(m) = std::fs::metadata(format!("{pre}{cur}")) {
                    if m.is_dir() && world_writable(m.mode()) {
                        hits.push((cur.clone(), level == 0, m.mode() & 0o7777));
                    } else if m.is_dir() && level == 0 && m.mode() & 0o002 != 0 {
                        // sticky (1777): foreign entries are protected, but anyone may still create a new file (a web shell)
                        // in a web root that is itself such a folder - a separate, lower hint
                        sticky.push((cur.clone(), m.mode() & 0o7777));
                    }
                }
            }
            match cur.rsplit_once('/') {
                Some((d, _)) => cur = d.to_string(),
                None => break,
            }
        }
    }
    hits.sort();
    sticky.sort();
    ctx.stat("web_dirs_world_writable", hits.len());
    for (dir, mode) in sticky.into_iter().take(MAX_FINDINGS) {
        let q = crate::secrets::quote(&dir);
        ctx.add(
            Severity::Low,
            Category::Hardening,
            "web_dir_world_writable",
            "Web root open for new files by all users (sticky bit set)",
            Some(format!("{pre}{dir}")),
            Some(format!("Mode {mode:04o}: the sticky bit protects existing files of other accounts, but any account on the server can still create new files here (a web shell).\nFix: chmod o-w {q}")),
        );
    }
    for (dir, is_root, mode) in hits.into_iter().take(MAX_FINDINGS) {
        let q = crate::secrets::quote(&dir);
        let (sev, title) = if is_root {
            (Severity::High, "Web root writable by all users")
        } else {
            (Severity::Medium, "Folder above a web root writable by all users")
        };
        ctx.add(
            sev,
            Category::Hardening,
            "web_dir_world_writable",
            title,
            Some(format!("{pre}{dir}")),
            Some(format!(
                "Mode {:04o}, writable for everyone. Any account on the server can add or replace files here (a web shell, or a script that a root cron job runs).\nFix: chmod o-w {q}  (then give the web server account write access only where uploads or caches really need it, with chown/chgrp)",
                mode
            )),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn run(webroots: &[&str], sysroot: &std::path::Path) -> Vec<(String, Severity)> {
        let cfg = crate::CheckConfig {
            sysroot: sysroot.to_string_lossy().into_owned(),
            webroots: webroots.iter().map(|w| format!("{}{}", sysroot.display(), w)).collect(),
            ..Default::default()
        };
        let mut c = Ctx { cfg, report: Default::default(), pkgs: crate::pkg::PackageDb::load("/nonexistent-root"), verified: Default::default() };
        check(&mut c);
        let pre = sysroot.to_string_lossy().into_owned();
        let mut v: Vec<(String, Severity)> = c
            .report
            .findings
            .iter()
            .filter(|f| f.check == "web_dir_world_writable")
            .map(|f| (f.path.clone().unwrap_or_default().replace(&pre, ""), f.severity))
            .collect();
        v.sort();
        v
    }

    fn dir(d: &std::path::Path, rel: &str, mode: u32) {
        let p = d.join(rel.trim_start_matches('/'));
        std::fs::create_dir_all(&p).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn mode_rule() {
        assert!(world_writable(0o777) && world_writable(0o40772) && world_writable(0o666));
        assert!(!world_writable(0o755) && !world_writable(0o1777) && !world_writable(0o775) && !world_writable(0o41777));
    }

    /// shared server: `/users/www` 0777 and sites below it with 0777 are reported, 0755 sites are not; sticky folders and `/tmp` never
    #[test]
    fn world_writable_web_roots_and_their_parents() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path();
        for (p, m) in [("/users", 0o755), ("/users/www", 0o777), ("/users/www/shop1", 0o777), ("/users/www/shop1/site", 0o777), ("/users/www/ok", 0o755),
            ("/users/www/sticky", 0o1777), ("/var", 0o755), ("/var/www", 0o755), ("/var/www/html", 0o775), ("/tmp", 0o1777), ("/tmp/site", 0o777)] {
            dir(d, p, m);
        }
        let got = run(&["/users/www/shop1/site", "/users/www/ok", "/users/www/sticky", "/var/www/html", "/tmp/site"], d);
        assert_eq!(
            got,
            vec![
                ("/users/www".to_string(), Severity::Medium),
                ("/users/www/shop1".to_string(), Severity::Medium),
                ("/users/www/shop1/site".to_string(), Severity::High),
                ("/users/www/sticky".to_string(), Severity::Low) // sticky web root: separate low hint
            ],
            "{got:?}"
        );
        // a site whose parent is writable is reported through the parent only
        assert_eq!(run(&["/users/www/ok"], d), vec![("/users/www".to_string(), Severity::Medium)]);
        // nothing writable: nothing reported
        let t2 = tempfile::tempdir().unwrap();
        dir(t2.path(), "/srv/www/site", 0o755);
        assert!(run(&["/srv/www/site"], t2.path()).is_empty());
    }
}
