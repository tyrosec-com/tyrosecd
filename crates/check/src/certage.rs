//! Plan "Konfigurationspruefungen" C4: Let's Encrypt certificates (certbot) that were not renewed for a long time.
//!
//! No X.509 parsing (no new dependency, no risk for the agent): the age of the certificate file behind
//! `live/<domain>/fullchain.pem` is judged by its modification time. A certificate is renewed about 30 days before it
//! expires; 75 days without a new file means the renewal probably fails (Let's Encrypt certificates have been valid for
//! 90 days so far – shorter lifetimes are coming, so the finding is a hint only). Websites are checked from outside by
//! the control center; this check reports only domains that no web server configuration of the host mentions (mail, VPN …).
//! Hardening category, never an alert.

use std::time::SystemTime;

use tyrosd_core::rootfs::FsRoot;

use crate::{Category, Ctx, Severity};

const WARN_DAYS: u64 = 75;
const LATE_DAYS: u64 = 90;

/// Severity for a certificate file of this age (days), `None`: fine
pub fn grade(age_days: u64) -> Option<Severity> {
    match age_days {
        d if d >= LATE_DAYS => Some(Severity::Medium),
        d if d >= WARN_DAYS => Some(Severity::Low),
        _ => None,
    }
}

fn valid_domain(d: &str) -> bool {
    !d.is_empty() && d.len() <= 253 && d.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '*' | '_'))
}

pub fn check(ctx: &mut Ctx) {
    let root = ctx.cfg.sysroot.trim_end_matches('/').to_string();
    let live = format!("{root}/etc/letsencrypt/live");
    let Ok(rd) = std::fs::read_dir(&live) else { return };
    let host = FsRoot::host(&root);
    let web: Vec<String> = crate::exposure::web_conf_files(&host).into_iter().map(|(_, t)| t).collect();
    let now = SystemTime::now();
    let mut n = 0;
    for e in rd.flatten().take(200) {
        let dom = e.file_name().to_string_lossy().into_owned();
        if !valid_domain(&dom) || !std::path::Path::new(&format!("{root}/etc/letsencrypt/renewal/{dom}.conf")).exists() {
            continue;
        }
        // metadata follows the link to archive/<domain>/fullchainN.pem
        let Ok(m) = std::fs::metadata(format!("{live}/{dom}/fullchain.pem")) else { continue };
        let Some(age) = m.modified().ok().and_then(|t| now.duration_since(t).ok()).map(|d| d.as_secs() / 86_400) else { continue };
        n += 1;
        let Some(sev) = grade(age) else { continue };
        if web.iter().any(|t| t.contains(dom.as_str())) {
            continue; // website: the control center checks the certificate from outside
        }
        ctx.add(
            sev,
            Category::Hardening,
            "cert_not_renewed",
            format!("Certificate not renewed for {age} days: {dom}"),
            Some(format!("{live}/{dom}/fullchain.pem")),
            Some("The certificate file is older than certbot normally allows (renewal starts 30 days before expiry). The renewal timer or hook probably fails.\nFix: run 'certbot renew --dry-run' and read the error (port 80/443 blocked, DNS changed, expired credentials); check 'systemctl list-timers certbot.timer'.".into()),
        );
    }
    ctx.stat("certificates_checked", n);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CheckConfig;
    use std::time::Duration;

    fn put(d: &std::path::Path, rel: &str, age_days: u64) {
        let p = d.join(rel.trim_start_matches('/'));
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        let f = std::fs::File::create(&p).unwrap();
        f.set_modified(SystemTime::now() - Duration::from_secs(age_days * 86_400)).unwrap();
    }

    fn ctx(d: &std::path::Path) -> Ctx {
        let cfg = CheckConfig { sysroot: d.to_string_lossy().into_owned(), ..Default::default() };
        Ctx { cfg, report: Default::default(), pkgs: crate::pkg::PackageDb::load("/nonexistent-root"), verified: Default::default() }
    }

    #[test]
    fn stale_certificates_only_without_a_website() {
        assert_eq!((grade(74), grade(75), grade(90)), (None, Some(Severity::Low), Some(Severity::Medium)));
        let d = tempfile::tempdir().unwrap();
        for (dom, age) in [("mail.example.org", 80), ("fresh.example.org", 20), ("www.example.org", 95)] {
            put(d.path(), &format!("/etc/letsencrypt/archive/{dom}/fullchain1.pem"), age);
            std::fs::create_dir_all(d.path().join(format!("etc/letsencrypt/live/{dom}"))).unwrap();
            std::os::unix::fs::symlink(d.path().join(format!("etc/letsencrypt/archive/{dom}/fullchain1.pem")), d.path().join(format!("etc/letsencrypt/live/{dom}/fullchain.pem"))).unwrap();
            put(d.path(), &format!("/etc/letsencrypt/renewal/{dom}.conf"), 1);
        }
        // a web server config mentions www.example.org
        std::fs::create_dir_all(d.path().join("etc/nginx/sites-enabled")).unwrap();
        std::fs::write(d.path().join("etc/nginx/sites-enabled/www"), "server { server_name www.example.org; listen 443 ssl; }").unwrap();
        let mut c = ctx(d.path());
        check(&mut c);
        let t: Vec<(Severity, &str)> = c.report.findings.iter().map(|f| (f.severity, f.title.as_str())).collect();
        assert_eq!(t, vec![(Severity::Low, "Certificate not renewed for 80 days: mail.example.org")], "{t:?}");
        assert!(c.report.findings.iter().all(|f| f.category == Category::Hardening));
    }
}
