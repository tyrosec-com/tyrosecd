//! Policy: path → content mode. Additionally a **built-in, local
//! upper limit** (main plan 27.1, A1): secrets are never transmitted
//! as content, no matter what a (possibly compromised) central server sends.

use globset::{Glob, GlobBuilder, GlobSet, GlobSetBuilder};
use serde::Deserialize;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ContentMode {
    Ignore = 0,
    Meta = 1,
    Hash = 2,
    Redacted = 3,
    Full = 4,
}

impl ContentMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            ContentMode::Ignore => "ignore",
            ContentMode::Meta => "meta",
            ContentMode::Hash => "hash",
            ContentMode::Redacted => "redacted",
            ContentMode::Full => "full",
        }
    }
}

#[derive(Deserialize, Clone, Debug)]
pub struct Rule {
    pub glob: String,
    pub mode: ContentMode,
}

#[derive(Deserialize, Clone, Debug, Default)]
pub struct PolicyFile {
    #[serde(default)]
    pub rules: Vec<Rule>,
    pub diff_limit_bytes: Option<u64>,
    /// Redact texts in mode "full" as well (default: yes, security review H6)
    pub redact_full: Option<bool>,
}

pub struct Policy {
    rules: Vec<ContentMode>,
    set: GlobSet,
    caps: Vec<ContentMode>,
    cap_set: GlobSet,
    pub default_mode: ContentMode,
    pub diff_limit_bytes: u64,
    /// Redact secrets in "full" files too, before content/diff leaves the server
    pub redact_full: bool,
}

fn glob(p: &str) -> Glob {
    GlobBuilder::new(p).literal_separator(true).build().expect("Glob")
}

/// Default profiles "Linux base" + "web server" (main plan section 6),
/// spike version. Later rules override earlier ones.
pub fn default_rules() -> Vec<(&'static str, ContentMode)> {
    use ContentMode::*;
    vec![
        // Binaries, libraries, kernel
        ("/usr/**", Hash),
        ("/bin/**", Hash),
        ("/sbin/**", Hash),
        ("/lib/**", Hash),
        ("/lib64/**", Hash),
        ("/boot/**", Hash),
        ("/opt/**", Hash),
        ("/usr/lib/systemd/**", Full),
        ("/lib/systemd/system/**", Full),
        ("/usr/local/etc/**", Full),
        // Configuration, persistence, SSH
        ("/etc/**", Full),
        ("/var/spool/cron/**", Full),
        ("/var/spool/at/**", Full),
        ("/var/spool/incron/**", Full),
        ("/root/.ssh/**", Full),
        ("/home/*/.ssh/**", Full),
        ("/root/.*rc", Full),
        ("/root/.profile", Full),
        ("/home/*/.*rc", Full),
        ("/home/*/.profile", Full),
        ("/root/.config/systemd/**", Full),
        ("/home/*/.config/systemd/**", Full),
        // 0.9.8: more autostart and trace locations in home folders – systemd user units, Python startup hooks
        // (usercustomize.py, *.pth) and shell histories (hash and size only – capped below, never content)
        ("/root/.local/share/systemd/**", Full),
        ("/home/*/.local/share/systemd/**", Full),
        ("/root/.local/lib/python*/site-packages/**", Hash),
        ("/home/*/.local/lib/python*/site-packages/**", Hash),
        ("/root/.*_history", Hash),
        ("/home/*/.*_history", Hash),
        ("/root/.history", Hash),
        ("/home/*/.history", Hash),
        // Webroots
        ("/var/www/**", Full),
        ("/srv/**", Full),
        ("/home/*/public_html/**", Full),
        ("/var/www/vhosts/**", Full),
        // App configurations containing secrets
        ("**/.env", Redacted),
        ("**/.env.*", Redacted),
        ("**/wp-config.php", Redacted),
        ("**/app/etc/env.php", Redacted),
        ("**/.my.cnf", Redacted),
        ("/etc/mysql/**", Redacted),
        // /dev only device files (/dev/null, /dev/pts …) – pure noise; /dev/shm re-enabled below
        ("/dev/**", Ignore),
        // Malware drop locations
        ("/tmp/**", Hash),
        ("/var/tmp/**", Hash),
        ("/dev/shm/**", Hash),
        // Noise
        ("/proc/**", Ignore),
        ("/sys/**", Ignore),
        ("/run/**", Ignore),
        ("/var/log/**", Ignore),
        ("/var/cache/**", Ignore),
        ("/var/lib/apt/lists/**", Ignore),
        ("/var/lib/mysql/**", Ignore),
        // Service data directories (change constantly; integrity there is not a FIM concern)
        ("/var/lib/mariadb/**", Ignore),
        ("/var/lib/postgresql/**", Ignore),
        ("/var/lib/pgsql/**", Ignore),
        ("/var/lib/redis/**", Ignore),
        ("/var/lib/mongodb/**", Ignore),
        ("/var/lib/elasticsearch/**", Ignore),
        ("/var/lib/opensearch/**", Ignore),
        ("/var/lib/clickhouse/**", Ignore),
        ("/var/lib/influxdb/**", Ignore),
        // Monitoring data (real-world case: 33,000 Prometheus WAL events per day on one server)
        ("/var/lib/prometheus/**", Ignore),
        ("/var/lib/grafana/**", Ignore),
        ("/var/lib/loki/**", Ignore),
        // systemd-timesyncd writes a timestamp every minute (~1,300 events per day per server)
        ("/var/lib/systemd/timesync/**", Ignore),
        // rsyslog imjournal cursor (`imjournal.state`): rewritten for every forwarded journal batch – under load more
        // than 200 times a minute (quiet test Rocky 9, 2026-12-03: directory throttled); state only, no code
        ("/var/lib/rsyslog/**", Ignore),
        // runc creates and deletes a process file for each "docker exec" (real-world case on a mail server:
        // 23,000 per day)
        ("/tmp/runc-process*", Ignore),
        // Application logs (Laravel storage/logs, Symfony/Shopware var/log) – no code
        ("**/storage/logs/**", Ignore),
        ("**/var/log/**", Ignore),
        ("/var/lib/rabbitmq/**", Ignore),
        ("/var/lib/memcached/**", Ignore),
        ("/var/lib/php/**", Ignore),
        ("/var/lib/nginx/**", Ignore),
        ("/var/lib/systemd/timers/**", Ignore),
        ("/var/lib/systemd/coredump/**", Ignore),
        ("/var/lib/fail2ban/**", Ignore),
        ("/var/lib/crowdsec/**", Ignore),
        ("/var/spool/postfix/**", Ignore),
        ("/var/spool/exim4/**", Ignore),
        // B5.1: queues of the other MTAs get the same treatment as Postfix/Exim4 (churn of thousands of files in a spam wave)
        ("/var/spool/exim/**", Ignore),
        ("/var/spool/mqueue/**", Ignore),
        ("/var/spool/clientmqueue/**", Ignore),
        ("/var/spool/smtpd/**", Ignore),
        ("/var/lib/snapd/**", Ignore),
        ("/var/lib/tyrosec-ingest/**", Ignore),
        ("/var/lib/tyrosd-ingest/**", Ignore),
        ("/var/lib/docker/**", Ignore),
        ("/var/lib/containerd/**", Ignore),
        ("/var/lib/php/sessions/**", Ignore),
        ("/var/lib/tyrosecd/**", Ignore),
        ("/var/lib/tyrosd/**", Ignore), // legacy installations from before the rename
        ("/var/lib/tyrosd-spike/**", Ignore),
        ("**/wp-content/cache/**", Ignore),
        ("**/var/cache/**", Ignore),
        ("**/node_modules/.cache/**", Ignore),
        // Real-world case (developer and test servers): Next.js build cache, Node V8 compile cache,
        // browser caches of Puppeteer/Playwright profiles in /tmp and Playwright test artifacts – no executed
        // server code, thousands of files per run. Execution from /tmp is still detected by process monitoring.
        ("**/.next/cache/**", Ignore),
        ("/tmp/node-compile-cache/**", Ignore),
        ("/tmp/*/Default/Cache/**", Ignore),
        ("/tmp/*/Default/Code Cache/**", Ignore),
        ("/tmp/*/Default/GPUCache/**", Ignore),
        ("/tmp/*/Default/Service Worker/CacheStorage/**", Ignore),
        ("**/.playwright-artifacts-*/**", Ignore),
        // Nextcloud preview images (appdata_<instance>/preview): pure cache, often tens of thousands of folders
        // (real-world case on one installation: 53,000 of 137,000 folders) – no code, regenerated
        ("**/appdata_*/preview/**", Ignore),
        // Bytecode caches (written by the interpreter itself, e.g. Python when ufw starts)
        ("**/__pycache__/**", Ignore),
        ("**/*.pyc", Ignore),
        ("/tmp/systemd-private-*/**", Ignore),
        // Database helper files created on every write transaction: PostgreSQL
        // shared memory segments, SQLite journal and WAL – no code, not executable, content is the database itself
        ("/dev/shm/PostgreSQL.*", Ignore),
        ("**/*.db-wal", Ignore),
        ("**/*.db-shm", Ignore),
        ("**/*.db-journal", Ignore),
        ("**/*.sqlite-wal", Ignore),
        ("**/*.sqlite-shm", Ignore),
        ("**/*.sqlite-journal", Ignore),
        ("**/*.sqlite3-wal", Ignore),
        ("**/*.sqlite3-shm", Ignore),
        ("**/*.sqlite3-journal", Ignore),
        // Runtime files outside the standard locations (data check 29.11.2026: ~146,000 file events per day, mostly logs and
        // databases): log files of applications and self-compiled servers, MySQL/MariaDB data directories outside
        // /var/lib, Nextcloud app data (generated caches, previews, remote data). No executable code; web shells are
        // recognised by their extension (.php …) and stay monitored. Single files can also be silenced in the central server.
        ("**/*.log", Ignore),
        ("**/*.log.[0-9]*", Ignore),
        ("**/log/**/*.txt", Ignore),
        ("**/logs/**/*.txt", Ignore),
        ("**/logs/access_log*", Ignore),
        ("**/logs/error_log*", Ignore),
        ("**/mysql*/data/**", Ignore),
        ("**/mariadb*/data/**", Ignore),
        ("**/data/appdata_*/**", Ignore),
        // data check 30.11.2026 (~14,700 events in 6 h on one server): PHP session files and Solr index data – no code
        ("**/sess_*", Ignore),
        ("**/solr/*/data/**", Ignore),
        ("**/solr/*/*/data/**", Ignore),
        // … but code there is never legitimate: stays monitored (later rules win)
        ("**/sess_*.php", Full),
        ("**/solr/**/*.php", Full),
        ("**/data/appdata_*/**/*.php", Full),
        ("**/data/appdata_*/**/*.phtml", Full),
        ("**/data/appdata_*/**/*.phar", Full),
        ("**/data/appdata_*/**/*.sh", Full),
        ("/etc/ld.so.cache", Hash),
    ]
}

/// 0.9.15 (V4-01): PHP code in an application cache folder (`**/var/cache/**`, `**/wp-content/cache/**`). These folders
/// stay ignored for transmission (Symfony, Shopware, Laravel, PrestaShop and page caches write PHP there all the time),
/// but the processor hands such writes to a local check (`Processor::cache_code`): content patterns and foreign writers,
/// reported only on a finding – a self-healing backdoor in a cache folder is no longer invisible.
pub fn cache_code(path: &str) -> bool {
    let l = path.to_ascii_lowercase();
    (l.contains("/var/cache/") || l.contains("/wp-content/cache/")) && [".php", ".phtml", ".phar", ".php5", ".php7", ".pht"].iter().any(|e| l.ends_with(e))
}

/// Fixed upper limits. Cannot be relaxed by policy.
pub fn hard_caps() -> Vec<(&'static str, ContentMode)> {
    use ContentMode::*;
    vec![
        ("/etc/shadow", Hash),
        ("/etc/shadow-", Hash),
        ("/etc/gshadow", Hash),
        ("/etc/gshadow-", Hash),
        ("/etc/security/opasswd", Hash),
        ("/etc/ssh/ssh_host_*_key", Hash),
        ("**/.ssh/id_*", Hash),
        ("**/.ssh/*_key", Hash),
        ("**/*.key", Hash),
        ("**/*.pem", Hash),
        ("**/*.p12", Hash),
        ("**/*.pfx", Hash),
        ("**/.gnupg/**", Hash),
        ("**/.aws/credentials", Hash),
        ("**/.kube/config", Hash),
        ("**/.docker/config.json", Hash),
        ("/etc/letsencrypt/archive/**", Hash),
        ("/etc/letsencrypt/live/**", Hash),
        ("/etc/letsencrypt/keys/**", Hash),
        ("**/.env", Redacted),
        ("**/.env.*", Redacted),
        ("**/wp-config.php", Redacted),
        ("**/app/etc/env.php", Redacted),
        ("**/.my.cnf", Redacted),
        ("**/.pgpass", Hash),
        ("**/.netrc", Hash),
        ("**/.git-credentials", Hash),
        // shell histories hold typed passwords and tokens: never content (0.9.8 watches them for wiping)
        ("**/.*_history", Hash),
        ("**/.history", Hash),
        // Security review H6: files that consist almost entirely of secrets – never content, only hash/metadata
        ("/etc/wireguard/**", Hash),
        ("**/wg*.conf", Hash),
        ("/etc/kubernetes/**", Hash),
        ("**/.kube/**", Hash),
        ("**/kubeconfig", Hash),
        ("**/*.kubeconfig", Hash),
        ("/etc/rancher/**", Hash),
        ("/var/lib/kubelet/**", Hash),
        // plan B6/T1: cluster tokens, CA keys and the cluster database (K3s, etcd) – never content
        ("/var/lib/rancher/**", Hash),
        ("/var/lib/etcd/**", Hash),
        // plan B6/T4: registry login of Podman/Skopeo/CRI-O (rootful, /run, user homes) – never content
        ("**/containers/auth.json", Hash),
        ("/run/containers/*/auth.json", Hash),
        ("**/*.sql", Hash),
        ("**/.htpasswd", Hash),
        ("**/*.htpasswd", Hash),
        // Web applications with database passwords/keys in PHP configurations
        ("**/config/config.php", Hash),           // Nextcloud/ownCloud
        ("**/configuration.php", Hash),           // Joomla
        ("**/settings.php", Hash),                // Drupal (sites/*/settings.php), TYPO3 ≥ 12 (config/system/settings.php)
        ("**/settings.local.php", Hash),          // Drupal
        ("**/LocalConfiguration.php", Hash),      // TYPO3 ≤ 11
        ("**/AdditionalConfiguration.php", Hash), // TYPO3
        ("**/parameters.php", Hash),              // PrestaShop 1.7+ (app/config/parameters.php)
        ("**/settings.inc.php", Hash),            // PrestaShop 1.6
    ]
}

impl Policy {
    pub fn new(rules: &[(String, ContentMode)]) -> Policy {
        let mut b = GlobSetBuilder::new();
        let mut modes = Vec::new();
        for (g, m) in rules {
            b.add(glob(g));
            modes.push(*m);
        }
        let mut cb = GlobSetBuilder::new();
        let mut caps = Vec::new();
        for (g, m) in hard_caps() {
            cb.add(glob(g));
            caps.push(m);
        }
        Policy {
            rules: modes,
            set: b.build().expect("GlobSet"),
            caps,
            cap_set: cb.build().expect("GlobSet"),
            default_mode: ContentMode::Hash,
            diff_limit_bytes: 2 * 1024 * 1024,
            redact_full: true,
        }
    }

    /// Does an unchanged write (WRITE_NOCHANGE) matter here? Only for access, permissions, login and
    /// autostart – the same list the central server alerts on. Otherwise no event (real-world case: 30 % of all
    /// file events were unchanged writes to databases, logs, lock files).
    pub fn nochange_relevant(path: &str) -> bool {
        let p = crate::container::effective(path);
        matches!(p, "/etc/passwd" | "/etc/shadow" | "/etc/group" | "/etc/gshadow" | "/etc/sudoers" | "/etc/ld.so.preload" | "/etc/crontab"
            | "/etc/ssh/sshd_config" | "/etc/rc.local" | "/etc/environment" | "/etc/profile" | "/etc/bash.bashrc")
            || ["/etc/sudoers.d/", "/etc/ssh/sshd_config.d/", "/etc/pam.d/", "/etc/cron.d/", "/etc/systemd/system/", "/etc/profile.d/", "/etc/security/",
                "/var/spool/cron/"]
                .iter()
                .any(|d| p.starts_with(d))
            || p.contains("/.ssh/")
    }

    pub fn default_policy() -> Policy {
        let r: Vec<(String, ContentMode)> =
            default_rules().into_iter().map(|(g, m)| (g.to_string(), m)).collect();
        Policy::new(&r)
    }

    /// Default rules + rules from a JSON file (appended).
    pub fn from_file(path: &str) -> anyhow::Result<Policy> {
        let f: PolicyFile = serde_json::from_str(&std::fs::read_to_string(path)?)?;
        let mut r: Vec<(String, ContentMode)> =
            default_rules().into_iter().map(|(g, m)| (g.to_string(), m)).collect();
        r.extend(f.rules.into_iter().map(|x| (x.glob, x.mode)));
        let mut p = Policy::new(&r);
        if let Some(l) = f.diff_limit_bytes {
            p.diff_limit_bytes = l;
        }
        if let Some(r) = f.redact_full {
            p.redact_full = r;
        }
        Ok(p)
    }

    /// Mode for a path, after applying the fixed upper limit.
    pub fn mode_for(&self, path: &str) -> ContentMode {
        // Containers: Docker/Podman storage stays excluded, except the writable layer (runtime changes);
        // inside container roots the rules for the path inside the container apply
        if let Some(c) = crate::container::container_path(path) {
            return self.mode_for_plain(c.rel);
        }
        self.mode_for_plain(path)
    }

    fn mode_for_plain(&self, path: &str) -> ContentMode {
        let m = self
            .set
            .matches(path)
            .into_iter()
            .max()
            .map(|i| self.rules[i])
            .unwrap_or(self.default_mode);
        if m == ContentMode::Ignore {
            return m;
        }
        let cap = self.cap_set.matches(path).into_iter().map(|i| self.caps[i]).min();
        match cap {
            Some(c) if c < m => c,
            _ => m,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ContentMode::*;

    #[test]
    fn noise_rules_20_11() {
        let p = Policy::default_policy();
        for x in ["/var/lib/prometheus/metrics2/wal/00001234", "/var/lib/grafana/grafana.db", "/var/lib/systemd/timesync/clock",
            "/tmp/runc-process123456", "/users/www/app/storage/logs/laravel.log", "/users/www/shop/var/log/prod.log",
            "/users/www/appfrontend/.next/cache/webpack/server/0.pack", "/tmp/node-compile-cache/v22.16.0-x64-efe9a9df-1000/abc",
            "/tmp/puppeteer_dev_chrome_profile-W6xvAi/Default/Cache/Cache_Data/f_000001",
            "/tmp/ff_prof_hk_1795180678107/Default/Code Cache/js/index",
            "/opt/app-tests/e2e/.run/product/output/.playwright-artifacts-2/traces/resources/x.png"] {
            assert_eq!(p.mode_for(x), Ignore, "{x}");
        }
        assert_ne!(p.mode_for("/tmp/x.sh"), Ignore);
        // Build output itself (executable server code) and profile root in /tmp stay monitored
        assert_ne!(p.mode_for("/users/www/appfrontend/.next/server/app/page.js"), Ignore);
        assert_ne!(p.mode_for("/tmp/puppeteer_dev_chrome_profile-W6xvAi/x.sh"), Ignore);
        assert!(Policy::nochange_relevant("/etc/sudoers.d/90-admin"));
        assert!(Policy::nochange_relevant("/root/.ssh/authorized_keys"));
        assert!(Policy::nochange_relevant("/var/lib/machines/app/etc/shadow"));
        assert!(!Policy::nochange_relevant("/users/www/poc3/daten/dienst.sqlite3"));
        assert!(!Policy::nochange_relevant("/etc/nginx/nginx.conf"));
    }

    #[test]
    fn noise_rules_29_11() {
        let p = Policy::default_policy();
        for x in ["/srv/app/frontend/log/debug_ajax.txt", "/srv/app/backend/log/2026/sql_log.txt", "/srv/tracker/public/php_errors.log",
            "/users/apache2.4.69/logs/access_log", "/users/apache2.4.69/logs/error_log.1", "/users/mysql8.0.18/data/ibdata1", "/users/mysql8.0.18/data/binlog.000245",
            "/var/www/nextcloud/data/appdata_oce1u9kp4jmo/richdocuments/remoteData/discovery", "/users/www/app/cron.log.1"] {
            assert_eq!(p.mode_for(x), Ignore, "{x}");
        }
        // 30.11.: PHP sessions and Solr index data
        for x in ["/srv/www/session/sess_k2b9q7v0l3", "/var/lib/php/sessions/sess_abc123", "/opt/solr-8.11.2/server/solr/products/data/index/_4f.cfs",
            "/srv/solr/server/solr/main/data/tlog/tlog.0000000000000000012", "/var/solr/data/core1/data/index/segments_9"] {
            assert_eq!(p.mode_for(x), Ignore, "{x}");
        }
        for x in ["/srv/www/session/sess_shell.php", "/opt/solr-8.11.2/server/solr/products/data/x.php", "/var/www/site/session.php"] {
            assert_ne!(p.mode_for(x), Ignore, "{x}");
        }
        // code next to logs stays monitored
        for x in ["/srv/app/frontend/log/x.php", "/var/www/nextcloud/apps/richdocuments/lib/x.php", "/var/www/nextcloud/config/config.php",
            "/users/www/site/logs.php", "/users/www/site/catalog.txt"] {
            assert_ne!(p.mode_for(x), Ignore, "{x}");
        }
    }

    #[test]
    fn containers_use_inner_rules() {
        let p = Policy::default_policy();
        assert_eq!(p.mode_for("/var/lib/machines/app/var/log/syslog"), Ignore);
        assert_eq!(p.mode_for("/var/lib/machines/app/var/lib/postgresql/16/main/base/1"), Ignore);
        assert_eq!(p.mode_for("/var/lib/machines/app/var/www/shop/index.php"), Full);
        assert_eq!(p.mode_for("/var/lib/machines/app/etc/shadow"), Hash);
        assert_eq!(p.mode_for("/var/lib/docker/overlay2/abc/diff/var/www/html/x.php"), Full);
        assert_eq!(p.mode_for("/var/lib/docker/overlay2/abc/merged/var/www/html/x.php"), Ignore);
        assert_eq!(p.mode_for("/var/lib/docker/image/overlay2/repositories.json"), Ignore);
    }

    #[test]
    fn database_side_files_ignored() {
        let p = Policy::default_policy();
        assert_eq!(p.mode_for("/dev/shm/PostgreSQL.1234567"), Ignore);
        assert_eq!(p.mode_for("/var/www/app/storage/database.sqlite-journal"), Ignore);
        assert_eq!(p.mode_for("/var/www/app/data/app.db-wal"), Ignore);
        assert_ne!(p.mode_for("/var/www/app/data/app.db"), Ignore);
        assert_ne!(p.mode_for("/dev/shm/x.sh"), Ignore);
    }

    #[test]
    fn nextcloud_preview_cache_ignored() {
        let p = Policy::default_policy();
        assert_eq!(p.mode_for("/users/www/site/nextcloud/data/appdata_oce1u9kp4jmo/preview/8/6/2/3/x.jpg"), ContentMode::Ignore);
        assert_eq!(p.mode_for("/var/www/nc/data/appdata_abc/preview/1/.x"), ContentMode::Ignore);
        // Nextcloud code and other appdata folders stay monitored
        assert_ne!(p.mode_for("/var/www/nc/apps/files/lib/App.php"), ContentMode::Ignore);
        assert_ne!(p.mode_for("/var/www/nc/data/appdata_abc/theming/x.php"), ContentMode::Ignore);
    }

    #[test]
    fn defaults() {
        let p = Policy::default_policy();
        assert_eq!(p.mode_for("/etc/passwd"), Full);
        assert_eq!(p.mode_for("/etc/shadow"), Hash);
        assert_eq!(p.mode_for("/root/.ssh/authorized_keys"), Full);
        assert_eq!(p.mode_for("/root/.ssh/id_ed25519"), Hash);
        assert_eq!(p.mode_for("/var/www/html/wp-config.php"), Redacted);
        assert_eq!(p.mode_for("/var/www/html/index.php"), Full);
        assert_eq!(p.mode_for("/usr/bin/ls"), Hash);
        assert_eq!(p.mode_for("/var/log/syslog"), Ignore);
        assert_eq!(p.mode_for("/proc/1/status"), Ignore);
        assert_eq!(p.mode_for("/dev/null"), Ignore);
        assert_eq!(p.mode_for("/dev/pts/0"), Ignore);
        assert_eq!(p.mode_for("/dev/shm/x.sh"), Hash);
        assert_eq!(p.mode_for("/etc/ssh/ssh_host_ed25519_key"), Hash);
        assert_eq!(p.mode_for("/etc/ssh/ssh_host_ed25519_key.pub"), Full);
    }

    #[test]
    fn home_autostart_and_history_watched_0_9_8() {
        let p = Policy::default_policy();
        assert_eq!(p.mode_for("/root/.bash_history"), Hash);
        assert_eq!(p.mode_for("/home/anna/.zsh_history"), Hash);
        assert_eq!(p.mode_for("/root/.local/lib/python3.12/site-packages/usercustomize.py"), Hash);
        assert_eq!(p.mode_for("/home/anna/.local/lib/python3.11/site-packages/x.pth"), Hash);
        assert_eq!(p.mode_for("/home/anna/.local/share/systemd/user/x.service"), Full);
        // a policy from the central server cannot make history content readable
        let mut r: Vec<(String, ContentMode)> = default_rules().into_iter().map(|(g, m)| (g.to_string(), m)).collect();
        r.push(("/root/**".into(), Full));
        assert_eq!(Policy::new(&r).mode_for("/root/.bash_history"), Hash);
        assert_eq!(Policy::new(&r).mode_for("/root/.mysql_history"), Hash);
    }

    #[test]
    fn policy_cannot_lift_caps() {
        // Simulates a compromised central server requesting secrets.
        let mut r: Vec<(String, ContentMode)> =
            default_rules().into_iter().map(|(g, m)| (g.to_string(), m)).collect();
        r.push(("/etc/shadow".into(), Full));
        r.push(("/root/.ssh/**".into(), Full));
        r.push(("**".into(), Full));
        let p = Policy::new(&r);
        assert_eq!(p.mode_for("/etc/shadow"), Hash);
        assert_eq!(p.mode_for("/root/.ssh/id_rsa"), Hash);
        assert_eq!(p.mode_for("/srv/app/.env"), Redacted);
    }

    #[test]
    fn secret_files_only_hash() {
        let p = Policy::default_policy();
        assert!(p.redact_full, "default: “full” is masked too");
        for f in [
            "/etc/wireguard/wg0.conf",
            "/etc/kubernetes/admin.conf",
            "/root/.kube/config",
            "/home/a/.kube/cache/x",
            "/etc/rancher/k3s/k3s.yaml",
            "/var/www/shop/backup.sql",
            "/var/www/html/.htpasswd",
            "/var/www/nextcloud/config/config.php",
            "/var/www/joomla/configuration.php",
            "/var/www/drupal/sites/default/settings.php",
            "/var/www/typo3/typo3conf/LocalConfiguration.php",
            "/var/www/typo3/config/system/settings.php",
            "/var/www/presta/app/config/parameters.php",
        ] {
            assert_eq!(p.mode_for(f), Hash, "{f}");
        }
        assert_eq!(p.mode_for("/var/www/html/index.php"), Full);
    }

    /// B5.1: spools of all MTAs are ignored; cron spool and a web root stay watched
    #[test]
    fn mail_spools_ignored_b5() {
        let p = Policy::default_policy();
        for x in ["/var/spool/postfix/deferred/0/ABC123DEF", "/var/spool/exim4/input/1abc-000-H", "/var/spool/exim/input/a/1abc-000-H",
            "/var/spool/mqueue/qfABC", "/var/spool/clientmqueue/dfABC", "/var/spool/smtpd/queue/1234/5678"] {
            assert_eq!(p.mode_for(x), Ignore, "{x}");
        }
        assert_eq!(p.mode_for("/var/spool/cron/crontabs/root"), Full);
        assert_ne!(p.mode_for("/var/spool/mqueue-evil/x.php"), Ignore);
        assert_eq!(p.mode_for("/var/www/html/index.php"), Full);
    }

    /// B6/T1: K3s tokens/keys and etcd data never leave as content, also not on a request of the central server
    #[test]
    fn cluster_files_only_hash_b6() {
        let p = Policy::default_policy();
        for f in ["/var/lib/rancher/k3s/server/token", "/var/lib/rancher/k3s/server/tls/server-ca.key", "/var/lib/etcd/member/snap/db", "/etc/rancher/k3s/config.yaml"] {
            assert_eq!(p.mode_for(f), Hash, "{f}");
        }
        let mut r: Vec<(String, ContentMode)> = default_rules().into_iter().map(|(g, m)| (g.to_string(), m)).collect();
        r.push(("**".into(), Full));
        let p = Policy::new(&r);
        assert_eq!(p.mode_for("/var/lib/rancher/k3s/server/token"), Hash);
        assert_eq!(p.mode_for("/var/lib/etcd/member/wal/0.wal"), Hash);
        for f in ["/run/containers/0/auth.json", "/home/a/.config/containers/auth.json", "/etc/containers/auth.json"] {
            // `/run` is not watched at all (Ignore); anywhere else only the hash – never content
            assert!(p.mode_for(f) <= Hash, "{f}");
        }
    }
}
