//! Plan 0.9.17 (item 3): credential and key files that other users of the server can read (or even write).
//!
//! Only metadata is looked at: `symlink_metadata`/`metadata` (stat) and directory listings – a secret file is **never
//! opened** (no content, no size in a finding; also no fanotify event, so the check cannot trigger the agent's own
//! credential-access alarm). Symbolic links are not followed. "Readable for others" counts only if the file has
//! `o+r` **and** every parent folder has `o+x` (`/root/.my.cnf` with mode 0644 below `/root` 0700 is safe).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::os::unix::fs::MetadataExt;
use std::time::{Duration, Instant};

use crate::exposure::Hit;
use crate::{Category, Ctx, Severity};

/// Individual findings per run; more files are summarised per folder
const MAX_SINGLE: usize = 50;
/// Directory entries visited per root
const MAX_ENTRIES: usize = 20_000;
/// Time budget of the whole scan
const BUDGET: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    /// private SSH/TLS key
    Key,
    /// database dump
    Dump,
    /// configuration/credential file
    Config,
    /// credential file in a user's home (plan A3 part B): Fix text `chmod 600`, rating like `Config`
    Personal,
    /// file in a home that **may** hold a token (`.npmrc`, `gh/hosts.yml`); the content is never read -> always low
    PersonalMaybe,
    /// plan B6/T1: Kubernetes/K3s admin credential (kubeconfig, cluster token): always medium
    Cluster,
    /// plan B6/T1: data folder of the cluster database (etcd, K3s): a folder, `o+rwx` any bit counts, medium
    DataDir,
}

struct Cand {
    path: String,
    kind: Kind,
}

/// Fixed names below an application root or web root
const APP_FILES: &[&str] = &[
    ".env", "wp-config.php", "app/etc/env.php", "config/config.php", "configuration.php", "typo3conf/LocalConfiguration.php",
    "config/system/settings.php", "app/config/parameters.php", "app/config/parameters.yml", "config/database.yml", "auth.json",
];

/// Fixed names below `/root` and `/home/<user>`
const HOME_FILES: &[&str] =
    &[".my.cnf", ".pgpass", ".netrc", ".git-credentials", ".aws/credentials", ".docker/config.json", ".kube/config", ".config/rclone/rclone.conf", ".s3cfg"];

/// Credential files in a home folder (plan A3 part B): token/credential files per definition
const HOME_PERSONAL: &[&str] = &[
    ".google_authenticator", ".pypirc", ".composer/auth.json", ".config/composer/auth.json", ".terraform.d/credentials.tfrc.json", ".vault-token",
    ".config/hcloud/cli.toml", ".config/containers/auth.json", ".config/doctl/config.yaml", ".config/gcloud/credentials.db", ".config/gcloud/access_tokens.db",
    ".config/gcloud/application_default_credentials.json", ".azure/accessTokens.json", ".azure/msal_token_cache.json", ".azure/msal_token_cache.bin",
    ".azure/service_principal_entries.json",
];

/// Files that can hold a token but need not (`.npmrc` with only a registry address is common): rated low without reading
const HOME_MAYBE: &[&str] = &[".npmrc", ".config/gh/hosts.yml"];

const SKIP_DIRS: &[&str] = &["snap", "node_modules", "vendor", ".git", ".cache", ".npm", ".cargo", ".rustup", ".local"];

fn is_dump(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.ends_with(".sql") || n.ends_with(".sql.gz") || n.ends_with(".dump") || n.contains(".sql.")
}

fn is_env_variant(name: &str) -> bool {
    name.starts_with(".env.") && !["example", "sample", "dist", "template"].iter().any(|s| name.ends_with(&format!(".{s}")))
}

struct Scan<'a> {
    prefix: &'a str,
    t0: Instant,
    cands: Vec<Cand>,
    seen: HashSet<String>,
    /// mount points of network/FUSE/automount file systems (absolute, as in mountinfo)
    net: Vec<String>,
    skipped_net: usize,
}

impl Scan<'_> {
    fn abs(&self, p: &str) -> String {
        format!("{}{}", self.prefix, p)
    }
    fn over_budget(&self) -> bool {
        self.t0.elapsed() > BUDGET
    }
    /// is the logical path on (or below) a network/automount mount point?
    fn under_net(&self, logical: &str) -> bool {
        let a = self.abs(logical);
        self.net.iter().any(|m| a == *m || a.strip_prefix(m.as_str()).is_some_and(|r| r.starts_with('/')))
    }
    /// does a network/automount mount point lie below the logical path?
    fn over_net(&self, logical: &str) -> bool {
        let a = self.abs(logical);
        self.net.iter().any(|m| m.strip_prefix(a.as_str()).is_some_and(|r| r.starts_with('/')))
    }
    fn add(&mut self, path: String, kind: Kind) {
        if self.seen.insert(path.clone()) {
            self.cands.push(Cand { path, kind });
        }
    }
    /// names of a folder (no content of any file); at most `max`
    fn names(&self, dir: &str, max: usize) -> Vec<(String, bool)> {
        let Ok(rd) = std::fs::read_dir(self.abs(dir)) else { return Vec::new() };
        rd.flatten().take(max).map(|e| (e.file_name().to_string_lossy().into_owned(), e.file_type().is_ok_and(|t| t.is_dir()))).collect()
    }
    fn app_root(&mut self, root: &str) {
        let root = root.trim_end_matches('/');
        for f in APP_FILES {
            self.add(format!("{root}/{f}"), Kind::Config);
        }
        for (n, is_dir) in self.names(root, MAX_ENTRIES) {
            if !is_dir && is_env_variant(&n) {
                self.add(format!("{root}/{n}"), Kind::Config);
            }
        }
        for (n, is_dir) in self.names(&format!("{root}/sites"), 500) {
            if is_dir {
                self.add(format!("{root}/sites/{n}/settings.php"), Kind::Config);
            }
        }
    }
    fn home(&mut self, home: &str) {
        if self.under_net(home) {
            self.skipped_net += 1;
            return;
        }
        for f in HOME_FILES {
            self.add(format!("{home}/{f}"), Kind::Config);
        }
        for f in HOME_PERSONAL {
            self.add(format!("{home}/{f}"), Kind::Personal);
        }
        for f in HOME_MAYBE {
            self.add(format!("{home}/{f}"), Kind::PersonalMaybe);
        }
        for (n, d) in self.names(&format!("{home}/.config/gcloud/legacy_credentials"), 100) {
            if d {
                self.add(format!("{home}/.config/gcloud/legacy_credentials/{n}/adc.json"), Kind::Personal);
            }
        }
        for (n, is_dir) in self.names(&format!("{home}/.ssh"), 200) {
            if !is_dir && n.starts_with("id_") && !n.ends_with(".pub") {
                self.add(format!("{home}/.ssh/{n}"), Kind::Key);
            }
        }
        // backup and certificate tools (plan A5): acme.sh keys, borg keys, restic configuration
        for (dom, d) in self.names(&format!("{home}/.acme.sh"), 500) {
            if d {
                for (n, d2) in self.names(&format!("{home}/.acme.sh/{dom}"), 100) {
                    if !d2 && n.ends_with(".key") {
                        self.add(format!("{home}/.acme.sh/{dom}/{n}"), Kind::Key);
                    }
                }
            }
        }
        for (n, d) in self.names(&format!("{home}/.config/borg/keys"), 100) {
            if !d {
                self.add(format!("{home}/.config/borg/keys/{n}"), Kind::Key);
            }
        }
        for (n, d) in self.names(&format!("{home}/.config/restic"), 100) {
            if !d {
                self.add(format!("{home}/.config/restic/{n}"), Kind::Config);
            }
        }
        // database dumps: top folder and one level below (not hidden, not caches)
        let mut budget = MAX_ENTRIES;
        for (n, is_dir) in self.names(home, budget) {
            budget = budget.saturating_sub(1);
            if self.over_budget() {
                return;
            }
            if !is_dir && is_dump(&n) {
                self.add(format!("{home}/{n}"), Kind::Dump);
            } else if is_dir && !n.starts_with('.') && !SKIP_DIRS.contains(&n.as_str()) && !self.over_net(&format!("{home}/{n}")) && !self.under_net(&format!("{home}/{n}")) {
                for (n2, d2) in self.names(&format!("{home}/{n}"), 2000) {
                    budget = budget.saturating_sub(1);
                    if !d2 && is_dump(&n2) {
                        self.add(format!("{home}/{n}/{n2}"), Kind::Dump);
                    }
                }
            }
            if budget == 0 {
                return;
            }
        }
    }
    fn system(&mut self) {
        for (n, d) in self.names("/etc/ssh", 200) {
            if !d && n.starts_with("ssh_host_") && n.ends_with("_key") {
                self.add(format!("/etc/ssh/{n}"), Kind::Key);
            }
        }
        for (n, d) in self.names("/etc/ssl/private", 500) {
            if !d {
                self.add(format!("/etc/ssl/private/{n}"), Kind::Key);
            }
        }
        for (dom, d) in self.names("/etc/letsencrypt/archive", 1000) {
            if d {
                for (n, d2) in self.names(&format!("/etc/letsencrypt/archive/{dom}"), 200) {
                    if !d2 && n.starts_with("privkey") && n.ends_with(".pem") {
                        self.add(format!("/etc/letsencrypt/archive/{dom}/{n}"), Kind::Key);
                    }
                }
            }
        }
        // VPN and backup tools (plan A5): only metadata; the `*.conf` of OpenVPN is read for the `auth-user-pass <file>` name
        for (n, d) in self.names("/etc/wireguard", 200) {
            if !d && n.ends_with(".conf") {
                self.add(format!("/etc/wireguard/{n}"), Kind::Key);
            }
        }
        for dir in ["/etc/openvpn", "/etc/openvpn/client", "/etc/openvpn/server", "/etc/openvpn/keys", "/etc/openvpn/easy-rsa/pki/private"] {
            for (n, d) in self.names(dir, 300) {
                if d {
                    continue;
                }
                if n.ends_with(".key") {
                    self.add(format!("{dir}/{n}"), Kind::Key);
                } else if n.ends_with(".auth") {
                    self.add(format!("{dir}/{n}"), Kind::Config);
                } else if n.ends_with(".conf") || n.ends_with(".ovpn") {
                    let path = format!("{}{dir}/{n}", self.prefix);
                    if let Some(t) = crate::app::read_small(std::path::Path::new(&path), 64 * 1024) {
                        for l in t.lines().filter(|l| !l.trim_start().starts_with(['#', ';'])) {
                            let mut w = l.split_whitespace();
                            if w.next() == Some("auth-user-pass") {
                                if let Some(f) = w.next().filter(|f| !f.contains("..")) {
                                    let f = if f.starts_with('/') { f.to_string() } else { format!("{dir}/{f}") };
                                    self.add(f, Kind::Config);
                                }
                            }
                        }
                    }
                }
            }
        }
        self.add("/etc/borgmatic/config.yaml".into(), Kind::Config);
        for (n, d) in self.names("/etc/borgmatic.d", 100) {
            if !d && (n.ends_with(".yaml") || n.ends_with(".yml")) {
                self.add(format!("/etc/borgmatic.d/{n}"), Kind::Config);
            }
        }
        self.add("/etc/mysql/debian.cnf".into(), Kind::Config);
        // plan A3 part B: VPN, Kerberos, sssd, Duo
        self.add("/etc/ipsec.secrets".into(), Kind::Key);
        for dir in ["/etc/ipsec.d/private", "/etc/swanctl/private"] {
            for (n, d) in self.names(dir, 200) {
                if !d {
                    self.add(format!("{dir}/{n}"), Kind::Key);
                }
            }
        }
        self.add("/etc/swanctl/swanctl.conf".into(), Kind::Config);
        self.add("/etc/krb5.keytab".into(), Kind::Key);
        for dir in ["/var/lib/krb5kdc", "/var/kerberos/krb5kdc"] {
            for (n, d) in self.names(dir, 200) {
                if !d && n.starts_with(".k5.") {
                    self.add(format!("{dir}/{n}"), Kind::Key);
                }
            }
        }
        self.add("/etc/sssd/sssd.conf".into(), Kind::Config);
        for f in ["/etc/duo/pam_duo.conf", "/etc/duo/login_duo.conf", "/etc/security/pam_duo.conf"] {
            self.add(f.into(), Kind::Config);
        }
        for (n, d) in self.names("/var/backups", 2000) {
            if !d && n.contains(".sql") {
                self.add(format!("/var/backups/{n}"), Kind::Dump);
            }
        }
        self.cluster();
    }

    /// Plan B6/T1: Kubernetes (kubeadm) and K3s – admin kubeconfigs, cluster tokens, CA/service-account keys and the
    /// data folder of the cluster database. Only fixed names (a missing file costs one failed `lstat`), no content.
    fn cluster(&mut self) {
        for f in ["admin", "super-admin", "controller-manager", "scheduler", "kubelet"] {
            self.add(format!("/etc/kubernetes/{f}.conf"), Kind::Cluster);
        }
        for dir in ["/etc/kubernetes/pki", "/etc/kubernetes/pki/etcd", "/var/lib/rancher/k3s/server/tls", "/var/lib/rancher/k3s/server/tls/etcd"] {
            for (n, d) in self.names(dir, 200) {
                if !d && n.ends_with(".key") {
                    self.add(format!("{dir}/{n}"), Kind::Key);
                }
            }
        }
        self.add("/etc/rancher/k3s/k3s.yaml".into(), Kind::Cluster);
        for f in ["token", "node-token", "agent-token"] {
            self.add(format!("/var/lib/rancher/k3s/server/{f}"), Kind::Cluster);
        }
        for (n, d) in self.names("/var/lib/rancher/k3s/server/cred", 100) {
            if !d {
                self.add(format!("/var/lib/rancher/k3s/server/cred/{n}"), Kind::Cluster);
            }
        }
        // K3s configuration holds `token:` in clear text (the file is never read, only its mode)
        self.add("/etc/rancher/k3s/config.yaml".into(), Kind::Cluster);
        for (n, d) in self.names("/etc/rancher/k3s/config.yaml.d", 50) {
            if !d && (n.ends_with(".yaml") || n.ends_with(".yml")) {
                self.add(format!("/etc/rancher/k3s/config.yaml.d/{n}"), Kind::Cluster);
            }
        }
        for dir in ["/var/lib/etcd", "/var/lib/rancher/k3s/server/db"] {
            self.add(dir.into(), Kind::DataDir);
        }
        // plan B6/T4: registry login of Podman/Skopeo/CRI-O (base64 `user:password`); user homes: HOME_PERSONAL
        for f in ["/etc/containers/auth.json", "/run/containers/0/auth.json"] {
            self.add(f.into(), Kind::Config);
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Secret patterns in command lines (cron lines, systemd `Environment=`/`Exec*=`, scripts). One table of rules is used twice:
// `mask_secret_line` (plan K0: no secret value ever reaches a finding detail or the confirmation list) and `find_secrets`
// (plan A2: `secret_in_script` names the setting, never the value).
// ---------------------------------------------------------------------------------------------------------------------

/// Programs whose `-p<value>` is a password (not a port, not a "preserve" flag)
const MYSQL_PROGS: &[&str] = &["mysql", "mysqldump", "mysqladmin", "mysqlpump", "mariadb", "mariadb-dump", "mariadb-admin"];

/// A secret value inside a line: name of the setting and the byte range of the value
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretSpan {
    pub name: String,
    pub start: usize,
    pub end: usize,
}

fn env_assign() -> &'static regex::Regex {
    static R: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    R.get_or_init(|| regex::Regex::new(r"\b[A-Za-z_][A-Za-z0-9_]*=").expect("regex"))
}

fn url_cred() -> &'static regex::Regex {
    static R: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    R.get_or_init(|| regex::Regex::new(r"://[^/\s:@]+:([^@/\s]+)@").expect("regex"))
}

/// Does the variable name stand for a password/token/key (and not for a file, command or lifetime)?
pub fn is_secret_name(name: &str) -> bool {
    let n = name.to_ascii_uppercase();
    const NOT: &[&str] = &["_FILE", "_PATH", "_COMMAND", "_CMD", "_DIR", "_NAME", "_ID", "_URL", "_TTL", "_LIFETIME", "_LENGTH", "_SIZE", "_TIMEOUT", "_ENABLED", "_REQUIRED", "COMMAND", "_ALGO", "_TYPE"];
    if n.len() < 3 || NOT.iter().any(|s| n.ends_with(s)) {
        return false;
    }
    const HAS: &[&str] = &["PASSWORD", "PASSPHRASE", "PASSWD", "SECRET", "API_KEY", "APIKEY", "ACCESS_KEY", "PRIVATE_KEY", "AUTH_KEY", "ENCRYPTION_KEY"];
    const END: &[&str] = &["PWD", "_PASS", "TOKEN", "_PW"];
    HAS.iter().any(|s| n.contains(s)) || END.iter().any(|s| n.ends_with(s))
}

/// A real literal value (not empty, not a variable reference, command substitution, path or placeholder)
fn literal_value(v: &str) -> bool {
    let v = v.trim_matches(|c| c == '"' || c == '\'');
    let Some(f) = v.chars().next() else { return false };
    if matches!(f, '$' | '`' | '<' | '/' | '~' | '(' | '%' | '{' | '@' | '#' | '!') {
        return false;
    }
    if v.chars().all(|c| matches!(c, '*' | 'x' | 'X' | '.' | '-' | '_')) {
        return false;
    }
    let l = v.to_ascii_lowercase();
    !["changeme", "change-me", "changeit", "your", "example", "placeholder", "xxx"].iter().any(|p| l.starts_with(p))
}

/// Byte range of the value that starts at `i` (quotes are not part of it)
fn value_range(s: &str, i: usize) -> (usize, usize) {
    let b = s.as_bytes();
    if i >= b.len() {
        return (i, i);
    }
    if b[i] == b'"' || b[i] == b'\'' {
        let q = b[i];
        let end = b[i + 1..].iter().position(|c| *c == q).map(|p| i + 1 + p).unwrap_or(b.len());
        return (i + 1, end);
    }
    let end = b[i..].iter().position(|c| c.is_ascii_whitespace() || matches!(*c, b';' | b'|' | b'&' | b'"' | b'\'' | b'`' | b')')).map(|p| i + p).unwrap_or(b.len());
    (i, end)
}

fn tokens(s: &str) -> Vec<(usize, &str)> {
    let mut out = Vec::new();
    let mut start = None;
    for (i, c) in s.char_indices() {
        match (c.is_whitespace(), start) {
            (false, None) => start = Some(i),
            (true, Some(st)) => {
                out.push((st, &s[st..i]));
                start = None;
            }
            _ => {}
        }
    }
    if let Some(st) = start {
        out.push((st, &s[st..]));
    }
    out
}

fn base_name(tok: &str) -> &str {
    tok.trim_matches(|c| c == '"' || c == '\'').rsplit('/').next().unwrap_or("")
}

fn push_span(out: &mut Vec<SecretSpan>, name: &str, (start, end): (usize, usize), line: &str) {
    if end > start && line.is_char_boundary(start) && line.is_char_boundary(end) && literal_value(&line[start..end]) && !out.iter().any(|o| start < o.end && end > o.start) {
        out.push(SecretSpan { name: name.to_string(), start, end });
    }
}

/// All secret values in one line (sorted by position, without overlaps). Never returns the value itself.
pub fn find_secrets(line: &str) -> Vec<SecretSpan> {
    let mut out: Vec<SecretSpan> = Vec::new();
    // command line arguments
    let toks = tokens(line);
    let (mut mysql, mut sshpass, mut curl) = (false, false, false);
    for (k, (st, t)) in toks.iter().enumerate() {
        if matches!(*t, "|" | "||" | "&&" | ";") {
            (mysql, sshpass, curl) = (false, false, false);
            continue;
        }
        let bn = base_name(t);
        if MYSQL_PROGS.contains(&bn) {
            mysql = true;
        } else if bn == "sshpass" {
            sshpass = true;
        } else if bn == "curl" {
            curl = true;
        }
        let next = toks.get(k + 1);
        if mysql && t.starts_with("-p") && t.len() > 2 && !t.starts_with("--") {
            push_span(&mut out, "mysql_password_arg", value_range(line, st + 2), line);
        } else if t.starts_with("--password=") {
            push_span(&mut out, if mysql { "mysql_password_arg" } else { "password_arg" }, value_range(line, st + "--password=".len()), line);
        } else if sshpass && *t == "-p" {
            if let Some((ns, _)) = next {
                push_span(&mut out, "sshpass_arg", value_range(line, *ns), line);
            }
        } else if *t == "--requirepass" {
            if let Some((ns, _)) = next {
                push_span(&mut out, "inline_requirepass", value_range(line, *ns), line);
            }
        } else if curl && (*t == "-u" || *t == "--user") {
            if let Some((ns, _)) = next {
                let (a, b) = value_range(line, *ns);
                if let Some(c) = line[a..b].find(':') {
                    push_span(&mut out, "curl_credentials", (a + c + 1, b), line);
                }
            }
        }
    }
    // URLs with credentials
    for c in url_cred().captures_iter(line) {
        if let Some(m) = c.get(1) {
            push_span(&mut out, "url_credentials", (m.start(), m.end()), line);
        }
    }
    // NAME=value (also `export NAME=` and `Environment=NAME=`)
    for m in env_assign().find_iter(line) {
        let name = &line[m.start()..m.end() - 1];
        if is_secret_name(name) {
            let mut r = value_range(line, m.end());
            // systemd: `Environment="NAME=value with spaces"` – the quote in front of the name closes the value
            if m.start() > 0 && matches!(line.as_bytes()[m.start() - 1], b'"' | b'\'') && !matches!(line.as_bytes().get(m.end()), Some(b'"' | b'\'')) {
                let q = line.as_bytes()[m.start() - 1];
                if let Some(p) = line.as_bytes()[m.end()..].iter().position(|c| *c == q) {
                    r.1 = m.end() + p;
                }
            }
            push_span(&mut out, &name.to_ascii_uppercase().chars().take(48).collect::<String>(), r, line);
        }
    }
    out.sort_by_key(|s| s.start);
    out
}

/// Replaces every secret value of the line by `***` (a line without secrets stays unchanged).
pub fn mask_secret_line(line: &str) -> String {
    let spans = find_secrets(line);
    if spans.is_empty() {
        return line.to_string();
    }
    let mut out = String::with_capacity(line.len());
    let mut pos = 0;
    for s in spans {
        out.push_str(&line[pos..s.start]);
        out.push_str("***");
        pos = s.end;
    }
    out.push_str(&line[pos..]);
    out
}

/// Multi-line text (finding detail, confirmation value): mask line by line
pub fn mask_text(text: &str) -> String {
    if !text.contains('=') && !text.contains("-p") && !text.contains("://") && !text.contains("requirepass") {
        return text.to_string();
    }
    let mut out = text.lines().map(mask_secret_line).collect::<Vec<_>>().join("\n");
    if text.ends_with('\n') {
        out.push('\n');
    }
    out
}

/// Login accounts: (name, uid) with uid >= 1000 and a real shell
pub fn login_accounts(passwd: &str) -> Vec<(String, u32)> {
    passwd
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            let uid: u32 = f.get(2)?.parse().ok()?;
            let shell = f.get(6).copied().unwrap_or("");
            let bad_shell = shell.is_empty() || ["/nologin", "/false", "/sync", "/shutdown", "/halt"].iter().any(|s| shell.ends_with(s));
            (uid >= 1000 && uid != 65534 && !bad_shell).then(|| (f[0].to_string(), uid))
        })
        .collect()
}

/// `user = name` of the PHP-FPM pool files
pub fn pool_users(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.starts_with(';'))
        .filter_map(|l| l.split_once('='))
        .filter(|(k, _)| k.trim() == "user")
        .map(|(_, v)| v.split(';').next().unwrap_or("").trim().to_string())
        .filter(|v| !v.is_empty())
        .collect()
}

fn fpm_pool_users(prefix: &str) -> Vec<String> {
    let mut dirs = vec![format!("{prefix}/etc/php-fpm.d"), format!("{prefix}/usr/local/etc/php-fpm.d")];
    if let Ok(rd) = std::fs::read_dir(format!("{prefix}/etc/php")) {
        dirs.extend(rd.flatten().take(20).map(|e| format!("{}/fpm/pool.d", e.path().display())));
    }
    let mut out = Vec::new();
    for d in dirs {
        let Ok(rd) = std::fs::read_dir(&d) else { continue };
        for e in rd.flatten().take(200) {
            if e.path().extension().is_some_and(|x| x == "conf") {
                if let Some(t) = crate::app::read_small(&e.path(), crate::app::SMALL) {
                    out.extend(pool_users(&t));
                }
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Shell-safe single-quoted path for the suggested command
pub(crate) fn quote(p: &str) -> String {
    if p.chars().all(|c| c.is_ascii_alphanumeric() || "/._-".contains(c)) {
        p.to_string()
    } else {
        format!("'{}'", p.replace('\'', "'\\''"))
    }
}

pub(crate) fn mode_str(m: u32) -> String {
    format!("{:04o}", m & 0o7777)
}

/// Pure evaluation of the candidates; `others_of(owner_uid)` lists the other login accounts
struct Env {
    accounts: Vec<(String, u32)>,
    pool_users: Vec<String>,
}

impl Env {
    fn others(&self, owner: u32) -> Vec<&str> {
        self.accounts.iter().filter(|(_, u)| *u != owner).map(|(n, _)| n.as_str()).collect()
    }
}

struct Raw {
    path: String,
    kind: Kind,
    mode: u32,
    uid: u32,
    gid: u32,
    read: bool,
    write: bool,
}

fn hits_for(r: &Raw, env: &Env) -> Vec<Hit> {
    let mut out = Vec::new();
    let others = env.others(r.uid);
    let who = if others.is_empty() {
        "all users (no other login account found)".to_string()
    } else {
        format!("all users ({} other login accounts: {})", others.len(), others.iter().take(5).cloned().collect::<Vec<_>>().join(", "))
    };
    let base = format!("Mode {}, owner uid {}, group gid {}", mode_str(r.mode), r.uid, r.gid);
    let q = quote(&r.path);
    if r.write {
        out.push(Hit {
            check: "secret_file_writable",
            severity: Severity::High,
            title: "Credential or key file writable by all users".into(),
            path: Some(r.path.clone()),
            detail: format!("{base}\nWritable for: all users. Anyone on the server can replace the file (inject configuration or code).\nFix: chmod o-w {q}"),
        });
    }
    if !r.read {
        return out;
    }
    match r.kind {
        Kind::Key => out.push(Hit {
            check: "private_key_readable",
            severity: Severity::High,
            title: "Private key readable by all users".into(),
            path: Some(r.path.clone()),
            detail: format!("{base}\nReadable for: {who}. Whoever can read the key can impersonate the server or the account.\nFix: chmod 600 {q}  (SSH host keys and TLS keys: owner root; a service group may get 640). Then replace the key if other users could have copied it."),
        }),
        Kind::Dump => out.push(Hit {
            check: "db_dump_readable",
            severity: Severity::Medium,
            title: "Database dump readable by all users".into(),
            path: Some(r.path.clone()),
            detail: format!("{base}\nReadable for: {who}. A dump contains customer data and password hashes.\nFix: chmod 600 {q}  (or move it to a protected backup folder)"),
        }),
        Kind::Cluster => out.push(Hit {
            check: "secret_file_readable",
            severity: Severity::Medium,
            title: "Cluster credential readable by all users".into(),
            path: Some(r.path.clone()),
            detail: format!("{base}\nReadable for: {who}.\nThe file holds a cluster administrator credential (kubeconfig with a client certificate, join token or token in the K3s configuration): whoever reads it controls the Kubernetes cluster.\nFix: chmod 600 {q}  (K3s: remove 'write-kubeconfig-mode: 0644' from the configuration or copy the kubeconfig for other users)"),
        }),
        Kind::DataDir => out.push(Hit {
            check: "secret_file_readable",
            severity: Severity::Medium,
            title: "Cluster data folder accessible by all users".into(),
            path: Some(r.path.clone()),
            detail: format!("{base}\nAccessible for: {who}.\nThe folder holds the database of the cluster including every Kubernetes Secret.\nFix: chmod 700 {q}"),
        }),
        Kind::PersonalMaybe => out.push(Hit {
            check: "secret_file_readable",
            severity: Severity::Low,
            title: "Credential file readable by all users".into(),
            path: Some(r.path.clone()),
            detail: format!("{base}\nReadable for: {who}.\nThe file may hold an access token (the content is not read, so this cannot be told).\nFix: chmod 600 {q}  (if it holds a token)"),
        }),
        Kind::Personal => {
            let multi = !others.is_empty() || env.pool_users.len() >= 2;
            out.push(Hit {
                check: "secret_file_readable",
                severity: if multi { Severity::Medium } else { Severity::Low },
                title: "Credential file readable by all users".into(),
                path: Some(r.path.clone()),
                detail: format!("{base}\nReadable for: {who}.\nThe file holds a token, a second factor secret or other credentials of this account.\nFix: chmod 600 {q}"),
            });
        }
        Kind::Config => {
            let multi = !others.is_empty() || env.pool_users.len() >= 2;
            let pools = if env.pool_users.len() >= 2 { format!("\nPHP pool users on this server: {}", env.pool_users.iter().take(8).cloned().collect::<Vec<_>>().join(", ")) } else { String::new() };
            let group = if env.pool_users.len() == 1 { env.pool_users[0].clone() } else { "<web server or PHP user>".into() };
            out.push(Hit {
                check: "secret_file_readable",
                severity: if multi { Severity::Medium } else { Severity::Low },
                title: "Credential file readable by all users".into(),
                path: Some(r.path.clone()),
                detail: format!("{base}\nReadable for: {who}.{pools}\nThe file holds passwords or secrets (database access, keys).\nFix: chmod 640 {q} && chgrp {group} {q}  (or chmod 600 if only the owner needs it)"),
            });
        }
    }
    out
}

/// Scan below `prefix` (sysroot, "" for the real system). `roots`: web roots and application roots (logical paths).
pub fn scan(prefix: &str, roots: &[String]) -> (Vec<Hit>, Vec<(&'static str, usize)>) {
    scan_with(prefix, roots, &[])
}

/// like `scan`, plus password files that cron jobs and units name (`--password-file`, `RESTIC_PASSWORD_FILE`)
pub fn scan_with(prefix: &str, roots: &[String], extra: &[String]) -> (Vec<Hit>, Vec<(&'static str, usize)>) {
    let mi = std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
    scan_mounts(prefix, roots, extra, &mi)
}

fn unescape_mount(s: &str) -> String {
    // mountinfo writes space, tab, newline and backslash as octal (for example 040 for a space)
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && i + 3 < b.len() {
            if let Ok(v) = u8::from_str_radix(std::str::from_utf8(&b[i + 1..i + 4]).unwrap_or("x"), 8) {
                out.push(v);
                i += 4;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Mount points (absolute) of network, FUSE (except `fuse.lxcfs`) and automount file systems from `/proc/self/mountinfo`
pub fn netfs_mounts(mountinfo: &str) -> Vec<String> {
    const NET: &[&str] = &["nfs", "nfs4", "cifs", "smb3", "smbfs", "ceph", "glusterfs", "9p", "afs", "autofs", "lustre", "gpfs", "ocfs2"];
    mountinfo
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(' ').collect();
            let sep = f.iter().position(|x| *x == "-")?;
            let fstype = *f.get(sep + 1)?;
            let net = NET.contains(&fstype) || (fstype.starts_with("fuse.") && fstype != "fuse.lxcfs");
            let mp = unescape_mount(f.get(4)?);
            (net && mp != "/").then_some(mp)
        })
        .collect()
}

/// `scan_with` with the mount table given (tests)
pub fn scan_mounts(prefix: &str, roots: &[String], extra: &[String], mountinfo: &str) -> (Vec<Hit>, Vec<(&'static str, usize)>) {
    let prefix = prefix.trim_end_matches('/');
    let mut s = Scan { prefix, t0: Instant::now(), cands: Vec::new(), seen: HashSet::new(), net: netfs_mounts(mountinfo), skipped_net: 0 };
    for r in roots {
        if s.over_budget() {
            break;
        }
        s.app_root(r);
    }
    let mut homes = vec!["/root".to_string()];
    // a network or automount `/home` is not even listed (listing could trigger the mount or hang)
    if s.under_net("/home") {
        s.skipped_net += 1;
    } else {
        for (n, d) in s.names("/home", 2000) {
            if d && !n.starts_with('.') {
                homes.push(format!("/home/{n}"));
            }
        }
    }
    for h in &homes {
        if s.over_budget() {
            break;
        }
        s.home(h);
    }
    s.system();
    for f in extra.iter().take(50) {
        s.add(f.clone(), Kind::Config);
    }
    let env = Env {
        accounts: login_accounts(&std::fs::read_to_string(format!("{prefix}/etc/passwd")).unwrap_or_default()),
        pool_users: fpm_pool_users(prefix),
    };
    // effective access: every parent folder must be traversable (o+x); cached per folder
    let mut dir_ok: HashMap<String, bool> = HashMap::new();
    let mut traversable = |logical: &str| -> bool {
        let mut dir = logical;
        let mut chain = Vec::new();
        while let Some((parent, _)) = dir.rsplit_once('/') {
            chain.push(if parent.is_empty() { "/" } else { parent });
            dir = parent;
            if parent.is_empty() {
                break;
            }
        }
        chain.into_iter().all(|d| {
            *dir_ok.entry(d.to_string()).or_insert_with(|| std::fs::metadata(format!("{prefix}{d}")).is_ok_and(|m| m.is_dir() && m.mode() & 0o001 != 0))
        })
    };
    let mut raws = Vec::new();
    let mut checked = 0usize;
    for c in &s.cands {
        // symlink_metadata: no following, no open
        let Ok(m) = std::fs::symlink_metadata(format!("{prefix}{}", c.path)) else { continue };
        checked += 1;
        // plan B6/T1: a data folder is judged by its own mode (no entering, no listing); everything else must be a plain file
        let dir_cand = c.kind == Kind::DataDir;
        if if dir_cand { !m.file_type().is_dir() } else { !m.file_type().is_file() } {
            continue;
        }
        let mode = m.mode();
        let (read, write) = if dir_cand { (mode & 0o007 != 0, false) } else { (mode & 0o004 != 0, mode & 0o002 != 0) };
        if !(read || write) || !traversable(&c.path) {
            continue;
        }
        raws.push(Raw { path: c.path.clone(), kind: c.kind, mode, uid: m.uid(), gid: m.gid(), read, write });
    }
    let skipped = s.skipped_net;
    let mut hits: Vec<Hit> = raws.iter().flat_map(|r| hits_for(r, &env)).collect();
    let total = hits.len();
    hits.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.path.cmp(&b.path)));
    // beyond the limit: one summary per (check, folder)
    if hits.len() > MAX_SINGLE {
        let rest = hits.split_off(MAX_SINGLE);
        let mut groups: BTreeMap<(&'static str, String), (Severity, usize, Vec<String>)> = BTreeMap::new();
        for h in rest {
            let dir = h.path.as_deref().and_then(|p| p.rsplit_once('/')).map(|(d, _)| d.to_string()).unwrap_or_default();
            let g = groups.entry((h.check, dir)).or_insert((h.severity, 0, Vec::new()));
            g.0 = g.0.max(h.severity);
            g.1 += 1;
            if g.2.len() < 3 {
                g.2.push(h.path.unwrap_or_default());
            }
        }
        for ((check, dir), (sev, n, sample)) in groups.into_iter().take(20) {
            hits.push(Hit {
                check,
                severity: sev,
                title: format!("{n} more files with the same problem in one folder"),
                path: Some(dir),
                detail: format!("{n} further files in this folder are affected, e.g. {}\nFix: chmod 600 on the files (database dumps, keys) or chmod 640 with the right group (configuration files).", sample.join(", ")),
            });
        }
    }
    (hits, vec![("secret_files_checked", checked), ("secret_findings", total), ("secret_files_skipped_netfs", skipped)])
}

static HANGS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// Runs a metadata scan in a helper thread and gives up after `secs` seconds (the result is dropped; the thread may stay
/// stuck in the kernel until the process ends). After three hangs in one process no further scan is started (daemon).
pub(crate) fn run_timed<T: Send + 'static>(secs: u64, f: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    use std::sync::atomic::Ordering;
    if HANGS.load(Ordering::Relaxed) >= 3 {
        return None;
    }
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .name("tyrosd-check-fs".into())
        .spawn(move || {
            let _ = tx.send(f());
        })
        .ok()?;
    match rx.recv_timeout(Duration::from_secs(secs)) {
        Ok(v) => Some(v),
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            HANGS.fetch_add(1, Ordering::Relaxed);
            None
        }
        Err(_) => None,
    }
}

pub fn check(ctx: &mut Ctx, apps: &[crate::app::App], extra: &[String]) {
    let pre = ctx.cfg.sysroot.trim_end_matches('/').to_string();
    let strip = |p: &str| p.strip_prefix(&pre).unwrap_or(p).to_string();
    let mut roots: Vec<String> = ctx.cfg.webroots.iter().map(|w| strip(w)).chain(apps.iter().map(|a| strip(&a.root))).collect();
    roots.sort();
    roots.dedup();
    roots.truncate(500);
    let (p2, extra) = (pre.clone(), extra.to_vec());
    // time limit: a hanging stat (NFS home, broken FUSE) must not stop the whole check
    let Some((hits, stats)) = run_timed(8, move || scan_with(&p2, &roots, &extra)) else {
        ctx.stat("secret_files_timeout", 1);
        return;
    };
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
    use std::os::unix::fs::PermissionsExt;

    struct T {
        d: tempfile::TempDir,
    }
    impl T {
        fn new() -> T {
            let d = tempfile::tempdir().unwrap();
            let t = T { d };
            t.dir("/", 0o755);
            t
        }
        fn p(&self, rel: &str) -> std::path::PathBuf {
            self.d.path().join(rel.trim_start_matches('/'))
        }
        fn dir(&self, rel: &str, mode: u32) {
            std::fs::create_dir_all(self.p(rel)).unwrap();
            std::fs::set_permissions(self.p(rel), std::fs::Permissions::from_mode(mode)).unwrap();
        }
        fn file(&self, rel: &str, mode: u32, body: &str) {
            let p = self.p(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, body).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        }
        fn scan(&self, roots: &[&str]) -> Vec<Hit> {
            // intermediate folders created by `file` get default modes (0755 with umask 022); make them traversable
            scan(&self.d.path().to_string_lossy(), &roots.iter().map(|s| s.to_string()).collect::<Vec<_>>()).0
        }
        fn checks(&self, roots: &[&str]) -> Vec<(&'static str, String, Severity)> {
            self.scan(roots).into_iter().map(|h| (h.check, h.path.unwrap_or_default(), h.severity)).collect()
        }
    }

    const PASSWD_NO_OTHERS: &str = "root:x:0:0::/root:/bin/bash\nwww-data:x:33:33::/var/www:/usr/sbin/nologin\n";
    const PASSWD_DEPLOY: &str = "root:x:0:0::/root:/bin/bash\ndeploy:x:1001:1001::/home/deploy:/bin/bash\n";

    #[test]
    fn wp_config_severity_depends_on_other_accounts() {
        let t = T::new();
        t.file("/etc/passwd", 0o644, PASSWD_NO_OTHERS);
        t.file("/var/www/site/wp-config.php", 0o644, "<?php define('DB_PASSWORD','geheim-canary');");
        let h = t.scan(&["/var/www/site"]);
        assert_eq!(h.len(), 1);
        assert_eq!((h[0].check, h[0].severity), ("secret_file_readable", Severity::Low));
        t.file("/etc/passwd", 0o644, PASSWD_DEPLOY);
        let h = t.scan(&["/var/www/site"]);
        assert_eq!(h[0].severity, Severity::Medium);
        assert!(h[0].detail.contains("deploy"));
        // content never appears
        assert!(!format!("{:?}", h).contains("geheim-canary"));
        t.file("/var/www/site/wp-config.php", 0o640, "x");
        assert!(t.scan(&["/var/www/site"]).is_empty());
    }

    #[test]
    fn several_php_pool_users_make_it_medium() {
        let t = T::new();
        t.file("/etc/passwd", 0o644, PASSWD_NO_OTHERS);
        t.file("/etc/php/8.3/fpm/pool.d/a.conf", 0o644, "[a]\nuser = alice\n");
        t.file("/etc/php/8.3/fpm/pool.d/b.conf", 0o644, "[b]\nuser = bob\n");
        t.file("/srv/app/.env", 0o644, "APP_KEY=base64:canary");
        let h = t.scan(&["/srv/app"]);
        assert_eq!(h[0].severity, Severity::Medium);
        assert!(h[0].detail.contains("alice") && h[0].detail.contains("bob"));
    }

    #[test]
    fn parent_folder_without_x_makes_it_safe() {
        let t = T::new();
        t.file("/etc/passwd", 0o644, PASSWD_DEPLOY);
        t.file("/root/.my.cnf", 0o644, "[client]\npassword=canary");
        t.dir("/root", 0o700);
        assert!(t.checks(&[]).is_empty(), "/root 0700 protects the file");
        t.file("/home/deploy/.my.cnf", 0o644, "[client]\npassword=canary");
        let c = t.checks(&[]);
        assert_eq!(c.len(), 1, "{c:?}");
        assert!(c[0].1.ends_with("/home/deploy/.my.cnf"));
        assert_eq!(c[0].0, "secret_file_readable");
        // a home folder that is not traversable hides it again
        t.dir("/home/deploy", 0o750);
        assert!(t.checks(&[]).is_empty());
    }

    #[test]
    fn private_key_dump_and_writable() {
        let t = T::new();
        t.file("/etc/passwd", 0o644, PASSWD_DEPLOY);
        t.file("/home/deploy/.ssh/id_ed25519", 0o644, "KEY-canary");
        t.file("/home/deploy/.ssh/id_ed25519.pub", 0o644, "pub");
        t.file("/home/deploy/backup.sql.gz", 0o644, "x");
        t.file("/home/deploy/old/dump.sql", 0o644, "x");
        t.file("/srv/app/.env", 0o666, "SECRET=canary");
        t.file("/etc/ssh/ssh_host_rsa_key", 0o600, "k");
        t.file("/etc/ssh/ssh_host_rsa_key.pub", 0o644, "p");
        let mut c = t.checks(&["/srv/app"]);
        c.sort();
        let names: Vec<(&str, Severity)> = c.iter().map(|(a, _, s)| (*a, *s)).collect();
        assert!(names.contains(&("private_key_readable", Severity::High)), "{c:?}");
        assert_eq!(c.iter().filter(|(a, _, _)| *a == "db_dump_readable").count(), 2, "{c:?}");
        assert!(names.contains(&("secret_file_writable", Severity::High)));
        assert!(c.iter().any(|(a, p, _)| *a == "secret_file_readable" && p.ends_with("/srv/app/.env")), ".env 0666 is also readable");
        assert!(!c.iter().any(|(_, p, _)| p.ends_with(".pub") || p.contains("ssh_host")), "{c:?}");
        let key = t.scan(&["/srv/app"]).into_iter().find(|h| h.check == "private_key_readable").unwrap();
        assert!(!format!("{key:?}").contains("KEY-canary"));
        assert!(key.detail.contains("chmod 600"));
    }

    #[test]
    fn symlinks_are_not_followed_and_templates_are_ignored() {
        let t = T::new();
        t.file("/etc/passwd", 0o644, PASSWD_DEPLOY);
        t.file("/srv/app/.env.example", 0o644, "x");
        t.file("/srv/app/.env.production", 0o644, "x");
        t.file("/srv/shared/real.env", 0o644, "x");
        std::os::unix::fs::symlink(t.p("/srv/shared/real.env"), t.p("/srv/app/.env")).unwrap();
        let c = t.checks(&["/srv/app"]);
        assert_eq!(c.len(), 1, "{c:?}");
        assert!(c[0].1.ends_with(".env.production"));
    }

    #[test]
    fn many_files_are_summarised_per_folder() {
        let t = T::new();
        t.file("/etc/passwd", 0o644, PASSWD_NO_OTHERS);
        for i in 0..80 {
            t.file(&format!("/var/backups/db{i}.sql"), 0o644, "x");
        }
        let h = t.scan(&[]);
        assert!(h.len() <= MAX_SINGLE + 20);
        assert!(h.iter().any(|x| x.title.contains("more files")), "{}", h.len());
        assert_eq!(h.iter().filter(|x| x.path.as_deref().is_some_and(|p| p.ends_with(".sql"))).count(), MAX_SINGLE);
    }

    #[test]
    fn vpn_and_backup_keys_plan_a5() {
        let t = T::new();
        t.file("/etc/passwd", 0o644, PASSWD_DEPLOY);
        t.file("/etc/wireguard/wg0.conf", 0o644, "[Interface]\nPrivateKey = canary-wg");
        t.file("/etc/openvpn/client/a.conf", 0o644, "client\nauth-user-pass cred.txt\n");
        t.file("/etc/openvpn/client/cred.txt", 0o644, "u\ncanary-pw\n");
        t.file("/etc/openvpn/server/s.key", 0o644, "canary-key");
        t.file("/etc/borgmatic/config.yaml", 0o644, "encryption_passphrase: canary");
        t.file("/home/deploy/.acme.sh/example.com/example.com.key", 0o644, "k");
        t.file("/root/backup.pw", 0o644, "canary-pf");
        let (h, _) = scan_with(&t.d.path().to_string_lossy(), &[], &["/root/backup.pw".to_string()]);
        let paths: Vec<(&str, &str)> = h.iter().map(|x| (x.check, x.path.as_deref().unwrap_or(""))).collect();
        for (c, f) in [
            ("private_key_readable", "/etc/wireguard/wg0.conf"),
            ("secret_file_readable", "/etc/openvpn/client/cred.txt"),
            ("private_key_readable", "/etc/openvpn/server/s.key"),
            ("secret_file_readable", "/etc/borgmatic/config.yaml"),
            ("private_key_readable", "/home/deploy/.acme.sh/example.com/example.com.key"),
            ("secret_file_readable", "/root/backup.pw"),
        ] {
            assert!(paths.contains(&(c, f)), "{c} {f}: {paths:?}");
        }
        assert!(!format!("{h:?}").contains("canary"));
        // defaults: 0600 files, 0644 below /root 0700, 0644 below an /etc/wireguard folder with 0700
        let t = T::new();
        t.file("/etc/passwd", 0o644, PASSWD_DEPLOY);
        t.file("/etc/wireguard/wg0.conf", 0o600, "x");
        t.file("/etc/borgmatic/config.yaml", 0o600, "x");
        t.file("/root/.acme.sh/a.org/a.org.key", 0o644, "x");
        t.file("/etc/wireguard/wg1.conf", 0o644, "x");
        t.dir("/root", 0o700);
        t.dir("/etc/wireguard", 0o700);
        let c = scan(&t.d.path().to_string_lossy(), &[]).0;
        assert!(c.is_empty(), "{c:?}");
    }

    #[test]
    fn masks_secret_values_in_command_lines() {
        let m = mask_secret_line;
        assert_eq!(m("0 3 * * * root RESTIC_PASSWORD=kanarie-lab-7f3 restic backup"), "0 3 * * * root RESTIC_PASSWORD=*** restic backup");
        assert_eq!(m("Environment=\"BORG_PASSPHRASE=kanarie 1\" X=1"), "Environment=\"BORG_PASSPHRASE=***\" X=1");
        assert_eq!(m("Environment=PGPASSWORD=kan1"), "Environment=PGPASSWORD=***");
        assert_eq!(m("export AWS_SECRET_ACCESS_KEY='kan2'; run"), "export AWS_SECRET_ACCESS_KEY='***'; run");
        assert_eq!(m("mysqldump -u root -pKAN3 db > /x.sql"), "mysqldump -u root -p*** db > /x.sql");
        assert_eq!(m("/usr/bin/mysqldump --password=KAN4 db"), "/usr/bin/mysqldump --password=*** db");
        assert_eq!(m("sshpass -p KAN5 ssh host"), "sshpass -p *** ssh host");
        assert_eq!(m("curl -u admin:KAN6 https://x"), "curl -u admin:*** https://x");
        assert_eq!(m("redis-server --requirepass KAN7"), "redis-server --requirepass ***");
        assert_eq!(m("restic -r rest:https://u:KAN8@host/repo backup"), "restic -r rest:https://u:***@host/repo backup");
        assert_eq!(m("0 3 * * * root /usr/local/bin/backup.sh"), "0 3 * * * root /usr/local/bin/backup.sh");
    }

    #[test]
    fn does_not_mask_references_ports_and_files() {
        for l in [
            "mysqldump -p\"$PW\" db",
            "mysqldump -p db",
            "mysqldump --defaults-extra-file=/root/.my.cnf db",
            "ssh -p 2222 host",
            "rsync -p a b",
            "sshpass -f /root/pw ssh h",
            "curl -u admin https://x",
            "RESTIC_PASSWORD_FILE=/root/restic.pw restic b",
            "BORG_PASSCOMMAND='pass show borg' borg",
            "RESTIC_PASSWORD=$(cat /root/pw) restic",
            "MYSQL_PWD=${PW} mysql",
            "API_TOKEN=changeme",
            "TOKEN_TTL=3600",
            "MAILTO=root",
        ] {
            assert_eq!(mask_secret_line(l), l, "{l}");
            assert!(find_secrets(l).is_empty(), "{l}");
        }
    }

    #[test]
    fn finds_names_not_values() {
        let s = find_secrets("RESTIC_PASSWORD=kanarie mysqldump -pXYZ db");
        let names: Vec<&str> = s.iter().map(|x| x.name.as_str()).collect();
        assert_eq!(names, vec!["RESTIC_PASSWORD", "mysql_password_arg"]);
        assert!(!format!("{:?}", s.iter().map(|x| &x.name).collect::<Vec<_>>()).contains("kanarie"));
        assert_eq!(mask_text("a\nPASSPHRASE=geheim\n"), "a\nPASSPHRASE=***\n");
    }

    #[test]
    fn quote_and_accounts() {
        assert_eq!(quote("/a/b-c.d"), "/a/b-c.d");
        assert_eq!(quote("/a b/c'd"), "'/a b/c'\\''d'");
        let a = login_accounts("a:x:1000:1000::/h:/bin/bash\nb:x:1001:1::/h:/usr/sbin/nologin\nc:x:999:1::/h:/bin/bash\nnobody:x:65534:1::/h:/bin/sh\n");
        assert_eq!(a, vec![("a".to_string(), 1000)]);
        assert_eq!(pool_users("[x]\n; user = no\nuser = www-data ; main\nlisten = /run/x\n"), vec!["www-data".to_string()]);
    }

    // ---- plan A3 part B ----------------------------------------------------------------------------------------------

    fn find<'a>(h: &'a [Hit], path: &str) -> Option<&'a Hit> {
        h.iter().find(|x| x.path.as_deref() == Some(path))
    }

    #[test]
    fn personal_and_system_candidates_plan_a3() {
        let t = T::new();
        t.file("/etc/passwd", 0o644, PASSWD_DEPLOY);
        t.file("/home/deploy/.google_authenticator", 0o644, "canary-totp");
        t.file("/home/deploy/.npmrc", 0o644, "//registry/:_authToken=canary-npm");
        t.file("/home/deploy/.pypirc", 0o600, "x");
        t.file("/home/deploy/.config/hcloud/cli.toml", 0o644, "x");
        t.file("/home/deploy/.azure/accessTokens.json", 0o644, "x");
        t.file("/home/deploy/.config/gcloud/legacy_credentials/a@b.c/adc.json", 0o644, "x");
        t.file("/etc/krb5.keytab", 0o644, "x");
        t.file("/etc/ipsec.secrets", 0o644, "x");
        t.file("/etc/ipsec.d/private/k.pem", 0o644, "x");
        t.file("/etc/sssd/sssd.conf", 0o644, "x");
        t.file("/etc/duo/pam_duo.conf", 0o644, "skey=canary");
        t.file("/var/kerberos/krb5kdc/.k5.EXAMPLE.COM", 0o644, "x");
        let h = scan(&t.d.path().to_string_lossy(), &[]).0;
        let ga = find(&h, "/home/deploy/.google_authenticator").unwrap();
        assert_eq!((ga.check, ga.severity), ("secret_file_readable", Severity::Medium));
        assert!(ga.detail.contains("chmod 600") && !ga.detail.contains("chgrp"));
        let npm = find(&h, "/home/deploy/.npmrc").unwrap();
        assert_eq!((npm.check, npm.severity), ("secret_file_readable", Severity::Low));
        assert!(npm.detail.contains("not read"));
        assert!(find(&h, "/home/deploy/.pypirc").is_none());
        for f in ["/home/deploy/.config/hcloud/cli.toml", "/home/deploy/.azure/accessTokens.json", "/home/deploy/.config/gcloud/legacy_credentials/a@b.c/adc.json"] {
            assert_eq!(find(&h, f).unwrap().severity, Severity::Medium, "{f}");
        }
        for f in ["/etc/krb5.keytab", "/etc/ipsec.secrets", "/etc/ipsec.d/private/k.pem", "/var/kerberos/krb5kdc/.k5.EXAMPLE.COM"] {
            let x = find(&h, f).unwrap_or_else(|| panic!("{f}"));
            assert_eq!((x.check, x.severity), ("private_key_readable", Severity::High), "{f}");
        }
        for f in ["/etc/sssd/sssd.conf", "/etc/duo/pam_duo.conf"] {
            assert_eq!(find(&h, f).unwrap().check, "secret_file_readable", "{f}");
        }
        assert!(!format!("{h:?}").contains("canary"));
    }

    #[test]
    fn personal_without_other_accounts_is_low_and_default_modes_give_nothing() {
        let t = T::new();
        t.file("/etc/passwd", 0o644, PASSWD_NO_OTHERS);
        t.file("/root/.google_authenticator", 0o644, "x");
        t.dir("/root", 0o755);
        let h = scan(&t.d.path().to_string_lossy(), &[]).0;
        assert_eq!(find(&h, "/root/.google_authenticator").unwrap().severity, Severity::Low);
        let t = T::new();
        t.file("/etc/passwd", 0o644, PASSWD_DEPLOY);
        for f in ["/home/deploy/.google_authenticator", "/home/deploy/.npmrc", "/etc/krb5.keytab", "/etc/sssd/sssd.conf", "/etc/ipsec.secrets"] {
            t.file(f, 0o600, "x");
        }
        assert!(scan(&t.d.path().to_string_lossy(), &[]).0.is_empty());
        // missing files and folders: nothing, no error
        let t = T::new();
        assert!(scan(&t.d.path().to_string_lossy(), &[]).0.is_empty());
    }

    #[test]
    fn network_and_automount_homes_are_skipped() {
        let t = T::new();
        t.file("/etc/passwd", 0o644, PASSWD_DEPLOY);
        t.file("/home/deploy/.google_authenticator", 0o644, "x");
        t.file("/home/other/.google_authenticator", 0o644, "x");
        t.file("/home/other/dump.sql", 0o644, "x");
        let pre = t.d.path().to_string_lossy().to_string();
        let mi = |mp: &str, ty: &str| format!("36 25 0:30 / {}{mp} rw,relatime shared:1 - {ty} srv:/x rw
", pre);
        // NFS home of one user
        let (h, st) = scan_mounts(&pre, &[], &[], &mi("/home/deploy", "nfs4"));
        assert!(find(&h, "/home/deploy/.google_authenticator").is_none());
        assert!(find(&h, "/home/other/.google_authenticator").is_some());
        assert_eq!(st.iter().find(|s| s.0 == "secret_files_skipped_netfs").unwrap().1, 1);
        // automount /home: not even listed
        let (h, st) = scan_mounts(&pre, &[], &[], &mi("/home", "autofs"));
        assert!(h.is_empty(), "{h:?}");
        assert_eq!(st.iter().find(|s| s.0 == "secret_files_skipped_netfs").unwrap().1, 1);
        // FUSE below a home: the dump scan does not descend into it, the rest of the home is still checked
        let (h, _) = scan_mounts(&pre, &[], &[], &mi("/home/other/dump.sql", "fuse.sshfs"));
        assert!(find(&h, "/home/other/.google_authenticator").is_some());
        let (h, _) = scan_mounts(&pre, &[], &[], &mi("/home/other", "cifs"));
        assert!(find(&h, "/home/other/dump.sql").is_none() && find(&h, "/home/other/.google_authenticator").is_none());
        // local file systems and lxcfs do not matter
        let (h, _) = scan_mounts(&pre, &[], &[], &(mi("/home/other", "ext4") + &mi("/home/deploy", "fuse.lxcfs")));
        assert!(find(&h, "/home/other/.google_authenticator").is_some() && find(&h, "/home/deploy/.google_authenticator").is_some());
    }

    #[test]
    fn netfs_mount_table_parsing() {
        let lines = [
            "25 1 8:1 / / rw - ext4 /dev/sda1 rw",
            "40 25 0:35 / /mnt/my\\040share rw - cifs //s/x rw",
            "41 25 0:36 / /home rw - autofs systemd-1 rw",
            "42 25 0:37 / /srv/a rw - fuse.sshfs u@h:/ rw",
            "43 25 0:38 / /proc/lx rw - fuse.lxcfs lxcfs rw",
            "garbage line",
        ];
        let mi = lines.join("\n");
        let mi = mi.as_str();
        assert_eq!(netfs_mounts(mi), vec!["/mnt/my share".to_string(), "/home".to_string(), "/srv/a".to_string()]);
        assert!(netfs_mounts("").is_empty());
    }

    #[test]
    fn run_timed_gives_up_and_survives_panics() {
        assert_eq!(run_timed(2, || 7), Some(7));
        assert_eq!(run_timed(2, || -> u8 { panic!("boom") }), None);
        let t0 = Instant::now();
        assert_eq!(run_timed(1, || std::thread::sleep(Duration::from_secs(3))), None);
        assert!(t0.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn fifo_candidate_is_not_opened() {
        let t = T::new();
        t.file("/etc/passwd", 0o644, PASSWD_DEPLOY);
        t.dir("/home/deploy", 0o755);
        let c = std::ffi::CString::new(t.p("/home/deploy/.google_authenticator").to_string_lossy().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o666) }, 0);
        assert!(scan(&t.d.path().to_string_lossy(), &[]).0.is_empty());
    }
}

/// Plan B6/T1: Kubernetes/K3s credential files and data folders (modes only)
#[cfg(test)]
mod cluster_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn put(d: &std::path::Path, rel: &str, mode: u32, body: &str) {
        let p = d.join(rel.trim_start_matches('/'));
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, body).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
    }
    fn dir(d: &std::path::Path, rel: &str, mode: u32) {
        let p = d.join(rel.trim_start_matches('/'));
        std::fs::create_dir_all(&p).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
    }
    fn run(d: &std::path::Path) -> Vec<(&'static str, String, Severity)> {
        scan(&d.to_string_lossy(), &[]).0.into_iter().map(|h| (h.check, h.path.unwrap_or_default(), h.severity)).collect()
    }

    #[test]
    fn k3s_defaults_are_silent() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path();
        dir(d, "/", 0o755);
        put(d, "/etc/passwd", 0o644, "root:x:0:0::/root:/bin/bash\n");
        // K3s default: kubeconfig 0600, token 0600, key files 0600, server folder 0700
        put(d, "/etc/rancher/k3s/k3s.yaml", 0o600, "apiVersion: v1\n");
        put(d, "/etc/rancher/k3s/config.yaml", 0o600, "token: abc\n");
        put(d, "/var/lib/rancher/k3s/server/token", 0o600, "K10abc::server:def\n");
        put(d, "/var/lib/rancher/k3s/server/node-token", 0o600, "K10abc\n");
        put(d, "/var/lib/rancher/k3s/server/tls/server-ca.key", 0o600, "k");
        put(d, "/var/lib/rancher/k3s/server/cred/admin.kubeconfig", 0o600, "k");
        dir(d, "/var/lib/rancher/k3s/server/db", 0o700);
        // kubeadm default
        put(d, "/etc/kubernetes/admin.conf", 0o600, "x");
        put(d, "/etc/kubernetes/pki/ca.key", 0o600, "x");
        put(d, "/etc/kubernetes/pki/ca.crt", 0o644, "x");
        put(d, "/etc/kubernetes/pki/etcd/ca.key", 0o600, "x");
        dir(d, "/var/lib/etcd", 0o700);
        assert!(run(d).is_empty(), "{:?}", run(d));
    }

    #[test]
    fn readable_cluster_files_are_found() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path();
        dir(d, "/", 0o755);
        put(d, "/etc/passwd", 0o644, "root:x:0:0::/root:/bin/bash\n");
        put(d, "/etc/rancher/k3s/k3s.yaml", 0o644, "client-key-data: CANARY-SECRET\n");
        put(d, "/var/lib/rancher/k3s/server/token", 0o644, "K10CANARY\n");
        put(d, "/etc/kubernetes/pki/ca.key", 0o644, "x");
        put(d, "/etc/rancher/k3s/config.yaml", 0o644, "token: CANARY-TOKEN\n");
        let r = run(d);
        let get = |p: &str| r.iter().find(|(_, path, _)| path == p).cloned();
        assert_eq!(get("/etc/rancher/k3s/k3s.yaml"), Some(("secret_file_readable", "/etc/rancher/k3s/k3s.yaml".into(), Severity::Medium)));
        assert_eq!(get("/var/lib/rancher/k3s/server/token").map(|x| x.2), Some(Severity::Medium));
        assert_eq!(get("/etc/kubernetes/pki/ca.key"), Some(("private_key_readable", "/etc/kubernetes/pki/ca.key".into(), Severity::High)));
        assert_eq!(get("/etc/rancher/k3s/config.yaml").map(|x| x.2), Some(Severity::Medium));
        // content never appears in a finding
        let all = format!("{:?}", scan(&d.to_string_lossy(), &[]).0);
        assert!(!all.contains("CANARY"), "{all}");
    }

    #[test]
    fn data_folder_by_mode_not_by_listing() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path();
        dir(d, "/", 0o755);
        put(d, "/etc/passwd", 0o644, "root:x:0:0::/root:/bin/bash\n");
        dir(d, "/var/lib/etcd", 0o755);
        let r = run(d);
        assert_eq!(r.len(), 1);
        assert_eq!((r[0].0, r[0].1.as_str(), r[0].2), ("secret_file_readable", "/var/lib/etcd", Severity::Medium));
        dir(d, "/var/lib/etcd", 0o750);
        assert!(run(d).is_empty(), "group access only");
        dir(d, "/var/lib/etcd", 0o701);
        assert_eq!(run(d).len(), 1, "o+x alone is already a bit for others");
        // a symlink in place of the folder is not followed
        std::fs::remove_dir(d.join("var/lib/etcd")).unwrap();
        dir(d, "/srv/etcd", 0o777);
        std::os::unix::fs::symlink(d.join("srv/etcd"), d.join("var/lib/etcd")).unwrap();
        assert!(run(d).is_empty());
        // a file where a folder is expected
        std::fs::remove_file(d.join("var/lib/etcd")).unwrap();
        put(d, "/var/lib/etcd", 0o777, "x");
        assert!(run(d).is_empty());
        // a parent folder without o+x protects the data folder
        std::fs::remove_file(d.join("var/lib/etcd")).unwrap();
        dir(d, "/var/lib/rancher/k3s/server/db", 0o755);
        dir(d, "/var/lib/rancher/k3s/server", 0o700);
        assert!(run(d).is_empty());
    }

    #[test]
    fn symlinked_and_odd_candidates_are_skipped() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path();
        dir(d, "/", 0o755);
        put(d, "/etc/passwd", 0o644, "root:x:0:0::/root:/bin/bash\n");
        put(d, "/tmp/real", 0o666, "x");
        std::fs::create_dir_all(d.join("etc/rancher/k3s")).unwrap();
        std::os::unix::fs::symlink(d.join("tmp/real"), d.join("etc/rancher/k3s/k3s.yaml")).unwrap();
        assert!(run(d).is_empty());
        let c = std::ffi::CString::new(d.join("etc/kubernetes").to_string_lossy().as_bytes()).unwrap();
        let _ = c;
        std::fs::create_dir_all(d.join("etc/kubernetes")).unwrap();
        let f = std::ffi::CString::new(d.join("etc/kubernetes/admin.conf").to_string_lossy().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(f.as_ptr(), 0o666) }, 0);
        assert!(run(d).is_empty(), "FIFO is never opened");
    }
}
