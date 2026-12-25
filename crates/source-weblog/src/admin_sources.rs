//! Signed-in session from a new source (0.9.21, learning from a customer case of 21.12.2026). Rule name `admin_login_new_source`.
//!
//! Real case: two admin logins of a Shopware shop (`POST /api/oauth/token` -> 200) came from two VPN exit nodes of a hosting network
//! that had never been seen before, with a different browser than the regular admin. No rule looked at the SOURCE of an admin login.
//!
//! What this module does: it recognises a SUCCESSFUL admin authentication from the access log by the endpoint class of the request
//! (see `endpoint_class`: only requests that an unauthenticated visitor cannot get answered with 200, or the token request of the
//! API), keeps a small local state of the sources seen per website, and reports an address ONCE when it was never seen before on
//! this website (30 days). The first 7 days after the first start only learn and never report.
//!
//! Naming: a 200 on an admin page proves a signed-in SESSION, not an administrator (WordPress: any role; Nextcloud/phpMyAdmin: any user;
//! a catch-all page answers every path with 200). So the alert says "signed-in session", and only STRONG requests (admin-only pages,
//! token request) count as evidence for the centre (`evidence`): a source counts as a known administrator only after several strong
//! requests over at least 7 days, never when it hit two different applications or the website answers everything with the same size.
//!
//! Privacy: only address, website name, endpoint class and time are kept - no user names, passwords, tokens, URLs or query strings.
//! State: `<data_dir>/admin-sources.tsv` (mode 0600), at most `MAX_SITES` x `MAX_IPS` lines, replaced atomically; a state that cannot
//! be written or read, or that does not belong to the agent (link, foreign owner, group/other bits, writable folder), means "learning
//! again" (never a report, never evidence).
//! Load: the classification returns at once for everything but status 200/302/303 (a few comparisons per line); only the lines that
//! really are admin requests touch the state.
//! Off switch: `TYROSD_ADMIN_SOURCES=0` (environment): no classification, no state, no report.

use crate::Req;
use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

/// per website at most this many sources are kept (oldest one is dropped)
pub const MAX_IPS: usize = 256;
/// at most this many websites
pub const MAX_SITES: usize = 64;
/// a source counts as known for this long after its last admin request
pub const TTL_S: i64 = 30 * 86_400;
/// after the first start the module only learns
pub const LEARN_S: i64 = 7 * 86_400;
/// at most this many reports per hour (a flood of successful admin logins from new addresses is rare and then reported in summary elsewhere)
pub const MAX_REPORTS_PER_HOUR: u32 = 20;
const SAVE_EVERY_S: i64 = 60;
const MAX_FILE: u64 = 2_000_000;

/// Off switch: `TYROSD_ADMIN_SOURCES=0`
pub fn enabled() -> bool {
    static ENV: OnceLock<bool> = OnceLock::new();
    *ENV.get_or_init(|| std::env::var("TYROSD_ADMIN_SOURCES").map(|v| v.trim() != "0").unwrap_or(true))
}

static STATE_DIR: Mutex<Option<String>> = Mutex::new(None);

/// Data directory of the agent (from agent.toml); the state lives there. Without it the state only lives in memory.
pub fn set_state_dir(dir: &str) {
    *STATE_DIR.lock().unwrap_or_else(|e| e.into_inner()) = (!dir.trim().is_empty()).then(|| dir.trim().to_string());
}

pub(crate) fn state_file() -> Option<PathBuf> {
    STATE_DIR.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map(|d| Path::new(d).join("admin-sources.tsv"))
}

/// What a request is: (application, endpoint class)
pub type Class = (&'static str, &'static str);

/// WordPress pages that only an administrator gets answered with 200 (`activate_plugins`, `install_plugins`, `edit_users`,
/// `manage_options` ...). Other pages of /wp-admin/ (dashboard, profile ...) answer ANY signed-in role, also a subscriber of a shop
/// with open registration.
const WP_ADMIN_ONLY: &[&str] = &[
    "plugins.php", "plugin-install.php", "plugin-editor.php", "themes.php", "theme-install.php", "theme-editor.php", "users.php", "user-new.php",
    "update-core.php", "options-general.php", "options-writing.php", "options-reading.php", "options-discussion.php", "options-media.php",
    "options-permalink.php", "options-privacy.php", "options.php", "tools.php", "import.php", "export.php", "site-health.php",
];

/// 0.9.21 (review M4): does a request of this class prove an ADMIN session (and not just any signed-in session, or a catch-all page that
/// answers every path with 200)? Only these requests count as evidence that a source is a known administrator (`AdminSources::evidence`,
/// used by the centre to rate an extension upload); the weak classes are still observed and a new source is still reported.
pub fn strong(class: &str) -> bool {
    !matches!(class, "wp_session_page" | "nextcloud_app" | "phpmyadmin_page")
}

/// bit of the application in `Src::apps` (weak classes: 0)
fn app_bit(app: &str) -> u8 {
    match app {
        "Shopware" => 1,
        "WordPress" => 2,
        "Joomla" => 4,
        "TYPO3" => 8,
        "Magento" => 16,
        "PrestaShop" => 32,
        _ => 0,
    }
}

/// A SUCCESSFUL authentication or an answer only a signed-in session gets, recognised from method, status, path and query.
/// Everything not listed returns `None` (public pages, failed logins, scanner requests, login forms).
pub fn endpoint_class(r: &Req) -> Option<Class> {
    // every class below needs a 200 (answer to a signed-in session or to the token request); nothing else is looked at
    if r.status != 200 {
        return None;
    }
    let p = r.path.as_str();
    if p.len() < 5 || !p.starts_with('/') {
        return None;
    }
    let get = r.method == "GET";
    if r.method == "POST" {
        // Shopware 6 Admin API: token request of the administration login (or an integration)
        if p.ends_with("/api/oauth/token") {
            return Some(("Shopware", "api_oauth_token"));
        }
        return None;
    }
    if !get {
        return None;
    }
    // WordPress: a visitor without session is redirected (302) from every page of /wp-admin/; a 200 means a signed-in session
    // (any role). Public exceptions: ajax/post handlers, script/style loaders, installer pages. Only the admin-only pages are strong.
    if let Some(i) = p.find("/wp-admin/") {
        let rest = &p[i + "/wp-admin/".len()..];
        let page = rest.is_empty() || (rest.ends_with(".php") && !rest.contains('/') && !matches!(rest, "admin-ajax.php" | "admin-post.php" | "load-scripts.php" | "load-styles.php" | "install.php" | "upgrade.php" | "setup-config.php" | "maint/repair.php"));
        if !page {
            return None;
        }
        return Some(("WordPress", if WP_ADMIN_ONLY.contains(&rest) { "wp_admin_page" } else { "wp_session_page" }));
    }
    // Joomla: the login form itself is /administrator/index.php without a component; a component other than com_login = signed in
    if p.starts_with("/administrator/") {
        let q = r.query.as_str();
        return (q.contains("option=com_") && !q.contains("option=com_login")).then_some(("Joomla", "joomla_admin_page"));
    }
    // TYPO3 backend (v11/v12): main frame and modules only after the login
    if p == "/typo3/main" || p.starts_with("/typo3/module/") {
        return Some(("TYPO3", "typo3_backend"));
    }
    // Magento 2: the dashboard of the (individual) admin path answers a visitor with a redirect
    if p.contains("/admin/dashboard") {
        return Some(("Magento", "magento_dashboard"));
    }
    // PrestaShop: dashboard controller of the (random) admin folder
    if r.query.contains("controller=AdminDashboard") {
        return Some(("PrestaShop", "prestashop_dashboard"));
    }
    // Nextcloud: the apps answer a visitor with a redirect to /login (any user, not only an administrator: weak)
    if p.contains("/apps/dashboard/") || p.contains("/apps/files/") {
        return Some(("Nextcloud", "nextcloud_app"));
    }
    // phpMyAdmin: pages after the login carry the session token in the query (any database user: weak)
    if r.query.contains("token=") && p.len() < 200 {
        let l = p.to_ascii_lowercase();
        if l.contains("phpmyadmin") || l.contains("/pma/") {
            return Some(("phpMyAdmin", "phpmyadmin_page"));
        }
    }
    None
}

/// Key of a source: IPv4 as is, IPv6 as its /64 (privacy extensions change the lower bits). `None` = no usable client address
/// (invalid, private/loopback, or a CDN/proxy address: there the real client is unknown).
pub fn source_key(ip: &str) -> Option<String> {
    let a: std::net::IpAddr = ip.trim().parse().ok()?;
    if crate::clientip::is_private(a) || crate::clientip::is_cdn(a) {
        return None;
    }
    Some(match a.to_canonical() {
        std::net::IpAddr::V4(v) => v.to_string(),
        std::net::IpAddr::V6(v) => {
            let s = v.segments();
            format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
        }
    })
}

fn clean(s: &str, max: usize) -> String {
    s.chars().filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':' | '/')).take(max).collect()
}

/// A source seen for the first time
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewSource {
    pub site: String,
    pub key: String,
    /// days since the module started to learn
    pub learned_days: i64,
}

/// What is known of one source on one website
#[derive(Debug, Clone)]
struct Src {
    key: String,
    /// last / first request (seconds)
    last: i64,
    first: i64,
    /// STRONG requests (admin-only pages, token requests) since `first`
    count: u32,
    /// applications of the strong requests (bits, `app_bit`): two different CMS on one website from one address = a scanner, not an admin
    apps: u8,
    suspect: bool,
}

/// Known admin sources per website
pub struct AdminSources {
    sites: HashMap<String, Vec<Src>>,
    /// per website the last answer sizes of admin requests with their classes (memory only): the same size for three different classes =
    /// a catch-all page (SPA, soft-404, WAF page) that answers every path with 200
    sizes: HashMap<String, Vec<(u64, &'static str)>>,
    catchall: HashSet<String>,
    started: i64,
    path: Option<PathBuf>,
    dirty: bool,
    last_save: i64,
    reports: (i64, u32),
}

impl AdminSources {
    /// In memory only, learning starts at `now`
    pub fn new(now: i64) -> Self {
        AdminSources { sites: HashMap::new(), sizes: HashMap::new(), catchall: HashSet::new(), started: now, path: None, dirty: false, last_save: now, reports: (now, 0) }
    }

    /// Load the state of `path` (a missing, unreadable, foreign or badly protected file = start learning now); saved there later
    pub fn open(path: Option<PathBuf>, now: i64) -> Self {
        let mut s = AdminSources::new(now);
        if let Some(p) = path {
            // 0.9.21 (review M3): the file and its folder must belong to the agent's user and not be writable by others; otherwise it
            // is ignored (learn again) and not trusted again by a later start either - it is replaced on the first save
            if let Some(text) = read_trusted(&p) {
                s.parse(&text, now);
            }
            s.path = Some(p);
            s.dirty = true; // the first start writes the file (start of the learning phase)
        }
        s
    }

    fn parse(&mut self, text: &str, now: i64) {
        let mut lines = text.lines();
        let Some(head) = lines.next().and_then(|h| h.strip_prefix("v2\t")).and_then(|v| v.trim().parse::<i64>().ok()) else { return };
        // from the future (clock set back) or from before 2020: learn again
        if head > now + 86_400 || head < 1_577_836_800 {
            return;
        }
        self.started = head;
        for l in lines {
            let mut f = l.split('\t');
            let (Some(site), Some(key), Some(ts), Some(first), Some(count), Some(apps), Some(flag)) = (
                f.next(),
                f.next(),
                f.next().and_then(|t| t.parse::<i64>().ok()),
                f.next().and_then(|t| t.parse::<i64>().ok()),
                f.next().and_then(|t| t.parse::<u32>().ok()),
                f.next().and_then(|t| t.parse::<u8>().ok()),
                f.next(),
            ) else {
                continue;
            };
            if site.is_empty() || key.is_empty() || ts + TTL_S < now || first > ts || first < head || ts > now + 86_400 {
                continue;
            }
            if !self.sites.contains_key(site) && self.sites.len() >= MAX_SITES {
                continue;
            }
            let v = self.sites.entry(site.to_string()).or_default();
            if v.len() < MAX_IPS {
                v.push(Src { key: key.to_string(), last: ts, first, count, apps, suspect: flag == "s" });
            }
        }
    }

    /// A request of `ip` on `site` (class `class` of application `app`, answer size `size`). `Some` only for a source that is new (not
    /// seen for 30 days) AFTER the learning phase; the source is learned in every case.
    pub fn observe_req(&mut self, site: &str, ip: &str, now: i64, (app, class): Class, size: u64) -> Option<NewSource> {
        let key = source_key(ip)?;
        let site = clean(if site.is_empty() { "-" } else { site }, 120);
        if !self.sites.contains_key(&site) && self.sites.len() >= MAX_SITES {
            return None;
        }
        let strong = strong(class);
        // catch-all page: the same answer size for three different classes of requests on this website
        if size > 0 {
            let ring = self.sizes.entry(site.clone()).or_default();
            ring.push((size, class));
            if ring.len() > 16 {
                ring.remove(0);
            }
            let classes: HashSet<&str> = ring.iter().filter(|e| e.0 == size).map(|e| e.1).collect();
            if classes.len() >= 3 {
                self.catchall.insert(site.clone());
            }
        }
        let v = self.sites.entry(site.clone()).or_default();
        let mut is_new = true;
        if let Some(e) = v.iter_mut().find(|e| e.key == key) {
            let fresh = e.last + TTL_S >= now;
            if fresh {
                is_new = false;
            } else {
                // seen again after 30 days: counts as new, the history starts again (a "suspect" mark stays)
                e.first = now;
                e.count = 0;
                e.apps = 0;
            }
            e.last = now;
            if strong {
                e.count = e.count.saturating_add(1);
                e.apps |= app_bit(app);
                if e.apps.count_ones() > 1 {
                    e.suspect = true;
                }
            }
            if !is_new {
                if now - self.last_save >= SAVE_EVERY_S {
                    self.dirty = true;
                }
                return None;
            }
        } else {
            if v.len() >= MAX_IPS {
                if let Some(i) = v.iter().enumerate().min_by_key(|(_, e)| e.last).map(|(i, _)| i) {
                    v.swap_remove(i);
                }
            }
            v.push(Src { key: key.clone(), last: now, first: now, count: u32::from(strong), apps: if strong { app_bit(app) } else { 0 }, suspect: false });
        }
        self.dirty = true;
        if now < self.started + LEARN_S {
            return None;
        }
        if now - self.reports.0 >= 3600 {
            self.reports = (now, 0);
        }
        if self.reports.1 >= MAX_REPORTS_PER_HOUR {
            return None;
        }
        self.reports.1 += 1;
        Some(NewSource { site, key, learned_days: (now - self.started) / 86_400 })
    }

    /// Test helper: a strong request without an answer size
    pub fn observe(&mut self, site: &str, ip: &str, now: i64) -> Option<NewSource> {
        self.observe_req(site, ip, now, ("Shopware", "api_oauth_token"), 0)
    }

    /// 0.9.21 (review H3): POSITIVE evidence that `ip` is a regular administrator of `site`: (days since the first admin request, strong
    /// requests). `None` for everything else: learning phase, source not yet known, only weak requests, a scanner (two applications,
    /// catch-all website), no usable address, not seen for 30 days. The centre downgrades an extension upload only with this evidence.
    pub fn evidence(&self, site: &str, ip: &str, now: i64) -> Option<(i64, u32)> {
        let key = source_key(ip)?;
        let site = clean(if site.is_empty() { "-" } else { site }, 120);
        if self.catchall.contains(&site) || now < self.started + LEARN_S {
            return None;
        }
        let e = self.sites.get(&site)?.iter().find(|e| e.key == key)?;
        (!e.suspect && e.count >= 1 && e.last + TTL_S >= now && e.first >= self.started).then_some(((now - e.first) / 86_400, e.count))
    }

    /// Write the state when something changed (at most once a minute, new sources at once)
    pub fn save(&mut self, now: i64, force: bool) {
        if !self.dirty || (!force && now - self.last_save < SAVE_EVERY_S) {
            return;
        }
        self.last_save = now;
        let Some(path) = self.path.clone() else { return };
        self.dirty = false;
        let mut out = format!("v2\t{}\n", self.started);
        for (site, v) in &self.sites {
            for e in v {
                out.push_str(&format!("{site}\t{}\t{}\t{}\t{}\t{}\t{}\n", e.key, e.last, e.first, e.count, e.apps, if e.suspect { "s" } else { "-" }));
            }
        }
        let _ = write_private(&path, out.as_bytes());
    }

    /// For tests: number of kept sources of a website
    pub fn known(&self, site: &str) -> usize {
        self.sites.get(site).map(|v| v.len()).unwrap_or(0)
    }
}

/// Read the state file only if it is the agent's own: opened without following a symbolic link, a regular file, owned by the effective
/// user, mode without group/other bits, small; and its folder owned by the effective user and not writable by others.
fn read_trusted(p: &Path) -> Option<String> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    if !dir_trusted(p.parent()?) {
        return None;
    }
    let mut f = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC).open(p).ok()?;
    let m = f.metadata().ok()?;
    // SAFETY: geteuid has no arguments and cannot fail
    let euid = unsafe { libc::geteuid() };
    if !m.is_file() || m.len() > MAX_FILE || m.uid() != euid || m.mode() & 0o077 != 0 {
        return None;
    }
    let mut s = String::new();
    f.read_to_string(&mut s).ok()?;
    Some(s)
}

/// The data folder belongs to the effective user and nobody else can write there (no planting of files/links by other users)
fn dir_trusted(d: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(m) = std::fs::symlink_metadata(d) else { return false };
    // SAFETY: geteuid has no arguments and cannot fail
    let euid = unsafe { libc::geteuid() };
    m.is_dir() && m.uid() == euid && m.mode() & 0o022 == 0
}

/// Replace the file atomically with mode 0600: a new temporary file with a random name (`O_EXCL`, no link followed), then `rename`
/// (replaces a link at the target, never follows it). Not written at all if the folder is not the agent's own.
fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let dir = path.parent().ok_or_else(|| std::io::Error::other("no folder"))?;
    if !dir_trusted(dir) {
        return Err(std::io::Error::other("folder not trusted"));
    }
    let nonce = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.subsec_nanos()).unwrap_or(0);
    let tmp = dir.join(format!(".admin-sources.{}.{nonce:08x}.tmp", std::process::id()));
    let res = (|| {
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(&tmp)?;
        f.write_all(data)?;
        f.sync_all().ok();
        std::fs::rename(&tmp, path)
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(method: &str, path: &str, query: &str, status: u16) -> Req {
        Req { vhost: "shop.example".into(), ip: "198.51.100.10".into(), method: method.into(), path: path.into(), query: query.into(), status, size: 1000, ua: "Mozilla/5.0".into(), ts_ms: 0 }
    }

    fn class(m: &str, p: &str, q: &str, s: u16) -> Option<&'static str> {
        endpoint_class(&req(m, p, q, s)).map(|c| c.1)
    }

    #[test]
    fn endpoint_classes() {
        // customer case: Shopware admin login (token request answered 200)
        assert_eq!(class("POST", "/api/oauth/token", "", 200), Some("api_oauth_token"));
        assert_eq!(class("POST", "/api/oauth/token", "", 400), None, "failed login");
        assert_eq!(class("POST", "/api/oauth/token", "", 401), None);
        assert_eq!(class("GET", "/api/oauth/token", "", 200), None, "GET is no login");
        // WordPress: 200 on admin pages = signed in; the public handlers and the login page are no admin request
        assert_eq!(class("GET", "/wp-admin/", "", 200), Some("wp_session_page"), "any role");
        assert_eq!(class("GET", "/wp-admin/index.php", "", 200), Some("wp_session_page"));
        assert_eq!(class("GET", "/wp-admin/profile.php", "", 200), Some("wp_session_page"), "a subscriber gets this too");
        assert_eq!(class("GET", "/blog/wp-admin/plugins.php", "", 200), Some("wp_admin_page"));
        assert_eq!(class("GET", "/wp-admin/plugin-install.php", "tab=upload", 200), Some("wp_admin_page"));
        assert!(strong("wp_admin_page") && strong("api_oauth_token") && !strong("wp_session_page") && !strong("nextcloud_app") && !strong("phpmyadmin_page"));
        assert_eq!(class("GET", "/wp-admin/", "", 302), None, "visitor without session");
        assert_eq!(class("GET", "/wp-admin/admin-ajax.php", "", 200), None);
        assert_eq!(class("POST", "/wp-admin/admin-post.php", "", 200), None);
        assert_eq!(class("GET", "/wp-admin/load-scripts.php", "c=1", 200), None);
        assert_eq!(class("GET", "/wp-admin/install.php", "", 200), None);
        assert_eq!(class("GET", "/wp-admin/css/common.min.css", "", 200), None);
        assert_eq!(class("GET", "/wp-login.php", "", 200), None, "login form");
        assert_eq!(class("POST", "/wp-login.php", "", 302), None);
        // Joomla: component other than com_login
        assert_eq!(class("GET", "/administrator/index.php", "option=com_cpanel", 200), Some("joomla_admin_page"));
        assert_eq!(class("GET", "/administrator/index.php", "", 200), None, "login form");
        assert_eq!(class("GET", "/administrator/index.php", "option=com_login", 200), None);
        // TYPO3, Magento, PrestaShop, Nextcloud, phpMyAdmin
        assert_eq!(class("GET", "/typo3/main", "token=abc", 200), Some("typo3_backend"));
        assert_eq!(class("GET", "/typo3/", "", 200), None);
        assert_eq!(class("GET", "/admin_1x2/admin/dashboard/index/key/abc/", "", 200), Some("magento_dashboard"));
        assert_eq!(class("GET", "/admin_1x2/admin/dashboard/index/key/abc/", "", 302), None);
        assert_eq!(class("GET", "/admin123/index.php", "controller=AdminDashboard&token=x", 200), Some("prestashop_dashboard"));
        assert_eq!(class("GET", "/apps/dashboard/", "", 200), Some("nextcloud_app"));
        assert_eq!(class("GET", "/login", "", 200), None);
        assert_eq!(class("GET", "/phpmyadmin/index.php", "route=/&token=abc", 200), Some("phpmyadmin_page"));
        assert_eq!(class("GET", "/phpmyadmin/index.php", "", 200), None, "login form");
        assert_eq!(class("GET", "/products/phpmyadmin-guide", "token=x", 404), None);
        // public pages and static files
        for p in ["/", "/index.php", "/shop/product-1", "/api/product", "/media/logo.png", "/.env", "/xmlrpc.php", "/admin"] {
            assert_eq!(class("GET", p, "", 200), None, "{p}");
        }
    }

    #[test]
    fn source_keys() {
        assert_eq!(source_key("198.51.100.10").as_deref(), Some("198.51.100.10"));
        assert_eq!(source_key("2001:db8:1:2:aaaa:bbbb:cccc:dddd").as_deref(), Some("2001:db8:1:2::/64"));
        assert_eq!(source_key("10.0.0.5"), None, "private: behind a proxy, client unknown");
        assert_eq!(source_key("127.0.0.1"), None);
        assert_eq!(source_key("::1"), None);
        assert_eq!(source_key("invalid"), None);
        assert_eq!(source_key("104.16.1.1"), None, "CDN address (Cloudflare)"); // guard:ok (test data)
    }

    const DAY: i64 = 86_400;

    #[test]
    fn learning_then_reporting() {
        let t0 = 1_800_000_000;
        let mut a = AdminSources::new(t0);
        // learning phase: the regular admin and a second source are learned, never reported
        assert_eq!(a.observe("shop.example", "198.51.100.10", t0 + 10), None);
        assert_eq!(a.observe("shop.example", "198.51.100.7", t0 + 3 * DAY), None);
        assert_eq!(a.known("shop.example"), 2);
        // after 7 days: known sources stay silent, a new one is reported ONCE
        let t = t0 + 8 * DAY;
        assert_eq!(a.observe("shop.example", "198.51.100.10", t), None);
        let n = a.observe("shop.example", "203.0.113.50", t + 5).expect("new source");
        assert_eq!((n.site.as_str(), n.key.as_str(), n.learned_days), ("shop.example", "203.0.113.50", 8));
        assert_eq!(a.observe("shop.example", "203.0.113.50", t + 60), None, "learned now");
        // another website has its own list
        assert!(a.observe("other.example", "198.51.100.10", t + 70).is_some());
        // 30 days without a request: the source counts as new again
        assert!(a.observe("shop.example", "198.51.100.7", t0 + 3 * DAY + 31 * DAY).is_some());
    }

    #[test]
    fn limits_and_flood() {
        let t0 = 1_800_000_000;
        let mut a = AdminSources::new(t0);
        let t = t0 + 10 * DAY;
        // LRU: at most MAX_IPS per website, the oldest is dropped
        for i in 0..(MAX_IPS + 50) {
            a.observe("s", &format!("198.51.{}.{}", 100 + i / 250, i % 250 + 1), t + i as i64);
        }
        assert_eq!(a.known("s"), MAX_IPS);
        // at most MAX_REPORTS_PER_HOUR reports per hour
        let mut b = AdminSources::new(t0);
        let reported = (0..100).filter(|i| b.observe("s", &format!("192.0.2.{}", i + 1), t + 1).is_some()).count();
        assert_eq!(reported as u32, MAX_REPORTS_PER_HOUR);
        // at most MAX_SITES websites
        let mut c = AdminSources::new(t0);
        for i in 0..(MAX_SITES + 10) {
            c.observe(&format!("site{i}.example"), "198.51.100.9", t);
        }
        assert!(c.sites.len() <= MAX_SITES);
        // unusable addresses are never learned
        assert_eq!(c.observe("x", "10.1.2.3", t), None);
        assert_eq!(c.known("x"), 0);
    }

    #[test]
    fn state_file_roundtrip_and_rights() {
        let dir = std::env::temp_dir().join(format!("tyrosd-admsrc-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("admin-sources.tsv");
        let t0 = 1_800_000_000;
        let mut a = AdminSources::open(Some(p.clone()), t0);
        a.observe("shop.example", "198.51.100.10", t0 + 5);
        a.save(t0 + 6, true);
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
        let text = std::fs::read_to_string(&p).unwrap();
        assert!(text.starts_with(&format!("v2\t{t0}\n")) && text.contains("shop.example\t198.51.100.10\t"), "{text}");
        // nothing but address, website, time: no user, URL, token
        assert!(!text.contains("http") && !text.contains("token"));
        // restart: the learning start and the sources survive, so the new source is reported after 7 days
        let mut b = AdminSources::open(Some(p.clone()), t0 + 8 * DAY);
        assert_eq!(b.known("shop.example"), 1);
        assert_eq!(b.observe("shop.example", "198.51.100.10", t0 + 8 * DAY), None);
        assert!(b.observe("shop.example", "203.0.113.50", t0 + 8 * DAY).is_some());
        // damaged / foreign / future file: learn again, never report
        for bad in ["", "garbage", "v1\tabc\n", "v2\tabc\n", &format!("v2\t{}\n", t0 + 400 * DAY)] {
            std::fs::write(&p, bad).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
            let mut c = AdminSources::open(Some(p.clone()), t0 + 8 * DAY);
            assert_eq!(c.observe("shop.example", "203.0.113.50", t0 + 8 * DAY), None, "{bad:?}");
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    fn tmpdir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("tyrosd-admsrc-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    /// 0.9.21 review M3: a state file that is a link, has a foreign mode, or lies in a folder others can write is ignored (learn again);
    /// writing replaces a planted link instead of following it
    #[test]
    fn state_file_is_not_trusted_when_planted() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let t0 = 1_800_000_000;
        let good = format!("v2\t{}\nshop.example\t203.0.113.50\t{}\t{}\t5\t1\t-\n", t0 - 20 * DAY, t0 - DAY, t0 - 15 * DAY);
        // own file, mode 0600: loaded
        let dir = tmpdir("ok");
        let p = dir.join("admin-sources.tsv");
        std::fs::write(&p, &good).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        let a = AdminSources::open(Some(p.clone()), t0);
        assert_eq!(a.known("shop.example"), 1);
        assert_eq!(a.evidence("shop.example", "203.0.113.50", t0).map(|e| e.1), Some(5));
        // group/other readable or writable: ignored, learning again, no evidence
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o666)).unwrap();
        let a = AdminSources::open(Some(p.clone()), t0);
        assert_eq!((a.known("shop.example"), a.evidence("shop.example", "203.0.113.50", t0)), (0, None));
        // symbolic link instead of the file: not followed
        let real = dir.join("real.tsv");
        std::fs::write(&real, &good).unwrap();
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o600)).unwrap();
        let link = dir.join("link.tsv");
        symlink(&real, &link).unwrap();
        assert_eq!(AdminSources::open(Some(link.clone()), t0).known("shop.example"), 0);
        // folder writable by others: not trusted
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(AdminSources::open(Some(p.clone()), t0).known("shop.example"), 0);
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        // writing: a planted link at the temporary name or the target is not followed, the target is replaced
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, "keep").unwrap();
        let target = dir.join("admin-sources.tsv");
        std::fs::remove_file(&target).unwrap();
        symlink(&victim, &target).unwrap();
        let mut b = AdminSources::open(Some(target.clone()), t0);
        b.observe("shop.example", "198.51.100.10", t0 + 5);
        b.save(t0 + 6, true);
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep", "link target untouched");
        assert!(!std::fs::symlink_metadata(&target).unwrap().file_type().is_symlink());
        assert_eq!(std::fs::metadata(&target).unwrap().permissions().mode() & 0o777, 0o600);
        assert!(std::fs::read_dir(&dir).unwrap().filter_map(|e| e.ok()).all(|e| !e.file_name().to_string_lossy().ends_with(".tmp")), "no temporary file left");
        // a planted state cannot be written into a foreign folder
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(write_private(&target, b"x").is_err());
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::remove_dir_all(&dir).ok();
    }

    /// 0.9.21 review H3/M4: evidence "known administrator" only after the learning phase, with several STRONG requests over >= 7 days
    #[test]
    fn evidence_needs_time_and_strong_requests() {
        let t0 = 1_800_000_000;
        let mut a = AdminSources::new(t0);
        let strong_req = ("WordPress", "wp_admin_page");
        let weak_req = ("WordPress", "wp_session_page");
        // first week: nothing is evidence, however often the address shows up
        for i in 0..5 {
            a.observe_req("shop.example", "198.51.100.10", t0 + i * DAY, strong_req, 4000 + i as u64);
        }
        assert_eq!(a.evidence("shop.example", "198.51.100.10", t0 + 6 * DAY), None, "learning phase");
        // from day 8 on: first seen 8 days ago, 5 strong requests
        let e = a.evidence("shop.example", "198.51.100.10", t0 + 8 * DAY).expect("known administrator");
        assert_eq!(e, (8, 5));
        // unknown address, other website, unusable address
        assert_eq!(a.evidence("shop.example", "203.0.113.50", t0 + 8 * DAY), None);
        assert_eq!(a.evidence("other.example", "198.51.100.10", t0 + 8 * DAY), None);
        assert_eq!(a.evidence("shop.example", "10.0.0.5", t0 + 8 * DAY), None);
        // only weak requests (a subscriber's dashboard): no evidence
        for i in 0..6 {
            a.observe_req("shop.example", "198.51.100.77", t0 + i * DAY, weak_req, 5000);
        }
        assert_eq!(a.evidence("shop.example", "198.51.100.77", t0 + 9 * DAY), None);
        // new source after the learning phase is first seen NOW: no evidence at once, however it behaves
        a.observe_req("shop.example", "203.0.113.9", t0 + 9 * DAY, strong_req, 4100);
        assert_eq!(a.evidence("shop.example", "203.0.113.9", t0 + 9 * DAY).map(|e| e.0), Some(0));
        // 30 days without a request: no longer known
        assert_eq!(a.evidence("shop.example", "198.51.100.10", t0 + 4 * DAY + 31 * DAY), None);
        // a scanner hitting two different applications on one website is never evidence
        a.observe_req("shop.example", "192.0.2.50", t0 + DAY, ("WordPress", "wp_admin_page"), 4000);
        a.observe_req("shop.example", "192.0.2.50", t0 + DAY, ("Joomla", "joomla_admin_page"), 4001);
        assert_eq!(a.evidence("shop.example", "192.0.2.50", t0 + 9 * DAY), None);
        // catch-all website: the same size for three classes of requests -> no evidence from anybody on this website
        let mut c = AdminSources::new(t0);
        c.observe_req("spa.example", "198.51.100.10", t0 + DAY, ("WordPress", "wp_admin_page"), 2048);
        c.observe_req("spa.example", "198.51.100.10", t0 + 2 * DAY, ("TYPO3", "typo3_backend"), 2048);
        assert!(c.evidence("spa.example", "198.51.100.10", t0 + 9 * DAY).is_none(), "scanner (two applications)");
        let mut c = AdminSources::new(t0);
        for (i, cl) in [("WordPress", "wp_admin_page"), ("Magento", "magento_dashboard"), ("PrestaShop", "prestashop_dashboard")].into_iter().enumerate() {
            c.observe_req("spa.example", &format!("198.51.100.{}", 10 + i), t0 + DAY, cl, 2048);
        }
        assert!(c.evidence("spa.example", "198.51.100.10", t0 + 9 * DAY).is_none(), "catch-all: same size for three classes");
        // module off / state lost = no entries = no evidence (the centre then keeps the severity)
        assert_eq!(AdminSources::new(t0).evidence("shop.example", "198.51.100.10", t0 + 20 * DAY), None);
    }

    /// 0.9.21 review M4: the state survives a restart with first seen and counts
    #[test]
    fn state_v2_keeps_evidence_over_restart() {
        let dir = tmpdir("v2");
        let p = dir.join("admin-sources.tsv");
        let t0 = 1_800_000_000;
        let mut a = AdminSources::open(Some(p.clone()), t0);
        for i in 0..4 {
            a.observe_req("shop.example", "198.51.100.10", t0 + i * DAY, ("Shopware", "api_oauth_token"), 1600);
        }
        a.save(t0 + 4 * DAY, true);
        let b = AdminSources::open(Some(p.clone()), t0 + 9 * DAY);
        assert_eq!(b.evidence("shop.example", "198.51.100.10", t0 + 9 * DAY), Some((9, 4)));
        std::fs::remove_dir_all(&dir).ok();
    }
}
