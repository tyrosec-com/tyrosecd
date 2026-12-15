//! Extra facts about detected applications for the central server (plan A2-2, A2-3; contract `R-vertrag-agent-zentrale.md`).
//!
//! - Shopware: the security plugin `SwagPlatformSecurity` (version, active state, names of the fixes it brings)
//! - WordPress: `db_state` – does the database named in `wp-config.php` still exist (only a directory check in a local
//!   MariaDB/MySQL data folder)
//!
//! Strictly read only: files are read with `fsutil` (size limits, regular local files only), no service is called, no
//! credential is read, sent or even kept (`DB_USER`/`DB_PASSWORD` are never looked at, the database name and host are not
//! sent). Everything unknown stays unknown (`None` / `"unknown"`) – an absent file is never taken as "off".

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tyrosd_core::fsutil;

/// Name of the Shopware security plugin
pub const SHOPWARE_SECURITY_PLUGIN: &str = "SwagPlatformSecurity";
/// At most this many fix names are reported
const MAX_FIXES: usize = 300;
/// At most this many directory entries of `src/Fixes` are looked at
const MAX_FIX_ENTRIES: usize = 5000;
const PLUGINS_JSON_MAX: u64 = 4 << 20;
const COMPOSER_JSON_MAX: u64 = 256 << 10;
const WP_CONFIG_MAX: u64 = 256 << 10;
const CNF_MAX: u64 = 256 << 10;

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, Default)]
pub struct SecurityPlugin {
    pub name: String,
    #[serde(default)]
    pub version: String,
    /// `Some(true)`: the plugin is listed in `var/plugins.json`; `None` = unknown (never `false` from absence)
    #[serde(default)]
    pub active: Option<bool>,
    /// mtime (epoch seconds) of `var/plugins.json`, if it could be read
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_asof: Option<i64>,
    /// `GHSA-xxxx-yyyy-zzzz` from the folder names below `src/Fixes` (names only, never content), at most 300
    #[serde(default)]
    pub fixes: Vec<String>,
}

/// `GHSAxxxxyyyyzzzz` (12 characters a-z0-9, any case) → `GHSA-xxxx-yyyy-zzzz`; anything else → `None`
pub fn normalize_ghsa(name: &str) -> Option<String> {
    let rest = name.strip_prefix("GHSA")?;
    if rest.len() != 12 || !rest.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return None;
    }
    let r = rest.to_ascii_lowercase();
    Some(format!("GHSA-{}-{}-{}", &r[0..4], &r[4..8], &r[8..12]))
}

fn mtime(p: &Path) -> Option<i64> {
    let t = std::fs::metadata(p).ok()?.modified().ok()?;
    Some(t.duration_since(std::time::UNIX_EPOCH).ok()?.as_secs() as i64)
}

/// A2-2: the Shopware security plugin below the shop root; `None` if the plugin is not there
pub fn shopware_security_plugin(root: &Path) -> Option<SecurityPlugin> {
    let dir = root.join("custom/plugins").join(SHOPWARE_SECURITY_PLUGIN);
    if fsutil::is_network_path(&dir) || !std::fs::metadata(&dir).ok()?.is_dir() {
        return None;
    }
    let version = fsutil::safe_read(dir.join("composer.json"), COMPOSER_JSON_MAX)
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
        .and_then(|v| v["version"].as_str().map(|s| tyrosd_core::rootfs::cap_name(s.trim_start_matches('v'), 32)))
        .unwrap_or_default();
    let mut fixes: Vec<String> = Vec::new();
    if let Ok(rd) = std::fs::read_dir(dir.join("src/Fixes")) {
        for e in rd.take(MAX_FIX_ENTRIES).flatten() {
            if let Some(g) = e.file_name().to_str().and_then(normalize_ghsa) {
                fixes.push(g);
            }
        }
    }
    fixes.sort();
    fixes.dedup();
    fixes.truncate(MAX_FIXES);
    // Shopware lists the active plugins in var/plugins.json (object, key = plugin name)
    let pj = root.join("var/plugins.json");
    let (mut active, mut asof) = (None, None);
    if let Some(v) = fsutil::safe_read(&pj, PLUGINS_JSON_MAX).and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok()) {
        if let Some(o) = v.as_object() {
            asof = mtime(&pj);
            if let Some(entry) = o.get(SHOPWARE_SECURITY_PLUGIN) {
                // an explicit "active": false is not "active"; everything else that lists the plugin is
                if entry.get("active").and_then(|a| a.as_bool()) != Some(false) {
                    active = Some(true);
                }
            }
        }
    }
    Some(SecurityPlugin { name: SHOPWARE_SECURITY_PLUGIN.into(), version, active, active_asof: asof, fixes })
}

// ---------------------------------------------------------------- WordPress db_state

/// Value of `define('NAME', 'literal');` – only a plain string literal followed by `)`; `None` if the constant is absent,
/// commented out or not a literal (variable, `getenv()`, concatenation)
pub fn define_literal(text: &str, name: &str) -> Option<String> {
    let mut found = None;
    for line in text.lines() {
        let t = line.trim_start();
        if t.starts_with("//") || t.starts_with('#') || t.starts_with('*') || t.starts_with("/*") {
            continue;
        }
        if let Some(v) = define_in_line(line, name) {
            found = Some(v); // the last definition counts
        }
    }
    found
}

fn define_in_line(line: &str, name: &str) -> Option<String> {
    let i = line.find(name)?;
    let before = line[..i].trim_end();
    let q = before.chars().last().filter(|c| *c == '\'' || *c == '"')?;
    let head = before[..before.len() - 1].trim_end().strip_suffix('(')?.trim_end();
    if !head.ends_with("define") {
        return None;
    }
    let rest = line[i + name.len()..].strip_prefix(q)?.trim_start().strip_prefix(',')?.trim_start();
    let quote = rest.chars().next().filter(|c| *c == '\'' || *c == '"')?;
    let body = &rest[1..];
    let end = body.find(quote)?;
    let val = &body[..end];
    if val.contains('\\') || !body[end + 1..].trim_start().starts_with(')') {
        return None; // escapes, concatenation …: not a plain literal
    }
    Some(val.to_string())
}

/// Does the database host name a local server? `localhost[:port]`, `127.0.0.1[:port]`, `::1`/`[::1][:port]`, a socket path.
/// A port other than 3306 or an unusual socket may be another server instance (other data folder) → not local here.
pub fn local_db_host(host: &str) -> bool {
    let h = host.trim();
    if h.is_empty() {
        return true; // PHP/mysqli default: localhost
    }
    if h.starts_with('/') {
        return ["/var/run/mysqld/mysqld.sock", "/run/mysqld/mysqld.sock", "/var/lib/mysql/mysql.sock", "/tmp/mysql.sock", "/var/run/mysql/mysql.sock", "/run/mysql/mysql.sock"].contains(&h);
    }
    let (name, port) = if let Some(r) = h.strip_prefix('[') {
        let Some((n, p)) = r.split_once(']') else { return false };
        (n, p.strip_prefix(':').unwrap_or(""))
    } else if h.matches(':').count() > 1 {
        (h, "") // bare IPv6
    } else {
        h.split_once(':').unwrap_or((h, ""))
    };
    if !matches!(name, "localhost" | "127.0.0.1" | "::1") {
        // `localhost:/path/to.sock` is `name:path`
        return false;
    }
    if let Some(sock) = port.strip_prefix('/') {
        return local_db_host(&format!("/{sock}"));
    }
    port.is_empty() || port == "3306"
}

/// Database name that maps to a directory name 1:1 (letters, digits, `_`); everything else is encoded by MySQL (`@002d`)
/// or case-folded depending on settings – not judged
fn plain_db_name(n: &str) -> bool {
    !n.is_empty() && n.len() <= 64 && n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn cnf_files(prefix: &str) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = ["/etc/my.cnf", "/usr/etc/my.cnf", "/etc/mysql/my.cnf", "/etc/mysql/mariadb.cnf"].iter().map(|f| PathBuf::from(format!("{prefix}{f}"))).collect();
    for d in ["/etc/my.cnf.d", "/etc/mysql/conf.d", "/etc/mysql/mariadb.conf.d", "/etc/mysql/mysql.conf.d", "/etc/mysql/my.cnf.d", "/usr/etc/my.cnf.d"] {
        let dir = PathBuf::from(format!("{prefix}{d}"));
        if fsutil::is_network_path(&dir) {
            continue;
        }
        if let Ok(rd) = std::fs::read_dir(&dir) {
            let mut names: Vec<PathBuf> = rd.take(200).flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == "cnf")).collect();
            names.sort();
            v.extend(names);
        }
    }
    v
}

/// `datadir=` from the server configuration (`[mysqld]`, `[server]`, `[mariadb]`, `[mariadbd]`, versioned sections); last
/// one wins. `None`: not configured.
pub fn cnf_datadir(prefix: &str) -> Option<String> {
    let mut dd = None;
    for f in cnf_files(prefix) {
        let Some(t) = fsutil::safe_read_string(&f, CNF_MAX) else { continue };
        let mut in_server = false;
        for l in t.lines() {
            let l = l.trim();
            if let Some(sec) = l.strip_prefix('[').and_then(|r| r.split(']').next()) {
                let s = sec.trim();
                in_server = s.starts_with("mysqld") && s != "mysqld_safe" && s != "mysqld_multi" || s.starts_with("mariadbd") || matches!(s, "server" | "mariadb");
                continue;
            }
            if !in_server || l.starts_with('#') || l.starts_with(';') {
                continue;
            }
            let Some((k, v)) = l.split_once('=') else { continue };
            if k.trim().replace('-', "_") != "datadir" {
                continue;
            }
            let v = v.split(" #").next().unwrap_or("").trim().trim_matches(|c| c == '"' || c == '\'');
            if v.starts_with('/') {
                dd = Some(v.trim_end_matches('/').to_string());
            }
        }
    }
    dd
}

/// A2-3: `ok` | `missing` | `unknown` for the WordPress folder `root`. `prefix` = root of the checked system ("" = live).
pub fn wp_db_state_in(root: &Path, prefix: &str) -> &'static str {
    let cfg = {
        let a = root.join("wp-config.php");
        if std::fs::symlink_metadata(&a).is_ok() {
            Some(a)
        } else {
            // WordPress also accepts the file one level above (not if that is a WordPress folder itself)
            root.parent().filter(|p| !p.join("wp-settings.php").exists()).map(|p| p.join("wp-config.php"))
        }
    };
    let Some(text) = cfg.and_then(|c| fsutil::safe_read_string(c, WP_CONFIG_MAX)) else { return "unknown" };
    let (Some(host), Some(name)) = (define_literal(&text, "DB_HOST"), define_literal(&text, "DB_NAME")) else { return "unknown" };
    drop(text);
    if !local_db_host(&host) || !plain_db_name(&name) {
        return "unknown";
    }
    let datadir = cnf_datadir(prefix).unwrap_or_else(|| "/var/lib/mysql".to_string());
    let dd = PathBuf::from(format!("{prefix}{datadir}"));
    if fsutil::is_network_path(&dd) {
        return "unknown";
    }
    // a real data folder holds the system schema; without it this is not (the) server of the host (container, other layout)
    let is_dir = |p: &Path| std::fs::metadata(p).map(|m| m.is_dir()).unwrap_or(false);
    if !is_dir(&dd) || !is_dir(&dd.join("mysql")) {
        return "unknown";
    }
    // unreadable folder (permissions): a failing stat on a child would look like "missing" – check that the folder lists
    if std::fs::read_dir(&dd).is_err() {
        return "unknown";
    }
    if is_dir(&dd.join(&name)) || is_dir(&dd.join(name.to_ascii_lowercase())) {
        "ok"
    } else {
        "missing"
    }
}

/// A2-3 on the live system
pub fn wp_db_state(root: &Path) -> &'static str {
    wp_db_state_in(root, "")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("tyrosd-appextra-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }
    fn w(root: &Path, rel: &str, body: &str) {
        let f = root.join(rel.trim_start_matches('/'));
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(f, body).unwrap();
    }
    const FIXES: &str = include_str!("../testdata/swag-platform-security-fixes.txt");

    fn shop(root: &Path, plugin: bool, plugins_json: Option<&str>) {
        w(root, "vendor/composer/installed.json", "{\"packages\":[]}");
        if plugin {
            w(root, "custom/plugins/SwagPlatformSecurity/composer.json", r#"{"name":"swag/platform-security","version":"3.0.25","type":"shopware-platform-plugin"}"#);
            for n in FIXES.lines().filter(|l| !l.is_empty()) {
                // folder names only, with a file inside like the real plugin
                w(root, &format!("custom/plugins/SwagPlatformSecurity/src/Fixes/{n}/Fix.php"), "<?php // secret-looking content must never be sent");
            }
        }
        if let Some(j) = plugins_json {
            w(root, "var/plugins.json", j);
        }
    }

    /// the facts reach the app entries (`detect_dir`) and serialise like the contract says
    #[test]
    fn app_entries_carry_the_new_fields() {
        let r = d("int-sw");
        shop(&r, true, Some(r#"{"SwagPlatformSecurity":{}}"#));
        std::fs::create_dir_all(r.join("vendor/shopware/core")).unwrap();
        let apps = crate::app::detect_dir(&r);
        assert_eq!(apps.len(), 1);
        assert_eq!(apps[0].kind, "Shopware");
        let j = serde_json::to_value(&apps[0]).unwrap();
        assert_eq!(j["security_plugin"]["name"], "SwagPlatformSecurity");
        assert_eq!(j["security_plugin"]["version"], "3.0.25");
        assert_eq!(j["security_plugin"]["active"], true);
        assert!(j["security_plugin"]["active_asof"].is_i64() && j["security_plugin"]["fixes"].as_array().unwrap().len() > 40);
        assert!(j.get("db_state").is_none());
        // without the plugin the field is absent
        let r2 = d("int-sw2");
        shop(&r2, false, None);
        std::fs::create_dir_all(r2.join("vendor/shopware/core")).unwrap();
        assert!(serde_json::to_value(&crate::app::detect_dir(&r2)[0]).unwrap().get("security_plugin").is_none());
        // WordPress: db_state is always one of the three words (running system: no local server in the test environment)
        let wpd = d("int-wp");
        wp(&wpd, "db.example.com", "x");
        w(&wpd, "wp-includes/version.php", "<?php $wp_version = '6.7.1';");
        let a = crate::app::detect_dir(&wpd);
        assert_eq!(a[0].kind, "WordPress");
        assert_eq!(a[0].db_state.as_deref(), Some("unknown"));
        assert_eq!(serde_json::to_value(&a[0]).unwrap()["db_state"], "unknown");
        for x in [r, r2, wpd] {
            let _ = std::fs::remove_dir_all(x);
        }
    }

    #[test]
    fn ghsa_names() {
        assert_eq!(normalize_ghsa("GHSA27c9vp3w6ww8").as_deref(), Some("GHSA-27c9-vp3w-6ww8"));
        assert_eq!(normalize_ghsa("GHSA4wpv5fvvC3xp").as_deref(), Some("GHSA-4wpv-5fvv-c3xp"), "case is normalised");
        for bad in ["NEXT34608", "GHSA27c9vp3w6ww", "GHSA27c9vp3w6ww88", "GHSA-27c9-vp3w-6ww8", "GHSA27c9vp3w6w!8", "ghsa27c9vp3w6ww8", ""] {
            assert_eq!(normalize_ghsa(bad), None, "{bad}");
        }
    }

    #[test]
    fn shopware_plugin_active_and_fixes() {
        let r = d("sw1");
        shop(&r, true, Some(r#"{"Framework":{"basePath":"x"},"SwagPlatformSecurity":{"basePath":"custom/plugins/SwagPlatformSecurity/"},"System":{}}"#));
        let p = shopware_security_plugin(&r).unwrap();
        assert_eq!((p.name.as_str(), p.version.as_str(), p.active), ("SwagPlatformSecurity", "3.0.25", Some(true)));
        let ghsa = FIXES.lines().filter(|l| l.starts_with("GHSA") && l.len() == 16).count();
        assert_eq!(p.fixes.len(), ghsa, "{} GHSA folders of the real-world fixture", ghsa);
        assert!(p.fixes.contains(&"GHSA-27c9-vp3w-6ww8".to_string()));
        assert!(p.fixes.iter().all(|f| f.len() == 19 && f.starts_with("GHSA-")));
        assert!(!p.fixes.iter().any(|f| f.contains("NEXT")), "other folders are ignored");
        assert!(p.active_asof.unwrap() > 1_600_000_000);
        // JSON form: active true, no content anywhere
        let j = serde_json::to_string(&p).unwrap();
        assert!(j.contains("\"active\":true") && !j.contains("secret-looking"));
        let _ = std::fs::remove_dir_all(r);
    }

    #[test]
    fn shopware_plugin_state_unknown_never_false() {
        // plugin there, not listed in plugins.json → null (not false)
        let r = d("sw2");
        shop(&r, true, Some(r#"{"Framework":{},"System":{}}"#));
        let p = shopware_security_plugin(&r).unwrap();
        assert_eq!(p.active, None);
        assert!(p.active_asof.is_some(), "the file was read");
        assert!(serde_json::to_string(&p).unwrap().contains("\"active\":null"));
        // no plugins.json at all
        let r2 = d("sw3");
        shop(&r2, true, None);
        let p = shopware_security_plugin(&r2).unwrap();
        assert_eq!((p.active, p.active_asof), (None, None));
        // plugins.json is an array / broken / empty
        for body in ["[]", "{\"SwagPlatformSecurity\": ", "", "\"x\""] {
            let r3 = d("sw4");
            shop(&r3, true, Some(body));
            let p = shopware_security_plugin(&r3).unwrap();
            assert_eq!((p.active, p.active_asof), (None, None), "{body}");
            let _ = std::fs::remove_dir_all(r3);
        }
        // explicit inactive entry
        let r4 = d("sw5");
        shop(&r4, true, Some(r#"{"SwagPlatformSecurity":{"active":false}}"#));
        assert_eq!(shopware_security_plugin(&r4).unwrap().active, None);
        for x in [r, r2, r4] {
            let _ = std::fs::remove_dir_all(x);
        }
    }

    #[test]
    fn shopware_plugin_missing_or_odd() {
        let r = d("sw6");
        shop(&r, false, Some(r#"{"SwagPlatformSecurity":{}}"#));
        assert!(shopware_security_plugin(&r).is_none(), "no plugin folder: no field (plugins.json alone does not count)");
        // a file instead of the folder; plugin without composer.json and without Fixes
        w(&r, "custom/plugins/SwagPlatformSecurity", "x");
        assert!(shopware_security_plugin(&r).is_none());
        std::fs::remove_file(r.join("custom/plugins/SwagPlatformSecurity")).unwrap();
        std::fs::create_dir_all(r.join("custom/plugins/SwagPlatformSecurity")).unwrap();
        std::fs::remove_file(r.join("var/plugins.json")).unwrap();
        let p = shopware_security_plugin(&r).unwrap();
        assert_eq!((p.version.as_str(), p.fixes.len(), p.active), ("", 0, None));
        let _ = std::fs::remove_dir_all(r);
    }

    #[test]
    fn shopware_fixes_are_capped() {
        let r = d("sw7");
        shop(&r, true, None);
        for i in 0..400u32 {
            let n = format!("GHSA{:012}", i);
            std::fs::create_dir_all(r.join(format!("custom/plugins/SwagPlatformSecurity/src/Fixes/{n}"))).unwrap();
        }
        assert_eq!(shopware_security_plugin(&r).unwrap().fixes.len(), 300);
        let _ = std::fs::remove_dir_all(r);
    }

    #[test]
    fn shopware_big_plugins_json_is_not_read() {
        let r = d("sw8");
        shop(&r, true, None);
        w(&r, "var/plugins.json", "{}");
        let f = std::fs::OpenOptions::new().write(true).open(r.join("var/plugins.json")).unwrap();
        f.set_len(8 << 20).unwrap();
        assert_eq!(shopware_security_plugin(&r).unwrap().active, None);
        let _ = std::fs::remove_dir_all(r);
    }

    #[test]
    fn define_parsing() {
        let t = "<?php\n// define('DB_HOST', 'old');\ndefine( 'DB_NAME', 'wp_blog' );\ndefine('DB_USER','u');\ndefine(\"DB_HOST\", \"localhost:3306\");\n";
        assert_eq!(define_literal(t, "DB_NAME").as_deref(), Some("wp_blog"));
        assert_eq!(define_literal(t, "DB_HOST").as_deref(), Some("localhost:3306"));
        assert_eq!(define_literal("define('DB_NAME', getenv('X'));", "DB_NAME"), None);
        assert_eq!(define_literal("define('DB_NAME', 'a' . 'b');", "DB_NAME"), None);
        assert_eq!(define_literal("define('DB_NAME', $name);", "DB_NAME"), None);
        assert_eq!(define_literal("$DB_NAME = 'x';", "DB_NAME"), None);
        assert_eq!(define_literal("define('DB_NAME_X', 'x');", "DB_NAME"), None);
        assert_eq!(define_literal("", "DB_NAME"), None);
    }

    #[test]
    fn db_hosts() {
        for h in ["localhost", "localhost:3306", "127.0.0.1", "127.0.0.1:3306", "::1", "[::1]:3306", "", "/var/run/mysqld/mysqld.sock", "/run/mysqld/mysqld.sock", "localhost:/var/run/mysqld/mysqld.sock", "/var/lib/mysql/mysql.sock"] {
            assert!(local_db_host(h), "{h}");
        }
        for h in ["db.example.com", "10.0.0.5", "mysql", "db", "localhost:3307", "127.0.0.1:3307", "192.168.1.2:3306", "/opt/other/mysqld.sock", "localhost.example.com", "[fe80::1]"] {
            assert!(!local_db_host(h), "{h}");
        }
    }

    fn wp(root: &Path, host: &str, name: &str) {
        w(root, "wp-settings.php", "<?php");
        w(root, "wp-config.php", &format!("<?php\ndefine('DB_NAME', '{name}');\ndefine('DB_USER', 'wpuser');\ndefine('DB_PASSWORD', 'SuperSecret123');\ndefine('DB_HOST', '{host}');\n"));
    }
    fn server(prefix: &Path, datadir: &str, dbs: &[&str]) {
        std::fs::create_dir_all(prefix.join(datadir.trim_start_matches('/')).join("mysql")).unwrap();
        for db in dbs {
            std::fs::create_dir_all(prefix.join(datadir.trim_start_matches('/')).join(db)).unwrap();
        }
    }

    #[test]
    fn wp_db_ok_missing_unknown() {
        let pre = d("wp-sys");
        let ps = pre.to_str().unwrap();
        let site = d("wp-site");
        wp(&site, "localhost", "wp_blog");
        // no server data folder at all
        assert_eq!(wp_db_state_in(&site, ps), "unknown");
        server(&pre, "/var/lib/mysql", &["wp_blog", "other"]);
        assert_eq!(wp_db_state_in(&site, ps), "ok");
        std::fs::remove_dir_all(pre.join("var/lib/mysql/wp_blog")).unwrap();
        assert_eq!(wp_db_state_in(&site, ps), "missing");
        // remote host / container name / odd port / socket elsewhere
        for h in ["db.example.com", "mysql", "10.1.2.3", "localhost:3307", "/opt/x.sock"] {
            wp(&site, h, "wp_blog");
            assert_eq!(wp_db_state_in(&site, ps), "unknown", "{h}");
        }
        // local variants
        for h in ["127.0.0.1", "localhost:3306", "localhost:/var/run/mysqld/mysqld.sock"] {
            wp(&site, h, "wp_blog");
            assert_eq!(wp_db_state_in(&site, ps), "missing", "{h}");
        }
        // special characters in the name → unknown (encoded folder names)
        wp(&site, "localhost", "wp-blog");
        assert_eq!(wp_db_state_in(&site, ps), "unknown");
        wp(&site, "localhost", "wp blog");
        assert_eq!(wp_db_state_in(&site, ps), "unknown");
        // no wp-config.php / not a literal
        let _ = std::fs::remove_file(site.join("wp-config.php"));
        assert_eq!(wp_db_state_in(&site, ps), "unknown");
        w(&site, "wp-config.php", "<?php define('DB_NAME', getenv('DB')); define('DB_HOST','localhost');");
        assert_eq!(wp_db_state_in(&site, ps), "unknown");
        // a data folder without the system schema is not trusted (e.g. an empty mount point)
        let pre2 = d("wp-sys2");
        std::fs::create_dir_all(pre2.join("var/lib/mysql")).unwrap();
        wp(&site, "localhost", "wp_blog");
        assert_eq!(wp_db_state_in(&site, pre2.to_str().unwrap()), "unknown");
        for x in [pre, pre2, site] {
            let _ = std::fs::remove_dir_all(x);
        }
    }

    #[test]
    fn wp_db_datadir_from_my_cnf_all_layouts() {
        for (cnf, body, datadir) in [
            ("/etc/mysql/mariadb.conf.d/50-server.cnf", "[mysqld]\nuser = mysql\ndatadir = /srv/db/data\n", "/srv/db/data"),
            ("/etc/my.cnf.d/mariadb-server.cnf", "[mariadb]\ndatadir=/data/maria/\n", "/data/maria"),
            ("/etc/my.cnf", "[mysqld]\ndatadir=\"/var/lib/mysql2\"  # comment?\n", "/var/lib/mysql2"),
            ("/etc/mysql/mysql.conf.d/mysqld.cnf", "[mysqld]\ndatadir\t= /var/lib/mysqlx\n", "/var/lib/mysqlx"),
            ("/etc/mysql/conf.d/x.cnf", "[server]\ndatadir=/opt/mysql-data\n", "/opt/mysql-data"),
            ("/usr/etc/my.cnf", "[mysqld-10.6]\ndatadir=/susedata\n", "/susedata"),
        ] {
            let pre = d("cnf");
            let site = d("cnf-site");
            let ps = pre.to_str().unwrap();
            w(&pre, cnf, body);
            wp(&site, "localhost", "shop");
            // data folder from the configuration exists with the database
            server(&pre, datadir, &["shop"]);
            assert_eq!(wp_db_state_in(&site, ps), "ok", "{cnf}");
            std::fs::remove_dir_all(pre.join(datadir.trim_start_matches('/')).join("shop")).unwrap();
            assert_eq!(wp_db_state_in(&site, ps), "missing", "{cnf}");
            // the default folder holding the DB must NOT be used when the config names another folder
            server(&pre, "/var/lib/mysql", &["shop"]);
            assert_eq!(wp_db_state_in(&site, ps), "missing", "{cnf}: configured folder wins over /var/lib/mysql");
            let _ = std::fs::remove_dir_all(pre);
            let _ = std::fs::remove_dir_all(site);
        }
        // configured folder unreadable / missing → unknown
        let pre = d("cnf2");
        let site = d("cnf-site2");
        w(&pre, "/etc/my.cnf", "[mysqld]\ndatadir=/gone\n");
        wp(&site, "localhost", "shop");
        server(&pre, "/var/lib/mysql", &["shop"]);
        assert_eq!(wp_db_state_in(&site, pre.to_str().unwrap()), "unknown");
        // other sections do not count
        w(&pre, "/etc/my.cnf", "[client]\ndatadir=/gone\n[mysqld_safe]\ndatadir=/gone\n");
        assert_eq!(wp_db_state_in(&site, pre.to_str().unwrap()), "ok");
        let _ = std::fs::remove_dir_all(pre);
        let _ = std::fs::remove_dir_all(site);
    }

    #[test]
    fn wp_config_one_level_up_and_password_never_leaves() {
        let pre = d("up-sys");
        server(&pre, "/var/lib/mysql", &["wp_up"]);
        let base = d("up");
        w(&base, "wp-config.php", "<?php\ndefine('DB_NAME','wp_up');define('DB_HOST','localhost');define('DB_PASSWORD','TopSecretPw');\n");
        let site = base.join("public_html");
        w(&site, "wp-settings.php", "<?php");
        assert_eq!(wp_db_state_in(&site, pre.to_str().unwrap()), "ok");
        // the result is a fixed word, nothing of the file
        assert!(["ok", "missing", "unknown"].contains(&wp_db_state_in(&site, pre.to_str().unwrap())));
        let _ = std::fs::remove_dir_all(pre);
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn wp_big_or_special_config_is_unknown() {
        let pre = d("big-sys");
        server(&pre, "/var/lib/mysql", &[]);
        let site = d("big-site");
        w(&site, "wp-settings.php", "<?php");
        let f = std::fs::File::create(site.join("wp-config.php")).unwrap();
        f.set_len(300 << 10).unwrap();
        assert_eq!(wp_db_state_in(&site, pre.to_str().unwrap()), "unknown");
        std::fs::remove_file(site.join("wp-config.php")).unwrap();
        let c = std::ffi::CString::new(site.join("wp-config.php").to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let t = std::time::Instant::now();
        assert_eq!(wp_db_state_in(&site, pre.to_str().unwrap()), "unknown");
        assert!(t.elapsed().as_secs() < 2);
        let _ = std::fs::remove_dir_all(pre);
        let _ = std::fs::remove_dir_all(site);
    }
}
