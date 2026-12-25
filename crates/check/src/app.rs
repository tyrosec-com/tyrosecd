//! Detection of web applications in the webroots (CMS, shops, frameworks) with version and the
//! application's media/upload and cache folders.
//!
//! Read only and bounded: directories are walked to a limited depth with a limited number of
//! entries, symbolic links are never followed during the walk, large trees (`vendor`,
//! `node_modules`, caches, uploads) are skipped. Files are read only if they are small regular
//! files (non-blocking open, so a FIFO never blocks).
//!
//! WordPress with WooCommerce is reported as two entries with the same root: `WordPress` and
//! `WooCommerce` (the shop entry carries the WooCommerce version and the same media/cache folders).

use std::io::Read;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, Default)]
pub struct App {
    /// WordPress | WooCommerce | Magento | Shopware | Shopware 5 | PrestaShop | JTL-Shop | Laravel | Symfony |
    /// TYPO3 | Contao | Joomla | Drupal | Nextcloud | ownCloud | Roundcube | Next.js | Nuxt
    pub kind: String,
    #[serde(default)]
    pub version: String,
    pub root: String,
    /// Upload/media folders (PHP never belongs there); only existing ones
    #[serde(default)]
    pub media: Vec<String>,
    /// Folders with many legitimate changes (caches, generated code); only existing ones
    #[serde(default)]
    pub cache: Vec<String>,
    /// Plugins/modules/themes of the app (WordPress, Magento app/code, Shopware custom/plugins, PrestaShop modules,
    /// Drupal contrib, TYPO3 extensions, Joomla extensions, Nextcloud/ownCloud apps; see `plugins.rs`)
    #[serde(default)]
    pub plugins: Vec<crate::plugins::Plugin>,
    /// Drupal only: the installation is finished (`sites/*/settings.php` holds a database name). `None` = not
    /// determined (other apps, older agents). A finished site answers the installer with 403; a site that is
    /// still being set up legitimately answers it with 200.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed: Option<bool>,
    /// Magento only: `community` (Open Source) | `enterprise` (Adobe Commerce) from the Composer package names; `None` if unknown
    /// (no lock, Mage-OS). The version already carries the patch level (`2.4.7-p3`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edition: Option<String>,
    /// Where `version` comes from (Laravel, Symfony, Next.js, Nuxt; plan A4): `lock` (composer.lock) | `installed`
    /// (`vendor/composer/installed.json`) | `file` (framework source file) | `node_modules` (installed npm package) |
    /// `range` (only the range from package.json, NOT an installed version). `None` = other apps, older agents.
    /// The central only matches exact installed versions against vulnerability data.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_src: Option<String>,
    /// Shopware only: the security plugin `SwagPlatformSecurity` (A2-2); `None` = plugin not there / not Shopware / older agents
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security_plugin: Option<crate::appextra::SecurityPlugin>,
    /// WordPress only: `ok` | `missing` | `unknown` – the database named in `wp-config.php` exists in the local server's data folder (A2-3)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub db_state: Option<String>,
    /// 0.9.21: host names of the websites whose document root is this app (from the web server configuration: `server_name`/`ServerName`
    /// + `ServerAlias` of the `server`/`VirtualHost` block with this `root`), at most 10 of at most 253 characters. Empty = unknown.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vhosts: Vec<String>,
}

/// Maximum walk depth below a webroot
const MAX_DEPTH: usize = 4;
/// Maximum directory entries visited per webroot
const MAX_ENTRIES: usize = 20_000;
/// Maximum number of reported apps
const MAX_APPS: usize = 200;
/// Size limit for files read during detection/checks
pub const SMALL: u64 = 1 << 20;
/// Larger limit for lock files
const LOCK: u64 = 16 << 20;

/// Directories never descended into while looking for apps
const SKIP: &[&str] = &[
    "vendor", "node_modules", ".git", "var", "cache", "uploads", "media", "pub", "storage", "wp-content", ".next", ".nuxt",
    "generated", "fileadmin", "typo3temp", "sites", "files", "images", "img", "data", "tmp", "logs", "log", "backup", "backups",
];

/// Docroot names whose parent is usually the application root
const DOCROOT_NAMES: &[&str] = &["public", "pub", "web", "htdocs"];

/// Reads a small regular file (non-blocking open, at most `limit` bytes; `None` otherwise).
/// Symbolic links are followed (shared configuration of deploy tools), but only to a regular file.
pub fn read_small(p: &Path, limit: u64) -> Option<String> {
    use std::os::unix::fs::OpenOptionsExt;
    let m = std::fs::metadata(p).ok()?;
    if !m.is_file() || m.len() > limit {
        return None;
    }
    let f = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC).open(p).ok()?;
    if !f.metadata().ok()?.is_file() {
        return None;
    }
    let mut buf = Vec::new();
    f.take(limit + 1).read_to_end(&mut buf).ok()?;
    if buf.len() as u64 > limit {
        return None;
    }
    Some(String::from_utf8_lossy(&buf).into_owned())
}

/// First `n` bytes of a regular file (non-blocking open, symbolic links followed)
pub fn read_head(p: &Path, n: u64) -> Option<String> {
    use std::os::unix::fs::OpenOptionsExt;
    if !std::fs::metadata(p).ok()?.is_file() {
        return None;
    }
    let f = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC).open(p).ok()?;
    if !f.metadata().ok()?.is_file() {
        return None;
    }
    let mut buf = Vec::new();
    f.take(n).read_to_end(&mut buf).ok()?;
    Some(String::from_utf8_lossy(&buf).into_owned())
}

fn is_file(p: &Path) -> bool {
    std::fs::metadata(p).map(|m| m.is_file()).unwrap_or(false)
}

fn is_dir(p: &Path) -> bool {
    std::fs::metadata(p).map(|m| m.is_dir()).unwrap_or(false)
}

fn lock_json(root: &Path) -> Option<serde_json::Value> {
    serde_json::from_str(&read_small(&root.join("composer.lock"), LOCK)?).ok()
}

/// Version of the first matching package in `composer.lock`
pub fn composer_version(root: &Path, pkgs: &[&str]) -> String {
    let Some(v) = lock_json(root) else { return String::new() };
    lock_version(&v, pkgs).unwrap_or_default()
}

/// Version of a package from `vendor/composer/installed.json` (Composer 2: `{"packages": […]}`, Composer 1: a list)
fn installed_version(root: &Path, pkgs: &[&str]) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(&read_small(&root.join("vendor/composer/installed.json"), LOCK)?).ok()?;
    let list = if v.is_array() { &v } else { &v["packages"] };
    for p in list.as_array()? {
        if pkgs.contains(&p["name"].as_str().unwrap_or("")) {
            let ver = p["version"].as_str().unwrap_or("").trim_start_matches('v');
            return Some(ver.to_string()).filter(|v| !v.is_empty());
        }
    }
    None
}

fn lock_version(v: &serde_json::Value, pkgs: &[&str]) -> Option<String> {
    for p in v["packages"].as_array().into_iter().flatten() {
        if pkgs.contains(&p["name"].as_str().unwrap_or("")) {
            return Some(p["version"].as_str().unwrap_or("").trim_start_matches('v').to_string());
        }
    }
    None
}

/// Text after `marker` (skipping `= ' " , (` and spaces), digits and dots only
pub fn grep_version(file: &Path, marker: &str) -> String {
    let Some(s) = read_small(file, SMALL) else { return String::new() };
    version_after(&s, marker)
}

pub fn version_after(s: &str, marker: &str) -> String {
    s.find(marker)
        .map(|i| {
            s[i + marker.len()..]
                .trim_start_matches([' ', '\t', '=', '>', '\'', '"', ',', '('])
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-')
                .collect::<String>()
        })
        .filter(|v| v.starts_with(|c: char| c.is_ascii_digit()))
        .unwrap_or_default()
}

/// Version from package.json of an installed npm package, else the (cleaned) range from the app's package.json
fn npm_version(root: &Path, pkg: &str, manifest: &serde_json::Value) -> String {
    if let Some(v) = read_small(&root.join("node_modules").join(pkg).join("package.json"), SMALL)
        .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
        .and_then(|v| v["version"].as_str().map(str::to_string))
    {
        return v;
    }
    let spec = manifest["dependencies"][pkg].as_str().or_else(|| manifest["devDependencies"][pkg].as_str()).unwrap_or("");
    let v: String = spec.trim_start_matches(['^', '~', '=', '>', '<', ' ', 'v']).chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-').collect();
    if v.starts_with(|c: char| c.is_ascii_digit()) { v } else { String::new() }
}

/// Like `npm_version`, plus where the version comes from: `node_modules` (installed package, also the standalone/server
/// bundles of Next.js and Nuxt), `range` (only package.json's range), `""` (none). Plan A4.
fn npm_version_src(root: &Path, pkg: &str, manifest: &serde_json::Value) -> (String, &'static str) {
    let nm = |base: &str| {
        read_small(&root.join(base).join(pkg).join("package.json"), SMALL)
            .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
            .and_then(|v| v["version"].as_str().map(str::to_string))
            .filter(|v| v.starts_with(|c: char| c.is_ascii_digit()))
    };
    for base in ["node_modules", ".next/standalone/node_modules", ".output/server/node_modules"] {
        if let Some(v) = nm(base) {
            return (v, "node_modules");
        }
    }
    let v = npm_version(root, pkg, manifest);
    if v.is_empty() { (v, "") } else { (v, "range") }
}

/// Existing folders among `rel` below `root`
fn existing(root: &Path, rel: &[&str]) -> Vec<String> {
    rel.iter().map(|r| root.join(r)).filter(|p| is_dir(p)).map(|p| p.to_string_lossy().into_owned()).collect()
}

fn app(kind: &str, version: String, root: &Path, media: &[&str], cache: &[&str]) -> App {
    let plugins = crate::plugins::collect(kind, root);
    App { kind: kind.into(), version, root: root.to_string_lossy().into_owned(), media: existing(root, media), cache: existing(root, cache), plugins, installed: None, edition: None, version_src: None, security_plugin: None, db_state: None, vhosts: Vec::new() }
}

fn wp_version(root: &Path) -> String {
    let s = read_small(&root.join("wp-includes/version.php"), SMALL).unwrap_or_default();
    s.lines().find_map(|l| l.trim().strip_prefix("$wp_version")).map(|r| version_after(r, "")).unwrap_or_default()
}

fn joomla_version(root: &Path) -> String {
    if let Some(s) = read_small(&root.join("administrator/manifests/files/joomla.xml"), SMALL) {
        if let Some(i) = s.find("<version>") {
            let v = version_after(&s[i..], "<version>");
            if !v.is_empty() {
                return v;
            }
        }
    }
    let s = read_small(&root.join("libraries/src/Version.php"), SMALL).unwrap_or_default();
    let part = |k: &str| version_after(&s, k);
    let (a, b, c) = (part("MAJOR_VERSION"), part("MINOR_VERSION"), part("PATCH_VERSION"));
    if a.is_empty() {
        return String::new();
    }
    let base = format!("{a}.{}.{}", if b.is_empty() { "0" } else { &b }, if c.is_empty() { "0" } else { &c });
    // pre-release stage (`EXTRA_VERSION = 'rc1'`): the central matches release candidates only as "possible" (plan A7, 3.3)
    let extra = joomla_extra(&s);
    if extra.is_empty() { base } else { format!("{base}-{extra}") }
}

/// `EXTRA_VERSION = 'rc1'` of libraries/src/Version.php (lower case, letters/digits/dots, at most 16 characters; empty if none)
fn joomla_extra(s: &str) -> String {
    let Some(i) = s.find("EXTRA_VERSION") else { return String::new() };
    let r = s[i + "EXTRA_VERSION".len()..].trim_start_matches([' ', '\t', '=']);
    let Some(r) = r.strip_prefix(['\'', '"']) else { return String::new() };
    r.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '.').take(16).collect::<String>().to_ascii_lowercase()
}

fn typo3_version(root: &Path, from_lock: String) -> String {
    for base in [root.to_path_buf(), root.join("public")] {
        let v = grep_version(&base.join("typo3/sysext/core/Classes/Information/Typo3Version.php"), "VERSION");
        if !v.is_empty() {
            return v;
        }
        let v = grep_version(&base.join("typo3/sysext/core/ext_emconf.php"), "'version'");
        if !v.is_empty() {
            return v;
        }
    }
    from_lock
}

/// Drupal: is the installation finished? True if a `sites/<site>/settings.php` assigns `$databases` with a non-empty
/// `'database' => '…'` outside of comments (the shipped template only has it inside a comment block). Only the
/// answer is reported, never a value from the file.
fn drupal_installed(root: &Path) -> bool {
    let Ok(rd) = std::fs::read_dir(root.join("sites")) else { return false };
    for e in rd.flatten().take(50) {
        // many sites keep the database in `settings.local.php` (included from `settings.php`)
        for f in ["settings.php", "settings.local.php"] {
            if read_small(&e.path().join(f), SMALL).is_some_and(|s| settings_has_database(&s)) {
                return true;
            }
        }
    }
    false
}

fn settings_has_database(s: &str) -> bool {
    let mut in_block = false;
    let mut dbs = false;
    for l in s.lines() {
        let t = l.trim();
        if in_block {
            in_block = !t.contains("*/");
            continue;
        }
        if t.starts_with("/*") {
            in_block = !t.contains("*/");
            continue;
        }
        if t.starts_with("//") || t.starts_with('#') || t.starts_with('*') {
            continue;
        }
        dbs |= t.contains("$databases");
        if dbs {
            if let Some(i) = t.find("'database'") {
                let r = t[i + "'database'".len()..].trim_start_matches([' ', '\t', '=', '>']);
                if let Some(q) = r.chars().next().filter(|c| *c == '\'' || *c == '"') {
                    if r[1..].split(q).next().is_some_and(|n| !n.trim().is_empty()) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

/// `$vendor = '…';` of Nextcloud's/ownCloud's `version.php` (lower case)
fn php_vendor(s: &str) -> Option<String> {
    let i = s.find("$vendor")?;
    let r = s[i + "$vendor".len()..].trim_start_matches([' ', '\t', '=']);
    let q = r.chars().next().filter(|c| *c == '\'' || *c == '"')?;
    r[1..].split(q).next().map(|v| v.trim().to_ascii_lowercase())
}

/// Nextcloud data directory from config/config.php (`'datadirectory' => '…'`), default `<root>/data`
fn nextcloud_data(root: &Path) -> Vec<String> {
    let conf = read_small(&root.join("config/config.php"), SMALL).unwrap_or_default();
    let dir = conf
        .find("'datadirectory'")
        .and_then(|i| {
            let r = conf[i + "'datadirectory'".len()..].trim_start_matches([' ', '\t', '=', '>']);
            let q = r.chars().next().filter(|c| *c == '\'' || *c == '"')?;
            r[1..].split(q).next().map(str::to_string)
        })
        .filter(|d| d.starts_with('/'))
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("data"));
    if is_dir(&dir) { vec![dir.to_string_lossy().into_owned()] } else { vec![] }
}

/// B5.3: version of Roundcube from `define('RCMAIL_VERSION', '1.6.9');` in `program/include/iniset.php` (all release
/// tarballs 1.3-1.7 checked; git checkouts say `1.6-git`, the central does not match those). Without the constant: the
/// first release line of the changelog (`## Release 1.6.9` / `RELEASE 1.3.17`).
fn roundcube_version(root: &Path) -> String {
    let v = grep_version(&root.join("program/include/iniset.php"), "RCMAIL_VERSION");
    if !v.is_empty() {
        return v;
    }
    for f in ["CHANGELOG.md", "CHANGELOG"] {
        if let Some(h) = read_head(&root.join(f), 4096) {
            for l in h.lines().take(40) {
                let t = l.trim_start_matches('#').trim();
                if t.get(..8).is_some_and(|h| h.eq_ignore_ascii_case("release ")) {
                    let v = version_after(&t[7..], " ");
                    if !v.is_empty() {
                        return v;
                    }
                }
            }
        }
    }
    String::new()
}

/// Fixed places of package-managed web applications that no webroot configuration may lead to (Debian `roundcube-core`:
/// `/usr/share/roundcube`; EPEL: `/usr/share/roundcubemail`; Arch/Alpine: `/usr/share/webapps/…`) – one `detect_dir`
/// per entry (a few `stat` calls, no walk)
pub const EXTRA_ROOTS: &[&str] = &[
    "/usr/share/roundcube", "/usr/share/roundcubemail", "/usr/share/webapps/roundcube", "/usr/share/webapps/roundcubemail",
    "/var/www/roundcube", "/var/www/html/roundcube",
];

/// Apps in one directory (WordPress with WooCommerce: two entries)
pub fn detect_dir(p: &Path) -> Vec<App> {
    let j = |r: &str| p.join(r);
    let mut out = Vec::new();
    // composer.lock parsed once per folder
    let lk = if is_file(&j("composer.lock")) { lock_json(p) } else { None };
    // version from composer.lock, without lock from `vendor/composer/installed.json` (the installed state)
    let cv = |pkgs: &[&str]| {
        lk.as_ref().and_then(|v| lock_version(v, pkgs)).or_else(|| installed_version(p, pkgs)).unwrap_or_default()
    };
    // like `cv`, plus the source (`lock` | `installed`)
    let cv_src = |pkgs: &[&str]| -> (String, Option<&'static str>) {
        if let Some(v) = lk.as_ref().and_then(|v| lock_version(v, pkgs)).filter(|v| !v.is_empty()) {
            return (v, Some("lock"));
        }
        match installed_version(p, pkgs) {
            Some(v) => (v, Some("installed")),
            None => (String::new(), None),
        }
    };
    let lock_has = |pkgs: &[&str]| lk.as_ref().map(|v| lock_version(v, pkgs).is_some()).unwrap_or(false);
    if is_file(&j("bin/magento")) && (is_file(&j("app/etc/env.php")) || is_file(&j("app/etc/di.xml"))) {
        let v = cv(&["magento/product-community-edition", "magento/product-enterprise-edition", "magento/magento2-base"]);
        let mut a = app("Magento", v, p, &["pub/media"], &["var/cache", "var/page_cache", "generated"]);
        // edition from the lock (or `vendor/composer/installed.json`); Mage-OS packages carry another version scheme → unknown
        a.edition = if !cv(&["magento/product-enterprise-edition"]).is_empty() {
            Some("enterprise".into())
        } else if !cv(&["magento/product-community-edition", "magento/magento2-base"]).is_empty() {
            Some("community".into())
        } else {
            None
        };
        out.push(a);
    } else if is_dir(&j("vendor/shopware/core")) || is_dir(&j("vendor/shopware/platform")) {
        let v = cv(&["shopware/core", "shopware/platform"]);
        let mut a = app("Shopware", v, p, &["public/media", "public/thumbnail"], &["var/cache"]);
        a.security_plugin = crate::appextra::shopware_security_plugin(p);
        out.push(a);
    } else if is_file(&j("engine/Shopware/Application.php")) {
        let mut v = grep_version(&j("engine/Shopware/Application.php"), "VERSION");
        if v.is_empty() {
            v = cv(&["shopware/shopware"]);
        }
        out.push(app("Shopware 5", v, p, &["media"], &["var/cache", "web/cache"]));
    } else if is_file(&j("classes/PrestaShopAutoload.php")) || (is_file(&j("config/settings.inc.php")) && is_dir(&j("classes"))) {
        let mut v = grep_version(&j("app/AppKernel.php"), "VERSION");
        if v.is_empty() {
            v = grep_version(&j("config/settings.inc.php"), "_PS_VERSION_");
        }
        out.push(app("PrestaShop", v, p, &["img", "upload", "download"], &["var/cache", "cache"]));
    } else if is_file(&j("includes/config.JTL-Shop.ini.php")) || is_file(&j("includes/defines_inc.php")) {
        let v = grep_version(&j("includes/defines_inc.php"), "APPLICATION_VERSION");
        out.push(app("JTL-Shop", v, p, &["mediafiles", "bilder", "media"], &["templates_c"]));
    } else if is_dir(&j("vendor/contao/core-bundle")) || lock_has(&["contao/core-bundle"]) {
        let v = cv(&["contao/core-bundle", "contao/contao"]);
        out.push(app("Contao", v, p, &["files"], &["var/cache", "assets/images", "public/assets/images", "web/assets/images"]));
    } else if is_dir(&j("typo3/sysext/core")) || is_dir(&j("public/typo3/sysext/core")) || is_dir(&j("vendor/typo3/cms-core")) || lock_has(&["typo3/cms-core"]) {
        out.push(app("TYPO3", typo3_version(p, cv(&["typo3/cms-core"])), p, &["fileadmin", "public/fileadmin"], &["typo3temp", "public/typo3temp", "var/cache"]));
    } else if is_file(&j("artisan")) && (is_dir(&j("vendor/laravel/framework")) || lock_has(&["laravel/framework"])) {
        let (mut v, mut src) = cv_src(&["laravel/framework"]);
        if v.is_empty() {
            // no lock and no installed.json: the framework's own source file (`const VERSION = '11.31.0';`, dev checkouts say `11.x-dev`)
            v = grep_version(&j("vendor/laravel/framework/src/Illuminate/Foundation/Application.php"), "const VERSION =");
            src = if v.is_empty() { None } else { Some("file") };
        }
        let mut a = app("Laravel", v, p, &["storage/app/public", "public/storage"], &["storage/framework", "bootstrap/cache"]);
        a.version_src = src.map(str::to_string);
        out.push(a);
    } else if is_file(&j("bin/console")) && (is_dir(&j("vendor/symfony/framework-bundle")) || lock_has(&["symfony/framework-bundle"])) {
        let (mut v, mut src) = cv_src(&["symfony/framework-bundle"]);
        if v.is_empty() {
            // `Kernel::VERSION` of symfony/http-kernel (`public const VERSION = '6.4.13';`)
            v = grep_version(&j("vendor/symfony/http-kernel/Kernel.php"), "const VERSION =");
            src = if v.is_empty() { None } else { Some("file") };
        }
        let mut a = app("Symfony", v, p, &["public/uploads"], &["var/cache"]);
        a.version_src = src.map(str::to_string);
        out.push(a);
    } else if is_file(&j("core/lib/Drupal.php")) {
        let v = grep_version(&j("core/lib/Drupal.php"), "const VERSION");
        let mut a = app("Drupal", v, p, &["sites/default/files"], &["sites/default/files/php", "sites/default/files/css", "sites/default/files/js"]);
        a.installed = Some(drupal_installed(p));
        out.push(a);
    } else if is_file(&j("includes/bootstrap.inc")) && is_file(&j("modules/system/system.module")) {
        // Drupal 7 (end of life): define('VERSION', '7.x');
        let v = grep_version(&j("includes/bootstrap.inc"), "define('VERSION'");
        let mut a = app("Drupal", v, p, &["sites/default/files"], &["sites/default/files/php", "sites/default/files/css", "sites/default/files/js"]);
        a.installed = Some(drupal_installed(p));
        out.push(a);
    } else if is_file(&j("libraries/src/Version.php")) || is_file(&j("administrator/manifests/files/joomla.xml")) {
        out.push(app("Joomla", joomla_version(p), p, &["images"], &["cache", "administrator/cache"]));
    } else if is_file(&j("version.php")) && (is_file(&j("occ")) || is_dir(&j("lib/private"))) {
        let vp = read_small(&j("version.php"), SMALL).unwrap_or_default();
        let v = version_after(&vp, "$OC_VersionString");
        // ownCloud and Nextcloud share the file layout; `$vendor = 'owncloud'` tells them apart (without it: Nextcloud)
        let kind = if php_vendor(&vp).as_deref() == Some("owncloud") { "ownCloud" } else { "Nextcloud" };
        let mut a = app(kind, v, p, &[], &[]);
        a.media = nextcloud_data(p);
        out.push(a);
    } else if is_file(&j("wp-includes/version.php")) && (is_file(&j("wp-settings.php")) || is_file(&j("wp-load.php"))) {
        let media = ["wp-content/uploads"];
        let cache = ["wp-content/cache"];
        let mut wpa = app("WordPress", wp_version(p), p, &media, &cache);
        wpa.db_state = Some(crate::appextra::wp_db_state(p).to_string());
        out.push(wpa);
        let woo = j("wp-content/plugins/woocommerce/woocommerce.php");
        if is_file(&woo) {
            out.push(app("WooCommerce", grep_version(&woo, "Version:"), p, &media, &cache));
        }
    } else if is_file(&j("program/include/iniset.php")) && is_dir(&j("program/lib/Roundcube")) {
        // B5.3: Roundcube Webmail (tarball, Composer, Debian/EPEL package). Plugins belong to B3 (`plugins::collect` knows none).
        let v = roundcube_version(p);
        let mut a = app("Roundcube", v, p, &[], &["temp", "logs"]);
        a.version_src = Some("file".to_string()).filter(|_| !a.version.is_empty());
        out.push(a);
    } else if let Some(m) = read_small(&j("package.json"), SMALL).and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok()) {
        let has = |name: &str| !m["dependencies"][name].is_null() || !m["devDependencies"][name].is_null();
        if has("next") && is_dir(&j(".next")) {
            let (v, src) = npm_version_src(p, "next", &m);
            let mut a = app("Next.js", v, p, &["public/uploads"], &[".next/cache"]);
            a.version_src = Some(src).filter(|s| !s.is_empty()).map(str::to_string);
            out.push(a);
        } else if has("nuxt") && (is_dir(&j(".nuxt")) || is_dir(&j(".output"))) {
            let (v, src) = npm_version_src(p, "nuxt", &m);
            let mut a = app("Nuxt", v, p, &["public/uploads"], &[".nuxt", "node_modules/.cache"]);
            a.version_src = Some(src).filter(|s| !s.is_empty()).map(str::to_string);
            out.push(a);
        }
    }
    out
}

/// Apps in the webroots: the webroot itself, folders below it (depth ≤ 4) and – for docroots named
/// `public`/`pub`/`web`/`htdocs` – the folder above it. Duplicates (same kind and root) are removed.
pub fn detect(webroots: &[String]) -> Vec<App> {
    detect_with(webroots, EXTRA_ROOTS)
}

/// `detect` with explicit fixed roots (tests)
pub fn detect_with(webroots: &[String], extras: &[&str]) -> Vec<App> {
    let mut out: Vec<App> = Vec::new();
    let push = |out: &mut Vec<App>, found: Vec<App>| {
        for a in found {
            if out.len() < MAX_APPS && !out.iter().any(|b| b.kind == a.kind && b.root == a.root) {
                out.push(a);
            }
        }
    };
    for w in webroots {
        let wp = Path::new(w.trim_end_matches('/'));
        if wp.as_os_str().is_empty() || wp == Path::new("/") {
            continue;
        }
        // app root above the docroot (e.g. Laravel/Symfony/Shopware with `public`, Magento with `pub`)
        if let (Some(name), Some(parent)) = (wp.file_name().map(|n| n.to_string_lossy().into_owned()), wp.parent()) {
            if DOCROOT_NAMES.contains(&name.as_str()) && parent.components().count() > 2 {
                let found = detect_dir(parent);
                if !found.is_empty() {
                    push(&mut out, found);
                    continue;
                }
            }
        }
        let mut seen = 0usize;
        let mut it = walkdir::WalkDir::new(wp).max_depth(MAX_DEPTH).follow_links(false).into_iter();
        while let Some(e) = it.next() {
            let Ok(e) = e else { continue };
            seen += 1;
            if seen > MAX_ENTRIES {
                break;
            }
            if !e.file_type().is_dir() {
                continue;
            }
            if e.depth() > 0 && SKIP.contains(&e.file_name().to_string_lossy().as_ref()) {
                it.skip_current_dir();
                continue;
            }
            let found = detect_dir(e.path());
            if !found.is_empty() {
                push(&mut out, found);
                it.skip_current_dir();
            }
        }
    }
    // B5.3: package-managed Roundcube at fixed places (no walk: one directory check per entry)
    for r in extras {
        let p = Path::new(r);
        if is_dir(&p.join("program/lib/Roundcube")) {
            // the same installation can already be known under another root (Debian: `/var/lib/roundcube` links to `/usr/share/roundcube`)
            let canon = |a: &App| std::fs::canonicalize(Path::new(&a.root).join("program/include/iniset.php")).ok();
            let fresh: Vec<App> = detect_dir(p)
                .into_iter()
                .filter(|a| a.kind == "Roundcube" && !out.iter().any(|b| b.kind == "Roundcube" && canon(b).is_some() && canon(b) == canon(a)))
                .collect();
            push(&mut out, fresh);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn w(root: &Path, rel: &str, content: &str) {
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, content).unwrap();
    }
    fn d(root: &Path, rel: &str) {
        std::fs::create_dir_all(root.join(rel)).unwrap();
    }
    fn lock(pkg: &str, ver: &str) -> String {
        format!(r#"{{"packages":[{{"name":"psr/log","version":"3.0.0"}},{{"name":"{pkg}","version":"{ver}"}}]}}"#)
    }
    fn one(root: &Path) -> App {
        let v = detect(&[root.to_string_lossy().into_owned()]);
        assert_eq!(v.len(), 1, "{v:?}");
        v.into_iter().next().unwrap()
    }
    fn rel(a: &[String], root: &Path) -> Vec<String> {
        a.iter().map(|p| p.strip_prefix(&format!("{}/", root.display())).unwrap_or(p).to_string()).collect()
    }

    #[test]
    fn wordpress_and_woocommerce() {
        let t = tempfile::tempdir().unwrap();
        let r = t.path().join("site");
        w(&r, "wp-includes/version.php", "<?php\n$wp_version = '6.7.1';\n");
        w(&r, "wp-settings.php", "<?php");
        w(&r, "wp-content/plugins/woocommerce/woocommerce.php", "/**\n * Plugin Name: WooCommerce\n * Version: 9.4.2\n */");
        d(&r, "wp-content/uploads");
        let v = detect(&[t.path().to_string_lossy().into_owned()]);
        assert_eq!(v.len(), 2, "{v:?}");
        assert_eq!((v[0].kind.as_str(), v[0].version.as_str()), ("WordPress", "6.7.1"));
        assert_eq!((v[1].kind.as_str(), v[1].version.as_str()), ("WooCommerce", "9.4.2"));
        assert_eq!(v[0].root, v[1].root);
        assert_eq!(rel(&v[0].media, &r), vec!["wp-content/uploads"]);
        assert!(v[0].cache.is_empty(), "only existing folders");
    }

    #[test]
    fn drupal_installed_flag() {
        let t = tempfile::tempdir().unwrap();
        let r = t.path().join("site");
        w(&r, "core/lib/Drupal.php", "<?php class Drupal {
  const VERSION = '10.3.6';
}");
        // fresh: only the template with the example inside a comment
        w(&r, "sites/default/settings.php", "<?php
/**
 * @code
 * $databases['default']['default'] = [
 *   'database' => 'databasename',
 * ];
 */
");
        assert_eq!(one(t.path()).installed, Some(false));
        w(&r, "sites/default/settings.php", "<?php
$databases['default']['default'] = array (
  'database' => 'drupal',
  'driver' => 'mysql',
);
");
        assert_eq!(one(t.path()).installed, Some(true));
        // empty name
        w(&r, "sites/default/settings.php", "<?php
$databases['default']['default'] = array (
  'database' => '',
);
");
        assert_eq!(one(t.path()).installed, Some(false));
        // database in settings.local.php
        w(&r, "sites/default/settings.local.php", "<?php
$databases['default']['default'] = ['database' => \"d\"];
");
        assert_eq!(one(t.path()).installed, Some(true));
        // the value never appears in the serialised entry
        assert!(!serde_json::to_string(&one(t.path())).unwrap().contains("\"d\"
"));
    }

    #[test]
    fn no_installed_flag_for_other_apps() {
        let t = tempfile::tempdir().unwrap();
        let r = t.path().join("shop");
        w(&r, "bin/magento", "x");
        w(&r, "app/etc/env.php", "<?php return [];");
        assert_eq!(one(t.path()).installed, None);
        assert!(!serde_json::to_string(&one(t.path())).unwrap().contains("installed"));
    }

    #[test]
    fn version_from_installed_json_without_lock() {
        let t = tempfile::tempdir().unwrap();
        let r = t.path().join("c");
        d(&r, "vendor/contao/core-bundle");
        w(&r, "vendor/composer/installed.json", r#"{"packages":[{"name":"contao/core-bundle","version":"5.3.4"}]}"#);
        assert_eq!((one(t.path()).kind.as_str(), one(t.path()).version.as_str()), ("Contao", "5.3.4"));
        let t2 = tempfile::tempdir().unwrap();
        let r2 = t2.path().join("s");
        d(&r2, "vendor/shopware/core");
        w(&r2, "vendor/composer/installed.json", r#"[{"name":"shopware/core","version":"v6.6.1.0"}]"#); // guard:ok
        assert_eq!((one(t2.path()).kind.as_str(), one(t2.path()).version.as_str()), ("Shopware", "6.6.1.0")); // guard:ok
    }

    #[test]
    fn owncloud_is_not_labelled_nextcloud() {
        for (vendor, kind) in [("owncloud", "ownCloud"), ("nextcloud", "Nextcloud"), ("", "Nextcloud")] {
            let t = tempfile::tempdir().unwrap();
            let r = t.path().join("cloud");
            let v = if vendor.is_empty() { String::new() } else { format!("$vendor = '{vendor}';
") };
            w(&r, "version.php", &format!("<?php
$OC_Version = array(10,11,0,3);
$OC_VersionString = '10.11.0';
{v}"));
            w(&r, "occ", "#!/usr/bin/env php");
            d(&r, "lib/private");
            let a = one(t.path());
            assert_eq!((a.kind.as_str(), a.version.as_str()), (kind, "10.11.0"), "{vendor}");
        }
    }

    #[test]
    fn magento_edition_enterprise_and_unknown() {
        let t = tempfile::tempdir().unwrap();
        let r = t.path().join("shop");
        w(&r, "bin/magento", "x");
        w(&r, "app/etc/env.php", "<?php return [];");
        w(&r, "composer.lock", &lock("magento/product-enterprise-edition", "2.4.6-p5"));
        let a = one(t.path());
        assert_eq!((a.version.as_str(), a.edition.as_deref()), ("2.4.6-p5", Some("enterprise")));
        // Mage-OS: another version scheme, neither version nor edition (no wrong NVD match)
        let t2 = tempfile::tempdir().unwrap();
        let r2 = t2.path().join("shop");
        w(&r2, "bin/magento", "x");
        w(&r2, "app/etc/env.php", "<?php return [];");
        w(&r2, "composer.lock", &lock("mage-os/product-community-edition", "2.0.0"));
        let a = one(t2.path());
        assert_eq!((a.version.as_str(), a.edition.as_deref()), ("", None));
        assert!(!serde_json::to_string(&a).unwrap().contains("edition"));
    }

    #[test]
    fn magento() {
        let t = tempfile::tempdir().unwrap();
        let r = t.path().join("shop");
        w(&r, "bin/magento", "#!/usr/bin/env php");
        w(&r, "app/etc/env.php", "<?php return [];");
        w(&r, "composer.lock", &lock("magento/product-community-edition", "2.4.7-p3"));
        d(&r, "pub/media");
        d(&r, "var/cache");
        d(&r, "generated");
        let a = one(t.path());
        assert_eq!((a.kind.as_str(), a.version.as_str()), ("Magento", "2.4.7-p3"));
        assert_eq!(a.edition.as_deref(), Some("community"));
        assert_eq!(rel(&a.media, &r), vec!["pub/media"]);
        assert_eq!(rel(&a.cache, &r), vec!["var/cache", "generated"]);
    }

    #[test]
    fn shopware_6_via_docroot_parent() {
        let t = tempfile::tempdir().unwrap();
        let r = t.path().join("www/shop");
        d(&r, "vendor/shopware/core");
        w(&r, "composer.lock", &lock("shopware/core", "v6.6.8.2")); // guard:ok (version, not an address)
        d(&r, "public/media");
        d(&r, "public/thumbnail");
        d(&r, "var/cache");
        // webroot is the docroot `public` (web server configuration)
        let v = detect(&[r.join("public").to_string_lossy().into_owned()]);
        assert_eq!(v.len(), 1, "{v:?}");
        assert_eq!((v[0].kind.as_str(), v[0].version.as_str(), v[0].root.as_str()), ("Shopware", "6.6.8.2", r.to_str().unwrap())); // guard:ok
        assert_eq!(rel(&v[0].media, &r), vec!["public/media", "public/thumbnail"]);
    }

    #[test]
    fn shopware_5_prestashop_jtl() {
        let t = tempfile::tempdir().unwrap();
        w(&t.path().join("sw5"), "engine/Shopware/Application.php", "<?php class Application { const VERSION = '5.7.19'; }");
        w(&t.path().join("ps"), "classes/PrestaShopAutoload.php", "<?php");
        w(&t.path().join("ps"), "app/AppKernel.php", "<?php class AppKernel { const VERSION = '8.1.7'; }");
        d(&t.path().join("ps"), "img");
        w(&t.path().join("jtl"), "includes/defines_inc.php", "<?php define('APPLICATION_VERSION', '5.3.1');");
        d(&t.path().join("jtl"), "templates_c");
        let mut v = detect(&[t.path().to_string_lossy().into_owned()]);
        v.sort_by(|a, b| a.kind.cmp(&b.kind));
        let got: Vec<(&str, &str)> = v.iter().map(|a| (a.kind.as_str(), a.version.as_str())).collect();
        assert_eq!(got, vec![("JTL-Shop", "5.3.1"), ("PrestaShop", "8.1.7"), ("Shopware 5", "5.7.19")]);
        assert_eq!(v[0].cache.len(), 1);
        assert_eq!(v[1].media.len(), 1);
    }

    #[test]
    fn laravel() {
        let t = tempfile::tempdir().unwrap();
        let r = t.path();
        w(r, "artisan", "#!/usr/bin/env php");
        w(r, "composer.lock", &lock("laravel/framework", "v11.31.0"));
        d(r, "storage/app/public");
        d(r, "storage/framework");
        d(r, "bootstrap/cache");
        let a = one(r);
        assert_eq!((a.kind.as_str(), a.version.as_str()), ("Laravel", "11.31.0"));
        assert_eq!(rel(&a.media, r), vec!["storage/app/public"]);
        assert_eq!(rel(&a.cache, r), vec!["storage/framework", "bootstrap/cache"]);
    }

    #[test]
    fn symfony_but_not_for_shopware_or_laravel() {
        let t = tempfile::tempdir().unwrap();
        let r = t.path();
        w(r, "bin/console", "#!/usr/bin/env php");
        w(r, "composer.lock", &lock("symfony/framework-bundle", "v7.1.5"));
        d(r, "var/cache");
        let a = one(r);
        assert_eq!((a.kind.as_str(), a.version.as_str()), ("Symfony", "7.1.5"));
        d(r, "vendor/shopware/core");
        assert_eq!(one(r).kind, "Shopware");
        let t2 = tempfile::tempdir().unwrap();
        w(t2.path(), "bin/console", "");
        w(t2.path(), "artisan", "");
        w(t2.path(), "composer.lock", r#"{"packages":[{"name":"laravel/framework","version":"v10.0.0"},{"name":"symfony/framework-bundle","version":"v6.4.0"}]}"#);
        assert_eq!(one(t2.path()).kind, "Laravel");
    }

    #[test]
    fn typo3_classic_and_composer() {
        let t = tempfile::tempdir().unwrap();
        let r = t.path().join("classic");
        w(&r, "typo3/sysext/core/Classes/Information/Typo3Version.php", "<?php final class Typo3Version { protected const VERSION = '12.4.22'; }");
        d(&r, "fileadmin");
        d(&r, "typo3temp");
        let a = one(&r);
        assert_eq!((a.kind.as_str(), a.version.as_str()), ("TYPO3", "12.4.22"));
        assert_eq!((a.media.len(), a.cache.len()), (1, 1));
        let c = t.path().join("composer");
        w(&c, "composer.lock", &lock("typo3/cms-core", "v13.4.1"));
        d(&c, "public/fileadmin");
        let a = one(&c);
        assert_eq!((a.kind.as_str(), a.version.as_str()), ("TYPO3", "13.4.1"));
        assert_eq!(rel(&a.media, &c), vec!["public/fileadmin"]);
    }

    #[test]
    fn contao() {
        let t = tempfile::tempdir().unwrap();
        let r = t.path();
        w(r, "composer.lock", &lock("contao/core-bundle", "5.3.10"));
        w(r, "bin/console", "");
        d(r, "files");
        d(r, "assets/images");
        let a = one(r);
        assert_eq!((a.kind.as_str(), a.version.as_str()), ("Contao", "5.3.10"));
        assert_eq!(rel(&a.cache, r), vec!["assets/images"]);
    }

    #[test]
    fn joomla_extra_version_is_appended_only_without_manifest() {
        let t = tempfile::tempdir().unwrap();
        let v = |root: &Path, extra: &str| {
            w(root, "libraries/src/Version.php", &format!("<?php final class Version {{
 public const MAJOR_VERSION = 6;
 public const MINOR_VERSION = 0;
 public const PATCH_VERSION = 0;
 public const EXTRA_VERSION = {extra};
}}"));
        };
        let rc = t.path().join("rc");
        v(&rc, "'RC1'");
        assert_eq!(one(&rc).version, "6.0.0-rc1");
        let fin = t.path().join("final");
        v(&fin, "''");
        assert_eq!(one(&fin).version, "6.0.0");
        let dev = t.path().join("dev");
        v(&dev, "'dev'");
        assert_eq!(one(&dev).version, "6.0.0-dev");
        // without the constant at all (older releases) and with an unquoted value: no suffix
        let none = t.path().join("none");
        w(&none, "libraries/src/Version.php", "<?php final class Version {
 public const MAJOR_VERSION = 5;
 public const MINOR_VERSION = 4;
 public const PATCH_VERSION = 2;
}");
        assert_eq!(one(&none).version, "5.4.2");
        let bare = t.path().join("bare");
        v(&bare, "rc1");
        assert_eq!(one(&bare).version, "6.0.0");
        // the manifest wins
        let both = t.path().join("both");
        v(&both, "'rc1'");
        w(&both, "administrator/manifests/files/joomla.xml", "<extension><version>6.0.0</version></extension>");
        assert_eq!(one(&both).version, "6.0.0");
    }

    #[test]
    fn joomla_drupal_nextcloud() {
        let t = tempfile::tempdir().unwrap();
        let j = t.path().join("joomla");
        w(&j, "administrator/manifests/files/joomla.xml", "<extension><name>files_joomla</name><version>5.2.1</version></extension>");
        d(&j, "images");
        d(&j, "administrator/cache");
        let a = one(&j);
        assert_eq!((a.kind.as_str(), a.version.as_str(), a.media.len(), a.cache.len()), ("Joomla", "5.2.1", 1, 1));
        let j4 = t.path().join("joomla4");
        w(&j4, "libraries/src/Version.php", "<?php final class Version {\n public const MAJOR_VERSION = 4;\n public const MINOR_VERSION = 4;\n public const PATCH_VERSION = 9;\n}");
        assert_eq!(one(&j4).version, "4.4.9");
        let dr = t.path().join("drupal");
        w(&dr, "core/lib/Drupal.php", "<?php class Drupal {\n  const VERSION = '10.3.6';\n}");
        d(&dr, "sites/default/files");
        let a = one(&dr);
        assert_eq!((a.kind.as_str(), a.version.as_str(), a.media.len()), ("Drupal", "10.3.6", 1));
        let d7 = t.path().join("drupal7");
        w(&d7, "includes/bootstrap.inc", "<?php
/** doc */
define('VERSION', '7.98');
");
        w(&d7, "modules/system/system.module", "<?php");
        let a = one(&d7);
        assert_eq!((a.kind.as_str(), a.version.as_str()), ("Drupal", "7.98"));
        let nc = t.path().join("nextcloud");
        let data = t.path().join("ncdata");
        d(&data, "");
        w(&nc, "version.php", "<?php\n$OC_Version = array(30,0,2,1);\n$OC_VersionString = '30.0.2';\n");
        w(&nc, "occ", "#!/usr/bin/env php");
        w(&nc, "config/config.php", &format!("<?php\n$CONFIG = array (\n  'datadirectory' => '{}',\n);", data.display()));
        let a = one(&nc);
        assert_eq!((a.kind.as_str(), a.version.as_str()), ("Nextcloud", "30.0.2"));
        assert_eq!(a.media, vec![data.to_string_lossy().into_owned()]);
    }

    #[test]
    fn nextjs_and_nuxt() {
        let t = tempfile::tempdir().unwrap();
        let n = t.path().join("next");
        w(&n, "package.json", r#"{"dependencies":{"next":"^14.2.3","react":"18.3.1"}}"#);
        d(&n, ".next/cache");
        let a = one(&n);
        assert_eq!((a.kind.as_str(), a.version.as_str()), ("Next.js", "14.2.3"));
        assert_eq!(rel(&a.cache, &n), vec![".next/cache"]);
        w(&n, "node_modules/next/package.json", r#"{"name":"next","version":"14.2.15"}"#);
        assert_eq!(one(&n).version, "14.2.15");
        let x = t.path().join("nuxt");
        w(&x, "package.json", r#"{"devDependencies":{"nuxt":"~3.13.0"}}"#);
        d(&x, ".nuxt");
        let a = one(&x);
        assert_eq!((a.kind.as_str(), a.version.as_str()), ("Nuxt", "3.13.0"));
        // package.json without a build folder: not an app (just a frontend toolchain)
        let y = t.path().join("plain");
        w(&y, "package.json", r#"{"dependencies":{"next":"14.0.0"}}"#);
        assert!(detect(&[y.to_string_lossy().into_owned()]).is_empty());
    }

    /// Plan A4: Laravel/Symfony without composer.lock (from installed.json, then from the framework's own source file)
    /// and where the version comes from (`version_src`)
    #[test]
    fn framework_versions_without_lock_and_their_source() {
        let t = tempfile::tempdir().unwrap();
        // Laravel: only the source file → version_src = file
        let l = t.path().join("l");
        w(&l, "artisan", "#!/usr/bin/env php");
        w(&l, "vendor/laravel/framework/src/Illuminate/Foundation/Application.php", "<?php
class Application {
    const VERSION = '11.31.0';
}");
        let a = one(&l);
        assert_eq!((a.kind.as_str(), a.version.as_str(), a.version_src.as_deref()), ("Laravel", "11.31.0", Some("file")));
        // installed.json (Composer 2 and Composer 1) wins over the source file
        w(&l, "vendor/composer/installed.json", r#"{"packages":[{"name":"laravel/framework","version":"v11.30.0"}]}"#);
        let a = one(&l);
        assert_eq!((a.version.as_str(), a.version_src.as_deref()), ("11.30.0", Some("installed")));
        w(&l, "vendor/composer/installed.json", r#"[{"name":"laravel/framework","version":"v10.48.1"}]"#);
        assert_eq!(one(&l).version, "10.48.1");
        // the lock wins over both
        w(&l, "composer.lock", &lock("laravel/framework", "v11.31.0"));
        assert_eq!(one(&l).version_src.as_deref(), Some("lock"));
        // development checkout: the agent reports it as it is; the central drops `11.x-dev`
        let dev = t.path().join("dev");
        w(&dev, "artisan", "");
        w(&dev, "vendor/laravel/framework/src/Illuminate/Foundation/Application.php", "<?php
    const VERSION = '11.x-dev';");
        assert_eq!(one(&dev).version, "11.x-dev");
        // source file missing / directory instead of a file / too large: no version, no error
        let none = t.path().join("none");
        w(&none, "artisan", "");
        d(&none, "vendor/laravel/framework");
        let a = one(&none);
        assert_eq!((a.version.as_str(), a.version_src.as_deref()), ("", None));
        let dir = t.path().join("dir");
        w(&dir, "artisan", "");
        d(&dir, "vendor/laravel/framework/src/Illuminate/Foundation/Application.php");
        assert_eq!(one(&dir).version, "");
        let big = t.path().join("big");
        w(&big, "artisan", "");
        w(&big, "vendor/laravel/framework/src/Illuminate/Foundation/Application.php", &format!("const VERSION = '11.0.0';{}", " ".repeat(2 << 20)));
        assert_eq!(one(&big).version, "");
        // Symfony: Kernel.php of http-kernel
        let s = t.path().join("s");
        w(&s, "bin/console", "");
        w(&s, "vendor/symfony/framework-bundle/composer.json", "{}");
        w(&s, "vendor/symfony/http-kernel/Kernel.php", "<?php
abstract class Kernel {
    public const VERSION = '6.4.13';
    public const VERSION_ID = 60413;
}");
        let a = one(&s);
        assert_eq!((a.kind.as_str(), a.version.as_str(), a.version_src.as_deref()), ("Symfony", "6.4.13", Some("file")));
        // other apps carry no version_src
        let j = t.path().join("j");
        w(&j, "administrator/manifests/files/joomla.xml", "<extension><version>5.2.1</version></extension>");
        assert_eq!(one(&j).version_src, None);
    }

    /// Plan A4: Next.js/Nuxt – only an installed package counts as an exact version; a range from package.json is marked `range`
    #[test]
    fn npm_version_source() {
        let t = tempfile::tempdir().unwrap();
        let n = t.path().join("next");
        w(&n, "package.json", r#"{"dependencies":{"next":"^14.2.3"}}"#);
        d(&n, ".next/cache");
        let a = one(&n);
        assert_eq!((a.version.as_str(), a.version_src.as_deref()), ("14.2.3", Some("range")), "the shown version stays as before");
        w(&n, ".next/standalone/node_modules/next/package.json", r#"{"name":"next","version":"14.2.15"}"#);
        let a = one(&n);
        assert_eq!((a.version.as_str(), a.version_src.as_deref()), ("14.2.15", Some("node_modules")));
        w(&n, "node_modules/next/package.json", r#"{"name":"next","version":"14.2.20"}"#);
        assert_eq!(one(&n).version, "14.2.20", "node_modules first");
        let x = t.path().join("nuxt");
        w(&x, "package.json", r#"{"devDependencies":{"nuxt":"~3.13.0"}}"#);
        d(&x, ".output");
        assert_eq!(one(&x).version_src.as_deref(), Some("range"));
        w(&x, ".output/server/node_modules/nuxt/package.json", r#"{"name":"nuxt","version":"3.13.2"}"#);
        let a = one(&x);
        assert_eq!((a.version.as_str(), a.version_src.as_deref()), ("3.13.2", Some("node_modules")));
        // neither node_modules nor a usable range: no version, no source
        let y = t.path().join("y");
        w(&y, "package.json", r#"{"dependencies":{"next":"latest"}}"#);
        d(&y, ".next");
        let a = one(&y);
        assert_eq!((a.version.as_str(), a.version_src.as_deref()), ("", None));
    }

    #[test]
    fn walk_is_bounded_and_skips_symlinks() {
        let t = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        w(outside.path(), "artisan", "");
        w(outside.path(), "composer.lock", &lock("laravel/framework", "v11.0.0"));
        d(t.path(), "a");
        std::os::unix::fs::symlink(outside.path(), t.path().join("a/link")).unwrap();
        // inside node_modules / too deep: not searched
        w(&t.path().join("x/node_modules/pkg"), "artisan", "");
        w(&t.path().join("x/node_modules/pkg"), "composer.lock", &lock("laravel/framework", "v11.0.0"));
        let deep = t.path().join("1/2/3/4/5");
        w(&deep, "artisan", "");
        w(&deep, "composer.lock", &lock("laravel/framework", "v11.0.0"));
        assert!(detect(&[t.path().to_string_lossy().into_owned()]).is_empty());
    }

    #[test]
    fn duplicates_removed() {
        let t = tempfile::tempdir().unwrap();
        let r = t.path().join("app");
        w(&r, "artisan", "");
        w(&r, "composer.lock", &lock("laravel/framework", "v11.0.0"));
        d(&r, "public");
        let v = detect(&[t.path().to_string_lossy().into_owned(), r.join("public").to_string_lossy().into_owned()]);
        assert_eq!(v.len(), 1, "{v:?}");
    }

    #[test]
    fn fifo_is_not_read() {
        let t = tempfile::tempdir().unwrap();
        let f = t.path().join("fifo");
        let c = std::ffi::CString::new(f.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        assert!(read_small(&f, SMALL).is_none());
    }

    // ---- B5.3 Roundcube ----

    fn roundcube_tree(root: &Path, iniset: &str) {
        w(root, "program/include/iniset.php", iniset);
        d(root, "program/lib/Roundcube");
    }

    #[test]
    fn roundcube_versions_of_real_tarballs() {
        // the lines are taken from the release tarballs 1.3.17, 1.4.15, 1.5.10, 1.6.11, 1.7.7 (checked 11.12.2026)
        for v in ["1.3.17", "1.4.15", "1.5.10", "1.6.11", "1.7.7", "1.6.9"] {
            let t = tempfile::tempdir().unwrap();
            roundcube_tree(t.path(), &format!("<?php\n\n// application constants\ndefine('RCMAIL_VERSION', '{v}');\ndefine('RCMAIL_START', microtime(true));\n"));
            let a = one(t.path());
            assert_eq!((a.kind.as_str(), a.version.as_str(), a.version_src.as_deref()), ("Roundcube", v, Some("file")), "{v}");
            assert!(a.plugins.is_empty() && a.media.is_empty());
        }
    }

    #[test]
    fn roundcube_git_checkout_keeps_text_version() {
        let t = tempfile::tempdir().unwrap();
        roundcube_tree(t.path(), "<?php\ndefine('RCMAIL_VERSION', '1.6-git');\n");
        assert_eq!(one(t.path()).version, "1.6-git");
    }

    #[test]
    fn roundcube_cache_folders_only_when_present() {
        let t = tempfile::tempdir().unwrap();
        roundcube_tree(t.path(), "<?php\ndefine('RCMAIL_VERSION', '1.6.9');\n");
        d(t.path(), "temp");
        d(t.path(), "logs");
        let a = one(t.path());
        assert_eq!(rel(&a.cache, t.path()), vec!["temp", "logs"]);
        let t2 = tempfile::tempdir().unwrap();
        roundcube_tree(t2.path(), "<?php\ndefine('RCMAIL_VERSION', '1.6.9');\n");
        assert!(one(t2.path()).cache.is_empty());
    }

    #[test]
    fn roundcube_changelog_fallback() {
        let t = tempfile::tempdir().unwrap();
        roundcube_tree(t.path(), "<?php\n// no constant here\n");
        w(t.path(), "CHANGELOG.md", "# Changelog Roundcube Webmail\n\n## Release 1.6.9\n\n- x\n");
        assert_eq!(one(t.path()).version, "1.6.9");
        let t2 = tempfile::tempdir().unwrap();
        roundcube_tree(t2.path(), "<?php\n");
        w(t2.path(), "CHANGELOG", "CHANGELOG Roundcube Webmail\n===========================\n\nRELEASE 1.3.17\n----------\n");
        assert_eq!(one(t2.path()).version, "1.3.17");
        // no source for a version: empty (the central shows "version unknown", no CVE matching)
        let t3 = tempfile::tempdir().unwrap();
        roundcube_tree(t3.path(), "<?php\n");
        let a = one(t3.path());
        assert_eq!((a.version.as_str(), a.version_src.as_deref()), ("", None));
    }

    #[test]
    fn roundcube_negative_signatures() {
        // iniset.php alone is no Roundcube
        let t = tempfile::tempdir().unwrap();
        w(t.path(), "program/include/iniset.php", "<?php define('RCMAIL_VERSION', '1.6.9');");
        assert!(detect_with(&[t.path().to_string_lossy().into_owned()], &[]).is_empty());
        // a WordPress folder stays WordPress
        let t = tempfile::tempdir().unwrap();
        w(t.path(), "wp-includes/version.php", "<?php\n$wp_version = '6.5.2';");
        w(t.path(), "wp-settings.php", "");
        let v = detect_with(&[t.path().to_string_lossy().into_owned()], &[]);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].kind, "WordPress");
        // a huge iniset.php: not read (limit), app known without version, nothing hangs
        let t = tempfile::tempdir().unwrap();
        roundcube_tree(t.path(), &format!("<?php\n{}define('RCMAIL_VERSION', '1.6.9');", "// x\n".repeat(300_000)));
        assert_eq!(one(t.path()).version, "");
        // FIFO as iniset.php: no signature, no block
        let t = tempfile::tempdir().unwrap();
        d(t.path(), "program/include");
        d(t.path(), "program/lib/Roundcube");
        let c = std::ffi::CString::new(t.path().join("program/include/iniset.php").to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        assert!(detect_with(&[t.path().to_string_lossy().into_owned()], &[]).is_empty());
    }

    #[test]
    fn roundcube_package_layout_via_extra_roots() {
        // Debian: /usr/share/roundcube with `config` -> /etc/roundcube; no webroot leads there
        let t = tempfile::tempdir().unwrap();
        let share = t.path().join("usr/share/roundcube");
        roundcube_tree(&share, "<?php\ndefine('RCMAIL_VERSION', '1.6.5');\n");
        w(t.path(), "etc/roundcube/config.inc.php", "<?php\n");
        std::os::unix::fs::symlink(t.path().join("etc/roundcube"), share.join("config")).unwrap();
        let other = tempfile::tempdir().unwrap();
        let v = detect_with(&[other.path().to_string_lossy().into_owned()], &[share.to_str().unwrap(), "/nonexistent/roundcube"]);
        assert_eq!(v.len(), 1, "{v:?}");
        assert_eq!((v[0].kind.as_str(), v[0].version.as_str()), ("Roundcube", "1.6.5"));
        // webroot and extra root pointing at the same app: one entry
        let v = detect_with(&[share.parent().unwrap().to_string_lossy().into_owned()], &[share.to_str().unwrap()]);
        assert_eq!(v.len(), 1, "{v:?}");
        // an app of another kind at an extra root is not taken over
        let t = tempfile::tempdir().unwrap();
        w(t.path(), "wp-includes/version.php", "<?php\n$wp_version = '6.5.2';");
        w(t.path(), "wp-settings.php", "");
        assert!(detect_with(&[], &[t.path().to_str().unwrap()]).is_empty());
    }

    #[test]
    fn roundcube_debian_docroot_and_share_are_one_app() {
        let t = tempfile::tempdir().unwrap();
        let share = t.path().join("usr/share/roundcube");
        roundcube_tree(&share, "<?php\ndefine('RCMAIL_VERSION', '1.6.5');\n");
        let doc = t.path().join("var/lib/roundcube");
        d(&doc, "public_html");
        std::os::unix::fs::symlink(share.join("program"), doc.join("program")).unwrap();
        let v = detect_with(&[doc.to_string_lossy().into_owned()], &[share.to_str().unwrap()]);
        assert_eq!(v.len(), 1, "{v:?}");
        assert_eq!(v[0].version, "1.6.5");
    }
}
