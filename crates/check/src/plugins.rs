//! Plugins, modules and themes of detected apps (inventory field `apps[].plugins`):
//! WordPress plugins and themes, Magento `app/code/<Vendor>/<Module>`, Shopware `custom/plugins/*`,
//! PrestaShop `modules/*`, Drupal contrib modules/themes (`*.info.yml`), TYPO3 extensions (`vendor/composer/installed.json`,
//! `typo3conf/ext`), Joomla extensions (manifest XML), Nextcloud/ownCloud apps (`appinfo/info.xml`).
//! Read only and bounded (one folder level, small file heads, a time budget per app).
//!
//! The WooCommerce entry of a WordPress root carries no plugins (they are listed once, under WordPress).

use std::path::Path;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::app::{read_head, read_small, SMALL};

/// Maximum plugins per app
const MAX_PLUGINS: usize = 1000;
/// Maximum folder entries read per plugin folder
const MAX_ENTRIES: usize = 5000;
/// Bytes read from a file head (plugin headers)
const HEAD: u64 = 8192;
/// Maximum extensions per app for Drupal, TYPO3 and Joomla (plan B3; WordPress & co. keep `MAX_PLUGINS`)
const MAX_EXT: usize = 400;
/// Maximum Nextcloud/ownCloud apps
const MAX_CLOUD: usize = 300;
/// Maximum folders read per extension type (Joomla)
const MAX_DIRS: usize = 300;
/// Time budget for the extension scan of one app (stops the scan, keeps what was found)
const BUDGET: Duration = Duration::from_secs(2);
/// Head of a Drupal `*.info.yml` / Joomla manifest / Nextcloud `info.xml`
const YML_HEAD: u64 = 16 * 1024;
const XML_HEAD: u64 = 32 * 1024;
const CLOUD_HEAD: u64 = 64 * 1024;
/// `vendor/composer/installed.json` larger than this is not read
const INSTALLED_MAX: u64 = 8 << 20;

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, Default)]
pub struct Plugin {
    /// slug (WordPress, PrestaShop), Composer name or `Vendor_Module` (Magento), Composer name (Shopware)
    pub name: String,
    #[serde(default)]
    pub version: String,
    /// author / vendor, if known
    #[serde(default)]
    pub vendor: String,
    /// absolute folder of the plugin
    pub path: String,
    /// wp-plugin | wp-theme | magento-appcode | shopware-custom | prestashop-module | drupal-module | drupal-theme |
    /// typo3-ext | joomla-ext | nextcloud-app | owncloud-app
    pub source: String,
    /// Drupal: project name; TYPO3: Composer name (only if known); Joomla: element (`com_foo`, `plg_system_bar`);
    /// Nextcloud/ownCloud: app id. Empty for the older sources and when unknown.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub id: String,
    /// Drupal: module | theme | profile; TYPO3: composer | classic; Joomla: component | module | plugin | template | package
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub kind: String,
    /// Nextcloud/ownCloud: display name from `info.xml` (the advisories use display names)
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub title: String,
}

fn cap(s: &str) -> String {
    s.trim().chars().filter(|c| !c.is_control()).take(128).collect()
}

/// Sub folders (no symbolic links), sorted
fn subdirs(dir: &Path) -> Vec<(String, std::path::PathBuf)> {
    let Ok(rd) = std::fs::read_dir(dir) else { return vec![] };
    let mut v: Vec<(String, std::path::PathBuf)> = rd
        .flatten()
        .take(MAX_ENTRIES)
        .filter(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false))
        .map(|e| (e.file_name().to_string_lossy().into_owned(), e.path()))
        .filter(|(n, _)| !n.starts_with('.'))
        .collect();
    v.sort();
    v
}

/// Value of a WordPress-style header line (`Version: 1.2`, ` * Author: X`)
pub fn header(head: &str, key: &str) -> Option<String> {
    head.lines().find_map(|l| {
        let t = l.trim_start_matches([' ', '\t', '*', '/', '#', '@']);
        let (k, v) = t.split_once(':')?;
        (k.trim().eq_ignore_ascii_case(key)).then(|| cap(v.trim_end_matches("*/")))
    })
}

fn wp_plugin(slug: &str, dir: &Path) -> Option<Plugin> {
    let Ok(rd) = std::fs::read_dir(dir) else { return None };
    let mut php: Vec<String> = rd.flatten().take(MAX_ENTRIES).map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.ends_with(".php")).collect();
    php.sort();
    for n in php.iter().take(100) {
        let Some(h) = read_head(&dir.join(n), HEAD) else { continue };
        if header(&h, "Plugin Name").is_some() {
            return Some(Plugin {
                name: slug.into(),
                version: header(&h, "Version").unwrap_or_default(),
                vendor: header(&h, "Author").unwrap_or_default(),
                path: dir.to_string_lossy().into_owned(),
                source: "wp-plugin".into(),
                ..Default::default()
            });
        }
    }
    None
}

fn wp_theme(slug: &str, dir: &Path) -> Option<Plugin> {
    let h = read_head(&dir.join("style.css"), HEAD)?;
    Some(Plugin {
        name: slug.into(),
        version: header(&h, "Version").unwrap_or_default(),
        vendor: header(&h, "Author").unwrap_or_default(),
        path: dir.to_string_lossy().into_owned(),
        source: "wp-theme".into(),
        ..Default::default()
    })
}

fn composer_json(dir: &Path) -> Option<serde_json::Value> {
    serde_json::from_str(&read_small(&dir.join("composer.json"), SMALL)?).ok()
}

/// Attribute value `attr="…"` in an XML fragment
fn xml_attr(s: &str, attr: &str) -> Option<String> {
    let i = s.find(&format!("{attr}=\""))? + attr.len() + 2;
    s[i..].split('"').next().map(cap)
}

/// Text of `<tag>…</tag>` (CDATA removed)
fn xml_text(s: &str, tag: &str) -> Option<String> {
    let i = s.find(&format!("<{tag}>"))? + tag.len() + 2;
    let v = s[i..].split(&format!("</{tag}>")).next()?;
    Some(cap(v.trim().trim_start_matches("<![CDATA[").trim_end_matches("]]>")))
}

fn magento_module(vendor: &str, module: &str, dir: &Path) -> Plugin {
    let xml = read_small(&dir.join("etc/module.xml"), SMALL).unwrap_or_default();
    let cj = composer_json(dir);
    let name = cj.as_ref().and_then(|c| c["name"].as_str().map(cap)).or_else(|| xml_attr(&xml, "name")).unwrap_or_else(|| format!("{vendor}_{module}"));
    let version = cj.as_ref().and_then(|c| c["version"].as_str().map(cap)).or_else(|| xml_attr(&xml, "setup_version")).unwrap_or_default();
    Plugin { name, version, vendor: vendor.into(), path: dir.to_string_lossy().into_owned(), source: "magento-appcode".into(), ..Default::default() }
}

fn shopware_plugin(slug: &str, dir: &Path) -> Plugin {
    let cj = composer_json(dir);
    let name = cj.as_ref().and_then(|c| c["name"].as_str().map(cap)).unwrap_or_else(|| slug.to_string());
    let mut version = cj.as_ref().and_then(|c| c["version"].as_str().map(cap)).unwrap_or_default();
    if version.is_empty() {
        // Shopware 5 plugins: plugin.xml
        version = read_small(&dir.join("plugin.xml"), SMALL).and_then(|x| xml_text(&x, "version")).unwrap_or_default();
    }
    let vendor = name.split_once('/').map(|(v, _)| v.to_string()).unwrap_or_default();
    Plugin { name, version, vendor, path: dir.to_string_lossy().into_owned(), source: "shopware-custom".into(), ..Default::default() }
}

/// `$this->prop = '…';` (first assignment with a string literal)
fn php_prop(src: &str, prop: &str) -> Option<String> {
    let pat = format!("$this->{prop}");
    src.match_indices(&pat).find_map(|(i, _)| {
        let r = src[i + pat.len()..].trim_start().strip_prefix('=')?.trim_start();
        let q = r.chars().next().filter(|c| *c == '\'' || *c == '"')?;
        r[1..].split(q).next().map(cap)
    })
}

fn prestashop_module(slug: &str, dir: &Path) -> Option<Plugin> {
    let main = read_small(&dir.join(format!("{slug}.php")), 2 * SMALL);
    let xml = read_small(&dir.join("config.xml"), SMALL);
    if main.is_none() && xml.is_none() {
        return None;
    }
    let src = main.unwrap_or_default();
    let xml = xml.unwrap_or_default();
    Some(Plugin {
        name: slug.into(),
        version: php_prop(&src, "version").or_else(|| xml_text(&xml, "version")).unwrap_or_default(),
        vendor: php_prop(&src, "author").or_else(|| xml_text(&xml, "author")).unwrap_or_default(),
        path: dir.to_string_lossy().into_owned(),
        source: "prestashop-module".into(),
        ..Default::default()
    })
}

/// Text of `<tag>…</tag>` or `<tag attr="…">…</tag>` (first occurrence; CDATA removed); `<tagname>` does not match `<tag>`
fn xml_text_any(s: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}");
    let mut from = 0;
    while let Some(i) = s[from..].find(&open) {
        let at = from + i + open.len();
        let rest = &s[at..];
        match rest.chars().next() {
            Some('>') | Some(' ') | Some('\t') | Some('\n') | Some('\r') => {
                let gt = rest.find('>')?;
                if rest[..gt].ends_with('/') {
                    return None;
                }
                let v = rest[gt + 1..].split(&format!("</{tag}>")).next()?;
                return Some(cap(v.trim().trim_start_matches("<![CDATA[").trim_end_matches("]]>")));
            }
            _ => from = at,
        }
    }
    None
}

/// Value of a top-level `key: value` line of a Drupal `*.info.yml` (quotes and trailing comments removed)
fn info_yml(src: &str, key: &str) -> Option<String> {
    src.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        if k != key {
            return None;
        }
        let v = v.trim();
        let v = match v.chars().next() {
            Some(q @ ('\'' | '"')) => v[1..].split(q).next().unwrap_or("").to_string(),
            _ => v.split(" #").next().unwrap_or("").trim().to_string(),
        };
        Some(cap(&v))
    })
}

/// Drupal extension folder `<dir>` (`<dir>/<folder>.info.yml`, else the first `*.info.yml` with a `project:` line).
/// `need_project`: folders outside `contrib` count only if the info file names a `project` (packaged by drupal.org).
fn drupal_ext(folder: &str, dir: &Path, default_kind: &str, need_project: bool) -> Option<Plugin> {
    let direct = read_head(&dir.join(format!("{folder}.info.yml")), YML_HEAD);
    let src = match direct {
        Some(s) => s,
        None => {
            let rd = std::fs::read_dir(dir).ok()?;
            let mut names: Vec<String> = rd.flatten().take(200).map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.ends_with(".info.yml")).collect();
            names.sort();
            names.iter().filter_map(|n| read_head(&dir.join(n), YML_HEAD)).find(|s| info_yml(s, "project").is_some())?
        }
    };
    info_yml(&src, "name")?;
    let project = info_yml(&src, "project").unwrap_or_default();
    if need_project && project.is_empty() {
        return None;
    }
    let kind = match info_yml(&src, "type").as_deref() {
        Some("theme") => "theme",
        Some("profile") => "profile",
        Some("module") => "module",
        _ => default_kind,
    };
    let id = if project.is_empty() { folder.to_string() } else { project };
    Some(Plugin {
        name: id.clone(),
        version: info_yml(&src, "version").unwrap_or_default(),
        path: dir.to_string_lossy().into_owned(),
        source: if kind == "theme" { "drupal-theme" } else { "drupal-module" }.into(),
        id,
        kind: kind.into(),
        ..Default::default()
    })
}

fn drupal_plugins(root: &Path, t0: Instant) -> Vec<Plugin> {
    let mut out: Vec<Plugin> = Vec::new();
    // (folder below the site root, default type)
    let mut bases: Vec<(std::path::PathBuf, &str)> = vec![
        (root.join("modules"), "module"),
        (root.join("themes"), "theme"),
        (root.join("profiles"), "profile"),
    ];
    // older multisite / shared layouts: sites/<site>/modules, sites/<site>/themes
    for (_, sdir) in subdirs(&root.join("sites")).into_iter().take(50) {
        bases.push((sdir.join("modules"), "module"));
        bases.push((sdir.join("themes"), "theme"));
    }
    for (base, dk) in bases {
        for (name, d) in subdirs(&base) {
            if t0.elapsed() > BUDGET || out.len() >= MAX_EXT {
                return out;
            }
            match name.as_str() {
                // own code: no source to compare with
                "custom" => {}
                "contrib" => {
                    for (n, dd) in subdirs(&d) {
                        if t0.elapsed() > BUDGET || out.len() >= MAX_EXT {
                            return out;
                        }
                        out.extend(drupal_ext(&n, &dd, dk, false));
                    }
                }
                _ => out.extend(drupal_ext(&name, &d, dk, true)),
            }
        }
    }
    out
}

/// `'version' => '1.2.3'` of a TYPO3 `ext_emconf.php`
fn emconf_version(src: &str) -> Option<String> {
    src.lines().find_map(|l| {
        let i = l.find("'version'").or_else(|| l.find("\"version\""))?;
        let r = l[i + 9..].trim_start().strip_prefix("=>")?.trim_start();
        let q = r.chars().next().filter(|c| *c == '\'' || *c == '"')?;
        r[1..].split(q).next().map(cap)
    })
}

fn typo3_plugins(root: &Path, t0: Instant) -> Vec<Plugin> {
    let mut out: Vec<Plugin> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    // Composer mode: vendor/composer/installed.json (v1: list, v2: {"packages": [...]}); the project folder may sit above the docroot
    let mut roots = vec![root.to_path_buf()];
    if let (Some(par), Some(n)) = (root.parent(), root.file_name().and_then(|n| n.to_str())) {
        if matches!(n, "public" | "web" | "htdocs" | "pub") {
            roots.push(par.to_path_buf());
        }
    }
    for r in &roots {
        let Some(src) = read_small(&r.join("vendor/composer/installed.json"), INSTALLED_MAX) else { continue };
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&src) else { continue };
        let list = v["packages"].as_array().or_else(|| v.as_array());
        for p in list.into_iter().flatten() {
            if t0.elapsed() > BUDGET || out.len() >= MAX_EXT {
                return out;
            }
            if p["type"].as_str() != Some("typo3-cms-extension") {
                continue;
            }
            let Some(name) = p["name"].as_str().map(|n| cap(n).to_lowercase()).filter(|n| n.contains('/')) else { continue };
            if !seen.insert(name.clone()) {
                continue;
            }
            out.push(Plugin {
                vendor: name.split_once('/').map(|(v, _)| v.to_string()).unwrap_or_default(),
                version: p["version"].as_str().map(|s| cap(s.trim_start_matches('v'))).unwrap_or_default(),
                path: r.join("vendor").join(&name).to_string_lossy().into_owned(),
                source: "typo3-ext".into(),
                id: name.clone(),
                kind: "composer".into(),
                name,
                ..Default::default()
            });
        }
    }
    // classic mode: typo3conf/ext/<key>/ext_emconf.php (+ composer.json for the Composer name)
    for base in [root.join("typo3conf/ext"), root.join("public/typo3conf/ext")] {
        for (key, dir) in subdirs(&base) {
            if t0.elapsed() > BUDGET || out.len() >= MAX_EXT {
                return out;
            }
            let Some(em) = read_head(&dir.join("ext_emconf.php"), YML_HEAD) else { continue };
            let cj = composer_json(&dir);
            let cname = cj.as_ref().and_then(|c| c["name"].as_str().map(|n| cap(n).to_lowercase())).filter(|n| n.contains('/'));
            if let Some(n) = &cname {
                if !seen.insert(n.clone()) {
                    continue; // already listed from installed.json
                }
            }
            let version = emconf_version(&em).or_else(|| cj.as_ref().and_then(|c| c["version"].as_str().map(cap))).unwrap_or_default();
            out.push(Plugin {
                vendor: cname.as_deref().and_then(|n| n.split_once('/')).map(|(v, _)| v.to_string()).unwrap_or_default(),
                version,
                path: dir.to_string_lossy().into_owned(),
                source: "typo3-ext".into(),
                id: cname.unwrap_or_default(),
                kind: "classic".into(),
                name: key,
                ..Default::default()
            });
        }
    }
    out
}

/// Joomla core extensions (author "Joomla! Project") are not listed: about a hundred entries without use
fn joomla_core(author: &str) -> bool {
    let a = author.to_ascii_lowercase();
    a.contains("joomla! project") || a.contains("joomla project") || a.contains("open source matters")
}

fn joomla_manifest(file: &Path, element: &str, kind: &str, dir: &Path) -> Option<Plugin> {
    let x = read_head(file, XML_HEAD)?;
    if !x.contains("<extension") && !x.contains("<install") {
        return None;
    }
    let author = xml_text_any(&x, "author").unwrap_or_default();
    if joomla_core(&author) {
        return None;
    }
    Some(Plugin {
        name: element.to_string(),
        version: xml_text_any(&x, "version").unwrap_or_default(),
        vendor: author,
        path: dir.to_string_lossy().into_owned(),
        source: "joomla-ext".into(),
        id: element.to_string(),
        kind: kind.into(),
        ..Default::default()
    })
}

/// Manifest of an extension folder: `<name without prefix>.xml`, else `<folder>.xml`
fn joomla_find(dir: &Path, element: &str, bare: &str, element_kind: &str) -> Option<Plugin> {
    for n in [format!("{bare}.xml"), format!("{element}.xml")] {
        if let Some(p) = joomla_manifest(&dir.join(&n), element, element_kind, dir) {
            return Some(p);
        }
    }
    None
}

fn joomla_plugins(root: &Path, t0: Instant) -> Vec<Plugin> {
    let mut out: Vec<Plugin> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let push = |out: &mut Vec<Plugin>, seen: &mut std::collections::HashSet<String>, p: Option<Plugin>| {
        if let Some(p) = p {
            if seen.insert(p.id.clone()) {
                out.push(p);
            }
        }
    };
    let over = |out: &Vec<Plugin>| t0.elapsed() > BUDGET || out.len() >= MAX_EXT;
    // components (administrator first, then the site side for the rest)
    for base in ["administrator/components", "components"] {
        for (n, d) in subdirs(&root.join(base)).into_iter().take(MAX_DIRS) {
            if over(&out) {
                return out;
            }
            if let Some(bare) = n.strip_prefix("com_") {
                push(&mut out, &mut seen, joomla_find(&d, &n, bare, "component"));
            }
        }
    }
    // modules (site and administrator)
    for base in ["modules", "administrator/modules"] {
        for (n, d) in subdirs(&root.join(base)).into_iter().take(MAX_DIRS) {
            if over(&out) {
                return out;
            }
            if let Some(bare) = n.strip_prefix("mod_") {
                push(&mut out, &mut seen, joomla_find(&d, &n, bare, "module"));
            }
        }
    }
    // plugins/<group>/<name>/<name>.xml
    for (group, gd) in subdirs(&root.join("plugins")).into_iter().take(MAX_DIRS) {
        for (n, d) in subdirs(&gd).into_iter().take(MAX_DIRS) {
            if over(&out) {
                return out;
            }
            push(&mut out, &mut seen, joomla_find(&d, &format!("plg_{group}_{n}"), &n, "plugin"));
        }
    }
    // templates (site and administrator): templateDetails.xml
    for base in ["templates", "administrator/templates"] {
        for (n, d) in subdirs(&root.join(base)).into_iter().take(MAX_DIRS) {
            if over(&out) {
                return out;
            }
            push(&mut out, &mut seen, joomla_manifest(&d.join("templateDetails.xml"), &format!("tpl_{n}"), "template", &d));
        }
    }
    // packages: administrator/manifests/packages/pkg_*.xml
    let pdir = root.join("administrator/manifests/packages");
    if let Ok(rd) = std::fs::read_dir(&pdir) {
        let mut files: Vec<String> = rd
            .flatten()
            .take(MAX_DIRS)
            .filter(|e| e.file_type().map(|t| t.is_file()).unwrap_or(false))
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with("pkg_") && n.ends_with(".xml"))
            .collect();
        files.sort();
        for f in files {
            if over(&out) {
                return out;
            }
            let element = f.trim_end_matches(".xml").to_string();
            push(&mut out, &mut seen, joomla_manifest(&pdir.join(&f), &element, "package", &pdir));
        }
    }
    out
}

/// Nextcloud/ownCloud apps: `apps/*/appinfo/info.xml` and `custom_apps/*/appinfo/info.xml` (`apps_paths` of config.php is not read)
fn cloud_plugins(root: &Path, source: &str, t0: Instant) -> Vec<Plugin> {
    let mut out: Vec<Plugin> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for base in ["apps", "custom_apps"] {
        for (_, dir) in subdirs(&root.join(base)) {
            if t0.elapsed() > BUDGET || out.len() >= MAX_CLOUD {
                return out;
            }
            let Some(x) = read_head(&dir.join("appinfo/info.xml"), CLOUD_HEAD) else { continue };
            let Some(id) = xml_text_any(&x, "id").filter(|i| !i.is_empty()) else { continue };
            if !seen.insert(id.clone()) {
                continue;
            }
            out.push(Plugin {
                name: id.clone(),
                version: xml_text_any(&x, "version").unwrap_or_default(),
                vendor: xml_text_any(&x, "author").unwrap_or_default(),
                path: dir.to_string_lossy().into_owned(),
                source: source.into(),
                id,
                title: xml_text(&x, "name").or_else(|| xml_text_any(&x, "name")).unwrap_or_default(),
                ..Default::default()
            });
        }
    }
    out
}

/// Plugins of an app of `kind` at `root`
pub fn collect(kind: &str, root: &Path) -> Vec<Plugin> {
    let mut out = Vec::new();
    match kind {
        "WordPress" => {
            for (slug, dir) in subdirs(&root.join("wp-content/plugins")) {
                out.extend(wp_plugin(&slug, &dir));
            }
            for (slug, dir) in subdirs(&root.join("wp-content/themes")) {
                out.extend(wp_theme(&slug, &dir));
            }
        }
        "Magento" => {
            for (vendor, vdir) in subdirs(&root.join("app/code")) {
                for (module, mdir) in subdirs(&vdir) {
                    if mdir.join("etc/module.xml").is_file() || mdir.join("registration.php").is_file() {
                        out.push(magento_module(&vendor, &module, &mdir));
                    }
                    if out.len() >= MAX_PLUGINS {
                        break;
                    }
                }
            }
        }
        "Shopware" | "Shopware 5" => {
            for (slug, dir) in subdirs(&root.join("custom/plugins")) {
                out.push(shopware_plugin(&slug, &dir));
            }
        }
        "PrestaShop" => {
            for (slug, dir) in subdirs(&root.join("modules")) {
                out.extend(prestashop_module(&slug, &dir));
            }
        }
        "Drupal" => out = drupal_plugins(root, Instant::now()),
        "TYPO3" => out = typo3_plugins(root, Instant::now()),
        "Joomla" => out = joomla_plugins(root, Instant::now()),
        "Nextcloud" => out = cloud_plugins(root, "nextcloud-app", Instant::now()),
        "ownCloud" => out = cloud_plugins(root, "owncloud-app", Instant::now()),
        _ => {}
    }
    out.truncate(MAX_PLUGINS);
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
    fn short(v: &[Plugin]) -> Vec<(String, String, String, String)> {
        v.iter().map(|p| (p.source.clone(), p.name.clone(), p.version.clone(), p.vendor.clone())).collect()
    }

    #[test]
    fn wordpress_plugins_and_themes() {
        let t = tempfile::tempdir().unwrap();
        let r = t.path();
        w(r, "wp-content/plugins/akismet/akismet.php", "<?php\n/**\n * Plugin Name: Akismet Anti-spam\n * Version: 5.3.5\n * Author: Automattic\n */");
        w(r, "wp-content/plugins/akismet/class.akismet.php", "<?php");
        w(r, "wp-content/plugins/empty/readme.txt", "x");
        w(r, "wp-content/themes/twentytwentyfour/style.css", "/*\nTheme Name: Twenty Twenty-Four\nAuthor: the WordPress team\nVersion: 1.3\n*/");
        let v = collect("WordPress", r);
        assert_eq!(short(&v), vec![
            ("wp-plugin".into(), "akismet".into(), "5.3.5".into(), "Automattic".into()),
            ("wp-theme".into(), "twentytwentyfour".into(), "1.3".into(), "the WordPress team".into()),
        ]);
        assert_eq!(v[0].path, r.join("wp-content/plugins/akismet").to_string_lossy());
        assert!(collect("WooCommerce", r).is_empty());
    }

    #[test]
    fn magento_app_code() {
        let t = tempfile::tempdir().unwrap();
        let r = t.path();
        w(r, "app/code/Acme/Payment/etc/module.xml", r#"<config><module name="Acme_Payment" setup_version="2.1.0"/></config>"#);
        w(r, "app/code/Acme/Search/registration.php", "<?php");
        w(r, "app/code/Acme/Search/composer.json", r#"{"name":"acme/module-search","version":"1.4.2"}"#);
        let v = collect("Magento", r);
        assert_eq!(short(&v), vec![
            ("magento-appcode".into(), "Acme_Payment".into(), "2.1.0".into(), "Acme".into()),
            ("magento-appcode".into(), "acme/module-search".into(), "1.4.2".into(), "Acme".into()),
        ]);
    }

    #[test]
    fn shopware_and_prestashop() {
        let t = tempfile::tempdir().unwrap();
        let r = t.path();
        w(r, "custom/plugins/AcmeTheme/composer.json", r#"{"name":"acme/theme","version":"3.0.1","type":"shopware-platform-plugin"}"#);
        w(r, "custom/plugins/OldPlugin/plugin.xml", "<plugin><label>Old</label><version>1.2.0</version></plugin>");
        assert_eq!(short(&collect("Shopware", r)), vec![
            ("shopware-custom".into(), "acme/theme".into(), "3.0.1".into(), "acme".into()),
            ("shopware-custom".into(), "OldPlugin".into(), "1.2.0".into(), "".into()),
        ]);
        w(r, "modules/ps_banner/ps_banner.php", "<?php class Ps_Banner extends Module { public function __construct() {\n $this->name = 'ps_banner';\n $this->version = '2.1.2';\n $this->author = 'PrestaShop';\n } }");
        w(r, "modules/legacy/config.xml", "<module><name>legacy</name><version><![CDATA[1.0.4]]></version><author><![CDATA[Acme]]></author></module>");
        w(r, "modules/not_a_module/readme.md", "x");
        assert_eq!(short(&collect("PrestaShop", r)), vec![
            ("prestashop-module".into(), "legacy".into(), "1.0.4".into(), "Acme".into()),
            ("prestashop-module".into(), "ps_banner".into(), "2.1.2".into(), "PrestaShop".into()),
        ]);
    }

    fn ids(v: &[Plugin]) -> Vec<(String, String, String, String, String)> {
        v.iter().map(|p| (p.source.clone(), p.name.clone(), p.version.clone(), p.id.clone(), p.kind.clone())).collect()
    }

    #[test]
    fn drupal_contrib_modules_themes_and_custom_code() {
        let t = tempfile::tempdir().unwrap();
        let r = t.path();
        w(r, "modules/contrib/webform/webform.info.yml", "name: Webform\ntype: module\ncore_version_requirement: ^10 || ^11\n\n# Information added by Drupal.org packaging script on 2026-10-01\nversion: '6.2.1'\nproject: 'webform'\ndatestamp: 1759300000\n");
        w(r, "modules/contrib/webform/modules/webform_ui/webform_ui.info.yml", "name: Webform UI\ntype: module\nversion: '6.2.1'\nproject: 'webform'\n");
        w(r, "themes/contrib/bootstrap5/bootstrap5.info.yml", "name: Bootstrap 5\ntype: theme\nversion: \"5.0.0-beta1\"\nproject: bootstrap5 # comment\n");
        // contrib without packaging lines (git clone): listed, version unknown
        w(r, "modules/contrib/devmod/devmod.info.yml", "name: Dev module\ntype: module\n");
        // own code: never listed
        w(r, "modules/custom/mine/mine.info.yml", "name: Mine\ntype: module\nversion: '1.0'\nproject: 'mine'\n");
        w(r, "themes/custom/site/site.info.yml", "name: Site\ntype: theme\n");
        // contrib folder without info file / wrong file name: first *.info.yml with project:
        w(r, "modules/contrib/odd/readme.md", "x");
        w(r, "modules/contrib/odd2/other.info.yml", "name: Odd\ntype: module\nversion: '8.x-1.2'\nproject: 'odd2'\n");
        // top-level folders only count when drupal.org packaged them
        w(r, "modules/pkgd/pkgd.info.yml", "name: P\ntype: module\nversion: '2.0.0'\nproject: 'pkgd'\n");
        w(r, "modules/handmade/handmade.info.yml", "name: H\ntype: module\n");
        // multisite layout
        w(r, "sites/example.org/modules/contrib/token/token.info.yml", "name: Token\ntype: module\nversion: '8.x-1.15'\nproject: 'token'\n");
        let v = drupal_plugins(r, Instant::now());
        let got = ids(&v);
        assert!(got.contains(&("drupal-module".into(), "webform".into(), "6.2.1".into(), "webform".into(), "module".into())), "{got:?}");
        assert!(got.contains(&("drupal-theme".into(), "bootstrap5".into(), "5.0.0-beta1".into(), "bootstrap5".into(), "theme".into())), "{got:?}");
        assert!(got.contains(&("drupal-module".into(), "devmod".into(), "".into(), "devmod".into(), "module".into())), "{got:?}");
        assert!(got.contains(&("drupal-module".into(), "odd2".into(), "8.x-1.2".into(), "odd2".into(), "module".into())), "{got:?}");
        assert!(got.contains(&("drupal-module".into(), "pkgd".into(), "2.0.0".into(), "pkgd".into(), "module".into())), "{got:?}");
        assert!(got.contains(&("drupal-module".into(), "token".into(), "8.x-1.15".into(), "token".into(), "module".into())), "{got:?}");
        // no sub module, no custom code, no handmade top-level folder, no folder without info file
        assert!(!got.iter().any(|g| g.1 == "webform_ui" || g.1 == "mine" || g.1 == "site" || g.1 == "handmade" || g.1 == "odd"), "{got:?}");
        assert_eq!(v.len(), 6, "{got:?}");
        // through `collect`, and a non-Drupal app stays empty
        assert_eq!(collect("Drupal", r).len(), 6);
        assert!(collect("Laravel", r).is_empty());
    }

    #[test]
    fn drupal_limits_symlinks_and_missing_folders() {
        let t = tempfile::tempdir().unwrap();
        let r = t.path();
        // nothing there: empty, no error
        assert!(collect("Drupal", r).is_empty());
        for i in 0..450 {
            w(r, &format!("modules/contrib/m{i:03}/m{i:03}.info.yml"), &format!("name: M\ntype: module\nversion: '1.0.0'\nproject: 'm{i:03}'\n"));
        }
        assert_eq!(collect("Drupal", r).len(), MAX_EXT);
        // symbolic link to a folder is not followed; a huge info file is cut at the head
        let t2 = tempfile::tempdir().unwrap();
        let r2 = t2.path();
        w(r2, "elsewhere/linked/linked.info.yml", "name: L\ntype: module\nversion: '1.0.0'\nproject: 'linked'\n");
        std::fs::create_dir_all(r2.join("modules/contrib")).unwrap();
        std::os::unix::fs::symlink(r2.join("elsewhere/linked"), r2.join("modules/contrib/linked")).unwrap();
        let big = format!("name: Big\ntype: module\nversion: '3.1.0'\nproject: 'big'\n{}", "# x\n".repeat(100_000));
        w(r2, "modules/contrib/big/big.info.yml", &big);
        let v = collect("Drupal", r2);
        assert_eq!(ids(&v), vec![("drupal-module".to_string(), "big".to_string(), "3.1.0".to_string(), "big".to_string(), "module".to_string())]);
    }

    #[test]
    fn typo3_extensions_composer_and_classic() {
        let t = tempfile::tempdir().unwrap();
        let r = t.path();
        w(r, "vendor/composer/installed.json", r#"{"packages":[
          {"name":"typo3/cms-core","version":"13.4.1","type":"typo3-cms-framework"},
          {"name":"georgringer/news","version":"12.3.1","type":"typo3-cms-extension"},
          {"name":"Friendsoftypo3/tt-address","version":"v10.0.0","type":"typo3-cms-extension"},
          {"name":"symfony/console","version":"7.1.0","type":"library"}],"dev":true}"#);
        // classic with composer.json, classic without, a duplicate of an installed.json extension, a folder without emconf
        w(r, "typo3conf/ext/powermail/ext_emconf.php", "<?php\n$EM_CONF[$_EXTKEY] = [\n    'title' => 'Powermail',\n    'version' => '8.3.1',\n];\n");
        w(r, "typo3conf/ext/powermail/composer.json", r#"{"name":"in2code/powermail"}"#);
        w(r, "typo3conf/ext/site_pkg/ext_emconf.php", "<?php\n$EM_CONF['site_pkg'] = ['version' => \"1.0.0\"];\n");
        w(r, "typo3conf/ext/news/ext_emconf.php", "<?php\n$EM_CONF['news'] = ['version' => '12.3.1'];\n");
        w(r, "typo3conf/ext/news/composer.json", r#"{"name":"georgringer/news"}"#);
        w(r, "typo3conf/ext/nothing/readme.txt", "x");
        let v = typo3_plugins(r, Instant::now());
        assert_eq!(ids(&v), vec![
            ("typo3-ext".into(), "georgringer/news".into(), "12.3.1".into(), "georgringer/news".into(), "composer".into()),
            ("typo3-ext".into(), "friendsoftypo3/tt-address".into(), "10.0.0".into(), "friendsoftypo3/tt-address".into(), "composer".into()),
            ("typo3-ext".into(), "powermail".into(), "8.3.1".into(), "in2code/powermail".into(), "classic".into()),
            ("typo3-ext".into(), "site_pkg".into(), "1.0.0".into(), "".into(), "classic".into()),
        ]);
        assert_eq!(v[0].vendor, "georgringer");
        // v1 list format, defective JSON, directory instead of file, docroot below the project folder
        let t = tempfile::tempdir().unwrap();
        let r = t.path();
        w(r, "vendor/composer/installed.json", r#"[{"name":"a/b","version":"1.0.0","type":"typo3-cms-extension"}]"#);
        std::fs::create_dir_all(r.join("public")).unwrap();
        assert_eq!(typo3_plugins(r, Instant::now()).len(), 1);
        assert_eq!(typo3_plugins(&r.join("public"), Instant::now()).len(), 1, "docroot: the project folder above it is read");
        w(r, "vendor/composer/installed.json", "{ not json");
        assert!(typo3_plugins(r, Instant::now()).is_empty());
        let t = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(t.path().join("vendor/composer/installed.json")).unwrap();
        assert!(typo3_plugins(t.path(), Instant::now()).is_empty());
        // too large file is not read
        let t = tempfile::tempdir().unwrap();
        let pad = " ".repeat((INSTALLED_MAX as usize) + 10);
        w(t.path(), "vendor/composer/installed.json", &format!(r#"[{{"name":"a/b","version":"1.0.0","type":"typo3-cms-extension"}}]{pad}"#));
        assert!(typo3_plugins(t.path(), Instant::now()).is_empty());
        // public/typo3conf/ext (Composer docroot layout)
        let t = tempfile::tempdir().unwrap();
        w(t.path(), "public/typo3conf/ext/x/ext_emconf.php", "<?php $EM_CONF['x'] = ['version' => '2.0.0'];");
        assert_eq!(collect("TYPO3", t.path()).len(), 1);
    }

    #[test]
    fn joomla_extensions_without_core() {
        let t = tempfile::tempdir().unwrap();
        let r = t.path();
        w(r, "administrator/components/com_foo/foo.xml", r#"<?xml version="1.0"?><extension type="component" version="4.0" method="upgrade"><name>com_foo</name><author>Acme</author><version>1.2.3</version></extension>"#);
        w(r, "components/com_foo/foo.xml", r#"<extension type="component"><name>com_foo</name><author>Acme</author><version>9.9.9</version></extension>"#);
        w(r, "administrator/components/com_content/content.xml", r#"<extension type="component"><name>com_content</name><author>Joomla! Project</author><version>5.2.1</version></extension>"#);
        w(r, "modules/mod_bar/mod_bar.xml", r#"<extension type="module"><name>mod_bar</name><author>Beta Ltd</author><version>2.0.0</version></extension>"#);
        w(r, "plugins/system/baz/baz.xml", r#"<extension type="plugin" group="system"><name>plg_system_baz</name><author>Gamma</author><version>0.9.1</version></extension>"#);
        w(r, "plugins/system/cache/cache.xml", r#"<extension type="plugin" group="system"><name>plg_system_cache</name><author>Joomla! Project</author><version>5.2.1</version></extension>"#);
        w(r, "templates/shiny/templateDetails.xml", r#"<extension type="template"><name>shiny</name><author>Delta</author><version>3.4.5</version></extension>"#);
        w(r, "administrator/manifests/packages/pkg_suite.xml", r#"<extension type="package"><name>Suite</name><author>Suite Inc</author><version>7.0.0</version></extension>"#);
        w(r, "administrator/manifests/packages/pkg_en-GB.xml", r#"<extension type="package"><name>English</name><author>Joomla! Project</author><version>5.2.1</version></extension>"#);
        // broken / binary / wrong file: skipped
        w(r, "modules/mod_broken/mod_broken.xml", "\u{0}\u{1}not xml");
        w(r, "modules/mod_empty/readme.txt", "x");
        let v = joomla_plugins(r, Instant::now());
        let mut got = ids(&v);
        got.sort();
        assert_eq!(got, vec![
            ("joomla-ext".into(), "com_foo".into(), "1.2.3".into(), "com_foo".into(), "component".into()),
            ("joomla-ext".into(), "mod_bar".into(), "2.0.0".into(), "mod_bar".into(), "module".into()),
            ("joomla-ext".into(), "pkg_suite".into(), "7.0.0".into(), "pkg_suite".into(), "package".into()),
            ("joomla-ext".into(), "plg_system_baz".into(), "0.9.1".into(), "plg_system_baz".into(), "plugin".into()),
            ("joomla-ext".into(), "tpl_shiny".into(), "3.4.5".into(), "tpl_shiny".into(), "template".into()),
        ]);
        assert!(v.iter().any(|p| p.vendor == "Acme"));
        assert_eq!(collect("Joomla", r).len(), 5);
    }

    #[test]
    fn nextcloud_and_owncloud_apps() {
        let t = tempfile::tempdir().unwrap();
        let r = t.path();
        w(r, "apps/notes/appinfo/info.xml", r#"<?xml version="1.0"?><info><id>notes</id><name>Notes</name><version>4.10.1</version><author mail="a@b.c" homepage="x">Jane</author><dependencies><nextcloud min-version="29" max-version="30"/></dependencies></info>"#);
        w(r, "apps/files/appinfo/info.xml", "<info><id>files</id><name lang=\"de\">Dateien</name><name>Files</name><version>2.1.0</version><author>Nextcloud</author></info>");
        w(r, "custom_apps/calendar/appinfo/info.xml", "<info><id>calendar</id><name>Calendar</name><version>5.0.2</version></info>");
        // > 64 KB file: head is read; no info.xml: ignored; same id twice: once
        w(r, "apps/big/appinfo/info.xml", &format!("<info><id>big</id><name>Big</name><version>1.0.0</version>{}</info>", "<!-- -->".repeat(20_000)));
        w(r, "apps/nofile/readme.md", "x");
        w(r, "custom_apps/notes2/appinfo/info.xml", "<info><id>notes</id><version>9.9.9</version></info>");
        let v = cloud_plugins(r, "nextcloud-app", Instant::now());
        let got: Vec<_> = v.iter().map(|p| (p.name.clone(), p.version.clone(), p.title.clone(), p.vendor.clone())).collect();
        assert_eq!(got, vec![
            ("big".to_string(), "1.0.0".to_string(), "Big".to_string(), "".to_string()),
            ("files".to_string(), "2.1.0".to_string(), "Files".to_string(), "Nextcloud".to_string()),
            ("notes".to_string(), "4.10.1".to_string(), "Notes".to_string(), "Jane".to_string()),
            ("calendar".to_string(), "5.0.2".to_string(), "Calendar".to_string(), "".to_string()),
        ]);
        assert_eq!(v[0].source, "nextcloud-app");
        assert_eq!(collect("ownCloud", r)[0].source, "owncloud-app");
        // app limit
        let t = tempfile::tempdir().unwrap();
        for i in 0..350 {
            w(t.path(), &format!("apps/a{i:03}/appinfo/info.xml"), &format!("<info><id>a{i:03}</id><version>1.0.0</version></info>"));
        }
        assert_eq!(collect("Nextcloud", t.path()).len(), MAX_CLOUD);
    }

    #[test]
    fn new_fields_stay_off_the_wire_for_old_sources_and_old_json_still_loads() {
        let p = Plugin { name: "akismet".into(), version: "5".into(), path: "/x".into(), source: "wp-plugin".into(), ..Default::default() };
        let j = serde_json::to_string(&p).unwrap();
        assert!(!j.contains("\"id\"") && !j.contains("\"kind\"") && !j.contains("\"title\""), "{j}");
        let old: Plugin = serde_json::from_str(r#"{"name":"a","version":"1","vendor":"","path":"/p","source":"wp-plugin"}"#).unwrap();
        assert_eq!((old.id.as_str(), old.kind.as_str()), ("", ""));
        assert_eq!(xml_text_any("<info><namespace>x</namespace><name>Real</name></info>", "name").as_deref(), Some("Real"));
        assert_eq!(xml_text_any("<a><name/></a>", "name"), None);
    }

    #[test]
    fn time_budget_stops_the_scan_and_keeps_what_was_found() {
        let t = tempfile::tempdir().unwrap();
        for i in 0..20 {
            w(t.path(), &format!("modules/contrib/m{i}/m{i}.info.yml"), &format!("name: M\ntype: module\nversion: '1.0.0'\nproject: 'm{i}'\n"));
        }
        // a start time far in the past: budget used up at once, nothing is read, no error
        let past = Instant::now().checked_sub(Duration::from_secs(60)).unwrap_or_else(Instant::now);
        assert!(drupal_plugins(t.path(), past).len() < 20);
        assert!(joomla_plugins(t.path(), past).is_empty());
    }

    #[test]
    fn real_world_files_of_the_extension_sources() {
        // Dateien wie von drupal.org / GitHub / Joomla ausgeliefert (gekuerzt, Stand 11.12.2026)
        let t = tempfile::tempdir().unwrap();
        let r = t.path();
        w(r, "modules/contrib/token/token.info.yml", "name: Token\ntype: module\ndescription: Provides a user interface for the Token API and some missing core tokens.\ncore_version_requirement: ^9.2 || ^10 || ^11\n\n# Information added by Drupal.org packaging script on 2024-07-28\nversion: '8.x-1.15'\nproject: 'token'\ndatestamp: 1722206215\n");
        w(r, "modules/contrib/webform/webform.info.yml", "name: Webform\ntype: module\ndescription: 'Enables the creation of webforms and questionnaires.'\npackage: Webform\ncore_version_requirement: ^10.2\nconfigure: entity.webform.collection\nphp: 8.1\ndependencies:\n  - 'drupal:field'\n  - 'drupal:user'\n\n# Information added by Drupal.org packaging script on 2024-12-10\nversion: '6.2.9'\nproject: 'webform'\ndatestamp: 1733851071\n");
        w(r, "modules/contrib/webform/modules/webform_access/webform_access.info.yml", "name: Webform Access\ntype: module\nversion: '6.2.9'\nproject: 'webform'\n");
        let v = collect("Drupal", r);
        assert_eq!(ids(&v), vec![
            ("drupal-module".to_string(), "token".to_string(), "8.x-1.15".to_string(), "token".to_string(), "module".to_string()),
            ("drupal-module".to_string(), "webform".to_string(), "6.2.9".to_string(), "webform".to_string(), "module".to_string()),
        ]);
        // TYPO3: ext_emconf.php of georgringer/news
        let t = tempfile::tempdir().unwrap();
        w(t.path(), "typo3conf/ext/news/ext_emconf.php", "<?php\n\n$EM_CONF[$_EXTKEY] = [\n    'title' => 'News system',\n    'author' => 'Georg Ringer',\n    'state' => 'stable',\n    'version' => '14.1.3',\n    'constraints' => [\n        'depends' => [\n            'php' => '8.2.0-8.5.99',\n            'typo3' => '13.4.29-14.3.99',\n        ],\n    ],\n];\n");
        let v = collect("TYPO3", t.path());
        assert_eq!((v[0].name.as_str(), v[0].version.as_str(), v[0].id.as_str()), ("news", "14.1.3", ""));
        // Nextcloud: info.xml of the Notes app (SPDX comment, CDATA description, <dependencies>)
        let t = tempfile::tempdir().unwrap();
        w(t.path(), "apps/notes/appinfo/info.xml", "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<!--\n  - SPDX-FileCopyrightText: 2016-2024 Nextcloud GmbH and Nextcloud contributors\n  - SPDX-License-Identifier: AGPL-3.0-or-later\n-->\n<info xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" xsi:noNamespaceSchemaLocation=\"https://apps.nextcloud.com/schema/apps/info.xsd\">\n\t<id>notes</id>\n\t<name>Notes</name>\n\t<summary>Distraction-free notes and writing</summary>\n\t<description><![CDATA[\nThe Notes app ... [Nextcloud](https://www.nextcloud.com/).]]></description>\n\t<version>6.1.2</version>\n\t<licence>AGPL-3.0-or-later</licence>\n\t<author>Nextcloud GmbH and Nextcloud contributors</author>\n\t<namespace>Notes</namespace>\n\t<dependencies>\n\t\t<php min-version=\"8.2\" max-version=\"8.5\"/>\n\t\t<nextcloud min-version=\"33\" max-version=\"36\"/>\n\t</dependencies>\n</info>\n");
        let v = collect("Nextcloud", t.path());
        assert_eq!((v[0].id.as_str(), v[0].title.as_str(), v[0].version.as_str(), v[0].vendor.as_str()), ("notes", "Notes", "6.1.2", "Nextcloud GmbH and Nextcloud contributors"));
        // Joomla: core manifests of Joomla 5 (author "Joomla! Project") are not listed, a third-party one is
        let t = tempfile::tempdir().unwrap();
        let core = |kind: &str, name: &str| format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<extension type=\"{kind}\" method=\"upgrade\">\n\t<name>{name}</name>\n\t<author>Joomla! Project</author>\n\t<creationDate>2006-04</creationDate>\n\t<copyright>(C) 2006 Open Source Matters, Inc.</copyright>\n\t<authorEmail>admin@joomla.org</authorEmail>\n\t<version>4.0.0</version>\n</extension>");
        w(t.path(), "administrator/components/com_content/content.xml", &core("component", "com_content"));
        w(t.path(), "plugins/system/cache/cache.xml", &core("plugin", "plg_system_cache"));
        w(t.path(), "modules/mod_login/mod_login.xml", &core("module", "mod_login"));
        w(t.path(), "administrator/components/com_kunena/kunena.xml", "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<extension type=\"component\" version=\"4.0\" method=\"upgrade\">\n\t<name>com_kunena</name>\n\t<author>Kunena Team</author>\n\t<version>5.0.8</version>\n</extension>");
        let v = collect("Joomla", t.path());
        assert_eq!(ids(&v), vec![("joomla-ext".to_string(), "com_kunena".to_string(), "5.0.8".to_string(), "com_kunena".to_string(), "component".to_string())]);
    }

    /// Manual check against real extracted module trees: `B3_REAL_DRUPAL=/path/to/docroot cargo test -p tyrosd-check real_drupal_tree -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn real_drupal_tree() {
        let Ok(root) = std::env::var("B3_REAL_DRUPAL") else { return };
        let t0 = Instant::now();
        let v = collect("Drupal", Path::new(&root));
        eprintln!("{} extensions in {:?}: {:?}", v.len(), t0.elapsed(), ids(&v));
        assert!(v.iter().any(|p| p.name == "webform" && p.version == "6.2.9"));
        assert!(v.iter().any(|p| p.name == "token" && p.version == "8.x-1.15"));
        assert!(t0.elapsed() < BUDGET);
    }
}
