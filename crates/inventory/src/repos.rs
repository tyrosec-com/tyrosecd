//! Package sources of the server (apt, yum/dnf, zypper, apk) for the central server (Plan Abdeckung P1, a).
//!
//! The central server needs to know whether a package such as `nginx` or `nodejs` comes from the distribution or from a
//! vendor repository (nginx.org, NodeSource, PGDG …): vendor packages carry upstream versions and are matched against
//! the NVD, distribution packages against the distribution advisories. Only the **host and a short path prefix** of each
//! source go into the inventory – never credentials (`user:token@`), query strings or fragments. Read only.

use std::collections::BTreeSet;

use serde::Serialize;
use tyrosd_check::rootfs::{self, FsRoot, Kind};

/// One enabled package source
#[derive(Serialize, Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Repo {
    /// apt | yum | zypp | apk
    pub kind: String,
    /// host name (lower case, without port and credentials)
    pub host: String,
    /// path prefix of the URL (at most 60 characters, no query)
    pub path: String,
    /// apt: suite (`bookworm`), otherwise empty
    pub suite: String,
    /// apt: components (`main contrib`), otherwise empty
    pub components: String,
}

/// Maximum number of reported sources
const MAX_REPOS: usize = 100;
/// Maximum length of the reported path prefix
const MAX_PATH: usize = 60;

/// `https://user:token@Host:8443/path/x?a=b#c` → (`host`, `/path/x`). Credentials, port, query and fragment are dropped;
/// anything except http(s)/ftp (cdrom:, file:, variables only) → `None`.
pub fn clean_url(u: &str) -> Option<(String, String)> {
    let u = u.trim().trim_matches(|c| c == '"' || c == '\'');
    let lower = u.to_ascii_lowercase();
    let rest = ["https://", "http://", "ftp://"].iter().find(|p| lower.starts_with(**p)).map(|p| &u[p.len()..])?;
    let rest = rest.split(['?', '#']).next().unwrap_or("");
    let (auth, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    // everything before the last '@' is credentials
    let host = auth.rsplit('@').next().unwrap_or("");
    let host = if host.starts_with('[') { host.split(']').next().map(|h| format!("{h}]")).unwrap_or_default() } else { host.split(':').next().unwrap_or("").to_string() };
    let host = host.to_ascii_lowercase();
    if host.is_empty() || !host.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '[' | ']' | ':' | '$' | '{' | '}')) {
        return None;
    }
    let path: String = path.trim_end_matches('/').chars().filter(|c| !c.is_control()).take(MAX_PATH).collect();
    Some((host, path))
}

fn repo(kind: &str, url: &str, suite: &str, components: &str) -> Option<Repo> {
    let (host, path) = clean_url(url)?;
    let cut = |s: &str| s.split_whitespace().take(8).collect::<Vec<_>>().join(" ").chars().take(80).collect::<String>();
    Some(Repo { kind: kind.into(), host, path, suite: cut(suite), components: cut(components) })
}

/// apt one-line format: `deb [arch=amd64 signed-by=…] https://host/path suite comp1 comp2` (`deb-src` and comments ignored)
pub fn parse_apt_list(s: &str) -> Vec<Repo> {
    let mut out = Vec::new();
    for l in s.lines() {
        let l = l.split('#').next().unwrap_or("").trim();
        let Some(r) = l.strip_prefix("deb").filter(|r| r.starts_with(char::is_whitespace)) else { continue };
        let mut r = r.trim_start();
        if r.starts_with('[') {
            let Some(i) = r.find(']') else { continue };
            r = r[i + 1..].trim_start();
        }
        let mut it = r.split_whitespace();
        let (Some(url), suite) = (it.next(), it.next().unwrap_or("")) else { continue };
        let comps: Vec<&str> = it.collect();
        out.extend(repo("apt", url, suite, &comps.join(" ")));
    }
    out
}

/// apt deb822 format (`*.sources`): stanzas with `Types:`, `URIs:`, `Suites:`, `Components:`, `Enabled:`
pub fn parse_apt_sources(s: &str) -> Vec<Repo> {
    let mut out = Vec::new();
    for block in s.split("\n\n") {
        let (mut types, mut uris, mut suites, mut comps, mut enabled) = (String::new(), String::new(), String::new(), String::new(), true);
        for l in block.lines() {
            if l.starts_with('#') {
                continue;
            }
            let Some((k, v)) = l.split_once(':') else { continue };
            let v = v.trim();
            match k.trim().to_ascii_lowercase().as_str() {
                "types" => types = v.to_ascii_lowercase(),
                "uris" => uris = v.to_string(),
                "suites" => suites = v.to_string(),
                "components" => comps = v.to_string(),
                "enabled" => enabled = !matches!(v.to_ascii_lowercase().as_str(), "no" | "false" | "0"),
                _ => {}
            }
        }
        if !enabled || !types.split_whitespace().any(|t| t == "deb") {
            continue;
        }
        for u in uris.split_whitespace() {
            out.extend(repo("apt", u, &suites, &comps));
        }
    }
    out
}

/// yum/dnf/zypper `.repo` files: sections with `baseurl=`, `mirrorlist=`, `metalink=`, `enabled=` (default 1)
pub fn parse_repo_file(s: &str, kind: &str) -> Vec<Repo> {
    let mut out = Vec::new();
    let mut urls: Vec<String> = Vec::new();
    let mut enabled = true;
    let mut in_urls = false;
    let flush = |urls: &mut Vec<String>, enabled: bool, out: &mut Vec<Repo>| {
        if enabled {
            out.extend(urls.iter().filter_map(|u| repo(kind, u, "", "")));
        }
        urls.clear();
    };
    for l in s.lines() {
        let t = l.trim();
        if t.starts_with('#') || t.starts_with(';') {
            continue;
        }
        if t.starts_with('[') {
            flush(&mut urls, enabled, &mut out);
            enabled = true;
            in_urls = false;
            continue;
        }
        if let Some((k, v)) = t.split_once('=') {
            in_urls = false;
            match k.trim().to_ascii_lowercase().as_str() {
                "baseurl" => {
                    urls.extend(v.split_whitespace().map(str::to_string));
                    in_urls = true;
                }
                "mirrorlist" | "metalink" => urls.push(v.trim().to_string()),
                "enabled" => enabled = v.trim() != "0",
                _ => {}
            }
        } else if in_urls && !t.is_empty() {
            urls.extend(t.split_whitespace().map(str::to_string)); // continuation line of a multi-line baseurl
        }
    }
    flush(&mut urls, enabled, &mut out);
    out
}

/// Alpine `/etc/apk/repositories`: one URL per line, optionally `@tag URL`
pub fn parse_apk(s: &str) -> Vec<Repo> {
    s.lines()
        .map(|l| l.split('#').next().unwrap_or("").trim())
        .filter(|l| !l.is_empty())
        .filter_map(|l| repo("apk", l.split_whitespace().last().unwrap_or(""), "", ""))
        .collect()
}

/// All enabled package sources of the host (apt, yum/dnf, zypper, apk), without duplicates, at most 100
pub fn collect() -> Vec<Repo> {
    collect_in(&FsRoot::host("/"))
}

pub fn collect_in(fs: &FsRoot) -> Vec<Repo> {
    let mut out: BTreeSet<Repo> = BTreeSet::new();
    let files = |dir: &str, ext: &[&str]| -> Vec<String> {
        let mut v: Vec<String> =
            fs.read_dir(dir, 200).into_iter().filter(|(n, k)| *k == Kind::File && ext.iter().any(|e| n.ends_with(e))).map(|(n, _)| format!("{dir}/{n}")).collect();
        v.sort();
        v.truncate(50);
        v
    };
    let read = |p: &str| fs.read_string(p, rootfs::SMALL).unwrap_or_default();
    out.extend(parse_apt_list(&read("/etc/apt/sources.list")));
    for f in files("/etc/apt/sources.list.d", &[".list"]) {
        out.extend(parse_apt_list(&read(&f)));
    }
    for f in files("/etc/apt/sources.list.d", &[".sources"]) {
        out.extend(parse_apt_sources(&read(&f)));
    }
    for f in files("/etc/yum.repos.d", &[".repo"]) {
        out.extend(parse_repo_file(&read(&f), "yum"));
    }
    for f in files("/etc/zypp/repos.d", &[".repo"]) {
        out.extend(parse_repo_file(&read(&f), "zypp"));
    }
    out.extend(parse_apk(&read("/etc/apk/repositories")));
    out.into_iter().take(MAX_REPOS).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hp(r: &[Repo]) -> Vec<(String, String)> {
        r.iter().map(|x| (x.host.clone(), x.path.clone())).collect()
    }

    #[test]
    fn urls_lose_credentials_query_and_port() {
        assert_eq!(clean_url("https://user:s3cr3t-token@repo.example.com:8443/deb/stable/?auth=abc#x"), Some(("repo.example.com".into(), "/deb/stable".into())));
        assert_eq!(clean_url("http://Archive.Ubuntu.com/ubuntu"), Some(("archive.ubuntu.com".into(), "/ubuntu".into())));
        assert_eq!(clean_url("https://tok@apt.grafana.com"), Some(("apt.grafana.com".into(), "".into())));
        assert_eq!(clean_url("https://a@b@host.test/x"), Some(("host.test".into(), "/x".into())));
        let long = format!("https://h.test/{}", "p".repeat(200));
        assert_eq!(clean_url(&long).unwrap().1.len(), 60);
        for no in ["cdrom:[Debian]/", "file:///srv/repo", "$basearch", "", "https://"] {
            assert_eq!(clean_url(no), None, "{no}");
        }
    }

    #[test]
    fn canary_never_in_output() {
        let s = "deb [arch=amd64 signed-by=/k.gpg] https://deploy:CANARY-TOKEN-123@pkgs.example.org/apt/ bookworm main\n";
        let j = serde_json::to_string(&parse_apt_list(s)).unwrap();
        assert!(!j.contains("CANARY") && !j.contains("deploy"), "{j}");
        let y = "[x]\nbaseurl=https://u:CANARY-TOKEN-123@yum.example.org/el9/?token=CANARY-TOKEN-123\nenabled=1\n";
        let j = serde_json::to_string(&parse_repo_file(y, "yum")).unwrap();
        assert!(!j.contains("CANARY"), "{j}");
    }

    #[test]
    fn apt_one_line_format() {
        let s = "# comment\ndeb http://deb.debian.org/debian bookworm main contrib\ndeb-src http://deb.debian.org/debian bookworm main\n\
                 deb [arch=amd64 signed-by=/usr/share/keyrings/nginx.gpg] http://nginx.org/packages/debian bookworm nginx # trailing\n\
                 #deb https://disabled.example/apt x main\ndeb cdrom:[Debian 12]/ bookworm main\n";
        let r = parse_apt_list(s);
        assert_eq!(hp(&r), vec![("deb.debian.org".into(), "/debian".into()), ("nginx.org".into(), "/packages/debian".into())]);
        assert_eq!((r[0].suite.as_str(), r[0].components.as_str()), ("bookworm", "main contrib"));
        assert_eq!(r[1].components, "nginx");
    }

    #[test]
    fn apt_deb822_format() {
        let s = "Types: deb\nURIs: https://deb.nodesource.com/node_20.x\nSuites: nodistro\nComponents: main\nSigned-By: /etc/k.gpg\n\n\
                 Types: deb-src\nURIs: https://src.example/\nSuites: x\nComponents: main\n\n\
                 Types: deb\nURIs: https://off.example/apt https://two.example/apt\nSuites: x\nEnabled: no\n\n\
                 Types: deb deb-src\nURIs: https://a.example/x https://b.example/y\nSuites: s\nComponents: c\n";
        let r = parse_apt_sources(s);
        assert_eq!(hp(&r), vec![("deb.nodesource.com".into(), "/node_20.x".into()), ("a.example".into(), "/x".into()), ("b.example".into(), "/y".into())]);
    }

    #[test]
    fn yum_and_zypp_repo_files() {
        let s = "[baseos]\nname=Base\nmirrorlist=https://mirrors.almalinux.org/mirrorlist/9/baseos?arch=x86_64\nenabled=1\n\n\
                 [pgdg16]\nname=PGDG\nbaseurl=https://download.postgresql.org/pub/repos/yum/16/redhat/rhel-$releasever-$basearch\nenabled=1\n\n\
                 [off]\nbaseurl=https://off.example/x\nenabled=0\n\n\
                 [multi]\nbaseurl=https://m1.example/a\n    https://m2.example/b\n\n[default]\nbaseurl = https://def.example/z\n";
        let r = parse_repo_file(s, "yum");
        assert_eq!(
            hp(&r),
            vec![
                ("mirrors.almalinux.org".into(), "/mirrorlist/9/baseos".into()),
                ("download.postgresql.org".into(), "/pub/repos/yum/16/redhat/rhel-$releasever-$basearch".into()),
                ("m1.example".into(), "/a".into()),
                ("m2.example".into(), "/b".into()),
                ("def.example".into(), "/z".into()),
            ]
        );
        assert!(r.iter().all(|x| x.kind == "yum"));
        assert_eq!(parse_repo_file("[x]\nbaseurl=https://z.example/r\n", "zypp")[0].kind, "zypp");
    }

    #[test]
    fn apk_repositories() {
        let r = parse_apk("# c\nhttps://dl-cdn.alpinelinux.org/alpine/v3.20/main\n@edge https://dl-cdn.alpinelinux.org/alpine/edge/community\n/media/cdrom/apks\n");
        assert_eq!(hp(&r), vec![("dl-cdn.alpinelinux.org".into(), "/alpine/v3.20/main".into()), ("dl-cdn.alpinelinux.org".into(), "/alpine/edge/community".into())]);
    }

    #[test]
    fn collect_reads_a_test_root_and_dedupes() {
        let t = tempfile::tempdir().unwrap();
        let w = |rel: &str, c: &str| {
            let p = t.path().join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, c).unwrap();
        };
        w("etc/apt/sources.list", "deb http://deb.debian.org/debian bookworm main\n");
        w("etc/apt/sources.list.d/a.list", "deb http://deb.debian.org/debian bookworm main\ndeb https://apt.grafana.com stable main\n");
        w("etc/apt/sources.list.d/b.sources", "Types: deb\nURIs: https://repo.mongodb.org/apt/debian\nSuites: bookworm/mongodb-org/7.0\nComponents: main\n");
        w("etc/apt/sources.list.d/ignored.txt", "deb https://ignored.example x y\n");
        let r = collect_in(&FsRoot::host(&t.path().to_string_lossy()));
        assert_eq!(r.iter().map(|x| x.host.as_str()).collect::<Vec<_>>(), vec!["apt.grafana.com", "deb.debian.org", "repo.mongodb.org"]);
    }
}
