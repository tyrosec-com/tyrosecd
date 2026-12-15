//! Plan "Konfigurationspruefungen" (wave A and parts of B): configuration of network services that are really listening –
//! Samba, rsync daemon, Docker API, Squid, BIND, Unbound.
//!
//! Rules (plan section 1): the agent **only reads configuration files** (size limit, include depth <= 8, <= 200 files per
//! service, time budget), it never connects to a service and never starts a program of the customer (no `testparm`,
//! no `named-checkconf`). Only services with a real listener are judged; the **severity follows the binding of the
//! listener** (`classify`, one place, one test), not the configuration alone. Titles carry the port in the form
//! `(<addr>:<port>)`. Values of passwords never appear: findings name the setting, the file and the line.

use std::collections::BTreeMap;

use tyrosd_core::rootfs::{FsRoot, Kind};

use crate::app::SMALL;
use crate::exposure::{best, mt, who, Bound, Hit, Matcher, Proc, Scope};
use crate::Severity;

const MAX_DEPTH: usize = 8;
const MAX_FILES: usize = 200;

// ---------------------------------------------------------------------------------------------
// Findings and classification

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Flaw {
    /// service without login (`service_no_auth`)
    NoAuth,
    /// open relay/resolver/proxy (`service_open_abuse`)
    OpenAbuse,
    /// weak protocol or setting (`service_weak_protocol`, hardening, never an alert); the severity is the reader's estimate
    Weak(Severity),
    /// admin web interface (`admin_panel_public`): only an address on the internet counts
    Panel,
    /// hygiene (hardening) that counts independent of the binding of the listener (e.g. local `trust` login)
    Hygiene(Severity),
    /// credential file of the service readable by others (`secret_file_readable`)
    FileReadable,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Tune {
    Normal,
    /// mitigated (read-only, address allowlist): at most low
    Lower,
    /// aggravated (writable): at least high on a private network
    Raise,
    /// information-only services (metrics, log collectors): medium in public, low in the private network
    Medium,
}

#[derive(Clone, Debug)]
pub struct Finding {
    pub flaw: Flaw,
    pub tune: Tune,
    /// title without the `(addr:port)` suffix
    pub title: String,
    pub file: Option<String>,
    pub line: usize,
    pub detail: String,
}

impl Flaw {
    pub fn check(self) -> &'static str {
        match self {
            Flaw::NoAuth => "service_no_auth",
            Flaw::OpenAbuse => "service_open_abuse",
            Flaw::Panel => "admin_panel_public",
            Flaw::Weak(_) | Flaw::Hygiene(_) => "service_weak_protocol",
            Flaw::FileReadable => "secret_file_readable",
        }
    }
}

/// The one place that maps (flaw, binding of the listener, running as root) to a severity (plan section 1, point 4).
/// `None` = no finding. Hardening findings (`Weak`) are never higher than medium and never an alert.
pub fn classify(flaw: Flaw, scope: Scope, as_root: bool, tune: Tune) -> Option<Severity> {
    match flaw {
        Flaw::Panel => (scope == Scope::Public).then_some(Severity::High),
        Flaw::NoAuth | Flaw::OpenAbuse => match (scope, tune) {
            (Scope::Public, Tune::Medium) => Some(Severity::Medium),
            (Scope::Private, Tune::Medium) => Some(Severity::Low),
            (Scope::Loopback, Tune::Medium) => None,
            (Scope::Public, Tune::Lower) => Some(Severity::Low),
            (Scope::Public, _) => Some(Severity::High),
            (Scope::Private, Tune::Lower) => Some(Severity::Low),
            (Scope::Private, Tune::Raise) => Some(Severity::High),
            (Scope::Private, Tune::Normal) => Some(Severity::Medium),
            (Scope::Loopback, Tune::Lower) => None,
            (Scope::Loopback, _) => (flaw == Flaw::NoAuth && as_root).then_some(Severity::Low),
        },
        Flaw::Weak(s) => match scope {
            Scope::Loopback => None,
            Scope::Private => Some(s.min(Severity::Low)),
            Scope::Public => Some(s.min(Severity::Medium)),
        },
        Flaw::Hygiene(s) => Some(s),
        Flaw::FileReadable => Some(Severity::Medium),
    }
}

fn nf(title: &str, flaw: Flaw, tune: Tune, file: Option<String>, line: usize, detail: String) -> Finding {
    Finding { flaw, tune, title: title.to_string(), file, line, detail }
}

// ---------------------------------------------------------------------------------------------
// Reading configuration (includes, comments, globs)

#[derive(Clone, Debug)]
pub struct Line {
    pub file: String,
    pub no: usize,
    pub text: String,
}

fn wild(pat: &[u8], s: &[u8]) -> bool {
    match (pat.first(), s.first()) {
        (None, None) => true,
        (Some(b'*'), _) => wild(&pat[1..], s) || (!s.is_empty() && wild(pat, &s[1..])),
        (Some(b'?'), Some(_)) => wild(&pat[1..], &s[1..]),
        (Some(a), Some(b)) if a == b => wild(&pat[1..], &s[1..]),
        _ => false,
    }
}

/// `dir/*.conf` → sorted file list (wildcards only in the last component)
fn expand(fs: &FsRoot, pat: &str) -> Vec<String> {
    if !pat.contains(['*', '?']) {
        return vec![pat.to_string()];
    }
    let (dir, name) = pat.rsplit_once('/').unwrap_or(("", pat));
    let mut v: Vec<String> = fs.read_dir(if dir.is_empty() { "/" } else { dir }, 500).into_iter().filter(|(n, k)| *k == Kind::File && wild(name.as_bytes(), n.as_bytes())).map(|(n, _)| format!("{dir}/{n}")).collect();
    v.sort();
    v
}

struct Flat<'a> {
    fs: &'a FsRoot,
    inc: &'a dyn Fn(&str) -> Option<String>,
    inline_hash: bool,
    files: usize,
    out: Vec<Line>,
}

impl Flat<'_> {
    fn go(&mut self, file: &str, depth: usize) {
        if depth > MAX_DEPTH || self.files >= MAX_FILES {
            return;
        }
        self.files += 1;
        let Some(text) = self.fs.read_string(file, SMALL) else { return };
        for (i, raw) in text.lines().enumerate().take(50_000) {
            let mut l = raw.trim();
            if self.inline_hash {
                if let Some(h) = l.find('#') {
                    l = l[..h].trim();
                }
            }
            if l.is_empty() || l.starts_with('#') || l.starts_with(';') {
                continue;
            }
            if let Some(pat) = (self.inc)(l) {
                if !pat.contains('%') {
                    for f in expand(self.fs, &pat) {
                        self.go(&f, depth + 1);
                    }
                }
                continue;
            }
            self.out.push(Line { file: file.to_string(), no: i + 1, text: l.to_string() });
        }
    }
}

/// Lines of a configuration with includes resolved (comments removed)
pub fn flatten(fs: &FsRoot, root: &str, inc: &dyn Fn(&str) -> Option<String>, inline_hash: bool) -> Vec<Line> {
    let mut f = Flat { fs, inc, inline_hash, files: 0, out: Vec::new() };
    f.go(root, 0);
    f.out
}

fn truthy(v: &str) -> bool {
    matches!(v.trim().trim_matches(['"', '\'']).to_ascii_lowercase().as_str(), "yes" | "true" | "1" | "on")
}

fn falsy(v: &str) -> bool {
    matches!(v.trim().trim_matches(['"', '\'']).to_ascii_lowercase().as_str(), "no" | "false" | "0" | "off")
}

struct Param {
    k: String,
    v: String,
    file: String,
    no: usize,
}

/// `[section]` + `key = value`; keys lower case without blanks/underscores/hyphens (`guest ok` = `guestok`)
fn sections(lines: &[Line]) -> Vec<(String, Vec<Param>)> {
    let mut out: Vec<(String, Vec<Param>)> = vec![(String::new(), Vec::new())];
    for l in lines {
        if let Some(n) = l.text.strip_prefix('[').and_then(|r| r.split_once(']')).map(|(n, _)| n) {
            out.push((n.trim().to_ascii_lowercase(), Vec::new()));
        } else if let Some((k, v)) = l.text.split_once('=') {
            let k: String = k.chars().filter(|c| !c.is_whitespace() && !matches!(c, '_' | '-')).collect::<String>().to_ascii_lowercase();
            out.last_mut().unwrap().1.push(Param { k, v: v.trim().to_string(), file: l.file.clone(), no: l.no });
        }
    }
    out
}

fn get<'a>(sec: &'a [Param], k: &str) -> Option<&'a Param> {
    sec.iter().rev().find(|p| p.k == k)
}

fn get_any<'a>(sec: &'a [Param], ks: &[&str]) -> Option<&'a Param> {
    sec.iter().rev().find(|p| ks.contains(&p.k.as_str()))
}

fn conf_arg(p: &Proc, names: &[&str], default: &str) -> String {
    for (i, a) in p.args.iter().enumerate() {
        for n in names {
            if a == n {
                if let Some(v) = p.args.get(i + 1) {
                    return v.clone();
                }
            }
            if let Some(v) = a.strip_prefix(&format!("{n}=")) {
                return v.to_string();
            }
        }
    }
    default.to_string()
}

// ---------------------------------------------------------------------------------------------
// Samba

pub fn samba(lines: &[Line]) -> Vec<Finding> {
    let secs = sections(lines);
    let mut global: Vec<Param> = Vec::new();
    for (n, ps) in &secs {
        if n == "global" {
            global.extend(ps.iter().map(|p| Param { k: p.k.clone(), v: p.v.clone(), file: p.file.clone(), no: p.no }));
        }
    }
    let mut out = Vec::new();
    // guest shares
    let mut shares: Vec<(String, bool, String, usize)> = Vec::new(); // (name, writable, file, line)
    for (n, ps) in &secs {
        if n.is_empty() || matches!(n.as_str(), "global" | "homes" | "printers" | "print$" | "ipc$") {
            continue;
        }
        let guest = get_any(ps, &["guestok", "public"]).or_else(|| get_any(&global, &["guestok", "public"]));
        let Some(g) = guest.filter(|g| truthy(&g.v)) else { continue };
        let valid = get(ps, "validusers").or_else(|| get(&global, "validusers")).is_some_and(|v| !v.v.is_empty());
        let has_path = get(ps, "path").is_some_and(|p| !p.v.is_empty());
        let available = get(ps, "available").map_or(true, |a| !falsy(&a.v));
        if valid || !has_path || !available {
            continue;
        }
        let writable = get_any(ps, &["writable", "writeable", "writeok"]).is_some_and(|w| truthy(&w.v)) || get(ps, "readonly").is_some_and(|r| falsy(&r.v));
        shares.push((n.clone(), writable, g.file.clone(), g.no));
    }
    if let Some((_, _, file, line)) = shares.first().cloned() {
        let all_ro = shares.iter().all(|s| !s.1);
        let names: Vec<String> = shares.iter().take(8).map(|s| format!("[{}]{}", crate::rootfs::cap_name(&s.0, 40), if s.1 { " (writable)" } else { " (read-only)" })).collect();
        out.push(nf(
            "Service without password reachable: Samba",
            Flaw::NoAuth,
            if all_ro { Tune::Lower } else { Tune::Normal },
            Some(file.clone()),
            line,
            format!(
                "Guest access without a password is enabled for the share(s): {} (first setting: {file}:{line}).\nAnyone who reaches the port can {} the shared files.\nFix: remove 'guest ok = yes' (or 'public = yes') and set 'valid users', or restrict the port to trusted addresses with the firewall. A public read-only media share can be intended – then mark the finding as wanted.",
                names.join(", "),
                if all_ro { "read" } else { "read and change" }
            ),
        ));
    }
    // weak protocols (hardening)
    let weak = |title: &str, p: &Param, what: &str| nf(title, Flaw::Weak(Severity::Medium), Tune::Normal, Some(p.file.clone()), p.no, format!("{what} (setting at {}:{}).\nFix: remove the setting (the secure defaults of current Samba versions apply) unless an old client needs it, then restart smbd.", p.file, p.no));
    if let Some(p) = get_any(&global, &["serverminprotocol", "minprotocol"]) {
        if matches!(p.v.to_ascii_uppercase().as_str(), "NT1" | "LANMAN1" | "LANMAN2" | "CORE" | "COREPLUS") {
            out.push(weak("Weak protocol enabled: Samba SMB1", p, &format!("SMB1 ({}) is enabled; it is the protocol attacked by ransomware worms (EternalBlue family)", p.v.to_ascii_uppercase())));
        }
    }
    if let Some(p) = get(&global, "lanmanauth").filter(|p| truthy(&p.v)) {
        out.push(weak("Weak protocol enabled: Samba LANMAN authentication", p, "LANMAN password hashes are accepted (trivially crackable)"));
    }
    if let Some(p) = get(&global, "ntlmauth").filter(|p| truthy(&p.v)) {
        out.push(weak("Weak protocol enabled: Samba NTLMv1 authentication", p, "NTLMv1 authentication is allowed ('ntlm auth = yes')"));
    }
    if let Some(p) = get(&global, "clientipcsigning").filter(|p| p.v.eq_ignore_ascii_case("disabled")) {
        out.push(weak("Weak protocol enabled: Samba without IPC signing", p, "Signing of IPC connections is disabled"));
    }
    out
}

fn samba_reader(p: &Proc, fs: &FsRoot) -> Vec<Finding> {
    let root = conf_arg(p, &["-s", "--configfile"], "/etc/samba/smb.conf");
    let inc = |l: &str| {
        let (k, v) = l.split_once('=')?;
        (k.trim().eq_ignore_ascii_case("include")).then(|| v.trim().to_string())
    };
    samba(&flatten(fs, &root, &inc, false))
}

// ---------------------------------------------------------------------------------------------
// rsync daemon

pub fn rsyncd(lines: &[Line], secret_mode: &dyn Fn(&str) -> Option<u32>) -> Vec<Finding> {
    let secs = sections(lines);
    let global = &secs[0].1;
    let mut open: Vec<(String, Tune, String, usize)> = Vec::new();
    let mut out = Vec::new();
    for (n, ps) in secs.iter().skip(1) {
        if get(ps, "path").or_else(|| get(global, "path")).map_or(true, |p| p.v.is_empty()) {
            continue;
        }
        let auth = get(ps, "authusers").or_else(|| get(global, "authusers")).filter(|a| !a.v.is_empty());
        if let Some(a) = auth {
            if let Some(sf) = get(ps, "secretsfile").or_else(|| get(global, "secretsfile")) {
                if secret_mode(&sf.v).is_some_and(|m| m & 0o004 != 0) {
                    out.push(nf("Credential file readable by all users", Flaw::FileReadable, Tune::Normal, Some(sf.v.clone()), a.no, format!("The secrets file of rsync module [{}] can be read by every user of the server (setting at {}:{}).\nFix: chmod 600 {}", n, sf.file, sf.no, sf.v)));
                }
            }
            continue;
        }
        let hosts = get(ps, "hostsallow").or_else(|| get(global, "hostsallow")).map(|h| h.v.trim().to_string()).unwrap_or_default();
        let restricted = !hosts.is_empty() && hosts != "*";
        let ro = get(ps, "readonly").or_else(|| get(global, "readonly"));
        let writable = ro.is_some_and(|r| falsy(&r.v));
        let tune = if restricted {
            Tune::Lower
        } else if writable {
            Tune::Raise
        } else {
            Tune::Normal
        };
        let at = get(ps, "path").map(|p| (p.file.clone(), p.no)).unwrap_or_default();
        open.push((n.clone(), tune, at.0, at.1));
    }
    if !open.is_empty() {
        let tune = if open.iter().any(|o| o.1 == Tune::Raise) {
            Tune::Raise
        } else if open.iter().any(|o| o.1 == Tune::Normal) {
            Tune::Normal
        } else {
            Tune::Lower
        };
        let names: Vec<String> = open.iter().take(8).map(|o| format!("[{}]", crate::rootfs::cap_name(&o.0, 40))).collect();
        out.push(nf(
            "Service without password reachable: rsync daemon",
            Flaw::NoAuth,
            tune,
            Some(open[0].2.clone()),
            open[0].3,
            format!(
                "The rsync module(s) {} have no 'auth users': anyone who reaches the port can {}{}.\nFix: add 'auth users' and 'secrets file' (chmod 600) to every module and limit 'hosts allow' to trusted addresses; or bind the daemon to a private address.",
                names.join(", "),
                if tune == Tune::Raise { "read and write files" } else { "list and download files" },
                if tune == Tune::Lower { " (limited to the addresses in 'hosts allow')" } else { "" }
            ),
        ));
    }
    out
}

fn rsyncd_reader(p: &Proc, fs: &FsRoot) -> Vec<Finding> {
    let root = conf_arg(p, &["--config"], "/etc/rsyncd.conf");
    let inc = |l: &str| {
        let v = l.strip_prefix("&include").or_else(|| l.strip_prefix("&merge"))?;
        let v = v.trim();
        Some(if v.ends_with('/') { format!("{v}*.conf") } else { v.to_string() })
    };
    let lines = flatten(fs, &root, &inc, false);
    use std::os::unix::fs::MetadataExt;
    rsyncd(&lines, &|f| std::fs::metadata(fs.display(f)).ok().map(|m| m.mode()))
}

// ---------------------------------------------------------------------------------------------
// Docker API

fn docker_reader(p: &Proc, fs: &FsRoot) -> Vec<Finding> {
    let verify_arg = p.args.iter().any(|a| a == "--tlsverify" || a == "--tlsverify=true");
    let json = fs.read_string("/etc/docker/daemon.json", SMALL).unwrap_or_default();
    let verify_json = serde_json::from_str::<serde_json::Value>(&json).ok().and_then(|v| v.get("tlsverify").and_then(|b| b.as_bool())).unwrap_or(false);
    if verify_arg || verify_json {
        return Vec::new();
    }
    vec![nf(
        "Service without password reachable: Docker API",
        Flaw::NoAuth,
        Tune::Normal,
        fs.exists("/etc/docker/daemon.json").then(|| "/etc/docker/daemon.json".to_string()),
        0,
        "The Docker daemon listens on a TCP port without client certificates ('tlsverify' is not enabled). Whoever reaches the port controls all containers and becomes root on the host.\nFix: remove the tcp:// entry from 'hosts' in /etc/docker/daemon.json (and from -H in the service unit), or enable \"tlsverify\": true with tlscacert, tlscert and tlskey.".into(),
    )]
}

// ---------------------------------------------------------------------------------------------
// Squid

pub fn squid(lines: &[Line]) -> Vec<Finding> {
    let mut acls: BTreeMap<String, (String, Vec<String>)> = BTreeMap::new();
    acls.insert("all".into(), ("src".into(), vec!["all".into()]));
    let everyone = |name: &str, acls: &BTreeMap<String, (String, Vec<String>)>| {
        acls.get(name).is_some_and(|(t, a)| t == "src" && a.iter().any(|x| matches!(x.as_str(), "all" | "0.0.0.0/0" | "0.0.0.0/0.0.0.0" | "::/0" | "0/0")))
    };
    for l in lines {
        let w: Vec<&str> = l.text.split_whitespace().collect();
        if w.len() >= 4 && w[0] == "acl" {
            let e = acls.entry(w[1].to_string()).or_insert((w[2].to_string(), Vec::new()));
            if e.0 == w[2] {
                e.1.extend(w[3..].iter().filter(|a| !a.starts_with('"') && !a.starts_with('/')).map(|s| s.to_string()));
            }
        }
    }
    for l in lines {
        let w: Vec<&str> = l.text.split_whitespace().collect();
        if w.len() < 3 || w[0] != "http_access" {
            continue;
        }
        let single = w.len() == 3 && everyone(w[2], &acls);
        match (w[1], single) {
            ("allow", true) => {
                return vec![nf(
                    "Open proxy reachable: Squid",
                    Flaw::OpenAbuse,
                    Tune::Normal,
                    Some(l.file.clone()),
                    l.no,
                    format!("'http_access allow {}' (line {} of {}) lets every client use the proxy before any deny rule applies. Open proxies are abused to hide attacks, send spam and reach internal networks.\nFix: replace it by an ACL of your own addresses ('acl localnet src 192.0.2.0/24' + 'http_access allow localnet') and end with 'http_access deny all'; restart squid.", w[2], l.no, l.file),
                )];
            }
            ("deny", true) => return Vec::new(),
            _ => {}
        }
    }
    Vec::new()
}

fn squid_reader(_p: &Proc, fs: &FsRoot) -> Vec<Finding> {
    let inc = |l: &str| l.strip_prefix("include").filter(|r| r.starts_with(char::is_whitespace)).map(|r| r.trim().to_string());
    squid(&flatten(fs, "/etc/squid/squid.conf", &inc, false))
}

// ---------------------------------------------------------------------------------------------
// DNS: BIND and Unbound

/// BIND configuration as one text: includes resolved (`include "file";`), comments (`//`, `#`, `/* */`) removed
fn bind_text(fs: &FsRoot, file: &str, depth: usize, files: &mut usize, out: &mut String) {
    if depth > MAX_DEPTH || *files >= MAX_FILES {
        return;
    }
    *files += 1;
    let Some(t) = fs.read_string(file, SMALL) else { return };
    let stripped = strip_bind_comments(&t);
    for l in stripped.lines() {
        let tl = l.trim();
        if let Some(r) = tl.strip_prefix("include").filter(|r| r.trim_start().starts_with('"')) {
            let name = r.trim_start().trim_start_matches('"').split('"').next().unwrap_or("");
            for f in expand(fs, name) {
                bind_text(fs, &f, depth + 1, files, out);
            }
        } else {
            out.push_str(l);
            out.push('\n');
        }
    }
}

pub fn strip_bind_comments(t: &str) -> String {
    let b = t.as_bytes();
    let mut out = String::with_capacity(t.len());
    let (mut i, mut in_str) = (0, false);
    while i < b.len() {
        let c = b[i];
        if in_str {
            out.push(c as char);
            if c == b'"' {
                in_str = false;
            }
            i += 1;
        } else if c == b'"' {
            in_str = true;
            out.push('"');
            i += 1;
        } else if c == b'/' && b.get(i + 1) == Some(&b'*') {
            i += 2;
            while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                if b[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            i += 2;
        } else if (c == b'/' && b.get(i + 1) == Some(&b'/')) || c == b'#' {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
        } else {
            // non-ASCII bytes are copied as they are (UTF-8 continuation bytes are re-assembled below)
            out.push(c as char);
            i += 1;
        }
    }
    out
}

/// Statements `name { ... };` with the list `any;` inside (first-level braces only)
fn acl_any(text: &str, name: &str) -> bool {
    let mut from = 0;
    while let Some(i) = text[from..].find(name) {
        let at = from + i;
        let before_ok = text[..at].chars().next_back().map_or(true, |c| !(c.is_alphanumeric() || c == '-' || c == '_'));
        let rest = &text[at + name.len()..];
        from = at + name.len();
        if !before_ok {
            continue;
        }
        let r = rest.trim_start();
        let r = r.strip_prefix("port").map(|x| x.trim_start().trim_start_matches(|c: char| c.is_ascii_digit()).trim_start()).unwrap_or(r);
        if let Some(body) = r.strip_prefix('{').and_then(|b| b.split_once('}')).map(|(b, _)| b) {
            if body.split(|c: char| c == ';' || c.is_whitespace()).any(|t| t == "any") {
                return true;
            }
        }
    }
    false
}

pub fn bind(text: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    let recursion_off = text.split(';').any(|s| {
        let w: Vec<&str> = s.split_whitespace().collect();
        w.len() >= 2 && w[w.len() - 2] == "recursion" && w[w.len() - 1] == "no"
    });
    if !recursion_off && (acl_any(text, "allow-recursion") || acl_any(text, "allow-query-cache")) {
        out.push(nf(
            "Open DNS resolver reachable: BIND",
            Flaw::OpenAbuse,
            Tune::Normal,
            None,
            0,
            "'allow-recursion' or 'allow-query-cache' lists 'any': the server resolves names for everyone on the internet and can be abused for DDoS amplification. Only the TCP port could be seen from here; UDP/53 is assumed to be open too (suspected, not proven).\nFix: use 'allow-recursion { localnets; localhost; };' (or your own networks) and 'recursion no;' on authoritative-only servers; reload named.".into(),
        ));
    }
    if acl_any(text, "allow-transfer") {
        out.push(nf(
            "Zone transfer open to everyone: BIND",
            Flaw::NoAuth,
            Tune::Medium,
            None,
            0,
            "'allow-transfer' lists 'any': everyone can download the complete zone (all host names and addresses).\nFix: list only your secondary name servers (or use TSIG keys); reload named.".into(),
        ));
    }
    out
}

fn bind_reader(p: &Proc, fs: &FsRoot) -> Vec<Finding> {
    let arg = conf_arg(p, &["-c"], "");
    let root = if !arg.is_empty() {
        arg
    } else {
        ["/etc/bind/named.conf", "/etc/named.conf", "/etc/named/named.conf"].iter().find(|c| fs.exists(c)).map(|s| s.to_string()).unwrap_or_default()
    };
    if root.is_empty() {
        return Vec::new();
    }
    let (mut n, mut text) = (0, String::new());
    bind_text(fs, &root, 0, &mut n, &mut text);
    bind(&text)
}

pub fn unbound(lines: &[Line]) -> Vec<Finding> {
    for l in lines {
        let Some((k, v)) = l.text.split_once(':') else { continue };
        if k.trim() != "access-control" {
            continue;
        }
        let w: Vec<&str> = v.split_whitespace().collect();
        if w.len() >= 2 && w[0].ends_with("/0") && w[1].starts_with("allow") {
            return vec![nf(
                "Open DNS resolver reachable: Unbound",
                Flaw::OpenAbuse,
                Tune::Normal,
                Some(l.file.clone()),
                l.no,
                format!("'access-control: {} {}' (line {} of {}) lets every address on the internet use the resolver; it can be abused for DDoS amplification. Only the TCP port could be seen from here; UDP/53 is assumed to be open too (suspected, not proven).\nFix: allow only your own networks ('access-control: 10.0.0.0/8 allow') and 'access-control: 0.0.0.0/0 refuse'; restart unbound.", w[0], w[1], l.no, l.file),
            )];
        }
    }
    Vec::new()
}

fn unbound_reader(_p: &Proc, fs: &FsRoot) -> Vec<Finding> {
    let inc = |l: &str| {
        let (k, v) = l.split_once(':')?;
        matches!(k.trim(), "include" | "include-toplevel").then(|| v.trim().trim_matches('"').to_string())
    };
    unbound(&flatten(fs, "/etc/unbound/unbound.conf", &inc, true))
}

// ---------------------------------------------------------------------------------------------
// Databases: PostgreSQL (`pg_hba.conf`), MySQL/MariaDB (`skip-grant-tables`), InfluxDB 1.x, Cassandra, ClickHouse

/// Address that is only reachable from loopback
fn pg_loopback(a: &str) -> bool {
    a == "localhost" || a.starts_with("127.") || a == "::1" || a.starts_with("::1/")
}

/// Address range that lies completely in a private network (IPv4 10/8, 172.16/12, 192.168/16)
fn private_range(a: &str) -> bool {
    let (ip, len) = a.split_once('/').map(|(i, l)| (i, l.parse::<u8>().unwrap_or(0))).unwrap_or((a, 32));
    let Ok(std::net::IpAddr::V4(v4)) = ip.parse::<std::net::IpAddr>() else { return a.starts_with("fc") || a.starts_with("fd") };
    let o = v4.octets();
    (o[0] == 10 && len >= 8) || (o[0] == 172 && (16..32).contains(&o[1]) && len >= 12) || (o[0] == 192 && o[1] == 168 && len >= 16)
}

pub fn pg_hba(lines: &[Line]) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut wide: Option<(Tune, &Line, String)> = None;
    for l in lines {
        let w: Vec<&str> = l.text.split_whitespace().collect();
        if w.len() < 4 {
            continue;
        }
        let (addr, method) = match w[0] {
            "local" => ("", w[3]),
            "host" | "hostssl" | "hostnossl" | "hostgssenc" | "hostnogssenc" => {
                // `address mask` (two fields) or `address/len`
                let m = if w.get(4).is_some_and(|x| x.contains('.') && !x.contains('/') && w[3].parse::<std::net::IpAddr>().is_ok()) { w.get(5) } else { w.get(4) };
                (w[3], m.copied().unwrap_or(""))
            }
            _ => continue,
        };
        match (method, addr) {
            ("trust", "") => out.push(nf("Weak protocol enabled: PostgreSQL trust login", Flaw::Hygiene(Severity::Low), Tune::Normal, Some(l.file.clone()), l.no, format!("'local ... trust' (line {} of {}): every local user can log in as any database user, including the superuser.\nFix: use 'peer' (or 'scram-sha-256') instead of 'trust', then run 'pg_ctl reload'.", l.no, l.file))),
            ("trust", a) if pg_loopback(a) => out.push(nf("Weak protocol enabled: PostgreSQL trust login", Flaw::Hygiene(Severity::Low), Tune::Normal, Some(l.file.clone()), l.no, format!("'host ... {a} trust' (line {} of {}): every local user can log in as any database user, including the superuser.\nFix: use 'scram-sha-256' instead of 'trust', then run 'pg_ctl reload'.", l.no, l.file))),
            ("trust", a) => {
                let tune = if private_range(a) { Tune::Lower } else { Tune::Normal };
                if wide.as_ref().map_or(true, |(t, _, _)| *t == Tune::Lower && tune == Tune::Normal) {
                    wide = Some((tune, l, a.to_string()));
                }
            }
            ("password", _) => out.push(nf("Weak protocol enabled: PostgreSQL cleartext password login", Flaw::Hygiene(Severity::Low), Tune::Normal, Some(l.file.clone()), l.no, format!("The method 'password' (line {} of {}) sends the password unencrypted.\nFix: use 'scram-sha-256'.", l.no, l.file))),
            _ => {}
        }
    }
    if let Some((tune, l, a)) = wide {
        out.push(nf(
            "Service without password reachable: PostgreSQL",
            Flaw::NoAuth,
            tune,
            Some(l.file.clone()),
            l.no,
            format!("'pg_hba.conf' line {} lets clients from {a} connect with the method 'trust' – without any password.\nFix: replace 'trust' by 'scram-sha-256' in that line (and set passwords for the database users), then run 'pg_ctl reload'; limit the address range to the machines that need access.", l.no),
        ));
    }
    out
}

/// `-D value`/`--name=value` (first of the names)
fn conf_arg_opt(p: &Proc, names: &[&str]) -> Option<String> {
    let v = conf_arg(p, names, "");
    (!v.is_empty()).then_some(v)
}

fn postgres_reader(p: &Proc, fs: &FsRoot) -> Vec<Finding> {
    let mut dirs: Vec<String> = Vec::new();
    let cfg = p.args.iter().find_map(|a| a.strip_prefix("config_file=").map(str::to_string));
    if let Some(c) = cfg.as_ref().and_then(|c| c.rsplit_once('/')) {
        dirs.push(c.0.to_string());
    }
    if let Some(d) = conf_arg_opt(p, &["-D", "--pgdata"]) {
        dirs.push(d);
    }
    dirs.extend(["/var/lib/postgresql/data", "/var/lib/pgsql/data"].map(String::from));
    for (v, k) in fs.read_dir("/etc/postgresql", 20) {
        if k == Kind::Dir {
            for (c, k2) in fs.read_dir(&format!("/etc/postgresql/{v}"), 20) {
                if k2 == Kind::Dir {
                    dirs.push(format!("/etc/postgresql/{v}/{c}"));
                }
            }
        }
    }
    let Some(hba) = dirs.iter().map(|d| format!("{}/pg_hba.conf", d.trim_end_matches('/'))).find(|f| fs.exists(f)) else { return Vec::new() };
    let base_dir = hba.rsplit_once('/').map_or(String::new(), |x| x.0.to_string());
    let inc = |l: &str| {
        let mut w = l.split_whitespace();
        if matches!(w.next(), Some("include" | "include_if_exists")) {
            w.next().map(|f| if f.starts_with('/') { f.to_string() } else { format!("{base_dir}/{f}") })
        } else {
            None
        }
    };
    pg_hba(&flatten(fs, &hba, &inc, true))
}

/// MySQL/MariaDB option files: `skip-grant-tables` switches every login check off
pub fn mysql_skip_grant(lines: &[Line]) -> Option<&Line> {
    let mut sec = String::new();
    for l in lines {
        if let Some(n) = l.text.strip_prefix('[').and_then(|r| r.split_once(']')).map(|x| x.0) {
            sec = n.trim().to_ascii_lowercase();
            continue;
        }
        if !matches!(sec.as_str(), "mysqld" | "mariadb" | "mariadbd" | "server" | "mysqld_safe") {
            continue;
        }
        let (k, v) = l.text.split_once('=').map(|(k, v)| (k.trim(), v.trim())).unwrap_or((l.text.trim(), ""));
        if k.replace('_', "-") == "skip-grant-tables" && (v.is_empty() || truthy(v)) {
            return Some(l);
        }
    }
    None
}

fn mysql_reader(p: &Proc, fs: &FsRoot) -> Vec<Finding> {
    let product = if p.exe.contains("mariadb") || p.comm.contains("mariadb") { "MariaDB" } else { "MySQL" };
    let title = format!("Service without password reachable: {product}");
    let fix = "Fix: remove 'skip-grant-tables' from the option file (it is meant for a short password recovery only), then restart the database.";
    if p.args.iter().any(|a| a == "--skip-grant-tables" || a == "--skip_grant_tables") {
        return vec![nf(&title, Flaw::NoAuth, Tune::Raise, None, 0, format!("The server was started with --skip-grant-tables: every client can log in as any user without a password.\n{fix}"))];
    }
    let inc = |l: &str| {
        let r = l.strip_prefix("!includedir").map(|d| format!("{}/*.cnf", d.trim().trim_end_matches('/'))).or_else(|| l.strip_prefix("!include").map(|f| f.trim().to_string()));
        r.filter(|x| !x.is_empty())
    };
    for root in ["/etc/mysql/my.cnf", "/etc/my.cnf"] {
        if fs.exists(root) {
            let lines = flatten(fs, root, &inc, true);
            if let Some(l) = mysql_skip_grant(&lines) {
                return vec![nf(&title, Flaw::NoAuth, Tune::Raise, Some(l.file.clone()), l.no, format!("'skip-grant-tables' is set (line {} of {}): every client can log in as any user without a password.\n{fix}", l.no, l.file))];
            }
        }
    }
    Vec::new()
}

fn influx_reader(_p: &Proc, fs: &FsRoot) -> Vec<Finding> {
    // only InfluxDB 1.x has `influxdb.conf`; 2.x requires tokens and is skipped (unknown)
    let lines = flatten(fs, "/etc/influxdb/influxdb.conf", &|_| None, true);
    if lines.is_empty() {
        return Vec::new();
    }
    let secs = sections(&lines);
    let on = secs.iter().filter(|(n, _)| n == "http").filter_map(|(_, ps)| get(ps, "authenabled")).next_back().is_some_and(|p| truthy(&p.v));
    if on {
        return Vec::new();
    }
    vec![nf("Service without password reachable: InfluxDB", Flaw::NoAuth, Tune::Normal, Some("/etc/influxdb/influxdb.conf".into()), 0, "InfluxDB 1.x answers without a login ('auth-enabled' in the [http] section is not true).\nFix: set 'auth-enabled = true' in [http], create an admin user, restart influxdb and enter the credentials in the applications.".into())]
}

fn cassandra_reader(_p: &Proc, fs: &FsRoot) -> Vec<Finding> {
    let Some(t) = fs.read_string("/etc/cassandra/cassandra.yaml", SMALL) else { return Vec::new() };
    let a = crate::exposure::yaml_get(&t, "authenticator").unwrap_or_else(|| "AllowAllAuthenticator".into());
    if !a.contains("AllowAllAuthenticator") {
        return Vec::new();
    }
    vec![nf("Service without password reachable: Cassandra", Flaw::NoAuth, Tune::Normal, Some("/etc/cassandra/cassandra.yaml".into()), 0, "Cassandra uses 'AllowAllAuthenticator' (the default): clients need no password.\nFix: set 'authenticator: PasswordAuthenticator' (and 'authorizer: CassandraAuthorizer'), restart, then change the password of the default 'cassandra' user.".into())]
}

/// ClickHouse `users.xml`: user `default` without a password that accepts connections from everywhere
pub fn clickhouse_default_open(xml: &str) -> bool {
    let mut t = String::with_capacity(xml.len());
    let mut rest = xml;
    while let Some(i) = rest.find("<!--") {
        t.push_str(&rest[..i]);
        rest = rest[i..].find("-->").map_or("", |j| &rest[i + j + 3..]);
    }
    t.push_str(rest);
    let Some(i) = t.find("<default>") else { return false };
    let Some(j) = t[i..].find("</default>") else { return false };
    let block = &t[i..i + j];
    let has_pw = ["password", "password_sha256_hex", "password_double_sha1_hex", "password_bcrypt_hash"]
        .iter()
        .any(|tag| block.find(&format!("<{tag}>")).is_some_and(|p| block[p + tag.len() + 2..].trim_start().chars().next().is_some_and(|c| c != '<')))
        || block.contains("<ldap>")
        || block.contains("<kerberos")
        || block.contains("<ssl_certificates");
    let everywhere = block.contains("<ip>::/0</ip>") || block.contains("<ip>0.0.0.0/0</ip>");
    !has_pw && everywhere
}

fn clickhouse_reader(_p: &Proc, fs: &FsRoot) -> Vec<Finding> {
    let mut files = vec!["/etc/clickhouse-server/users.xml".to_string()];
    for (n, k) in fs.read_dir("/etc/clickhouse-server/users.d", 50) {
        if k == Kind::File && n.ends_with(".xml") {
            files.push(format!("/etc/clickhouse-server/users.d/{n}"));
        }
    }
    for f in files {
        if fs.read_string(&f, SMALL).is_some_and(|t| clickhouse_default_open(&t)) {
            return vec![nf("Service without password reachable: ClickHouse", Flaw::NoAuth, Tune::Normal, Some(f), 0, "The ClickHouse user 'default' has no password and accepts connections from every address (networks ip ::/0).\nFix: set a <password_sha256_hex> for the user (or remove the user) and limit <networks> to the addresses that need access, then restart clickhouse-server.".into())];
        }
    }
    Vec::new()
}

// ---------------------------------------------------------------------------------------------
// Mail: Postfix (open relay, SASL without TLS), Dovecot (cleartext login)

/// `main.cf`: `name = value` with continuation lines (indented); last assignment wins
pub fn postfix_params(text: &str) -> BTreeMap<String, (String, usize)> {
    let mut out: BTreeMap<String, (String, usize)> = BTreeMap::new();
    let mut cur: Option<String> = None;
    for (i, raw) in text.lines().enumerate() {
        if raw.trim_start().starts_with('#') || raw.trim().is_empty() {
            continue;
        }
        if raw.starts_with([' ', '\t']) {
            if let Some(e) = cur.as_ref().and_then(|k| out.get_mut(k)) {
                e.0.push(' ');
                e.0.push_str(raw.trim());
            }
            continue;
        }
        if let Some((k, v)) = raw.split_once('=') {
            let k = k.trim().to_string();
            out.insert(k.clone(), (v.trim().to_string(), i + 1));
            cur = Some(k);
        }
    }
    out
}

#[derive(PartialEq, Eq, Debug)]
enum Rs {
    Open,
    Closed,
    Unset,
}

/// Restriction list: `permit` before any rejecting/deferring entry = open for everyone
fn postfix_restrictions(v: Option<&(String, usize)>) -> Rs {
    let Some((v, _)) = v else { return Rs::Unset };
    for t in v.split(|c: char| c == ',' || c.is_whitespace()).filter(|t| !t.is_empty()) {
        match t {
            "permit" => return Rs::Open,
            "reject_unauth_destination" | "defer_unauth_destination" | "reject" | "defer" | "defer_if_permit" => return Rs::Closed,
            _ => {}
        }
    }
    Rs::Closed
}

pub fn postfix(main: &str, master: &str) -> Vec<Finding> {
    let p = postfix_params(main);
    let mut out = Vec::new();
    let line = |k: &str| p.get(k).map_or(0, |x| x.1);
    let nets = p.get("mynetworks").map(|x| x.0.as_str()).unwrap_or("");
    let relay_title = "Open mail relay reachable: Postfix";
    let cf = || Some("/etc/postfix/main.cf".to_string());
    if nets.split(|c: char| c == ',' || c.is_whitespace()).any(|n| n.ends_with("/0")) {
        out.push(nf(relay_title, Flaw::OpenAbuse, Tune::Normal, cf(), line("mynetworks"),
            "'mynetworks' contains a /0 network: every sender on the internet counts as local and may relay mail through this server (spam, blocklists).\nFix: set 'mynetworks = 127.0.0.0/8 [::1]/128' (plus your own subnets) and run 'postfix reload'.".into()));
    } else if p.get("mynetworks_style").is_some_and(|s| s.0 == "class") && !p.contains_key("mynetworks") {
        out.push(nf(relay_title, Flaw::OpenAbuse, Tune::Lower, cf(), line("mynetworks_style"),
            "'mynetworks_style = class' trusts the whole address class of the server's network (possibly thousands of foreign addresses).\nFix: set 'mynetworks' explicitly (e.g. 127.0.0.0/8 [::1]/128) and run 'postfix reload'.".into()));
    } else {
        let relay = postfix_restrictions(p.get("smtpd_relay_restrictions"));
        let rcpt = postfix_restrictions(p.get("smtpd_recipient_restrictions"));
        if relay == Rs::Open && rcpt != Rs::Closed {
            out.push(nf(relay_title, Flaw::OpenAbuse, Tune::Normal, cf(), line("smtpd_relay_restrictions"),
                "'smtpd_relay_restrictions' permits everyone before 'reject_unauth_destination'/'defer_unauth_destination': the server relays mail for anybody.\nFix: use 'permit_mynetworks, permit_sasl_authenticated, defer_unauth_destination' and run 'postfix reload'.".into()));
        } else if relay == Rs::Unset && rcpt == Rs::Open {
            out.push(nf(relay_title, Flaw::OpenAbuse, Tune::Lower, cf(), line("smtpd_recipient_restrictions"),
                "'smtpd_recipient_restrictions' permits everyone without 'reject_unauth_destination'. Postfix 2.10 and newer are protected by their default 'smtpd_relay_restrictions' – older versions relay for anybody.\nFix: end the list with 'reject_unauth_destination' and run 'postfix reload'.".into()));
        }
    }
    let on = |k: &str| p.get(k).is_some_and(|x| truthy(&x.0));
    let tls_forced = on("smtpd_tls_auth_only") || p.get("smtpd_tls_security_level").is_some_and(|x| x.0 == "encrypt") || master.contains("smtpd_tls_auth_only=yes") || master.contains("smtpd_tls_security_level=encrypt") || master.contains("smtpd_tls_wrappermode=yes");
    if on("smtpd_sasl_auth_enable") && !tls_forced {
        out.push(nf("Weak protocol enabled: Postfix SASL login without TLS", Flaw::Weak(Severity::Medium), Tune::Normal, cf(), line("smtpd_sasl_auth_enable"),
            "SASL login is enabled but TLS is not required before the login ('smtpd_tls_auth_only = no'): passwords can cross the network in clear text.\nFix: set 'smtpd_tls_auth_only = yes' (or 'smtpd_tls_security_level = encrypt' on the submission port) and run 'postfix reload'.".into()));
    }
    out
}

fn postfix_reader(_p: &Proc, fs: &FsRoot) -> Vec<Finding> {
    let Some(main) = fs.read_string("/etc/postfix/main.cf", SMALL) else { return Vec::new() };
    postfix(&main, &fs.read_string("/etc/postfix/master.cf", SMALL).unwrap_or_default())
}

/// Dovecot (2.3 names): top-level `name = value`, last value wins, blocks `{ }` are skipped
pub fn dovecot(lines: &[Line]) -> Vec<Finding> {
    let mut depth = 0i32;
    let mut vals: BTreeMap<String, (String, String, usize)> = BTreeMap::new();
    for l in lines {
        let t = l.text.as_str();
        if t.ends_with('{') {
            depth += 1;
            continue;
        }
        if t == "}" {
            depth = (depth - 1).max(0);
            continue;
        }
        if depth == 0 {
            if let Some((k, v)) = t.split_once('=') {
                vals.insert(k.trim().to_string(), (v.trim().to_string(), l.file.clone(), l.no));
            }
        }
    }
    if vals.contains_key("dovecot_config_version") {
        return Vec::new(); // Dovecot 2.4 renamed the settings: unknown, no finding
    }
    let mut out = Vec::new();
    if let (Some(p), Some(s)) = (vals.get("disable_plaintext_auth"), vals.get("ssl")) {
        if falsy(&p.0) && falsy(&s.0) {
            out.push(nf("Weak protocol enabled: Dovecot plaintext login", Flaw::Weak(Severity::Medium), Tune::Normal, Some(s.1.clone()), s.2,
                format!("'disable_plaintext_auth = no' together with 'ssl = no' (line {} of {}): passwords are sent unencrypted.\nFix: set 'ssl = required' and 'disable_plaintext_auth = yes', then restart dovecot.", s.2, s.1)));
        }
    }
    if let Some(m) = vals.get("ssl_min_protocol") {
        if matches!(m.0.as_str(), "SSLv3" | "TLSv1" | "TLSv1.1") {
            out.push(nf("Weak protocol enabled: Dovecot TLS below 1.2", Flaw::Weak(Severity::Low), Tune::Normal, Some(m.1.clone()), m.2,
                format!("'ssl_min_protocol = {}' (line {} of {}) allows outdated TLS versions.\nFix: set 'ssl_min_protocol = TLSv1.2' and restart dovecot.", m.0, m.2, m.1)));
        }
    }
    out
}

fn dovecot_reader(_p: &Proc, fs: &FsRoot) -> Vec<Finding> {
    let inc = |l: &str| {
        let r = l.strip_prefix("!include_try").or_else(|| l.strip_prefix("!include"))?.trim();
        Some(if r.starts_with('/') { r.to_string() } else { format!("/etc/dovecot/{r}") })
    };
    dovecot(&flatten(fs, "/etc/dovecot/dovecot.conf", &inc, false))
}

// ---------------------------------------------------------------------------------------------
// kubelet

pub fn kubelet(config: &str, args: &[String]) -> Vec<Finding> {
    let arg_anon = args.iter().any(|a| a == "--anonymous-auth=true");
    let cfg_anon = crate::exposure::yaml_get(config, "authentication.anonymous.enabled").is_some_and(|v| truthy(&v));
    if !(arg_anon || cfg_anon) {
        return Vec::new();
    }
    let always = crate::exposure::yaml_get(config, "authorization.mode").is_some_and(|m| m == "AlwaysAllow") || args.iter().any(|a| a == "--authorization-mode=AlwaysAllow");
    vec![nf(
        "Service without password reachable: kubelet",
        Flaw::NoAuth,
        if always { Tune::Raise } else { Tune::Normal },
        Some("/var/lib/kubelet/config.yaml".into()),
        0,
        format!("The kubelet accepts anonymous requests{}: anyone who reaches the port can list and run containers on this node.\nFix: set 'authentication.anonymous.enabled: false' and 'authorization.mode: Webhook' in the kubelet configuration and restart the kubelet.", if always { " and authorizes everything (AlwaysAllow)" } else { "" }),
    )]
}

fn kubelet_reader(p: &Proc, fs: &FsRoot) -> Vec<Finding> {
    let path = conf_arg(p, &["--config"], "/var/lib/kubelet/config.yaml");
    kubelet(&fs.read_string(&path, SMALL).unwrap_or_default(), &p.args)
}

// ---------------------------------------------------------------------------------------------
// Jenkins, Tomcat (AJP, Manager), Keycloak, DNS forwarder dnsmasq, log/metric services without login

fn xml_strip_comments(xml: &str) -> String {
    let mut t = String::with_capacity(xml.len());
    let mut rest = xml;
    while let Some(i) = rest.find("<!--") {
        t.push_str(&rest[..i]);
        rest = rest[i..].find("-->").map_or("", |j| &rest[i + j + 3..]);
    }
    t.push_str(rest);
    t
}

/// Value of the attribute `name="…"` in one XML tag
fn xml_attr<'a>(tag: &'a str, name: &str) -> Option<&'a str> {
    let key = format!("{name}=\"");
    let mut from = 0;
    while let Some(i) = tag[from..].find(&key) {
        let at = from + i;
        if at == 0 || tag.as_bytes()[at - 1].is_ascii_whitespace() {
            let v = &tag[at + key.len()..];
            return v.split('"').next();
        }
        from = at + key.len();
    }
    None
}

/// Jenkins `config.xml`: security switched off or "unsecured" authorization strategy
pub fn jenkins_config(xml: &str) -> Option<&'static str> {
    let t = xml_strip_comments(xml);
    if t.contains("<useSecurity>false</useSecurity>") {
        return Some("<useSecurity>false</useSecurity>: security is switched off");
    }
    if t.contains("AuthorizationStrategy$Unsecured") {
        return Some("the authorization strategy is 'Unsecured' (everyone may do everything)");
    }
    None
}

fn jenkins_reader(p: &Proc, fs: &FsRoot) -> Vec<Finding> {
    let mut homes: Vec<String> = p.args.iter().filter_map(|a| a.strip_prefix("-DJENKINS_HOME=").map(str::to_string)).collect();
    homes.extend(["/var/lib/jenkins", "/var/jenkins_home"].map(String::from));
    for h in homes {
        let f = format!("{}/config.xml", h.trim_end_matches('/'));
        if let Some(t) = fs.read_string(&f, SMALL) {
            return match jenkins_config(&t) {
                Some(why) => vec![nf("Service without password reachable: Jenkins", Flaw::NoAuth, Tune::Raise, Some(f.clone()), 0,
                    format!("Jenkins in {h}: {why}. The script console gives anyone who reaches the port full control of the server.\nFix: enable security (Manage Jenkins > Security: a security realm and 'Logged-in users can do anything'), restart Jenkins."))],
                None => Vec::new(),
            };
        }
    }
    Vec::new()
}

fn tomcat_dirs(p: &Proc) -> Vec<String> {
    let mut v: Vec<String> = ["-Dcatalina.base=", "-Dcatalina.home="].iter().filter_map(|k| p.args.iter().find_map(|a| a.strip_prefix(k).map(str::to_string))).collect();
    v.dedup();
    v
}

/// Tomcat `server.xml`: AJP connector without secret (Ghostcat)
pub fn tomcat_ajp(server_xml: &str) -> Option<(&'static str, Tune)> {
    let t = xml_strip_comments(server_xml);
    for part in t.split("<Connector").skip(1) {
        let tag = part.split('>').next().unwrap_or("");
        if !xml_attr(tag, "protocol").is_some_and(|v| v.starts_with("AJP") || v.contains("Ajp")) {
            continue;
        }
        if xml_attr(tag, "secretRequired") == Some("false") {
            return Some(("the AJP connector sets secretRequired=\"false\"", Tune::Raise));
        }
        if xml_attr(tag, "secret").is_none() && xml_attr(tag, "secretRequired").is_none() {
            return Some(("the AJP connector has no 'secret' (Tomcat before 9.0.31, 8.5.51 and 7.0.100 accepts everyone – the Ghostcat flaw; newer versions refuse to start it)", Tune::Normal));
        }
    }
    None
}

fn tomcat_ajp_reader(p: &Proc, fs: &FsRoot) -> Vec<Finding> {
    for d in tomcat_dirs(p) {
        let f = format!("{d}/conf/server.xml");
        if let Some(t) = fs.read_string(&f, SMALL) {
            return tomcat_ajp(&t).map(|(why, tune)| nf("Service without password reachable: Tomcat AJP", Flaw::NoAuth, tune, Some(f.clone()), 0,
                format!("In {f}: {why}. Anyone who reaches the AJP port can read files of the web applications and may execute code.\nFix: remove the AJP connector or set a 'secret' and 'secretRequired=\"true\"', bind it to 127.0.0.1 ('address') and update Tomcat; restart it."))).into_iter().collect();
        }
    }
    Vec::new()
}

/// Tomcat Manager reachable by everyone: web app present, a user with `manager-gui`, no address valve
pub fn tomcat_manager_open(users_xml: &str, context_xml: &str) -> bool {
    let users = xml_strip_comments(users_xml);
    let ctx = xml_strip_comments(context_xml);
    users.contains("manager-gui") && (!(ctx.contains("RemoteAddrValve") || ctx.contains("RemoteCIDRValve")) || ctx.contains("allow=\".*\""))
}

fn tomcat_manager_reader(p: &Proc, fs: &FsRoot) -> Vec<Finding> {
    for d in tomcat_dirs(p) {
        if !fs.is_dir(&format!("{d}/webapps/manager")) {
            continue;
        }
        let users = fs.read_string(&format!("{d}/conf/tomcat-users.xml"), SMALL).unwrap_or_default();
        let ctx = fs.read_string(&format!("{d}/webapps/manager/META-INF/context.xml"), SMALL).unwrap_or_default();
        if tomcat_manager_open(&users, &ctx) {
            return vec![nf("Admin interface reachable from the internet: Tomcat Manager", Flaw::Panel, Tune::Normal, Some(format!("{d}/conf/tomcat-users.xml")), 0,
                "The Tomcat Manager web application is installed, a user with the role 'manager-gui' exists and no RemoteAddrValve limits access (webapps/manager/META-INF/context.xml). Anyone who guesses the password can deploy code.\nFix: remove the Manager app if it is not needed, or restore the RemoteAddrValve with your own addresses; use a strong password.".into())];
        }
        return Vec::new();
    }
    Vec::new()
}

/// Keycloak (Quarkus distribution; plan B10 b): development mode, plain HTTP, any Host header, readable secrets in `keycloak.conf`.
/// Never started, never asked: command line, `conf/keycloak.conf` and the allowlisted `KC_*` environment of a Docker container.
/// The login page and the admin console of Keycloak are meant to be public and are never reported.
pub struct KcInput<'a> {
    pub args: &'a [String],
    /// allowlisted, reduced environment (`KC_HTTP_ENABLED` = true/false …)
    pub env: &'a std::collections::HashMap<String, String>,
    /// text of `keycloak.conf` (file name for the findings)
    pub conf: Option<(&'a str, &'a str)>,
    /// mode of `keycloak.conf` (None = unknown)
    pub conf_mode: Option<u32>,
}

/// `--name=value` or `--name value` of the command line
fn kc_arg(args: &[String], name: &str) -> Option<String> {
    let flag = format!("--{name}");
    for (i, a) in args.iter().enumerate() {
        if let Some(v) = a.strip_prefix(&format!("{flag}=")) {
            return Some(v.to_string());
        }
        if *a == flag {
            return args.get(i + 1).filter(|n| !n.starts_with('-')).cloned();
        }
    }
    None
}

/// `key=value` of keycloak.conf (profile prefix `%prod.` allowed, other profiles ignored); (value, line); the last one wins
fn kc_conf(text: &str, key: &str) -> Option<(String, usize)> {
    let mut out = None;
    for (i, raw) in text.lines().enumerate().take(5000) {
        let l = raw.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let l = match l.strip_prefix('%') {
            Some(r) => match r.strip_prefix("prod.") {
                Some(x) => x,
                None => continue,
            },
            None => l,
        };
        if let Some((k, v)) = l.split_once('=') {
            if k.trim() == key {
                out = Some((v.trim().trim_matches('"').to_string(), i + 1));
            }
        }
    }
    out
}

pub fn keycloak(i: &KcInput) -> Vec<Finding> {
    let mut out = Vec::new();
    let dev = i.args.iter().any(|a| a.contains("start-dev"));
    let conf_file = i.conf.map(|c| c.0.to_string());
    let option = |cli: &str, env: &str| -> Option<String> {
        kc_arg(i.args, cli).or_else(|| i.env.get(env).cloned()).or_else(|| i.conf.and_then(|c| kc_conf(c.1, cli)).map(|v| v.0))
    };
    if dev {
        out.push(nf("Weak protocol enabled: Keycloak development mode", Flaw::Weak(Severity::Medium), Tune::Normal, None, 0,
            "Keycloak was started with 'start-dev': development mode uses plain HTTP, an embedded database and relaxed security settings.\nFix: start it with 'kc.sh start' (or '--optimized') behind TLS with a production database. The login page of Keycloak itself is meant to be public and is not reported.".into()));
    } else {
        let http = option("http-enabled", "KC_HTTP_ENABLED").is_some_and(|v| truthy(&v));
        if http {
            let proxy = option("proxy-headers", "KC_PROXY_HEADERS").or_else(|| option("proxy", "KC_PROXY")).is_some_and(|v| !v.is_empty() && !v.eq_ignore_ascii_case("none") && !falsy(&v));
            let line = i.conf.and_then(|c| kc_conf(c.1, "http-enabled")).map_or(0, |v| v.1);
            out.push(nf(
                "Weak protocol enabled: Keycloak serves plain HTTP",
                Flaw::Weak(if proxy { Severity::Low } else { Severity::Medium }),
                Tune::Normal,
                conf_file.clone().filter(|_| line > 0),
                line,
                format!(
                    "Keycloak accepts plain HTTP (http-enabled=true){}: passwords and session tokens cross the network in clear text unless every client reaches it through a TLS-terminating proxy.\nFix: let Keycloak serve HTTPS (https-certificate-file, https-certificate-key-file) or bind it to 127.0.0.1 / a private address behind the proxy (http-host=127.0.0.1), and set proxy-headers (edge or reencrypt).",
                    if proxy { ", a proxy setting is present, but the HTTP port is reachable directly" } else { "" }
                ),
            ));
        }
        let strict = option("hostname-strict", "KC_HOSTNAME_STRICT");
        if strict.as_deref().is_some_and(falsy) {
            let line = i.conf.and_then(|c| kc_conf(c.1, "hostname-strict")).map_or(0, |v| v.1);
            out.push(nf(
                "Weak protocol enabled: Keycloak accepts any Host header",
                Flaw::Weak(Severity::Low),
                Tune::Normal,
                conf_file.clone().filter(|_| line > 0),
                line,
                "hostname-strict=false lets Keycloak build links (password reset mails, redirects) from the Host header of the request, so an attacker can have a reset link point to their own server.\nFix: set the fixed 'hostname' (for example https://login.example.com) and remove hostname-strict=false.".into(),
            ));
        }
    }
    // secrets in clear text in a configuration file other users can read (values never leave the host)
    if let (Some((file, text)), Some(mode)) = (i.conf, i.conf_mode) {
        if mode & 0o004 != 0 {
            let keys = ["db-password", "https-key-store-password", "https-trust-store-password"];
            let hit = keys.iter().find_map(|k| kc_conf(text, k).filter(|(v, _)| !v.is_empty() && !v.contains("${")).map(|(_, l)| (*k, l)));
            if let Some((k, l)) = hit {
                out.push(nf(
                    "Credential file readable by all users",
                    Flaw::FileReadable,
                    Tune::Normal,
                    Some(file.to_string()),
                    l,
                    format!("The Keycloak configuration {file} contains a clear-text secret ({k}, line {l}) and can be read by every user of the server.\nFix: chmod 600 {file} (owner = the Keycloak user), or keep the secret in the Keycloak vault or an environment variable instead of the file."),
                ));
            }
        }
    }
    out
}

/// `/opt/keycloak/bin/..` → `/opt/keycloak` (text only)
fn kc_clean(p: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for c in p.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            c => parts.push(c),
        }
    }
    format!("/{}", parts.join("/"))
}

fn keycloak_reader(p: &Proc, fs: &FsRoot) -> Vec<Finding> {
    let jvm = |name: &str| p.args.iter().find_map(|a| a.strip_prefix(&format!("-D{name}=")).map(str::to_string)).filter(|v| v.starts_with('/'));
    let home = jvm("kc.home.dir").map(|h| kc_clean(&h)).unwrap_or_else(|| "/opt/keycloak".to_string());
    let conf_dir = jvm("jboss.server.config.dir").map(|h| kc_clean(&h)).unwrap_or_else(|| format!("{home}/conf"));
    let conf_path = kc_arg(&p.args, "config-file").filter(|v| v.starts_with('/')).or_else(|| jvm("kc.config.file")).unwrap_or_else(|| format!("{conf_dir}/keycloak.conf"));
    let text = fs.read_string(&conf_path, SMALL);
    let mode = {
        use std::os::unix::fs::MetadataExt;
        text.as_ref().and_then(|_| std::fs::metadata(fs.display(&conf_path)).ok().map(|m| m.mode()))
    };
    keycloak(&KcInput { args: &p.args, env: &p.env, conf: text.as_deref().map(|t| (conf_path.as_str(), t)), conf_mode: mode })
}


// ---------------------------------------------------------------------------------------------
// HashiCorp Vault (plan B10 c): `vault server` – development mode, listener without TLS, secrets in the configuration.
// Never asked (no connection to port 8200), never started. A public Vault API with TLS is the purpose of the service
// and is not reported (decision 10.12.). Values of tokens/passwords never appear in a finding.

/// Configuration text without comments (`#`, `//`, `/* */`); quoted strings are kept as they are
pub fn strip_hcl_comments(t: &str) -> String {
    let b: Vec<char> = t.chars().collect();
    let mut out = String::with_capacity(t.len());
    let (mut i, mut in_str) = (0usize, false);
    while i < b.len() {
        let c = b[i];
        if in_str {
            out.push(c);
            if c == '\\' && i + 1 < b.len() {
                out.push(b[i + 1]);
                i += 1;
            } else if c == '"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        match c {
            '"' => {
                in_str = true;
                out.push(c);
            }
            '#' => {
                while i < b.len() && b[i] != '\n' {
                    i += 1;
                }
                continue;
            }
            '/' if b.get(i + 1) == Some(&'/') => {
                while i < b.len() && b[i] != '\n' {
                    i += 1;
                }
                continue;
            }
            '/' if b.get(i + 1) == Some(&'*') => {
                i += 2;
                while i + 1 < b.len() && !(b[i] == '*' && b[i + 1] == '/') {
                    i += 1;
                }
                i += 2;
                continue;
            }
            _ => out.push(c),
        }
        i += 1;
    }
    out
}

/// Text of the `{ … }` / `[ … ]` after position `from` (braces counted outside strings)
fn vault_block(t: &str, from: usize) -> Option<&str> {
    let s = &t[from..];
    let open = s.find(['{', '['])?;
    let (mut depth, mut in_str, mut esc) = (0i32, false, false);
    for (i, c) in s[open..].char_indices() {
        if in_str {
            if esc {
                esc = false;
            } else if c == '\\' {
                esc = true;
            } else if c == '"' {
                in_str = false;
            }
            continue;
        }
        match c {
            '"' => in_str = true,
            '{' | '[' => depth += 1,
            '}' | ']' => {
                depth -= 1;
                if depth == 0 {
                    return Some(&s[open..open + i + 1]);
                }
            }
            _ => {}
        }
    }
    None
}

/// Listeners without TLS: (address, line of the first such listener's file is not known here) – only listeners that are not loopback
pub fn vault_plain_listeners(text: &str) -> Vec<String> {
    static KW: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    static OFF: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    static ADDR: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let kw = KW.get_or_init(|| regex::Regex::new(r#"(?i)"?\blistener"?\s*[:=]?\s*(?:"tcp"|"unix")?"#).unwrap());
    let off = OFF.get_or_init(|| regex::Regex::new(r#"(?i)"?\btls_disable"?\s*[=:]\s*"?(1|true)"?\s*[,}\s]"#).unwrap());
    let addr = ADDR.get_or_init(|| regex::Regex::new(r#"(?i)"?\baddress"?\s*[=:]\s*"([^"]*)""#).unwrap());
    let t = strip_hcl_comments(text);
    let mut out = Vec::new();
    for m in kw.find_iter(&t).take(20) {
        let Some(block) = vault_block(&t, m.end()) else { continue };
        // a JSON list holds several listeners: look at every `tcp` object separately
        let parts: Vec<&str> = if block.starts_with('[') { block.split("\"tcp\"").skip(1).collect() } else { vec![block] };
        for p in parts {
            if !off.is_match(&format!("{p} ")) {
                continue;
            }
            let a = addr.captures(p).map(|c| c[1].to_string()).unwrap_or_else(|| "127.0.0.1:8200".to_string());
            let host = a.rsplit_once(':').map_or(a.as_str(), |h| h.0).trim_matches(['[', ']']);
            let loopback = host.starts_with("127.") || host == "localhost" || host == "::1";
            if !loopback {
                out.push(a);
            }
        }
    }
    out
}

pub struct VaultInput<'a> {
    pub args: &'a [String],
    /// configuration files: (path, text, mode)
    pub files: &'a [(String, String, Option<u32>)],
    /// swap space is active (`/proc/swaps` has an entry)
    pub swap: bool,
}

pub fn vault(i: &VaultInput) -> Vec<Finding> {
    let mut out = Vec::new();
    let dev = i.args.iter().any(|a| a == "-dev" || a == "--dev" || a.starts_with("-dev=") || a.starts_with("--dev="));
    if dev {
        out.push(nf("Weak protocol enabled: Vault development mode", Flaw::Weak(Severity::Medium), Tune::Normal, None, 0,
            "Vault was started with -dev: development mode keeps everything in memory, serves plain HTTP and is unsealed automatically. It is not meant for real data.\nFix: start Vault with a configuration file ('vault server -config=/etc/vault.d/vault.hcl'), TLS and a real storage backend.".into()));
        if i.args.iter().any(|a| a.starts_with("-dev-root-token-id") || a.starts_with("--dev-root-token-id")) {
            out.push(nf("Service without password reachable: Vault dev server with a fixed root token", Flaw::NoAuth, Tune::Raise, None, 0,
                "Vault runs in development mode with a fixed root token (-dev-root-token-id) that is easy to guess: anyone who reaches the port has full control of every secret.\nFix: stop the dev server; use a real configuration, or bind it to 127.0.0.1 only.".into()));
        }
    }
    let mut plain_done = false;
    let mut mlock_off = false;
    let mut raft = false;
    for (path, text, mode) in i.files {
        let clean = strip_hcl_comments(text);
        if !plain_done {
            if !vault_plain_listeners(text).is_empty() {
                plain_done = true;
                out.push(nf("Weak protocol enabled: Vault listener without TLS", Flaw::Weak(Severity::Medium), Tune::Normal, Some(path.clone()), 0,
                    format!("A Vault listener in {path} has tls_disable set: tokens and secrets cross the network in clear text.\nFix: set tls_cert_file and tls_key_file in the listener block and remove tls_disable, or keep the listener on 127.0.0.1 behind a TLS proxy."),
                ));
            }
        }
        static ML: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
        static RAFT: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
        static SECRET: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
        let ml = ML.get_or_init(|| regex::Regex::new(r#"(?im)"?\bdisable_mlock"?\s*[=:]\s*"?(true|1)"?"#).unwrap());
        let rf = RAFT.get_or_init(|| regex::Regex::new(r#"(?i)"?\bstorage"?\s*[:=]?\s*\{?\s*"raft""#).unwrap());
        let sec = SECRET.get_or_init(|| regex::Regex::new(r#"(?im)"?\b(access_key|secret_key|token|password|client_secret)"?\s*[=:]\s*"([^"\r\n]+)""#).unwrap());
        mlock_off |= ml.is_match(&clean);
        raft |= rf.is_match(&clean);
        if mode.is_some_and(|m| m & 0o004 != 0) {
            let hit = sec.captures_iter(&clean).find(|c| !c[2].contains("${") && !c[2].trim().is_empty());
            if let Some(c) = hit {
                let key = c[1].to_string();
                if !out.iter().any(|f| f.flaw == Flaw::FileReadable && f.file.as_deref() == Some(path.as_str())) {
                    out.push(nf("Credential file readable by all users", Flaw::FileReadable, Tune::Normal, Some(path.clone()), 0,
                        format!("The Vault configuration {path} contains a clear-text credential ({key}) and can be read by every user of the server.\nFix: chmod 640 {path} (owner root, group vault) and use environment variables or the cloud provider's identity instead of keys in the file."),
                    ));
                }
            }
        }
    }
    if mlock_off && i.swap && !raft {
        out.push(nf("Weak protocol enabled: Vault memory lock disabled while swap is active", Flaw::Hygiene(Severity::Info), Tune::Normal, None, 0,
            "disable_mlock is set and the server uses swap space: Vault's secrets in memory can be written to disk.\nFix: remove disable_mlock (give the binary the IPC_LOCK capability: setcap cap_ipc_lock=+ep) or disable swap; with integrated storage (raft) HashiCorp recommends disable_mlock, then this hint does not apply (hint only).".into()));
    }
    out
}

/// `-config=<path>` / `-config <path>` (also `--config`), several allowed
fn vault_config_args(args: &[String]) -> Vec<String> {
    let mut v = Vec::new();
    for (n, a) in args.iter().enumerate() {
        for f in ["-config", "--config"] {
            if let Some(p) = a.strip_prefix(&format!("{f}=")) {
                v.push(p.to_string());
            } else if a == f {
                if let Some(p) = args.get(n + 1) {
                    v.push(p.clone());
                }
            }
        }
    }
    v
}

fn vault_reader(p: &Proc, fs: &FsRoot) -> Vec<Finding> {
    use std::os::unix::fs::MetadataExt;
    let mut paths = vault_config_args(&p.args);
    if paths.is_empty() && !p.args.iter().any(|a| a == "-dev" || a == "--dev") {
        // package layout (unit file of the vendor packages) and the Docker image
        for d in ["/etc/vault.d", "/vault/config"] {
            if fs.is_dir(d) {
                paths.push(d.to_string());
            }
        }
    }
    let mut files: Vec<(String, String, Option<u32>)> = Vec::new();
    for path in paths.into_iter().take(10) {
        let list: Vec<String> = if fs.is_dir(&path) {
            let mut v: Vec<String> = fs.read_dir(&path, 200).into_iter().filter(|(n, k)| *k == Kind::File && (n.ends_with(".hcl") || n.ends_with(".json"))).map(|(n, _)| format!("{}/{n}", path.trim_end_matches('/'))).collect();
            v.sort();
            v.truncate(50);
            v
        } else {
            vec![path]
        };
        for f in list {
            if files.len() >= 50 {
                break;
            }
            if let Some(t) = fs.read_string(&f, SMALL) {
                let mode = std::fs::metadata(fs.display(&f)).ok().map(|m| m.mode());
                files.push((f, t, mode));
            }
        }
    }
    let swap = std::fs::read_to_string("/proc/swaps").map(|t| t.lines().skip(1).any(|l| !l.trim().is_empty())).unwrap_or(false);
    vault(&VaultInput { args: &p.args, files: &files, swap })
}

/// dnsmasq: explicit binding to an interface/address (an answering resolver on that interface)
pub fn dnsmasq(lines: &[Line]) -> Option<&Line> {
    let mut hit = None;
    for l in lines {
        let (k, v) = l.text.split_once('=').map(|(k, v)| (k.trim(), v.trim())).unwrap_or((l.text.trim(), ""));
        match k {
            "local-service" => return None,
            "interface" | "listen-address" if v != "lo" && !v.starts_with("127.") && v != "::1" && !v.is_empty() => hit = hit.or(Some(l)),
            _ => {}
        }
    }
    hit
}

fn dnsmasq_reader(_p: &Proc, fs: &FsRoot) -> Vec<Finding> {
    let inc = |l: &str| {
        let (k, v) = l.split_once('=')?;
        match k.trim() {
            "conf-file" => Some(v.trim().to_string()),
            "conf-dir" => Some(format!("{}/*", v.trim().split(',').next().unwrap_or("").trim_end_matches('/'))),
            _ => None,
        }
    };
    let lines = flatten(fs, "/etc/dnsmasq.conf", &inc, true);
    dnsmasq(&lines).map(|l| nf("Weak protocol enabled: dnsmasq resolver on a public interface", Flaw::Weak(Severity::Low), Tune::Normal, Some(l.file.clone()), l.no,
        format!("dnsmasq is bound explicitly to an interface or address ('{}', line {} of {}) and 'local-service' is not set: if the interface is public, the server may answer DNS queries from the internet (open resolver, DDoS amplification). Only the TCP port could be seen from here; UDP/53 is assumed to be open too (suspected, not proven).\nFix: add 'local-service' (or 'except-interface=<public interface>') and restart dnsmasq.", l.text.split('=').next().unwrap_or("").trim(), l.no, l.file))).into_iter().collect()
}

macro_rules! open_service {
    ($name:ident, $title:expr, $tune:expr, $why:expr) => {
        fn $name(_p: &Proc, _fs: &FsRoot) -> Vec<Finding> {
            vec![nf($title, Flaw::NoAuth, $tune, None, 0, format!("{} has no login of its own: anyone who reaches the port can {}.\nFix: bind it to 127.0.0.1 (or the private address) and put a reverse proxy with basic authentication or a VPN in front of it; a firewall alone is not enough for Docker-published ports.", $title.trim_start_matches("Service without password reachable: "), $why))]
        }
    };
}
open_service!(loki_reader, "Service without password reachable: Loki", Tune::Normal, "read all collected logs and push fake entries");
open_service!(tempo_reader, "Service without password reachable: Tempo", Tune::Normal, "read all collected traces");
open_service!(jaeger_reader, "Service without password reachable: Jaeger", Tune::Normal, "browse all collected traces (they often contain tokens, user data and internal host names)");
open_service!(node_exporter_reader, "Service without password reachable: Node Exporter", Tune::Medium, "read detailed system metrics (software versions, mounts, network layout)");
open_service!(fluentd_reader, "Service without password reachable: Fluentd", Tune::Medium, "inject log lines");
open_service!(alloy_reader, "Service without password reachable: Grafana Alloy", Tune::Medium, "read its configuration and metrics");
open_service!(vector_reader, "Service without password reachable: Vector", Tune::Medium, "read its API (configuration and topology)");

/// Docker hardening hints without a TCP listener: info only, never an alert (check `service_weak_protocol`, category hardening)
pub fn docker_hygiene(daemon_json: &str, group_line: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(daemon_json).unwrap_or(serde_json::Value::Null);
    let mut missing = Vec::new();
    if v.get("userns-remap").and_then(|x| x.as_str()).map_or(true, str::is_empty) {
        missing.push("userns-remap is not set (root in a container is root on the host)");
    }
    if v.get("icc").and_then(|x| x.as_bool()) != Some(false) {
        missing.push("icc is not disabled (containers on the default bridge can reach each other)");
    }
    if v.get("live-restore").and_then(|x| x.as_bool()) != Some(true) {
        missing.push("live-restore is off (containers stop when the daemon restarts)");
    }
    let members: Vec<&str> = group_line.rsplit(':').next().unwrap_or("").split(',').filter(|m| !m.is_empty()).collect();
    let mut out = missing.join("; ");
    if !members.is_empty() {
        if !out.is_empty() {
            out.push_str("; ");
        }
        out.push_str(&format!("members of the group 'docker' (equal to root): {}", members.iter().take(8).cloned().collect::<Vec<_>>().join(", ")));
    }
    (!out.is_empty()).then_some(out)
}

/// Info hit about the Docker daemon (host with a Docker socket); never part of the score
pub fn docker_hygiene_hit(host: &FsRoot) -> Option<Hit> {
    if !(host.exists("/var/run/docker.sock") || host.exists("/run/docker.sock")) {
        return None;
    }
    let json = host.read_string("/etc/docker/daemon.json", SMALL).unwrap_or_default();
    let group = host.read_string("/etc/group", SMALL).unwrap_or_default().lines().find(|l| l.starts_with("docker:")).unwrap_or("").to_string();
    let t = docker_hygiene(&json, &group)?;
    Some(Hit {
        check: "service_weak_protocol",
        severity: Severity::Info,
        title: "Weak protocol enabled: Docker daemon defaults (/var/run/docker.sock)".into(),
        path: host.exists("/etc/docker/daemon.json").then(|| "/etc/docker/daemon.json".to_string()),
        detail: format!("{t}.\nThese are hints only, not a vulnerability. Fix (optional): set \"userns-remap\": \"default\", \"icc\": false and \"live-restore\": true in /etc/docker/daemon.json and restart Docker – test your containers first."),
    })
}

// ---------------------------------------------------------------------------------------------
// NFS exports and FTP servers (coverage plan A5)
//
// NFS: the kernel server has no process that owns the listener, so it cannot be found through `CONF_CHECKS`; the entry point
// `nfs_hits` looks for a TCP listener on 2049 and reads `/etc/exports` + `/etc/exports.d/*.exports` (the configuration,
// not the live state of `exportfs`). FTP: vsftpd, ProFTPD and Pure-FTPd are processes with a listener, so they are
// ordinary table rows. Client addresses, user names and passwords never appear in a finding.

/// Logical lines: continuation (`\` at the end) joined, comments (`#` at the start) and blank lines dropped; (line no., text)
fn logical_lines(text: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let (mut cur, mut start) = (String::new(), 0usize);
    for (i, raw) in text.lines().enumerate().take(50_000) {
        if cur.is_empty() {
            start = i + 1;
        }
        let t = raw.trim_end();
        if let Some(h) = t.strip_suffix('\\') {
            if cur.len() < 65_536 {
                cur.push_str(h);
                cur.push(' ');
            }
            continue;
        }
        cur.push_str(t);
        let l = cur.trim().to_string();
        cur.clear();
        if !l.is_empty() && !l.starts_with('#') {
            out.push((start, l));
        }
    }
    let l = cur.trim().to_string();
    if !l.is_empty() && !l.starts_with('#') {
        out.push((start, l));
    }
    out
}

/// (world, wide): `*`, empty and `/0` networks are everybody; wildcards in names and networks wider than /16 (IPv6: /32) are wide
fn nfs_client_class(c: &str) -> (bool, bool) {
    let c = c.trim().trim_start_matches('[');
    if c.is_empty() || c == "*" {
        return (true, true);
    }
    if let Some((addr, len)) = c.rsplit_once('/') {
        let addr = addr.trim_end_matches(']');
        let bits = len.parse::<u32>().ok().or_else(|| len.parse::<std::net::Ipv4Addr>().ok().map(|m| u32::from(m).leading_ones()));
        if let Some(b) = bits {
            let v6 = addr.contains(':');
            if b == 0 {
                return (true, true);
            }
            return (false, if v6 { b <= 32 } else { b <= 16 });
        }
    }
    (false, c.contains(['*', '?']))
}

struct NfsOpts {
    rw: bool,
    root: bool,
    krb: bool,
}

fn nfs_options(o: &str) -> NfsOpts {
    let (mut rw, mut nrs, mut all, mut anon0, mut krb) = (false, false, false, false, false);
    for x in o.split(',') {
        let x = x.trim().to_ascii_lowercase();
        match x.as_str() {
            "rw" => rw = true,
            "ro" => rw = false,
            "no_root_squash" => nrs = true,
            "root_squash" => nrs = false,
            "all_squash" => all = true,
            "no_all_squash" => all = false,
            "anonuid=0" => anon0 = true,
            _ => {
                if let Some(s) = x.strip_prefix("sec=") {
                    krb = !s.is_empty() && s.split(':').all(|f| f.starts_with("krb5"));
                }
            }
        }
    }
    // root on the client is root on the server: no_root_squash (unless all_squash maps everybody) or an anonymous id of 0
    NfsOpts { rw, root: anon0 || (nrs && !all), krb }
}

/// Splits one `exports(5)` line into the path and the (client, options) pairs; a blank before `(` means "everybody"
fn nfs_entry(l: &str) -> (String, Vec<(String, String)>) {
    let l = l.trim();
    let (path, rest) = if let Some(q) = l.strip_prefix('"') {
        q.split_once('"').unwrap_or((q, ""))
    } else {
        l.split_once(char::is_whitespace).unwrap_or((l, ""))
    };
    let mut clients = Vec::new();
    for t in rest.split_whitespace() {
        match t.split_once('(') {
            Some((host, o)) => clients.push((host.to_string(), o.trim_end_matches(')').to_string())),
            None => clients.push((t.to_string(), String::new())),
        }
    }
    (path.replace("\\040", " "), clients)
}

/// NFS exports (text of one `exports` file). One finding per kind: everybody, wide network, root squash off, system directory.
pub fn exports(text: &str, file: &str) -> Vec<Finding> {
    // (rank, line, writable) of the strongest "everybody" entry; first line of the other kinds
    let mut world: Option<(u8, usize, bool)> = None;
    let (mut wide, mut root, mut sysdir): (Option<usize>, Option<usize>, Option<(usize, String)>) = (None, None, None);
    for (no, l) in logical_lines(text).into_iter().take(5000) {
        let (path, clients) = nfs_entry(&l);
        if !path.starts_with('/') {
            continue;
        }
        let mut any_rw = false;
        for (c, o) in &clients {
            let (is_world, is_wide) = nfs_client_class(c);
            let o = nfs_options(o);
            any_rw |= o.rw;
            if is_world {
                // rank: 3 writable and root not squashed, 2 writable, 1 read only; Kerberos mitigates to 1
                let rank = if o.krb {
                    1
                } else if o.rw && o.root {
                    3
                } else if o.rw {
                    2
                } else {
                    1
                };
                if world.map_or(true, |w| rank > w.0) {
                    world = Some((rank, no, o.rw));
                }
            } else if o.rw && !o.krb {
                if o.root {
                    root = root.or(Some(no));
                } else if is_wide {
                    wide = wide.or(Some(no));
                }
            }
        }
        if any_rw && matches!(path.trim_end_matches('/'), "" | "/etc" | "/root" | "/home" | "/boot" | "/usr" | "/var") && sysdir.is_none() {
            sysdir = Some((no, if path.trim_end_matches('/').is_empty() { "/".to_string() } else { path.trim_end_matches('/').to_string() }));
        }
    }
    let mut out = Vec::new();
    if let Some((rank, no, rw)) = world {
        let (tune, what) = match rank {
            3 => (Tune::Raise, "read and write files, and root on their machine is root on this server (no_root_squash)"),
            2 => (Tune::Normal, "read and write files"),
            _ => (Tune::Lower, if rw { "read files (Kerberos is required)" } else { "read files" }),
        };
        out.push(nf(
            "Service without password reachable: NFS exports",
            Flaw::NoAuth,
            tune,
            Some(file.to_string()),
            no,
            format!("{file} line {no} exports a directory to every client (no address restriction): any computer that reaches the NFS port can {what}.\nFix: list the allowed hosts or networks in {file} (for example 192.168.1.0/24(rw,sync,root_squash)), mind that a blank before '(' applies the options to everybody, then run 'exportfs -ra'; or bind NFS to a private network and block port 2049 in the firewall."),
        ));
    }
    if let Some(no) = root {
        out.push(nf(
            "Weak protocol enabled: NFS no_root_squash",
            Flaw::Weak(Severity::Medium),
            Tune::Normal,
            Some(file.to_string()),
            no,
            format!("{file} line {no} exports a writable directory with no_root_squash (or anonuid=0): root on the listed client computers is root on this server's exported files, so a compromised client can plant SUID programs.\nFix: remove no_root_squash (root_squash is the default) unless a diskless client really needs it, then run 'exportfs -ra'."),
        ));
    }
    if let Some(no) = wide {
        out.push(nf(
            "Weak protocol enabled: NFS export to a wide network",
            Flaw::Weak(Severity::Medium),
            Tune::Normal,
            Some(file.to_string()),
            no,
            format!("{file} line {no} exports a writable directory to a wildcard host name or a network wider than /16.\nFix: limit the export to the hosts or the small network that need it, then run 'exportfs -ra'."),
        ));
    }
    if let Some((no, p)) = sysdir {
        out.push(nf(
            "Weak protocol enabled: NFS exports a system directory",
            Flaw::Hygiene(Severity::Low),
            Tune::Normal,
            Some(file.to_string()),
            no,
            format!("{file} line {no} exports the system directory {p} writable.\nFix: export a dedicated directory below /srv instead."),
        ));
    }
    out
}

fn nfs_rank(f: &Finding) -> u8 {
    match f.tune {
        Tune::Raise => 3,
        Tune::Normal => 2,
        _ => 1,
    }
}

fn bound_text(scope: Scope, addr: &str) -> String {
    match scope {
        Scope::Public if addr == "::" || addr == "0.0.0.0" => "all addresses".to_string(),
        _ => addr.to_string(),
    }
}

/// Builds the hit of a finding for a listener (shared by `analyze` and `nfs_hits`); `None` = not reportable at this binding
fn make_hit(f: Finding, scope: Scope, as_root: bool, addr: &str, port: u16, who: &str) -> Option<Hit> {
    let check = f.flaw.check();
    let severity = classify(f.flaw, scope, as_root, f.tune)?;
    if f.flaw == Flaw::FileReadable {
        return Some(Hit { check, severity, title: f.title, path: f.file, detail: f.detail });
    }
    Some(Hit {
        check,
        severity,
        title: format!("{} ({}:{})", f.title, addr, port),
        path: f.file,
        detail: format!("{}\n{}\nBound to {} (the kernel lists the listener; a hosting provider firewall is not visible from here).", who, f.detail, bound_text(scope, addr)),
    })
}

/// NFS server: a TCP listener on 2049 without a process owner (kernel `nfsd`) or owned by an NFS daemon; docker-proxy and
/// other owners are skipped (their exports are not in the host's `/etc/exports`).
pub fn nfs_hits(ls: &[crate::system::Listener], owners: &std::collections::HashMap<u64, (i32, String)>, host: &FsRoot) -> Vec<Hit> {
    let l = ls
        .iter()
        .filter(|l| l.proto.starts_with("tcp") && l.port == 2049)
        .filter(|l| match owners.get(&l.inode) {
            None => true,
            Some((_, c)) => {
                let c = c.to_ascii_lowercase();
                c.starts_with("nfsd") || c.starts_with("rpc.nfsd") || c.starts_with("unfsd")
            }
        })
        .max_by_key(|l| crate::exposure::scope_of(&l.addr, l.public));
    let Some(l) = l else { return Vec::new() };
    let scope = crate::exposure::scope_of(&l.addr, l.public);
    let mut files = vec!["/etc/exports".to_string()];
    let mut extra: Vec<String> = host.read_dir("/etc/exports.d", 100).into_iter().filter(|(n, k)| *k == Kind::File && n.ends_with(".exports")).map(|(n, _)| format!("/etc/exports.d/{n}")).collect();
    extra.sort();
    files.extend(extra);
    let mut found: Vec<Finding> = Vec::new();
    for f in files {
        let Some(t) = host.read_string(&f, SMALL) else { continue };
        for n in exports(&t, &f) {
            match found.iter_mut().find(|o| o.title == n.title) {
                Some(o) if nfs_rank(&n) > nfs_rank(o) => *o = n,
                Some(_) => {}
                None => found.push(n),
            }
        }
    }
    found.into_iter().filter_map(|f| make_hit(f, scope, false, &l.addr, l.port, "Process: kernel NFS server (nfsd)")).collect()
}

/// `key=value` lines of vsftpd (no blanks around `=`, otherwise vsftpd refuses to start): key -> (value, file, line)
fn vsftpd_map(lines: &[Line]) -> BTreeMap<String, (String, String, usize)> {
    let mut m = BTreeMap::new();
    for l in lines {
        let Some((k, v)) = l.text.split_once('=') else { continue };
        if k.is_empty() || k.contains(char::is_whitespace) || v.contains(char::is_whitespace) {
            continue;
        }
        m.insert(k.to_string(), (v.to_string(), l.file.clone(), l.no));
    }
    m
}

/// vsftpd.conf (includes do not exist); `ftp_user` = the account `ftp` exists (anonymous login needs it)
pub fn vsftpd(lines: &[Line], ftp_user: bool) -> Vec<Finding> {
    let mut out = Vec::new();
    if lines.is_empty() {
        return out;
    }
    let m = vsftpd_map(lines);
    let on = |k: &str| m.get(k).is_some_and(|v| v.0.eq_ignore_ascii_case("yes"));
    let at = |k: &str| m.get(k).map(|v| (Some(v.1.clone()), v.2)).unwrap_or((Some(lines[0].file.clone()), 0));
    // anonymous login: the default is YES (distributions ship NO)
    let anon = match m.get("anonymous_enable") {
        Some(v) => v.0.eq_ignore_ascii_case("yes"),
        None => ftp_user,
    };
    if anon {
        let write = on("write_enable") && (on("anon_upload_enable") || on("anon_mkdir_write_enable") || on("anon_other_write_enable"));
        let (file, no) = at("anonymous_enable");
        out.push(nf(
            "Service without password reachable: vsftpd anonymous FTP",
            Flaw::NoAuth,
            if write { Tune::Raise } else { Tune::Lower },
            file,
            no,
            format!(
                "vsftpd allows anonymous login{}: anybody can {}.\nFix: set anonymous_enable=NO in the vsftpd configuration (unless this is a public download server) and restart vsftpd.",
                if m.contains_key("anonymous_enable") { "" } else { " (anonymous_enable is not set and its default is YES)" },
                if write { "log in without a password and upload files (a place for malware and illegal content)" } else { "log in without a password and download the files in the FTP area" }
            ),
        ));
    }
    if on("local_enable") && !on("ssl_enable") {
        let (file, no) = at("local_enable");
        out.push(nf(
            "Weak protocol enabled: FTP login without TLS in vsftpd",
            Flaw::Weak(Severity::Medium),
            Tune::Normal,
            file,
            no,
            "vsftpd lets local users log in, but TLS is not enabled (ssl_enable is not YES): user names and passwords cross the network in clear text.\nFix: create a certificate, set ssl_enable=YES with rsa_cert_file, force_local_logins_ssl=YES and force_local_data_ssl=YES, then restart vsftpd; or use SFTP instead of FTP.".into(),
        ));
    }
    if on("ssl_enable") && m.get("force_local_logins_ssl").is_some_and(|v| v.0.eq_ignore_ascii_case("no")) {
        let (file, no) = at("force_local_logins_ssl");
        out.push(nf(
            "Weak protocol enabled: FTP clear-text login still allowed in vsftpd",
            Flaw::Weak(Severity::Low),
            Tune::Normal,
            file,
            no,
            "TLS is enabled in vsftpd, but force_local_logins_ssl=NO still allows logins without it.\nFix: set force_local_logins_ssl=YES.".into(),
        ));
    }
    if on("ssl_sslv2") || on("ssl_sslv3") {
        let (file, no) = at(if on("ssl_sslv2") { "ssl_sslv2" } else { "ssl_sslv3" });
        out.push(nf(
            "Weak protocol enabled: obsolete SSL version in vsftpd",
            Flaw::Weak(Severity::Low),
            Tune::Normal,
            file,
            no,
            "vsftpd enables SSLv2 or SSLv3, which are broken.\nFix: remove ssl_sslv2/ssl_sslv3 (or set them to NO) and use ssl_tlsv1_2=YES.".into(),
        ));
    }
    if on("local_enable") && !on("chroot_local_user") && !on("chroot_list_enable") {
        let (file, no) = at("local_enable");
        out.push(nf(
            "Weak protocol enabled: FTP users not locked into their home directory in vsftpd",
            Flaw::Hygiene(Severity::Info),
            Tune::Normal,
            file,
            no,
            "Local FTP users can browse the whole file system they have access to (chroot_local_user is not YES).\nFix: set chroot_local_user=YES (hint only).".into(),
        ));
    }
    out
}

/// First existing file of a list of candidates (a configured path wins)
fn first_file(fs: &FsRoot, want: Option<String>, candidates: &[&str]) -> Option<String> {
    if let Some(w) = want {
        return fs.exists(&w).then_some(w);
    }
    candidates.iter().find(|c| fs.exists(c)).map(|c| c.to_string())
}

fn has_ftp_user(fs: &FsRoot) -> bool {
    fs.read_string("/etc/passwd", SMALL).is_some_and(|t| t.lines().any(|l| l.starts_with("ftp:")))
}

fn vsftpd_reader(p: &Proc, fs: &FsRoot) -> Vec<Finding> {
    let want = p.args.iter().skip(1).find(|a| a.ends_with(".conf") && a.starts_with('/')).cloned();
    let Some(conf) = first_file(fs, want, &["/etc/vsftpd.conf", "/etc/vsftpd/vsftpd.conf"]) else { return Vec::new() };
    vsftpd(&flatten(fs, &conf, &|_| None, false), has_ftp_user(fs))
}

/// ProFTPD configuration with includes resolved; blocks are followed sequentially
pub fn proftpd(lines: &[Line]) -> Vec<Finding> {
    let mut out = Vec::new();
    if lines.is_empty() {
        return out;
    }
    let (mut any_load, mut tls_loaded) = (false, false);
    let (mut tls_on, mut sslv3, mut default_root): (Option<&Line>, Option<&Line>, bool) = (None, None, false);
    // (line, protected by <Limit WRITE> + DenyAll)
    let mut anon: Vec<(&Line, bool)> = Vec::new();
    let (mut in_anon, mut in_write_limit) = (false, false);
    for l in lines {
        let low = l.text.to_ascii_lowercase();
        let mut w = low.split_whitespace();
        let first = w.next().unwrap_or("");
        match first {
            "loadmodule" => {
                any_load = true;
                tls_loaded |= w.any(|m| m == "mod_tls.c");
            }
            "tlsengine" => {
                tls_on = if w.next().is_some_and(|v| v == "on") { Some(l) } else { None };
            }
            "tlsprotocol" if low.contains("sslv3") => sslv3 = Some(l),
            "defaultroot" => default_root = true,
            "denyall" if in_anon && in_write_limit => {
                if let Some(a) = anon.last_mut() {
                    a.1 = true;
                }
            }
            _ if first.starts_with("<anonymous") => {
                in_anon = true;
                anon.push((l, false));
            }
            _ if first == "</anonymous>" => in_anon = false,
            _ if first.starts_with("<limit") && in_anon => {
                let args: Vec<&str> = low.trim_start_matches("<limit").trim_end_matches('>').split_whitespace().collect();
                in_write_limit = args.iter().any(|t| *t == "write" || *t == "all");
            }
            _ if first == "</limit>" => in_write_limit = false,
            _ => {}
        }
    }
    if let Some((l, _)) = anon.iter().find(|a| !a.1).or(anon.first()) {
        let limited = anon.iter().all(|a| a.1);
        out.push(nf(
            "Service without password reachable: ProFTPD anonymous FTP",
            Flaw::NoAuth,
            if limited { Tune::Lower } else { Tune::Normal },
            Some(l.file.clone()),
            l.no,
            format!(
                "ProFTPD has an <Anonymous> block ({}:{}){}.\nFix: remove or comment out the <Anonymous> block unless this is a public download server (a <Limit WRITE> DenyAll block keeps it read-only), then restart ProFTPD.",
                l.file,
                l.no,
                if limited { " that denies writing" } else { " without a <Limit WRITE> DenyAll rule: anybody can log in without a password and may upload files" }
            ),
        ));
    }
    let tls_effective = tls_on.is_some() && (!any_load || tls_loaded);
    if !tls_effective {
        out.push(nf(
            "Weak protocol enabled: FTP login without TLS in ProFTPD",
            Flaw::Weak(Severity::Medium),
            Tune::Normal,
            Some(lines[0].file.clone()),
            0,
            "ProFTPD is not configured for TLS (TLSEngine on with mod_tls loaded is missing): user names and passwords cross the network in clear text.\nFix: include the tls.conf of your distribution (TLSEngine on, TLSRSACertificateFile, TLSRequired on), then restart ProFTPD; or use SFTP.".into(),
        ));
    } else if let Some(l) = sslv3 {
        out.push(nf(
            "Weak protocol enabled: obsolete SSL version in ProFTPD",
            Flaw::Weak(Severity::Low),
            Tune::Normal,
            Some(l.file.clone()),
            l.no,
            "ProFTPD's TLSProtocol still allows SSLv3, which is broken.\nFix: use 'TLSProtocol TLSv1.2 TLSv1.3'.".into(),
        ));
    }
    if !default_root {
        out.push(nf(
            "Weak protocol enabled: FTP users not locked into their home directory in ProFTPD",
            Flaw::Hygiene(Severity::Info),
            Tune::Normal,
            Some(lines[0].file.clone()),
            0,
            "No DefaultRoot directive: FTP users can browse the whole file system they have access to.\nFix: add 'DefaultRoot ~' (hint only).".into(),
        ));
    }
    out
}

fn proftpd_reader(p: &Proc, fs: &FsRoot) -> Vec<Finding> {
    let want = p.args.iter().position(|a| a == "-c" || a == "--config").and_then(|i| p.args.get(i + 1)).cloned().or_else(|| p.args.iter().find_map(|a| a.strip_prefix("--config=").map(str::to_string)));
    let Some(conf) = first_file(fs, want, &["/etc/proftpd/proftpd.conf", "/etc/proftpd.conf"]) else { return Vec::new() };
    let inc = |l: &str| {
        let (k, v) = l.split_once(char::is_whitespace)?;
        if !k.eq_ignore_ascii_case("include") {
            return None;
        }
        let v = v.trim().trim_matches('"');
        Some(if v.ends_with('/') { format!("{v}*.conf") } else { v.to_string() })
    };
    proftpd(&flatten(fs, &conf, &inc, false))
}

/// Pure-FTPd: `get(name)` yields the value of an option (file layout of Debian or `pure-ftpd.conf` of the RHEL family)
pub fn pureftpd(get: &dyn Fn(&str) -> Option<String>, ftp_user: bool) -> Vec<Finding> {
    let mut out = Vec::new();
    let file = Some("/etc/pure-ftpd".to_string());
    if !get("TLS").is_some_and(|v| matches!(v.trim(), "1" | "2")) {
        out.push(nf(
            "Weak protocol enabled: FTP login without TLS in Pure-FTPd",
            Flaw::Weak(Severity::Medium),
            Tune::Normal,
            file.clone(),
            0,
            "TLS is not enabled in Pure-FTPd (option TLS is missing or 0): user names and passwords cross the network in clear text.\nFix: create a certificate (/etc/ssl/private/pure-ftpd.pem), set TLS to 1 (or 2 to require it) and restart Pure-FTPd; or use SFTP.".into(),
        ));
    }
    if get("NoAnonymous").is_some_and(|v| v.trim().eq_ignore_ascii_case("no")) && ftp_user {
        out.push(nf(
            "Service without password reachable: Pure-FTPd anonymous FTP",
            Flaw::NoAuth,
            Tune::Lower,
            file.clone(),
            0,
            "Pure-FTPd allows anonymous login (NoAnonymous is no and the account 'ftp' exists).\nFix: set NoAnonymous to yes unless this is a public download server, then restart Pure-FTPd.".into(),
        ));
    }
    if !get("ChrootEveryone").is_some_and(|v| v.trim().eq_ignore_ascii_case("yes")) {
        out.push(nf(
            "Weak protocol enabled: FTP users not locked into their home directory in Pure-FTPd",
            Flaw::Hygiene(Severity::Info),
            Tune::Normal,
            file,
            0,
            "ChrootEveryone is not yes: FTP users can browse the whole file system they have access to.\nFix: set ChrootEveryone to yes (hint only).".into(),
        ));
    }
    out
}

fn pureftpd_reader(_p: &Proc, fs: &FsRoot) -> Vec<Finding> {
    let dir = "/etc/pure-ftpd/conf";
    if fs.is_dir(dir) && !fs.read_dir(dir, 100).is_empty() {
        let get = |n: &str| fs.read_string(&format!("{dir}/{n}"), 4096).map(|v| v.trim().to_string());
        return pureftpd(&get, has_ftp_user(fs));
    }
    let Some(conf) = first_file(fs, None, &["/etc/pure-ftpd/pure-ftpd.conf", "/etc/pure-ftpd.conf"]) else { return Vec::new() };
    let lines = flatten(fs, &conf, &|_| None, false);
    if lines.is_empty() {
        return Vec::new();
    }
    let get = |n: &str| {
        lines.iter().rev().find_map(|l| {
            let (k, v) = l.text.split_once(char::is_whitespace)?;
            k.eq_ignore_ascii_case(n).then(|| v.trim().to_string())
        })
    };
    pureftpd(&get, has_ftp_user(fs))
}

// ---------------------------------------------------------------------------------------------
// Table and analysis

struct ConfCheck {
    stat: &'static str,
    m: Matcher,
    reader: fn(&Proc, &FsRoot) -> Vec<Finding>,
}

const CONF_CHECKS: &[ConfCheck] = &[
    ConfCheck { stat: "svcconf_samba", m: mt(&["smbd"], &[], &[], &[]), reader: samba_reader },
    ConfCheck { stat: "svcconf_rsyncd", m: mt(&["rsync"], &[], &["--daemon"], &[]), reader: rsyncd_reader },
    ConfCheck { stat: "svcconf_docker", m: mt(&["dockerd"], &[], &[], &[]), reader: docker_reader },
    ConfCheck { stat: "svcconf_squid", m: mt(&["squid", "(squid-1)", "squid-1"], &[], &[], &[]), reader: squid_reader },
    ConfCheck { stat: "svcconf_bind", m: mt(&["named"], &[], &[], &[53]), reader: bind_reader },
    ConfCheck { stat: "svcconf_unbound", m: mt(&["unbound"], &[], &[], &[53]), reader: unbound_reader },
    ConfCheck { stat: "svcconf_postgres", m: mt(&["postgres"], &[], &[], &[]), reader: postgres_reader },
    ConfCheck { stat: "svcconf_mysql", m: mt(&["mysqld", "mariadbd"], &[], &[], &[]), reader: mysql_reader },
    ConfCheck { stat: "svcconf_influx", m: mt(&["influxd"], &[], &[], &[8086]), reader: influx_reader },
    ConfCheck { stat: "svcconf_cassandra", m: mt(&[], &["org.apache.cassandra.service.CassandraDaemon"], &[], &[9042]), reader: cassandra_reader },
    ConfCheck { stat: "svcconf_clickhouse", m: mt(&["clickhouse-server", "clickhouse-serv", "clickhouse"], &[], &[], &[8123, 9000]), reader: clickhouse_reader },
    ConfCheck { stat: "svcconf_postfix", m: mt(&["master"], &[], &["postfix"], &[25, 465, 587]), reader: postfix_reader },
    ConfCheck { stat: "svcconf_dovecot", m: mt(&["dovecot"], &[], &[], &[110, 143, 993, 995]), reader: dovecot_reader },
    // plan B5.2: Exim (open relay through host list/ACL, login without TLS); Sendmail/OpenSMTPD postponed (decision 10.12.2026)
    ConfCheck { stat: "svcconf_exim", m: mt(&["exim4", "exim"], &[], &[], &[25, 465, 587]), reader: crate::mailexim::exim_reader },
    ConfCheck { stat: "svcconf_jenkins", m: mt(&["jenkins"], &["jenkins.war"], &[], &[]), reader: jenkins_reader },
    ConfCheck { stat: "svcconf_tomcat_ajp", m: mt(&[], &["org.apache.catalina.startup.Bootstrap"], &[], &[8009]), reader: tomcat_ajp_reader },
    ConfCheck { stat: "svcconf_tomcat_manager", m: mt(&[], &["org.apache.catalina.startup.Bootstrap"], &[], &[]), reader: tomcat_manager_reader },
    ConfCheck { stat: "svcconf_keycloak", m: mt(&[], &["org.keycloak", "kc.sh", "kc.home.dir"], &[], &[]), reader: keycloak_reader },
    ConfCheck { stat: "svcconf_dnsmasq", m: mt(&["dnsmasq"], &[], &[], &[53]), reader: dnsmasq_reader },
    ConfCheck { stat: "svcconf_loki", m: mt(&["loki"], &[], &[], &[3100]), reader: loki_reader },
    ConfCheck { stat: "svcconf_tempo", m: mt(&["tempo"], &[], &[], &[3200]), reader: tempo_reader },
    ConfCheck { stat: "svcconf_jaeger", m: mt(&["jaeger-all-in-one", "jaeger-query"], &[], &[], &[16686]), reader: jaeger_reader },
    ConfCheck { stat: "svcconf_node_exporter", m: mt(&["node_exporter"], &[], &[], &[9100]), reader: node_exporter_reader },
    ConfCheck { stat: "svcconf_fluentd", m: mt(&[], &["fluentd"], &[], &[24224]), reader: fluentd_reader },
    ConfCheck { stat: "svcconf_alloy", m: mt(&["alloy"], &[], &[], &[12345]), reader: alloy_reader },
    ConfCheck { stat: "svcconf_vector", m: mt(&["vector"], &[], &[], &[8686]), reader: vector_reader },
    ConfCheck { stat: "svcconf_kubelet", m: mt(&["kubelet"], &[], &[], &[10250]), reader: kubelet_reader },
    // plan B6/T1 (module `k8s`): control plane and K3s – configuration only
    ConfCheck { stat: "svcconf_kube_apiserver", m: mt(&["kube-apiserver"], &[], &[], &[]), reader: crate::k8s::kube_apiserver_reader },
    ConfCheck { stat: "svcconf_kube_apiserver_insecure", m: mt(&["kube-apiserver"], &[], &[], &[8080]), reader: crate::k8s::kube_apiserver_insecure_reader },
    ConfCheck { stat: "svcconf_etcd", m: mt(&["etcd"], &[], &[], &[2379]), reader: crate::k8s::etcd_client_reader },
    ConfCheck { stat: "svcconf_etcd_peer", m: mt(&["etcd"], &[], &[], &[2380]), reader: crate::k8s::etcd_peer_reader },
    ConfCheck { stat: "svcconf_k3s_api", m: mt(&["k3s", "k3s-server"], &[], &[], &[6443]), reader: crate::k8s::k3s_api_reader },
    ConfCheck { stat: "svcconf_k3s_kubelet", m: mt(&["k3s", "k3s-server", "k3s-agent"], &[], &[], &[10250]), reader: crate::k8s::k3s_kubelet_reader },
    // plan B6/T4 (module `ocirt`): Podman API over TCP
    ConfCheck { stat: "svcconf_podman_api", m: mt(&["podman"], &[], &["service"], &[]), reader: crate::ocirt::podman_api_reader },
    ConfCheck { stat: "svcconf_vsftpd", m: mt(&["vsftpd"], &[], &[], &[]), reader: vsftpd_reader },
    ConfCheck { stat: "svcconf_proftpd", m: mt(&["proftpd"], &["proftpd:"], &[], &[]), reader: proftpd_reader },
    ConfCheck { stat: "svcconf_pureftpd", m: mt(&["pure-ftpd", "pure-ftpd-mysql", "pure-ftpd-pgsql", "pure-ftpd-ldap"], &[], &[], &[]), reader: pureftpd_reader },
    ConfCheck { stat: "svcconf_vault", m: mt(&["vault"], &[], &["server"], &[]), reader: vault_reader },
];

/// Judges the configuration of the services with a real listener. Pure apart from reading files through `fs_of`.
pub fn analyze(bounds: &[Bound], fs_of: &dyn Fn(&Proc) -> Option<FsRoot>) -> (Vec<Hit>, Vec<(&'static str, usize)>) {
    let mut hits = Vec::new();
    let mut stats = Vec::new();
    for c in CONF_CHECKS {
        let group: Vec<&Bound> = bounds.iter().filter(|b| c.m.matches(&b.proc, b.inner_port)).collect();
        let Some(b) = best(&group) else { continue };
        let Some(fs) = fs_of(&b.proc) else { continue };
        let findings = (c.reader)(&b.proc, &fs);
        stats.push((c.stat, findings.len()));
        for f in findings {
            hits.extend(make_hit(f, b.scope, b.proc.uid == 0, &b.addr, b.port, &who(&b.proc)));
        }
    }
    (hits, stats)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(text: &str, hash: bool) -> Vec<Line> {
        text.lines()
            .enumerate()
            .filter(|(_, l)| {
                let t = l.trim();
                !(t.is_empty() || t.starts_with('#') || t.starts_with(';'))
            })
            .map(|(i, l)| {
                let t = if hash { l.split('#').next().unwrap_or("") } else { l };
                Line { file: "/etc/x.conf".into(), no: i + 1, text: t.trim().to_string() }
            })
            .collect()
    }

    const DEBIAN_SMB: &str = "[global]\n   workgroup = WORKGROUP\n   server role = standalone server\n   obey pam restrictions = yes\n   unix password sync = yes\n   map to guest = bad user\n   usershare allow guests = yes\n[homes]\n   comment = Home Directories\n   browseable = no\n   read only = yes\n   create mask = 0700\n[printers]\n   comment = All Printers\n   browseable = no\n   path = /var/tmp\n   printable = yes\n   guest ok = no\n[print$]\n   comment = Printer Drivers\n   path = /var/lib/samba/printers\n   browseable = yes\n   read only = yes\n   guest ok = no\n";

    #[test]
    fn classify_follows_the_binding() {
        assert_eq!(classify(Flaw::NoAuth, Scope::Public, false, Tune::Normal), Some(Severity::High));
        assert_eq!(classify(Flaw::NoAuth, Scope::Private, false, Tune::Normal), Some(Severity::Medium));
        assert_eq!(classify(Flaw::NoAuth, Scope::Private, false, Tune::Raise), Some(Severity::High));
        assert_eq!(classify(Flaw::NoAuth, Scope::Loopback, false, Tune::Normal), None);
        assert_eq!(classify(Flaw::NoAuth, Scope::Loopback, true, Tune::Normal), Some(Severity::Low));
        assert_eq!(classify(Flaw::OpenAbuse, Scope::Loopback, true, Tune::Normal), None);
        assert_eq!(classify(Flaw::NoAuth, Scope::Public, false, Tune::Lower), Some(Severity::Low));
        assert_eq!(classify(Flaw::Weak(Severity::High), Scope::Public, false, Tune::Normal), Some(Severity::Medium));
        assert_eq!(classify(Flaw::Weak(Severity::Medium), Scope::Loopback, true, Tune::Normal), None);
    }

    #[test]
    fn samba_debian_default_reports_nothing() {
        assert!(samba(&lines(DEBIAN_SMB, false)).is_empty());
    }

    #[test]
    fn samba_guest_shares_and_smb1() {
        let t = format!("{DEBIAN_SMB}[pub]\n path = /srv/pub\n guest ok = yes\n read only = no\n");
        let f = samba(&lines(&t, false));
        assert_eq!(f.len(), 1);
        assert_eq!((f[0].flaw, f[0].tune), (Flaw::NoAuth, Tune::Normal));
        assert!(f[0].detail.contains("[pub] (writable)"));
        let ro = format!("{DEBIAN_SMB}[media]\n path = /srv/media\n public = yes\n");
        assert_eq!(samba(&lines(&ro, false))[0].tune, Tune::Lower);
        // valid users or missing path: no finding
        let v = format!("{DEBIAN_SMB}[x]\n path = /srv/x\n guest ok = yes\n valid users = bob\n[y]\n guest ok = yes\n");
        assert!(samba(&lines(&v, false)).is_empty());
        let weak = DEBIAN_SMB.replace("[global]\n", "[global]\n   server min protocol = NT1\n   ntlm auth = ntlmv2-only\n");
        let f = samba(&lines(&weak, false));
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].title, "Weak protocol enabled: Samba SMB1");
        assert!(matches!(f[0].flaw, Flaw::Weak(_)));
    }

    #[test]
    fn rsyncd_modules() {
        let mode = |_: &str| Some(0o644u32);
        let open = "uid = nobody\n[data]\n path = /srv/data\n read only = no\n[safe]\n path = /srv/safe\n auth users = bk\n secrets file = /etc/rsyncd.secrets\n";
        let f = rsyncd(&lines(open, false), &mode);
        let na: Vec<&Finding> = f.iter().filter(|x| x.flaw == Flaw::NoAuth).collect();
        assert_eq!(na.len(), 1);
        assert_eq!(na[0].tune, Tune::Raise);
        assert!(na[0].detail.contains("[data]") && !na[0].detail.contains("[safe]"));
        assert!(f.iter().any(|x| x.flaw == Flaw::FileReadable), "0644 secrets file");
        let closed = "[safe]\n path = /srv/safe\n auth users = bk\n secrets file = /etc/rsyncd.secrets\n";
        assert!(rsyncd(&lines(closed, false), &|_| Some(0o600)).is_empty());
        let allow = "[x]\n path = /srv/x\n hosts allow = 10.0.0.0/8\n";
        assert_eq!(rsyncd(&lines(allow, false), &mode)[0].tune, Tune::Lower);
    }

    #[test]
    fn squid_order_of_rules() {
        let debian = "acl localnet src 10.0.0.0/8\nacl SSL_ports port 443\nhttp_access deny !Safe_ports\nhttp_access allow localhost manager\nhttp_access deny manager\nhttp_access allow localhost\nhttp_access allow localnet\nhttp_access deny all\n";
        assert!(squid(&lines(debian, false)).is_empty());
        let open = "http_access allow localhost\nhttp_access allow all\nhttp_access deny all\n";
        let f = squid(&lines(open, false));
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].title, "Open proxy reachable: Squid");
        // allow all behind deny all is ineffective
        assert!(squid(&lines("http_access deny all\nhttp_access allow all\n", false)).is_empty());
        // acl for everyone
        let acl = "acl world src 0.0.0.0/0\nhttp_access allow world\nhttp_access deny all\n";
        assert_eq!(squid(&lines(acl, false)).len(), 1);
    }

    #[test]
    fn bind_and_unbound() {
        let debian = "options {\n directory \"/var/cache/bind\";\n // allow-recursion { any; };\n dnssec-validation auto;\n listen-on-v6 { any; };\n};\nzone \"x\" { type master; file \"/etc/bind/db.x\"; };\n";
        assert!(bind(&strip_bind_comments(debian)).is_empty(), "commented-out and default settings");
        let open = "options { allow-recursion { any; }; };\nzone \"x\" { type master; allow-transfer { any; }; };\n";
        let f = bind(&strip_bind_comments(open));
        let titles: Vec<&str> = f.iter().map(|x| x.title.as_str()).collect();
        assert_eq!(titles, vec!["Open DNS resolver reachable: BIND", "Zone transfer open to everyone: BIND"]);
        assert!(bind(&strip_bind_comments("options { recursion no; allow-recursion { any; }; };")).is_empty());
        assert!(bind(&strip_bind_comments("options { allow-recursion { 10.0.0.0/8; localhost; }; allow-transfer { 192.0.2.1; }; };")).is_empty());
        assert!(bind(&strip_bind_comments("/* allow-recursion { any; }; */ options {};")).is_empty());
        assert!(unbound(&lines("server:\n interface: 0.0.0.0\n access-control: 127.0.0.0/8 allow\n access-control: 10.0.0.0/8 allow\n", true)).is_empty());
        let f = unbound(&lines("server:\n access-control: 0.0.0.0/0 allow # open\n", true));
        assert_eq!(f[0].title, "Open DNS resolver reachable: Unbound");
        assert!(unbound(&lines("server:\n access-control: 0.0.0.0/0 refuse\n", true)).is_empty());
    }

    const DEBIAN_HBA: &str = "local   all             postgres                                peer\nlocal   all             all                                     peer\nhost    all             all             127.0.0.1/32            scram-sha-256\nhost    all             all             ::1/128                 scram-sha-256\nlocal   replication     all                                     peer\n";

    #[test]
    fn postgres_pg_hba() {
        assert!(pg_hba(&lines(DEBIAN_HBA, true)).is_empty(), "Debian default");
        let open = format!("{DEBIAN_HBA}host    all             all             0.0.0.0/0               trust\n");
        let f = pg_hba(&lines(&open, true));
        assert_eq!(f.len(), 1);
        assert_eq!((f[0].flaw, f[0].tune), (Flaw::NoAuth, Tune::Normal));
        assert!(!f[0].detail.contains("canary"));
        let private = format!("{DEBIAN_HBA}host    all             all             10.0.0.0/8              trust\n");
        assert_eq!(pg_hba(&lines(&private, true))[0].tune, Tune::Lower);
        // loopback trust and `local trust`: hygiene only, independent of the listener
        let lo = "local all all trust\nhost all all 127.0.0.1/32 trust\nhost all all ::1/128 md5\n";
        let f = pg_hba(&lines(lo, true));
        assert_eq!(f.len(), 2);
        assert!(f.iter().all(|x| matches!(x.flaw, Flaw::Hygiene(Severity::Low))));
        // address + netmask form
        assert_eq!(pg_hba(&lines("host all all 0.0.0.0 0.0.0.0 trust\n", true)).len(), 1);
        assert_eq!(classify(Flaw::Hygiene(Severity::Low), Scope::Loopback, false, Tune::Normal), Some(Severity::Low));
    }

    #[test]
    fn mysql_skip_grant_tables() {
        let std = "[client]\nport=3306\n[mysqld]\nuser = mysql\nbind-address = 127.0.0.1\n";
        assert!(mysql_skip_grant(&lines(std, true)).is_none());
        let bad = "[mysqld]\nuser = mysql\nskip-grant-tables\n";
        let l = lines(bad, true);
        assert_eq!(mysql_skip_grant(&l).unwrap().no, 3);
        assert!(mysql_skip_grant(&lines("[mysqld]\nskip_grant_tables = ON\n", true)).is_some());
        assert!(mysql_skip_grant(&lines("[client]\nskip-grant-tables\n", true)).is_none(), "only server sections");
        assert!(mysql_skip_grant(&lines("[mysqld]\n#skip-grant-tables\n", true)).is_none());
    }

    #[test]
    fn influx_cassandra_clickhouse_kubelet() {
        assert!(clickhouse_default_open("<users><default><password></password><networks><ip>::/0</ip></networks></default></users>"));
        assert!(!clickhouse_default_open("<users><default><password></password><networks><ip>::1</ip><ip>127.0.0.1</ip></networks></default></users>"));
        assert!(!clickhouse_default_open("<users><default><password_sha256_hex>ab12</password_sha256_hex><networks><ip>::/0</ip></networks></default></users>"));
        assert!(!clickhouse_default_open("<users><!-- <default><networks><ip>::/0</ip></networks></default> --></users>"));
        let k = kubelet("authentication:\n  anonymous:\n    enabled: true\nauthorization:\n  mode: AlwaysAllow\n", &[]);
        assert_eq!((k[0].flaw, k[0].tune), (Flaw::NoAuth, Tune::Raise));
        assert!(kubelet("authentication:\n  anonymous:\n    enabled: false\nauthorization:\n  mode: Webhook\n", &[]).is_empty());
        assert_eq!(kubelet("", &["--anonymous-auth=true".to_string()]).len(), 1);
        let d = tempfile::tempdir().unwrap();
        let w = |f: &str, t: &str| {
            let p = d.path().join(f.trim_start_matches('/'));
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, t).unwrap();
        };
        let fs = FsRoot::host(&d.path().to_string_lossy());
        let pr = Proc { comm: "x".into(), ..Default::default() };
        assert!(influx_reader(&pr, &fs).is_empty(), "no influxdb.conf (2.x or container): unknown");
        w("/etc/influxdb/influxdb.conf", "[meta]\n  dir = \"/var/lib/influxdb/meta\"\n[http]\n  # auth-enabled = false\n");
        assert_eq!(influx_reader(&pr, &fs).len(), 1);
        w("/etc/influxdb/influxdb.conf", "[http]\n  auth-enabled = true\n");
        assert!(influx_reader(&pr, &fs).is_empty());
        w("/etc/cassandra/cassandra.yaml", "cluster_name: 'x'\nauthenticator: AllowAllAuthenticator\n");
        assert_eq!(cassandra_reader(&pr, &fs).len(), 1);
        w("/etc/cassandra/cassandra.yaml", "authenticator: PasswordAuthenticator\n");
        assert!(cassandra_reader(&pr, &fs).is_empty());
    }

    #[test]
    fn postfix_relay_and_sasl() {
        let debian = "smtpd_relay_restrictions = permit_mynetworks permit_sasl_authenticated defer_unauth_destination\nmynetworks = 127.0.0.0/8 [::ffff:127.0.0.0]/104 [::1]/128\nsmtpd_tls_security_level=may\n";
        assert!(postfix(debian, "").is_empty(), "Debian default");
        let f = postfix("mynetworks = 127.0.0.0/8, 0.0.0.0/0\n", "");
        assert_eq!((f[0].flaw, f[0].tune, f[0].title.as_str()), (Flaw::OpenAbuse, Tune::Normal, "Open mail relay reachable: Postfix"));
        let f = postfix("smtpd_relay_restrictions = permit\n", "");
        assert_eq!(f[0].tune, Tune::Normal);
        let f = postfix("smtpd_relay_restrictions =\n    permit_mynetworks,\n    permit\nsmtpd_recipient_restrictions = reject_unauth_destination\n", "");
        assert!(f.is_empty(), "recipient restrictions close it");
        let f = postfix("smtpd_recipient_restrictions = permit\n", "");
        assert_eq!(f[0].tune, Tune::Lower);
        assert_eq!(postfix("mynetworks_style = class\n", "")[0].tune, Tune::Lower);
        assert!(postfix("mynetworks_style = subnet\n", "").is_empty());
        let sasl = "smtpd_sasl_auth_enable = yes\n";
        assert!(matches!(postfix(sasl, "")[0].flaw, Flaw::Weak(Severity::Medium)));
        assert!(postfix(sasl, "submission inet n - y - - smtpd\n  -o smtpd_tls_security_level=encrypt\n").is_empty());
        assert!(postfix("smtpd_sasl_auth_enable = yes\nsmtpd_tls_auth_only = yes\n", "").is_empty());
        assert!(!format!("{:?}", postfix("smtp_sasl_password_maps = hash:/etc/postfix/canary-pw\nmynetworks = 0.0.0.0/0\n", "")).contains("canary"));
    }

    #[test]
    fn dovecot_cleartext_login() {
        let std = "disable_plaintext_auth = yes\nssl = yes\nmail_location = maildir:~/Maildir\n";
        assert!(dovecot(&lines(std, false)).is_empty());
        let bad = "disable_plaintext_auth = no\nssl = no\n";
        let f = dovecot(&lines(bad, false));
        assert!(matches!(f[0].flaw, Flaw::Weak(Severity::Medium)));
        // an override only inside a block is not top level (documented limit); last top-level value wins
        let blk = "disable_plaintext_auth = no\nssl = no\nprotocol imap {\n  ssl = yes\n}\nssl = yes\n";
        assert!(dovecot(&lines(blk, false)).is_empty());
        assert!(dovecot(&lines("dovecot_config_version = 2.4.0\ndisable_plaintext_auth = no\nssl = no\n", false)).is_empty(), "2.4: unknown");
        assert_eq!(dovecot(&lines("ssl_min_protocol = TLSv1\n", false)).len(), 1);
    }

    #[test]
    fn jenkins_tomcat_keycloak_dnsmasq_and_docker_info() {
        assert!(jenkins_config("<hudson><useSecurity>true</useSecurity><authorizationStrategy class=\"hudson.security.FullControlOnceLoggedInAuthorizationStrategy\"/></hudson>").is_none());
        assert!(jenkins_config("<hudson><useSecurity>false</useSecurity></hudson>").is_some());
        assert!(jenkins_config("<hudson><!-- <useSecurity>false</useSecurity> --><useSecurity>true</useSecurity></hudson>").is_none());
        assert!(jenkins_config("<authorizationStrategy class=\"hudson.security.AuthorizationStrategy$Unsecured\"/>").is_some());
        // Tomcat AJP
        let std = "<Server><Service><Connector port=\"8080\" protocol=\"HTTP/1.1\"/><!-- <Connector protocol=\"AJP/1.3\" port=\"8009\" /> --></Service></Server>";
        assert!(tomcat_ajp(std).is_none(), "commented out");
        let open = "<Connector protocol=\"AJP/1.3\" port=\"8009\" secretRequired=\"false\"/>";
        assert_eq!(tomcat_ajp(open).unwrap().1, Tune::Raise);
        assert!(tomcat_ajp("<Connector protocol=\"AJP/1.3\" port=\"8009\" secret=\"canary\" address=\"127.0.0.1\"/>").is_none());
        assert_eq!(tomcat_ajp("<Connector protocol=\"AJP/1.3\" port=\"8009\"/>").unwrap().1, Tune::Normal);
        // Tomcat Manager
        let users = "<tomcat-users><user username=\"a\" password=\"canary\" roles=\"manager-gui\"/></tomcat-users>";
        assert!(tomcat_manager_open(users, "<Context></Context>"));
        assert!(!tomcat_manager_open(users, "<Context><Valve className=\"org.apache.catalina.valves.RemoteAddrValve\" allow=\"127\\.\\d+\\.\\d+\\.\\d+\"/></Context>"));
        assert!(!tomcat_manager_open("<tomcat-users><!-- <role rolename=\"manager-gui\"/> --></tomcat-users>", "<Context/>"));
        // dnsmasq: Debian default (everything commented out) and local-service: nothing; explicit public interface: hygiene
        assert!(dnsmasq(&lines("#interface=\n#listen-address=\n", true)).is_none());
        assert!(dnsmasq(&lines("interface=eth0\nlocal-service\n", true)).is_none());
        assert!(dnsmasq(&lines("interface=lo\n", true)).is_none());
        assert!(dnsmasq(&lines("interface=eth0\n", true)).is_some());
        // Docker info
        assert!(docker_hygiene("{\"userns-remap\":\"default\",\"icc\":false,\"live-restore\":true}", "docker:x:999:").is_none());
        let t = docker_hygiene("{}", "docker:x:999:alice,bob").unwrap();
        assert!(t.contains("userns-remap") && t.contains("alice, bob"));
        let d = tempfile::tempdir().unwrap();
        let fs = FsRoot::host(&d.path().to_string_lossy());
        assert!(docker_hygiene_hit(&fs).is_none(), "no Docker socket, no hint");
        std::fs::create_dir_all(d.path().join("var/run")).unwrap();
        std::fs::write(d.path().join("var/run/docker.sock"), "").unwrap();
        let h = docker_hygiene_hit(&fs).unwrap();
        assert_eq!((h.check, h.severity), ("service_weak_protocol", Severity::Info));
        // classify: panel, medium
        assert_eq!(classify(Flaw::Panel, Scope::Public, false, Tune::Normal), Some(Severity::High));
        assert_eq!(classify(Flaw::Panel, Scope::Private, false, Tune::Normal), None);
        assert_eq!(classify(Flaw::NoAuth, Scope::Public, false, Tune::Medium), Some(Severity::Medium));
        assert_eq!(classify(Flaw::NoAuth, Scope::Private, false, Tune::Medium), Some(Severity::Low));
        // analyze: Loki public = high, node exporter public = medium, local = nothing
        let mk = |comm: &str, port: u16, scope: Scope| Bound {
            proc: Proc { pid: 5, comm: comm.into(), exe: format!("/usr/bin/{comm}"), args: vec![comm.into()], uid: 13, ..Default::default() },
            addr: "0.0.0.0".into(), port, inner_port: port, scope,
        };
        let run = |b: Vec<Bound>| analyze(&b, &|_| Some(FsRoot::host(&d.path().to_string_lossy()))).0;
        let h = run(vec![mk("loki", 3100, Scope::Public)]);
        assert_eq!((h[0].severity, h[0].title.as_str()), (Severity::High, "Service without password reachable: Loki (0.0.0.0:3100)"));
        assert_eq!(run(vec![mk("node_exporter", 9100, Scope::Public)])[0].severity, Severity::Medium);
        assert!(run(vec![mk("loki", 3100, Scope::Loopback)]).is_empty());
        let kc = Bound { proc: Proc { pid: 7, comm: "java".into(), exe: "/usr/bin/java".into(), args: vec!["java".into(), "org.keycloak.quarkus.runtime.KeycloakMain".into(), "start-dev".into()], uid: 1, ..Default::default() }, addr: "0.0.0.0".into(), port: 8080, inner_port: 8080, scope: Scope::Public };
        let h = run(vec![kc.clone()]);
        assert_eq!((h[0].check, h[0].severity), ("service_weak_protocol", Severity::Medium));
        let mut prod = kc;
        prod.proc.args = vec!["java".into(), "org.keycloak.quarkus.runtime.KeycloakMain".into(), "start".into(), "--optimized".into()];
        assert!(run(vec![prod]).is_empty(), "production mode: detected, no finding");
    }

    #[test]
    fn analyze_uses_the_listener_scope() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("etc/squid")).unwrap();
        std::fs::write(d.path().join("etc/squid/squid.conf"), "http_access allow all\n").unwrap();
        std::fs::create_dir_all(d.path().join("etc/docker")).unwrap();
        std::fs::write(d.path().join("etc/docker/daemon.json"), "{\"hosts\":[\"tcp://0.0.0.0:2375\"],\"tlsverify\":true}").unwrap();
        let root = d.path().to_string_lossy().into_owned();
        let mk = |comm: &str, port: u16, addr: &str, scope: Scope| Bound {
            proc: Proc { pid: 5, comm: comm.into(), exe: format!("/usr/sbin/{comm}"), args: vec![comm.into()], uid: 13, ..Default::default() },
            addr: addr.into(),
            port,
            inner_port: port,
            scope,
        };
        let run = |b: Vec<Bound>| analyze(&b, &|_| Some(FsRoot::host(&root))).0;
        let h = run(vec![mk("squid", 3128, "0.0.0.0", Scope::Public)]);
        assert_eq!(h.len(), 1);
        assert_eq!((h[0].check, h[0].severity), ("service_open_abuse", Severity::High));
        assert_eq!(h[0].title, "Open proxy reachable: Squid (0.0.0.0:3128)");
        assert!(regex::Regex::new(r":(\d{1,5})\)$").unwrap().is_match(&h[0].title));
        let h = run(vec![mk("squid", 3128, "10.0.0.5", Scope::Private)]);
        assert_eq!(h[0].severity, Severity::Medium);
        assert!(run(vec![mk("squid", 3128, "127.0.0.1", Scope::Loopback)]).is_empty());
        // docker with tlsverify: nothing; without: finding
        assert!(run(vec![mk("dockerd", 2375, "0.0.0.0", Scope::Public)]).is_empty());
        std::fs::write(d.path().join("etc/docker/daemon.json"), "{\"hosts\":[\"tcp://0.0.0.0:2375\"]}").unwrap();
        let h = run(vec![mk("dockerd", 2375, "0.0.0.0", Scope::Public)]);
        assert_eq!(h[0].title, "Service without password reachable: Docker API (0.0.0.0:2375)");
    }

    // ----- coverage plan A5: NFS exports and FTP servers -----

    fn ex(t: &str) -> Vec<Finding> {
        exports(t, "/etc/exports")
    }
    fn one(f: &[Finding]) -> (Flaw, Tune) {
        assert_eq!(f.len(), 1, "{f:?}");
        (f[0].flaw, f[0].tune)
    }

    #[test]
    fn nfs_standard_exports_report_nothing() {
        assert!(ex("# comment\n").is_empty());
        assert!(ex("").is_empty());
        assert!(ex("/srv/data 10.0.0.0/24(rw,sync,root_squash)\n").is_empty());
        assert!(ex("/srv/data 192.168.1.0/24(rw,sync,no_subtree_check) 192.168.2.5(ro)\n").is_empty());
        assert!(ex("/srv/x host1(rw)\n").is_empty());
        assert!(ex("/srv/x 10.0.0.0/24(ro,no_root_squash)\n").is_empty());
        assert!(ex("# /srv *(rw)\n").is_empty());
        // all_squash maps root too: no_root_squash is meaningless
        assert!(ex("/srv/x 192.168.0.0/24(rw,no_root_squash,all_squash)\n").is_empty());
        // Kerberos
        assert!(ex("/srv/x 10.0.0.0/8(rw,sec=krb5p)\n").is_empty());
        // /8 with ro is fine
        assert!(ex("/srv/x 10.0.0.0/8(ro)\n").is_empty());
    }

    #[test]
    fn nfs_world_exports() {
        assert_eq!(one(&ex("/srv/pub *(ro,sync)\n")), (Flaw::NoAuth, Tune::Lower));
        assert_eq!(one(&ex("/srv/pub *(rw,sync)\n")), (Flaw::NoAuth, Tune::Normal));
        assert_eq!(one(&ex("/srv/pub *(rw,no_root_squash)\n")), (Flaw::NoAuth, Tune::Raise));
        assert_eq!(one(&ex("/srv/pub *\n")), (Flaw::NoAuth, Tune::Lower));
        assert_eq!(one(&ex("/srv/pub 0.0.0.0/0(rw)\n")), (Flaw::NoAuth, Tune::Normal));
        assert_eq!(one(&ex("/srv/pub ::/0(rw)\n")), (Flaw::NoAuth, Tune::Normal));
        assert_eq!(one(&ex("/srv/pub (rw)\n")), (Flaw::NoAuth, Tune::Normal));
        // the blank trap: options belong to everybody
        assert_eq!(one(&ex("/srv/x host1 (rw)\n")), (Flaw::NoAuth, Tune::Normal));
        // continuation line
        assert_eq!(one(&ex("/srv a(ro) \\\n  *(rw)\n")), (Flaw::NoAuth, Tune::Normal));
        // Kerberos mitigates
        assert_eq!(one(&ex("/srv/x *(rw,sec=krb5i)\n")), (Flaw::NoAuth, Tune::Lower));
        // the strongest entry wins, one finding
        let f = ex("/a *(ro)\n/b *(rw,no_root_squash)\n/c *(rw)\n");
        assert_eq!(one(&f), (Flaw::NoAuth, Tune::Raise));
        assert_eq!(f[0].line, 2);
        // no client addresses, no paths in the text
        assert!(!f[0].detail.contains("/b "), "{}", f[0].detail);
    }

    #[test]
    fn nfs_wide_root_and_system_dirs() {
        let f = ex("/srv/x 192.168.0.0/16(rw,sync,no_root_squash)\n");
        assert_eq!(one(&f), (Flaw::Weak(Severity::Medium), Tune::Normal));
        assert!(f[0].title.contains("no_root_squash"));
        assert!(one(&ex("/srv/x 10.1.2.3(rw,no_root_squash)\n")) == (Flaw::Weak(Severity::Medium), Tune::Normal));
        let w = ex("/srv/x *.example.com(rw)\n");
        assert_eq!(one(&w), (Flaw::Weak(Severity::Medium), Tune::Normal));
        assert!(w[0].title.contains("wide network"));
        assert_eq!(one(&ex("/srv/x 10.0.0.0/255.0.0.0(rw)\n")), (Flaw::Weak(Severity::Medium), Tune::Normal));
        assert!(ex("/srv/x 10.0.0.0/24(rw)\n").is_empty());
        assert!(ex("/srv/x *.example.com(ro)\n").is_empty());
        assert_eq!(one(&ex("/ 10.0.0.5(rw)\n")), (Flaw::Hygiene(Severity::Low), Tune::Normal));
        assert!(ex("/ 10.0.0.5(ro)\n").is_empty());
        assert_eq!(one(&ex("/home 10.0.0.5(rw,root_squash)\n")), (Flaw::Hygiene(Severity::Low), Tune::Normal));
        assert!(ex("/home/shared 10.0.0.5(rw)\n").is_empty());
        // quoted path with a blank
        assert_eq!(one(&ex("\"/srv/my data\" *(rw)\n")), (Flaw::NoAuth, Tune::Normal));
    }

    #[test]
    fn nfs_garbage_does_not_panic() {
        assert!(ex("\u{0}\u{ff}\n(((\n)))\n/ (\n").len() <= 2);
        let big: String = "/srv/x 10.0.0.0/24(ro)\n".repeat(60_000);
        assert!(ex(&big).is_empty());
        let weird = "\\\n\\\n\\";
        assert!(ex(weird).is_empty());
        assert!(ex("relative/path *(rw)\n").is_empty());
    }

    fn listener(addr: &str, port: u16, public: bool, inode: u64) -> crate::system::Listener {
        crate::system::Listener { proto: "tcp", addr: addr.into(), port, public, inode }
    }

    #[test]
    fn nfs_hits_need_a_listener_and_use_its_scope() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("etc/exports.d")).unwrap();
        std::fs::write(d.path().join("etc/exports"), "/srv/a 10.0.0.0/24(rw)\n").unwrap();
        std::fs::write(d.path().join("etc/exports.d/more.exports"), "/srv/b *(rw,no_root_squash)\n").unwrap();
        std::fs::write(d.path().join("etc/exports.d/ignored.conf"), "/srv/c *(rw)\n").unwrap();
        let host = FsRoot::host(&d.path().to_string_lossy());
        let none = std::collections::HashMap::new();
        let h = nfs_hits(&[listener("0.0.0.0", 2049, true, 11)], &none, &host);
        assert_eq!(h.len(), 1, "{h:?}");
        assert_eq!((h[0].check, h[0].severity), ("service_no_auth", Severity::High));
        assert_eq!(h[0].title, "Service without password reachable: NFS exports (0.0.0.0:2049)");
        assert!(regex::Regex::new(r":(\d{1,5})\)$").unwrap().is_match(&h[0].title));
        assert_eq!(h[0].path.as_deref(), Some("/etc/exports.d/more.exports"));
        // private: NoAuth Raise = high; loopback: not reachable from outside, nothing
        assert_eq!(nfs_hits(&[listener("10.0.0.5", 2049, false, 11)], &none, &host)[0].severity, Severity::High);
        assert!(nfs_hits(&[listener("127.0.0.1", 2049, false, 11)], &none, &host).is_empty());
        // no listener on 2049, UDP only, other port: nothing
        assert!(nfs_hits(&[], &none, &host).is_empty());
        assert!(nfs_hits(&[listener("0.0.0.0", 2050, true, 11)], &none, &host).is_empty());
        let mut udp = listener("0.0.0.0", 2049, true, 11);
        udp.proto = "udp";
        assert!(nfs_hits(&[udp], &none, &host).is_empty());
        // docker-proxy or another process owns 2049: the host's exports do not apply
        let mut owners = std::collections::HashMap::new();
        owners.insert(11u64, (7i32, "docker-proxy".to_string()));
        assert!(nfs_hits(&[listener("0.0.0.0", 2049, true, 11)], &owners, &host).is_empty());
        owners.insert(11u64, (7i32, "nfsd".to_string()));
        assert_eq!(nfs_hits(&[listener("0.0.0.0", 2049, true, 11)], &owners, &host).len(), 1);
        // no exports file: nothing
        let e = tempfile::tempdir().unwrap();
        assert!(nfs_hits(&[listener("0.0.0.0", 2049, true, 11)], &none, &FsRoot::host(&e.path().to_string_lossy())).is_empty());
    }

    const DEBIAN_VSFTPD: &str = "listen=NO\nlisten_ipv6=YES\nanonymous_enable=NO\nlocal_enable=YES\n#write_enable=YES\nwrite_enable=YES\nlocal_umask=022\ndirmessage_enable=YES\nuse_localtime=YES\nxferlog_enable=YES\nconnect_from_port_20=YES\n#chroot_local_user=YES\nsecure_chroot_dir=/var/run/vsftpd/empty\npam_service_name=vsftpd\nrsa_cert_file=/etc/ssl/certs/ssl-cert-snakeoil.pem\nrsa_private_key_file=/etc/ssl/private/ssl-cert-snakeoil.key\nssl_enable=NO\n";
    const RHEL_VSFTPD: &str = "anonymous_enable=NO\nlocal_enable=YES\nwrite_enable=YES\nlocal_umask=022\ndirmessage_enable=YES\nxferlog_enable=YES\nconnect_from_port_20=YES\nxferlog_std_format=YES\nlisten=NO\nlisten_ipv6=YES\npam_service_name=vsftpd\nuserlist_enable=YES\n";

    #[test]
    fn vsftpd_distribution_defaults() {
        for t in [DEBIAN_VSFTPD, RHEL_VSFTPD] {
            let f = vsftpd(&lines(t, false), true);
            assert_eq!(f.len(), 2, "{f:?}");
            assert!(f.iter().any(|x| x.flaw == Flaw::Weak(Severity::Medium) && x.title.contains("without TLS")));
            assert!(f.iter().any(|x| x.flaw == Flaw::Hygiene(Severity::Info)));
            assert!(!f.iter().any(|x| x.flaw == Flaw::NoAuth));
        }
    }

    #[test]
    fn vsftpd_anonymous_and_tls() {
        let anon = |extra: &str| vsftpd(&lines(&format!("anonymous_enable=YES\n{extra}"), false), true);
        assert_eq!(one(&anon("")), (Flaw::NoAuth, Tune::Lower));
        let w = anon("write_enable=YES\nanon_upload_enable=YES\n");
        assert_eq!(one(&w), (Flaw::NoAuth, Tune::Raise));
        assert_eq!(one(&anon("anon_upload_enable=YES\n")), (Flaw::NoAuth, Tune::Lower), "no write_enable");
        // key missing in a non-empty file: default YES, only with the ftp account
        let t = "listen=YES\nssl_enable=YES\n";
        assert_eq!(one(&vsftpd(&lines(t, false), true)), (Flaw::NoAuth, Tune::Lower));
        assert!(vsftpd(&lines(t, false), false).is_empty());
        // good TLS configuration
        let good = "anonymous_enable=NO\nlocal_enable=YES\nssl_enable=YES\nforce_local_logins_ssl=YES\nchroot_local_user=YES\n";
        assert!(vsftpd(&lines(good, false), true).is_empty());
        // clear text still allowed / SSLv3
        let f = vsftpd(&lines("anonymous_enable=NO\nssl_enable=YES\nforce_local_logins_ssl=NO\nssl_sslv3=YES\n", false), true);
        assert_eq!(f.len(), 2);
        assert!(f.iter().all(|x| x.flaw == Flaw::Weak(Severity::Low)));
        // blanks around "=" are invalid for vsftpd: not assumed
        assert!(vsftpd(&lines("anonymous_enable = YES\nlocal_enable = YES\n", false), false).is_empty());
        // empty file
        assert!(vsftpd(&[], true).is_empty());
        // later setting wins
        assert!(vsftpd(&lines("anonymous_enable=YES\nanonymous_enable=NO\n", false), true).is_empty());
        assert_eq!(vsftpd(&lines("anonymous_enable=yes\n", false), true).len(), 1, "case-insensitive");
    }

    const DEBIAN_PROFTPD: &str = "Include /etc/proftpd/modules.conf\nUseIPv6 on\nServerName \"Debian\"\nServerType standalone\nDefaultServer on\nPort 21\nUmask 022\nMaxInstances 30\nUser proftpd\nGroup nogroup\nDefaultRoot ~\n#<Anonymous ~ftp>\n#   User ftp\n#</Anonymous>\n#Include /etc/proftpd/tls.conf\nInclude /etc/proftpd/conf.d/\n";

    #[test]
    fn proftpd_defaults_and_anonymous() {
        let f = proftpd(&lines(DEBIAN_PROFTPD, false));
        assert_eq!(one(&f), (Flaw::Weak(Severity::Medium), Tune::Normal), "only: no TLS");
        let anon = format!("{DEBIAN_PROFTPD}<Anonymous ~ftp>\n  User ftp\n  Group nogroup\n  UserAlias anonymous ftp\n</Anonymous>\n");
        let f = proftpd(&lines(&anon, false));
        assert_eq!(f.len(), 2);
        assert!(f.iter().any(|x| (x.flaw, x.tune) == (Flaw::NoAuth, Tune::Normal)));
        let ro = format!("{DEBIAN_PROFTPD}<Anonymous ~ftp>\n  User ftp\n  <Directory *>\n    <Limit WRITE>\n      DenyAll\n    </Limit>\n  </Directory>\n</Anonymous>\n");
        let f = proftpd(&lines(&ro, false));
        assert!(f.iter().any(|x| (x.flaw, x.tune) == (Flaw::NoAuth, Tune::Lower)));
        // TLS
        let tls = "LoadModule mod_tls.c\nDefaultRoot ~\nTLSEngine on\nTLSProtocol TLSv1.2 TLSv1.3\n";
        assert!(proftpd(&lines(tls, false)).is_empty());
        // engine on, but module not loaded while others are
        let no_mod = "LoadModule mod_ctrls_admin.c\nDefaultRoot ~\nTLSEngine on\n";
        assert_eq!(one(&proftpd(&lines(no_mod, false))), (Flaw::Weak(Severity::Medium), Tune::Normal));
        // statically built (no LoadModule at all): engine on counts
        assert!(proftpd(&lines("DefaultRoot ~\nTLSEngine on\n", false)).is_empty());
        // TLSEngine off
        assert_eq!(one(&proftpd(&lines("DefaultRoot ~\nTLSEngine off\n", false))), (Flaw::Weak(Severity::Medium), Tune::Normal));
        // SSLv3
        let f = proftpd(&lines("DefaultRoot ~\nTLSEngine on\nTLSProtocol SSLv3 TLSv1\n", false));
        assert_eq!(one(&f), (Flaw::Weak(Severity::Low), Tune::Normal));
        // no DefaultRoot -> info only (TLS fine)
        assert_eq!(one(&proftpd(&lines("TLSEngine on\n", false))), (Flaw::Hygiene(Severity::Info), Tune::Normal));
        assert!(proftpd(&[]).is_empty());
    }

    #[test]
    fn pureftpd_layouts() {
        let dir: std::collections::HashMap<&str, &str> = [("TLS", "1"), ("NoAnonymous", "yes"), ("ChrootEveryone", "yes")].into();
        let get = |m: &std::collections::HashMap<&str, &str>| {
            let m = m.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect::<std::collections::HashMap<_, _>>();
            move |n: &str| m.get(n).cloned()
        };
        assert!(pureftpd(&get(&dir), true).is_empty());
        let t0: std::collections::HashMap<&str, &str> = [("TLS", "0"), ("NoAnonymous", "yes"), ("ChrootEveryone", "yes")].into();
        assert_eq!(one(&pureftpd(&get(&t0), true)), (Flaw::Weak(Severity::Medium), Tune::Normal));
        let t2: std::collections::HashMap<&str, &str> = [("TLS", "2"), ("ChrootEveryone", "yes")].into();
        assert!(pureftpd(&get(&t2), true).is_empty());
        let anon: std::collections::HashMap<&str, &str> = [("TLS", "1"), ("NoAnonymous", "no"), ("ChrootEveryone", "yes")].into();
        assert_eq!(one(&pureftpd(&get(&anon), true)), (Flaw::NoAuth, Tune::Lower));
        assert!(pureftpd(&get(&anon), false).is_empty(), "anonymous needs the ftp account");
        let chroot: std::collections::HashMap<&str, &str> = [("TLS", "1")].into();
        assert_eq!(one(&pureftpd(&get(&chroot), true)), (Flaw::Hygiene(Severity::Info), Tune::Normal));
    }

    fn ftp_proc(comm: &str, args: &[&str]) -> Bound {
        Bound {
            proc: Proc { pid: 9, comm: comm.into(), exe: format!("/usr/sbin/{comm}"), args: args.iter().map(|s| s.to_string()).collect(), uid: 0, ..Default::default() },
            addr: "0.0.0.0".into(),
            port: 21,
            inner_port: 21,
            scope: Scope::Public,
        }
    }

    #[test]
    fn ftp_readers_through_analyze_and_missing_files() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().to_string_lossy().into_owned();
        let run = |b: Bound| analyze(&[b], &|_| Some(FsRoot::host(&root))).0;
        // nothing on disk: nothing reported, no panic
        assert!(run(ftp_proc("vsftpd", &["/usr/sbin/vsftpd", "/etc/vsftpd.conf"])).is_empty());
        assert!(run(ftp_proc("proftpd", &["proftpd: (accepting connections)"])).is_empty());
        assert!(run(ftp_proc("pure-ftpd", &["pure-ftpd (SERVER)"])).is_empty());
        // Debian layout
        std::fs::create_dir_all(d.path().join("etc")).unwrap();
        std::fs::write(d.path().join("etc/vsftpd.conf"), DEBIAN_VSFTPD).unwrap();
        let h = run(ftp_proc("vsftpd", &["/usr/sbin/vsftpd", "/etc/vsftpd.conf"]));
        let weak = h.iter().find(|x| x.check == "service_weak_protocol" && x.severity == Severity::Medium).expect("no TLS");
        assert_eq!(weak.title, "Weak protocol enabled: FTP login without TLS in vsftpd (0.0.0.0:21)");
        assert!(h.iter().all(|x| x.check == "service_weak_protocol"));
        // RHEL layout
        std::fs::remove_file(d.path().join("etc/vsftpd.conf")).unwrap();
        std::fs::create_dir_all(d.path().join("etc/vsftpd")).unwrap();
        std::fs::write(d.path().join("etc/vsftpd/vsftpd.conf"), RHEL_VSFTPD).unwrap();
        assert_eq!(run(ftp_proc("vsftpd", &["vsftpd", "/etc/vsftpd/vsftpd.conf"])).len(), 2);
        // loopback: hardening findings disappear
        let mut lo = ftp_proc("vsftpd", &["vsftpd"]);
        lo.scope = Scope::Loopback;
        lo.addr = "127.0.0.1".into();
        assert!(run(lo).iter().all(|x| x.severity == Severity::Info));
        // Debian ProFTPD
        std::fs::create_dir_all(d.path().join("etc/proftpd")).unwrap();
        std::fs::write(d.path().join("etc/proftpd/proftpd.conf"), DEBIAN_PROFTPD).unwrap();
        std::fs::write(d.path().join("etc/proftpd/modules.conf"), "LoadModule mod_ctrls_admin.c\n").unwrap();
        let h = run(ftp_proc("proftpd", &["proftpd: (accepting connections)"]));
        assert_eq!(h.len(), 1, "{h:?}");
        assert_eq!(h[0].title, "Weak protocol enabled: FTP login without TLS in ProFTPD (0.0.0.0:21)");
        // Debian Pure-FTPd directory layout
        std::fs::create_dir_all(d.path().join("etc/pure-ftpd/conf")).unwrap();
        for (k, v) in [("TLS", "1"), ("NoAnonymous", "yes"), ("ChrootEveryone", "yes")] {
            std::fs::write(d.path().join("etc/pure-ftpd/conf").join(k), format!("{v}\n")).unwrap();
        }
        assert!(run(ftp_proc("pure-ftpd", &["pure-ftpd (SERVER)"])).is_empty());
        std::fs::write(d.path().join("etc/pure-ftpd/conf/TLS"), "0\n").unwrap();
        assert_eq!(run(ftp_proc("pure-ftpd", &["pure-ftpd (SERVER)"])).len(), 1);
        // RHEL layout
        std::fs::remove_dir_all(d.path().join("etc/pure-ftpd/conf")).unwrap();
        std::fs::write(d.path().join("etc/pure-ftpd/pure-ftpd.conf"), "ChrootEveryone yes\nNoAnonymous yes\n# TLS 1\n").unwrap();
        assert_eq!(run(ftp_proc("pure-ftpd", &["pure-ftpd (SERVER)"])).len(), 1);
        std::fs::write(d.path().join("etc/pure-ftpd/pure-ftpd.conf"), "ChrootEveryone yes\nNoAnonymous yes\nTLS 1\n").unwrap();
        assert!(run(ftp_proc("pure-ftpd", &["pure-ftpd (SERVER)"])).is_empty());
    }

    #[test]
    fn ftp_garbage_and_huge_files_stay_quiet() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("etc")).unwrap();
        let root = d.path().to_string_lossy().into_owned();
        let run = |b: Bound| analyze(&[b], &|_| Some(FsRoot::host(&root))).0;
        std::fs::write(d.path().join("etc/vsftpd.conf"), [0u8, 255, 254, 10, 61, 61, 10]).unwrap();
        assert!(run(ftp_proc("vsftpd", &["vsftpd"])).is_empty());
        // larger than the read limit: not read at all
        let f = std::fs::File::create(d.path().join("etc/vsftpd.conf")).unwrap();
        f.set_len(2 * 1024 * 1024).unwrap();
        assert!(run(ftp_proc("vsftpd", &["vsftpd"])).is_empty());
        // FIFO instead of a file: no hang
        std::fs::remove_file(d.path().join("etc/vsftpd.conf")).unwrap();
        let c = std::ffi::CString::new(d.path().join("etc/vsftpd.conf").to_string_lossy().as_bytes()).unwrap();
        unsafe { libc::mkfifo(c.as_ptr(), 0o600) };
        assert!(run(ftp_proc("vsftpd", &["vsftpd"])).is_empty());
        let c = std::ffi::CString::new(d.path().join("etc/exports").to_string_lossy().as_bytes()).unwrap();
        unsafe { libc::mkfifo(c.as_ptr(), 0o600) };
        let host = FsRoot::host(&root);
        assert!(nfs_hits(&[listener("0.0.0.0", 2049, true, 1)], &std::collections::HashMap::new(), &host).is_empty());
    }

    // ----- coverage plan B10: Keycloak and Vault -----

    fn sv(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    fn kc_flaws(args: &[&str], env: &[(&str, &str)], conf: Option<&str>, mode: Option<u32>) -> Vec<(Flaw, String)> {
        let args = sv(args);
        let env: std::collections::HashMap<String, String> = env.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        let f = keycloak(&KcInput { args: &args, env: &env, conf: conf.map(|t| ("/opt/keycloak/conf/keycloak.conf", t)), conf_mode: mode });
        f.into_iter().map(|x| (x.flaw, x.title)).collect()
    }

    #[test]
    fn keycloak_dev_mode_is_unchanged_and_production_is_quiet() {
        let r = kc_flaws(&["java", "io.quarkus.bootstrap.runner.QuarkusEntryPoint", "--profile=dev", "start-dev"], &[], None, None);
        assert_eq!(r, vec![(Flaw::Weak(Severity::Medium), "Weak protocol enabled: Keycloak development mode".to_string())]);
        // production without any configuration: nothing
        assert!(kc_flaws(&["java", "org.keycloak.quarkus.runtime.KeycloakMain", "start", "--optimized"], &[], None, None).is_empty());
        // the stock keycloak.conf of the distribution (everything commented out) and mode 644: nothing
        let stock = "# Basic settings\n#db=postgres\n#db-password=password\n#health-enabled=true\n#https-certificate-file=${kc.home.dir}conf/server.crt.pem\n";
        assert!(kc_flaws(&["java", "kc.home.dir=/opt/keycloak", "start"], &[], Some(stock), Some(0o100644)).is_empty());
        // dev mode: no further findings on top
        assert_eq!(kc_flaws(&["kc.sh", "start-dev", "--http-enabled=true", "--hostname-strict=false"], &[], None, None).len(), 1);
    }

    #[test]
    fn keycloak_plain_http_and_host_header() {
        let prod = ["java", "-Dkc.home.dir=/opt/keycloak", "start", "--http-enabled=true"];
        assert_eq!(kc_flaws(&prod, &[], None, None), vec![(Flaw::Weak(Severity::Medium), "Weak protocol enabled: Keycloak serves plain HTTP".to_string())]);
        // from keycloak.conf, with the %prod. profile; other profiles ignored
        assert_eq!(kc_flaws(&["java", "start"], &[], Some("%prod.http-enabled=true\n"), Some(0o640)).len(), 1);
        assert!(kc_flaws(&["java", "start"], &[], Some("%dev.http-enabled=true\n"), Some(0o640)).is_empty());
        assert!(kc_flaws(&["java", "start"], &[], Some("#http-enabled=true\n"), Some(0o640)).is_empty());
        assert!(kc_flaws(&["java", "start", "--http-enabled=false"], &[], Some("http-enabled=true\n"), None).is_empty(), "command line wins");
        // Docker environment (reduced values)
        assert_eq!(kc_flaws(&["java", "start"], &[("KC_HTTP_ENABLED", "true")], None, None).len(), 1);
        assert!(kc_flaws(&["java", "start"], &[("KC_HTTP_ENABLED", "false")], None, None).is_empty());
        // a proxy setting lowers the weight (the HTTP port is still reachable directly)
        let with_proxy = kc_flaws(&["java", "start", "--http-enabled=true", "--proxy-headers=xforwarded"], &[], None, None);
        assert_eq!(with_proxy[0].0, Flaw::Weak(Severity::Low));
        assert_eq!(kc_flaws(&["java", "start", "--http-enabled", "true", "--proxy=edge"], &[], None, None)[0].0, Flaw::Weak(Severity::Low));
        assert_eq!(kc_flaws(&["java", "start"], &[("KC_HTTP_ENABLED", "true"), ("KC_PROXY", "true")], None, None)[0].0, Flaw::Weak(Severity::Low));
        assert_eq!(kc_flaws(&["java", "start", "--http-enabled=true", "--proxy=none"], &[], None, None)[0].0, Flaw::Weak(Severity::Medium));
        // hostname-strict=false
        let h = kc_flaws(&["java", "start", "--hostname-strict=false"], &[], None, None);
        assert_eq!(h, vec![(Flaw::Weak(Severity::Low), "Weak protocol enabled: Keycloak accepts any Host header".to_string())]);
        assert!(kc_flaws(&["java", "start", "--hostname-strict=true"], &[], None, None).is_empty());
        assert_eq!(kc_flaws(&["java", "start"], &[("KC_HOSTNAME_STRICT", "false")], None, None).len(), 1);
    }

    #[test]
    fn keycloak_secret_file_has_no_value_in_the_finding() {
        let conf = "db=postgres\ndb-password=canary-7f3\nhttps-key-store-password=${vault.ks}\n";
        let args = sv(&["java", "start"]);
        let env = std::collections::HashMap::new();
        let run = |mode: Option<u32>, conf: &str| keycloak(&KcInput { args: &args, env: &env, conf: Some(("/opt/keycloak/conf/keycloak.conf", conf)), conf_mode: mode });
        let f = run(Some(0o100644), conf);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].flaw, Flaw::FileReadable);
        assert_eq!(f[0].line, 2);
        let all = format!("{} {} {:?} {}", f[0].title, f[0].detail, f[0].file, f[0].line);
        assert!(!all.contains("canary"), "{all}");
        assert!(run(Some(0o100600), conf).is_empty(), "not readable by others");
        assert!(run(Some(0o100640), conf).is_empty(), "group only");
        assert!(run(Some(0o100644), "db-password=\nhttps-key-store-password=${vault.ks}\n").is_empty(), "empty or placeholder");
        assert!(run(None, conf).is_empty(), "mode unknown");
        assert!(run(Some(0o100644), "\u{0}\u{ff}garbage").is_empty());
    }

    #[test]
    fn keycloak_through_analyze_with_real_command_line() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("opt/keycloak/conf")).unwrap();
        std::fs::write(d.path().join("opt/keycloak/conf/keycloak.conf"), "http-enabled=true\nhostname-strict=false\n").unwrap();
        let root = d.path().to_string_lossy().into_owned();
        // command line recorded from quay.io/keycloak/keycloak:26.0 (start-dev replaced by start)
        let args: Vec<String> = ["java", "-Dkc.config.built=true", "-Xms64m", "-Dkc.home.dir=/opt/keycloak/bin/..", "-Djboss.server.config.dir=/opt/keycloak/bin/../conf", "-cp", "/opt/keycloak/bin/../lib/quarkus-run.jar", "io.quarkus.bootstrap.runner.QuarkusEntryPoint", "start"].iter().map(|s| s.to_string()).collect();
        let mk = |scope: Scope, addr: &str| Bound { proc: Proc { pid: 4, comm: "java".into(), exe: "/usr/lib/jvm/bin/java".into(), args: args.clone(), uid: 1000, ..Default::default() }, addr: addr.into(), port: 8080, inner_port: 8080, scope };
        let run = |b: Bound| analyze(&[b], &|_| Some(FsRoot::host(&root))).0;
        let h = run(mk(Scope::Public, "0.0.0.0"));
        assert_eq!(h.len(), 2, "{h:?}");
        assert!(h.iter().any(|x| x.title == "Weak protocol enabled: Keycloak serves plain HTTP (0.0.0.0:8080)" && x.severity == Severity::Medium));
        assert!(h.iter().any(|x| x.title == "Weak protocol enabled: Keycloak accepts any Host header (0.0.0.0:8080)" && x.severity == Severity::Low));
        assert!(run(mk(Scope::Loopback, "127.0.0.1")).is_empty(), "loopback: nothing");
        assert!(h.iter().all(|x| x.check == "service_weak_protocol"), "hardening, never an alert");
        // another JVM program is not Keycloak
        let mut other = mk(Scope::Public, "0.0.0.0");
        other.proc.args = vec!["java".into(), "-jar".into(), "/srv/app/quarkus-run.jar".into()];
        assert!(run(other).is_empty());
    }

    fn vt(args: &[&str], files: &[(&str, &str, u32)], swap: bool) -> Vec<(Flaw, Tune, String)> {
        let a = sv(args);
        let f: Vec<(String, String, Option<u32>)> = files.iter().map(|(p, t, m)| (p.to_string(), t.to_string(), Some(*m))).collect();
        vault(&VaultInput { args: &a, files: &f, swap }).into_iter().map(|x| (x.flaw, x.tune, x.title)).collect()
    }

    #[test]
    fn vault_listener_without_tls() {
        let hcl = |l: &str| format!("ui = true\nstorage \"file\" {{ path = \"/opt/vault/data\" }}\nlistener \"tcp\" {{\n  address = \"0.0.0.0:8200\"\n  {l}\n}}\n");
        let run = |t: &str| vt(&["vault", "server", "-config=/etc/vault.d/vault.hcl"], &[("/etc/vault.d/vault.hcl", t, 0o100640)], false);
        assert_eq!(run(&hcl("tls_disable = 1")), vec![(Flaw::Weak(Severity::Medium), Tune::Normal, "Weak protocol enabled: Vault listener without TLS".to_string())]);
        assert_eq!(run(&hcl("tls_disable = \"true\"")).len(), 1);
        assert_eq!(run(&hcl("tls_disable = \"1\"")).len(), 1);
        assert!(run(&hcl("tls_disable = 0")).is_empty());
        assert!(run(&hcl("tls_disable = \"false\"")).is_empty());
        assert!(run(&hcl("# tls_disable = 1")).is_empty(), "comment");
        assert!(run(&hcl("// tls_disable = 1")).is_empty(), "comment");
        assert!(run(&hcl("/* tls_disable = 1 */")).is_empty(), "comment");
        assert!(run(&hcl("tls_cert_file = \"/etc/vault.d/tls.crt\"\n  tls_key_file = \"/etc/vault.d/tls.key\"")).is_empty());
        // a loopback listener without TLS (proxy in front) is not reported
        let local = "listener \"tcp\" {\n  address = \"127.0.0.1:8200\"\n  tls_disable = 1\n}\n";
        assert!(run(local).is_empty());
        // JSON form, list of listeners
        let j = r#"{"listener":[{"tcp":{"address":"0.0.0.0:8200","tls_disable":1}}],"storage":{"file":{"path":"/x"}}}"#;
        assert_eq!(run(j).len(), 1);
        let jo = r#"{"listener":{"tcp":{"address":"0.0.0.0:8200","tls_disable":"true"}}}"#;
        assert_eq!(run(jo).len(), 1);
        let jt = r#"{"listener":[{"tcp":{"address":"0.0.0.0:8200","tls_cert_file":"a","tls_key_file":"b"}},{"tcp":{"address":"127.0.0.1:8300","tls_disable":1}}]}"#;
        assert!(run(jt).is_empty());
        // garbage and huge text do not panic
        assert!(run("\u{0}\u{ff}{{{[[[ listener \"tcp\" {").is_empty());
        assert!(run(&"listener ".repeat(5000)).is_empty());
    }

    #[test]
    fn vault_dev_mode_never_prints_the_token() {
        let r = vt(&["vault", "server", "-dev"], &[], false);
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].2, "Weak protocol enabled: Vault development mode");
        let r = vt(&["vault", "server", "-dev", "-dev-root-token-id=canary-token-77", "-dev-listen-address=0.0.0.0:8200"], &[], false);
        assert_eq!(r.len(), 2);
        assert!(r.iter().any(|x| x.0 == Flaw::NoAuth && x.1 == Tune::Raise));
        let args = sv(&["vault", "server", "-dev", "-dev-root-token-id=canary-token-77"]);
        let f = vault(&VaultInput { args: &args, files: &[], swap: false });
        let all: String = f.iter().map(|x| format!("{} {} {:?}", x.title, x.detail, x.file)).collect();
        assert!(!all.contains("canary"), "{all}");
        assert!(vt(&["vault", "server", "-config=/etc/vault.d"], &[], false).is_empty(), "no dev flag, no file: nothing");
        // classify: dev server on loopback and not root: nothing; as root only low; public: high
        assert_eq!(classify(Flaw::NoAuth, Scope::Loopback, false, Tune::Raise), None);
        assert_eq!(classify(Flaw::NoAuth, Scope::Public, false, Tune::Raise), Some(Severity::High));
    }

    #[test]
    fn vault_mlock_and_secret_files() {
        let t = "disable_mlock = true\nstorage \"file\" { path = \"/x\" }\n";
        assert_eq!(vt(&["vault", "server", "-config=/c.hcl"], &[("/c.hcl", t, 0o100640)], true).len(), 1);
        assert!(vt(&["vault", "server", "-config=/c.hcl"], &[("/c.hcl", t, 0o100640)], false).is_empty(), "no swap, no hint");
        let raft = "disable_mlock = true\nstorage \"raft\" { path = \"/x\" }\n";
        assert!(vt(&["vault", "server", "-config=/c.hcl"], &[("/c.hcl", raft, 0o100640)], true).is_empty(), "raft: recommended");
        let sec = "storage \"s3\" {\n  access_key = \"AKIACANARY\"\n  secret_key = \"canary-secret\"\n}\n";
        let r = vt(&["vault", "server", "-config=/c.hcl"], &[("/c.hcl", sec, 0o100644)], false);
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].0, Flaw::FileReadable);
        let a = sv(&["vault", "server", "-config=/c.hcl"]);
        let f = vault(&VaultInput { args: &a, files: &[("/c.hcl".into(), sec.into(), Some(0o100644))], swap: false });
        let all: String = f.iter().map(|x| format!("{} {} {:?}", x.title, x.detail, x.file)).collect();
        assert!(!all.to_lowercase().contains("canary"), "{all}");
        assert!(vt(&["vault", "server", "-config=/c.hcl"], &[("/c.hcl", sec, 0o100640)], false).is_empty(), "not world readable");
        assert!(vt(&["vault", "server", "-config=/c.hcl"], &[("/c.hcl", "storage \"s3\" { secret_key = \"${AWS}\" }", 0o100644)], false).is_empty(), "placeholder");
        assert_eq!(vault_config_args(&sv(&["vault", "server", "-config", "/a", "--config=/b"])), vec!["/a".to_string(), "/b".to_string()]);
    }

    #[test]
    fn vault_through_analyze_and_files_on_disk() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("etc/vault.d")).unwrap();
        std::fs::write(d.path().join("etc/vault.d/vault.hcl"), "listener \"tcp\" {\n address = \"0.0.0.0:8200\"\n tls_disable = 1\n}\n").unwrap();
        std::fs::write(d.path().join("etc/vault.d/notes.txt"), "tls_disable = 1").unwrap();
        let root = d.path().to_string_lossy().into_owned();
        let mk = |args: &[&str], scope: Scope| Bound { proc: Proc { pid: 3, comm: "vault".into(), exe: "/usr/bin/vault".into(), args: sv(args), uid: 998, ..Default::default() }, addr: "0.0.0.0".into(), port: 8200, inner_port: 8200, scope };
        let run = |b: Bound| analyze(&[b], &|_| Some(FsRoot::host(&root))).0;
        // package layout: no -config on the command line → /etc/vault.d
        let h = run(mk(&["vault", "server"], Scope::Public));
        assert_eq!(h.len(), 1, "{h:?}");
        assert_eq!((h[0].check, h[0].severity), ("service_weak_protocol", Severity::Medium));
        assert_eq!(h[0].title, "Weak protocol enabled: Vault listener without TLS (0.0.0.0:8200)");
        assert!(run(mk(&["vault", "server"], Scope::Loopback)).is_empty());
        // explicit config directory
        assert_eq!(run(mk(&["vault", "server", "-config=/etc/vault.d"], Scope::Public)).len(), 1);
        // other `vault` invocations (client commands) are not servers
        assert!(run(mk(&["vault", "read", "secret/x"], Scope::Public)).is_empty());
        // TLS configured: public API is the purpose of Vault, no finding
        std::fs::write(d.path().join("etc/vault.d/vault.hcl"), "listener \"tcp\" {\n address = \"0.0.0.0:8200\"\n tls_cert_file = \"/a\"\n tls_key_file = \"/b\"\n}\n").unwrap();
        assert!(run(mk(&["vault", "server"], Scope::Public)).is_empty());
        // no configuration at all: quiet
        std::fs::remove_dir_all(d.path().join("etc/vault.d")).unwrap();
        assert!(run(mk(&["vault", "server"], Scope::Public)).is_empty());
    }
}

// ---------------------------------------------------------------------------------------------
// Plan B4: web servers and proxies – settings that depend on the binding of the listener (Apache forward proxy, weak TLS,
// Caddy admin API, HAProxy admin socket/statistics page, PHP-FPM over TCP). The hygiene findings that do not depend on the
// binding (version, TRACE, listing, status page, pool as root) are in `webhard.rs`.

use crate::webconf::{self, Budget, CaddyAdmin, Conf, Fpm, HaSec, Node, Rd, Srv};

fn weak_tls_tokens(args: &[String]) -> Vec<&'static str> {
    let mut v = Vec::new();
    for a in args {
        let a = a.to_ascii_lowercase();
        if a.starts_with('-') {
            continue;
        }
        match a.trim_start_matches('+') {
            "sslv2" => v.push("SSLv2"),
            "sslv3" => v.push("SSLv3"),
            "tlsv1" => v.push("TLS 1.0"),
            "tlsv1.1" => v.push("TLS 1.1"),
            _ => {}
        }
    }
    v
}

fn tls_title(server: &str, weak: &[&str]) -> String {
    if weak.iter().any(|w| w.starts_with("SSL")) {
        format!("Weak protocol enabled: {server} SSLv3")
    } else {
        format!("Weak protocol enabled: {server} TLS 1.0/1.1")
    }
}

fn tls_finding(server: &str, weak: &[&str], n: &Node) -> Finding {
    nf(
        &tls_title(server, weak),
        Flaw::Weak(Severity::Low),
        Tune::Normal,
        Some(n.file.clone()),
        n.line,
        format!("{server} still offers {} to browsers (setting at {}).\nThese protocol versions are obsolete (the browsers have removed them) and are rejected by many security scanners.\nFix: allow TLS 1.2 and 1.3 only.", weak.join(", "), n.at()),
    )
}

/// nginx `ssl_protocols` that names an obsolete protocol explicitly (a missing setting is not judged: the default depends on the version)
pub fn nginx_tls(c: &Conf) -> Vec<(Finding, u16)> {
    if c.b.timed_out {
        return Vec::new();
    }
    // port of the TLS listener of a server (`listen 443 ssl`, `listen [::]:8443 ssl`, `listen 443`)
    let tls_port = |s: &Node| {
        s.kids.iter().filter(|k| !k.block && k.name == "listen" && !k.arg(0).starts_with("unix:")).find_map(|k| {
            let port = k.arg(0).rsplit_once(':').map(|(_, p)| p).unwrap_or(k.arg(0)).parse::<u16>().ok();
            let tls = k.args.iter().any(|a| a == "ssl" || a == "quic") || port == Some(443);
            tls.then_some(port).flatten()
        })
    };
    for h in c.nodes.iter().filter(|n| n.block && n.name == "http") {
        let hp = h.last("ssl_protocols");
        for s in h.kids.iter().filter(|k| k.block && k.name == "server") {
            let Some(port) = tls_port(s) else { continue };
            let sp = s.last("ssl_protocols").or(hp);
            if let Some(n) = sp {
                let w = weak_tls_tokens(&n.args);
                if !w.is_empty() {
                    return vec![(tls_finding("nginx", &w, n), port)];
                }
            }
        }
    }
    Vec::new()
}

/// Apache `SSLProtocol` with an obsolete protocol named explicitly (`all` is not judged: it depends on OpenSSL)
pub fn apache_tls(c: &Conf) -> Vec<(Finding, u16)> {
    if c.b.timed_out {
        return Vec::new();
    }
    let loaded = webconf::loaded_modules(&c.nodes);
    let eff = webconf::apache_effective(&c.nodes, &loaded);
    let global = eff.iter().rev().find(|n| !n.block && n.name == "sslprotocol");
    let global_engine = eff.iter().rev().find(|n| !n.block && n.name == "sslengine").is_some_and(|n| n.arg(0).eq_ignore_ascii_case("on"));
    let vhosts: Vec<&Node> = eff.iter().filter(|n| n.block && n.name == "virtualhost").collect();
    let mut cands: Vec<(&Node, u16)> = Vec::new();
    if vhosts.is_empty() {
        cands.extend(global.map(|n| (n, 443u16)));
    }
    for v in vhosts {
        // a TLS virtual host: port 443 or `SSLEngine on` (own or global)
        let port = v.arg(0).rsplit_once(':').and_then(|(_, p)| p.parse::<u16>().ok()).unwrap_or(443);
        let engine = v.last("sslengine").map_or(global_engine, |n| n.arg(0).eq_ignore_ascii_case("on"));
        if !(port == 443 || engine) {
            continue;
        }
        if let Some(n) = v.last("sslprotocol").or(global) {
            cands.push((n, port));
        }
    }
    for (n, port) in cands {
        let w = weak_tls_tokens(&n.args);
        if !w.is_empty() {
            return vec![(tls_finding("Apache", &w, n), port)];
        }
    }
    Vec::new()
}

/// Apache `ProxyRequests On` (forward proxy) without access restriction; reverse proxy rules (`ProxyPass`) are not a finding
pub fn apache_forward_proxy(c: &Conf) -> Vec<Finding> {
    if c.b.timed_out {
        return Vec::new();
    }
    let loaded = webconf::loaded_modules(&c.nodes);
    if !loaded.contains("proxy_module") || !(loaded.contains("proxy_http_module") || loaded.contains("proxy_connect_module")) {
        return Vec::new();
    }
    let eff = webconf::apache_effective(&c.nodes, &loaded);
    let mut on: Option<&Node> = None;
    let mut restricted = false;
    fn go<'a>(nodes: &'a [Node], in_loopback_vhost: bool, on: &mut Option<&'a Node>, restricted: &mut bool) {
        for n in nodes {
            if n.block {
                let lb = in_loopback_vhost || (n.name == "virtualhost" && !n.args.is_empty() && n.args.iter().all(|a| a.starts_with("127.") || a.starts_with("localhost") || a.starts_with("[::1]")));
                if (n.name == "proxy" || n.name == "proxymatch") && matches!(n.arg(0), "*" | ".*") {
                    use crate::webhard::{ap_access, Acc};
                    if matches!(ap_access(&n.kids), Acc::Restricted | Acc::Local) {
                        *restricted = true;
                    }
                }
                go(&n.kids, lb, on, restricted);
            } else if n.name == "proxyrequests" && n.arg(0).eq_ignore_ascii_case("on") && !in_loopback_vhost {
                *on = Some(n);
            }
        }
    }
    go(&eff, false, &mut on, &mut restricted);
    match on {
        Some(n) if !restricted => vec![nf(
            "Open proxy reachable: Apache",
            Flaw::OpenAbuse,
            Tune::Normal,
            Some(n.file.clone()),
            n.line,
            format!("'ProxyRequests On' (setting at {}) turns Apache into a forward proxy, and no '<Proxy \"*\">' section restricts who may use it.\nAnyone who reaches the port can send traffic through this server (spam, attacks and abuse then come from your address).\nFix: 'ProxyRequests Off' (a reverse proxy with ProxyPass does not need it) or restrict '<Proxy \"*\">' with 'Require ip …'.", n.at()),
        )],
        _ => Vec::new(),
    }
}

/// Port of a TCP address of HAProxy/PHP-FPM (`ipv4@0.0.0.0:9999`, `*:80`, `:80`, `[::]:80`, `9000`); `None` = Unix socket or unknown
fn tcp_port(a: &str) -> Option<u16> {
    let a = a.trim().trim_matches('"');
    for p in ["unix@", "abns@", "fd@", "sockpair@", "/"] {
        if a.starts_with(p) {
            return None;
        }
    }
    let a = a.rsplit_once('@').map(|(_, r)| r).unwrap_or(a);
    let t = a.rsplit_once(':').map(|(_, p)| p).unwrap_or(a);
    let t = t.split(['-', ',']).next().unwrap_or(t);
    t.parse::<u16>().ok()
}

/// HAProxy: admin socket on TCP (`stats socket … level admin`), `stats admin` without a condition and without a password,
/// statistics page without a password. Result with the port of the listener it belongs to. Passwords are never quoted.
pub fn haproxy(secs: &[HaSec]) -> Vec<(Finding, u16)> {
    let mut out = Vec::new();
    let defaults_auth = secs.iter().filter(|s| s.kind == "defaults").any(|s| s.lines.iter().any(|l| l.w.len() >= 2 && l.w[0] == "stats" && (l.w[1] == "auth" || l.w[1] == "http-request")));
    for s in secs {
        if s.kind == "global" {
            for l in s.lines.iter().filter(|l| l.w.len() >= 3 && l.w[0] == "stats" && l.w[1] == "socket") {
                let admin = l.w.windows(2).any(|w| w[0] == "level" && w[1] == "admin");
                if let (true, Some(port)) = (admin, tcp_port(&l.w[2])) {
                    out.push((
                        nf(
                            "Service without password reachable: HAProxy admin socket",
                            Flaw::NoAuth,
                            Tune::Normal,
                            Some(l.file.clone()),
                            l.line,
                            format!("The HAProxy admin socket listens on TCP port {port} (setting at {}:{}) with level admin and no password.\nAnyone who reaches the port can take servers out of rotation, change weights and read the full state.\nFix: use a Unix socket ('stats socket /run/haproxy/admin.sock mode 660 level admin') or bind to 127.0.0.1 and block the port.", l.file, l.line),
                        ),
                        port,
                    ));
                }
            }
        }
        if s.kind == "listen" || s.kind == "frontend" {
            let ports: Vec<u16> = s.lines.iter().filter(|l| l.w.len() >= 2 && l.w[0] == "bind").flat_map(|l| l.w[1].split(',').filter_map(tcp_port).collect::<Vec<_>>()).collect();
            let auth = defaults_auth
                || s.lines.iter().any(|l| (l.w.len() >= 2 && l.w[0] == "stats" && (l.w[1] == "auth" || (l.w[1] == "http-request" && l.w.get(2).is_some_and(|x| x == "auth")))) || (l.w.len() >= 2 && l.w[0] == "http-request" && l.w[1] == "auth"));
            let admin = s.lines.iter().find(|l| {
                l.w.len() >= 2 && l.w[0] == "stats" && l.w[1] == "admin" && (l.w.len() == 2 || (l.w.len() == 4 && ((l.w[2] == "if" && l.w[3] == "TRUE") || (l.w[2] == "unless" && l.w[3] == "FALSE"))))
            });
            let page = s.lines.iter().find(|l| l.w.len() >= 2 && l.w[0] == "stats" && (l.w[1] == "enable" || l.w[1] == "uri"));
            if auth {
                continue;
            }
            for port in ports.iter().take(5) {
                if let Some(l) = admin {
                    out.push((
                        nf(
                            "Service without password reachable: HAProxy statistics page with admin rights",
                            Flaw::NoAuth,
                            Tune::Normal,
                            Some(l.file.clone()),
                            l.line,
                            format!("The statistics page of [{} {}] on port {port} has admin rights ('stats admin', setting at {}:{}) and no 'stats auth'.\nAnyone who reaches the port can disable servers and change the load balancing.\nFix: add 'stats auth <user>:<password>' (or 'stats http-request auth') and restrict the page with 'stats admin if LOCALHOST'.", s.kind, crate::rootfs::cap_name(&s.name, 40), l.file, l.line),
                        ),
                        *port,
                    ));
                } else if let Some(l) = page {
                    out.push((
                        nf(
                            "Weak protocol enabled: HAProxy statistics page without password",
                            Flaw::Weak(Severity::Low),
                            Tune::Normal,
                            Some(l.file.clone()),
                            l.line,
                            format!("The statistics page of [{} {}] on port {port} (setting at {}:{}) needs no password.\nIt shows backends, server states and traffic, but cannot change anything.\nFix: add 'stats auth <user>:<password>' or restrict the port to trusted addresses.", s.kind, crate::rootfs::cap_name(&s.name, 40), l.file, l.line),
                        ),
                        *port,
                    ));
                }
            }
        }
    }
    out
}

/// Caddy: the administration endpoint declared in the configuration (default `localhost:2019`); the finding exists only
/// when a listener on that port is not loopback (the caller checks that)
pub fn caddy_admin_finding(a: &CaddyAdmin, file: Option<String>) -> Option<(Finding, u16)> {
    match a {
        CaddyAdmin::Tcp(p) => Some((
            nf(
                "Service without password reachable: Caddy admin API",
                Flaw::NoAuth,
                Tune::Normal,
                file,
                0,
                format!("The administration API of Caddy listens on port {p} outside the local host. It has no password: anyone who reaches it can replace the whole configuration of the web server (sites, certificates, proxies).\nFix: 'admin off' or the default 'localhost:2019' in the global options, or an 'unix//run/caddy-admin.sock' address, and block the port."),
            ),
            *p,
        )),
        _ => None,
    }
}

/// PHP-FPM pools that listen on TCP without `listen.allowed_clients` (any client may send FastCGI requests): (finding, port)
pub fn fpm_tcp(f: &Fpm) -> Vec<(Finding, u16)> {
    let mut out = Vec::new();
    if f.b.timed_out {
        return out;
    }
    for p in &f.pools {
        let Some(l) = p.get("listen") else { continue };
        let Some(port) = tcp_port(&l.v) else { continue };
        if p.get("listen.allowed_clients").is_some_and(|a| !a.v.trim().is_empty()) {
            continue;
        }
        out.push((
            nf(
                "Weak protocol enabled: PHP-FPM over TCP without client restriction",
                Flaw::Weak(Severity::Low),
                Tune::Normal,
                Some(l.file.clone()),
                l.line,
                format!("The PHP-FPM pool [{}] listens on TCP port {port} (setting at {}:{}) and 'listen.allowed_clients' is not set.\nEvery machine that reaches the port can send FastCGI requests, which allows running PHP code.\nFix: a Unix socket (listen = /run/php/php-fpm.sock) or 'listen.allowed_clients = <web server address>'.", crate::rootfs::cap_name(&p.name, 40), l.file, l.line),
            ),
            port,
        ));
    }
    out
}

/// Judges the web servers and proxies with a real listener. Pure apart from reading files through `fs_of`.
pub fn web_analyze(bounds: &[Bound], procs: &[Proc], fs_of: &dyn Fn(&Proc) -> Option<FsRoot>) -> (Vec<Hit>, Vec<(&'static str, usize)>) {
    let mut hits = Vec::new();
    let mut stats: Vec<(&'static str, usize)> = Vec::new();
    for (srv, stat) in [(Srv::Nginx, "svcconf_nginx"), (Srv::Apache, "svcconf_apache"), (Srv::Haproxy, "svcconf_haproxy"), (Srv::Caddy, "svcconf_caddy"), (Srv::PhpFpm, "svcconf_phpfpm")] {
        for (foreign, group) in webconf::instances(bounds, srv) {
            if srv == Srv::PhpFpm && foreign {
                // the official PHP images listen on 9000 inside the container network on purpose
                continue;
            }
            let Some(b) = best(&group) else { continue };
            let Some(fs) = fs_of(&b.proc) else { continue };
            let rd = Rd::for_proc(&fs, foreign.then_some(b.proc.pid));
            let main = webconf::main_conf(&rd, srv, procs, &group, foreign);
            // (finding, port of the listener it belongs to; `None` = the widest listener of the server)
            let mut found: Vec<(Finding, Option<u16>)> = Vec::new();
            match srv {
                Srv::Nginx => {
                    if let Some(c) = main.as_deref().and_then(|m| webconf::load_nginx(&rd, m, Budget::new())) {
                        found.extend(nginx_tls(&c).into_iter().map(|(f, p)| (f, Some(p))));
                    }
                }
                Srv::Apache => {
                    if let Some(c) = main.as_deref().and_then(|m| webconf::load_apache(&rd, m, Budget::new())) {
                        found.extend(apache_forward_proxy(&c).into_iter().map(|f| (f, None)));
                        found.extend(apache_tls(&c).into_iter().map(|(f, p)| (f, Some(p))));
                    }
                }
                Srv::Haproxy => {
                    let mut paths: Vec<String> = Vec::new();
                    if !foreign {
                        for p in procs.iter().filter(|p| webconf::srv_of(p) == Some(Srv::Haproxy) && !p.foreign) {
                            paths.extend(webconf::opt_values(p, &["-f"]));
                        }
                    }
                    paths.extend(webconf::opt_values(&b.proc, &["-f"]));
                    if paths.is_empty() {
                        paths.extend(main.clone());
                    }
                    paths.sort();
                    paths.dedup();
                    if let Some((secs, _)) = webconf::load_haproxy(&rd, &paths, Budget::new()) {
                        found.extend(haproxy(&secs).into_iter().map(|(f, p)| (f, Some(p))));
                    }
                }
                Srv::Caddy => {
                    let text = main.as_deref().and_then(|m| rd.read(m));
                    let admin = text.as_deref().map(webconf::caddy_admin).unwrap_or(CaddyAdmin::Tcp(2019));
                    found.extend(caddy_admin_finding(&admin, main.clone()).map(|(f, p)| (f, Some(p))));
                }
                Srv::PhpFpm => {
                    if let Some(f) = main.as_deref().and_then(|m| webconf::load_fpm(&rd, m, Budget::new())) {
                        found.extend(fpm_tcp(&f).into_iter().map(|(f, p)| (f, Some(p))));
                    }
                }
            }
            stats.push((stat, found.len()));
            for (f, port) in found {
                let bound = match port {
                    Some(p) => group.iter().copied().find(|x| x.port == p || x.inner_port == p),
                    None => Some(b),
                };
                let Some(bound) = bound else { continue };
                // public PHP-FPM on 9000 is the job of the port list (`dangerous_service_public`): no second finding
                if srv == Srv::PhpFpm && bound.scope == Scope::Public && bound.port == 9000 {
                    continue;
                }
                hits.extend(make_hit(f, bound.scope, false, &bound.addr, bound.port, &who(&bound.proc)));
            }
        }
    }
    (hits, stats)
}

#[cfg(test)]
mod web_tests {
    use super::*;

    fn tree(files: &[(&str, &str)]) -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        for (f, body) in files {
            let path = d.path().join(f.trim_start_matches('/'));
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, body).unwrap();
        }
        d
    }
    fn proc(comm: &str, args: &[&str], uid: u32) -> Proc {
        Proc { pid: 77, comm: comm.into(), exe: format!("/usr/sbin/{comm}"), args: args.iter().map(|s| s.to_string()).collect(), uid, ..Default::default() }
    }
    fn bound(p: Proc, addr: &str, port: u16, scope: Scope) -> Bound {
        Bound { proc: p, addr: addr.into(), port, inner_port: port, scope }
    }
    fn run(d: &tempfile::TempDir, b: Vec<Bound>) -> Vec<Hit> {
        let root = d.path().to_string_lossy().into_owned();
        let procs: Vec<Proc> = b.iter().map(|x| x.proc.clone()).collect();
        web_analyze(&b, &procs, &|_| Some(FsRoot::host(&root))).0
    }
    fn ap(extra: &str, modules: &str) -> tempfile::TempDir {
        tree(&[("/etc/apache2/apache2.conf", &format!("{modules}\n{extra}\n"))])
    }
    const PROXY_MODS: &str = "LoadModule proxy_module m\nLoadModule proxy_http_module m\n";

    #[test]
    fn apache_forward_proxy_cases() {
        let apache = proc("apache2", &["/usr/sbin/apache2"], 0);
        let pub80 = || vec![bound(apache.clone(), "0.0.0.0", 80, Scope::Public)];
        let d = ap("ProxyRequests On", PROXY_MODS);
        let h = run(&d, pub80());
        assert_eq!(h.len(), 1, "{h:?}");
        assert_eq!((h[0].check, h[0].severity), ("service_open_abuse", Severity::High));
        assert_eq!(h[0].title, "Open proxy reachable: Apache (0.0.0.0:80)");
        // restricted
        let d = ap("ProxyRequests On\n<Proxy \"*\">\nRequire ip 10.0.0.0/8\n</Proxy>", PROXY_MODS);
        assert!(run(&d, pub80()).is_empty());
        let d = ap("ProxyRequests On\n<Proxy *>\nOrder deny,allow\nDeny from all\nAllow from 10.0.0.0/8\n</Proxy>", PROXY_MODS);
        assert!(run(&d, pub80()).is_empty());
        // reverse proxy only, default off, no proxy module, private binding
        assert!(run(&ap("ProxyPass / http://127.0.0.1:3000/", PROXY_MODS), pub80()).is_empty());
        assert!(run(&ap("ProxyRequests Off", PROXY_MODS), pub80()).is_empty());
        assert!(run(&ap("ProxyRequests On", ""), pub80()).is_empty(), "no proxy module: harmless");
        assert_eq!(run(&ap("<IfModule mod_proxy.c>\nProxyRequests On\n</IfModule>", PROXY_MODS), pub80()).len(), 1);
        let h = run(&ap("ProxyRequests On", PROXY_MODS), vec![bound(apache.clone(), "10.0.0.5", 80, Scope::Private)]);
        assert_eq!(h[0].severity, Severity::Medium);
        assert!(run(&ap("ProxyRequests On", PROXY_MODS), vec![bound(apache.clone(), "127.0.0.1", 80, Scope::Loopback)]).is_empty());
        // a loopback only vhost does not open the public listener
        let d = ap("<VirtualHost 127.0.0.1:8080>\nProxyRequests On\n</VirtualHost>", PROXY_MODS);
        assert!(run(&d, pub80()).is_empty());
    }

    #[test]
    fn weak_tls_nginx_and_apache() {
        let ng = proc("nginx", &["nginx: master process /usr/sbin/nginx"], 0);
        let pubb = |p: Proc| vec![bound(p, "0.0.0.0", 443, Scope::Public)];
        let conf = |p: &str| tree(&[("/etc/nginx/nginx.conf", &format!("http {{ ssl_protocols {p}; server {{ listen 443 ssl; }} }}"))]);
        let h = run(&conf("TLSv1 TLSv1.1 TLSv1.2"), pubb(ng.clone()));
        assert_eq!(h.len(), 1);
        assert_eq!((h[0].check, h[0].severity, h[0].title.as_str()), ("service_weak_protocol", Severity::Low, "Weak protocol enabled: nginx TLS 1.0/1.1 (0.0.0.0:443)"));
        assert!(run(&conf("TLSv1.2 TLSv1.3"), pubb(ng.clone())).is_empty());
        assert!(run(&tree(&[("/etc/nginx/nginx.conf", "http { server { listen 443 ssl; } }")]), pubb(ng.clone())).is_empty(), "missing setting is not judged");
        assert!(run(&tree(&[("/etc/nginx/nginx.conf", "http { ssl_protocols TLSv1; server { listen 80; } }")]), pubb(ng.clone())).is_empty(), "no TLS listener");
        assert!(run(&tree(&[("/etc/nginx/nginx.conf", "http { ssl_protocols TLSv1; server { listen 443 ssl; ssl_protocols TLSv1.2; } }")]), pubb(ng.clone())).is_empty(), "server overrides");
        assert!(run(&conf("SSLv3"), vec![bound(ng.clone(), "127.0.0.1", 443, Scope::Loopback)]).is_empty());
        // the title names the TLS listener, not another (wider or lower) port of the same server
        let two = tree(&[("/etc/nginx/nginx.conf", "http { ssl_protocols TLSv1; server { listen 80; } server { listen [::]:8443 ssl; } }")]);
        let h = run(&two, vec![bound(ng.clone(), "0.0.0.0", 80, Scope::Public), bound(ng.clone(), "::", 8443, Scope::Public)]);
        assert_eq!(h.len(), 1);
        assert!(h[0].title.ends_with(":::8443)") || h[0].title.ends_with("(:::8443)"), "{}", h[0].title);
        // nothing listens on the TLS port: no finding
        assert!(run(&two, vec![bound(ng.clone(), "0.0.0.0", 80, Scope::Public)]).is_empty());
        assert!(run(&tree(&[("/etc/nginx/nginx.conf", "http { # ssl_protocols TLSv1;\n server { listen 443 ssl; } }")]), pubb(ng.clone())).is_empty());
        // Apache
        let a = proc("apache2", &["/usr/sbin/apache2"], 0);
        let mods = "LoadModule ssl_module m\n";
        for (v, n) in [("all -SSLv3 -TLSv1 -TLSv1.1", 0), ("all", 0), ("-all +TLSv1.2", 0), ("all -SSLv3", 0), ("+TLSv1 +TLSv1.2", 1), ("TLSv1.1 TLSv1.2", 1), ("all +SSLv3", 1)] {
            let h = run(&ap(&format!("SSLProtocol {v}"), mods), pubb(a.clone()));
            assert_eq!(h.len(), n, "{v}: {h:?}");
        }
        assert!(run(&ap("<IfModule mod_ssl.c>\nSSLProtocol +TLSv1\n</IfModule>", ""), pubb(a.clone())).is_empty(), "module not loaded");
        let vh = "SSLProtocol +TLSv1\n<VirtualHost *:443>\nSSLProtocol -all +TLSv1.2\n</VirtualHost>";
        assert!(run(&ap(vh, mods), pubb(a.clone())).is_empty(), "the vhost overrides the global setting");
    }

    #[test]
    fn caddy_admin_cases() {
        let caddy = proc("caddy", &["caddy", "run", "--config", "/etc/caddy/Caddyfile"], 996);
        let d = tree(&[("/etc/caddy/Caddyfile", "{\n admin 0.0.0.0:2019\n}\nexample.com {\n respond ok\n}\n")]);
        let h = run(&d, vec![bound(caddy.clone(), "0.0.0.0", 2019, Scope::Public), bound(caddy.clone(), "0.0.0.0", 443, Scope::Public)]);
        assert_eq!(h.len(), 1, "{h:?}");
        assert_eq!((h[0].check, h[0].severity), ("service_no_auth", Severity::High));
        assert_eq!(h[0].title, "Service without password reachable: Caddy admin API (0.0.0.0:2019)");
        let h = run(&d, vec![bound(caddy.clone(), "10.0.0.5", 2019, Scope::Private)]);
        assert_eq!(h[0].severity, Severity::Medium);
        // default (localhost:2019): nothing; the public site port alone: nothing
        assert!(run(&d, vec![bound(caddy.clone(), "127.0.0.1", 2019, Scope::Loopback)]).is_empty());
        assert!(run(&d, vec![bound(caddy.clone(), "0.0.0.0", 443, Scope::Public)]).is_empty());
        let off = tree(&[("/etc/caddy/Caddyfile", "{\n admin off\n}\nexample.com {\n}\n")]);
        assert!(run(&off, vec![bound(caddy.clone(), "0.0.0.0", 2019, Scope::Public)]).is_empty());
        let custom = tree(&[("/etc/caddy/Caddyfile", "{\n admin :2999\n}\n")]);
        assert_eq!(run(&custom, vec![bound(caddy.clone(), "0.0.0.0", 2999, Scope::Public), bound(caddy.clone(), "0.0.0.0", 2019, Scope::Public)]).len(), 1);
        // no readable configuration: the listener on 2019 alone is the evidence
        assert_eq!(run(&tree(&[]), vec![bound(caddy.clone(), "0.0.0.0", 2019, Scope::Public)]).len(), 1);
    }

    #[test]
    fn haproxy_cases_and_no_password_in_the_text() {
        let ha = proc("haproxy", &["/usr/sbin/haproxy", "-f", "/etc/haproxy/haproxy.cfg"], 0);
        let cfg = |t: &str| tree(&[("/etc/haproxy/haproxy.cfg", t)]);
        let d = cfg("global\n  stats socket ipv4@0.0.0.0:9999 level admin\nfrontend f\n  bind *:80\n");
        let h = run(&d, vec![bound(ha.clone(), "0.0.0.0", 9999, Scope::Public), bound(ha.clone(), "0.0.0.0", 80, Scope::Public)]);
        assert_eq!(h.len(), 1, "{h:?}");
        assert_eq!((h[0].check, h[0].severity), ("service_no_auth", Severity::High));
        let d = cfg("global\n  stats socket /run/haproxy/admin.sock mode 660 level admin\n  stats socket ipv4@127.0.0.1:9998 level operator\nfrontend f\n  bind *:80\n");
        assert!(run(&d, vec![bound(ha.clone(), "0.0.0.0", 80, Scope::Public)]).is_empty());
        let stats = "listen stats\n  bind *:8404\n  stats enable\n  stats uri /stats\n";
        let h = run(&cfg(stats), vec![bound(ha.clone(), "0.0.0.0", 8404, Scope::Public)]);
        assert_eq!((h[0].check, h[0].severity), ("service_weak_protocol", Severity::Low));
        let h = run(&cfg(&format!("{stats}  stats auth admin:geheim\n")), vec![bound(ha.clone(), "0.0.0.0", 8404, Scope::Public)]);
        assert!(h.is_empty());
        let both = run(&cfg(&format!("{stats}  stats admin if TRUE\n")), vec![bound(ha.clone(), "0.0.0.0", 8404, Scope::Public)]);
        assert_eq!((both[0].check, both[0].severity), ("service_no_auth", Severity::High));
        assert!(!format!("{both:?}{h:?}").contains("geheim"));
        assert!(run(&cfg(&format!("{stats}  stats admin if LOCALHOST\n")), vec![bound(ha.clone(), "0.0.0.0", 8404, Scope::Public)]).iter().all(|x| x.check != "service_no_auth"), "conditioned admin is only the page");
        // text of the configuration never appears in a finding
        let h = run(&cfg("listen stats\n  bind *:8404\n  stats enable\n  stats uri /stats\n  stats realm geheim\n"), vec![bound(ha.clone(), "0.0.0.0", 8404, Scope::Public)]);
        assert_eq!(h.len(), 1);
        assert!(!format!("{h:?}").contains("geheim"));
        assert!(run(&cfg(stats), vec![bound(ha.clone(), "127.0.0.1", 8404, Scope::Loopback)]).is_empty());
        assert!(run(&cfg(&format!("defaults\n  stats auth a:b\n{stats}")), vec![bound(ha.clone(), "0.0.0.0", 8404, Scope::Public)]).is_empty());
    }

    #[test]
    fn php_fpm_tcp_cases() {
        let fpm = proc("php-fpm8.2", &["php-fpm: master process (/etc/php/8.2/fpm/php-fpm.conf)"], 0);
        let fs = |pool: &str| tree(&[("/etc/php/8.2/fpm/php-fpm.conf", "[global]\ninclude=/etc/php/8.2/fpm/pool.d/*.conf\n"), ("/etc/php/8.2/fpm/pool.d/www.conf", pool)]);
        let priv9 = || vec![bound(fpm.clone(), "10.0.0.5", 9000, Scope::Private)];
        let h = run(&fs("[www]\nuser = www-data\nlisten = 10.0.0.5:9000\n"), priv9());
        assert_eq!(h.len(), 1, "{h:?}");
        assert_eq!((h[0].check, h[0].severity), ("service_weak_protocol", Severity::Low));
        assert!(run(&fs("[www]\nlisten = 10.0.0.5:9000\nlisten.allowed_clients = 10.0.0.7\n"), priv9()).is_empty());
        assert!(run(&fs("[www]\nlisten = /run/php/php8.2-fpm.sock\n"), priv9()).is_empty());
        assert!(run(&fs("[www]\nlisten = 127.0.0.1:9000\n"), vec![bound(fpm.clone(), "127.0.0.1", 9000, Scope::Loopback)]).is_empty());
        // public 9000: the port list reports it, not a second finding; another public port: low
        assert!(run(&fs("[www]\nlisten = 9000\n"), vec![bound(fpm.clone(), "0.0.0.0", 9000, Scope::Public)]).is_empty());
        assert_eq!(run(&fs("[www]\nlisten = 0.0.0.0:9001\n"), vec![bound(fpm.clone(), "0.0.0.0", 9001, Scope::Public)]).len(), 1);
        assert!(run(&fs("[www]\n;listen = 10.0.0.5:9000\nlisten = /run/x.sock\n"), priv9()).is_empty());
        // container: never
        let mut c = fpm.clone();
        c.foreign = true;
        assert!(run(&fs("[www]\nlisten = 9000\n"), vec![bound(c, "0.0.0.0", 9000, Scope::Public)]).is_empty());
    }

    #[test]
    fn missing_or_broken_configuration_is_silent() {
        let ng = proc("nginx", &["nginx: master process /usr/sbin/nginx"], 0);
        let ha = proc("haproxy", &["/usr/sbin/haproxy"], 0);
        let a = proc("apache2", &["/usr/sbin/apache2"], 0);
        let b = vec![bound(ng, "0.0.0.0", 443, Scope::Public), bound(ha, "0.0.0.0", 8404, Scope::Public), bound(a, "0.0.0.0", 80, Scope::Public)];
        assert!(run(&tree(&[]), b.clone()).is_empty());
        let d = tree(&[("/etc/nginx/nginx.conf", "http { server { listen 443 ssl; ssl_protocols TLSv1;"), ("/etc/apache2/apache2.conf", "<VirtualHost *:443>\nSSLProtocol +TLSv1\n"), ("/etc/haproxy/haproxy.cfg", "\0\0\0 binary \u{1}\u{2}")]);
        assert!(run(&d, b).is_empty(), "unbalanced files are discarded, never a partial result");
    }
}
