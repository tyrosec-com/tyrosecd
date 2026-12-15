//! Plan 0.9.17 (items 1 and 2): admin interfaces reachable from the internet, services without a password and
//! open debug ports. Read only: the agent never connects to a customer service (no port scan, no protocol request) –
//! it combines the real listeners of the kernel (`/proc/net/*`) with the owning process (command line, unit) and
//! with its configuration file. Password values are only evaluated as "set / empty" and never copied into a finding;
//! the detail of a finding never contains a command line.
//!
//! Finding titles are stable and carry the port in the form `(<addr>:<port>)` – the central server and ingest parse it
//! (`:(\d{1,5})\)`) to match the finding against the external reachability test.

use std::collections::{BTreeMap, HashMap};
use std::sync::OnceLock;

use regex::Regex;
use tyrosd_core::rootfs::{FsRoot, Kind};

use crate::app::SMALL;
use crate::system::Listener;
use crate::{Category, Ctx, Severity};

// ---------------------------------------------------------------------------------------------
// Data model

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Scope {
    Loopback,
    Private,
    Public,
}

/// Scope of a bound address (the kernel's view: `public` = not loopback/private/link-local)
pub fn scope_of(addr: &str, public: bool) -> Scope {
    if public {
        Scope::Public
    } else if addr.parse::<std::net::IpAddr>().is_ok_and(|a| a.is_loopback()) {
        Scope::Loopback
    } else {
        Scope::Private
    }
}

#[derive(Clone, Debug, Default)]
pub struct Proc {
    pub pid: i32,
    pub comm: String,
    pub exe: String,
    pub args: Vec<String>,
    pub uid: u32,
    /// systemd unit from `/proc/<pid>/cgroup` (empty if none)
    pub unit: String,
    /// own mount namespace (container): configuration is read via `/proc/<pid>/root`
    pub foreign: bool,
    /// Docker environment of the container: only allowlisted keys, values reduced to "true"/"false"/"set"
    pub env: HashMap<String, String>,
}

impl Proc {
    fn exe_base(&self) -> &str {
        base(self.exe.trim_end_matches(" (deleted)"))
    }
    fn cmd(&self) -> String {
        self.args.join(" ")
    }
}

/// One TCP listener with its owning process
#[derive(Clone, Debug)]
pub struct Bound {
    pub proc: Proc,
    pub addr: String,
    pub port: u16,
    /// port inside the container (`docker-proxy`), otherwise = `port`
    pub inner_port: u16,
    pub scope: Scope,
}

#[derive(Debug, Clone)]
pub struct Hit {
    pub check: &'static str,
    pub severity: Severity,
    pub title: String,
    pub path: Option<String>,
    pub detail: String,
}

fn base(p: &str) -> &str {
    p.rsplit('/').next().unwrap_or(p)
}

fn read(fs: Option<&FsRoot>, p: &str) -> Option<String> {
    fs?.read_string(p, SMALL)
}

fn truthy(v: &str) -> bool {
    matches!(v.trim().trim_matches(['"', '\'']).to_ascii_lowercase().as_str(), "true" | "1" | "yes" | "on" | "enabled")
}

/// Value of `--name value` / `--name=value` (several names allowed)
fn arg_value(args: &[String], names: &[&str]) -> Option<String> {
    for (i, a) in args.iter().enumerate() {
        for n in names {
            if a == n {
                return args.get(i + 1).cloned();
            }
            if let Some(v) = a.strip_prefix(&format!("{n}=")) {
                return Some(v.to_string());
            }
        }
    }
    None
}

/// Port of `host:port`, `:port` or `port`
fn port_of(s: &str) -> Option<u16> {
    s.rsplit(':').next()?.trim().parse().ok()
}

// ---------------------------------------------------------------------------------------------
// Parsers (pure functions)

/// `[section]` + `key = value` (Grafana, php.ini style); last value wins, comments `;`/`#` at the line start
pub fn ini_get(text: &str, section: &str, key: &str) -> Option<String> {
    let mut cur = String::new();
    let mut out = None;
    for l in text.lines().map(str::trim) {
        if l.is_empty() || l.starts_with(';') || l.starts_with('#') {
            continue;
        }
        if let Some(s) = l.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
            cur = s.trim().to_ascii_lowercase();
            continue;
        }
        if cur == section.to_ascii_lowercase() {
            if let Some((k, v)) = l.split_once('=') {
                if k.trim().eq_ignore_ascii_case(key) {
                    out = Some(v.split(" ;").next().unwrap_or("").trim().to_string());
                }
            }
        }
    }
    out
}

/// `key=value` without sections (Webmin `miniserv.conf`)
pub fn kv_get(text: &str, key: &str) -> Option<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| l.split_once('='))
        .filter(|(k, _)| k.trim() == key)
        .map(|(_, v)| v.trim().to_string())
        .next_back()
}

/// Block-style YAML mapping: value of the dotted path (`security.authorization`); flat dotted keys
/// (`xpack.security.enabled: false`) give the same path. Last occurrence wins. No lists, anchors or multi-line values.
pub fn yaml_get(text: &str, path: &str) -> Option<String> {
    let mut stack: Vec<(usize, String)> = Vec::new();
    let mut out = None;
    for raw in text.lines() {
        let line = match raw.find(" #") {
            Some(i) => &raw[..i],
            None => raw,
        };
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') || t.starts_with('-') {
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        let Some((k, v)) = t.split_once(':') else { continue };
        let k = k.trim().trim_matches(['"', '\'']);
        while stack.last().is_some_and(|(i, _)| *i >= indent) {
            stack.pop();
        }
        let full = stack.iter().map(|(_, k)| k.as_str()).chain(std::iter::once(k)).collect::<Vec<_>>().join(".");
        let v = v.trim().trim_matches(['"', '\'']);
        if v.is_empty() {
            stack.push((indent, k.to_string()));
        } else if full == path {
            out = Some(v.to_string());
        }
    }
    out
}

fn strip_hash_comments(text: &str) -> String {
    text.lines().filter(|l| !l.trim_start().starts_with('#')).collect::<Vec<_>>().join("\n")
}

/// Text of the blocks `{ … }` around byte position `pos` – each without its nested blocks (only own directives)
fn enclosing_own_texts(text: &str, pos: usize) -> Vec<String> {
    let mut stack = Vec::new();
    let mut blocks = Vec::new();
    for (i, c) in text.bytes().enumerate() {
        match c {
            b'{' => stack.push(i),
            b'}' => {
                if let Some(s) = stack.pop() {
                    if s < pos && pos < i {
                        blocks.push((s, i));
                    }
                }
            }
            _ => {}
        }
    }
    blocks
        .into_iter()
        .map(|(s, e)| {
            let mut depth = 0i32;
            let mut own = String::new();
            for ch in text[s + 1..e].chars() {
                match ch {
                    '{' => depth += 1,
                    '}' => depth -= 1,
                    c if depth == 0 => own.push(c),
                    _ => {}
                }
            }
            own
        })
        .collect()
}

fn nginx_protected(own: &str) -> bool {
    own.lines().map(|l| l.trim().trim_end_matches(';').trim()).any(|l| {
        let mut t = l.split_whitespace();
        match (t.next(), t.next()) {
            (Some("allow"), Some(v)) => v != "all",
            (Some("auth_basic" | "auth_request"), Some(v)) => v != "off",
            _ => false,
        }
    })
}

fn nginx_public(own: &str) -> bool {
    static R: OnceLock<Regex> = OnceLock::new();
    let r = R.get_or_init(|| Regex::new(r"(?m)^\s*listen\s+([^;]+);").unwrap());
    let listens: Vec<String> = r.captures_iter(own).map(|c| c[1].trim().to_string()).collect();
    listens.is_empty() || listens.iter().any(|l| !(l.starts_with("127.") || l.starts_with("localhost") || l.starts_with("[::1]") || l.starts_with("unix:")))
}

/// A reverse proxy rule to a local port found in a web server configuration
#[derive(Debug, PartialEq, Clone)]
pub struct Proxy {
    pub port: u16,
    /// the vHost is reachable from outside (not only bound to loopback)
    pub public: bool,
    /// `allow <ip>`/`auth_basic`/`Require ip|local|valid-user` in the enclosing blocks
    pub protected: bool,
}

pub fn proxies_in(text: &str) -> Vec<Proxy> {
    static NG: OnceLock<Regex> = OnceLock::new();
    static AP: OnceLock<Regex> = OnceLock::new();
    static AP_SEC: OnceLock<Regex> = OnceLock::new();
    static AP_PROT: OnceLock<Regex> = OnceLock::new();
    let ng = NG.get_or_init(|| Regex::new(r"(?m)^\s*proxy_pass\s+https?://(?:127\.0\.0\.1|localhost|\[::1\]):(\d{1,5})").unwrap());
    let ap = AP.get_or_init(|| Regex::new(r"(?mi)^\s*ProxyPass(?:Match)?\s+\S+\s+https?://(?:127\.0\.0\.1|localhost|\[::1\]):(\d{1,5})").unwrap());
    let sec = AP_SEC.get_or_init(|| Regex::new(r"(?is)<VirtualHost\b([^>]*)>(.*?)</VirtualHost>").unwrap());
    let prot = AP_PROT.get_or_init(|| Regex::new(r"(?im)^\s*(Require\s+(ip|local|valid-user|user|group)\b|AuthType\b|Allow\s+from\s+[^a\s])").unwrap());
    let mut out = Vec::new();
    let t = strip_hash_comments(text);
    for c in ng.captures_iter(&t) {
        let Ok(port) = c[1].parse::<u16>() else { continue };
        let pos = c.get(0).map_or(0, |m| m.start());
        let owns = enclosing_own_texts(&t, pos);
        let joined = owns.join("\n");
        out.push(Proxy { port, public: nginx_public(&joined), protected: owns.iter().any(|o| nginx_protected(o)) });
    }
    for c in ap.captures_iter(&t) {
        let Ok(port) = c[1].parse::<u16>() else { continue };
        let pos = c.get(0).map_or(0, |m| m.start());
        let (scope_text, head) = sec
            .captures_iter(&t)
            .find(|s| s.get(0).is_some_and(|m| m.start() < pos && pos < m.end()))
            .map(|s| (s[2].to_string(), s[1].to_string()))
            .unwrap_or_else(|| (t.clone(), String::new()));
        let public = !head.trim_start().starts_with("127.") && !head.trim_start().starts_with("localhost");
        out.push(Proxy { port, public, protected: prot.is_match(&scope_text) });
    }
    out
}

/// Configuration files of nginx/Apache that are active (enabled folders), as (path, text); at most 200 files
pub fn web_conf_files(fs: &FsRoot) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut stack: Vec<(String, usize)> = ["/etc/nginx/nginx.conf", "/etc/nginx/conf.d", "/etc/nginx/sites-enabled", "/etc/nginx/snippets",
        "/etc/apache2/apache2.conf", "/etc/apache2/sites-enabled", "/etc/apache2/conf-enabled", "/etc/httpd/conf", "/etc/httpd/conf.d"]
        .iter()
        .map(|p| (p.to_string(), 0))
        .collect();
    while let Some((p, depth)) = stack.pop() {
        if out.len() >= 200 {
            break;
        }
        if fs.is_dir(&p) {
            if depth < 3 {
                for (name, k) in fs.read_dir(&p, 300) {
                    if k != Kind::Dir || depth < 2 {
                        stack.push((format!("{p}/{name}"), depth + 1));
                    }
                }
            }
        } else if let Some(t) = fs.read_string(&p, SMALL) {
            out.push((p, t));
        }
    }
    out.sort();
    out
}

// ---------------------------------------------------------------------------------------------
// Admin interfaces (table)

pub(crate) struct Matcher {
    /// program names (exe, comm or first argument)
    exe: &'static [&'static str],
    /// text in the command line
    args: &'static [&'static str],
    /// text that must additionally be in the command line
    need: &'static [&'static str],
    /// only these ports (empty = any)
    ports: &'static [u16],
}

impl Matcher {
    pub(crate) fn matches(&self, p: &Proc, port: u16) -> bool {
        if !self.ports.is_empty() && !self.ports.contains(&port) {
            return false;
        }
        let cmd = p.cmd();
        let by_exe = self.exe.iter().any(|e| p.exe_base() == *e || p.comm == *e || p.args.first().is_some_and(|a| base(a.split_whitespace().next().unwrap_or("")) == *e));
        let by_arg = self.args.iter().any(|a| cmd.contains(a));
        (by_exe || by_arg) && self.need.iter().all(|n| cmd.contains(n))
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Cfg {
    /// no configuration to read: public = high
    None,
    Grafana,
    Webmin,
    Cockpit,
    /// only with an empty token on the command line
    JupyterEmptyToken,
    /// only with `--auth none`
    CodeServerNoAuth,
    /// `--web.config.file` with `basic_auth_users` = protected
    Prometheus,
}

struct AdminUi {
    product: &'static str,
    /// hosting panel (note only) instead of an admin interface
    panel: bool,
    m: Matcher,
    cfg: Cfg,
}

pub(crate) const fn mt(exe: &'static [&'static str], args: &'static [&'static str], need: &'static [&'static str], ports: &'static [u16]) -> Matcher {
    Matcher { exe, args, need, ports }
}

const ADMIN_UIS: &[AdminUi] = &[
    AdminUi { product: "Portainer", panel: false, m: mt(&["portainer"], &[], &[], &[]), cfg: Cfg::None },
    AdminUi { product: "Grafana", panel: false, m: mt(&["grafana-server", "grafana"], &["grafana-server", "grafana server"], &[], &[]), cfg: Cfg::Grafana },
    AdminUi { product: "Webmin", panel: false, m: mt(&[], &["miniserv.pl"], &[], &[]), cfg: Cfg::Webmin },
    AdminUi { product: "Cockpit", panel: false, m: mt(&["systemd"], &[], &[], &[9090]), cfg: Cfg::Cockpit },
    AdminUi { product: "Kibana", panel: false, m: mt(&["kibana"], &["/kibana/", "kibana/bin", "kibana.js"], &[], &[]), cfg: Cfg::None },
    AdminUi { product: "RabbitMQ management", panel: false, m: mt(&[], &["rabbit"], &[], &[15672]), cfg: Cfg::None },
    AdminUi { product: "Jenkins", panel: false, m: mt(&["jenkins"], &["jenkins.war"], &[], &[]), cfg: Cfg::None },
    AdminUi { product: "Netdata", panel: false, m: mt(&["netdata"], &[], &[], &[]), cfg: Cfg::None },
    AdminUi { product: "Prometheus", panel: false, m: mt(&["prometheus"], &[], &[], &[]), cfg: Cfg::Prometheus },
    AdminUi { product: "Alertmanager", panel: false, m: mt(&["alertmanager"], &[], &[], &[]), cfg: Cfg::Prometheus },
    AdminUi { product: "Traefik dashboard", panel: false, m: mt(&["traefik"], &[], &["--api.insecure=true"], &[]), cfg: Cfg::None },
    AdminUi { product: "Jupyter", panel: false, m: mt(&["jupyter", "jupyter-notebook", "jupyter-lab", "jupyter-server"], &["jupyter"], &[], &[]), cfg: Cfg::JupyterEmptyToken },
    AdminUi { product: "code-server", panel: false, m: mt(&["code-server"], &["code-server"], &[], &[]), cfg: Cfg::CodeServerNoAuth },
    AdminUi { product: "Node-RED", panel: false, m: mt(&["node-red"], &["node-red"], &[], &[]), cfg: Cfg::None },
    AdminUi { product: "pgAdmin", panel: false, m: mt(&[], &["pgadmin4"], &[], &[]), cfg: Cfg::None },
    AdminUi { product: "Mongo Express", panel: false, m: mt(&[], &["mongo-express"], &[], &[]), cfg: Cfg::None },
    AdminUi { product: "MinIO console", panel: false, m: mt(&["minio"], &[], &["--console-address"], &[]), cfg: Cfg::None },
    AdminUi { product: "Uptime Kuma", panel: false, m: mt(&[], &["uptime-kuma"], &[], &[]), cfg: Cfg::None },
    AdminUi { product: "n8n", panel: false, m: mt(&["n8n"], &["/n8n"], &[], &[]), cfg: Cfg::None },
    // hosting panels: note only
    AdminUi { product: "Plesk", panel: true, m: mt(&["sw-cp-server", "sw-cp-serverd"], &[], &[], &[]), cfg: Cfg::None },
    AdminUi { product: "cPanel/WHM", panel: true, m: mt(&["cpsrvd"], &["cpsrvd"], &[], &[]), cfg: Cfg::None },
    AdminUi { product: "DirectAdmin", panel: true, m: mt(&["directadmin"], &[], &[], &[]), cfg: Cfg::None },
    AdminUi { product: "HestiaCP", panel: true, m: mt(&[], &["/usr/local/hestia"], &[], &[]), cfg: Cfg::None },
    AdminUi { product: "CyberPanel", panel: true, m: mt(&["lscpd"], &[], &[], &[]), cfg: Cfg::None },
    AdminUi { product: "aaPanel", panel: true, m: mt(&[], &["/www/server/panel"], &[], &[]), cfg: Cfg::None },
    AdminUi { product: "Proxmox VE", panel: true, m: mt(&["pveproxy"], &["pveproxy"], &[], &[]), cfg: Cfg::None },
];

enum Prot {
    /// reachable without a protective setting found (severity, note)
    Open(Severity, String),
    /// allowlist/second factor found in the configuration
    Allow(String),
    /// not an admin interface in this configuration
    Skip,
}

fn protection(ui: &AdminUi, p: &Proc, fs: Option<&FsRoot>, host: &FsRoot) -> (Prot, String) {
    match ui.cfg {
        Cfg::None => (Prot::Open(Severity::High, String::new()), ui.product.to_string()),
        Cfg::Grafana => {
            let conf = arg_value(&p.args, &["--config"]).unwrap_or_else(|| "/etc/grafana/grafana.ini".into());
            let t = read(fs, &conf).unwrap_or_default();
            if ini_get(&t, "auth.anonymous", "enabled").is_some_and(|v| truthy(&v)) {
                let admin = ini_get(&t, "auth.anonymous", "org_role").is_some_and(|r| r.eq_ignore_ascii_case("admin"));
                let sev = if admin { Severity::Critical } else { Severity::High };
                return (Prot::Open(sev, format!("anonymous access enabled ([auth.anonymous] enabled = true{}) in {conf}", if admin { ", org_role = Admin" } else { "" })), "Grafana".into());
            }
            (Prot::Open(Severity::High, String::new()), "Grafana".into())
        }
        Cfg::Webmin => {
            let conf = p.args.iter().rev().find(|a| a.ends_with(".conf")).cloned().unwrap_or_else(|| "/etc/webmin/miniserv.conf".into());
            let product = if conf.contains("/usermin/") { "Usermin" } else { "Webmin" };
            let allow = read(fs, &conf).and_then(|t| kv_get(&t, "allow")).unwrap_or_default();
            if !allow.trim().is_empty() {
                return (Prot::Allow(format!("allow= list in {conf}")), product.into());
            }
            (Prot::Open(Severity::High, format!("no allow= list in {conf}")), product.into())
        }
        Cfg::Cockpit => {
            // socket activated: the listener belongs to PID 1; only with an enabled cockpit.socket
            if p.pid == 1 && host.exists("/etc/systemd/system/sockets.target.wants/cockpit.socket") {
                (Prot::Open(Severity::High, "cockpit.socket is enabled (socket activation by systemd)".into()), "Cockpit".into())
            } else {
                (Prot::Skip, "Cockpit".into())
            }
        }
        Cfg::JupyterEmptyToken => {
            static R: OnceLock<Regex> = OnceLock::new();
            let r = R.get_or_init(|| Regex::new(r#"--[A-Za-z]+\.token=(?:''|""|)(?:\s|$)"#).unwrap());
            if r.is_match(&p.cmd()) {
                (Prot::Open(Severity::Critical, "empty access token on the command line".into()), "Jupyter".into())
            } else {
                (Prot::Skip, "Jupyter".into())
            }
        }
        Cfg::Prometheus => {
            let f = arg_value(&p.args, &["--web.config.file"]);
            let t = f.as_deref().and_then(|f| read(fs, f)).unwrap_or_default();
            if t.lines().any(|l| l.trim_start().starts_with("basic_auth_users:")) {
                (Prot::Allow(format!("basic authentication configured in {}", f.unwrap_or_default())), ui.product.into())
            } else {
                (Prot::Open(Severity::High, String::new()), ui.product.into())
            }
        }
        Cfg::CodeServerNoAuth => {
            let none = arg_value(&p.args, &["--auth"]).is_some_and(|v| v == "none");
            if none {
                (Prot::Open(Severity::Critical, "started with --auth none".into()), "code-server".into())
            } else {
                (Prot::Skip, "code-server".into())
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Services without a password

#[derive(Debug, PartialEq, Clone, Copy)]
pub enum Auth {
    Yes,
    No,
    /// no password, but the service refuses remote clients (Redis protected mode)
    NoProtected,
    Unknown,
}

struct Service {
    name: &'static str,
    m: Matcher,
}

const SERVICES: &[Service] = &[
    Service { name: "Redis", m: mt(&["redis-server", "valkey-server", "keydb-server"], &[], &[], &[]) },
    Service { name: "MongoDB", m: mt(&["mongod"], &[], &[], &[]) },
    Service { name: "Elasticsearch", m: mt(&[], &["org.elasticsearch.bootstrap"], &[], &[]) },
    Service { name: "OpenSearch", m: mt(&[], &["org.opensearch.bootstrap"], &[], &[]) },
    Service { name: "Memcached", m: mt(&["memcached"], &[], &[], &[]) },
    Service { name: "Solr", m: mt(&[], &["org.apache.solr", "solr.install.dir"], &[], &[]) },
];

/// Redis/Valkey: `requirepass` or ACL user `default` with a password. Returns (auth, config file).
pub fn redis_auth(p: &Proc, fs: Option<&FsRoot>) -> (Auth, Option<String>) {
    if p.args.iter().any(|a| a == "--requirepass" || a.starts_with("--requirepass ")) {
        return (Auth::Yes, None);
    }
    let cands = ["/etc/redis/redis.conf", "/etc/redis.conf", "/etc/valkey/valkey.conf", "/etc/redis/6379.conf", "/usr/local/etc/redis/redis.conf"];
    let mut conf: Option<(String, String)> = None;
    let from_args = p.args.iter().find(|a| a.ends_with(".conf") && !a.starts_with('-')).cloned();
    for c in from_args.iter().map(String::as_str).chain(cands) {
        if let Some(t) = read(fs, c) {
            conf = Some((c.to_string(), t));
            break;
        }
    }
    let Some((path, mut text)) = conf else { return (Auth::Unknown, None) };
    // include files (two levels, at most 8)
    let mut queue: Vec<String> = vec![text.clone()];
    let mut n = 0;
    for _ in 0..2 {
        let mut next = Vec::new();
        for t in &queue {
            for l in t.lines().map(str::trim).filter(|l| l.get(..8).is_some_and(|h| h.eq_ignore_ascii_case("include "))) {
                if n < 8 {
                    if let Some(sub) = read(fs, l[8..].trim().trim_matches('"')) {
                        n += 1;
                        text.push('\n');
                        text.push_str(&sub);
                        next.push(sub);
                    }
                }
            }
        }
        queue = next;
    }
    let (mut pass, mut protected, mut bind, mut acl_default, mut aclfile) = (false, true, false, None::<bool>, None::<String>);
    let acl_ok = |toks: &[&str]| toks.contains(&"off") || (!toks.contains(&"nopass") && toks.iter().any(|t| t.starts_with('>') || t.starts_with('#')));
    for l in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        let toks: Vec<&str> = l.split_whitespace().collect();
        match toks[0].to_ascii_lowercase().as_str() {
            "requirepass" => pass = toks.get(1).is_some_and(|v| !v.trim_matches(['"', '\'']).is_empty()),
            "protected-mode" => protected = !toks.get(1).is_some_and(|v| v.eq_ignore_ascii_case("no")),
            "bind" => bind = toks.len() > 1,
            "user" if toks.get(1) == Some(&"default") => acl_default = Some(acl_ok(&toks[2..])),
            "aclfile" => aclfile = toks.get(1).map(|v| v.trim_matches('"').to_string()),
            _ => {}
        }
    }
    if let Some(af) = aclfile {
        if let Some(t) = read(fs, &af) {
            for l in t.lines().map(str::trim) {
                let toks: Vec<&str> = l.split_whitespace().collect();
                if toks.first() == Some(&"user") && toks.get(1) == Some(&"default") {
                    acl_default = Some(acl_ok(&toks[2..]));
                }
            }
        }
    }
    if pass || acl_default == Some(true) {
        (Auth::Yes, Some(path))
    } else if protected && !bind {
        (Auth::NoProtected, Some(path))
    } else {
        (Auth::No, Some(path))
    }
}

/// Memcached: only SASL (`-S`) counts as a password. Also returns whether UDP is switched on.
pub fn memcached_auth(p: &Proc) -> (Auth, bool) {
    let sasl = p.args.iter().any(|a| a == "-S" || a == "--enable-sasl" || (a.starts_with('-') && !a.starts_with("--") && a[1..].chars().all(|c| c.is_ascii_alphabetic()) && a.contains('S')));
    let udp = arg_value(&p.args, &["-U", "--udp-port"]).and_then(|v| v.parse::<u32>().ok()).is_some_and(|n| n != 0)
        || p.args.iter().any(|a| a.strip_prefix("-U").is_some_and(|v| v.parse::<u32>().is_ok_and(|n| n != 0)));
    (if sasl { Auth::Yes } else { Auth::No }, udp)
}

pub fn mongo_auth(p: &Proc, fs: Option<&FsRoot>) -> (Auth, Option<String>) {
    if p.args.iter().any(|a| a == "--auth" || a == "--keyFile" || a.starts_with("--keyFile=")) || p.env.contains_key("MONGO_INITDB_ROOT_USERNAME") {
        return (Auth::Yes, None);
    }
    let given = arg_value(&p.args, &["--config", "-f"]);
    let path = given.clone().unwrap_or_else(|| "/etc/mongod.conf".into());
    match read(fs, &path) {
        Some(t) => {
            let on = yaml_get(&t, "security.authorization").is_some_and(|v| v.eq_ignore_ascii_case("enabled")) || yaml_get(&t, "security.keyFile").is_some();
            (if on { Auth::Yes } else { Auth::No }, Some(path))
        }
        // started with plain arguments and without auth
        None if given.is_none() => (Auth::No, None),
        None => (Auth::Unknown, None),
    }
}

fn jvm_prop(args: &[String], name: &str) -> Option<String> {
    args.iter().find_map(|a| a.strip_prefix(&format!("-D{name}=")).map(str::to_string))
}

pub fn elasticsearch_auth(p: &Proc, fs: Option<&FsRoot>) -> (Auth, Option<String>) {
    let home = jvm_prop(&p.args, "es.path.home").unwrap_or_else(|| "/usr/share/elasticsearch".into());
    let conf = format!("{}/elasticsearch.yml", jvm_prop(&p.args, "es.path.conf").unwrap_or_else(|| "/etc/elasticsearch".into()));
    let text = read(fs, &conf);
    let setting = text.as_deref().and_then(|t| yaml_get(t, "xpack.security.enabled")).or_else(|| p.env.get("xpack.security.enabled").cloned());
    match setting.as_deref().map(truthy) {
        Some(true) => return (Auth::Yes, Some(conf)),
        Some(false) => return (Auth::No, Some(conf)),
        None => {}
    }
    // version 8 switches security on by default; 7 and older have it off
    static R: OnceLock<Regex> = OnceLock::new();
    let r = R.get_or_init(|| Regex::new(r"^elasticsearch-(\d+)\.").unwrap());
    let major = fs.map(|f| f.read_dir(&format!("{home}/lib"), 500)).unwrap_or_default().iter().find_map(|(n, _)| r.captures(n).and_then(|c| c[1].parse::<u32>().ok()));
    match major {
        Some(m) if m >= 8 => (Auth::Yes, Some(conf)),
        Some(_) => (Auth::No, Some(conf)),
        None => (Auth::Unknown, None),
    }
}

pub fn opensearch_auth(p: &Proc, fs: Option<&FsRoot>) -> (Auth, Option<String>) {
    let home = jvm_prop(&p.args, "opensearch.path.home").unwrap_or_else(|| "/usr/share/opensearch".into());
    let conf = format!("{}/opensearch.yml", jvm_prop(&p.args, "opensearch.path.conf").unwrap_or_else(|| "/etc/opensearch".into()));
    let Some(f) = fs else { return (Auth::Unknown, None) };
    if !f.exists(&home) {
        return (Auth::Unknown, None);
    }
    let disabled = read(fs, &conf).and_then(|t| yaml_get(&t, "plugins.security.disabled")).is_some_and(|v| truthy(&v))
        || p.env.get("DISABLE_SECURITY_PLUGIN").is_some_and(|v| truthy(v))
        || p.env.get("plugins.security.disabled").is_some_and(|v| truthy(v));
    if disabled || !f.exists(&format!("{home}/plugins/opensearch-security")) {
        (Auth::No, Some(conf))
    } else {
        (Auth::Yes, Some(conf))
    }
}

pub fn solr_auth(p: &Proc, fs: Option<&FsRoot>) -> (Auth, Option<String>) {
    if p.args.iter().any(|a| a.starts_with("-DzkHost=") || a == "-DzkRun" || a.starts_with("-DzkRun=")) {
        return (Auth::Unknown, None); // SolrCloud: security.json lives in ZooKeeper
    }
    let home = jvm_prop(&p.args, "solr.solr.home").unwrap_or_else(|| "/var/solr/data".into());
    let Some(f) = fs else { return (Auth::Unknown, None) };
    if !f.exists(&home) {
        return (Auth::Unknown, None);
    }
    let path = format!("{home}/security.json");
    match f.read_string(&path, SMALL) {
        Some(t) if t.contains("\"authentication\"") => (Auth::Yes, Some(path)),
        _ => (Auth::No, None),
    }
}

fn service_auth(name: &str, p: &Proc, fs: Option<&FsRoot>) -> (Auth, Option<String>, String) {
    match name {
        "Redis" => {
            let (a, c) = redis_auth(p, fs);
            (a, c, String::new())
        }
        "MongoDB" => {
            let (a, c) = mongo_auth(p, fs);
            (a, c, String::new())
        }
        "Elasticsearch" => {
            let (a, c) = elasticsearch_auth(p, fs);
            (a, c, String::new())
        }
        "OpenSearch" => {
            let (a, c) = opensearch_auth(p, fs);
            (a, c, String::new())
        }
        "Solr" => {
            let (a, c) = solr_auth(p, fs);
            (a, c, String::new())
        }
        _ => {
            let (a, udp) = memcached_auth(p);
            (a, None, if udp { "\nUDP is switched on (-U): the server can also be abused for amplification attacks. Fix: -U 0".into() } else { String::new() })
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Debug ports

/// (product, declared port) of a debug option on the command line
pub fn debug_option(p: &Proc) -> Option<(&'static str, u16)> {
    let exe = p.exe_base().to_string();
    let first = p.args.first().map(|a| base(a.split_whitespace().next().unwrap_or("")).to_string()).unwrap_or_default();
    let is = |n: &str| exe == n || p.comm == n || first == n;
    let node = is("node") || is("nodejs") || exe.starts_with("node");
    if node {
        for a in &p.args {
            if a == "--inspect" || a == "--inspect-brk" || a == "--inspect-wait" {
                let port = arg_value(&p.args, &["--inspect-port"]).and_then(|v| port_of(&v)).unwrap_or(9229);
                return Some(("Node.js inspector", port));
            }
            for pre in ["--inspect=", "--inspect-brk=", "--inspect-wait="] {
                if let Some(v) = a.strip_prefix(pre) {
                    return Some(("Node.js inspector", port_of(v).unwrap_or(9229)));
                }
            }
        }
    }
    for a in &p.args {
        let v = a.strip_prefix("-agentlib:jdwp=").or_else(|| a.strip_prefix("-Xrunjdwp:"));
        if let Some(v) = v {
            if v.split(',').any(|o| o == "server=n") {
                return None; // attaches out, no listener
            }
            let port = v.split(',').find_map(|o| o.strip_prefix("address=")).and_then(port_of)?;
            return Some(("Java debug (JDWP)", port));
        }
    }
    let cmd = p.cmd();
    if cmd.contains("debugpy") || cmd.contains("ptvsd") {
        if let Some(v) = arg_value(&p.args, &["--listen"]).and_then(|v| port_of(&v)).or_else(|| arg_value(&p.args, &["--port"]).and_then(|v| port_of(&v))) {
            return Some(("Python debugpy", v));
        }
    }
    if is("dlv") && p.args.iter().any(|a| a == "--headless" || a.starts_with("--headless=")) {
        if let Some(v) = arg_value(&p.args, &["--listen"]).and_then(|v| port_of(&v)) {
            return Some(("Delve (Go)", v));
        }
    }
    None
}

/// Flask/Werkzeug debugger on the listening port (`flask run --debug`)
fn flask_debugger(p: &Proc) -> bool {
    let cmd = p.cmd();
    cmd.contains("flask") && p.args.iter().any(|a| a == "run") && p.args.iter().any(|a| a == "--debug" || a == "--debugger")
}

// ---------------------------------------------------------------------------------------------
// Analysis

fn scope_word(s: Scope) -> &'static str {
    match s {
        Scope::Public => "from the internet",
        Scope::Private => "from the private network",
        Scope::Loopback => "locally",
    }
}

pub(crate) fn who(p: &Proc) -> String {
    let mut s = format!("Process: {} (PID {}, user ID {})", if p.comm.is_empty() { p.exe_base() } else { &p.comm }, p.pid, p.uid);
    if !p.unit.is_empty() {
        s.push_str(&format!(", unit {}", p.unit));
    }
    s
}

/// Best listener of a group: widest scope, then lowest port
pub(crate) fn best<'a>(v: &[&'a Bound]) -> Option<&'a Bound> {
    v.iter().copied().max_by(|a, b| a.scope.cmp(&b.scope).then(b.port.cmp(&a.port)))
}

/// Pure analysis of the listeners; `fs_of` gives the file system a process sees (host or container root).
pub fn analyze(bounds: &[Bound], host: &FsRoot, fs_of: &dyn Fn(&Proc) -> Option<FsRoot>) -> (Vec<Hit>, Vec<(&'static str, usize)>) {
    let mut hits = Vec::new();
    let (mut local_panels, mut auth_unknown, mut protected_redis) = (0usize, 0usize, 0usize);

    // --- admin interfaces: one finding per product (widest scope)
    let mut by_ui: BTreeMap<usize, Vec<&Bound>> = BTreeMap::new();
    for b in bounds {
        if let Some(i) = ADMIN_UIS.iter().position(|u| u.m.matches(&b.proc, b.inner_port)) {
            by_ui.entry(i).or_default().push(b);
        }
    }
    let mut local_uis: Vec<(String, &Bound)> = Vec::new();
    for (i, v) in &by_ui {
        let ui = &ADMIN_UIS[*i];
        let Some(b) = best(v) else { continue };
        let fs = fs_of(&b.proc);
        let (prot, product) = protection(ui, &b.proc, fs.as_ref(), host);
        if matches!(prot, Prot::Skip) {
            continue;
        }
        if b.scope != Scope::Public {
            local_panels += 1;
            local_uis.push((product, b));
            continue;
        }
        let ap = format!("({}:{})", b.addr, b.port);
        if ui.panel {
            hits.push(Hit {
                check: "hosting_panel_public",
                severity: Severity::Low,
                title: format!("Hosting panel reachable from the internet: {product} {ap}"),
                path: None,
                detail: format!("{}\nA hosting panel is meant to be reachable, but it is a high-value target.\nCheck: IP allowlist (firewall) and two-factor login for the panel.", who(&b.proc)),
            });
            continue;
        }
        let (sev, note) = match prot {
            Prot::Open(s, n) => (s, n),
            Prot::Allow(n) => (Severity::Low, format!("{n} – access is limited to listed addresses")),
            Prot::Skip => continue,
        };
        hits.push(Hit {
            check: "admin_panel_public",
            severity: sev,
            title: format!("Admin interface reachable from the internet: {product} {ap}"),
            path: None,
            detail: format!(
                "{}{}\nBound to {} – the kernel lists this listener on a public address (a hosting provider firewall is not visible from here).\nFix: bind the interface to 127.0.0.1 and reach it through an SSH tunnel or VPN (e.g. ssh -L {}:127.0.0.1:{} user@server), or limit access to your own IP addresses and enable two-factor login.",
                who(&b.proc),
                if note.is_empty() { String::new() } else { format!("\nFinding: {note}") },
                if b.addr == "::" || b.addr == "0.0.0.0" { "all addresses".to_string() } else { b.addr.clone() },
                b.port,
                b.port
            ),
        });
    }
    // --- admin interface only local but forwarded by a public reverse proxy without protection
    if !local_uis.is_empty() {
        let proxies: Vec<Proxy> = web_conf_files(host).iter().flat_map(|(_, t)| proxies_in(t)).collect();
        for (product, b) in &local_uis {
            if proxies.iter().any(|p| p.port == b.port && p.public && !p.protected) {
                hits.push(Hit {
                    check: "admin_panel_proxied",
                    severity: Severity::Medium,
                    title: format!("Admin interface reachable through a reverse proxy: {product} ({}:{})", b.addr, b.port),
                    path: None,
                    detail: format!("{}\nA public web server forwards requests to this local port without allow/deny, Require or basic-auth rules.\nFix: add an IP allowlist or basic authentication to the proxy location, or remove the proxy rule.", who(&b.proc)),
                });
            }
        }
    }

    // --- services without a password
    let mut by_svc: BTreeMap<usize, Vec<&Bound>> = BTreeMap::new();
    for b in bounds {
        // Elasticsearch/OpenSearch transport ports (93xx) are not the HTTP interface
        if (9300..9400).contains(&b.inner_port) {
            continue;
        }
        if let Some(i) = SERVICES.iter().position(|s| s.m.matches(&b.proc, b.inner_port)) {
            by_svc.entry(i).or_default().push(b);
        }
    }
    for (i, v) in &by_svc {
        let svc = &SERVICES[*i];
        let Some(b) = best(v) else { continue };
        let fs = fs_of(&b.proc);
        let (auth, conf, extra) = service_auth(svc.name, &b.proc, fs.as_ref());
        match auth {
            Auth::Yes => continue,
            Auth::Unknown => {
                auth_unknown += 1;
                continue;
            }
            Auth::NoProtected => {
                protected_redis += 1;
                continue;
            }
            Auth::No => {}
        }
        let sev = match b.scope {
            Scope::Public => Severity::High,
            Scope::Private => Severity::Medium,
            Scope::Loopback if b.proc.uid == 0 => Severity::Low,
            Scope::Loopback => continue,
        };
        let why = match b.scope {
            Scope::Public => "Anyone on the internet can read and change the data.".to_string(),
            Scope::Private => "Every machine in the same network can read and change the data.".to_string(),
            Scope::Loopback => "Runs as root: any local user can gain root through it (e.g. Redis CONFIG SET dir / writing files).".to_string(),
        };
        hits.push(Hit {
            check: "service_no_auth",
            severity: sev,
            title: format!("Service without password reachable: {} ({}:{})", svc.name, b.addr, b.port),
            path: conf.clone(),
            detail: format!(
                "{}\n{}{}\nNo password/authentication is configured{}.\nFix: bind to 127.0.0.1 (Redis: bind 127.0.0.1 + requirepass; MongoDB: security.authorization: enabled; Elasticsearch: xpack.security.enabled: true; Memcached: -l 127.0.0.1 -U 0), restart the service and enter the credentials in the applications. A firewall alone is not enough for Docker-published ports.",
                who(&b.proc),
                why,
                extra,
                conf.map(|c| format!(" in {c}")).unwrap_or_default()
            ),
        });
    }

    // --- debug ports
    let mut dbg: BTreeMap<(&'static str, u16), &Bound> = BTreeMap::new();
    for b in bounds {
        let hit = match debug_option(&b.proc) {
            Some((product, port)) if port == b.inner_port => Some(product),
            _ if b.scope != Scope::Loopback && flask_debugger(&b.proc) => Some("Flask/Werkzeug debugger"),
            _ => None,
        };
        if let Some(product) = hit {
            let e = dbg.entry((product, b.port)).or_insert(b);
            if b.scope > e.scope {
                *e = b;
            }
        }
    }
    for ((product, _), b) in dbg {
        let sev = match (b.scope, product) {
            (Scope::Public, "Flask/Werkzeug debugger") => Severity::Medium,
            (Scope::Public, _) => Severity::High,
            (Scope::Private, _) => Severity::Medium,
            (Scope::Loopback, _) if b.proc.uid == 0 => Severity::Medium,
            (Scope::Loopback, _) => Severity::Low,
        };
        hits.push(Hit {
            check: "debug_port_open",
            severity: sev,
            title: format!("Debug port reachable: {product} ({}:{})", b.addr, b.port),
            path: None,
            detail: format!(
                "{}\nA debug interface allows code execution in the application; it is reachable {}.\nFix: remove the debug option from the start command of the service and restart it (for a one-time session use an SSH tunnel to 127.0.0.1).",
                who(&b.proc),
                scope_word(b.scope)
            ),
        });
    }
    // --- configuration of network services (Samba, rsync, Docker API, Squid, DNS …): `svcconf`
    let (conf_hits, conf_stats) = crate::svcconf::analyze(bounds, fs_of);
    hits.extend(conf_hits);
    hits.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.title.cmp(&b.title)));
    let mut stats = vec![("admin_panels_local", local_panels), ("service_auth_unknown", auth_unknown), ("service_protected_mode", protected_redis)];
    stats.extend(conf_stats);
    (hits, stats)
}

// ---------------------------------------------------------------------------------------------
// Collecting data from the running system

fn cgroup_unit(pid: i32) -> String {
    let t = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).unwrap_or_default();
    t.lines().filter_map(|l| l.rsplit('/').next()).rfind(|s| s.ends_with(".service")).unwrap_or("").to_string()
}

fn load_proc(pid: i32, own_ns: &Option<std::path::PathBuf>) -> Option<Proc> {
    use std::io::Read;
    use std::os::unix::fs::MetadataExt;
    let mut buf = Vec::new();
    std::fs::File::open(format!("/proc/{pid}/cmdline")).ok()?.take(8192).read_to_end(&mut buf).ok()?;
    let args = buf.split(|b| *b == 0).filter(|a| !a.is_empty()).map(|a| String::from_utf8_lossy(a).chars().take(1024).collect()).collect();
    let ns = std::fs::read_link(format!("/proc/{pid}/ns/mnt")).ok();
    Some(Proc {
        pid,
        comm: std::fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default().trim().to_string(),
        exe: tyrosd_core::procinfo::exe(pid).unwrap_or_default(),
        args,
        uid: std::fs::metadata(format!("/proc/{pid}")).map(|m| m.uid()).unwrap_or(0),
        unit: cgroup_unit(pid),
        foreign: matches!((&ns, own_ns), (Some(a), Some(b)) if a != b),
        env: HashMap::new(),
    })
}

struct Container {
    pid: i32,
    ips: Vec<String>,
    env: HashMap<String, String>,
}

/// Environment keys that may be evaluated locally (never values of other variables, never passwords)
const ENV_ALLOW: &[&str] = &["xpack.security.enabled", "DISABLE_SECURITY_PLUGIN", "plugins.security.disabled", "MONGO_INITDB_ROOT_USERNAME", "KC_HTTP_ENABLED", "KC_HOSTNAME_STRICT", "KC_PROXY", "KC_PROXY_HEADERS"];

fn docker_containers() -> Vec<Container> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir("/var/lib/docker/containers") else { return out };
    for e in rd.flatten().take(500) {
        let Some(v) = std::fs::read(e.path().join("config.v2.json")).ok().filter(|b| b.len() < 4 << 20).and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok()) else { continue };
        if v["State"]["Running"].as_bool() != Some(true) {
            continue;
        }
        let pid = v["State"]["Pid"].as_i64().unwrap_or(0) as i32;
        let ips = v["NetworkSettings"]["Networks"].as_object().map(|m| m.values().filter_map(|n| n["IPAddress"].as_str().map(str::to_string)).collect()).unwrap_or_default();
        let mut env = HashMap::new();
        for kv in v["Config"]["Env"].as_array().into_iter().flatten().filter_map(|x| x.as_str()) {
            if let Some((k, val)) = kv.split_once('=') {
                if ENV_ALLOW.contains(&k) {
                    // KC_PROXY / KC_PROXY_HEADERS: any value other than empty or "none" means "a proxy is set" (Keycloak, plan B10)
                    let reduced = if k == "MONGO_INITDB_ROOT_USERNAME" { "set" } else if k.starts_with("KC_PROXY") { if val.is_empty() || val == "none" { "false" } else { "true" } } else if truthy(val) { "true" } else { "false" };
                    env.insert(k.to_string(), reduced.to_string());
                }
            }
        }
        if pid > 0 {
            out.push(Container { pid, ips, env });
        }
    }
    out
}

/// Listeners with their processes; `docker-proxy` is resolved to the main process of the container
pub fn collect(ls: &[Listener], owners: &HashMap<u64, (i32, String)>) -> Vec<Bound> {
    let own_ns = std::fs::read_link("/proc/self/ns/mnt").ok();
    let mut cache: HashMap<i32, Option<Proc>> = HashMap::new();
    let mut containers: Option<Vec<Container>> = None;
    let mut out: Vec<Bound> = Vec::new();
    for l in ls.iter().filter(|l| l.proto.starts_with("tcp")) {
        let Some((pid, _)) = owners.get(&l.inode) else { continue };
        let Some(proc) = cache.entry(*pid).or_insert_with(|| load_proc(*pid, &own_ns)).clone() else { continue };
        let scope = scope_of(&l.addr, l.public);
        let mut b = Bound { proc, addr: l.addr.clone(), port: l.port, inner_port: l.port, scope };
        if b.proc.comm == "docker-proxy" {
            let ip = arg_value(&b.proc.args, &["-container-ip"]);
            let cport = arg_value(&b.proc.args, &["-container-port"]).and_then(|v| v.parse::<u16>().ok());
            let cs = containers.get_or_insert_with(docker_containers);
            let (Some(ip), Some(cport)) = (ip, cport) else { continue };
            let Some(c) = cs.iter().find(|c| c.ips.contains(&ip)) else { continue };
            let Some(mut p) = load_proc(c.pid, &own_ns) else { continue };
            p.foreign = true;
            p.env = c.env.clone();
            b.proc = p;
            b.inner_port = cport;
        }
        if !out.iter().any(|o| o.proc.pid == b.proc.pid && o.port == b.port && o.addr == b.addr) {
            out.push(b);
        }
    }
    out
}

fn proc_fs(p: &Proc) -> Option<FsRoot> {
    if p.foreign {
        FsRoot::contained(&format!("/proc/{}/root", p.pid)).ok()
    } else {
        Some(FsRoot::host(""))
    }
}

// ---------------------------------------------------------------------------------------------
// Database admin tools on a website (phpMyAdmin, Adminer) – files and web server aliases only

fn admin_tool_hits(fs: &FsRoot, webroots: &[String]) -> Vec<Hit> {
    let mut hits = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut add = |hits: &mut Vec<Hit>, sev: Severity, product: &str, path: String, detail: String| {
        if seen.insert(path.clone()) {
            hits.push(Hit { check: "admin_tool_web", severity: sev, title: format!("Database admin tool reachable through the website: {product}"), path: Some(path), detail });
        }
    };
    const SKIP: &[&str] = &["node_modules", "vendor", ".git", "uploads", "cache", "var", "storage", "wp-content", "wp-includes", "media", "logs"];
    for w in webroots {
        let mut budget = 5000usize;
        let mut stack = vec![(w.trim_end_matches('/').to_string(), 0usize)];
        while let Some((dir, depth)) = stack.pop() {
            for (name, k) in fs.read_dir(&dir, 1000) {
                if budget == 0 {
                    break;
                }
                budget -= 1;
                let p = format!("{dir}/{name}");
                let lname = name.to_ascii_lowercase();
                if k == Kind::Dir {
                    if depth < 3 && !SKIP.contains(&lname.as_str()) {
                        // phpMyAdmin: its own library tree
                        if fs.exists(&format!("{p}/libraries/classes/Config.php")) || (fs.exists(&format!("{p}/libraries/Config.class.php")) && fs.exists(&format!("{p}/index.php"))) {
                            add(&mut hits, Severity::Medium, "phpMyAdmin", p.clone(), format!("phpMyAdmin is installed inside the web folder {p}.\nIt is a login form for the database server and a favourite target of password guessing.\nFix: remove it from the web folder, or restrict it (IP allowlist/basic auth in the web server) or use an SSH tunnel."));
                            continue;
                        }
                        stack.push((p, depth + 1));
                    }
                } else if lname.starts_with("adminer") && lname.ends_with(".php") {
                    add(&mut hits, Severity::Medium, "Adminer", p.clone(), format!("Adminer (single-file database tool) lies inside the web folder: {p}.\nIt is a login form for the database server and is often found by scanners.\nFix: delete the file, or restrict it (IP allowlist/basic auth) – use an SSH tunnel for database access."));
                }
            }
        }
    }
    // Alias/location in the active web server configuration
    static AL: OnceLock<Regex> = OnceLock::new();
    static LO: OnceLock<Regex> = OnceLock::new();
    static PROT: OnceLock<Regex> = OnceLock::new();
    let al = AL.get_or_init(|| Regex::new(r"(?mi)^\s*Alias\s+(/(?:phpmyadmin|pma|adminer)\S*)\s+").unwrap());
    let lo = LO.get_or_init(|| Regex::new(r"(?mi)^\s*location\s+(?:[~^=*]+\s+)?\^?(/(?:phpmyadmin|pma|adminer)\S*)").unwrap());
    let prot = PROT.get_or_init(|| Regex::new(r"(?im)^\s*(Require\s+(ip|local|valid-user|user|group)\b|AuthType\b|Allow\s+from\s+[^a\s])").unwrap());
    for (path, text) in web_conf_files(fs) {
        let t = strip_hash_comments(&text);
        for c in al.captures_iter(&t) {
            let protected = prot.is_match(&t);
            let alias = c[1].to_string();
            add(&mut hits, if protected { Severity::Low } else { Severity::Medium }, "phpMyAdmin", path.clone(), format!("The web server configuration {path} publishes {alias} (Alias).{}\nFix: disable it (a2disconf phpmyadmin) or restrict it with 'Require ip …' / basic auth, or use an SSH tunnel.", if protected { "\nAn access rule (Require/AuthType) exists in the file." } else { "" }));
        }
        for c in lo.captures_iter(&t) {
            let pos = c.get(0).map_or(0, |m| m.end());
            let open = t[pos..].find('{').map_or(pos, |i| pos + i + 1);
            let protected = enclosing_own_texts(&t, open).iter().any(|o| nginx_protected(o));
            let loc = c[1].to_string();
            add(&mut hits, if protected { Severity::Low } else { Severity::Medium }, "phpMyAdmin", path.clone(), format!("The web server configuration {path} publishes {loc} (location).{}\nFix: remove the location or restrict it with allow/deny or auth_basic, or use an SSH tunnel.", if protected { "\nAn allow/auth_basic rule exists for it." } else { "" }));
        }
    }
    hits
}

/// Entry point (called from `system::check` on the real system, after the listeners were read)
pub fn check(ctx: &mut Ctx, ls: &[Listener], owners: &HashMap<u64, (i32, String)>) {
    let host = FsRoot::host("");
    let bounds = collect(ls, owners);
    let (mut hits, stats) = analyze(&bounds, &host, &proc_fs);
    hits.extend(crate::svcconf::docker_hygiene_hit(&host));
    hits.extend(crate::svcconf::nfs_hits(ls, owners, &host));
    for h in hits {
        // hardening (weak protocols) is never an alert: its own category
        let cat = if h.check == "service_weak_protocol" { Category::Hardening } else { Category::Exposure };
        ctx.add(h.severity, cat, h.check, h.title, h.path, Some(h.detail));
    }
    for (k, v) in stats {
        ctx.stat(k, v);
    }
}

/// Database admin tools on the website (also usable for an offline scan below `sysroot`)
pub fn check_tools(ctx: &mut Ctx) {
    let fs = FsRoot::host(&ctx.cfg.sysroot);
    let pre = ctx.cfg.sysroot.trim_end_matches('/').to_string();
    // webroots carry the sysroot prefix already
    let roots: Vec<String> = ctx.cfg.webroots.iter().map(|w| w.strip_prefix(&pre).unwrap_or(w).to_string()).collect();
    for h in admin_tool_hits(&fs, &roots) {
        let path = h.path.map(|p| format!("{pre}{p}"));
        ctx.add(h.severity, Category::Exposure, h.check, h.title, path, Some(h.detail));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(comm: &str, exe: &str, args: &[&str]) -> Proc {
        Proc { pid: 100, comm: comm.into(), exe: exe.into(), args: args.iter().map(|s| s.to_string()).collect(), uid: 999, ..Default::default() }
    }
    fn b(proc: Proc, addr: &str, port: u16, scope: Scope) -> Bound {
        Bound { proc, addr: addr.into(), port, inner_port: port, scope }
    }
    fn tree(files: &[(&str, &str)]) -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        for (f, body) in files {
            let path = d.path().join(f.trim_start_matches('/'));
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, body).unwrap();
        }
        d
    }
    fn run(d: &tempfile::TempDir, bounds: &[Bound]) -> Vec<Hit> {
        let root = d.path().to_string_lossy().into_owned();
        analyze(bounds, &FsRoot::host(&root), &|_| Some(FsRoot::host(&root))).0
    }
    fn port_re() -> Regex {
        Regex::new(r":(\d{1,5})\)").unwrap()
    }

    #[test]
    fn grafana_public_and_local() {
        let d = tree(&[]);
        let graf = p("grafana", "/usr/share/grafana/bin/grafana", &["/usr/share/grafana/bin/grafana", "server", "--config=/etc/grafana/grafana.ini"]);
        let h = run(&d, &[b(graf.clone(), "0.0.0.0", 3000, Scope::Public)]);
        assert_eq!(h.len(), 1);
        assert_eq!((h[0].check, h[0].severity), ("admin_panel_public", Severity::High));
        assert_eq!(h[0].title, "Admin interface reachable from the internet: Grafana (0.0.0.0:3000)");
        assert_eq!(&port_re().captures(&h[0].title).unwrap()[1], "3000");
        assert!(run(&d, &[b(graf.clone(), "127.0.0.1", 3000, Scope::Loopback)]).is_empty());
        // anonymous admin access
        let d2 = tree(&[("/etc/grafana/grafana.ini", "[auth.anonymous]\nenabled = true\norg_role = Admin\n")]);
        let h = run(&d2, &[b(graf, "::", 3000, Scope::Public)]);
        assert_eq!(h[0].severity, Severity::Critical);
        assert_eq!(&port_re().captures(&h[0].title).unwrap()[1], "3000");
    }

    #[test]
    fn alertmanager_and_prometheus_label_follow_the_product() {
        let am = p("alertmanager", "/usr/bin/alertmanager", &["/usr/bin/alertmanager", "--web.config.file=/etc/alertmanager/web.yml"]);
        let open = tree(&[("/etc/alertmanager/web.yml", "tls_server_config: {}\n")]);
        let h = run(&open, &[b(am.clone(), "0.0.0.0", 9093, Scope::Public)]);
        assert_eq!(h.len(), 1);
        assert_eq!((h[0].check, h[0].severity), ("admin_panel_public", Severity::High));
        assert_eq!(h[0].title, "Admin interface reachable from the internet: Alertmanager (0.0.0.0:9093)");
        let prot = tree(&[("/etc/alertmanager/web.yml", "basic_auth_users:\n  admin: $2y$x\n")]);
        let h = run(&prot, &[b(am.clone(), "0.0.0.0", 9093, Scope::Public)]);
        assert!(h.iter().all(|x| x.severity < Severity::High), "{h:?}");
        assert!(run(&open, &[b(am, "127.0.0.1", 9093, Scope::Loopback)]).is_empty());
        let pm = p("prometheus", "/usr/bin/prometheus", &["/usr/bin/prometheus"]);
        let h = run(&open, &[b(pm, "0.0.0.0", 9090, Scope::Public)]);
        assert!(h[0].title.contains("Prometheus (0.0.0.0:9090)"), "{}", h[0].title);
    }

    #[test]
    fn webmin_allow_list_lowers_severity() {
        let w = p("miniserv.pl", "/usr/bin/perl", &["/usr/bin/perl", "/usr/share/webmin/miniserv.pl", "/etc/webmin/miniserv.conf"]);
        let open = tree(&[("/etc/webmin/miniserv.conf", "port=10000\nbind=\nssl=1\n")]);
        let h = run(&open, &[b(w.clone(), "0.0.0.0", 10000, Scope::Public)]);
        assert_eq!((h[0].check, h[0].severity), ("admin_panel_public", Severity::High));
        assert!(h[0].title.contains("Webmin"));
        let allow = tree(&[("/etc/webmin/miniserv.conf", "port=10000\nallow=127.0.0.1 10.0.0.0/8\n")]);
        let h = run(&allow, &[b(w, "0.0.0.0", 10000, Scope::Public)]);
        assert_eq!(h[0].severity, Severity::Low);
    }

    #[test]
    fn cockpit_via_pid1_socket() {
        let sys = Proc { pid: 1, ..p("systemd", "/usr/lib/systemd/systemd", &["/sbin/init"]) };
        let off = tree(&[]);
        assert!(run(&off, &[b(sys.clone(), "::", 9090, Scope::Public)]).is_empty(), "no cockpit.socket → not Cockpit");
        let on = tree(&[("/etc/systemd/system/sockets.target.wants/cockpit.socket", "[Socket]")]);
        let h = run(&on, &[b(sys, "::", 9090, Scope::Public)]);
        assert!(h[0].title.starts_with("Admin interface reachable from the internet: Cockpit (::"), "{}", h[0].title);
        assert_eq!(&port_re().captures(&h[0].title).unwrap()[1], "9090");
    }

    #[test]
    fn hosting_panel_is_a_note_only() {
        let d = tree(&[]);
        let h = run(&d, &[b(p("sw-cp-serverd", "/usr/sbin/sw-cp-serverd", &["sw-cp-serverd"]), "0.0.0.0", 8443, Scope::Public)]);
        assert_eq!((h[0].check, h[0].severity), ("hosting_panel_public", Severity::Low));
        assert!(h[0].title.contains("Plesk") && h[0].title.ends_with("(0.0.0.0:8443)"));
    }

    #[test]
    fn jupyter_and_traefik_and_codeserver_need_the_unsafe_switch() {
        let d = tree(&[]);
        let safe = p("jupyter-lab", "/usr/bin/python3", &["/usr/bin/python3", "/usr/bin/jupyter-lab", "--ip=0.0.0.0"]);
        assert!(run(&d, &[b(safe, "0.0.0.0", 8888, Scope::Public)]).is_empty());
        let open = p("jupyter-lab", "/usr/bin/python3", &["/usr/bin/python3", "/usr/bin/jupyter-lab", "--ServerApp.token="]);
        assert_eq!(run(&d, &[b(open, "0.0.0.0", 8888, Scope::Public)])[0].severity, Severity::Critical);
        let tr = p("traefik", "/usr/bin/traefik", &["traefik", "--api.insecure=true"]);
        assert_eq!(run(&d, &[b(tr, "::", 8080, Scope::Public)])[0].check, "admin_panel_public");
        let tr2 = p("traefik", "/usr/bin/traefik", &["traefik"]);
        assert!(run(&d, &[b(tr2, "::", 8080, Scope::Public)]).is_empty());
        let cs = p("code-server", "/usr/bin/node", &["node", "/usr/lib/code-server/out/node/entry", "--auth", "none"]);
        assert_eq!(run(&d, &[b(cs, "0.0.0.0", 8080, Scope::Public)])[0].severity, Severity::Critical);
    }

    #[test]
    fn proxied_admin_panel_needs_a_public_unprotected_proxy() {
        let graf = p("grafana", "/usr/sbin/grafana-server", &["/usr/sbin/grafana-server"]);
        let local = b(graf, "127.0.0.1", 3000, Scope::Loopback);
        let open = tree(&[("/etc/nginx/sites-enabled/app", "server {\n listen 80;\n server_name x.example;\n location /grafana/ {\n  proxy_pass http://127.0.0.1:3000/;\n }\n location /status { allow 127.0.0.1; deny all; }\n}\n")]);
        let h = run(&open, std::slice::from_ref(&local));
        assert_eq!((h[0].check, h[0].severity), ("admin_panel_proxied", Severity::Medium), "sibling location's allow must not count");
        let guarded = tree(&[("/etc/nginx/sites-enabled/app", "server {\n listen 80;\n location /grafana/ {\n  allow 203.0.113.7;\n  deny all;\n  proxy_pass http://127.0.0.1:3000/;\n }\n}\n")]);
        assert!(run(&guarded, std::slice::from_ref(&local)).is_empty());
        let basic = tree(&[("/etc/nginx/conf.d/a.conf", "server {\n listen 443 ssl;\n auth_basic \"x\";\n location / { proxy_pass http://localhost:3000; }\n}\n")]);
        assert!(run(&basic, std::slice::from_ref(&local)).is_empty());
        let loop_only = tree(&[("/etc/nginx/conf.d/a.conf", "server {\n listen 127.0.0.1:8080;\n location / { proxy_pass http://localhost:3000; }\n}\n")]);
        assert!(run(&loop_only, std::slice::from_ref(&local)).is_empty());
        let apache = tree(&[("/etc/apache2/sites-enabled/a.conf", "<VirtualHost *:443>\n ProxyPass /g http://127.0.0.1:3000/\n</VirtualHost>\n")]);
        assert_eq!(run(&apache, std::slice::from_ref(&local))[0].check, "admin_panel_proxied");
        let apache_ok = tree(&[("/etc/apache2/sites-enabled/a.conf", "<VirtualHost *:443>\n ProxyPass /g http://127.0.0.1:3000/\n <Location /g>\n Require ip 203.0.113.0/24\n </Location>\n</VirtualHost>\n")]);
        assert!(run(&apache_ok, &[local]).is_empty());
    }

    #[test]
    fn redis_password_detection_and_masking() {
        let redis = |args: &[&str]| p("redis-server", "/usr/bin/redis-server", args);
        let d = tree(&[("/etc/redis/redis.conf", "# requirepass old\nbind 0.0.0.0\nprotected-mode no\n")]);
        let h = run(&d, &[b(redis(&["/usr/bin/redis-server", "/etc/redis/redis.conf"]), "0.0.0.0", 6379, Scope::Public)]);
        assert_eq!((h[0].check, h[0].severity), ("service_no_auth", Severity::High));
        assert_eq!(h[0].title, "Service without password reachable: Redis (0.0.0.0:6379)");
        assert_eq!(h[0].path.as_deref(), Some("/etc/redis/redis.conf"));
        // private network → medium
        assert_eq!(run(&d, &[b(redis(&["redis-server"]), "10.0.0.5", 6379, Scope::Private)])[0].severity, Severity::Medium);
        // loopback: only as root
        assert!(run(&d, &[b(redis(&["redis-server"]), "127.0.0.1", 6379, Scope::Loopback)]).is_empty());
        let mut root = redis(&["redis-server"]);
        root.uid = 0;
        assert_eq!(run(&d, &[b(root, "127.0.0.1", 6379, Scope::Loopback)])[0].severity, Severity::Low);
        // requirepass in the config (value never in the finding)
        let pw = tree(&[("/etc/redis/redis.conf", "bind 0.0.0.0\nrequirepass \"s3cr3t-canary\"\n")]);
        assert!(run(&pw, &[b(redis(&["redis-server"]), "0.0.0.0", 6379, Scope::Public)]).is_empty());
        // empty requirepass later wins
        let empty = tree(&[("/etc/redis/redis.conf", "bind 0.0.0.0\nrequirepass abc\nrequirepass \"\"\n")]);
        assert_eq!(run(&empty, &[b(redis(&["redis-server"]), "0.0.0.0", 6379, Scope::Public)]).len(), 1);
        // include file
        let inc = tree(&[("/etc/redis/redis.conf", "bind 0.0.0.0\ninclude /etc/redis/auth.conf\n"), ("/etc/redis/auth.conf", "requirepass x\n")]);
        assert!(run(&inc, &[b(redis(&["redis-server"]), "0.0.0.0", 6379, Scope::Public)]).is_empty());
        // ACL file with a default user without password
        let acl = tree(&[("/etc/redis/redis.conf", "bind 0.0.0.0\naclfile /etc/redis/users.acl\n"), ("/etc/redis/users.acl", "user default on nopass ~* +@all\n")]);
        assert_eq!(run(&acl, &[b(redis(&["redis-server"]), "0.0.0.0", 6379, Scope::Public)]).len(), 1);
        let acl_pw = tree(&[("/etc/redis/redis.conf", "bind 0.0.0.0\naclfile /etc/redis/users.acl\n"), ("/etc/redis/users.acl", "user default on >hunter2 ~* +@all\n")]);
        assert!(run(&acl_pw, &[b(redis(&["redis-server"]), "0.0.0.0", 6379, Scope::Public)]).is_empty());
        // protected mode (default) without bind: remote clients are refused → no finding
        let prot = tree(&[("/etc/redis/redis.conf", "port 6379\n")]);
        assert!(run(&prot, &[b(redis(&["redis-server"]), "0.0.0.0", 6379, Scope::Public)]).is_empty());
        // no configuration found → unknown → no finding
        let none = tree(&[]);
        assert!(run(&none, &[b(redis(&["redis-server"]), "0.0.0.0", 6379, Scope::Public)]).is_empty());
        // password on the command line: no finding and the value appears nowhere
        let cli = redis(&["redis-server", "--requirepass", "geheim-lab-123"]);
        assert!(run(&d, &[b(cli, "0.0.0.0", 6379, Scope::Public)]).is_empty());
        // the secret on the command line of an unrelated finding never appears either
        let leak = p("debugpy", "/usr/bin/python3", &["python3", "-m", "debugpy", "--listen", "0.0.0.0:5678", "--token", "geheim-lab-123"]);
        let h = run(&d, &[b(leak, "0.0.0.0", 5678, Scope::Public)]);
        assert_eq!(h.len(), 1);
        let all = format!("{} {} {:?} {}", h[0].title, h[0].detail, h[0].path, h[0].check);
        assert!(!all.contains("geheim-lab-123"), "{all}");
    }

    #[test]
    fn memcached_udp_and_sasl() {
        let d = tree(&[]);
        let m = |args: &[&str]| p("memcached", "/usr/bin/memcached", args);
        let h = run(&d, &[b(m(&["memcached", "-l", "0.0.0.0", "-U", "11211"]), "0.0.0.0", 11211, Scope::Public)]);
        assert_eq!(h[0].severity, Severity::High);
        assert!(h[0].detail.contains("UDP"));
        let h = run(&d, &[b(m(&["memcached", "-l", "0.0.0.0", "-U", "0"]), "0.0.0.0", 11211, Scope::Public)]);
        assert!(!h[0].detail.contains("UDP"));
        assert!(run(&d, &[b(m(&["memcached", "-S", "-l", "0.0.0.0"]), "0.0.0.0", 11211, Scope::Public)]).is_empty());
        assert!(run(&d, &[b(m(&["memcached", "-l", "127.0.0.1"]), "127.0.0.1", 11211, Scope::Loopback)]).is_empty());
    }

    #[test]
    fn mongodb_auth() {
        let m = |args: &[&str]| p("mongod", "/usr/bin/mongod", args);
        let off = tree(&[("/etc/mongod.conf", "net:\n  port: 27017\n  bindIp: 0.0.0.0\nsecurity:\n  javascriptEnabled: false\n")]);
        let args = ["/usr/bin/mongod", "--config", "/etc/mongod.conf"];
        assert_eq!(run(&off, &[b(m(&args), "0.0.0.0", 27017, Scope::Public)])[0].check, "service_no_auth");
        let on = tree(&[("/etc/mongod.conf", "net:\n  bindIp: 0.0.0.0\nsecurity:\n  authorization: enabled # on\n")]);
        assert!(run(&on, &[b(m(&args), "0.0.0.0", 27017, Scope::Public)]).is_empty());
        assert!(run(&off, &[b(m(&["mongod", "--bind_ip_all", "--auth"]), "0.0.0.0", 27017, Scope::Public)]).is_empty());
        // plain arguments, no config → no authentication
        let none = tree(&[]);
        assert_eq!(run(&none, &[b(m(&["mongod", "--bind_ip_all"]), "0.0.0.0", 27017, Scope::Public)]).len(), 1);
        // config named but unreadable → unknown
        assert!(run(&none, &[b(m(&args), "0.0.0.0", 27017, Scope::Public)]).is_empty());
        // Docker: official image with a root user set
        let mut c = m(&["mongod", "--bind_ip_all"]);
        c.env.insert("MONGO_INITDB_ROOT_USERNAME".into(), "set".into());
        assert!(run(&none, &[b(c, "0.0.0.0", 27017, Scope::Public)]).is_empty());
    }

    #[test]
    fn elasticsearch_version_boundary() {
        let es = p("java", "/usr/share/elasticsearch/jdk/bin/java", &["java", "-Des.path.home=/usr/share/elasticsearch", "-Des.path.conf=/etc/elasticsearch", "org.elasticsearch.bootstrap.Elasticsearch"]);
        let v7 = tree(&[("/usr/share/elasticsearch/lib/elasticsearch-7.17.9.jar", ""), ("/etc/elasticsearch/elasticsearch.yml", "network.host: 0.0.0.0\n")]);
        assert_eq!(run(&v7, &[b(es.clone(), "0.0.0.0", 9200, Scope::Public)])[0].check, "service_no_auth");
        let v7on = tree(&[("/usr/share/elasticsearch/lib/elasticsearch-7.17.9.jar", ""), ("/etc/elasticsearch/elasticsearch.yml", "xpack:\n  security:\n    enabled: true\n")]);
        assert!(run(&v7on, &[b(es.clone(), "0.0.0.0", 9200, Scope::Public)]).is_empty());
        let v8 = tree(&[("/usr/share/elasticsearch/lib/elasticsearch-8.11.1.jar", ""), ("/etc/elasticsearch/elasticsearch.yml", "network.host: 0.0.0.0\n")]);
        assert!(run(&v8, &[b(es.clone(), "0.0.0.0", 9200, Scope::Public)]).is_empty());
        let v8off = tree(&[("/usr/share/elasticsearch/lib/elasticsearch-8.11.1.jar", ""), ("/etc/elasticsearch/elasticsearch.yml", "xpack.security.enabled: false\n")]);
        assert_eq!(run(&v8off, &[b(es.clone(), "0.0.0.0", 9200, Scope::Public)]).len(), 1);
        // transport port is not the HTTP interface; unknown version → no finding
        assert!(run(&v8off, &[b(es.clone(), "0.0.0.0", 9300, Scope::Public)]).is_empty());
        assert!(run(&tree(&[]), &[b(es, "0.0.0.0", 9200, Scope::Public)]).is_empty());
    }

    #[test]
    fn opensearch_and_solr() {
        let os = p("java", "/usr/bin/java", &["java", "-Dopensearch.path.home=/usr/share/opensearch", "org.opensearch.bootstrap.OpenSearch"]);
        let off = tree(&[("/usr/share/opensearch/plugins/opensearch-security/x", ""), ("/etc/opensearch/opensearch.yml", "plugins.security.disabled: true\n")]);
        assert_eq!(run(&off, &[b(os.clone(), "0.0.0.0", 9200, Scope::Public)]).len(), 1);
        let on = tree(&[("/usr/share/opensearch/plugins/opensearch-security/x", ""), ("/etc/opensearch/opensearch.yml", "network.host: 0.0.0.0\n")]);
        assert!(run(&on, &[b(os.clone(), "0.0.0.0", 9200, Scope::Public)]).is_empty());
        let mut dock = os.clone();
        dock.env.insert("DISABLE_SECURITY_PLUGIN".into(), "true".into());
        assert_eq!(run(&on, &[b(dock, "0.0.0.0", 9200, Scope::Public)]).len(), 1);
        let solr = p("java", "/usr/bin/java", &["java", "-Dsolr.solr.home=/var/solr/data", "-Djetty.host=0.0.0.0", "-Dsolr.install.dir=/opt/solr", "-jar", "start.jar"]);
        let nosec = tree(&[("/var/solr/data/solr.xml", "")]);
        assert_eq!(run(&nosec, &[b(solr.clone(), "0.0.0.0", 8983, Scope::Public)]).len(), 1);
        let sec = tree(&[("/var/solr/data/security.json", "{\"authentication\":{\"class\":\"solr.BasicAuthPlugin\"}}")]);
        assert!(run(&sec, &[b(solr.clone(), "0.0.0.0", 8983, Scope::Public)]).is_empty());
        let mut zk = solr;
        zk.args.push("-DzkHost=localhost:2181".into());
        assert!(run(&nosec, &[b(zk, "0.0.0.0", 8983, Scope::Public)]).is_empty());
    }

    #[test]
    fn debug_ports() {
        let d = tree(&[]);
        let node = p("node", "/usr/bin/node", &["node", "--inspect=0.0.0.0:9229", "app.js"]);
        let h = run(&d, &[b(node.clone(), "0.0.0.0", 9229, Scope::Public), b(node.clone(), "0.0.0.0", 3000, Scope::Public)]);
        assert_eq!(h.len(), 1, "only the debug listener: {h:?}");
        assert_eq!((h[0].check, h[0].severity), ("debug_port_open", Severity::High));
        assert_eq!(h[0].title, "Debug port reachable: Node.js inspector (0.0.0.0:9229)");
        assert_eq!(run(&d, &[b(node.clone(), "127.0.0.1", 9229, Scope::Loopback)])[0].severity, Severity::Low);
        let mut rootnode = node;
        rootnode.uid = 0;
        assert_eq!(run(&d, &[b(rootnode, "127.0.0.1", 9229, Scope::Loopback)])[0].severity, Severity::Medium);
        assert_eq!(debug_option(&p("node", "/usr/bin/node", &["node", "--inspect", "x.js"])), Some(("Node.js inspector", 9229)));
        assert_eq!(debug_option(&p("node", "/usr/bin/node", &["node", "--inspect-brk=9230", "x.js"])), Some(("Node.js inspector", 9230)));
        assert_eq!(debug_option(&p("node", "/usr/bin/node", &["node", "x.js"])), None);
        let java = p("java", "/usr/bin/java", &["java", "-agentlib:jdwp=transport=dt_socket,server=y,suspend=n,address=*:5005", "-jar", "a.jar"]);
        assert_eq!(debug_option(&java), Some(("Java debug (JDWP)", 5005)));
        let h = run(&d, &[b(java.clone(), "::", 5005, Scope::Public)]);
        assert_eq!(h[0].title, "Debug port reachable: Java debug (JDWP) (:::5005)");
        assert_eq!(&port_re().captures(&h[0].title).unwrap()[1], "5005");
        assert_eq!(run(&d, &[b(java, "127.0.0.1", 5005, Scope::Loopback)])[0].severity, Severity::Low);
        assert_eq!(debug_option(&p("java", "/usr/bin/java", &["java", "-Xrunjdwp:transport=dt_socket,server=n,address=host:5005"])), None);
        assert_eq!(debug_option(&p("python3", "/usr/bin/python3", &["python3", "-m", "debugpy", "--listen", "0.0.0.0:5678", "x.py"])), Some(("Python debugpy", 5678)));
        assert_eq!(debug_option(&p("dlv", "/usr/bin/dlv", &["dlv", "--headless", "--listen=:2345", "exec", "./a"])), Some(("Delve (Go)", 2345)));
        let flask = p("python3", "/usr/bin/python3", &["python3", "-m", "flask", "run", "--debug", "--host", "0.0.0.0"]);
        assert_eq!(run(&d, &[b(flask, "0.0.0.0", 5000, Scope::Public)])[0].severity, Severity::Medium);
    }

    #[test]
    fn docker_proxy_container_is_resolved_by_collect_semantics() {
        // the analysis uses the inner port for the debug match and the host port for the title
        let d = tree(&[]);
        let node = p("node", "/usr/bin/node", &["node", "--inspect=0.0.0.0:9229"]);
        let mut bd = b(node, "0.0.0.0", 19229, Scope::Public);
        bd.inner_port = 9229;
        let h = run(&d, &[bd]);
        assert_eq!(h[0].title, "Debug port reachable: Node.js inspector (0.0.0.0:19229)");
    }

    #[test]
    fn parsers() {
        assert_eq!(yaml_get("a:\n  b:\n    c: x # k\n  d: y\n", "a.b.c").as_deref(), Some("x"));
        assert_eq!(yaml_get("a.b: 1\n", "a.b").as_deref(), Some("1"));
        assert_eq!(yaml_get("a:\n  b: 1\nc:\n  b: 2\n", "a.b").as_deref(), Some("1"));
        assert_eq!(ini_get("[x]\na=1\n[y]\na=2\n", "y", "a").as_deref(), Some("2"));
        assert_eq!(kv_get("# allow=1\nallow=a b\n", "allow").as_deref(), Some("a b"));
    }

    #[test]
    fn admin_tools_on_websites() {
        let d = tree(&[
            ("/var/www/a/phpmyadmin/libraries/classes/Config.php", ""),
            ("/var/www/a/phpmyadmin/index.php", ""),
            ("/var/www/b/adminer-4.8.1.php", ""),
            ("/var/www/c/index.php", ""),
            ("/etc/apache2/conf-enabled/phpmyadmin.conf", "Alias /phpmyadmin /usr/share/phpmyadmin\n<Directory /usr/share/phpmyadmin>\n  DirectoryIndex index.php\n</Directory>\n"),
            ("/etc/nginx/conf.d/pma.conf", "server {\n listen 80;\n location /pma {\n  allow 10.0.0.0/8;\n  deny all;\n }\n}\n"),
        ]);
        let root = d.path().to_string_lossy().into_owned();
        let hits = admin_tool_hits(&FsRoot::host(&root), &["/var/www".to_string()]);
        let by = |needle: &str| hits.iter().find(|h| h.path.as_deref().is_some_and(|p| p.contains(needle))).unwrap_or_else(|| panic!("{needle}: {hits:?}"));
        assert_eq!(by("/var/www/a/phpmyadmin").severity, Severity::Medium);
        assert_eq!(by("adminer-4.8.1.php").severity, Severity::Medium);
        assert_eq!(by("conf-enabled/phpmyadmin.conf").severity, Severity::Medium);
        assert_eq!(by("conf.d/pma.conf").severity, Severity::Low);
        assert!(hits.iter().all(|h| h.check == "admin_tool_web"));
        assert_eq!(hits.len(), 4);
    }
}
