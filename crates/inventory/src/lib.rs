//! Server inventory: running services, processes (grouped), open ports with
//! binding, firewall summary (main plan 22, 24.8 – brought forward).
//!
//! Read-only; uses existing tools (systemctl, nft, iptables-save, ufw,
//! firewall-cmd) if present. Nothing is installed or changed.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::process::Command;

use serde::Serialize;

/// Detected web applications (kind, version, root, media/cache folders, plugins) – implemented in the check crate,
/// which runs the per-app hardening checks on the same data
pub use tyrosd_check::app;
pub mod backup;
pub mod containers;
pub mod dbconf;
pub mod fweffect;
pub mod host;
pub mod lz4;
pub mod repos;
pub mod shop;
pub mod software;
pub mod unpackaged;
pub mod updates;

#[derive(Serialize, Debug, Default)]
pub struct Inventory {
    pub services: Vec<Service>,
    pub processes: Vec<ProcGroup>,
    pub listeners: Vec<Listener>,
    pub firewall: Firewall,
    /// installed software for vulnerability matching (server)
    pub software: software::Software,
    /// SSH server settings and "reboot required" (security score)
    pub ssh: host::Ssh,
    pub reboot: host::Reboot,
    /// Pending package updates, read-only from the host's own package index (since 0.9.20, patch automation S0).
    /// Missing = older agent. `status`/`reason` say why a list is not available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updates: Option<updates::Updates>,
    /// USB mass storage drivers: available/loaded/blocked (0.9.7)
    pub usb_storage: host::UsbStorage,
    /// time synchronization daemon (since 0.9.17): only for the instructions of the "clock is wrong" task
    pub time_sync: host::TimeSync,
    /// fail2ban jail state (B7/C3): is an SSH jail really active? Only booleans and counts
    pub fail2ban: host::Fail2ban,
    /// detected shops (stage C1) and outgoing connections (stage C3)
    pub shops: Vec<shop::Shop>,
    pub egress: Vec<shop::Egress>,
    /// 0.9.21: outgoing connections of web server processes to public addresses (numbers only, snapshot)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub egress_web: Option<shop::EgressWeb>,
    /// detected backups with the time of the most recent one (since 0.3.0)
    pub backups: Vec<backup::Backup>,
    /// Domains from the web server configuration (server_name/ServerName) – for the server's TLS and reachability checks
    pub sites: Vec<String>,
    /// Containers with their own packages (packages are in software.packages with location "container:<name>")
    pub containers: Vec<containers::Container>,
    /// 0.9.21 RC3: `sandbox_denied` when the container roots found could not be read at all (then the empty list is not "no containers"); absent otherwise
    #[serde(skip_serializing_if = "String::is_empty")]
    pub containers_state: String,
    /// detected webroots (since 0.4.15) – places where the server can have decoys created; filled in by the agent
    pub webroots: Vec<String>,
    /// MySQL/MariaDB logging setting (since 0.4.16, decoys phase 2)
    pub mysql_conf: dbconf::MysqlConf,
    /// Beaconing sample: last completed hour (since 0.5.2; new outgoing connections per minute)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub beacons: Option<tyrosd_detect::beacon::BeaconHour>,
    /// Detected web applications (since 0.5.10): CMS, shops, frameworks with version, media/cache folders and plugins
    pub apps: Vec<app::App>,
    /// Web servers seen and access logs read (since 0.9.14) – a running web server without any access log read means
    /// web attacks go unseen; the control center shows a hint with the local fix (`tyrosecd weblog add`)
    pub web: WebInfo,
    /// Health of the agent itself (since 0.9.15), filled in by the agent: `block` (IP blocks set/failed, last error),
    /// `unit` (effective service limits, enabled, foreign drop-ins – see `selfguard`). Missing = older agent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent: Option<serde_json::Value>,
    /// eBPF capability (since 0.9.20, stage E0): `{level A-D, reason, features, kernel, probed_at, ...}` – information
    /// only, filled in by the agent; missing = older agent or probe not done yet
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ebpf: Option<serde_json::Value>,
    /// TLS readability without BPF (since 0.9.20, stage T0): web servers, linkage, libssl, kTLS, UDP 443 – information only
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_probe: Option<serde_json::Value>,
    /// State of the TLS observer (since 0.9.20, stage T1): `{mode off/shadow, running, targets, unsupported, stats, last_stop}`. Absent
    /// while the observer was never switched on (it is off by default) – information only, never an alarm
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_state: Option<serde_json::Value>,
    /// 0.9.21: how PHP web code runs on this server (from the running processes): `octane`, `swoole`, `roadrunner`, `frankenphp`, `php_fpm`, `other`
    /// (a PHP application server of its own). Only roles that were found; absent = none seen / older agent.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub web_worker_roles: Vec<String>,
    /// 0.9.21: state of the attack-chain correlation: `on` (kernel sensors), `degraded` (events were lost lately: chains may have gaps),
    /// `off` (only the minimal mode or nothing). Filled in by the agent; absent = older agent.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub chain_state: String,
    /// 0.9.21: chain reports dropped by the sending brake since the agent started (counter, not part of the change check)
    #[serde(skip_serializing_if = "is_zero")]
    pub chain_dropped: u64,
    /// Part of `agent` whose change resends the inventory at once (state, not counters)
    #[serde(skip)]
    pub agent_state: String,
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

#[derive(Serialize, Debug, Default, Clone, PartialEq)]
pub struct WebInfo {
    pub servers: Vec<WebServer>,
    /// access logs read (standard locations, found at running servers, added by hand)
    pub logs: usize,
    /// logs added by hand with `tyrosecd weblog add`
    pub manual: usize,
    /// trial patterns from open rule sets (0.9.20): only present while `web_oss = true`
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oss: Option<WebOss>,
    /// 0.9.21: per access log (path hash only): format found, lines read and understood (recent hours). Absent while nothing was read.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub formats: Vec<WebFormat>,
}

#[derive(Serialize, Debug, Default, Clone, PartialEq, Eq)]
pub struct WebFormat {
    /// hash of the log path (no path leaves the server)
    pub src: String,
    /// combined | nginx_json | caddy_json | traefik_json | mixed | unknown
    pub fmt: String,
    pub seen: u64,
    pub parsed: u64,
}

/// What the trial pattern engine did since the agent started (nothing is hidden: skipped requests are counted)
#[derive(Serialize, Debug, Default, Clone, PartialEq, Eq)]
pub struct WebOss {
    /// groups evaluated
    pub groups: Vec<String>,
    pub evaluated: u64,
    /// not evaluated because more than 2000 requests per second arrived (every 4th is evaluated then)
    pub sampled_rate: u64,
    /// not evaluated because the CPU budget (3 % of a core) of that second was used up
    pub sampled_cpu: u64,
    /// not evaluated during a pause after sustained overload
    pub skipped_paused: u64,
    pub pauses: u64,
    /// requests whose path was longer than 512 bytes (shortened for the evaluation)
    pub clipped: u64,
    /// memory of the result caches (KiB)
    pub memo_kb: u64,
    /// CPU time of the engine (ms)
    pub busy_ms: u64,
}

#[derive(Serialize, Debug, Default, Clone, PartialEq)]
pub struct WebServer {
    /// apache | nginx | lighttpd | caddy | litespeed | h2o
    pub name: String,
    pub exe: String,
    /// access logs of this server that are read
    pub logs: usize,
    /// (some) access logs go to a program or syslog instead of a file
    pub piped: bool,
}

/// What the access-log analysis reads (from the running agent, otherwise a fresh look)
pub fn web() -> WebInfo {
    let s = tyrosd_source_weblog::web_status();
    WebInfo {
        servers: s.servers.into_iter().map(|x| WebServer { name: x.name, exe: x.exe, logs: x.logs, piped: x.piped }).collect(),
        logs: s.logs,
        manual: s.manual,
        formats: tyrosd_source_weblog::stats::formats().into_iter().map(|f| WebFormat { src: f.src, fmt: f.fmt, seen: f.seen, parsed: f.parsed }).collect(),
        oss: {
            let o = tyrosd_source_weblog::oss::stats();
            o.on.then(|| WebOss {
                groups: o.groups,
                evaluated: o.evaluated,
                sampled_rate: o.sampled_rate,
                sampled_cpu: o.sampled_cpu,
                skipped_paused: o.skipped_paused,
                pauses: o.pauses,
                clipped: o.clipped,
                memo_kb: o.memo_bytes / 1024,
                busy_ms: o.busy_ms,
            })
        },
    }
}

#[derive(Serialize, Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Service {
    pub unit: String,
    pub description: String,
}

#[derive(Serialize, Debug, Clone)]
pub struct ProcGroup {
    /// detected application (e.g. "PHP-FPM"), otherwise the program name
    pub app: String,
    pub exe: String,
    pub count: u32,
    pub users: Vec<String>,
    pub rss_mb: u64,
}

#[derive(Serialize, Debug, Clone)]
pub struct Listener {
    pub proto: String,
    pub addr: String,
    pub port: u16,
    /// local | private | public
    pub scope: String,
    pub process: String,
    pub pid: i32,
    /// blocked | allowed | unknown (host firewall; the hoster's firewall is not visible)
    pub firewall: String,
}

#[derive(Serialize, Debug, Default)]
pub struct Firewall {
    /// nftables | iptables | ufw | firewalld | none
    pub backend: String,
    pub active: bool,
    /// accept | drop | reject | unknown (incoming, IPv4)
    pub input_policy: String,
    pub allowed_ports: Vec<u16>,
    pub rules: u32,
    pub detail: String,
    /// incoming IPv6 (0.9.16): accept | drop | reject | unknown; empty: not determined (old agent)
    #[serde(skip_serializing_if = "String::is_empty")]
    pub v6_policy: String,
    /// global IPv6 addresses of the server (no ULA, no link-local), at most 4 – without one IPv6 is not reachable
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ipv6_global: Vec<String>,
    /// 0.9.17: does the firewall really protect incoming IPv4 traffic (default drop/reject or a closing catch-all rule)?
    /// Absent: not determined (old agent, unreadable) - never "false" without evidence. `active` only says rules exist.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effective: Option<bool>,
    /// short code for `effective`: default_deny | catch_all_drop | policy_accept | docker_only | blocklist_only | empty_chains | ufw_inactive | partial | unknown
    #[serde(skip_serializing_if = "String::is_empty")]
    pub reason: String,
    /// 0.9.21: packets dropped by the foreign firewall rules (policy DROP, ufw, fail2ban, Docker, …) as the agent last read them:
    /// sums per category, no address, no port. Absent: not read (switched off, no tool, old agent).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub counters: Option<FwCounters>,
}

#[derive(Serialize, Debug, Default, Clone, PartialEq, Eq)]
pub struct FwCounters {
    /// total of all categories
    pub policy: u64,
    pub by_cat: std::collections::BTreeMap<String, u64>,
    /// iptables-save | nft | iptables-save+nft
    pub src: String,
}

impl Firewall {
    fn judge(&mut self, v: fweffect::Verdict) {
        self.effective = v.0;
        self.reason = v.1.to_string();
    }
}

/// Known applications based on program and command line.
fn app_name(comm: &str, exe: &str, cmd: &str) -> Option<&'static str> {
    let base = exe.rsplit('/').next().unwrap_or(comm);
    let c = cmd.to_ascii_lowercase();
    Some(match () {
        _ if base.starts_with("php-fpm") || comm.starts_with("php-fpm") => "PHP-FPM",
        _ if base.starts_with("php") => "PHP (CLI)",
        _ if base == "mysqld" => "MySQL",
        _ if base == "mariadbd" || base == "mysqld_safe" => "MariaDB",
        _ if base == "postgres" || comm == "postgres" => "PostgreSQL",
        _ if base == "java" && c.contains("solr") => "Solr",
        _ if base == "java" && (c.contains("elasticsearch") || c.contains("opensearch")) => "Elasticsearch/OpenSearch",
        _ if base == "java" => "Java",
        _ if base == "redis-server" => "Redis",
        _ if base == "memcached" => "Memcached",
        _ if base == "nginx" => "nginx",
        _ if base == "apache2" || base == "httpd" => "Apache",
        _ if base == "caddy" => "Caddy",
        _ if base == "node" || base == "nodejs" => "Node.js",
        _ if base.starts_with("python") => "Python",
        _ if base == "dockerd" => "Docker",
        _ if base == "containerd" => "containerd",
        _ if base == "sshd" || comm.starts_with("sshd") => "OpenSSH",
        _ if comm == "master" && exe.contains("postfix") => "Postfix",
        _ if base == "dovecot" => "Dovecot",
        _ if base == "exim4" || base == "exim" => "Exim",
        _ if base == "varnishd" => "Varnish",
        _ if base == "rabbitmq-server" || c.contains("rabbit") => "RabbitMQ",
        _ if base == "mongod" => "MongoDB",
        _ if base == "sw-engine" || c.contains("psa") => "Plesk",
        _ if base == "crowdsec" => "CrowdSec",
        _ if base == "sshguard" => "sshguard",
        _ if base == "fail2ban-server" => "fail2ban",
        _ if base == "tyrosd" || base == "tyrosecd" => "tyrosecd",
        _ => return None,
    })
}

fn uid_names() -> HashMap<u32, String> {
    std::fs::read_to_string("/etc/passwd")
        .unwrap_or_default()
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            Some((f.get(2)?.parse().ok()?, f.first()?.to_string()))
        })
        .collect()
}

pub fn processes() -> Vec<ProcGroup> {
    let names = uid_names();
    let mut groups: BTreeMap<String, ProcGroup> = BTreeMap::new();
    let mut users: HashMap<String, BTreeSet<String>> = HashMap::new();
    let Ok(rd) = std::fs::read_dir("/proc") else { return vec![] };
    for e in rd.flatten() {
        let Ok(pid) = e.file_name().to_string_lossy().parse::<i32>() else { continue };
        let Ok(status) = std::fs::read_to_string(format!("/proc/{pid}/status")) else { continue };
        let field = |k: &str| status.lines().find(|l| l.starts_with(k)).and_then(|l| l.split_whitespace().nth(1)).unwrap_or("");
        let rss_kb: u64 = field("VmRSS:").parse().unwrap_or(0);
        if rss_kb == 0 {
            continue; // kernel threads
        }
        let comm = field("Name:").to_string();
        let uid: u32 = field("Uid:").parse().unwrap_or(0);
        let exe = std::fs::read_link(format!("/proc/{pid}/exe")).map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
        let cmd = std::fs::read(format!("/proc/{pid}/cmdline")).map(|b| String::from_utf8_lossy(&b).replace('\0', " ")).unwrap_or_default();
        let app = app_name(&comm, &exe, &cmd).map(str::to_string).unwrap_or_else(|| comm.clone());
        let key = format!("{app}\u{0}{}", exe.trim_end_matches(" (deleted)"));
        let g = groups.entry(key.clone()).or_insert_with(|| ProcGroup { app: app.clone(), exe: exe.clone(), count: 0, users: vec![], rss_mb: 0 });
        g.count += 1;
        g.rss_mb += rss_kb / 1024;
        users.entry(key).or_default().insert(names.get(&uid).cloned().unwrap_or_else(|| uid.to_string()));
    }
    let mut v: Vec<ProcGroup> = groups
        .into_iter()
        .map(|(k, mut g)| {
            g.users = users.remove(&k).map(|s| s.into_iter().collect()).unwrap_or_default();
            g
        })
        .collect();
    v.sort_by(|a, b| b.rss_mb.cmp(&a.rss_mb).then(a.app.cmp(&b.app)));
    v.truncate(150);
    v
}

pub fn services() -> Vec<Service> {
    // time and size limit: a hanging helper must never block the inventory thread (purple-team test 2026-12-02)
    let Some(out) = tyrosd_core::cmd::output(
        Command::new("systemctl").args(["list-units", "--type=service", "--state=running", "--no-legend", "--plain", "--no-pager"]),
        std::time::Duration::from_secs(20),
        4 << 20,
    ) else {
        return vec![];
    };
    let mut v: Vec<Service> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            let unit = it.next()?.to_string();
            let desc: Vec<&str> = it.skip(3).collect(); // load active sub
            Some(Service { unit, description: desc.join(" ") })
        })
        .collect();
    v.sort();
    v
}

/// External helper (iptables-save, nft, ufw …) with a time and size limit – `iptables-save` hung for good in the
/// purple-team test of 2026-12-02 and blocked the inventory
fn run(cmd: &str, args: &[&str]) -> Option<String> {
    tyrosd_core::cmd::text(Command::new(cmd).args(args), std::time::Duration::from_secs(20), 8 << 20)
}

/// Ports from "dport 80", "--dport 443", "dport { 80, 443 }", "22/tcp ALLOW".
fn ports_in(s: &str, out: &mut BTreeSet<u16>) {
    let t = s.replace(['{', '}', ','], " ");
    let w: Vec<&str> = t.split_whitespace().collect();
    for i in 0..w.len() {
        if w[i] == "dport" || w[i] == "--dport" || w[i] == "--dports" {
            for x in w.iter().skip(i + 1) {
                match x.parse::<u16>() {
                    Ok(p) => {
                        out.insert(p);
                    }
                    Err(_) => {
                        if let Some((a, b)) = x.split_once([':', '-']) {
                            if let (Ok(a), Ok(b)) = (a.parse::<u16>(), b.parse::<u16>()) {
                                if b >= a && b - a < 64 {
                                    out.extend(a..=b);
                                }
                            }
                        }
                        break;
                    }
                }
            }
        }
    }
}

pub fn firewall() -> Firewall {
    let mut fw = firewall_v4();
    fw.ipv6_global = ipv6_global(&std::fs::read_to_string("/proc/net/if_inet6").unwrap_or_default());
    // without a global IPv6 address nothing is reachable over IPv6 – no external tool needed
    if !fw.ipv6_global.is_empty() {
        fw.v6_policy = v6_policy(&fw);
    }
    // 0.9.21: counters of the foreign drop rules from the last reading of the metrics thread (nothing is read here)
    if tyrosd_metrics::netcnt::enabled() {
        fw.counters = tyrosd_metrics::netcnt::foreign_snapshot()
            .filter(|(_, st)| st == "ok")
            .map(|(f, _)| FwCounters { policy: f.total, by_cat: f.by_cat, src: f.src });
    }
    fw
}

/// Roles of PHP web workers on this host (0.9.21), from `/proc/<pid>/{comm,cmdline}` of the running processes
pub fn web_worker_roles() -> Vec<String> {
    let mut procs: Vec<(String, String)> = Vec::new();
    if let Ok(rd) = std::fs::read_dir("/proc") {
        for e in rd.flatten().take(20_000) {
            if e.file_name().to_string_lossy().parse::<u32>().is_err() {
                continue;
            }
            let Ok(comm) = std::fs::read_to_string(e.path().join("comm")) else { continue };
            let comm = comm.trim().to_string();
            // only programs that can be a web worker: the cmdline of everything else is not read
            if !(comm.starts_with("php") || comm == "rr" || comm.starts_with("roadrunner") || comm.starts_with("frankenphp") || comm.starts_with("swoole")) {
                continue;
            }
            let cmd = std::fs::read(e.path().join("cmdline")).map(|b| String::from_utf8_lossy(&b).replace('\0', " ")).unwrap_or_default();
            procs.push((comm, cmd.chars().take(400).collect()));
        }
    }
    roles_from(&procs)
}

/// (comm, command line) of processes -> roles, sorted and without duplicates
pub fn roles_from(procs: &[(String, String)]) -> Vec<String> {
    let mut r = std::collections::BTreeSet::new();
    for (comm, cmd) in procs {
        let words: Vec<&str> = cmd.split_whitespace().collect();
        if comm.starts_with("php-fpm") {
            r.insert("php_fpm");
        } else if comm == "rr" || comm.starts_with("roadrunner") {
            r.insert("roadrunner");
        } else if comm.starts_with("frankenphp") {
            r.insert("frankenphp");
        } else if comm.starts_with("swoole") {
            r.insert("swoole");
        } else if comm.starts_with("php") {
            // `php artisan octane:start [--server=swoole|roadrunner|frankenphp]`, Laravel-S, Hyperf, Workerman: a PHP application server of its own
            let argv: Vec<String> = words.iter().map(|w| w.to_string()).collect();
            if words.iter().any(|w| w.ends_with("artisan")) && words.iter().any(|w| w.starts_with("octane:")) {
                let srv = words.iter().find_map(|w| w.strip_prefix("--server=")).or_else(|| words.iter().find_map(|w| w.strip_prefix("octane:").filter(|s| *s != "start")));
                r.insert(match srv {
                    Some("swoole") | Some("openswoole") => "swoole",
                    Some("roadrunner") => "roadrunner",
                    Some("frankenphp") => "frankenphp",
                    _ => "octane",
                });
            } else if tyrosd_core::chain::php_serves(&argv) {
                r.insert("other");
            }
        }
    }
    r.into_iter().map(String::from).collect()
}

/// Host names of the websites per app (0.9.21): `sites` = (document root, "name, name") from the web server configuration. A site belongs
/// to the app when its root is the app's root, a folder below it (`/var/www/shop/public` for an app in `/var/www/shop`) or the folder
/// above it (a WordPress in `/var/www/html/blog`). At most 10 names per app, each at most 253 characters, lower case, no duplicates.
pub fn fill_vhosts(apps: &mut [app::App], sites: &[(String, String)]) {
    let norm = |p: &str| p.trim_end_matches('/').to_string();
    for a in apps.iter_mut() {
        let r = norm(&a.root);
        if r.is_empty() {
            continue;
        }
        let mut names: Vec<String> = Vec::new();
        for (root, doms) in sites {
            let s = norm(root);
            if s.is_empty() || !(s == r || s.starts_with(&format!("{r}/")) || r.starts_with(&format!("{s}/"))) {
                continue;
            }
            for n in doms.split([',', ' ']).map(|x| x.trim().to_ascii_lowercase()).filter(|x| !x.is_empty() && x.len() <= 253 && x.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_'))) {
                if names.len() < 10 && !names.contains(&n) {
                    names.push(n);
                }
            }
        }
        a.vhosts = names;
    }
}

/// Global IPv6 addresses from /proc/net/if_inet6 (scope 00 = global, without fc00::/7 and fe80::/10)
pub fn ipv6_global(if_inet6: &str) -> Vec<String> {
    let mut out = Vec::new();
    for l in if_inet6.lines() {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() < 6 || f[3] != "00" || f[0].len() != 32 {
            continue;
        }
        let Ok(n) = u128::from_str_radix(f[0], 16) else { continue };
        let a = std::net::Ipv6Addr::from(n);
        let s0 = a.segments()[0];
        if (s0 & 0xfe00) == 0xfc00 || (s0 & 0xffc0) == 0xfe80 || a.is_loopback() {
            continue;
        }
        let t = a.to_string();
        if !out.contains(&t) {
            out.push(t);
        }
        if out.len() >= 4 {
            break;
        }
    }
    out
}

/// Incoming IPv6 policy for the backend found for IPv4
fn v6_policy(fw: &Firewall) -> String {
    match fw.backend.as_str() {
        // ufw filters IPv6 only with IPV6=yes (default yes on current releases)
        "ufw" => {
            let def = std::fs::read_to_string("/etc/default/ufw").unwrap_or_default();
            ufw_v6(&def, &fw.input_policy)
        }
        "firewalld" => fw.input_policy.clone(),
        "nftables" => run("nft", &["list", "ruleset"]).map(|s| nft_v6_policy(&s)).unwrap_or_else(|| "unknown".into()),
        "iptables" => run("ip6tables-save", &[]).map(|s| ip6tables_policy(&s)).unwrap_or_else(|| "unknown".into()),
        // no IPv4 filter found: IPv6 may still have one (ip6tables only)
        _ => run("ip6tables-save", &[]).map(|s| ip6tables_policy(&s)).unwrap_or_else(|| "unknown".into()),
    }
}

pub fn ufw_v6(default_ufw: &str, v4_policy: &str) -> String {
    let off = default_ufw.lines().any(|l| l.trim().trim_matches('"').eq_ignore_ascii_case("IPV6=no") || l.trim().eq_ignore_ascii_case("IPV6=\"no\""));
    if off { "accept".into() } else { v4_policy.to_string() }
}

/// Input policy for IPv6 from `nft list ruleset`: input chains in `inet` or `ip6` tables count, `ip` tables do not
pub fn nft_v6_policy(s: &str) -> String {
    let mut family = "";
    let mut best: Option<&str> = None;
    for l in s.lines() {
        let t = l.trim();
        if let Some(rest) = t.strip_prefix("table ") {
            family = rest.split_whitespace().next().unwrap_or("");
        } else if t.contains("hook input") && matches!(family, "inet" | "ip6") {
            let p = if t.contains("policy drop") { "drop" } else if t.contains("policy reject") { "reject" } else { "accept" };
            // several chains: a drop anywhere filters
            if best != Some("drop") {
                best = Some(p);
            }
        }
    }
    best.unwrap_or("accept").to_string()
}

pub fn ip6tables_policy(s: &str) -> String {
    let rules = s.lines().filter(|l| l.starts_with("-A INPUT")).count();
    let policy = fweffect::input_policy(s).or_else(|| s.lines().find_map(|l| l.strip_prefix(":INPUT ")).and_then(|l| l.split_whitespace().next())).unwrap_or("ACCEPT").to_ascii_lowercase();
    // ACCEPT policy with a final DROP/REJECT rule filters as well
    let final_drop = s.lines().filter(|l| l.starts_with("-A INPUT")).last().is_some_and(|l| (l.contains("-j DROP") || l.contains("-j REJECT")) && !l.contains("--dport") && !l.contains(" -s "));
    if policy == "accept" && rules > 0 && final_drop { "drop".into() } else { policy }
}

fn firewall_v4() -> Firewall {
    let mut fw = Firewall { backend: "none".into(), input_policy: "unknown".into(), ..Default::default() };
    let mut allowed = BTreeSet::new();
    // ufw from the configuration files (also works in the hardened service without
    // CAP_NET_ADMIN and without a writable /run, unlike `ufw status`)
    if let Some(f) = ufw_from_files() {
        return f;
    }
    // ufw (Ubuntu) – says the most about the intent
    if let Some(s) = run("ufw", &["status", "verbose"]) {
        if s.contains("Status: active") {
            fw.backend = "ufw".into();
            fw.active = true;
            fw.input_policy = if s.contains("deny (incoming)") { "drop" } else if s.contains("reject (incoming)") { "reject" } else { "accept" }.into();
            fw.judge(fweffect::from_policy(&fw.input_policy));
            for l in s.lines().filter(|l| l.contains("ALLOW IN") || l.contains("ALLOW ")) {
                if let Some(p) = l.split_whitespace().next().and_then(|x| x.split('/').next()).and_then(|x| x.parse::<u16>().ok()) {
                    allowed.insert(p);
                }
                fw.rules += 1;
            }
            fw.allowed_ports = allowed.into_iter().collect();
            return fw;
        }
    }
    // firewalld (RHEL)
    if let Some(s) = run("firewall-cmd", &["--state"]) {
        if s.trim() == "running" {
            fw.backend = "firewalld".into();
            fw.active = true;
            fw.input_policy = "drop".into(); // default zone drops anything not allowed
            if let Some(all) = run("firewall-cmd", &["--list-all"]) {
                for l in all.lines() {
                    let l = l.trim();
                    if let Some(p) = l.strip_prefix("ports:") {
                        for x in p.split_whitespace() {
                            if let Some(n) = x.split('/').next().and_then(|n| n.parse::<u16>().ok()) {
                                allowed.insert(n);
                            }
                        }
                    }
                    if let Some(s) = l.strip_prefix("services:") {
                        for svc in s.split_whitespace() {
                            if let Some(p) = match svc { "ssh" => Some(22), "http" => Some(80), "https" => Some(443), "smtp" => Some(25), "imaps" => Some(993), "mysql" => Some(3306), _ => None } {
                                allowed.insert(p);
                            }
                        }
                    }
                }
                fw.detail = all.lines().take(30).collect::<Vec<_>>().join("\n");
                fw.judge(fweffect::firewalld(&all));
            }
            fw.allowed_ports = allowed.into_iter().collect();
            return fw;
        }
    }
    // nftables
    if let Some(s) = run("nft", &["list", "ruleset"]) {
        if s.contains("hook input") {
            fw.backend = "nftables".into();
            fw.active = true;
            let mut in_input = false;
            for l in s.lines() {
                let t = l.trim();
                if t.contains("hook input") {
                    in_input = true;
                    let p = if t.contains("policy drop") { "drop" } else if t.contains("policy reject") { "reject" } else { "accept" };
                    // several input chains (an empty iptables-nft table next to a real ruleset): a drop anywhere filters
                    if !(matches!(fw.input_policy.as_str(), "drop" | "reject") && p == "accept") {
                        fw.input_policy = p.into();
                    }
                } else if t.starts_with("chain ") {
                    in_input = false;
                } else if in_input && t.contains("accept") {
                    ports_in(t, &mut allowed);
                }
                if t.contains("accept") || t.contains("drop") || t.contains("reject") {
                    fw.rules += 1;
                }
            }
            fw.detail = s.lines().take(60).collect::<Vec<_>>().join("\n");
            fw.allowed_ports = allowed.into_iter().collect();
            fw.judge(ufw_off(fweffect::nft(&s)));
            return fw;
        }
    }
    // iptables (legacy or nft wrapper)
    if let Some(s) = run("iptables-save", &[]) {
        let rules = s.lines().filter(|l| l.starts_with("-A ")).count() as u32;
        // the policy of the filter table (the nat table also has an INPUT chain, always ACCEPT)
        let policy = fweffect::input_policy(&s).or_else(|| s.lines().find_map(|l| l.strip_prefix(":INPUT ")).and_then(|l| l.split_whitespace().next())).unwrap_or("ACCEPT");
        if rules > 0 || policy != "ACCEPT" {
            fw.backend = "iptables".into();
            fw.active = true;
            fw.rules = rules;
            fw.input_policy = policy.to_ascii_lowercase();
            for l in s.lines().filter(|l| l.starts_with("-A INPUT") && l.contains("-j ACCEPT")) {
                ports_in(l, &mut allowed);
            }
            fw.detail = s.lines().filter(|l| l.starts_with("-A INPUT") || l.starts_with(':')).take(60).collect::<Vec<_>>().join("\n");
            fw.allowed_ports = allowed.into_iter().collect();
            fw.judge(ufw_off(fweffect::iptables(&s)));
        }
    }
    fw
}

/// "ufw is installed but off" explains an open firewall better than "policy accept" (reads /etc/ufw/ufw.conf only)
fn ufw_off(v: fweffect::Verdict) -> fweffect::Verdict {
    if v.0 == Some(false) {
        fweffect::ufw_off_reason(v, &std::fs::read_to_string("/etc/ufw/ufw.conf").unwrap_or_default())
    } else {
        v
    }
}

/// ufw state from /etc/ufw (active?, default policy, allowed ports).
fn ufw_from_files() -> Option<Firewall> {
    let conf = std::fs::read_to_string("/etc/ufw/ufw.conf").ok()?;
    let enabled = conf.lines().any(|l| l.trim().eq_ignore_ascii_case("ENABLED=yes"));
    if !enabled {
        return None;
    }
    let def = std::fs::read_to_string("/etc/default/ufw").unwrap_or_default();
    let policy = def
        .lines()
        .find_map(|l| l.trim().strip_prefix("DEFAULT_INPUT_POLICY="))
        .map(|v| v.trim_matches('"').to_ascii_lowercase())
        .unwrap_or_else(|| "drop".into());
    let mut allowed = BTreeSet::new();
    let mut rules = 0;
    for f in ["/etc/ufw/user.rules", "/etc/ufw/user6.rules"] {
        for l in std::fs::read_to_string(f).unwrap_or_default().lines() {
            // ### tuple ### allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 in
            if let Some(t) = l.strip_prefix("### tuple ### ") {
                rules += 1;
                let w: Vec<&str> = t.split_whitespace().collect();
                if w.first() == Some(&"allow") && w.last() == Some(&"in") {
                    for p in w.get(2).unwrap_or(&"").split(',') {
                        if let Ok(n) = p.parse::<u16>() {
                            allowed.insert(n);
                        } else if let Some((a, b)) = p.split_once(':') {
                            if let (Ok(a), Ok(b)) = (a.parse::<u16>(), b.parse::<u16>()) {
                                if b >= a && b - a < 64 {
                                    allowed.extend(a..=b);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    let mut fw = Firewall {
        backend: "ufw".into(),
        active: true,
        input_policy: if policy == "accept" { "accept".into() } else if policy == "reject" { "reject".into() } else { "drop".into() },
        allowed_ports: allowed.into_iter().collect(),
        rules,
        detail: "read from /etc/ufw".into(),
        ..Default::default()
    };
    fw.judge(fweffect::from_policy(&fw.input_policy));
    Some(fw)
}

fn scope(addr: &str, public: bool) -> &'static str {
    if addr.starts_with("127.") || addr == "::1" {
        "local"
    } else if public {
        "public"
    } else {
        "private"
    }
}

/// Host firewall verdict for one listener. IPv6 sockets (`::`, a v6 address) on a server with a global IPv6 address
/// are judged by the IPv6 policy too; a dual-stack `::` socket gets the worse of IPv4 and IPv6 (0.9.16, plan 2b).
pub fn listener_firewall(scope: &str, addr: &str, port: u16, fw: &Firewall) -> &'static str {
    if scope != "public" {
        return "-";
    }
    let judge = |active: bool, policy: &str| -> &'static str {
        if !active || policy == "accept" || fw.allowed_ports.contains(&port) {
            "allowed"
        } else if policy == "drop" || policy == "reject" {
            "blocked"
        } else {
            "unknown"
        }
    };
    let v4 = judge(fw.active, &fw.input_policy);
    let v6_socket = addr.contains(':');
    if !v6_socket || fw.ipv6_global.is_empty() || fw.v6_policy.is_empty() {
        return v4;
    }
    let v6 = judge(fw.active || fw.v6_policy != "accept", &fw.v6_policy);
    // "::" also accepts IPv4 (dual stack); a specific v6 address only IPv6
    let rank = |x: &str| match x { "allowed" => 2, "unknown" => 1, _ => 0 };
    if addr == "::" {
        if rank(v6) > rank(v4) { v6 } else { v4 }
    } else {
        v6
    }
}

/// Docker publishes container ports via DNAT in PREROUTING/FORWARD – the INPUT chain that ufw, firewalld or a plain
/// iptables/nftables policy filters never sees these packets (0.9.16, plan point 2a). A published public port the
/// host firewall would block is therefore marked "bypassed"; with `docker-proxy` off (`userland-proxy: false`) there
/// is no listener at all, so one is added for the container (process `docker:<name>`, pid 0). Rules in the
/// DOCKER-USER chain may filter such traffic: then "docker-user" (not rated). `user_rules` is only called when needed.
pub fn docker_bypass(listeners: &mut Vec<Listener>, fw: &Firewall, published: &[tyrosd_check::docker::Published], user_rules: impl Fn() -> Option<bool>) {
    let filtering = fw.active && matches!(fw.input_policy.as_str(), "drop" | "reject");
    let open: Vec<_> = published.iter().filter(|p| !fw.allowed_ports.contains(&p.host_port)).collect();
    if !filtering || open.is_empty() {
        return;
    }
    let mark = if user_rules() == Some(true) { "docker-user" } else { "bypassed" };
    for p in open {
        let v6 = p.host_ip.contains(':');
        let addr = if p.host_ip.is_empty() { if v6 { "::".to_string() } else { "0.0.0.0".to_string() } } else { p.host_ip.clone() };
        let public = addr.parse::<std::net::IpAddr>().map(|ip| match ip {
            std::net::IpAddr::V4(a) => !(a.is_loopback() || a.is_private() || a.is_link_local()),
            std::net::IpAddr::V6(a) => !(a.is_loopback() || (a.segments()[0] & 0xfe00) == 0xfc00 || (a.segments()[0] & 0xffc0) == 0xfe80),
        }).unwrap_or(false);
        if !public {
            continue;
        }
        let mut hit = false;
        for l in listeners.iter_mut().filter(|l| l.port == p.host_port && l.proto.starts_with(&p.proto) && l.scope == "public") {
            hit = true;
            if l.firewall == "blocked" || l.firewall == "unknown" {
                l.firewall = mark.into();
            }
        }
        if !hit {
            let proto = if v6 { format!("{}6", p.proto) } else { p.proto.clone() };
            listeners.push(Listener { proto, addr, port: p.host_port, scope: "public".into(), process: format!("docker:{}", p.container), pid: 0, firewall: mark.into() });
        }
    }
}

/// Own rules in the DOCKER-USER chain (anything but the default RETURN)? None: unknown (no iptables-save)
fn docker_user_rules() -> Option<bool> {
    let s = run("iptables-save", &["-t", "filter"])?;
    Some(s.lines().any(|l| l.starts_with("-A DOCKER-USER") && !l.trim_end().ends_with("-j RETURN")))
}

pub fn collect() -> Inventory {
    collect_in(tyrosd_check::default_webroots("/"))
}

/// Like `collect`, with the given webroots (e.g. including the web server's docroots). Apps and shops are
/// searched in these plus the default webroots.
pub fn collect_in(webroots: Vec<String>) -> Inventory {
    let mut search = webroots.clone();
    search.extend(tyrosd_check::default_webroots("/"));
    search.sort();
    search.dedup();
    let copy = search.clone();
    search.retain(|a| !copy.iter().any(|b| b != a && a.starts_with(&format!("{b}/"))));
    let mut apps = app::detect(&search);
    // 0.9.21: which website (host names) each app answers for
    fill_vhosts(&mut apps, &tyrosd_source_weblog::docroots());
    let fw = firewall();
    let owners = tyrosd_check::system::socket_owners();
    let mut seen = BTreeSet::new();
    let mut listeners = Vec::new();
    for l in tyrosd_check::system::listeners() {
        if !seen.insert((l.proto, l.addr.clone(), l.port)) {
            continue;
        }
        let (pid, comm) = owners.get(&l.inode).cloned().unwrap_or((0, "?".into()));
        let sc = scope(&l.addr, l.public);
        let firewall = listener_firewall(sc, &l.addr, l.port, &fw);
        listeners.push(Listener { proto: l.proto.into(), addr: l.addr, port: l.port, scope: sc.into(), process: comm, pid, firewall: firewall.into() });
    }
    docker_bypass(&mut listeners, &fw, &tyrosd_check::docker::published_ports(""), docker_user_rules);
    listeners.sort_by(|a, b| a.port.cmp(&b.port).then(a.proto.cmp(&b.proto)));
    let ports: Vec<u16> = listeners.iter().map(|l| l.port).collect();
    let (cts, ct_pkgs) = containers::detect();
    // WordPress/lockfiles also in the configured webroots and the application roots (composer.lock above public/)
    let mut roots = search.clone();
    roots.extend(apps.iter().map(|a| a.root.clone()));
    let mut software = software::collect_with(&roots);
    software.packages.extend(ct_pkgs);
    let eg_all = shop::egress(&ports);
    Inventory {
        services: services(),
        processes: processes(),
        egress: eg_all.clone(),
        egress_web: shop::egress_web(&eg_all),
        listeners,
        firewall: fw,
        software,
        containers: cts,
        containers_state: containers::state().to_string(),
        ssh: host::ssh("/"),
        reboot: host::reboot(),
        updates: Some(updates::collect()),
        usb_storage: host::usb_storage(""),
        time_sync: host::time_sync(""),
        fail2ban: host::fail2ban("/"),
        shops: shop::from_apps(&apps),
        backups: backup::detect("/"),
        sites: sites(),
        webroots,
        mysql_conf: dbconf::mysql(),
        beacons: tyrosd_detect::beacon::last_hour(),
        apps,
        web: web(),
        agent: None,
        ebpf: None,
        chain_state: String::new(),
        web_worker_roles: web_worker_roles(),
        chain_dropped: 0,
        tls_probe: None,
        tls_state: None,
        agent_state: String::new(),
    }
}

/// Domains of all websites (without placeholders, wildcards, IPs), at most 50
pub fn sites() -> Vec<String> {
    let mut v: Vec<String> = tyrosd_source_weblog::docroots()
        .into_iter()
        .flat_map(|(_, names)| names.split(", ").map(|n| n.trim().trim_start_matches("www.").to_ascii_lowercase()).collect::<Vec<_>>())
        .filter(|n| n.contains('.') && !n.contains('*') && !n.ends_with(".local") && !n.ends_with(".localhost") && n.parse::<std::net::IpAddr>().is_err())
        .collect();
    v.sort();
    v.dedup();
    v.truncate(50);
    v
}

/// Fingerprint for "has anything changed?" (without RAM/count, which fluctuate).
pub fn fingerprint(inv: &Inventory) -> String {
    let mut s = String::new();
    for c in &inv.containers {
        s.push_str(&format!("ct:{}:{}:{}:{}:{}\n", c.name, c.state, c.os, c.packages, c.image_ref.as_ref().map(|i| format!("{}:{}", i.name, i.tag)).unwrap_or_default()));
    }
    for d in &inv.sites {
        s.push_str(d);
        s.push('\n');
    }
    // new backup → send the inventory again (time rounded to the hour)
    for b in &inv.backups {
        s.push_str(&format!("{}:{}:{}\n", b.kind, b.path, b.last / 3600));
    }
    for x in &inv.services {
        s.push_str(&x.unit);
        s.push('\n');
    }
    for p in &inv.processes {
        s.push_str(&p.app);
        s.push_str(&p.exe);
        s.push('\n');
    }
    for l in &inv.listeners {
        s.push_str(&format!("{}:{}:{}:{}:{}\n", l.proto, l.addr, l.port, l.process, l.firewall));
    }
    s.push_str(&format!("{}:{}:{}:{:?}", inv.firewall.backend, inv.firewall.active, inv.firewall.input_policy, inv.firewall.allowed_ports));
    if let Some(e) = inv.firewall.effective {
        s.push_str(&format!(":eff={e}"));
    }
    for p in &inv.software.packages {
        s.push_str(&format!("\n{}|{}|{}|{}", p.ecosystem, p.name, p.version, p.location));
    }
    s.push_str(&format!("\nssh:{:?}\nreboot:{}:{}:{}", inv.ssh, inv.reboot.required, inv.reboot.running_kernel, inv.reboot.newest_kernel));
    s.push_str(&format!("\nusb:{:?}", inv.usb_storage));
    s.push_str(&format!("\ntimesync:{}:{}", inv.time_sync.daemon, inv.time_sync.running));
    for x in &inv.shops {
        s.push_str(&format!("\nshop:{}:{}:{}", x.kind, x.root, x.version));
    }
    for a in &inv.apps {
        s.push_str(&format!("
app:{}:{}:{}:{}:{}", a.kind, a.root, a.version, a.plugins.iter().map(|p| format!("{}={}", p.name, p.version)).collect::<Vec<_>>().join(","), a.vhosts.join(",")));
    }
    // web servers and whether access logs are read (a change in the number of logs alone does not resend)
    for w in &inv.web.servers {
        s.push_str(&format!("\nweb:{}:{}:{}:{}", w.name, w.exe, w.logs > 0, w.piped));
    }
    s.push_str(&format!("\nweblogs:{}", inv.web.logs > 0));
    // Egress: only process + destination port (destination IPs and counts change constantly)
    let mut eg: Vec<String> = inv.egress.iter().map(|e| format!("{}:{}", e.process, e.port)).collect();
    eg.sort();
    eg.dedup();
    s.push_str(&format!("\negress:{}", eg.join(",")));
    s.push_str(&format!("\nagent:{}", inv.agent_state));
    // 0.9.21: a change of the chain state resends (the counter does not)
    s.push_str(&format!("\nchain:{}", inv.chain_state));
    // Pending updates (0.9.20 review N8): the set of pending packages, not the scan time or the age of the index
    if let Some(u) = &inv.updates {
        s.push_str("
updates:");
        s.push_str(&u.fingerprint());
    }
    // eBPF level and TLS linkage: a change resends the inventory (times and counters are not part of it)
    if let Some(e) = &inv.ebpf {
        // 0.9.20: whether the sensors run (and why not) is part of it, their counters are not
        s.push_str(&format!(
            "\nebpf:{}:{}:{}:{}",
            e["level"].as_str().unwrap_or(""),
            e["reason"].as_str().unwrap_or(""),
            e["run"]["state"].as_str().unwrap_or(""),
            e["run"]["why"].as_str().unwrap_or("").chars().take(40).collect::<String>()
        ));
    }
    if let Some(t) = &inv.tls_probe {
        s.push_str("\ntls:");
        for w in t["webservers"].as_array().into_iter().flatten() {
            s.push_str(&format!(
                "{}:{}:{}:{}:{};",
                w["kind"].as_str().unwrap_or(""),
                w["binary_linkage"].as_str().unwrap_or(""),
                w["libssl"]["soname"].as_str().unwrap_or(""),
                w["http3_udp443"].as_bool().unwrap_or(false),
                w["version"].as_str().unwrap_or("")
            ));
        }
    }
    // TLS observer: switch and running state (counters are not part of it)
    if let Some(t) = &inv.tls_state {
        s.push_str(&format!("\ntlsobs:{}:{}:{}", t["mode"].as_str().unwrap_or(""), t["running"].as_bool().unwrap_or(false), t["blocked"].as_str().unwrap_or("")));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 0.9.20: eBPF level and TLS linkage are part of the fingerprint (a change resends), times/counters are not
    #[test]
    fn ebpf_and_tls_probe_in_fingerprint_and_json() {
        let mut inv = Inventory::default();
        let base = fingerprint(&inv);
        let js = serde_json::to_value(&inv).unwrap();
        assert!(js.get("ebpf").is_none() && js.get("tls_probe").is_none(), "older shape stays unchanged without the probe");
        inv.ebpf = Some(serde_json::json!({"level": "A", "reason": "ok", "probed_at": 1}));
        let a = fingerprint(&inv);
        assert_ne!(base, a);
        inv.ebpf = Some(serde_json::json!({"level": "A", "reason": "ok", "probed_at": 999}));
        assert_eq!(a, fingerprint(&inv), "the time of the probe does not resend");
        inv.ebpf = Some(serde_json::json!({"level": "D", "reason": "eperm"}));
        assert_ne!(a, fingerprint(&inv));
        inv.tls_probe = Some(serde_json::json!({"webservers": [{"kind": "nginx", "binary_linkage": "dynamic", "libssl": {"soname": "libssl.so.3"}, "http3_udp443": false}]}));
        let t1 = fingerprint(&inv);
        inv.tls_probe = Some(serde_json::json!({"webservers": [{"kind": "nginx", "binary_linkage": "static", "libssl": null, "http3_udp443": false}]}));
        assert_ne!(t1, fingerprint(&inv));
        let js = serde_json::to_value(&inv).unwrap();
        assert_eq!(js["ebpf"]["level"], "D");
    }

    #[test]
    fn port_parsing() {
        let mut p = BTreeSet::new();
        ports_in("tcp dport { 22, 80, 443 } accept", &mut p);
        ports_in("-A INPUT -p tcp -m tcp --dport 8080 -j ACCEPT", &mut p);
        ports_in("-A INPUT -p tcp -m multiport --dports 8443:8445 -j ACCEPT", &mut p);
        assert_eq!(p.into_iter().collect::<Vec<_>>(), vec![22, 80, 443, 8080, 8443, 8444, 8445]);
    }

    #[test]
    fn apps() {
        assert_eq!(app_name("php-fpm8.3", "/usr/sbin/php-fpm8.3", ""), Some("PHP-FPM"));
        assert_eq!(app_name("java", "/usr/bin/java", "java -Dsolr.solr.home=/var/solr"), Some("Solr"));
        assert_eq!(app_name("mariadbd", "/usr/sbin/mariadbd", ""), Some("MariaDB"));
        assert_eq!(app_name("foo", "/opt/foo/bin/foo", ""), None);
    }

    /// 0.9.14: the inventory carries the web servers and the number of access logs read; the inventory goes out again
    /// when a server appears or its logs start or stop being read (not on every change of the count)
    #[test]
    fn web_field_and_fingerprint() {
        let mut inv = Inventory::default();
        let fp0 = fingerprint(&inv);
        inv.web = WebInfo { servers: vec![WebServer { name: "apache".into(), exe: "/opt/apache/bin/httpd".into(), logs: 0, piped: false }], logs: 0, manual: 0, oss: None, formats: Vec::new() };
        let fp1 = fingerprint(&inv);
        assert_ne!(fp0, fp1);
        let js = serde_json::to_value(&inv).unwrap();
        assert_eq!(js["web"]["servers"][0]["exe"], "/opt/apache/bin/httpd");
        assert_eq!((js["web"]["logs"].as_u64(), js["web"]["servers"][0]["piped"].as_bool()), (Some(0), Some(false)));
        inv.web.logs = 1;
        inv.web.servers[0].logs = 1;
        let fp2 = fingerprint(&inv);
        assert_ne!(fp1, fp2);
        inv.web.logs = 7;
        inv.web.servers[0].logs = 3;
        assert_eq!(fp2, fingerprint(&inv));
    }

    #[test]
    fn collects() {
        let inv = collect();
        assert!(!inv.processes.is_empty());
    }
}

#[cfg(test)]
mod docker_bypass_tests {
    use super::*;
    use tyrosd_check::docker::Published;

    fn l(port: u16, fw: &str) -> Listener {
        Listener { proto: "tcp".into(), addr: "0.0.0.0".into(), port, scope: "public".into(), process: "docker-proxy".into(), pid: 1, firewall: fw.into() }
    }
    fn p(port: u16, ip: &str) -> Published {
        Published { container: "web".into(), host_ip: ip.into(), host_port: port, proto: "tcp".into() }
    }

    #[test]
    fn marks_and_adds() {
        let fw = Firewall { backend: "ufw".into(), active: true, input_policy: "drop".into(), allowed_ports: vec![22, 80], ..Default::default() };
        let mut v = vec![l(8080, "blocked"), l(80, "allowed")];
        docker_bypass(&mut v, &fw, &[p(8080, "0.0.0.0"), p(80, ""), p(6379, "")], || Some(false));
        assert_eq!(v[0].firewall, "bypassed");
        assert_eq!(v[1].firewall, "allowed", "deliberately allowed port stays");
        let added = v.iter().find(|x| x.port == 6379).expect("userland-proxy off: synthetic listener");
        assert_eq!((added.process.as_str(), added.pid, added.firewall.as_str()), ("docker:web", 0, "bypassed"));
        // DOCKER-USER rules → not rated
        let mut v = vec![l(8080, "blocked")];
        docker_bypass(&mut v, &fw, &[p(8080, "")], || Some(true));
        assert_eq!(v[0].firewall, "docker-user");
        // firewall off or accept: the existing logic already says "allowed"; private binding: nothing
        let off = Firewall { active: false, input_policy: "accept".into(), ..Default::default() };
        let mut v = vec![l(8080, "allowed")];
        docker_bypass(&mut v, &off, &[p(8080, "")], || panic!("not needed"));
        assert_eq!(v[0].firewall, "allowed");
        let mut v = Vec::new();
        docker_bypass(&mut v, &fw, &[p(8080, "10.0.0.5")], || Some(false));
        assert!(v.is_empty());
    }
}

#[cfg(test)]
mod ipv6_tests {
    use super::*;

    #[test]
    fn addresses_and_policies() {
        let inet6 = "20010db8016031a30000000000000002 02 40 00 80     eth0\nfe80000000000000020c29fffe123456 02 40 20 80     eth0\nfd000000000000000000000000000001 03 40 00 80 docker0\n00000000000000000000000000000001 01 80 10 80       lo\n";
        assert_eq!(ipv6_global(inet6), vec!["2001:db8:160:31a3::2".to_string()]);
        assert_eq!(ufw_v6("IPV6=no\n", "drop"), "accept");
        assert_eq!(ufw_v6("IPV6=yes\n", "drop"), "drop");
        assert_eq!(ufw_v6("", "drop"), "drop");
        let only_ip = "table ip filter {\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n\t}\n}\n";
        assert_eq!(nft_v6_policy(only_ip), "accept", "table ip filters only IPv4");
        let inet = "table inet filter {\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n\t}\n}\n";
        assert_eq!(nft_v6_policy(inet), "drop");
        assert_eq!(ip6tables_policy(":INPUT ACCEPT [0:0]\n"), "accept");
        assert_eq!(ip6tables_policy(":INPUT DROP [0:0]\n-A INPUT -p tcp --dport 22 -j ACCEPT\n"), "drop");
        assert_eq!(ip6tables_policy(":INPUT ACCEPT [0:0]\n-A INPUT -p tcp --dport 22 -j ACCEPT\n-A INPUT -j DROP\n"), "drop");
    }

    #[test]
    fn listener_verdicts() {
        let fw = |v6: &str, global: bool| Firewall {
            backend: "ufw".into(), active: true, input_policy: "drop".into(), allowed_ports: vec![22], v6_policy: v6.into(),
            ipv6_global: if global { vec!["2001:db8::2".into()] } else { vec![] }, ..Default::default()
        };
        assert_eq!(listener_firewall("public", "::", 8090, &fw("accept", true)), "allowed", "ufw IPV6=no: v6 open");
        assert_eq!(listener_firewall("public", "::", 8090, &fw("drop", true)), "blocked");
        assert_eq!(listener_firewall("public", "::", 8090, &fw("accept", false)), "blocked", "no global v6 address");
        assert_eq!(listener_firewall("public", "0.0.0.0", 8090, &fw("accept", true)), "blocked", "IPv4 socket");
        assert_eq!(listener_firewall("public", "::", 22, &fw("accept", true)), "allowed");
        assert_eq!(listener_firewall("local", "::1", 8090, &fw("accept", true)), "-");
        // old agent / unknown v6: unchanged behaviour
        assert_eq!(listener_firewall("public", "::", 8090, &fw("", true)), "blocked");
    }
}

#[cfg(test)]
mod tls_state_tests {
    use super::*;

    /// 0.9.20 (T1): the TLS observer state is part of the fingerprint by mode/running/blocked only, never by counters
    #[test]
    fn tls_state_fingerprint_ignores_counters() {
        let mut inv = Inventory::default();
        let base = fingerprint(&inv);
        assert!(serde_json::to_value(&inv).unwrap().get("tls_state").is_none(), "older shape stays unchanged while it was never switched on");
        inv.tls_state = Some(serde_json::json!({"mode": "shadow", "running": true, "stats": {"judged": 5}}));
        let a = fingerprint(&inv);
        assert_ne!(base, a);
        inv.tls_state = Some(serde_json::json!({"mode": "shadow", "running": true, "stats": {"judged": 5000}}));
        assert_eq!(a, fingerprint(&inv));
        inv.tls_state = Some(serde_json::json!({"mode": "shadow", "running": false, "blocked": "pause"}));
        assert_ne!(a, fingerprint(&inv));
    }
}

#[cfg(test)]
mod updates_fingerprint_tests {
    use super::*;
    use crate::updates::{Pending, Updates};

    fn pend(n: &str, c: &str) -> Pending {
        Pending { name: n.into(), installed: "1".into(), candidate: c.into(), ..Default::default() }
    }

    /// 0.9.20 review N8: a new pending update resends the inventory; scan time, bytes read and the age of the index do not
    #[test]
    fn pending_updates_are_part_of_the_fingerprint_but_not_the_scan_cost() {
        let mut inv = Inventory::default();
        let none = fingerprint(&inv);
        inv.updates = Some(Updates { manager: "apt".into(), status: "ok".into(), total: 2, pending: vec![pend("a", "2"), pend("b", "3")], ..Default::default() });
        let a = fingerprint(&inv);
        assert_ne!(none, a);
        let u = inv.updates.as_mut().unwrap();
        u.scan_ms = 900;
        u.read_bytes = 1 << 20;
        u.index_age_s = Some(77);
        u.pending.reverse();
        assert_eq!(a, fingerprint(&inv), "cost figures and the order of the list change nothing");
        let u = inv.updates.as_mut().unwrap();
        u.total = 3;
        u.pending.push(pend("c", "9"));
        assert_ne!(a, fingerprint(&inv));
    }
}

#[cfg(test)]
mod vhost_tests {
    use super::*;

    #[test]
    fn apps_get_the_hosts_of_their_websites() {
        let mk = |root: &str| app::App { kind: "Laravel".into(), root: root.into(), ..Default::default() };
        let mut apps = vec![mk("/var/www/shop"), mk("/var/www/html/blog"), mk("/srv/none")];
        let sites = vec![
            ("/var/www/shop/public".to_string(), "Shop.Example.com, www.shop.example.com".to_string()),
            ("/var/www/html".to_string(), "main.example.org".to_string()),
            ("/var/www/shop2".to_string(), "other.example".to_string()),
        ];
        fill_vhosts(&mut apps, &sites);
        assert_eq!(apps[0].vhosts, vec!["shop.example.com", "www.shop.example.com"]);
        assert_eq!(apps[1].vhosts, vec!["main.example.org"], "an app below the document root answers for its site");
        assert!(apps[2].vhosts.is_empty());
        // limit
        let many = vec![("/x".to_string(), (0..30).map(|i| format!("h{i}.example")).collect::<Vec<_>>().join(", "))];
        let mut a = vec![mk("/x")];
        fill_vhosts(&mut a, &many);
        assert_eq!(a[0].vhosts.len(), 10);
        // not serialized when empty
        assert!(!serde_json::to_string(&apps[2]).unwrap().contains("vhosts"));
    }
}

#[cfg(test)]
mod worker_role_tests {
    use super::*;

    fn p(c: &str, a: &str) -> (String, String) {
        (c.to_string(), a.to_string())
    }

    #[test]
    fn roles_of_php_web_workers() {
        let v = vec![
            p("php-fpm8.3", "php-fpm: pool www"),
            p("php", "php artisan octane:start --server=swoole --port=8000"),
            p("php", "php artisan octane:roadrunner"),
            p("rr", "rr serve"),
            p("frankenphp", "frankenphp run"),
            p("php", "php bin/hyperf.php start"),
            p("php", "php artisan schedule:run"),
            p("php", "php artisan octane:start"),
        ];
        assert_eq!(roles_from(&v), vec!["frankenphp", "octane", "other", "php_fpm", "roadrunner", "swoole"]);
        assert!(roles_from(&[p("php", "php job.php"), p("bash", "bash")]).is_empty());
    }
}
