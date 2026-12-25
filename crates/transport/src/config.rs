//! Agent configuration `/etc/tyrosecd/agent.toml` (writable by root only).

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct AgentConfig {
    /// e.g. https://ingest.tyrosec.com
    pub server: String,
    /// assigned by the central server during enrollment
    #[serde(default)]
    pub host_id: String,
    #[serde(default = "default_data_dir")]
    pub data_dir: String,
    /// roots for real-time events
    #[serde(default = "default_roots")]
    pub roots: Vec<String>,
    /// roots for the reconciliation scan (empty = default profiles)
    #[serde(default)]
    pub scan_roots: Vec<String>,
    #[serde(default = "default_scan_interval")]
    pub scan_interval_s: u64,
    /// soft spool limit in MB (when exceeded, contents/diffs are omitted); effective at most 75 % of `spool_max_mb`
    #[serde(default = "default_spool_mb")]
    pub spool_mb: u64,
    /// hard spool limit in MB (central server unreachable for a long time): above it the oldest messages are
    /// discarded, file events/metrics first. Effective at most 5 % of the free space on the data partition.
    #[serde(default = "default_spool_max_mb")]
    pub spool_max_mb: u64,
    /// budget for diff base contents in MB
    #[serde(default = "default_cache_mb")]
    pub cache_mb: u64,
    /// additionally write events locally as JSON lines (diagnostics)
    #[serde(default)]
    pub events_jsonl: Option<String>,
    /// collect metrics every n seconds (transmitted as a 1-minute aggregate)
    #[serde(default = "default_metrics_interval")]
    pub metrics_interval_s: u64,
    /// HTTPS proxy (otherwise environment variable HTTPS_PROXY)
    #[serde(default)]
    pub proxy: Option<String>,
    /// self-update when the central server reports a new signed version (main plan 12.4)
    #[serde(default = "default_true")]
    pub auto_update: bool,
    /// load the YARA rule package and scan files with it (since 0.5.0; the package comes signed from get.tyrosec.com)
    #[serde(default = "default_true")]
    pub yara: bool,
    /// beaconing sample: record new outgoing connections every 30 s (since 0.5.2, read-only)
    #[serde(default = "default_true")]
    pub beaconing: bool,
    /// safe mode: minutes without an answer from the central server until every active rule (execution guard,
    /// held processes, isolation, IP blocks, SSH approval) is switched off (5–60, default 10)
    #[serde(default = "default_safe_after")]
    pub safe_after_min: u64,
    /// fixed update source (otherwise the one reported by the central server)
    #[serde(default)]
    pub update_base: Option<String>,
    /// allowed update sources (prefixes); sources reported by the central server outside
    /// this list are ignored. A locally set `update_base` always applies.
    #[serde(default = "default_update_sources")]
    pub update_sources: Vec<String>,
    /// check the inventory (services, ports, firewall) every n seconds
    #[serde(default = "default_inventory_interval")]
    pub inventory_interval_s: u64,
    /// actions the central server may trigger (restore, quarantine, block_ip). Default: none.
    /// Can only be changed locally via `tyrosecd actions enable` – a compromised central server cannot enable them.
    #[serde(default)]
    pub actions: Vec<String>,
    /// additional directories (besides the detected webroots) in which restoring is allowed – they end up in the
    /// systemd drop-in (`ReadWritePaths=`). Can only be changed locally via `tyrosecd actions enable --path …`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub action_paths: Vec<String>,
    /// additional access logs the agent reads (web servers whose logs it does not find by itself) – changed only
    /// locally via `tyrosecd weblog add|remove` (0.9.14); read again by the running agent every 30 s
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub weblogs: Vec<String>,
    /// addresses the tyrosec exposure check requests from (0.9.19): requests from them to the check's catalog paths are the
    /// operator's own check even when the access log has no User-Agent; changed by hand in agent.toml only
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub outside_probe_ips: Vec<String>,
    /// 0.9.21: count the web traffic per website in 5-minute buckets (`WebStats`: status, methods, bytes, path kinds, referer kinds,
    /// attack classes, visitors; no address, no URL, no referer text leaves the server). On by default; `web_stats = false` (or the
    /// environment `TYROSD_WEB_STATS=0`) switches it off. Read again every 30 s.
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub web_stats: bool,
    /// 0.9.21: count bursts of `system.multicall` answers on `xmlrpc.php` as brute force (needs at least 5 answers of 601-7999 bytes from one
    /// address within 10 minutes; exempts management tools and confirmed logins). Off by default until real answer sizes are measured.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub web_xmlrpc_multicall: bool,
    /// 0.9.21: the SSH session model (what a logged-in user did) may run when the central server releases it (`policy.session`). `false` =
    /// never on this server. Default true; the central default is "off", so nothing changes until the central server asks for it.
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub session: bool,
    /// 0.9.21: packet counters (`NetCounters`): `counter` on the own drop rules of the table `inet tyrosec`, kernel TCP counters,
    /// sums of the foreign drop rules. On by default; `net_counters = false` (or `TYROSD_NET_COUNTERS=0`) switches it off: no
    /// counter is added, nothing is read.
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub net_counters: bool,
    /// 0.9.20 trial: evaluate web requests with the patterns derived from open rule sets and report hits to the central
    /// server's trial phase (nothing is blocked). Off by default; changed by hand in agent.toml only, read again every 30 s.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub web_oss: bool,
    /// Groups of the trial patterns that are evaluated (only with `web_oss = true`). Empty = default: `exploit`, `traversal`,
    /// `scanner`, `rfi`, `xss`. `sqli`, `rce` and `php` only when named here (they need supervision: operator words, GraphQL, OData and
    /// shell words in harmless requests); `protocol`, `webshell`, `generic` likewise. `all` = every group.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub web_oss_groups: Vec<String>,
    /// reverse proxies/CDNs in front of the web server whose forwarded client address (extra log field) the agent may trust
    /// (blocking plan S0; IPs or CIDR networks; by hand in agent.toml only – a header from anywhere else is ignored)
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trusted_proxies: Vec<String>,
    /// addresses/networks the HTTP block (`block_http`) never blocks, in addition to the automatic protection (admin logins of
    /// the last 30 days, resolvers, central server, private networks); by hand in agent.toml only
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub block_allow: Vec<String>,
    /// HTTP block (`block_http`) really blocks. false (default) = "shadow": every action is checked and answered with
    /// "shadow: would block …", nothing is changed in the firewall. Only effective when the action is enabled locally.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub http_block_enforce: bool,
    /// HTTP block additionally in the `prerouting` hook (ports published by Docker bypass `input`); lab proof first
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub http_block_docker: bool,
    /// longest HTTP block in days (1–30, default 7); the central server cannot ask for more
    #[serde(default = "default_max_block_days")]
    pub max_block_days: u32,
}

fn default_max_block_days() -> u32 {
    7
}

fn default_update_sources() -> Vec<String> {
    crate::update::DEFAULT_UPDATE_SOURCES.iter().map(|s| s.to_string()).collect()
}

fn default_inventory_interval() -> u64 {
    600
}

fn default_safe_after() -> u64 {
    10
}

fn is_true(b: &bool) -> bool {
    *b
}

fn default_true() -> bool {
    true
}

fn default_data_dir() -> String {
    "/var/lib/tyrosecd".into()
}
fn default_roots() -> Vec<String> {
    vec!["/".into()]
}
fn default_scan_interval() -> u64 {
    6 * 3600
}
fn default_spool_mb() -> u64 {
    200
}
pub(crate) fn default_spool_max_mb() -> u64 {
    // one constant for the default (and its owner-decision note): see `spool::DEFAULT_HARD_MAX`
    crate::spool::DEFAULT_HARD_MAX >> 20
}
fn default_cache_mb() -> u64 {
    500
}
fn default_metrics_interval() -> u64 {
    15
}

/// Address of the central server since 2026-11-17: port 443 on its own IP – a later move is just a DNS change.
pub const SERVER_DEFAULT: &str = "https://ingest.tyrosec.com";
/// Former default addresses that the agent itself switches to `SERVER_DEFAULT` (exactly these only; custom
/// addresses, self-hosted and tests stay untouched).
pub const SERVER_LEGACY: &[&str] = &["https://app.tyrosec.com:8443"];

/// Does the address need to be switched? Only an exact former default address (with or without a trailing "/").
pub fn legacy_server(server: &str) -> bool {
    SERVER_LEGACY.contains(&server.trim_end_matches('/'))
}

impl AgentConfig {
    pub fn load(path: &str) -> Result<AgentConfig> {
        let s = std::fs::read_to_string(path).with_context(|| format!("configuration {path}"))?;
        let mut c: AgentConfig = toml::from_str(&s)?;
        // early installations (before the domain change) stored the placeholder as their only update source
        for u in c.update_sources.iter_mut() {
            if u.starts_with("https://get.tyrosd.example") {
                *u = crate::update::DEFAULT_UPDATE_SOURCES[0].to_string();
            }
        }
        Ok(c)
    }

    pub fn save(&self, path: &str) -> Result<()> {
        if let Some(d) = std::path::Path::new(path).parent() {
            std::fs::create_dir_all(d)?;
        }
        let tmp = format!("{path}.tmp");
        std::fs::write(&tmp, toml::to_string_pretty(self)?)?;
        set_mode(&tmp, 0o600);
        std::fs::rename(&tmp, path)?;
        Ok(())
    }

    pub fn key_path(&self) -> String {
        format!("{}/agent.key", self.data_dir)
    }
    pub fn cert_path(&self) -> String {
        format!("{}/agent.crt", self.data_dir)
    }
    /// CA for the server certificate (self-hosted/test only; otherwise Web PKI)
    pub fn server_ca_path(&self) -> String {
        format!("{}/server-ca.crt", self.data_dir)
    }
    pub fn state_path(&self) -> String {
        format!("{}/state.redb", self.data_dir)
    }
    pub fn spool_path(&self) -> String {
        format!("{}/spool.redb", self.data_dir)
    }
    pub fn enrolled(&self) -> bool {
        !self.host_id.is_empty() && std::path::Path::new(&self.cert_path()).exists()
    }
}

pub fn set_mode(path: &str, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
}

#[cfg(test)]
mod server_tests {
    use super::*;

    #[test]
    fn only_exact_legacy_default_is_migrated() {
        assert!(legacy_server("https://app.tyrosec.com:8443"));
        assert!(legacy_server("https://app.tyrosec.com:8443/"));
        for s in ["https://ingest.tyrosec.com", "https://app.tyrosec.com", "https://app.tyrosec.com:8444",
            "http://app.tyrosec.com:8443", "https://ingest.example.org:8443", "https://localhost:8443", ""] {
            assert!(!legacy_server(s), "{s}");
        }
        assert!(!legacy_server(SERVER_DEFAULT));
    }

    /// 0.9.14: configurations without `weblogs` keep loading; the list survives saving, an empty list is not written
    #[test]
    fn weblogs_default_and_round_trip() {
        let mut c: AgentConfig = toml::from_str("server = \"https://ingest.example.org\"\nactions = [\"block_ip\"]\n").unwrap();
        assert!(c.weblogs.is_empty());
        assert!(!toml::to_string_pretty(&c).unwrap().contains("weblogs"));
        c.weblogs = vec!["/opt/web/logs/access_log".into()];
        let back: AgentConfig = toml::from_str(&toml::to_string_pretty(&c).unwrap()).unwrap();
        assert_eq!(back.weblogs, vec!["/opt/web/logs/access_log".to_string()]);
        assert_eq!(back.actions, vec!["block_ip".to_string()]);
    }

    /// 0.9.21: both counters default on and are not written while on
    #[test]
    fn web_stats_and_net_counters_default_on() {
        let c: AgentConfig = toml::from_str("server = \"https://ingest.example.org\"
").unwrap();
        assert!(c.web_stats && c.net_counters);
        let t = toml::to_string_pretty(&c).unwrap();
        assert!(!t.contains("web_stats") && !t.contains("net_counters"), "{t}");
        let c: AgentConfig = toml::from_str("server = \"https://ingest.example.org\"
web_stats = false
net_counters = false
").unwrap();
        assert!(!c.web_stats && !c.net_counters);
        let t = toml::to_string_pretty(&c).unwrap();
        assert!(t.contains("web_stats = false") && t.contains("net_counters = false"), "{t}");
    }

    /// 0.9.20 trial: `web_oss` is off and `web_oss_groups` empty (= safe default groups) unless set by hand; neither is written when unset
    #[test]
    fn web_oss_defaults_and_groups() {
        let c: AgentConfig = toml::from_str("server = \"https://ingest.example.org\"\n").unwrap();
        assert!(!c.web_oss && c.web_oss_groups.is_empty());
        let t = toml::to_string_pretty(&c).unwrap();
        assert!(!t.contains("web_oss"), "{t}");
        let c: AgentConfig = toml::from_str("server = \"https://ingest.example.org\"\nweb_oss = true\nweb_oss_groups = [\"xss\", \"sqli\"]\n").unwrap();
        assert!(c.web_oss);
        assert_eq!(c.web_oss_groups, vec!["xss".to_string(), "sqli".to_string()]);
        let back: AgentConfig = toml::from_str(&toml::to_string_pretty(&c).unwrap()).unwrap();
        assert_eq!(back.web_oss_groups, c.web_oss_groups);
    }
}
