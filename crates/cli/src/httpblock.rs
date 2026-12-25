//! HTTP block (`block_http`, blocking plan S2 preparation, 2026-12-19): temporary block of an attacker address for web
//! traffic only (TCP 80/443, UDP 443 for HTTP/3), set by the central server after an HTTP detection.
//!
//! Differences to `block_ip` (which stays untouched):
//! - **only the web ports** – SSH, mail and everything else of the same address keep working (shared/NAT addresses),
//! - IPv6 is blocked as the whole **/64** (an attacker changes the interface part for free),
//! - its own sets `web4`/`web6` and chains in the agent's own table `inet tyrosec` (never touches other tables, ufw,
//!   firewalld or Docker); the built-in timeout of the sets ends every block even when the agent is gone,
//! - optional second chain in the `prerouting` hook (priority -150, before Docker's DNAT): ports published by Docker never
//!   reach the `input` hook; needs `http_block_docker = true` and a lab proof first,
//! - **three local switches**, all off by default: the action `block_http` must be enabled locally
//!   (`tyrosecd actions enable block_http`); without `http_block_enforce = true` in agent.toml the agent only answers
//!   "shadow: would block ..." and changes nothing (dry run); `tyrosecd actions disable block_http` lifts all,
//! - without nftables nothing is blocked (capability `none`/`iptables`: report only, fail-open).
//!
//! SECURITY-CRITICAL (review marks): `check_request` (what is never blocked), `net_of` (prefix), `apply`/`lift` (firewall),
//! the trust rule in `Params::parse` (an address whose origin is `unknown_proxy` is refused here a second time).

use std::net::{IpAddr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, RwLock};

use tyrosd_proto as pb;
use tyrosd_source_weblog::clientip::Net;
use tyrosd_transport::AgentConfig;

pub const KIND: &str = "block_http";
pub const WEB_PORTS: [u16; 2] = [80, 443];
/// attack types the agent accepts (the central server's matrix; flood, admin actions, downloads and low confidence never)
pub const ATTACKS: [&str; 8] = ["sqli", "rce", "log4shell", "traversal", "webshell_access", "login_bruteforce", "scanner", "decoy"];
/// at most this many active HTTP blocks (nft sets stay small), and at most this many new ones per hour (flood stop)
pub const MAX_ACTIVE: usize = 500;
pub const MAX_PER_HOUR: usize = 100;
const MIN_SECS: u32 = 60;

#[derive(Clone, Default)]
struct Settings {
    enabled: bool,
    enforce: bool,
    docker: bool,
    max_days: u32,
    allow: Vec<Net>,
}

static SETTINGS: RwLock<Option<Settings>> = RwLock::new(None);

fn settings() -> Settings {
    SETTINGS.read().unwrap_or_else(|e| e.into_inner()).clone().unwrap_or(Settings { max_days: 7, ..Default::default() })
}

/// Read the local switches from agent.toml (called whenever the enabled actions are read, i.e. on every heartbeat)
pub fn configure(c: &AgentConfig) {
    let s = Settings {
        enabled: c.actions.iter().any(|a| a == KIND),
        enforce: c.http_block_enforce,
        docker: c.http_block_docker,
        max_days: c.max_block_days.clamp(1, 30),
        allow: c.block_allow.iter().filter_map(|s| Net::parse(s)).take(256).collect(),
    };
    *SETTINGS.write().unwrap_or_else(|e| e.into_inner()) = Some(s);
}

/// Parameters of the action (JSON from the central server)
#[derive(Debug, PartialEq)]
pub struct Params {
    pub attack: String,
    pub conf: String,
    /// real attacker address (IPv6: the action's `ip` is only the base of the /64); None = older central server
    pub addr: Option<IpAddr>,
}

impl Params {
    pub fn parse(json: &str) -> Result<Params, String> {
        let v: serde_json::Value = serde_json::from_str(json).map_err(|_| "params missing or not valid JSON".to_string())?;
        let attack = v["attack"].as_str().unwrap_or("");
        if !ATTACKS.contains(&attack) {
            return Err(format!("attack type \"{}\" is not blocked over HTTP", attack.chars().take(30).collect::<String>()));
        }
        // second line of defence behind the central server: an address that is only the proxy in front of the client
        match v["trust"].as_str().unwrap_or("") {
            "peer" | "resolved" => {}
            t => return Err(format!("client address not trusted (origin \"{}\") – not blocked", t.chars().take(20).collect::<String>())),
        }
        if v["scope"].as_str().is_some_and(|s| s != "web") {
            return Err("only scope \"web\" is supported".into());
        }
        let addr = match v["addr"].as_str() {
            None | Some("") => None,
            Some(t) => Some(t.trim().parse::<IpAddr>().map_err(|_| "params.addr is not a valid IP address".to_string())?),
        };
        Ok(Params { attack: attack.to_string(), conf: v["conf"].as_str().unwrap_or("").chars().take(12).collect(), addr })
    }
}

/// The network that is blocked for `ip`: IPv4 single address, IPv6 the /64 of the address (canonical form)
pub fn net_of(ip: &IpAddr) -> String {
    match ip.to_canonical() {
        IpAddr::V4(v) => v.to_string(),
        IpAddr::V6(v) => format!("{}/64", Ipv6Addr::from(u128::from(v) & !((1u128 << 64) - 1))),
    }
}

/// Seconds actually used: at least a minute, at most `max_days` (a permanent block is refused – it is a manual decision)
pub fn clamp_secs(secs: u32, max_days: u32) -> Result<u32, String> {
    if secs == 0 {
        return Err("a permanent HTTP block is not set automatically".into());
    }
    Ok(secs.clamp(MIN_SECS, max_days.clamp(1, 30) * 86400))
}

/// Search-engine check of the real action (in the lab test binary DNS is switched off: the lab has no resolver, 'unclear' would refuse everything)
fn crawler_check(ip: &IpAddr) -> crate::crawler::Verdict {
    #[cfg(test)]
    if LAB_NO_DNS.load(std::sync::atomic::Ordering::Relaxed) {
        return crate::crawler::Verdict::Refuted;
    }
    crate::crawler::verdict(ip)
}

#[cfg(test)]
static LAB_NO_DNS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Everything that makes an address unblockable (SECURITY-CRITICAL): local/private/central/resolver/admin addresses
/// (including a whole IPv6 /64 that contains an admin address), the local allowlist and an address that looks like a proxy.
///
/// `ip` is the base address of the action (IPv6: base of the /64), `addr` the real attacker address when the central server
/// sent it. Every protection runs against BOTH, and an allowlist entry anywhere inside the /64 protects the whole /64
/// (a /64 block hits every neighbour). `crawler` is the search-engine check (injectable for tests); "unclear" never blocks.
fn check_request(ip: &IpAddr, addr: Option<IpAddr>, data_dir: &str, central_host: &str, set: &Settings, crawler: &dyn Fn(&IpAddr) -> crate::crawler::Verdict) -> Result<(), String> {
    let ip = ip.to_canonical();
    let addr = addr.map(|a| a.to_canonical());
    let mut who = vec![ip];
    if let Some(a) = addr {
        if net_of(&a) != net_of(&ip) {
            return Err("params.addr does not belong to the blocked network – not blocked".into());
        }
        if a != ip {
            who.push(a);
        }
    }
    for w in &who {
        crate::actions::blockable_pub(w, central_host)?;
    }
    // allowlist: any entry that overlaps the blocked network (single address or the whole /64) protects it
    let blocked_net = Net::parse(&net_of(&ip));
    if set.allow.iter().any(|n| who.iter().any(|w| n.contains(*w)) || (ip.is_ipv6() && blocked_net.is_some_and(|b| n.overlaps(&b)))) {
        return Err("this address (or its IPv6 /64) is on the local allowlist (block_allow) – not blocked".into());
    }
    for w in &who {
        if let Some(why) = crate::keepout::reason(w, data_dir) {
            return Err(why.into());
        }
    }
    // a /64 block also hits every neighbour in it: no admin address inside the prefix
    if ip.is_ipv6() {
        if let Some(n) = blocked_net {
            if crate::keepout::admin_ips(data_dir).iter().any(|a| n.contains(*a)) {
                return Err("an admin address lies in the same IPv6 /64 – not blocked (lockout protection)".into());
            }
        }
    }
    // the operator's own exposure check (outside_probe_ips), proxy-like sources and verified search engines (reverse + forward lookup)
    for w in &who {
        if tyrosd_source_weblog::outside::probe_ip(&w.to_string()) {
            return Err("this address is the operator's own exposure check (outside_probe_ips) – not blocked".into());
        }
        if let Some(why) = tyrosd_source_weblog::share::proxy_like(w) {
            return Err(why);
        }
        match crawler(w) {
            crate::crawler::Verdict::Confirmed => return Err("this address is a verified search-engine crawler – not blocked".into()),
            crate::crawler::Verdict::Unclear => return Err("the search-engine check was inconclusive (DNS problem) – not blocked (unknown = protected)".into()),
            crate::crawler::Verdict::Refuted => {}
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------------------------------
// firewall

const SETUP4: &str = "add table inet tyrosec; \
    add set inet tyrosec web4 { type ipv4_addr; flags timeout; }; \
    add chain inet tyrosec web_input { type filter hook input priority -4; policy accept; }";
const SETUP6: &str = "add set inet tyrosec web6 { type ipv6_addr; flags interval,timeout; }";
const SETUP_PRE: &str = "add chain inet tyrosec web_pre { type filter hook prerouting priority -150; policy accept; }";

fn rules(chain: &str, v6: bool) -> String {
    let (m, set) = if v6 { ("ip6", "web6") } else { ("ip", "web4") };
    // 0.9.21: `counter` before `drop` (packets blocked by the HTTP block), unless the counters are switched off
    let c = if tyrosd_metrics::netcnt::enabled() { "counter " } else { "" };
    format!(
        "add rule inet tyrosec {chain} tcp dport {{ 80, 443 }} {m} saddr @{set} {c}drop; add rule inet tyrosec {chain} udp dport 443 {m} saddr @{set} {c}drop"
    )
}

/// 0.9.21: the rules of a chain written by an older agent have no counter: replace them in ONE nft call (a single transaction, only this
/// own chain is flushed, the sets keep every block). `v6`: also the IPv6 rules.
fn migrate_chain(chain: &str, v6: bool) -> String {
    let mut s = format!("flush chain inet tyrosec {chain}; {}", rules(chain, false));
    if v6 {
        s.push_str("; ");
        s.push_str(&rules(chain, true));
    }
    s
}

/// a drop rule of the HTTP block without `counter` (older agent, or the v6 rules were added later than the v4 ones)
fn uncounted(chain_text: &str) -> bool {
    chain_text.lines().any(|l| l.contains("@web") && l.contains("drop") && !l.contains("counter"))
}

fn list_chain(chain: &str) -> String {
    std::process::Command::new("nft")
        .args(["list", "chain", "inet", "tyrosec", chain])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default()
}

/// Table, sets, chains and drop rules exist (idempotent; v6 optional – old nft versions without prefix sets only lose IPv6)
fn nft_ready(docker: bool) -> Result<bool, String> {
    crate::actions::run_pub("nft", &[SETUP4])?;
    let c = list_chain("web_input");
    if !c.contains("@web4") {
        crate::actions::run_pub("nft", &[&rules("web_input", false)])?;
    }
    let v6 = crate::actions::run_pub("nft", &[SETUP6]).is_ok();
    let c = list_chain("web_input");
    let mut c = c;
    if v6 && !c.contains("@web6") {
        crate::actions::run_pub("nft", &[&rules("web_input", true)])?;
        c = list_chain("web_input");
    }
    // each rule is checked (new v6 rules carry a counter, old v4 rules may not)
    if tyrosd_metrics::netcnt::enabled() && uncounted(&c) {
        let _ = crate::actions::run_pub("nft", &[&migrate_chain("web_input", c.contains("@web6"))]);
    }
    if docker {
        crate::actions::run_pub("nft", &[SETUP_PRE])?;
        let p = list_chain("web_pre");
        if !p.contains("@web4") {
            crate::actions::run_pub("nft", &[&rules("web_pre", false)])?;
        }
        let mut p = p;
        if v6 && !p.contains("@web6") {
            crate::actions::run_pub("nft", &[&rules("web_pre", true)])?;
            p = list_chain("web_pre");
        }
        if tyrosd_metrics::netcnt::enabled() && uncounted(&p) {
            let _ = crate::actions::run_pub("nft", &[&migrate_chain("web_pre", p.contains("@web6"))]);
        }
    }
    Ok(v6)
}

fn set_of(net: &str) -> &'static str {
    if net.contains(':') {
        "web6"
    } else {
        "web4"
    }
}

/// Replace/add an element with the new timeout (`add` alone keeps the old timeout of an existing element)
fn element_cmd(net: &str, secs: u32) -> String {
    let set = set_of(net);
    format!("add element inet tyrosec {set} {{ {net} }}; delete element inet tyrosec {set} {{ {net} }}; add element inet tyrosec {set} {{ {net} timeout {secs}s }}")
}

fn apply(net: &str, secs: u32, docker: bool) -> Result<(), String> {
    let v6 = nft_ready(docker)?;
    if net.contains(':') && !v6 {
        return Err("this nftables version has no IPv6 prefix sets – IPv6 is not blocked".into());
    }
    crate::actions::run_pub("nft", &[&element_cmd(net, secs)])
}

fn remove(net: &str) {
    let set = set_of(net);
    let _ = crate::actions::run_pub("nft", &[&format!("delete element inet tyrosec {set} {{ {net} }}")]);
}

// ---------------------------------------------------------------------------------------------------------------------
// persistence (own file, own lock – `blocks.json` of block_ip stays untouched)

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, PartialEq)]
struct Entry {
    net: String,
    until: i64,
    at: i64,
    attack: String,
}

static LOCK: Mutex<()> = Mutex::new(());

fn file(data_dir: &str) -> PathBuf {
    Path::new(data_dir).join("http_blocks.json")
}
fn load(data_dir: &str) -> Vec<Entry> {
    std::fs::read(file(data_dir)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}
fn save(data_dir: &str, v: &[Entry]) {
    crate::actions::write_private_pub(&file(data_dir), &serde_json::to_vec(v).unwrap_or_default());
}

/// "shadow" answers counted since the start (shown in the inventory)
static SHADOW_N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Capability of this host: `nft` (blocking possible), `iptables` (only iptables: report only), `none`
pub fn capability() -> &'static str {
    if crate::actions::have_pub("nft") {
        "nft"
    } else if crate::actions::have_pub("iptables") || crate::actions::have_pub("ip6tables") {
        "iptables"
    } else {
        "none"
    }
}

/// Status for the inventory (`agent.http_block`): the central server shows "report only" without the capability
pub fn status(data_dir: &str) -> serde_json::Value {
    let s = settings();
    let now = crate::actions::now_s_pub();
    let active = load(data_dir).iter().filter(|e| e.until > now).count();
    serde_json::json!({
        "mode": if !s.enabled { "off" } else if s.enforce { "enforce" } else { "shadow" },
        "capability": capability(),
        // true only with nftables: iptables-only hosts are not supported for blocking (the central server must not offer "block")
        "can_enforce": capability() == "nft",
        "ports": WEB_PORTS,
        "docker": s.docker,
        "active": active,
        "shadow_answers": SHADOW_N.load(std::sync::atomic::Ordering::Relaxed),
        "max_days": s.max_days,
    })
}

/// The action `block_http` → result message. Shadow mode checks everything and changes nothing.
pub fn block(a: &pb::Action, data_dir: &str, central_host: &str) -> Result<String, String> {
    let set = settings();
    let params = Params::parse(&a.params)?;
    let ip: IpAddr = a.ip.trim().parse().map_err(|_| "not a valid IP address".to_string())?;
    let ip = ip.to_canonical();
    check_request(&ip, params.addr, data_dir, central_host, &set, &crawler_check)?;
    let secs = clamp_secs(a.duration_s, set.max_days)?;
    if capability() != "nft" {
        return Err(format!("HTTP block needs nftables (capability: {}) – report only", capability()));
    }
    let net = net_of(&ip);
    let dur = if secs < 3600 { format!("{} min", secs.div_ceil(60)) } else { format!("{} h", (secs + 1800) / 3600) };
    if !set.enforce {
        SHADOW_N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        return Ok(format!("shadow: would block {net} on ports 80/443 for {dur} ({})", params.attack));
    }
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let now = crate::actions::now_s_pub();
    let mut list: Vec<Entry> = load(data_dir).into_iter().filter(|e| e.until > now).collect();
    let renew = list.iter().any(|e| e.net == net);
    if !renew {
        if list.len() >= MAX_ACTIVE {
            return Err(format!("HTTP block list full ({MAX_ACTIVE}) – not blocked; blocks expire on their own"));
        }
        if list.iter().filter(|e| e.at > now - 3600).count() >= MAX_PER_HOUR {
            return Err(format!("more than {MAX_PER_HOUR} new HTTP blocks in an hour – stopped (flood protection)"));
        }
    }
    apply(&net, secs, set.docker)?;
    list.retain(|e| e.net != net);
    list.push(Entry { net: net.clone(), until: now + secs as i64, at: now, attack: params.attack.clone() });
    save(data_dir, &list);
    Ok(format!("{net} blocked (nftables, ports 80/443{}, {dur}, {})", if set.docker { " + prerouting" } else { "" }, params.attack))
}

/// `unblock_ip` also lifts a web block of this address (/64 for IPv6)
pub fn unblock(ip: &str, data_dir: &str) {
    let Ok(ip) = ip.trim().parse::<IpAddr>() else { return };
    let net = net_of(&ip);
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let list = load(data_dir);
    if list.iter().any(|e| e.net == net) {
        remove(&net);
        let rest: Vec<Entry> = list.into_iter().filter(|e| e.net != net).collect();
        save(data_dir, &rest);
    }
}

/// Lift every HTTP block (action disabled locally, safe mode, switched back to shadow)
pub fn lift(data_dir: &str) -> usize {
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let list = load(data_dir);
    for e in &list {
        remove(&e.net);
    }
    if !list.is_empty() {
        save(data_dir, &[]);
    }
    list.len()
}

/// At start/after a reboot: put still valid blocks back (the sets are empty then), drop expired ones
pub fn maintain(data_dir: &str, reapply: bool) {
    if tyrosd_core::safemode::active() {
        return;
    }
    let set = settings();
    // switched back to shadow (http_block_enforce = false): lift at once, at start AND in operation (heartbeat), not only after a restart
    if !set.enforce {
        if !load(data_dir).is_empty() {
            lift(data_dir);
        }
        return;
    }
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let now = crate::actions::now_s_pub();
    let all = load(data_dir);
    if all.is_empty() {
        return; // nothing to do (the usual case: no file is read/written again)
    }
    let keep: Vec<Entry> = all.iter().filter(|e| e.until > now).cloned().collect();
    if reapply && !keep.is_empty() && capability() == "nft" {
        for e in &keep {
            let _ = apply(&e.net, (e.until - now).max(1) as u32, set.docker);
        }
    }
    if keep.len() != all.len() {
        save(data_dir, &keep);
    }
}

/// Safe mode on → lift; off → restore (like block_ip)
pub fn on_safe_mode(data_dir: &str, on: bool) {
    if on {
        let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        for e in load(data_dir) {
            remove(&e.net);
        }
    } else {
        maintain(data_dir, true);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refuted(_: &IpAddr) -> crate::crawler::Verdict {
        crate::crawler::Verdict::Refuted
    }

    fn set(enforce: bool) -> Settings {
        Settings { enabled: true, enforce, docker: false, max_days: 7, allow: vec![Net::parse("198.51.100.0/24").unwrap()] }
    }

    #[test]
    fn prefix_of_ipv6_is_the_64() {
        assert_eq!(net_of(&"2001:db8:1:2:aaaa:bbbb:cccc:dddd".parse().unwrap()), "2001:db8:1:2::/64");
        assert_eq!(net_of(&"203.0.113.9".parse().unwrap()), "203.0.113.9");
        // IPv4-mapped IPv6 is the IPv4 address
        assert_eq!(net_of(&"::ffff:203.0.113.9".parse().unwrap()), "203.0.113.9");
    }

    #[test]
    fn params_need_an_allowed_attack_and_a_trusted_origin() {
        let ok = Params::parse(r#"{"scope":"web","attack":"sqli","conf":"high","trust":"peer"}"#).unwrap();
        assert_eq!((ok.attack.as_str(), ok.conf.as_str()), ("sqli", "high"));
        assert!(Params::parse(r#"{"attack":"rce","trust":"resolved"}"#).is_ok());
        for bad in [
            "", "not json", r#"{}"#, r#"{"attack":"flood","trust":"peer"}"#, r#"{"attack":"admin_action","trust":"peer"}"#,
            r#"{"attack":"sqli"}"#, r#"{"attack":"sqli","trust":"unknown_proxy"}"#, r#"{"attack":"sqli","trust":"unknown"}"#,
            r#"{"attack":"sqli","trust":"peer","scope":"all"}"#,
        ] {
            assert!(Params::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn duration_is_clamped_and_never_permanent() {
        assert!(clamp_secs(0, 7).is_err());
        assert_eq!(clamp_secs(5, 7), Ok(60));
        assert_eq!(clamp_secs(3600, 7), Ok(3600));
        assert_eq!(clamp_secs(30 * 86400, 7), Ok(7 * 86400));
        assert_eq!(clamp_secs(u32::MAX, 0), Ok(86400)); // max_days is at least 1
        assert_eq!(clamp_secs(u32::MAX, 99), Ok(30 * 86400));
    }

    #[test]
    fn never_blocked_addresses() {
        let d = std::env::temp_dir().join(format!("tyrosd-httpblock-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let dd = d.to_str().unwrap();
        let s = set(true);
        for ip in ["10.1.2.3", "192.168.0.7", "127.0.0.1", "100.64.1.1", "169.254.1.1", "::1", "fd00::5", "fe80::1", "::ffff:10.0.0.1", "198.51.100.77"] {
            assert!(check_request(&ip.parse().unwrap(), None, dd, "localhost.invalid", &s, &refuted).is_err(), "{ip}");
        }
        // well-known resolver
        assert!(check_request(&"1.1.1.1".parse().unwrap(), None, dd, "localhost.invalid", &s, &refuted).is_err());
        // an ordinary public address passes
        assert!(check_request(&"203.0.113.77".parse().unwrap(), None, dd, "localhost.invalid", &s, &refuted).is_ok());
        assert!(check_request(&"2001:db8:7::1".parse().unwrap(), None, dd, "localhost.invalid", &s, &refuted).is_ok());
        let _ = std::fs::remove_dir_all(&d);
    }

    fn tmpdir(n: &str) -> String {
        let d = std::env::temp_dir().join(format!("tyrosd-httpblock-{n}-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        d.to_str().unwrap().to_string()
    }

    #[test]
    fn allowlist_entry_inside_the_64_protects_the_whole_64_and_the_real_address_is_checked() {
        let dd = tmpdir("v6");
        let mut s = set(true);
        s.allow.push(Net::parse("2001:db8:7:1::99/128").unwrap());
        let base: IpAddr = "2001:db8:7:1::".parse().unwrap();
        let real: IpAddr = "2001:db8:7:1::99".parse().unwrap();
        let other: IpAddr = "2001:db8:7:1::1234".parse().unwrap();
        // before the fix only the base address was looked at: the real address on the allowlist was not seen
        assert!(check_request(&base, Some(real), &dd, "localhost.invalid", &s, &refuted).is_err());
        // another attacker address of the same /64: the allowlisted neighbour protects the whole /64
        assert!(check_request(&base, Some(other), &dd, "localhost.invalid", &s, &refuted).is_err());
        // an unrelated /64 passes; an address outside the blocked /64 in params.addr is refused
        let b2: IpAddr = "2001:db8:7:2::".parse().unwrap();
        assert!(check_request(&b2, Some("2001:db8:7:2::5".parse().unwrap()), &dd, "localhost.invalid", &s, &refuted).is_ok());
        assert!(check_request(&b2, Some(other), &dd, "localhost.invalid", &s, &refuted).is_err());
        // crawler check against the REAL address: confirmed or unclear -> not blocked
        let only_real = |a: &IpAddr| if *a == "2001:db8:7:2::5".parse::<IpAddr>().unwrap() { crate::crawler::Verdict::Confirmed } else { crate::crawler::Verdict::Refuted };
        assert!(check_request(&b2, Some("2001:db8:7:2::5".parse().unwrap()), &dd, "localhost.invalid", &s, &only_real).is_err());
        let _ = std::fs::remove_dir_all(&dd);
    }

    #[test]
    fn dns_outage_means_not_blocked() {
        let dd = tmpdir("dns");
        let s = set(true);
        let down = |_: &IpAddr| crate::crawler::Verdict::Unclear;
        let ip: IpAddr = "203.0.113.77".parse().unwrap();
        let e = check_request(&ip, None, &dd, "localhost.invalid", &s, &down).unwrap_err();
        assert!(e.contains("inconclusive"), "{e}");
        assert!(check_request(&ip, None, &dd, "localhost.invalid", &s, &refuted).is_ok());
        let _ = std::fs::remove_dir_all(&dd);
    }

    #[test]
    fn params_addr_is_parsed() {
        let p = Params::parse(r#"{"attack":"sqli","trust":"peer","addr":"2001:db8:7:1::99"}"#).unwrap();
        assert_eq!(p.addr, Some("2001:db8:7:1::99".parse().unwrap()));
        assert!(Params::parse(r#"{"attack":"sqli","trust":"peer","addr":"nonsense"}"#).is_err());
        assert_eq!(Params::parse(r#"{"attack":"sqli","trust":"peer"}"#).unwrap().addr, None);
    }

    #[test]
    fn switching_back_to_shadow_lifts_in_operation() {
        let dd = tmpdir("l1");
        save(&dd, &[Entry { net: "203.0.113.9".into(), until: i64::MAX, at: 1, attack: "rce".into() }]);
        *SETTINGS.write().unwrap() = Some(set(false));
        maintain(&dd, false); // heartbeat, not the start
        assert!(load(&dd).is_empty());
        *SETTINGS.write().unwrap() = None;
        let _ = std::fs::remove_dir_all(&dd);
    }

    #[test]
    fn nft_commands_are_scoped_to_the_web_ports_in_the_own_table() {
        let r = rules("web_input", false);
        assert!(r.contains("tcp dport { 80, 443 } ip saddr @web4 counter drop") && r.contains("udp dport 443 ip saddr @web4 counter drop"));
        assert!(rules("web_pre", true).contains("ip6 saddr @web6 counter drop"));
        // 0.9.21 migration of old rules: one call, only the own chain is flushed, the web ports stay the only scope
        let m = migrate_chain("web_input", true);
        assert!(m.starts_with("flush chain inet tyrosec web_input; add rule inet tyrosec web_input tcp dport { 80, 443 } ip saddr @web4 counter drop"), "{m}");
        assert_eq!(m.matches("flush").count(), 1);
        assert!(m.contains("ip6 saddr @web6 counter drop") && !m.contains("web_pre"));
        assert!(element_cmd("203.0.113.9", 3600).ends_with("add element inet tyrosec web4 { 203.0.113.9 timeout 3600s }"));
        assert!(element_cmd("2001:db8:1:2::/64", 60).contains("web6 { 2001:db8:1:2::/64 timeout 60s }"));
        // nothing outside the own table, no flush, no input-wide drop
        for c in [SETUP4, SETUP6, SETUP_PRE, &r] {
            assert!(!c.contains("flush") && !c.contains("delete table") && !c.contains("filter input"), "{c}");
        }
        assert!(SETUP_PRE.contains("hook prerouting priority -150"));
        // each rule is checked: v4 without counter next to v6 with counter must still be migrated
        let mixed = "chain web_input {
	tcp dport { 80, 443 } ip saddr @web4 drop
	tcp dport { 80, 443 } ip6 saddr @web6 counter packets 0 bytes 0 drop
}";
        assert!(uncounted(mixed));
        assert!(!uncounted("tcp dport { 80, 443 } ip saddr @web4 counter packets 3 bytes 9 drop
"));
        assert!(!uncounted(""));
    }

    #[test]
    fn shadow_mode_changes_nothing_but_answers() {
        // needs nft only for the capability check: skip where it is missing (the answer then is the capability error)
        let d = std::env::temp_dir().join(format!("tyrosd-httpblock-s-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let dd = d.to_str().unwrap().to_string();
        *SETTINGS.write().unwrap() = Some(set(false));
        let a = pb::Action { kind: KIND.into(), ip: "203.0.113.50".into(), duration_s: 3600, params: r#"{"attack":"sqli","trust":"peer"}"#.into(), ..Default::default() };
        let r = block(&a, &dd, "localhost.invalid");
        match capability() {
            "nft" => assert!(r.unwrap().starts_with("shadow: would block 203.0.113.50 on ports 80/443 for 1 h"), "shadow"),
            _ => assert!(r.unwrap_err().contains("needs nftables")),
        }
        assert!(load(&dd).is_empty(), "shadow writes no block");
        *SETTINGS.write().unwrap() = None;
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn entries_round_trip_and_unblock_is_scoped_to_the_net() {
        let d = std::env::temp_dir().join(format!("tyrosd-httpblock-f-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let dd = d.to_str().unwrap();
        let e = vec![
            Entry { net: "2001:db8:1:2::/64".into(), until: i64::MAX, at: 1, attack: "sqli".into() },
            Entry { net: "203.0.113.9".into(), until: i64::MAX, at: 1, attack: "rce".into() },
        ];
        save(dd, &e);
        assert_eq!(load(dd), e);
        // unblock of an address inside the /64 removes exactly that net (nft calls fail silently without nft)
        unblock("2001:db8:1:2:9::7", dd);
        assert_eq!(load(dd).iter().map(|x| x.net.as_str()).collect::<Vec<_>>(), vec!["203.0.113.9"]);
        assert_eq!(lift(dd), 1);
        assert!(load(dd).is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// LAB ONLY (ignored): drives the real firewall code in a lab network namespace from `ci/local/lab/http-block/run.sh`.
    /// Never run on a host: `cargo test -- --ignored lab_ctl` needs `LAB_NETNS_OK=1`, which only the lab container sets.
    /// `LAB_CMD`: `block IP SECS` | `unblock IP` | `maintain` | `lift` | `status`; `LAB_DOCKER=1` adds the prerouting chain.
    #[test]
    #[ignore]
    fn lab_ctl() {
        assert_eq!(std::env::var("LAB_NETNS_OK").as_deref(), Ok("1"), "lab only");
        let dd = std::env::var("LAB_DATA").unwrap_or_else(|_| "/tmp/lab-data".into());
        std::fs::create_dir_all(&dd).unwrap();
        LAB_NO_DNS.store(true, std::sync::atomic::Ordering::Relaxed);
        let mut s = set(true);
        s.docker = std::env::var("LAB_DOCKER").as_deref() == Ok("1");
        s.allow.clear();
        *SETTINGS.write().unwrap() = Some(s);
        let cmd = std::env::var("LAB_CMD").unwrap_or_default();
        let w: Vec<&str> = cmd.split_whitespace().collect();
        match w.as_slice() {
            ["block", ip, secs] => {
                let addr = std::env::var("LAB_ADDR").ok().filter(|a| !a.is_empty()).map(|a| format!(r#","addr":"{a}""#)).unwrap_or_default();
                let a = pb::Action {
                    kind: KIND.into(),
                    ip: ip.to_string(),
                    duration_s: secs.parse().unwrap(),
                    params: format!(r#"{{"scope":"web","attack":"sqli","conf":"high","trust":"peer"{addr}}}"#),
                    ..Default::default()
                };
                println!("LAB-RESULT {:?}", block(&a, &dd, "localhost.invalid"));
            }
            ["unblock", ip] => {
                unblock(ip, &dd);
                println!("LAB-RESULT unblocked");
            }
            ["maintain"] => {
                maintain(&dd, true);
                println!("LAB-RESULT maintained");
            }
            ["lift"] => println!("LAB-RESULT lifted {}", lift(&dd)),
            ["status"] => println!("LAB-RESULT {}", status(&dd)),
            _ => panic!("LAB_CMD?"),
        }
    }
}
