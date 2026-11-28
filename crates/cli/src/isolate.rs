//! M3 – isolate the server (plan 2026-11-28 "active defence"), independent of the hoster: own nftables table
//! `inet tyrosec_iso` (other firewall rules – ufw, firewalld, iptables – stay untouched).
//!
//! - Level 1 (default) "outbound": the server stays reachable (website works), but may only *answer* inbound
//!   connections; new outbound connections only to the central server, DNS resolvers, package sources and admin IPs
//!   → no data exfiltration, no remote control, no spam, no attacks on others.
//! - Level 2 "full": additionally inbound only admin IPs and the central server – website offline.
//!
//! Every isolation has an expiry (default 4 h, max 72 h), enforced by the agent and – in case the agent dies – by a
//! systemd timer. Safe mode lifts it. Local key: `isolate`. Works against attackers without root; root can delete
//! the table – the agent notices within 10 s and reports it.

use std::net::{IpAddr, ToSocketAddrs};
use std::process::Command;
use std::sync::Mutex;
use std::time::Duration;

use tyrosd_proto as pb;

const TABLE: &str = "tyrosec_iso";
static LOCK: Mutex<()> = Mutex::new(());
type Emit = Box<dyn Fn(pb::Detection) + Send + Sync>;
static EMIT: Mutex<Option<Emit>> = Mutex::new(None);

fn now_s() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn state_path(data_dir: &str) -> String {
    format!("{}/isolation.json", data_dir.trim_end_matches('/'))
}

fn load(data_dir: &str) -> Option<serde_json::Value> {
    std::fs::read_to_string(state_path(data_dir)).ok().and_then(|s| serde_json::from_str(&s).ok())
}

fn resolve(host: &str) -> Vec<IpAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return vec![ip];
    }
    format!("{host}:443").to_socket_addrs().map(|a| a.map(|s| s.ip()).collect()).unwrap_or_default()
}

/// DNS resolvers (systemd-resolved: its upstream servers too)
pub fn resolvers() -> Vec<IpAddr> {
    let mut v = Vec::new();
    for f in ["/etc/resolv.conf", "/run/systemd/resolve/resolv.conf"] {
        for l in std::fs::read_to_string(f).unwrap_or_default().lines() {
            if let Some(ip) = l.trim().strip_prefix("nameserver").map(str::trim).and_then(|x| x.parse::<IpAddr>().ok()) {
                v.push(ip);
            }
        }
    }
    v.sort();
    v.dedup();
    v
}

/// Host names of the package sources (apt: sources.list, *.list, *.sources; dnf/yum: baseurl, mirrorlist, metalink)
pub fn package_hosts() -> Vec<String> {
    let mut texts = Vec::new();
    for f in ["/etc/apt/sources.list"] {
        texts.extend(std::fs::read_to_string(f).ok());
    }
    for d in ["/etc/apt/sources.list.d", "/etc/yum.repos.d", "/etc/zypp/repos.d"] {
        if let Ok(rd) = std::fs::read_dir(d) {
            texts.extend(rd.flatten().take(200).filter_map(|e| std::fs::read_to_string(e.path()).ok()));
        }
    }
    let mut hosts = Vec::new();
    for t in texts {
        for l in t.lines().map(str::trim).filter(|l| !l.starts_with('#')) {
            for w in l.split(|c: char| c.is_whitespace() || c == '=') {
                if let Some(rest) = w.strip_prefix("http://").or_else(|| w.strip_prefix("https://")) {
                    let h = rest.split(['/', ':']).next().unwrap_or("");
                    if h.contains('.') && !h.contains('$') {
                        hosts.push(h.to_string());
                    }
                }
            }
        }
    }
    hosts.sort();
    hosts.dedup();
    hosts.truncate(50);
    hosts
}

fn nft(args: &[&str]) -> Result<(), String> {
    let o = Command::new("nft").args(args).output().map_err(|e| format!("nft: {e}"))?;
    if o.status.success() {
        Ok(())
    } else {
        Err(format!("nft {}: {}", args.join(" "), String::from_utf8_lossy(&o.stderr).trim()))
    }
}

fn nft_script(script: &str) -> Result<(), String> {
    use std::io::Write;
    let mut c = Command::new("nft").arg("-f").arg("-").stdin(std::process::Stdio::piped()).stderr(std::process::Stdio::piped()).spawn().map_err(|e| format!("nft: {e}"))?;
    c.stdin.as_mut().ok_or("nft stdin")?.write_all(script.as_bytes()).map_err(|e| e.to_string())?;
    let o = c.wait_with_output().map_err(|e| e.to_string())?;
    if o.status.success() {
        Ok(())
    } else {
        Err(format!("nft: {}", String::from_utf8_lossy(&o.stderr).trim()))
    }
}

fn set_elems(ips: &[IpAddr], v4: bool) -> String {
    let v: Vec<String> = ips.iter().filter(|i| i.is_ipv4() == v4).map(|i| i.to_string()).collect();
    if v.is_empty() { String::new() } else { format!(" elements = {{ {} }}", v.join(", ")) }
}

/// nftables script of an isolation (level 1 = outbound, 2 = full)
pub fn script(level: u8, allow_out: &[IpAddr], admin: &[IpAddr]) -> String {
    let input = if level >= 2 {
        "  chain input {\n    type filter hook input priority -20; policy accept;\n    iif \"lo\" accept\n    ct direction reply accept\n    ip saddr @admin4 accept\n    ip6 saddr @admin6 accept\n    ip saddr @allow4 accept\n    ip6 saddr @allow6 accept\n    counter drop\n  }\n"
    } else {
        ""
    };
    format!(
        "table inet {TABLE} {{\n  set allow4 {{ type ipv4_addr;{} }}\n  set allow6 {{ type ipv6_addr;{} }}\n  set admin4 {{ type ipv4_addr;{} }}\n  set admin6 {{ type ipv6_addr;{} }}\n  chain output {{\n    type filter hook output priority -20; policy accept;\n    oif \"lo\" accept\n    ct direction reply accept\n    ip daddr @allow4 accept\n    ip6 daddr @allow6 accept\n    ip daddr @admin4 accept\n    ip6 daddr @admin6 accept\n    counter drop\n  }}\n{input}}}\n",
        set_elems(allow_out, true),
        set_elems(allow_out, false),
        set_elems(admin, true),
        set_elems(admin, false),
    )
}

fn table_present() -> bool {
    Command::new("nft").args(["list", "table", "inet", TABLE]).output().is_ok_and(|o| o.status.success())
}

fn remove_table() {
    let _ = nft(&["delete", "table", "inet", TABLE]);
}

/// Allowed outbound destinations: central server, DNS resolvers, package sources
fn allow_list(central_host: &str) -> Vec<IpAddr> {
    let mut v = resolve(central_host);
    v.extend(resolvers());
    for h in package_hosts() {
        v.extend(resolve(&h));
    }
    v.retain(|i| !i.is_loopback());
    v.sort();
    v.dedup();
    v
}

fn apply(level: u8, central_host: &str, admin: &[IpAddr]) -> Result<(), String> {
    if !std::path::Path::new("/usr/sbin/nft").exists() && Command::new("nft").arg("--version").output().is_err() {
        return Err("nftables (nft) is not installed – isolation not possible".into());
    }
    remove_table();
    nft_script(&script(level, &allow_list(central_host), admin))
}

/// Stop every backup timer of earlier isolations (unit names carry the action id)
fn stop_timers() {
    let _ = Command::new("systemctl").args(["stop", "tyrosec-isolation-expiry*.timer"]).output();
}

/// Backup expiry independent of the agent: systemd timer that deletes the table (if systemd is there). One unit per
/// isolation – with one fixed name a left-over timer made every later one fail silently and lifted the new isolation
/// too early (test report F11). → false if no timer could be set
fn backup_timer(id: u64, secs: u64) -> bool {
    if !std::path::Path::new("/run/systemd/system").is_dir() {
        return false;
    }
    stop_timers();
    Command::new("systemd-run")
        .args(["--unit", &format!("tyrosec-isolation-expiry-{id}"), "--collect", "--quiet", &format!("--on-active={secs}"), "/usr/sbin/nft", "delete", "table", "inet", TABLE])
        .output()
        .is_ok_and(|o| o.status.success())
}

/// `isolate` (params `{"level": 1|2, "duration_s": …, "admin_ips": [...]}`)
pub fn isolate(a: &pb::Action, data_dir: &str, central_host: &str) -> Result<String, String> {
    let p: serde_json::Value = serde_json::from_str(&a.params).unwrap_or_default();
    let level = p["level"].as_u64().unwrap_or(1).clamp(1, 2) as u8;
    let secs = p["duration_s"].as_u64().unwrap_or(4 * 3600).clamp(600, 72 * 3600);
    let mut admin: Vec<IpAddr> = p["admin_ips"].as_array().into_iter().flatten().filter_map(|x| x.as_str()?.parse().ok()).take(50).collect();
    // plus the addresses the server itself knows as admins (open SSH sessions, successful logins) – otherwise an
    // admin who only works via SSH is cut off, including the running session (test report F10)
    let from_central = admin.len();
    admin.extend(crate::keepout::admin_ips(data_dir).into_iter().take(200));
    admin.sort();
    admin.dedup();
    if level >= 2 && admin.is_empty() {
        return Err("Full isolation needs at least one admin IP (otherwise nobody can log in any more)".into());
    }
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    apply(level, central_host, &admin)?;
    let timer = backup_timer(a.id, secs);
    let st = serde_json::json!({ "id": a.id, "level": level, "until": now_s() + secs, "admin_ips": admin, "central": central_host });
    let _ = std::fs::write(state_path(data_dir), st.to_string());
    Ok(format!(
        "Server isolated ({}) for {} – central server, DNS, package sources and admin IPs stay reachable ({} from the control center, {} known on the server)",
        if level >= 2 { "full: inbound only admin IPs" } else { "outbound blocked, website stays reachable" },
        if secs < 3600 { format!("{} min", secs.div_ceil(60)) } else { format!("{} h", (secs + 1800) / 3600) },
        from_central,
        admin.len().saturating_sub(from_central)
    ) + if timer { "" } else { " – WARNING: no backup timer (systemd-run failed); the isolation ends only through the agent" })
}

/// `unisolate`
pub fn unisolate(data_dir: &str) -> Result<String, String> {
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    remove_table();
    stop_timers();
    let _ = std::fs::remove_file(state_path(data_dir));
    Ok("Isolation lifted".into())
}

/// Safe mode on → lift (and forget – the central server decides again)
pub fn on_safe_mode(data_dir: &str, on: bool) {
    if on {
        let _ = unisolate(data_dir);
    }
}

/// After an agent/server restart: restore a still valid isolation (not in safe mode)
pub fn restore_after_start(data_dir: &str) {
    let Some(st) = load(data_dir) else { return };
    let until = st["until"].as_u64().unwrap_or(0);
    if until <= now_s() || tyrosd_core::safemode::active() {
        let _ = unisolate(data_dir);
        return;
    }
    let admin: Vec<IpAddr> = st["admin_ips"].as_array().into_iter().flatten().filter_map(|x| x.as_str()?.parse().ok()).collect();
    let _ = apply(st["level"].as_u64().unwrap_or(1) as u8, st["central"].as_str().unwrap_or(""), &admin);
    backup_timer(st["id"].as_u64().unwrap_or(0), until - now_s());
}

/// Watch every 10 s: expiry, table removed by someone (root) → report and set again
pub fn start_watch(data_dir: &str, emit: impl Fn(pb::Detection) + Send + Sync + 'static) {
    *EMIT.lock().unwrap_or_else(|e| e.into_inner()) = Some(Box::new(emit));
    let dd = data_dir.to_string();
    let _ = std::thread::Builder::new().name("isolation".into()).spawn(move || loop {
        std::thread::sleep(Duration::from_secs(10));
        let Some(st) = load(&dd) else { continue };
        // a few seconds of slack: the backup timer may have removed the table just before the agent noticed
        if st["until"].as_u64().unwrap_or(0) <= now_s() + 15 {
            let _ = unisolate(&dd);
            continue;
        }
        if !table_present() && !tyrosd_core::safemode::active() {
            if let Some(e) = EMIT.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
                e(pb::Detection {
                    rule: "isolation_removed".into(),
                    severity: "critical".into(),
                    title: "Isolation removed on the server".into(),
                    detail: "The firewall table of the isolation was deleted on the server itself – this needs root. The agent sets it again; treat the server as compromised.".into(),
                    key: format!("isolation|{}", st["id"]),
                    ..Default::default()
                });
            }
            let admin: Vec<IpAddr> = st["admin_ips"].as_array().into_iter().flatten().filter_map(|x| x.as_str()?.parse().ok()).collect();
            let _ = apply(st["level"].as_u64().unwrap_or(1) as u8, st["central"].as_str().unwrap_or(""), &admin);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn script_levels() {
        let allow = vec!["203.0.113.10".parse().unwrap(), "2001:db8::1".parse().unwrap()];
        let admin = vec!["198.51.100.7".parse().unwrap()];
        let s1 = script(1, &allow, &admin);
        assert!(s1.contains("table inet tyrosec_iso"));
        assert!(s1.contains("ct direction reply accept"), "answers to inbound connections stay allowed");
        assert!(s1.contains("set allow4 { type ipv4_addr; elements = { 203.0.113.10 } }"));
        assert!(s1.contains("set allow6 { type ipv6_addr; elements = { 2001:db8::1 } }"));
        assert!(!s1.contains("hook input"), "level 1 leaves inbound alone");
        let s2 = script(2, &allow, &admin);
        assert!(s2.contains("hook input") && s2.contains("ip saddr @admin4 accept"));
        assert!(script(1, &[], &[]).contains("set admin4 { type ipv4_addr; }"), "empty sets are valid");
    }

    #[test]
    fn full_isolation_needs_admin_ip() {
        let a = pb::Action { id: 1, kind: "isolate".into(), params: r#"{"level":2}"#.into(), ..Default::default() };
        assert!(isolate(&a, "/tmp", "localhost").unwrap_err().contains("admin IP"));
    }

    #[test]
    fn package_and_resolver_parsing_does_not_panic() {
        let _ = package_hosts();
        let _ = resolvers();
    }
}
