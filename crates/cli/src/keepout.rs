//! Lockout protection (test report F6): addresses the agent never blocks, from **local** knowledge – independent of
//! what the central server believes about the team:
//! - peers of currently established SSH sessions (socket owned by an `sshd*` process),
//! - sources of successful logins in the last 30 days (wtmp, wtmp.1) and of accepted SSH logins in auth.log/secure
//!   (+ .1 – also logins without a terminal, e.g. deploy scripts, which wtmp does not record),
//! - the local network exceptions of the SSH approval.
//! Cached for 60 s (crowd lists can bring hundreds of blocks at once; each lookup scans /proc).

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;

const DAYS: i64 = 30;
const UTMP_SIZE: usize = 384; // glibc x86_64 and aarch64
const USER_PROCESS: i16 = 7;

struct Cache {
    at: i64,
    ips: HashSet<IpAddr>,
    nets: Vec<String>,
}
static CACHE: Mutex<Option<Cache>> = Mutex::new(None);

fn now_s() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

fn refresh(g: &mut Option<Cache>, data_dir: &str) {
    let now = now_s();
    if g.as_ref().map(|c| now - c.at > 60).unwrap_or(true) {
        let mut ips: HashSet<IpAddr> = ssh_peers().into_iter().collect();
        ips.extend(recent_logins(now - DAYS * 86400));
        ips.extend(accepted_ssh());
        *g = Some(Cache { at: now, ips, nets: crate::sshapproval::load(data_dir).allow_nets });
    }
}

/// Locally known admin addresses (open SSH sessions, successful logins) – for the isolation (test report F10)
pub fn admin_ips(data_dir: &str) -> Vec<IpAddr> {
    let mut g = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    refresh(&mut g, data_dir);
    let mut v: Vec<IpAddr> = g.as_ref().map(|c| c.ips.iter().copied().collect()).unwrap_or_default();
    v.sort();
    v
}

/// Why `ip` must not be blocked – or None
pub fn reason(ip: &IpAddr, data_dir: &str) -> Option<&'static str> {
    let mut g = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    refresh(&mut g, data_dir);
    let c = g.as_ref()?;
    if c.ips.contains(ip) {
        return Some("this address has an open SSH session or logged in successfully in the last 30 days – not blocked (lockout protection)");
    }
    if crate::sshapproval::in_nets(&ip.to_string(), &c.nets) {
        return Some("this address is a local exception of the SSH approval – not blocked");
    }
    if is_resolver(ip) {
        return Some("this address is a DNS resolver (of this server or a well-known public one) – a block would also drop its answers and break name resolution");
    }
    None
}

/// Well-known public DNS resolvers (Google, Cloudflare, Quad9, OpenDNS) – never blocked: a block drops every packet from
/// the address, also the answers to the server's own queries
const PUBLIC_RESOLVERS: &[&str] = &[
    "8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "149.112.112.112", "208.67.222.222", "208.67.220.220",
    "2001:4860:4860::8888", "2001:4860:4860::8844", "2606:4700:4700::1111", "2606:4700:4700::1001", "2620:fe::fe", "2620:fe::9",
    "2620:119:35::35", "2620:119:53::53",
];

/// Resolver of this server (resolv.conf, systemd-resolved upstreams) or a well-known public one
fn is_resolver(ip: &IpAddr) -> bool {
    PUBLIC_RESOLVERS.iter().any(|r| r.parse::<IpAddr>().is_ok_and(|r| canonical(r) == *ip)) || crate::isolate::resolvers().into_iter().any(|r| canonical(r) == *ip)
}

/// Peers of established TCP connections of **logged-in** SSH sessions. Only sshd processes whose title names a user
/// and terminal (`sshd: root@pts/0`, `sshd-session: deploy@notty`) count – connections before the login
/// (`[accepted]`, `[net]`, `unknown [priv]`, `[preauth]`) belong to whoever is just trying passwords (test report F12:
/// otherwise every brute-forcer in the middle of an attempt was protected from blocking).
fn ssh_peers() -> Vec<IpAddr> {
    let conns = tyrosd_detect::net::established();
    if conns.is_empty() {
        return Vec::new();
    }
    let inodes = session_sockets();
    conns.into_iter().filter(|c| !c.remote_is_local() && inodes.contains(&c.inode)).map(|c| canonical(c.raddr)).collect()
}

/// Socket inodes held by sshd processes of logged-in sessions
fn session_sockets() -> HashSet<u64> {
    let mut out = HashSet::new();
    let Ok(rd) = std::fs::read_dir("/proc") else { return out };
    for e in rd.flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else { continue };
        let comm = std::fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default();
        if !comm.trim().starts_with("sshd") {
            continue;
        }
        let title = std::fs::read(format!("/proc/{pid}/cmdline")).map(|b| String::from_utf8_lossy(&b).replace('\0', " ")).unwrap_or_default();
        if !logged_in_title(&title) {
            continue;
        }
        let Ok(fds) = std::fs::read_dir(format!("/proc/{pid}/fd")) else { continue };
        for fd in fds.flatten() {
            if let Some(ino) = std::fs::read_link(fd.path()).ok().and_then(|l| l.to_string_lossy().strip_prefix("socket:[")?.strip_suffix(']')?.parse().ok()) {
                out.insert(ino);
            }
        }
    }
    out
}

/// "sshd: root@pts/0", "sshd-session: deploy@notty" → logged in; "sshd: [accepted]", "sshd: unknown [priv]" → not
fn logged_in_title(t: &str) -> bool {
    let t = t.trim();
    let rest = t.strip_prefix("sshd-session:").or_else(|| t.strip_prefix("sshd:")).unwrap_or("").trim();
    let first = rest.split_whitespace().next().unwrap_or("");
    !t.contains("[preauth]") && first.contains('@') && !first.starts_with('@') && !first.ends_with('@')
}

fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v) => v.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v => v,
    }
}

/// Sources of successful logins (USER_PROCESS records) since `since`
fn recent_logins(since: i64) -> Vec<IpAddr> {
    let mut out = Vec::new();
    for f in ["/var/log/wtmp", "/var/log/wtmp.1"] {
        if let Ok(b) = std::fs::read(f) {
            out.extend(parse_wtmp(&b, since));
        }
    }
    out
}

/// "sshd[…]: Accepted publickey for root from 198.51.100.7 port 51234 ssh2" in the classic log files
fn accepted_ssh() -> Vec<IpAddr> {
    use std::io::BufRead;
    let mut out = Vec::new();
    for f in ["/var/log/auth.log", "/var/log/auth.log.1", "/var/log/secure", "/var/log/secure.1"] {
        let Ok(fh) = std::fs::File::open(f) else { continue };
        for l in std::io::BufReader::new(fh).split(b'\n').map_while(Result::ok).take(2_000_000) {
            if let Some(ip) = std::str::from_utf8(&l).ok().and_then(accepted_from) {
                out.push(ip);
            }
        }
    }
    out
}

fn accepted_from(l: &str) -> Option<IpAddr> {
    let i = l.find("sshd")?;
    let rest = &l[i..];
    let a = rest.find(": Accepted ")?;
    let r = &rest[a..];
    let f = r.find(" from ")?;
    r[f + 6..].split(' ').next()?.parse().ok().map(canonical)
}

fn parse_wtmp(b: &[u8], since: i64) -> Vec<IpAddr> {
    let mut out = Vec::new();
    for r in b.chunks_exact(UTMP_SIZE) {
        if i16::from_ne_bytes([r[0], r[1]]) != USER_PROCESS {
            continue;
        }
        let tv = i32::from_ne_bytes(r[340..344].try_into().unwrap()) as i64;
        if tv < since {
            continue;
        }
        let a = &r[348..364];
        let ip = if a[4..16].iter().all(|x| *x == 0) {
            IpAddr::V4(Ipv4Addr::new(a[0], a[1], a[2], a[3]))
        } else {
            let mut o = [0u8; 16];
            o.copy_from_slice(a);
            IpAddr::V6(Ipv6Addr::from(o))
        };
        let ip = canonical(ip);
        if !ip.is_unspecified() {
            out.push(ip);
        } else if let Some(h) = std::str::from_utf8(&r[76..332]).ok().map(|s| s.trim_end_matches('\0')) {
            // old records without address: host field may hold the IP
            if let Ok(p) = h.parse::<IpAddr>() {
                out.push(canonical(p));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(ty: i16, ts: i32, addr: [u8; 4], host: &str) -> Vec<u8> {
        let mut r = vec![0u8; UTMP_SIZE];
        r[0..2].copy_from_slice(&ty.to_ne_bytes());
        r[76..76 + host.len()].copy_from_slice(host.as_bytes());
        r[340..344].copy_from_slice(&ts.to_ne_bytes());
        r[348..352].copy_from_slice(&addr);
        r
    }

    #[test]
    fn resolvers_never_blocked() {
        for r in ["9.9.9.9", "8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"] {
            assert!(is_resolver(&r.parse().unwrap()), "{r}");
        }
        assert!(!is_resolver(&"91.92.93.7".parse().unwrap()));
    }

    #[test]
    fn session_titles() {
        assert!(logged_in_title("sshd: root@pts/0"));
        assert!(logged_in_title("sshd-session: deploy@notty"));
        assert!(logged_in_title("sshd: root@notty "));
        for t in ["sshd: [accepted]", "sshd: [net]", "sshd: unknown [priv]", "sshd: root [priv]", "sshd: unknown [net]",
            "sshd: /usr/sbin/sshd -D [listener] 8 of 10-100 startups", "sshd-session: root [preauth]", "sshd: user@x [preauth]"] {
            assert!(!logged_in_title(t), "{t}");
        }
    }

    #[test]
    fn auth_log_lines() {
        let ok = "2026-11-28T19:40:01.123+00:00 vm sshd[1234]: Accepted publickey for root from 198.51.100.7 port 51234 ssh2: ED25519 SHA256:x";
        assert_eq!(accepted_from(ok), Some("198.51.100.7".parse().unwrap()));
        assert_eq!(accepted_from("Nov 28 19:40:01 vm sshd-session[9]: Accepted password for a from 2001:db8::5 port 2 ssh2"), Some("2001:db8::5".parse().unwrap()));
        assert_eq!(accepted_from("Nov 28 19:40:01 vm sshd[9]: Failed password for root from 198.51.100.8 port 2 ssh2"), None);
        assert_eq!(accepted_from("Nov 28 19:40:01 vm sudo: Accepted from 198.51.100.9"), None);
    }

    #[test]
    fn wtmp_records() {
        let mut b = rec(USER_PROCESS, 2_000, [198, 51, 100, 7], "198.51.100.7");
        b.extend(rec(USER_PROCESS, 500, [198, 51, 100, 8], "")); // too old
        b.extend(rec(8, 2_000, [198, 51, 100, 9], "")); // DEAD_PROCESS
        b.extend(rec(USER_PROCESS, 2_000, [0, 0, 0, 0], "203.0.113.5")); // address only in host field
        b.extend(rec(USER_PROCESS, 2_000, [0, 0, 0, 0], "tty1")); // console
        let ips = parse_wtmp(&b, 1_000);
        assert_eq!(ips, vec!["198.51.100.7".parse::<IpAddr>().unwrap(), "203.0.113.5".parse().unwrap()]);
    }
}
