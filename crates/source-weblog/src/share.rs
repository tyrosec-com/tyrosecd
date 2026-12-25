//! Share of the web requests per client address over the last hour (0.9.12, proxy protection).
//!
//! Behind a load balancer, reverse proxy or CDN every request in the access log carries the address of that proxy.
//! Blocking it would take the whole website offline. Before an IP block is set, the agent asks [`proxy_like`]: an
//! address that sent a large share of all requests of the last hour **and** looks like many clients behind one address
//! (many different paths and user agents, mostly normal answers) is not blocked.
//!
//! Deliberately not "large share" alone: on a small website a single scanner easily makes most of the traffic – it
//! must stay blockable. A scanner hits mostly errors and attack patterns; a proxy forwards mostly ordinary visits.
//!
//! Memory is bounded: at most [`MAX_IPS`] addresses (about 150 bytes each), six 10-minute buckets, distinct paths and
//! user agents estimated with small bitmaps instead of sets.

use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::net::IpAddr;
use std::sync::Mutex;

/// Bucket length and number (6 × 10 min = the last hour)
const BUCKET_S: i64 = 600;
const BUCKETS: usize = 6;
/// at most this many client addresses are tracked
pub const MAX_IPS: usize = 4096;
/// proxy-like only from this many requests in the hour …
pub const MIN_REQUESTS: u64 = 200;
/// … and more than this share (percent) of all requests
pub const MIN_SHARE_PCT: u64 = 20;
/// … from many clients: estimated distinct paths and user agents
const MIN_PATHS: u32 = 20;
const MIN_AGENTS: u32 = 5;
/// … and at most this share (percent) of errors (status ≥ 400) and attack patterns
const MAX_BAD_PCT: u64 = 50;

#[derive(Clone, Copy, Default)]
struct Slot {
    bucket: i64,
    n: u32,
    bad: u32,
    /// ordinary answers that are no visitor proof: POST, login addresses, PHP in upload folders (review N2)
    weak: u32,
}

#[derive(Default)]
struct Client {
    slots: [Slot; BUCKETS],
    /// bitmap of path hashes (linear counting) and of user-agent hashes
    paths: u64,
    agents: u32,
    /// last bucket with a request (bitmaps restart once the hour has passed)
    last: i64,
}

#[derive(Default)]
pub struct Share {
    total: [Slot; BUCKETS],
    clients: HashMap<IpAddr, Client>,
    last_prune: i64,
}

fn h(s: &str) -> u64 {
    let mut x = std::collections::hash_map::DefaultHasher::new();
    s.hash(&mut x);
    x.finish()
}

/// Linear counting: estimated number of distinct values from a bitmap with `bits` bits of which `set` are set
fn estimate(set: u32, bits: u32) -> u32 {
    if set >= bits {
        return bits * 4; // saturated: "many"
    }
    let (m, k) = (bits as f64, set as f64);
    (-m * (1.0 - k / m).ln()).round() as u32
}

fn add(slots: &mut [Slot; BUCKETS], b: i64, bad: bool, weak: bool) {
    let s = &mut slots[(b.rem_euclid(BUCKETS as i64)) as usize];
    if s.bucket != b {
        *s = Slot { bucket: b, n: 0, bad: 0, weak: 0 };
    }
    s.n = s.n.saturating_add(1);
    s.bad = s.bad.saturating_add(bad as u32);
    s.weak = s.weak.saturating_add((weak && !bad) as u32);
}

fn sum(slots: &[Slot; BUCKETS], b: i64) -> (u64, u64) {
    slots.iter().filter(|s| s.bucket > b - BUCKETS as i64 && s.bucket <= b).fold((0, 0), |(n, bad), s| (n + s.n as u64, bad + s.bad as u64))
}

/// IPv4-mapped IPv6 address → IPv4 (same form as the block action uses)
fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v) => v.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    }
}

impl Share {
    /// Count one request at Unix time `now`; `bad`: error answer or attack pattern
    pub fn note(&mut self, ip: &str, path: &str, ua: &str, bad: bool, now: i64) {
        self.note_w(ip, path, ua, bad, false, now)
    }

    /// `weak`: the request is no proof of a visitor (POST, login address, PHP in an upload folder)
    pub fn note_w(&mut self, ip: &str, path: &str, ua: &str, bad: bool, weak: bool, now: i64) {
        let Ok(ip) = ip.parse::<IpAddr>() else { return };
        let ip = canonical(ip);
        let b = now.div_euclid(BUCKET_S);
        add(&mut self.total, b, bad, weak);
        if !self.clients.contains_key(&ip) {
            if self.clients.len() >= MAX_IPS {
                // at most once a minute: forget addresses that are out of the hour or sent only a request or two
                if now - self.last_prune < 60 {
                    return;
                }
                self.last_prune = now;
                self.clients.retain(|_, c| sum(&c.slots, b).0 > 2);
                if self.clients.len() >= MAX_IPS {
                    return; // only counted in the total – heavy senders are in the map long before it fills up
                }
            }
            self.clients.insert(ip, Client::default());
        }
        let Some(c) = self.clients.get_mut(&ip) else { return };
        if c.last <= b - BUCKETS as i64 {
            c.paths = 0;
            c.agents = 0;
        }
        c.last = b;
        add(&mut c.slots, b, bad, weak);
        c.paths |= 1u64 << (h(path) % 64);
        c.agents |= 1u32 << (h(ua) % 32);
    }

    /// Reason if `ip` looks like a proxy, load balancer or similar (many clients behind one address) at time `now`
    pub fn proxy_like(&self, ip: &IpAddr, now: i64) -> Option<String> {
        let b = now.div_euclid(BUCKET_S);
        let c = self.clients.get(&canonical(*ip))?;
        let (n, bad) = sum(&c.slots, b);
        let (total, _) = sum(&self.total, b);
        if n < MIN_REQUESTS || total == 0 || n * 100 <= total * MIN_SHARE_PCT {
            return None;
        }
        let (paths, agents) = (estimate(c.paths.count_ones(), 64), estimate(c.agents.count_ones(), 32));
        if paths < MIN_PATHS || agents < MIN_AGENTS || bad * 100 > n * MAX_BAD_PCT {
            return None;
        }
        Some(format!(
            "proxy-like source: sent {n} of {total} web requests in the last hour ({} %) with about {paths} different paths and {agents} user agents, mostly ordinary answers – probably a proxy, load balancer or CDN in front of the website; blocking it would take the website offline (add the real client address to the access log, or block at the proxy)",
            n * 100 / total
        ))
    }

    pub fn tracked(&self) -> usize {
        self.clients.len()
    }
}

static SHARE: Mutex<Option<Share>> = Mutex::new(None);

/// Count a request from the access log (called by the log reader)
pub fn note(r: &crate::Req, bad: bool) {
    let now = crate::now_s();
    let mut g = SHARE.lock().unwrap_or_else(|e| e.into_inner());
    g.get_or_insert_with(Share::default).note_w(&r.ip, &r.path, &r.ua, bad, !visitor_like(r), now);
}

/// Does the request look like a visitor reading the website? No: POST (forms, logins, API), login addresses (`wp-login.php`, `xmlrpc.php`,
/// `/login`, `/admin` …) and PHP files in upload/cache/tmp folders - an attacker can make these look ordinary (30 wrong passwords answer 200).
pub fn visitor_like(r: &crate::Req) -> bool {
    if !matches!(r.method.as_str(), "GET" | "HEAD") {
        return false;
    }
    let l = r.path.to_ascii_lowercase();
    let p = l.split('?').next().unwrap_or("");
    if ["wp-login", "xmlrpc", "/login", "/signin", "/sign-in", "/user/login", "/admin", "/wp-admin", "/administrator", "/auth", "/session", "/account/login", "/customer/account/login"].iter().any(|k| p.contains(k)) {
        return false;
    }
    !(crate::is_php(p) && crate::in_upload_dir(p))
}

/// Requests of this address in the last hour: `(all, ordinary)`; ordinary = no error answer, no attack pattern and a visitor-like request (`visitor_like`). Lets the central server tell a
/// visitor (many ordinary page and asset requests, then one forged request = drive-by) from a purpose-built attacker.
pub fn requests(ip: &IpAddr) -> Option<(u64, u64)> {
    let g = SHARE.lock().unwrap_or_else(|e| e.into_inner());
    let s = g.as_ref()?;
    let c = s.clients.get(&canonical(*ip))?;
    let b = crate::now_s().div_euclid(BUCKET_S);
    let (n, bad) = sum(&c.slots, b);
    let weak: u64 = c.slots.iter().filter(|s| s.bucket > b - BUCKETS as i64 && s.bucket <= b).map(|s| s.weak as u64).sum();
    Some((n, n.saturating_sub(bad).saturating_sub(weak)))
}

/// Before an IP block: reason to refuse it, if the address looks like a proxy (see module documentation)
pub fn proxy_like(ip: &IpAddr) -> Option<String> {
    let g = SHARE.lock().unwrap_or_else(|e| e.into_inner());
    g.as_ref()?.proxy_like(ip, crate::now_s())
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: i64 = 1_800_000_000;

    fn visit(s: &mut Share, ip: &str, i: usize, now: i64) {
        s.note(ip, &format!("/page/{}", i % 40), &format!("Mozilla/5.0 client {}", i % 12), i.is_multiple_of(10), now);
    }

    #[test]
    fn proxy_with_many_clients_is_recognised() {
        let mut s = Share::default();
        for i in 0..600 {
            visit(&mut s, "203.0.113.10", i, T + i as i64);
        }
        for i in 0..400 {
            s.note(&format!("198.51.100.{}", i % 200), "/", "curl/8", false, T + i as i64);
        }
        let ip: IpAddr = "203.0.113.10".parse().unwrap();
        let why = s.proxy_like(&ip, T + 700).expect("60 % of the requests, many paths and agents");
        assert!(why.starts_with("proxy-like source"), "{why}");
        // mapped form is the same address
        assert!(s.proxy_like(&"::ffff:203.0.113.10".parse().unwrap(), T + 700).is_some());
        // an hour later it is forgotten
        assert!(s.proxy_like(&ip, T + 600 + 3700).is_none());
    }

    #[test]
    fn logins_posts_and_upload_php_are_no_visitor_proof() {
        // review N2: 30 wrong passwords on wp-login.php answer 200 and must not make the address a "visitor"
        let req = |m: &str, p: &str| crate::parse_line(&format!(r#"203.0.113.40 - - [16/Nov/2026:14:52:38 +0100] "{m} {p} HTTP/1.1" 200 5000 "-" "Mozilla/5.0""#)).unwrap();
        assert!(visitor_like(&req("GET", "/blog/page-1/")));
        assert!(visitor_like(&req("GET", "/assets/app.css?v=3")));
        assert!(!visitor_like(&req("POST", "/wp-login.php")));
        assert!(!visitor_like(&req("GET", "/wp-login.php")));
        assert!(!visitor_like(&req("POST", "/contact")));
        assert!(!visitor_like(&req("GET", "/xmlrpc.php")));
        assert!(!visitor_like(&req("GET", "/wp-content/uploads/2026/12/x.php")));
        let mut s = Share::default();
        let now = crate::now_s();
        for _ in 0..30 {
            s.note_w("203.0.113.40", "/wp-login.php", "Mozilla/5.0", false, !visitor_like(&req("POST", "/wp-login.php")), now);
        }
        let c = s.clients.get(&"203.0.113.40".parse::<IpAddr>().unwrap()).unwrap();
        let weak: u64 = c.slots.iter().map(|x| x.weak as u64).sum();
        assert_eq!(weak, 30);
        for i in 0..6 {
            s.note_w("203.0.113.41", &format!("/p/{i}"), "Mozilla/5.0", false, !visitor_like(&req("GET", &format!("/p/{i}"))), now);
        }
        let c = s.clients.get(&"203.0.113.41".parse::<IpAddr>().unwrap()).unwrap();
        assert_eq!(c.slots.iter().map(|x| x.weak as u64).sum::<u64>(), 0);
    }

    #[test]
    fn requests_of_an_address_split_into_all_and_ordinary() {
        let mut s = Share::default();
        let now = crate::now_s();
        for i in 0..30 {
            s.note("203.0.113.30", &format!("/asset/{i}.css"), "Mozilla/5.0", false, now);
        }
        s.note("203.0.113.30", "/?id=1' union select", "Mozilla/5.0", true, now);
        let c = s.clients.get(&"203.0.113.30".parse::<IpAddr>().unwrap()).unwrap();
        let (n, bad) = sum(&c.slots, now.div_euclid(BUCKET_S));
        assert_eq!((n, n - bad), (31, 30));
    }

    #[test]
    fn scanner_on_a_small_site_stays_blockable() {
        let mut s = Share::default();
        // a scanner making all of the traffic: many paths, one or several agents, but mostly errors/attack patterns
        for i in 0..1000 {
            s.note("192.0.2.66", &format!("/scan/{i}"), &format!("scanner {}", i % 8), i % 5 != 0, T + i as i64);
        }
        assert!(s.proxy_like(&"192.0.2.66".parse().unwrap(), T + 1000).is_none());
        // brute force: one path, one agent, ordinary answers
        let mut s = Share::default();
        for i in 0..1000 {
            s.note("192.0.2.77", "/wp-login.php", "python-requests", false, T + i as i64);
        }
        assert!(s.proxy_like(&"192.0.2.77".parse().unwrap(), T + 1000).is_none());
    }

    #[test]
    fn small_share_or_few_requests_is_no_proxy() {
        let mut s = Share::default();
        for i in 0..150 {
            visit(&mut s, "203.0.113.20", i, T + i as i64);
        }
        assert!(s.proxy_like(&"203.0.113.20".parse().unwrap(), T + 200).is_none(), "fewer than 200 requests");
        let mut s = Share::default();
        for i in 0..300 {
            visit(&mut s, "203.0.113.21", i, T + i as i64);
        }
        for i in 0..2000 {
            visit(&mut s, &format!("198.51.100.{}", i % 250), i, T + i as i64);
        }
        assert!(s.proxy_like(&"203.0.113.21".parse().unwrap(), T + 2000).is_none(), "13 % share");
        assert!(s.proxy_like(&"203.0.113.99".parse().unwrap(), T + 2000).is_none(), "unknown address");
    }

    #[test]
    fn tracking_is_bounded() {
        let mut s = Share::default();
        for i in 0..(MAX_IPS * 3) {
            let ip = format!("10.{}.{}.{}", (i >> 16) & 255, (i >> 8) & 255, i & 255);
            s.note(&ip, "/", "ua", false, T + (i / 100) as i64);
        }
        assert!(s.tracked() <= MAX_IPS, "{}", s.tracked());
        s.note("not-an-ip", "/", "ua", false, T);
        assert!(s.tracked() <= MAX_IPS);
    }

    #[test]
    fn distinct_estimate() {
        assert_eq!(estimate(0, 64), 0);
        assert!((18..=22).contains(&estimate(17, 64)));
        assert_eq!(estimate(64, 64), 256);
    }
}
