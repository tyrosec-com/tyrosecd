//! Verified search-engine crawlers are never blocked (blocking plan S0, second line of defence behind the central server).
//!
//! An address counts as a crawler only when the reverse name ends in a known crawler domain **and** the forward lookup of that
//! name returns the same address (a forged reverse record alone proves nothing). The lookup runs in a helper thread with a
//! short timeout: DNS must never hold up the action thread. The answer has three values (`Verdict`): a resolver failure or
//! timeout is "unclear" and unclear means "do not block" (unknown = protected). Confirmed results are cached for 24 hours,
//! refuted ones for 10 minutes, unclear ones never.

use std::collections::HashMap;
use std::net::{IpAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Result of the check. A DNS failure or timeout is `Unclear`; only `Refuted` lets a block go on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// reverse name in a crawler domain and the forward lookup returns the address
    Confirmed,
    /// no reverse name, a name outside the crawler domains, or a forward lookup that does not return the address
    Refuted,
    /// resolver error, timeout, or too many lookups in flight: no statement possible
    Unclear,
}

/// Domains of crawlers that operators want in the search index, each with the vendor's published verification rule
/// (reverse lookup, then forward lookup of the name; state of knowledge 2026-12):
/// - Google: `*.googlebot.com`, `*.google.com` (developers.google.com, "Verifying Googlebot")
/// - Bing: `*.search.msn.com` (Bing Webmaster Tools, "Verify Bingbot")
/// - Apple: `*.applebot.apple.com` (support.apple.com, "About Applebot")
/// - Yandex: `*.yandex.ru`, `*.yandex.net`, `*.yandex.com` (Yandex Webmaster help, "Verifying that a robot belongs to Yandex")
/// - Baidu: `*.baidu.com`, `*.baidu.jp` (Baidu help, Baiduspider)
/// - Yahoo: `*.crawl.yahoo.net` (Yahoo Slurp)
/// - Seznam: `*.seznam.cz` (SeznamBot help)
/// - Qwant: `*.qwant.com` (Qwantbot help)
/// - Petal (Huawei): `*.petalsearch.com` (PetalBot webmaster help)
/// - Internet Archive: `*.archive.org`
/// - Meta (link preview / sharing crawler): `*.facebook.com`, `*.fbsv.net`
///
/// DuckDuckBot has NO reverse-lookup rule: DuckDuckGo publishes only an IP list. The user agent is not part of this action, so it
/// cannot be proven here; those addresses are protected by the central server (`ip_identity`, `crawler_ranges`) and by `block_allow`.
/// Documented limit, not a hole in the second line of defence.
const DOMAINS: &[&str] = &[
    "googlebot.com", "google.com", "search.msn.com", "applebot.apple.com", "yandex.ru", "yandex.net", "yandex.com", "baidu.com", "baidu.jp",
    "crawl.yahoo.net", "seznam.cz", "qwant.com", "petalsearch.com", "archive.org", "facebook.com", "fbsv.net",
];

/// SEO tools publish rDNS names (`*.ahrefs.com`, `*.semrush.com`): recognised and documented, but deliberately NOT protected
/// (they bring no visitors; blocking an SEO crawler does no harm). Kept visible and tested.
#[allow(dead_code)]
const SEO_TOOLS_NOT_PROTECTED: &[&str] = &["ahrefs.com", "semrush.com"];

pub fn name_is_crawler(name: &str) -> bool {
    let n = name.trim().trim_end_matches('.').to_ascii_lowercase();
    DOMAINS.iter().any(|d| n == *d || n.ends_with(&format!(".{d}")))
}

/// Resolver functions (replaceable in tests). Reverse `Ok(None)` = the resolver answered "no name", `Err` = failure.
pub struct Resolver {
    pub reverse: fn(IpAddr) -> Result<Option<String>, ()>,
    pub forward: fn(&str) -> Result<Vec<IpAddr>, ()>,
}

pub static SYSTEM: Resolver = Resolver { reverse, forward };

static CACHE: Mutex<Option<HashMap<IpAddr, (Verdict, Instant)>>> = Mutex::new(None);
const MAX_CACHE: usize = 512;
const TTL_CONFIRMED: u64 = 86400;
const TTL_REFUTED: u64 = 600;
const MAX_INFLIGHT: usize = 4;
static INFLIGHT: AtomicUsize = AtomicUsize::new(0);

fn ttl(v: Verdict) -> Duration {
    Duration::from_secs(if v == Verdict::Confirmed { TTL_CONFIRMED } else { TTL_REFUTED })
}

fn reverse(ip: IpAddr) -> Result<Option<String>, ()> {
    let (sa, len): (libc::sockaddr_storage, libc::socklen_t) = unsafe {
        let mut st: libc::sockaddr_storage = std::mem::zeroed();
        match ip {
            IpAddr::V4(v) => {
                let p = &mut st as *mut _ as *mut libc::sockaddr_in;
                (*p).sin_family = libc::AF_INET as libc::sa_family_t;
                (*p).sin_addr.s_addr = u32::from_ne_bytes(v.octets());
                (st, std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t)
            }
            IpAddr::V6(v) => {
                let p = &mut st as *mut _ as *mut libc::sockaddr_in6;
                (*p).sin6_family = libc::AF_INET6 as libc::sa_family_t;
                (*p).sin6_addr.s6_addr = v.octets();
                (st, std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t)
            }
        }
    };
    let mut host = [0 as libc::c_char; 256];
    // SAFETY: sa/len describe a valid socket address, host is a writable buffer of the stated size
    let r = unsafe { libc::getnameinfo(&sa as *const _ as *const libc::sockaddr, len, host.as_mut_ptr(), host.len() as libc::socklen_t, std::ptr::null_mut(), 0, libc::NI_NAMEREQD) };
    if r == libc::EAI_NONAME {
        return Ok(None); // the resolver answered: there is no name
    }
    if r != 0 {
        return Err(()); // EAI_AGAIN, EAI_FAIL, EAI_SYSTEM ...: no statement
    }
    // SAFETY: getnameinfo wrote a NUL-terminated string
    Ok(Some(unsafe { std::ffi::CStr::from_ptr(host.as_ptr()) }.to_string_lossy().into_owned()))
}

fn forward(name: &str) -> Result<Vec<IpAddr>, ()> {
    (name, 0).to_socket_addrs().map(|it| it.map(|a| a.ip().to_canonical()).collect()).map_err(|_| ())
}

/// Pure decision with an injectable resolver (no cache, no thread)
pub fn judge(ip: IpAddr, r: &Resolver) -> Verdict {
    let name = match (r.reverse)(ip) {
        Err(()) => return Verdict::Unclear,
        Ok(None) => return Verdict::Refuted,
        Ok(Some(n)) => n,
    };
    if !name_is_crawler(&name) {
        return Verdict::Refuted;
    }
    match (r.forward)(&name) {
        Err(()) => Verdict::Unclear,
        Ok(v) if v.contains(&ip) => Verdict::Confirmed,
        Ok(_) => Verdict::Refuted,
    }
}

/// Cached verdict with the system resolver
pub fn verdict(ip: &IpAddr) -> Verdict {
    verdict_with(ip, &SYSTEM)
}

/// Cached verdict. `Unclear` is never cached, at most 4 lookups run at the same time (more -> `Unclear`), 3 s deadline.
pub fn verdict_with(ip: &IpAddr, res: &'static Resolver) -> Verdict {
    let ip = ip.to_canonical();
    {
        let g = CACHE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((v, at)) = g.as_ref().and_then(|m| m.get(&ip)) {
            if at.elapsed() < ttl(*v) {
                return *v;
            }
        }
    }
    if INFLIGHT.fetch_add(1, Ordering::SeqCst) >= MAX_INFLIGHT {
        INFLIGHT.fetch_sub(1, Ordering::SeqCst);
        return Verdict::Unclear;
    }
    let (tx, rx) = std::sync::mpsc::channel();
    let spawned = std::thread::Builder::new().name("crawler-dns".into()).spawn(move || {
        let _ = tx.send(judge(ip, res));
        INFLIGHT.fetch_sub(1, Ordering::SeqCst); // a hanging resolver keeps its slot until it returns
    });
    if spawned.is_err() {
        INFLIGHT.fetch_sub(1, Ordering::SeqCst);
        return Verdict::Unclear;
    }
    let v = rx.recv_timeout(Duration::from_secs(3)).unwrap_or(Verdict::Unclear);
    if v != Verdict::Unclear {
        let mut g = CACHE.lock().unwrap_or_else(|e| e.into_inner());
        let m = g.get_or_insert_with(HashMap::new);
        if m.len() >= MAX_CACHE {
            m.retain(|_, (v, at)| at.elapsed() < ttl(*v));
            if m.len() >= MAX_CACHE {
                m.clear();
            }
        }
        m.insert(ip, (v, Instant::now()));
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crawler_names() {
        for n in [
            "crawl-66-249-66-1.googlebot.com", "msnbot-157-55-39-1.search.msn.com.", "spider-5-255-231-1.yandex.com", "baiduspider-180-76-15-1.crawl.baidu.com",
            "17-58-0-1.applebot.apple.com", "h1.crawl.yahoo.net", "x.seznam.cz", "x.qwant.com", "x.petalsearch.com", "x.archive.org", "x.fbsv.net", "x.facebook.com",
        ] {
            assert!(name_is_crawler(n), "{n}");
        }
        for n in ["googlebot.com.evil.example", "evil-googlebot.com", "attacker.example", "", "xgoogle.com", "scan.crawl.baidu.com.attacker.net", "bot.ahrefs.com", "bot.semrush.com", "yahoo.net"] {
            assert!(!name_is_crawler(n), "{n}");
        }
        assert!(SEO_TOOLS_NOT_PROTECTED.iter().all(|d| !name_is_crawler(d)));
    }

    static GOOD: Resolver = Resolver { reverse: |_| Ok(Some("crawl-1.googlebot.com".into())), forward: |_| Ok(vec!["203.0.113.5".parse().unwrap()]) };
    static DOWN: Resolver = Resolver { reverse: |_| Err(()), forward: |_| Err(()) };
    static FWD_DOWN: Resolver = Resolver { reverse: |_| Ok(Some("crawl-1.googlebot.com".into())), forward: |_| Err(()) };
    static NONAME: Resolver = Resolver { reverse: |_| Ok(None), forward: |_| Err(()) };
    static FORGED: Resolver = Resolver { reverse: |_| Ok(Some("crawl-1.googlebot.com".into())), forward: |_| Ok(vec!["198.51.100.1".parse().unwrap()]) };

    #[test]
    fn three_valued_judgement() {
        let ip: IpAddr = "203.0.113.5".parse().unwrap();
        assert_eq!(judge(ip, &GOOD), Verdict::Confirmed);
        assert_eq!(judge(ip, &NONAME), Verdict::Refuted);
        assert_eq!(judge(ip, &FORGED), Verdict::Refuted);
        // a DNS outage is "unclear" (before the fix it was false = go on blocking a real Googlebot)
        assert_eq!(judge(ip, &DOWN), Verdict::Unclear);
        assert_eq!(judge(ip, &FWD_DOWN), Verdict::Unclear);
    }

    #[test]
    fn unclear_is_not_cached_but_refuted_is() {
        let a: IpAddr = "203.0.113.61".parse().unwrap();
        assert_eq!(verdict_with(&a, &DOWN), Verdict::Unclear);
        // the outage is over: the next call asks again and gets the real answer
        assert_eq!(verdict_with(&a, &NONAME), Verdict::Refuted);
        // cached now: even a broken resolver does not change it
        assert_eq!(verdict_with(&a, &DOWN), Verdict::Refuted);
    }
}
