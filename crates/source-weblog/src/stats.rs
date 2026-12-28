//! 0.9.21 (A2): web traffic statistics per vhost and 5-minute bucket (`WebStats`, Envelope body 21).
//!
//! What is counted per request (one access-log line = one request, parsed lines only): status class (7), method (4), bytes sent,
//! kind of path (6: page, asset, api, login, admin, other), kind of referer (4: direct, search, external, empty), attack class
//! (from the existing detection, `attack_pattern` etc.; one request in at most one class) and the number of distinct client
//! addresses (estimated from a 4096-bit bitmap per vhost and bucket: no address is stored or sent). The referer TEXT is only used to
//! classify it, never kept; no URL leaves the agent.
//!
//! Invariants (tests): Σ req of all vhosts = lines_parsed; for every vhost Σ st = Σ meth = Σ kind = Σ ref = req.
//!
//! Stable, light, only better:
//! - Off switch `TYROSD_WEB_STATS=0` (environment) or `web_stats = false` in agent.toml: the collector does not exist, nothing is
//!   counted or sent. Read again every 30 s with the other weblog settings.
//! - Memory: at most 3 open buckets, per bucket at most 32 vhosts + `_other` + `_none`, about 0.7 KB per vhost and bucket: well below 1 MB.
//! - CPU guard: the time spent here is sampled (every 32nd line); above 3 % of the wall time (plus a small allowance) the collector stops
//!   counting for the rest of that bucket, which is then sent with state `cpu_guard` and flag bit 0 (the numbers are lower bounds).
//! - A bucket is sent when it is closed (end + 15 s). A bucket that began before the agent started is dropped (incomplete).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

use prost::Message;
use tyrosd_proto::{WebCls, WebStats, WebVhost};

use crate::Req;

pub const BUCKET_S: i64 = 300;
pub const MAX_VHOSTS: usize = 32;
/// of which at most this many places go to names the host does not know from its configuration (the Host header is the visitor's)
pub const MAX_UNKNOWN_VHOSTS: usize = 8;
const MAX_OPEN: i64 = 3;
const CLOSE_GRACE_S: i64 = 15;
/// maximum encoded size of one message; above it the smallest vhosts are folded into `_other`
pub const MAX_WIRE: usize = 16 * 1024;
const BITS: usize = 4096;
/// ids of the attack classes (as in the attack map)
pub const CLS_KEYS: [&str; 9] = ["cred", "sqli", "xss", "trav", "cmd", "code", "tool", "scan", "upl"];
pub const OTHER: &str = "_other";
pub const NONE: &str = "_none";

static OFF: AtomicBool = AtomicBool::new(false);

/// Agent configuration `web_stats` (read again every 30 s)
pub fn set_enabled(on: bool) {
    OFF.store(!on, Ordering::Relaxed);
}

/// Not-Aus: `TYROSD_WEB_STATS=0` or `web_stats = false`
pub fn enabled() -> bool {
    static ENV: OnceLock<bool> = OnceLock::new();
    *ENV.get_or_init(|| std::env::var("TYROSD_WEB_STATS").map(|v| v.trim() != "0").unwrap_or(true)) && !OFF.load(Ordering::Relaxed)
}

// ---------------------------------------------------------------------------------------------------------------------------------
// classification

/// 0..6: 2xx, 3xx, 401/403, 404, other 4xx, 5xx, other
pub fn status_class(s: u16) -> usize {
    match s {
        200..=299 => 0,
        300..=399 => 1,
        401 | 403 => 2,
        404 => 3,
        400..=499 => 4,
        500..=599 => 5,
        _ => 6,
    }
}

/// 0..3: GET, POST, HEAD, other
pub fn method_class(m: &str) -> usize {
    match m {
        "GET" => 0,
        "POST" => 1,
        "HEAD" => 2,
        _ => 3,
    }
}

fn starts_ci(s: &str, p: &str) -> bool {
    s.len() >= p.len() && s.as_bytes()[..p.len()].eq_ignore_ascii_case(p.as_bytes())
}

fn ends_ci(s: &str, p: &str) -> bool {
    s.len() >= p.len() && s.as_bytes()[s.len() - p.len()..].eq_ignore_ascii_case(p.as_bytes())
}

/// 0..5: page, asset, api, login, admin, other (path without query, already URL-decoded). First match wins in the order
/// login, admin, api, asset, page.
pub fn path_kind(path: &str) -> usize {
    let p = path.trim_end_matches('/');
    let last = p.rsplit('/').next().unwrap_or("");
    if ends_ci(p, "/wp-login.php") || ends_ci(p, "/login") || ends_ci(p, "/signin") || ends_ci(p, "/sign_in") || ends_ci(p, "/login.php") {
        return 3;
    }
    if ["/wp-admin", "/admin", "/administrator", "/backend", "/phpmyadmin", "/pma", "/typo3", "/manager", "/cpanel"].iter().any(|a| {
        starts_ci(path, a) && path.as_bytes().get(a.len()).is_none_or(|c| *c == b'/' || *c == b'?')
    }) {
        return 4;
    }
    if ["/api", "/wp-json", "/graphql", "/rest", "/oauth", "/v1", "/v2", "/ajax"].iter().any(|a| starts_ci(path, a) && path.as_bytes().get(a.len()).is_none_or(|c| *c == b'/')) || ends_ci(p, "/xmlrpc.php") {
        return 2;
    }
    let ext = last.rsplit_once('.').map(|(_, e)| e);
    match ext {
        Some(e) if e.len() <= 6 => {
            const ASSET: &[&str] = &[
                "css", "js", "mjs", "map", "png", "jpg", "jpeg", "gif", "svg", "ico", "webp", "avif", "bmp", "woff", "woff2", "ttf", "otf", "eot", "mp4", "webm", "mp3",
                "ogg", "pdf", "zip", "txt", "xml", "json", "wasm",
            ];
            const PAGE: &[&str] = &["html", "htm", "php", "phtml", "asp", "aspx", "jsp", "shtml", "xhtml"];
            if ASSET.iter().any(|a| e.eq_ignore_ascii_case(a)) {
                1
            } else if PAGE.iter().any(|a| e.eq_ignore_ascii_case(a)) {
                0
            } else {
                5
            }
        }
        Some(_) => 5,
        None => 0,
    }
}

fn host_of(url: &str) -> &str {
    let r = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    let r = r.split(['/', '?', '#']).next().unwrap_or("");
    let r = r.rsplit('@').next().unwrap_or(r);
    if let Some(b) = r.strip_prefix('[') {
        return b.split(']').next().unwrap_or("");
    }
    r.split(':').next().unwrap_or("")
}

/// 0..3: direct, search, external, empty. `None` (the log format has no referer) and "" are `empty`; "-" (no referer sent) and a
/// referer on the own site are `direct`; the well-known search engines are `search`; everything else is `external`.
/// The referer text is dropped here.
pub fn referer_class(referer: Option<&str>, vhost: &str) -> usize {
    let Some(r) = referer else { return 3 };
    let r = r.trim();
    if r.is_empty() {
        return 3;
    }
    if r == "-" {
        return 0;
    }
    let h = host_of(r);
    if h.is_empty() {
        return 2;
    }
    let own = |a: &str, b: &str| {
        let strip = |x: &str| x.trim_start_matches("www.").to_ascii_lowercase();
        !b.is_empty() && !b.starts_with('_') && strip(a) == strip(b)
    };
    if own(h, vhost) {
        return 0;
    }
    // only web links: other schemes (android-app://, ios-app://) are external
    if !(starts_ci(r, "http://") || starts_ci(r, "https://")) {
        return 2;
    }
    // "x." = a search engine with any top-level domain (google.de, www.google.co.uk); "x.y" = that domain and its subdomains
    const SEARCH: &[&str] = &[
        "google.", "yahoo.", "yandex.", "bing.com", "duckduckgo.com", "baidu.com", "ecosia.org", "startpage.com", "qwant.com", "search.brave.com", "ask.com",
        "seznam.cz", "naver.com", "sogou.com",
    ];
    let hl = h.to_ascii_lowercase();
    let hit = SEARCH.iter().any(|s| {
        // no allocation per line: a match must start at the beginning or right behind a dot
        if s.ends_with('.') {
            hl.starts_with(s) || hl.match_indices(s).any(|(i, _)| i > 0 && hl.as_bytes()[i - 1] == b'.')
        } else {
            hl == *s || (hl.len() > s.len() && hl.ends_with(s) && hl.as_bytes()[hl.len() - s.len() - 1] == b'.')
        }
    });
    if hit {
        return 1;
    }
    2
}

/// Attack class id (index in `CLS_KEYS`) of a request: from the detection of the same line (`attack_pattern` kinds `sqli`, `xss`,
/// `traversal`, `command`, `code`, `tool`); otherwise a failed login attempt (`cred`: a login request that was refused (401/403/429), or
/// answered 200 on the form again) or a scanner path with an error answer (`scan`). `upl` is not detected by access logs alone.
pub fn class_of(r: &Req, attack: Option<&'static str>) -> Option<usize> {
    if let Some(k) = attack {
        return Some(match k {
            "sqli" => 1,
            "xss" => 2,
            "traversal" => 3,
            "command" => 4,
            "code" => 5,
            _ => 6,
        });
    }
    if r.method == "POST" && matches!(r.status, 200 | 401 | 403 | 429) && crate::login_attempt(r).is_some() && !xmlrpc_ordinary_call(r) {
        return Some(0);
    }
    if r.status >= 400 && crate::scanner_path(&r.path) {
        return Some(7);
    }
    None
}

/// 0.9.21 (B10): a POST to `xmlrpc.php` answered 200 with a normal-sized answer is an ordinary call (Jetpack, WordPress app, ManageWP, pingbacks), not a
/// failed login: the access log has no body, so it counts only as `cred` with a refusal (401/403/429), the big answer of a multicall with many passwords or
/// the small fault answer of one wrong login (the same sizes the login detection uses).
fn xmlrpc_ordinary_call(r: &Req) -> bool {
    r.path.to_ascii_lowercase().trim_end_matches('/').ends_with("/xmlrpc.php")
        && r.status == 200
        && r.size < crate::BF_XMLRPC_BIG
        && !crate::BF_XMLRPC_FAULT.contains(&r.size)
}

/// Lower-case vhost name `[a-z0-9._-]`, at most 253 bytes; `None` = not usable (empty, IP-like garbage with other characters)
pub fn clean_vhost(v: &str) -> Option<std::borrow::Cow<'_, str>> {
    let v = v.trim().trim_matches('.');
    if v.is_empty() || v.len() > 253 || !v.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_')) {
        return None;
    }
    // no allocation for the usual lower-case name
    Some(if v.bytes().any(|c| c.is_ascii_uppercase()) { std::borrow::Cow::Owned(v.to_ascii_lowercase()) } else { std::borrow::Cow::Borrowed(v) })
}

/// Domain from a log file path: `/var/www/vhosts/system/<domain>/logs/access_log` (Plesk), `/var/log/ispconfig/httpd/<domain>/access.log`,
/// `…/<domain>.access.log`, `…/<domain>-access.log`, `…/<domain>_access.log`, `…/access.<domain>.log`. A domain has a dot and no
/// slash; `access.log` alone gives nothing.
pub fn vhost_from_path(path: &str) -> Option<String> {
    let valid = |d: &str| d.contains('.') && !d.starts_with('.') && !d.ends_with('.') && clean_vhost(d).is_some() && !d.ends_with(".log") && !d.ends_with("_log");
    let parts: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let file = parts.last()?;
    if parts.len() >= 3 && (parts[parts.len() - 2] == "logs" || parts.iter().any(|p| *p == "ispconfig" || *p == "vhosts")) {
        let cand = if parts[parts.len() - 2] == "logs" { parts.get(parts.len().wrapping_sub(3)) } else { parts.get(parts.len() - 2) };
        if let Some(c) = cand {
            if valid(c) {
                return clean_vhost(c).map(|v| v.into_owned());
            }
        }
    }
    let stem = file.strip_suffix(".gz").unwrap_or(file);
    let stem = stem.strip_suffix(".log").unwrap_or(stem);
    for sep in [".access", "-access", "_access", ".error", "-ssl_access", "_ssl_access", "-ssl-access"] {
        if let Some(d) = stem.strip_suffix(sep) {
            if valid(d) {
                return clean_vhost(d).map(|v| v.into_owned());
            }
        }
    }
    for pre in ["access.", "access-", "access_"] {
        if let Some(d) = stem.strip_prefix(pre) {
            if valid(d) {
                return clean_vhost(d).map(|v| v.into_owned());
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------------------------------------------------------------
// collector

fn fnv(s: &str) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in s.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h ^ (h >> 29)
}

#[derive(Clone)]
struct Acc {
    req: u64,
    st: [u32; 7],
    meth: [u32; 4],
    bytes: u64,
    bits: Box<[u64; BITS / 64]>,
    cls: [u32; 9],
    kind: [u32; 6],
    rf: [u32; 4],
}

impl Acc {
    fn new() -> Acc {
        Acc { req: 0, st: [0; 7], meth: [0; 4], bytes: 0, bits: Box::new([0; BITS / 64]), cls: [0; 9], kind: [0; 6], rf: [0; 4] }
    }

    fn merge(&mut self, o: &Acc) {
        self.req += o.req;
        for i in 0..7 {
            self.st[i] = self.st[i].saturating_add(o.st[i]);
        }
        for i in 0..4 {
            self.meth[i] = self.meth[i].saturating_add(o.meth[i]);
            self.rf[i] = self.rf[i].saturating_add(o.rf[i]);
        }
        for i in 0..6 {
            self.kind[i] = self.kind[i].saturating_add(o.kind[i]);
        }
        for i in 0..9 {
            self.cls[i] = self.cls[i].saturating_add(o.cls[i]);
        }
        self.bytes = self.bytes.saturating_add(o.bytes);
        for i in 0..self.bits.len() {
            self.bits[i] |= o.bits[i];
        }
    }

    /// linear counting estimate of distinct values from the bitmap
    fn uips(&self) -> u32 {
        let set: u32 = self.bits.iter().map(|w| w.count_ones()).sum();
        let zeros = BITS as u32 - set;
        if set == 0 {
            return 0;
        }
        if zeros == 0 {
            return (BITS as f64 * (BITS as f64).ln()) as u32;
        }
        (-(BITS as f64) * (zeros as f64 / BITS as f64).ln()).round() as u32
    }

    fn to_wire(&self, name: &str) -> WebVhost {
        WebVhost {
            name: name.to_string(),
            req: self.req,
            st: self.st.to_vec(),
            meth: self.meth.to_vec(),
            bytes_out: self.bytes,
            uips: self.uips(),
            cls: CLS_KEYS.iter().zip(self.cls.iter()).filter(|(_, n)| **n > 0).map(|(k, n)| WebCls { key: (*k).to_string(), n: *n }).collect(),
            kind: self.kind.to_vec(),
            r#ref: self.rf.to_vec(),
        }
    }
}

#[derive(Default)]
struct Bucket {
    seen: u64,
    parsed: u64,
    vh: HashMap<String, Acc>,
    folded: HashSet<u64>,
    flags: u32,
    /// parsed lines per format: combined, nginx_json, caddy_json, traefik_json
    fmts: [u64; 4],
}

/// A parsed request with what the statistics need besides `Req`
pub struct Rec<'a> {
    pub req: &'a Req,
    /// vhost name already resolved (`clean_vhost` or `_none`)
    pub vhost: &'a str,
    pub referer: Option<&'a str>,
    pub attack: Option<&'static str>,
    pub fmt: &'static str,
}

pub fn fmt_index(f: &str) -> usize {
    match f {
        "nginx_json" => 1,
        "caddy_json" => 2,
        "traefik_json" => 3,
        _ => 0,
    }
}

pub struct Collector {
    buckets: BTreeMap<i64, Bucket>,
    last_emitted: i64,
    first_full: i64,
    n: u64,
    spent_ns: u64,
    guard_bucket: i64,
    guard_start: Instant,
    /// parts per million of the wall time that may be spent here (30 000 = 3 %)
    budget_ppm: u64,
    allowance_ns: u64,
    tripped: i64,
    pub guard_trips: u64,
    /// website names the host knows (configuration, log file names); empty = not known, then every name counts as known
    known: std::collections::HashSet<String>,
}

impl Collector {
    pub fn new(now_s: i64) -> Collector {
        Collector {
            buckets: BTreeMap::new(),
            last_emitted: 0,
            first_full: now_s - now_s.rem_euclid(BUCKET_S) + BUCKET_S,
            n: 0,
            spent_ns: 0,
            guard_bucket: 0,
            guard_start: Instant::now(),
            budget_ppm: 30_000,
            allowance_ns: 50_000_000,
            tripped: 0,
            guard_trips: 0,
            known: Default::default(),
        }
    }

    /// The website names of this host (lower case). Unknown names get at most `MAX_UNKNOWN_VHOSTS` places per bucket, so that
    /// requests with made-up Host headers cannot push the real websites into `_other`.
    pub fn set_known(&mut self, names: impl IntoIterator<Item = String>) {
        self.known = names.into_iter().filter_map(|n| clean_vhost(&n).map(|c| c.into_owned())).take(2048).collect();
    }

    #[doc(hidden)]
    pub fn with_budget(now_s: i64, ppm: u64, allowance_ns: u64) -> Collector {
        Collector { budget_ppm: ppm, allowance_ns, ..Collector::new(now_s) }
    }

    fn bucket_for(&mut self, now_s: i64, ts_s: i64) -> i64 {
        let cur = now_s - now_s.rem_euclid(BUCKET_S);
        let mut b = if ts_s > 0 { ts_s - ts_s.rem_euclid(BUCKET_S) } else { cur };
        if b > cur {
            b = cur;
        }
        let floor = (cur - (MAX_OPEN - 1) * BUCKET_S).max(self.last_emitted + BUCKET_S).max(self.first_full.min(cur));
        if b < floor {
            b = floor;
            self.buckets.entry(b).or_default().flags |= 2;
        }
        b
    }

    /// A line that could not be parsed
    pub fn unparsed(&mut self, now_s: i64) {
        let b = self.bucket_for(now_s, 0);
        self.buckets.entry(b).or_default().seen += 1;
    }

    /// A parsed request. `now_s` = now (UTC seconds), the bucket comes from the time of the log line.
    pub fn note(&mut self, now_s: i64, rec: &Rec) {
        let cur = now_s - now_s.rem_euclid(BUCKET_S);
        if self.guard_bucket != cur {
            self.guard_bucket = cur;
            self.guard_start = Instant::now();
            self.spent_ns = 0;
        }
        self.n += 1;
        let timed = self.n & 31 == 0;
        let t0 = timed.then(Instant::now);
        let b = self.bucket_for(now_s, if rec.req.ts_ms > 0 { rec.req.ts_ms / 1000 } else { 0 });
        if self.tripped == cur {
            let bk = self.buckets.entry(b).or_default();
            bk.seen += 1;
            bk.flags |= 1;
            return;
        }
        let known_ok = self.known.is_empty() || self.known.contains(rec.vhost);
        let bk = self.buckets.entry(b).or_default();
        bk.seen += 1;
        bk.parsed += 1;
        bk.fmts[fmt_index(rec.fmt)] += 1;
        let name = rec.vhost;
        let special = name == NONE || name == OTHER;
        if !bk.vh.contains_key(name) {
            let normal = bk.vh.keys().filter(|k| k.as_str() != NONE && k.as_str() != OTHER).count();
            let unknown = if known_ok { 0 } else { bk.vh.keys().filter(|k| k.as_str() != NONE && k.as_str() != OTHER && !self.known.contains(k.as_str())).count() };
            if special || (normal < MAX_VHOSTS && (known_ok || unknown < MAX_UNKNOWN_VHOSTS)) {
                bk.vh.insert(name.to_string(), Acc::new());
            } else if bk.folded.len() < 1024 {
                bk.folded.insert(fnv(name));
            }
        }
        let key = if bk.vh.contains_key(name) { name } else { OTHER };
        if !bk.vh.contains_key(key) {
            bk.vh.insert(key.to_string(), Acc::new());
        }
        let Some(a) = bk.vh.get_mut(key) else { return };
        a.req += 1;
        a.st[status_class(rec.req.status)] += 1;
        a.meth[method_class(&rec.req.method)] += 1;
        a.bytes = a.bytes.saturating_add(rec.req.size);
        let h = fnv(&rec.req.ip);
        let bit = (h as usize ^ (h >> 32) as usize) & (BITS - 1);
        a.bits[bit / 64] |= 1 << (bit % 64);
        if let Some(c) = class_of(rec.req, rec.attack) {
            a.cls[c] += 1;
        }
        a.kind[path_kind(&rec.req.path)] += 1;
        a.rf[referer_class(rec.referer, name)] += 1;
        if let Some(t0) = t0 {
            self.spent_ns = self.spent_ns.saturating_add(t0.elapsed().as_nanos() as u64 * 32);
            let wall = self.guard_start.elapsed().as_nanos() as u64;
            if self.spent_ns > wall / 1_000_000 * self.budget_ppm + self.allowance_ns {
                self.tripped = cur;
                self.guard_trips += 1;
            }
        }
    }

    /// Closed buckets as messages (in time order). A bucket is closed 15 s after its end. Quiet buckets are sent as well (state `ok`,
    /// zero lines) once the first full bucket after the start has been seen, at most 3 in a row after a pause of the caller.
    pub fn drain(&mut self, now_s: i64) -> Vec<WebStats> {
        let mut out = Vec::new();
        let cur = now_s - now_s.rem_euclid(BUCKET_S);
        // all buckets that ended at least CLOSE_GRACE_S ago
        let last_closed = if now_s - cur >= CLOSE_GRACE_S { cur - BUCKET_S } else { cur - 2 * BUCKET_S };
        let first_full = self.first_full;
        let mut start = if self.last_emitted == 0 { first_full } else { self.last_emitted + BUCKET_S };
        // after a long pause do not invent hours of silence: at most the last 3 closed buckets
        start = start.max(last_closed - (MAX_OPEN - 1) * BUCKET_S);
        // buckets before the first full one are incomplete (agent started inside): drop them
        let early: Vec<i64> = self.buckets.keys().copied().filter(|k| *k < first_full).collect();
        for k in early {
            self.buckets.remove(&k);
        }
        while start <= last_closed {
            let bk = self.buckets.remove(&start).unwrap_or_default();
            out.push(build(start, bk));
            self.last_emitted = start;
            start += BUCKET_S;
        }
        out
    }

    #[doc(hidden)]
    pub fn open_buckets(&self) -> usize {
        self.buckets.len()
    }
}

fn build(start: i64, bk: Bucket) -> WebStats {
    let state = if bk.flags & 1 != 0 {
        "cpu_guard"
    } else if bk.seen > 0 && bk.parsed == 0 {
        "format_unreadable"
    } else {
        "ok"
    };
    let nz: Vec<usize> = (0..4).filter(|i| bk.fmts[*i] > 0).collect();
    let src_format = match nz.as_slice() {
        [] => "unknown",
        [0] => "combined",
        [1] => "nginx_json",
        [2] => "caddy_json",
        [3] => "traefik_json",
        _ => "mixed",
    };
    let mut vh: HashMap<String, Acc> = bk.vh;
    let mut folded = bk.folded.len() as u32;
    // the order: largest first; `_none` and `_other` last
    let mut out = WebStats {
        start_ts: start,
        span_s: BUCKET_S as u32,
        lines_seen: bk.seen,
        lines_parsed: bk.parsed,
        vh: Vec::new(),
        src_format: src_format.into(),
        vh_folded: folded,
        flags: bk.flags,
        state: state.into(),
    };
    loop {
        let mut names: Vec<(String, u64)> = vh.iter().map(|(k, a)| (k.clone(), a.req)).collect();
        names.sort_by(|a, b| {
            let w = |n: &str| if n == OTHER { 2 } else if n == NONE { 1 } else { 0 };
            w(&a.0).cmp(&w(&b.0)).then(b.1.cmp(&a.1)).then(a.0.cmp(&b.0))
        });
        out.vh = names.iter().map(|(n, _)| vh[n].to_wire(n)).collect();
        out.vh_folded = folded;
        if out.encoded_len() <= MAX_WIRE {
            return out;
        }
        // fold the smallest normal vhost into `_other`
        let Some((victim, _)) = names.iter().rev().find(|(n, _)| n != OTHER && n != NONE).cloned() else { return out };
        let a = vh.remove(&victim).unwrap_or_else(Acc::new);
        vh.entry(OTHER.to_string()).or_insert_with(Acc::new).merge(&a);
        folded += 1;
    }
}

// ---------------------------------------------------------------------------------------------------------------------------------
// state of the readers for the inventory (`web.formats`)

/// One monitored log as the inventory reports it
#[derive(Clone, Debug, PartialEq)]
pub struct LogFormat {
    /// hash of the path (no path leaves the server)
    pub src: String,
    pub fmt: String,
    pub seen: u64,
    pub parsed: u64,
}

static FORMATS: Mutex<Vec<LogFormat>> = Mutex::new(Vec::new());
pub static LINES_SEEN: AtomicU64 = AtomicU64::new(0);
pub static LINES_PARSED: AtomicU64 = AtomicU64::new(0);

pub fn path_hash(p: &str) -> String {
    format!("{:016x}", fnv(p))
}

pub fn set_formats(mut v: Vec<LogFormat>) {
    v.sort_by(|a, b| b.seen.cmp(&a.seen).then(a.src.cmp(&b.src)));
    v.truncate(8);
    *FORMATS.lock().unwrap_or_else(|e| e.into_inner()) = v;
}

/// Logs the analysis reads, with the format found and counters of the recent hours (at most 8, the busiest first)
pub fn formats() -> Vec<LogFormat> {
    FORMATS.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{attack_pattern, parse_line, parse_line_x};

    fn rq(ip: &str, m: &str, path: &str, st: u16, size: u64, ts: i64) -> Req {
        Req { vhost: String::new(), ip: ip.into(), method: m.into(), path: path.into(), query: String::new(), status: st, size, ua: String::new(), ts_ms: ts * 1000 }
    }

    fn rec<'a>(r: &'a Req, vh: &'a str, rf: Option<&'a str>, a: Option<&'static str>) -> Rec<'a> {
        Rec { req: r, vhost: vh, referer: rf, attack: a, fmt: "combined" }
    }

    #[test]
    fn classes() {
        assert_eq!([200, 204, 301, 401, 403, 404, 410, 418, 500, 503, 100, 0].map(status_class), [0, 0, 1, 2, 2, 3, 4, 4, 5, 5, 6, 6]);
        assert_eq!(["GET", "POST", "HEAD", "PUT", "OPTIONS", "get"].map(method_class), [0, 1, 2, 3, 3, 3]);
        let k = |p: &str| path_kind(p);
        assert_eq!((k("/"), k("/blog/post-1"), k("/index.php"), k("/a.HTML")), (0, 0, 0, 0));
        assert_eq!((k("/app.js"), k("/img/x.PNG"), k("/f.woff2")), (1, 1, 1));
        assert_eq!((k("/api/v1/users"), k("/wp-json/wp/v2/posts"), k("/xmlrpc.php"), k("/graphql")), (2, 2, 2, 2));
        assert_eq!((k("/wp-login.php"), k("/login"), k("/user/login/")), (3, 3, 3));
        assert_eq!((k("/wp-admin/"), k("/admin"), k("/administrator/index.php"), k("/phpmyadmin/")), (4, 4, 4, 4));
        assert_eq!((k("/x.bin12345"), k("/data.unknownext")), (5, 5));
        assert_eq!(k("/administration"), 0, "a path that only begins like an admin prefix is a page");
        assert_eq!(k("/apix"), 0);
    }

    #[test]
    fn referer() {
        let r = |x: Option<&str>| referer_class(x, "shop.example.com");
        assert_eq!(r(None), 3);
        assert_eq!(r(Some("")), 3);
        assert_eq!(r(Some("-")), 0);
        assert_eq!(r(Some("https://shop.example.com/cart")), 0);
        assert_eq!(r(Some("https://www.shop.example.com/")), 0);
        assert_eq!(r(Some("https://www.google.de/")), 1);
        assert_eq!(r(Some("https://duckduckgo.com/")), 1);
        assert_eq!(r(Some("https://search.brave.com/")), 1);
        assert_eq!(r(Some("https://evil.example/?q=shop.example.com")), 2);
        assert_eq!(r(Some("android-app://com.google.android.gm")), 2);
        assert_eq!(r(Some("https://news.ycombinator.com/item?id=1")), 2);
        assert_eq!(referer_class(Some("https://a.b/"), NONE), 2);
    }

    #[test]
    fn vhost_names_and_paths() {
        assert_eq!(clean_vhost("Shop.Example.COM").as_deref(), Some("shop.example.com"));
        assert_eq!(clean_vhost("a b"), None);
        assert_eq!(clean_vhost("x/y"), None);
        assert_eq!(clean_vhost(&"a".repeat(254)), None);
        assert_eq!(vhost_from_path("/var/log/nginx/shop.example.com.access.log").as_deref(), Some("shop.example.com"));
        assert_eq!(vhost_from_path("/var/log/nginx/shop.example.com-access.log").as_deref(), Some("shop.example.com"));
        assert_eq!(vhost_from_path("/var/log/apache2/access.shop.example.com.log").as_deref(), Some("shop.example.com"));
        assert_eq!(vhost_from_path("/var/www/vhosts/system/shop.example.com/logs/access_log").as_deref(), Some("shop.example.com"));
        assert_eq!(vhost_from_path("/var/log/ispconfig/httpd/shop.example.com/access.log").as_deref(), Some("shop.example.com"));
        assert_eq!(vhost_from_path("/var/log/nginx/access.log"), None);
        assert_eq!(vhost_from_path("/var/log/apache2/access_log"), None);
        assert_eq!(vhost_from_path("/var/log/nginx/other_vhosts_access.log"), None);
    }

    /// Equivalence: every parsed line is counted exactly once in every dimension
    #[test]
    fn sums_are_equal() {
        let now = 1_766_311_200 + 100;
        assert_eq!(1_766_311_200 % 300, 0);
        // no CPU guard here (a loaded test host could trip the 3 % guard and make the counts lower bounds): this test is about the sums
        let mut c = Collector::with_budget(1_766_311_200 - 100, 1_000_000, 1_000_000_000_000_000);
        let mut n = 0u64;
        let lines = [
            ("a.lab", "GET", "/", 200, Some("https://www.google.com/")),
            ("a.lab", "POST", "/wp-login.php", 200, Some("-")),
            ("a.lab", "GET", "/x.js", 304, None),
            ("b.lab", "HEAD", "/", 500, Some("https://b.lab/")),
            ("b.lab", "DELETE", "/api/x", 404, Some("https://other.example/")),
            ("_none", "GET", "/phpmyadmin/", 403, Some("")),
        ];
        for i in 0..600u64 {
            let (vh, m, p, st, rf) = lines[(i % 6) as usize];
            let r = rq(&format!("198.51.100.{}", i % 50), m, p, st, i, 1_766_311_200 + (i as i64 % 290));
            c.note(now, &rec(&r, vh, rf, if i % 17 == 0 { Some("sqli") } else { None }));
            n += 1;
        }
        for _ in 0..7 {
            c.unparsed(now);
        }
        let out = c.drain(1_766_311_200 + 300 + 20);
        assert_eq!(out.len(), 1);
        let w = &out[0];
        assert_eq!((w.start_ts, w.lines_parsed, w.lines_seen, w.state.as_str(), w.src_format.as_str()), (1_766_311_200, n, n + 7, "ok", "combined"));
        let sum: u64 = w.vh.iter().map(|v| v.req).sum();
        assert_eq!(sum, w.lines_parsed);
        for v in &w.vh {
            let s = |x: &[u32]| x.iter().map(|y| *y as u64).sum::<u64>();
            assert_eq!(v.st.len(), 7);
            assert_eq!(v.meth.len(), 4);
            assert_eq!(v.kind.len(), 6);
            assert_eq!(v.r#ref.len(), 4);
            assert_eq!((s(&v.st), s(&v.meth), s(&v.kind), s(&v.r#ref)), (v.req, v.req, v.req, v.req), "{}", v.name);
            assert!(v.cls.iter().map(|c| c.n as u64).sum::<u64>() <= v.req);
        }
        assert_eq!(w.vh.last().unwrap().name, NONE);
        // 50 distinct addresses over three vhosts: bitmap estimate within a few percent
        let a = w.vh.iter().find(|v| v.name == "a.lab").unwrap();
        assert!((48..=52).contains(&a.uips), "uips {}", a.uips);
        assert!(w.encoded_len() < MAX_WIRE);
    }

    #[test]
    fn unreadable_quiet_and_partial_first_bucket() {
        let t0 = 1_766_311_200;
        // agent started mid-bucket: the first (partial) bucket is dropped, quiet buckets after it are sent as ok / zero
        let mut c = Collector::new(t0 + 100);
        c.unparsed(t0 + 120);
        assert!(c.drain(t0 + 310).is_empty(), "bucket t0 is incomplete");
        let q = c.drain(t0 + 600 + 20);
        assert_eq!(q.len(), 1);
        assert_eq!((q[0].start_ts, q[0].lines_seen, q[0].state.as_str(), q[0].vh.len()), (t0 + 300, 0, "ok", 0));
        // only unparsable lines in a full bucket -> format_unreadable
        for _ in 0..30 {
            c.unparsed(t0 + 650);
        }
        let u = c.drain(t0 + 900 + 20);
        assert_eq!((u.len(), u[0].state.as_str(), u[0].lines_seen, u[0].lines_parsed, u[0].src_format.as_str()), (1, "format_unreadable", 30, 0, "unknown"));
        // nothing is sent twice and a pause of hours does not invent hours of buckets
        assert!(c.drain(t0 + 900 + 25).is_empty());
        assert_eq!(c.drain(t0 + 900 + 3 * 3600).len(), 3);
    }

    #[test]
    fn late_lines_future_lines_and_open_limit() {
        let t0 = 1_766_311_200;
        let mut c = Collector::new(t0 - 100);
        let now = t0 + 310;
        // a line 2 hours old is added to the oldest open bucket (flag bit 1); a future time counts in the current bucket
        c.note(now, &rec(&rq("198.51.100.1", "GET", "/", 200, 1, t0 - 7200), "a.lab", None, None));
        c.note(now, &rec(&rq("198.51.100.1", "GET", "/", 200, 1, t0 + 99_999), "a.lab", None, None));
        assert!(c.open_buckets() <= 3);
        let out = c.drain(now + 400);
        assert_eq!(out.iter().map(|w| w.lines_parsed).sum::<u64>(), 2);
        assert!(out.iter().any(|w| w.start_ts == t0 && w.flags & 2 != 0 && w.lines_parsed == 1), "the old line lands in the oldest allowed bucket, flagged");
        assert!(out.iter().any(|w| w.start_ts == t0 + 300 && w.flags & 2 == 0 && w.lines_parsed == 1), "a future time counts in the current bucket");
    }

    #[test]
    fn vhost_limit_and_wire_limit() {
        let t0 = 1_766_311_200;
        let mut c = Collector::new(t0 - 100);
        for i in 0..100u32 {
            let r = rq("203.0.113.1", "GET", "/", 200, 10, t0 + 5);
            c.note(t0 + 10, &rec(&r, &format!("site{i}.example"), None, None));
        }
        for _ in 0..5 {
            c.note(t0 + 10, &rec(&rq("203.0.113.1", "GET", "/", 200, 10, t0 + 5), NONE, None, None));
        }
        let w = &c.drain(t0 + 320)[0];
        assert_eq!(w.vh.iter().filter(|v| v.name != OTHER && v.name != NONE).count(), 32);
        let o = w.vh.iter().find(|v| v.name == OTHER).unwrap();
        assert_eq!((o.req, w.vh_folded), (68, 68));
        assert_eq!(w.vh.iter().map(|v| v.req).sum::<u64>(), 105);
        assert_eq!(w.lines_parsed, 105);
    }

    /// made-up Host headers cannot push the real websites into `_other`
    #[test]
    fn unknown_host_names_have_few_places() {
        let t0 = 1_766_311_200;
        let mut c = Collector::new(t0 - 100);
        c.set_known(["shop.example".to_string(), "blog.example".to_string()]);
        for i in 0..100u32 {
            c.note(t0 + 10, &rec(&rq("203.0.113.1", "GET", "/", 404, 10, t0 + 5), &format!("rand{i}.evil"), None, None));
        }
        for h in ["shop.example", "blog.example"] {
            c.note(t0 + 10, &rec(&rq("198.51.100.2", "GET", "/", 200, 10, t0 + 5), h, None, None));
        }
        let w = &c.drain(t0 + 320)[0];
        let names: Vec<&str> = w.vh.iter().map(|v| v.name.as_str()).collect();
        assert!(names.contains(&"shop.example") && names.contains(&"blog.example"), "{names:?}");
        assert_eq!(w.vh.iter().filter(|v| v.name != OTHER && v.name != NONE && !v.name.ends_with(".example")).count(), MAX_UNKNOWN_VHOSTS);
        assert_eq!(w.lines_parsed, 102);
    }

    /// wire limit: 32 vhosts with 253-byte names, nine classes and huge counters exceed 16 KB -> the smallest are folded, no request is lost
    #[test]
    fn wire_limit_folds_the_smallest_vhosts() {
        let mut bk = Bucket { seen: 1000, parsed: 1000, ..Default::default() };
        let mut total = 0u64;
        for i in 0..32u64 {
            let mut a = Acc::new();
            a.req = 4_000_000_000 + i;
            a.st = [u32::MAX; 7];
            a.meth = [u32::MAX; 4];
            a.kind = [u32::MAX; 6];
            a.rf = [u32::MAX; 4];
            a.cls = [u32::MAX; 9];
            a.bytes = u64::MAX;
            total += a.req;
            bk.vh.insert(format!("{}{:02}", "a".repeat(251), i), a);
        }
        let w = build(1_766_311_200, bk);
        assert!(w.encoded_len() <= MAX_WIRE, "{}", w.encoded_len());
        assert_eq!(w.vh.iter().map(|v| v.req).sum::<u64>(), total, "folding loses no request");
        assert!(w.vh_folded > 0 && w.vh.last().unwrap().name == OTHER);
    }

    #[test]
    fn cpu_guard_trips_and_marks_the_bucket() {
        let t0 = 1_766_311_200;
        let mut c = Collector::with_budget(t0 - 100, 0, 0);
        for i in 0..200u32 {
            c.note(t0 + 10, &rec(&rq("203.0.113.1", "GET", "/", 200, 10, t0 + 5), "a.lab", None, None));
            let _ = i;
        }
        assert!(c.guard_trips >= 1);
        let w = &c.drain(t0 + 320)[0];
        assert_eq!((w.state.as_str(), w.flags & 1), ("cpu_guard", 1));
        assert_eq!(w.lines_seen, 200);
        assert!(w.lines_parsed < 200 && w.lines_parsed >= 32, "counted until the guard tripped: {}", w.lines_parsed);
        assert_eq!(w.vh.iter().map(|v| v.req).sum::<u64>(), w.lines_parsed);
    }

    #[test]
    fn real_lines_vhost_combined_and_referer() {
        let l = r#"shop.example.com:443 203.0.113.7 - - [21/Dec/2026:10:00:05 +0000] "GET /a?id=1%20union%20select%201 HTTP/1.1" 200 512 "https://www.bing.com/" "Mozilla/5.0""#;
        let (r, rf) = parse_line_x(l).unwrap();
        assert_eq!((r.vhost.as_str(), rf), ("shop.example.com", Some("https://www.bing.com/")));
        assert_eq!(parse_line(l).unwrap(), r);
        let common = r#"203.0.113.7 - - [21/Dec/2026:10:00:05 +0000] "GET / HTTP/1.1" 200 512"#;
        assert_eq!(parse_line_x(common).unwrap().1, None);
        let a = attack_pattern(&r);
        assert_eq!(a, Some("sqli"));
        assert_eq!(class_of(&r, a), Some(1));
    }

    #[test]
    fn failed_logins_and_scanners() {
        let post = |p: &str, st: u16| Req { method: "POST".into(), ..rq("203.0.113.1", "POST", p, st, 100, 0) };
        assert_eq!(class_of(&post("/wp-login.php", 200), None), Some(0), "the form again = failed attempt");
        assert_eq!(class_of(&post("/wp-login.php", 302), None), None, "success is no attack");
        assert_eq!(class_of(&post("/xmlrpc.php", 403), None), Some(0));
        // B10: ordinary xmlrpc calls (Jetpack, app: 200, normal size) are no failed login; refusal, big multicall answer and fault answer are
        let sized = |st: u16, size: u64| Req { method: "POST".into(), ..rq("203.0.113.1", "POST", "/xmlrpc.php", st, size, 0) };
        assert_eq!(class_of(&sized(200, 3000), None), None);
        assert_eq!(class_of(&sized(200, 12_000), None), Some(0));
        assert_eq!(class_of(&sized(200, 420), None), Some(0));
        assert_eq!(class_of(&sized(401, 3000), None), Some(0));
        assert_eq!(class_of(&rq("203.0.113.1", "GET", "/phpmyadmin/", 404, 0, 0), None), Some(7));
        assert_eq!(class_of(&rq("203.0.113.1", "GET", "/phpmyadmin/", 200, 0, 0), None), None, "a reachable tool is no scan hit");
        assert_eq!(class_of(&rq("203.0.113.1", "GET", "/", 200, 0, 0), Some("tool")), Some(6));
    }
}
