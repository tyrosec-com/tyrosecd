//! 0.9.21 (A3): access lines in JSON – Caddy (`logger http.log.access`), Traefik (`RequestMethod`, `DownstreamStatus`) and nginx
//! `log_format … escape=json` (field names vary: the usual ones are accepted). The result is the same `Req` the combined parser
//! returns, plus the referer text (only used to classify it, never stored) and the format name. Nothing here reads a file or the
//! network; a line that is not JSON, too long or lacks method/status/address returns `None` (counted as "not parsed").
//!
//! Stable and light: no regular expression, `serde_json` only for lines that start with `{` (about 1-2 µs), nesting limited by
//! the 16 KB line limit of the tail reader; every access is `get`, no panic on strange types.

use crate::Req;
use serde_json::Value;

/// A parsed JSON line
pub struct JLine {
    pub req: Req,
    pub referer: Option<String>,
    /// `caddy_json` | `traefik_json` | `nginx_json`
    pub fmt: &'static str,
}

fn text(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        // Caddy writes header values as arrays
        Value::Array(a) => a.first().and_then(text),
        _ => None,
    }
}

fn first<'a>(o: &'a Value, keys: &[&str]) -> Option<&'a Value> {
    keys.iter().find_map(|k| o.get(*k)).filter(|v| !v.is_null())
}

fn s_of(o: &Value, keys: &[&str]) -> Option<String> {
    first(o, keys).and_then(text).filter(|s| !s.is_empty() && s != "-")
}

/// an HTTP status (100 to 599); anything else is no status (`65736 as u16` would read as 200)
fn status_of(o: &Value, keys: &[&str]) -> Option<u16> {
    num_of(o, keys).filter(|n| (100..=599).contains(n)).map(|n| n as u16)
}

fn num_of(o: &Value, keys: &[&str]) -> Option<u64> {
    let v = first(o, keys)?;
    match v {
        Value::Number(n) => n.as_u64().or_else(|| n.as_f64().filter(|f| *f >= 0.0).map(|f| f as u64)),
        Value::String(s) => s.trim().parse::<u64>().ok(),
        _ => None,
    }
}

/// `198.51.100.4:5678`, `[::1]:80`, `198.51.100.4` → the address
fn strip_port(a: &str) -> String {
    let a = a.trim();
    if let Some(r) = a.strip_prefix('[') {
        return r.split(']').next().unwrap_or("").to_string();
    }
    if a.matches(':').count() == 1 {
        return a.split(':').next().unwrap_or("").to_string();
    }
    a.to_string()
}

/// days since 1970 from a civil date (Howard Hinnant)
fn days(y: i64, m: i64, d: i64) -> i64 {
    let yy = if m <= 2 { y - 1 } else { y };
    let era = yy.div_euclid(400);
    let yoe = yy - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// `2026-12-21T10:00:00.123Z`, `2026-12-21T10:00:00+01:00`, `2026-12-21 10:00:00` → epoch seconds (0 = not readable)
fn rfc3339_s(t: &str) -> i64 {
    let b = t.as_bytes();
    if b.len() < 19 || b[4] != b'-' || b[7] != b'-' || !(b[10] == b'T' || b[10] == b' ') || b[13] != b':' || b[16] != b':' {
        return 0;
    }
    let n = |r: std::ops::Range<usize>| t.get(r).and_then(|x| x.parse::<i64>().ok());
    let (Some(y), Some(mo), Some(d), Some(h), Some(mi), Some(s)) = (n(0..4), n(5..7), n(8..10), n(11..13), n(14..16), n(17..19)) else { return 0 };
    if !(1970..=2200).contains(&y) || !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || s > 60 {
        return 0;
    }
    let mut off = 0i64;
    let rest = &t[19..];
    let rest = rest.trim_start_matches(|c: char| c == '.' || c.is_ascii_digit());
    if let Some(z) = rest.strip_prefix(['+', '-']) {
        let sign = if rest.starts_with('-') { -1 } else { 1 };
        let z: String = z.chars().filter(|c| c.is_ascii_digit()).collect();
        if z.len() >= 4 {
            let hh: i64 = z[0..2].parse().unwrap_or(0);
            let mm: i64 = z[2..4].parse().unwrap_or(0);
            off = sign * (hh * 3600 + mm * 60);
        }
    }
    days(y, mo, d) * 86_400 + h * 3600 + mi * 60 + s - off
}

/// epoch ms from a number (seconds with fraction, seconds, ms) or a time text
fn time_ms(o: &Value, keys: &[&str]) -> i64 {
    let Some(v) = first(o, keys) else { return 0 };
    let secs = match v {
        Value::Number(n) => n.as_f64().unwrap_or(0.0),
        Value::String(s) => match s.trim().parse::<f64>() {
            Ok(f) => f,
            Err(_) => rfc3339_s(s) as f64,
        },
        _ => 0.0,
    };
    if secs <= 0.0 {
        return 0;
    }
    // milliseconds instead of seconds
    let secs = if secs > 1e11 { secs / 1000.0 } else { secs };
    if !(1.0e9..4.1e9).contains(&secs) {
        return 0;
    }
    (secs * 1000.0) as i64
}

fn split_target(target: &str) -> (String, String) {
    let (p, q) = target.split_once('?').unwrap_or((target, ""));
    (crate::url_decode(p), q.chars().take(200).collect())
}

fn method_ok(m: &str) -> bool {
    (3..=10).contains(&m.len()) && m.bytes().all(|c| c.is_ascii_uppercase())
}

/// Parse one line (None = not a JSON access line we understand)
pub fn parse(line: &str) -> Option<JLine> {
    let t = line.trim_start();
    if !t.starts_with('{') || line.len() > 16 * 1024 {
        return None;
    }
    let v: Value = serde_json::from_str(t).ok()?;
    if !v.is_object() {
        return None;
    }
    // --- Caddy: {"request":{"remote_ip","method","host","uri","headers":{…}},"size","status","ts"}
    if let Some(rq) = v.get("request").filter(|r| r.is_object()) {
        let method = s_of(rq, &["method"])?;
        let ip = s_of(rq, &["client_ip", "remote_ip"]).or_else(|| s_of(rq, &["remote_addr"]).map(|a| strip_port(&a)))?;
        let status = status_of(&v, &["status"])?;
        let uri = s_of(rq, &["uri"]).unwrap_or_else(|| "/".into());
        let (path, query) = split_target(&uri);
        let hd = rq.get("headers");
        let h = |n: &str| hd.and_then(|h| h.get(n).or_else(|| h.get(n.to_ascii_lowercase().as_str()))).and_then(text);
        let ua = h("User-Agent").unwrap_or_default();
        let referer = h("Referer");
        if !method_ok(&method) {
            return None;
        }
        return Some(JLine {
            req: Req {
                vhost: s_of(rq, &["host"]).map(|h| strip_port(&h)).unwrap_or_default(),
                ip,
                method,
                path,
                query,
                status,
                size: num_of(&v, &["size"]).unwrap_or(0),
                ua: ua.chars().take(160).collect(),
                ts_ms: time_ms(&v, &["ts"]),
            },
            referer,
            fmt: "caddy_json",
        });
    }
    // --- Traefik: {"ClientHost","RequestMethod","RequestPath","RequestHost","DownstreamStatus","DownstreamContentSize","StartUTC"}
    if v.get("RequestMethod").is_some() {
        let method = s_of(&v, &["RequestMethod"])?;
        let ip = s_of(&v, &["ClientHost"]).or_else(|| s_of(&v, &["ClientAddr"]).map(|a| strip_port(&a)))?;
        let status = status_of(&v, &["DownstreamStatus", "OriginStatus"])?;
        let (path, query) = split_target(&s_of(&v, &["RequestPath"]).unwrap_or_else(|| "/".into()));
        if !method_ok(&method) {
            return None;
        }
        return Some(JLine {
            req: Req {
                vhost: s_of(&v, &["RequestHost", "RequestAddr"]).map(|h| strip_port(&h)).unwrap_or_default(),
                ip,
                method,
                path,
                query,
                status,
                size: num_of(&v, &["DownstreamContentSize", "OriginContentSize"]).unwrap_or(0),
                ua: s_of(&v, &["request_User-Agent", "request_user_agent"]).unwrap_or_default().chars().take(160).collect(),
                ts_ms: time_ms(&v, &["StartUTC", "StartLocal", "time"]),
            },
            referer: s_of(&v, &["request_Referer", "request_referer"]),
            fmt: "traefik_json",
        });
    }
    // --- nginx (and Apache `mod_log_json`-like) with custom names
    let status = status_of(&v, &["status", "response_status", "http_status"])?;
    let ip = s_of(&v, &["remote_addr", "client_ip", "clientip", "remote_ip", "ip", "http_x_real_ip"]).map(|a| strip_port(&a))?;
    let (method, target) = if let Some(m) = s_of(&v, &["request_method", "method", "verb"]) {
        (m, s_of(&v, &["request_uri", "uri", "request_path", "path", "url"]).unwrap_or_else(|| "/".into()))
    } else {
        // "request": "GET /x HTTP/1.1"
        let r = s_of(&v, &["request", "request_line"])?;
        let mut it = r.split_whitespace();
        (it.next()?.to_string(), it.next().unwrap_or("/").to_string())
    };
    if !method_ok(&method) {
        return None;
    }
    let (path, query) = split_target(&target);
    let query = if query.is_empty() { s_of(&v, &["query_string", "args", "query"]).unwrap_or_default().chars().take(200).collect() } else { query };
    Some(JLine {
        req: Req {
            vhost: s_of(&v, &["host", "http_host", "server_name", "vhost", "domain"]).map(|h| strip_port(&h)).unwrap_or_default(),
            ip,
            method,
            path,
            query,
            status,
            size: num_of(&v, &["body_bytes_sent", "bytes_sent", "size", "bytes", "response_size"]).unwrap_or(0),
            ua: s_of(&v, &["http_user_agent", "user_agent", "ua"]).unwrap_or_default().chars().take(160).collect(),
            ts_ms: time_ms(&v, &["msec", "time_iso8601", "@timestamp", "timestamp", "ts", "time"]),
        },
        referer: s_of(&v, &["http_referer", "referer", "referrer"]),
        fmt: "nginx_json",
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caddy_line() {
        let l = r#"{"level":"info","ts":1766311200.5,"logger":"http.log.access.log0","msg":"handled request","request":{"remote_ip":"203.0.113.7","remote_port":"5544","client_ip":"203.0.113.7","proto":"HTTP/2.0","method":"GET","host":"Shop.Example:443","uri":"/wp-login.php?x=1%20y","headers":{"User-Agent":["curl/8"],"Referer":["https://www.google.com/"]}},"bytes_read":0,"user_id":"","duration":0.002,"size":1234,"status":200}"#;
        let j = parse(l).unwrap();
        assert_eq!((j.fmt, j.req.ip.as_str(), j.req.method.as_str(), j.req.path.as_str(), j.req.query.as_str(), j.req.status, j.req.size), ("caddy_json", "203.0.113.7", "GET", "/wp-login.php", "x=1%20y", 200, 1234));
        assert_eq!(j.req.vhost, "Shop.Example");
        assert_eq!(j.req.ts_ms, 1_766_311_200_500);
        assert_eq!(j.referer.as_deref(), Some("https://www.google.com/"));
        assert_eq!(j.req.ua, "curl/8");
    }

    #[test]
    fn status_out_of_range_is_no_line() {
        let l = |st: &str| format!(r#"{{"request":{{"remote_ip":"203.0.113.7","method":"GET","host":"a.lab","uri":"/"}},"size":1,"status":{st}}}"#);
        assert_eq!(parse(&l("200")).map(|j| j.req.status), Some(200));
        assert!(parse(&l("65736")).is_none(), "65736 must not read as 200");
        assert!(parse(&l("99")).is_none());
    }

    #[test]
    fn traefik_line() {
        let l = r#"{"ClientAddr":"203.0.113.8:60000","ClientHost":"203.0.113.8","ClientPort":"60000","DownstreamContentSize":77,"DownstreamStatus":404,"Duration":12345,"RequestAddr":"a.lab:8080","RequestHost":"a.lab","RequestMethod":"POST","RequestPath":"/xmlrpc.php","RequestProtocol":"HTTP/1.1","StartUTC":"2026-12-21T10:00:00.123456Z","request_Referer":"-"}"#;
        let j = parse(l).unwrap();
        assert_eq!((j.fmt, j.req.vhost.as_str(), j.req.status, j.req.size, j.req.path.as_str()), ("traefik_json", "a.lab", 404, 77, "/xmlrpc.php"));
        assert_eq!(j.req.ts_ms, 1_797_847_200_000);
        assert_eq!(j.referer, None, "'-' is no referer text");
    }

    #[test]
    fn nginx_json_line_variants() {
        let l = r#"{"time_iso8601":"2026-12-21T11:00:00+01:00","remote_addr":"203.0.113.9","request_method":"GET","request_uri":"/a/b?id=1' or '1'='1","status":"403","body_bytes_sent":"12","http_referer":"","http_user_agent":"x","host":"b.lab"}"#;
        let j = parse(l).unwrap();
        assert_eq!((j.fmt, j.req.status, j.req.size, j.req.path.as_str(), j.req.vhost.as_str()), ("nginx_json", 403, 12, "/a/b", "b.lab"));
        assert_eq!(j.req.ts_ms, 1_797_847_200_000);
        assert_eq!(j.referer, None);
        let l2 = r#"{"remote_addr":"203.0.113.9","request":"HEAD /x HTTP/1.1","status":200,"msec":"1797847200.250"}"#;
        let j2 = parse(l2).unwrap();
        assert_eq!((j2.req.method.as_str(), j2.req.path.as_str(), j2.req.ts_ms), ("HEAD", "/x", 1_797_847_200_250));
    }

    #[test]
    fn not_a_json_access_line() {
        for l in ["", "{", "[1,2]", "{\"a\":1}", "{\"status\":200}", "{\"status\":200,\"remote_addr\":\"198.51.100.4\"}", "plain text", r#"{"request":{"method":"get"},"status":200}"#, r#"{"request":5,"status":"x"}"#] {
            assert!(parse(l).is_none(), "{l}");
        }
        assert!(parse(&format!("{{\"x\":\"{}\"}}", "a".repeat(20_000))).is_none());
    }
}
