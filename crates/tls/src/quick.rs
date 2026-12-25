//! Cheap pre-check for requests that the judging budget would skip (review F4: a flood is no reason to lose the few requests that
//! carry an attack). One pass over the request, a handful of byte patterns that nearly every web attack of the rule set contains.
//! It does not decide anything: a request it flags is judged with the full rules, one it does not flag is only counted as skipped.
//! Cost: about 1-2 ns per byte (the first byte of a pattern is looked up in a table), at most `LOOK` bytes of every part.

use crate::http1::Request;
use std::sync::OnceLock;

/// bytes looked at per part (target, each header value, body): the start and the end
const LOOK: usize = 4096;
const TAIL: usize = 1024;

/// lower case patterns
const PATTERNS: &[&[u8]] = &[
    b"${", b"%24%7b", b"jndi:", b"../", b"..\\", b"..%2f", b"%2e%2e", b"%252e", b"/etc/", b"/proc/", b"c:\\windows", b"cmd.exe",
    b"<script", b"javascript:", b"onerror", b"onload=", b"<?php", b"<?=", b"base64_", b"eval(", b"system(", b"passthru", b"shell_exec",
    b"exec(", b"proc_open", b"union", b"select ", b"sleep(", b"benchmark(", b"information_schema", b"' or ", b"\" or ", b"0x3c", b"() {",
    b"%00", b"/bin/", b"wget ", b"curl ", b"nc -", b"|sh", b";sh", b"phpinfo", b"allow_url", b"php://", b"data://", b"expect://",
    b"file://", b"gopher://", b".git/", b".env", b"wp-config", b"xp_cmdshell", b"load_file", b"into outfile", b"<!entity", b"<!doctype html [",
    b"{{", b"{%", b"#{", b"__proto__", b"constructor",
];

fn index() -> &'static Vec<Vec<usize>> {
    static T: OnceLock<Vec<Vec<usize>>> = OnceLock::new();
    T.get_or_init(|| {
        let mut t: Vec<Vec<usize>> = vec![Vec::new(); 256];
        for (i, p) in PATTERNS.iter().enumerate() {
            t[p[0] as usize].push(i);
            if p[0].is_ascii_lowercase() {
                t[p[0].to_ascii_uppercase() as usize].push(i);
            }
        }
        t
    })
}

fn scan(hay: &[u8]) -> bool {
    let t = index();
    for i in 0..hay.len() {
        let c = hay[i];
        for &pi in &t[c as usize] {
            let p = PATTERNS[pi];
            if hay.len() - i >= p.len() && hay[i..i + p.len()].eq_ignore_ascii_case(p) {
                return true;
            }
        }
    }
    false
}

fn part(b: &[u8]) -> bool {
    if b.len() <= LOOK + TAIL {
        return scan(b);
    }
    scan(&b[..LOOK]) || scan(&b[b.len() - TAIL..])
}

/// Does the request contain something an attack would need? (target, header values, start and end of the body)
pub fn suspect(r: &Request) -> bool {
    if part(r.target.as_bytes()) {
        return true;
    }
    for (k, v) in &r.headers {
        // credentials are never read
        if k == "authorization" || k == "cookie" && v.len() > 4096 {
            continue;
        }
        if part(v.as_bytes()) {
            return true;
        }
    }
    part(&r.body)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(target: &str, h: &[(&str, &str)], body: &[u8]) -> Request {
        Request { method: "POST".into(), target: target.into(), headers: h.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect(), body: body.to_vec(), ..Default::default() }
    }

    #[test]
    fn flags_what_the_rules_look_for_and_not_ordinary_traffic() {
        assert!(suspect(&req("/", &[("x-api", "${jndi:ldap://e/a}")], b"")));
        assert!(suspect(&req("/a?id=1 UNION SELECT 1", &[], b"")));
        assert!(suspect(&req("/", &[], b"q=<ScRiPt>alert(1)</script>")));
        assert!(suspect(&req("/index.php?f=../../etc/passwd", &[], b"")));
        assert!(suspect(&req("/", &[("user-agent", "() { :;}; /bin/bash -c id")], b"")));
        let mut big = vec![b'a'; 70_000];
        big.extend_from_slice(b"x=1 union select 1");
        assert!(suspect(&req("/", &[], &big)), "the end of a long body is looked at too");
        assert!(!suspect(&req("/api/v1/cart", &[("host", "shop.example"), ("user-agent", "Mozilla/5.0 (X11; Linux x86_64)"), ("accept", "*/*")], b"{\"name\":\"user1\",\"items\":[1,2,3]}")));
    }

    #[test]
    fn costs_little() {
        let r = req("/api/v1/cart?x=1", &[("host", "shop.example"), ("user-agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36"), ("accept", "text/html,application/xhtml+xml"), ("accept-language", "de-DE,de;q=0.9"), ("referer", "https://shop.example/a/b/c")], &[b'x'; 300]);
        let t = std::time::Instant::now();
        let mut n = 0;
        for _ in 0..20_000 {
            if suspect(&r) {
                n += 1;
            }
        }
        let per = t.elapsed().as_nanos() / 20_000;
        eprintln!("quick scan: {per} ns per ordinary request (debug build)");
        assert_eq!(n, 0);
        assert!(per < 200_000, "{per} ns");
    }
}
