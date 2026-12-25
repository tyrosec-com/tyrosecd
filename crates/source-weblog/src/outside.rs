//! Exception for the exposure check of the central server (B1/B2): the check requests fixed addresses of the
//! customer's own websites with its own User-Agent (`tyrosec-exposure-check/<version> (+https://tyrosec.com/en/exposure-check/)`),
//! GET only. Such a request is the operator's own check, not scanner probing: no entry in the probing statistics, no
//! evidence for the web-scanner measure, no login counter.
//!
//! Strictly narrow, so a forged User-Agent gains nothing beyond the listed addresses:
//! (1) User-Agent of the check, (2) method GET or HEAD, (3) no attack pattern in the request, (4) path (and query) is exactly
//! one of `CHECK_PATHS`. Everything else (attack patterns, brute force, other paths, installer calls, a file that is really
//! served) is judged as before. Common Log Format has no User-Agent: there the exception does not apply (behaviour as before).
//!
//! `CHECK_PATHS` is generated from `rules/outside-probe.json` (catalog of the central server, generator
//! `ci/local/out/umsetzung/B1-gen-outside-rs.py`); the PHP test `OutsideProbeTest` compares both lists.

use crate::{url_decode, Req};

/// All addresses the check may request (path, with `?query` if the query is part of the check).
pub const CHECK_PATHS: &[&str] = &[
    "/.DS_Store",
    "/.aws/credentials",
    "/.env",
    "/.env.backup",
    "/.env.local",
    "/.env.production",
    "/.git/HEAD",
    "/.git/config",
    "/.htpasswd",
    "/?rest_route=/wp/v2/users",
    "/?wsdl",
    "/Service.svc?wsdl",
    "/api-docs",
    "/api/docs",
    "/api/graphql?query=%7B__schema%7BqueryType%7Bname%7D%7D%7D",
    "/app/etc/env.php",
    "/application.properties",
    "/application.yaml",
    "/application.yml",
    "/appsettings.Production.json",
    "/appsettings.json",
    "/backup.sql",
    "/backup.tar.gz",
    "/backup.zip",
    "/compose.yaml",
    "/composer.json",
    "/composer.lock",
    "/config/config.php",
    "/configuration.php.bak",
    "/database.sql",
    "/db.sql",
    "/docker-compose.yaml",
    "/docker-compose.yml",
    "/docs",
    "/dump.sql",
    "/graphiql",
    "/graphql",
    "/graphql?query=%7B__schema%7BqueryType%7Bname%7D%7D%7D",
    "/htdocs.zip",
    "/info.php",
    "/nginx_status",
    "/openapi.json",
    "/package.json",
    "/phpinfo.php",
    "/playground",
    "/public_html.zip",
    "/server-info",
    "/server-status",
    "/service.asmx?wsdl",
    "/service?wsdl",
    "/site.zip",
    "/sites/default/settings.php",
    "/status.php",
    "/stub_status",
    "/swagger-ui.html",
    "/swagger-ui/",
    "/swagger.json",
    "/swagger/v1/swagger.json",
    "/typo3conf/LocalConfiguration.php",
    "/v1/graphql?query=%7B__schema%7BqueryType%7Bname%7D%7D%7D",
    "/v2/api-docs",
    "/v3/api-docs",
    "/wp-config.php.bak",
    "/wp-json/wp/v2/users",
    "/www.zip",
    "/xmlrpc.php",
];

/// Version-independent: `tyrosec-exposure-check/<digits and dots>` followed by end or a space (`/1` of the old check too).
pub fn is_checker_ua(ua: &str) -> bool {
    let Some(rest) = ua.strip_prefix("tyrosec-exposure-check/") else { return false };
    let ver = rest.split(' ').next().unwrap_or("");
    !ver.is_empty() && ver.split('.').all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

static PROBE_IPS: std::sync::Mutex<Vec<std::net::IpAddr>> = std::sync::Mutex::new(Vec::new());

/// 0.9.19 (real case: access log in Common Log Format, no User-Agent): addresses the exposure check comes from, from the agent
/// configuration (`outside_probe_ips` in agent.toml, set by the operator - never from a request header). A request from one of
/// them counts as the operator's check just like one with the check's User-Agent, under the same strict conditions (GET/HEAD,
/// no attack pattern, exact catalog path). At most 16 entries, invalid entries are ignored.
pub fn set_probe_ips(ips: &[String]) {
    // IPv4-mapped IPv6 (`::ffff:203.0.113.5`, as dual-stack servers log it) is the same address as the IPv4 form
    let v: Vec<std::net::IpAddr> = ips.iter().filter_map(|s| s.trim().parse::<std::net::IpAddr>().ok()).map(|a| a.to_canonical()).take(16).collect();
    *PROBE_IPS.lock().unwrap_or_else(|e| e.into_inner()) = v;
}

pub fn probe_ip(ip: &str) -> bool {
    let Ok(a) = ip.parse::<std::net::IpAddr>() else { return false };
    PROBE_IPS.lock().unwrap_or_else(|e| e.into_inner()).contains(&a.to_canonical())
}

/// Request of the operator's exposure check (see module description). `attack` = result of `attack_pattern(r)`.
pub fn outside_check(r: &Req, attack: Option<&str>) -> bool {
    if attack.is_some() || !matches!(r.method.as_str(), "GET" | "HEAD") || !(is_checker_ua(&r.ua) || probe_ip(&r.ip)) {
        return false;
    }
    if r.query.is_empty() {
        return CHECK_PATHS.contains(&r.path.as_str());
    }
    // encoded or decoded query: compare decoded
    let q = url_decode(&r.query);
    CHECK_PATHS.iter().any(|c| c.split_once('?').is_some_and(|(cp, cq)| cp == r.path && url_decode(cq) == q))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{attack_pattern, parse_line};

    const UA2: &str = "tyrosec-exposure-check/2.0 (+https://tyrosec.com/en/exposure-check/)";

    fn req(m: &str, target: &str, st: u16, ua: &str) -> Req {
        parse_line(&format!(r#"198.51.100.20 - - [11/Dec/2026:12:00:00 +0100] "{m} {target} HTTP/1.1" {st} 150 "-" "{ua}""#)).unwrap()
    }
    fn oc(r: &Req) -> bool {
        outside_check(r, attack_pattern(r))
    }

    #[test]
    fn ua_forms() {
        assert!(is_checker_ua(UA2));
        assert!(is_checker_ua("tyrosec-exposure-check/1 (+https://tyrosec.com)"));
        assert!(is_checker_ua("tyrosec-exposure-check/12.3.4"));
        for bad in ["", "-", "tyrosec-exposure-checker/1", "tyrosec-exposure-check/", "tyrosec-exposure-check/1.", "tyrosec-exposure-check/x", "tyrosec-exposure-check/1x", "Mozilla/5.0 tyrosec-exposure-check/2.0", "curl/8"] {
            assert!(!is_checker_ua(bad), "{bad}");
        }
    }

    #[test]
    fn checker_requests_are_recognised() {
        assert!(oc(&req("GET", "/swagger.json", 404, UA2)));
        assert!(oc(&req("HEAD", "/.env", 404, "tyrosec-exposure-check/1 (+https://tyrosec.com)")));
        assert!(oc(&req("GET", "/graphql?query=%7B__schema%7BqueryType%7Bname%7D%7D%7D", 400, UA2)));
        assert!(oc(&req("GET", "/graphql?query={__schema{queryType{name}}}", 400, UA2)), "decoded form");
        assert!(oc(&req("GET", "/service.asmx?wsdl", 404, UA2)));
        assert!(oc(&req("GET", "/?rest_route=/wp/v2/users", 200, UA2)));
    }

    #[test]
    fn everything_else_stays_as_before() {
        assert!(!oc(&req("POST", "/swagger.json", 404, UA2)), "method");
        assert!(!oc(&req("GET", "/admin", 404, UA2)), "path not in the catalog");
        assert!(!oc(&req("GET", "/swagger.json?x=1", 404, UA2)), "unknown query");
        assert!(!oc(&req("GET", "/graphql?query=%7Bme%7D", 404, UA2)), "other query");
        assert!(!oc(&req("GET", "/wp-admin/../../etc/passwd", 404, UA2)), "traversal");
        assert!(!oc(&req("GET", "/swagger.json", 404, "tyrosec-exposure-checker/1")), "forged UA");
        assert!(!oc(&req("GET", "/swagger.json", 404, "-")), "no UA");
        // an attack pattern with the right UA and a catalog path stays an attack
        let r = req("GET", "/.env?x=1%20union%20select%201", 404, UA2);
        assert!(!oc(&r));
        let r = req("GET", "/swagger.json", 404, "tyrosec-exposure-check/2.0 (+https://x/?a=${jndi:ldap://x})");
        assert!(r.ua.contains("jndi"));
    }

    fn line(ip: &str, m: &str, target: &str, st: u16, size: u64, ua: &str) -> Req {
        parse_line(&format!(r#"{ip} - - [11/Dec/2026:12:00:00 +0100] "{m} {target} HTTP/1.1" {st} {size} "-" "{ua}""#)).unwrap()
    }
    fn stats(a: &mut crate::Analyzer) -> Option<serde_json::Value> {
        a.flush(true).into_iter().find_map(|o| match o {
            crate::Out::Detect(d) if d.rule == "web_probes" => serde_json::from_str(&d.detail).ok(),
            _ => None,
        })
    }

    /// 404 on typical scanner paths: the check leaves no trace, any other client does (regression of `probe()`)
    #[test]
    fn check_requests_leave_no_probing_statistics() {
        use std::sync::Arc;
        let mut a = crate::Analyzer::new(Arc::new(crate::RecentPhp::default()));
        let mut n = 0;
        for p in CHECK_PATHS.iter().filter(|p| p.starts_with("/.") || p.contains("backup") || p.contains("php")) {
            assert!(a.feed(&line("203.0.113.77", "GET", p, 404, 300, UA2), "l").is_empty(), "{p}");
            n += 1;
        }
        assert!(n >= 10);
        assert!(stats(&mut a).is_none(), "the check is not scanner probing");
        // the same requests from another client are probing as before
        for p in CHECK_PATHS.iter().filter(|p| p.starts_with("/.") || p.contains("backup") || p.contains("php")) {
            a.feed(&line("203.0.113.78", "GET", p, 404, 300, "curl/8.5"), "l");
        }
        let v = stats(&mut a).expect("probing statistics of the other client");
        assert_eq!(v["ips"][0]["ip"], "203.0.113.78");
        assert_eq!(v["ips"].as_array().unwrap().len(), 1);
    }

    /// 0.9.19 (real case 15.12.): a catch-all answer of 124 bytes for a 29 MB dump is no download; a really served or
    /// large partly served dump is still reported; the probe address comes from the configuration only
    #[test]
    fn stand_in_answer_is_no_download_but_real_dumps_stay() {
        use std::sync::Arc;
        let root = std::env::temp_dir().join(format!("oc-size-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let f = std::fs::File::create(root.join("dump.sql")).unwrap();
        f.set_len(29 * 1024 * 1024).unwrap();
        drop(f);
        // global state of the probe addresses: reset even when an assertion fails
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                set_probe_ips(&[]);
            }
        }
        let _reset = Reset;
        let probe = "203.0.113.201";
        set_probe_ips(&[probe.to_string(), "not an ip".to_string()]);
        // `fb`: the website answered another (not existing) address with a page of this size before = its fallback page
        let judge_fb = |ip: &str, m: &str, st: u16, size: u64, fb: Option<u64>| -> Option<(String, String)> {
            let mut a = crate::Analyzer::new(Arc::new(crate::RecentPhp::default()));
            a.set_sites(vec![(root.to_string_lossy().into_owned(), String::new())]);
            if let Some(n) = fb {
                a.feed(&line("198.51.100.77", "GET", "/backup.sql", 200, n, "-"), "l");
            }
            let out = a.feed(&line(ip, m, "/dump.sql", st, size, "-"), "l");
            out.into_iter().find_map(|o| match o {
                crate::Out::Detect(d) if d.rule == "web_sensitive_file_served" => Some((d.severity, d.detail)),
                _ => None,
            })
        };
        let judge = |ip: &str, m: &str, st: u16, size: u64| judge_fb(ip, m, st, size, None);
        // 124 bytes with status 200 and the site's confirmed fallback page of that size: nothing, from the check and from anyone
        assert!(judge_fb("198.51.100.9", "GET", 200, 124, Some(150)).is_none());
        // merged with 0.9.18: the exposure check (probe address on a catalog path) is never a placeholder - it reads only the first bytes
        let (sev, d) = judge_fb(probe, "GET", 200, 124, Some(124)).expect("the check's own request is a real hit");
        assert_eq!(sev, "high");
        assert!(d.contains("exposure check"), "{d}");
        assert_eq!(judge_fb("198.51.100.9", "GET", 200, 31_000, Some(31_000)).unwrap().0, "high", "a taught 31 KB size explains nothing");
        // without that confirmation the first bytes of a dump are a possible partial download: reported (0.9.18 rating, high)
        let (sev, d) = judge("198.51.100.9", "GET", 200, 31_000).expect("unconfirmed small answer is reported");
        assert_eq!(sev, "high");
        assert!(d.contains("Only 31000 of"), "{d}");
        assert_eq!(judge_fb("198.51.100.9", "GET", 200, 31_000, Some(500)).unwrap().0, "high", "fallback of another size confirms nothing");
        // 1-4 KB without a confirmed fallback is a hit, with one it is the stand-in page
        assert!(judge("198.51.100.9", "GET", 200, 2_000).is_some());
        assert!(judge_fb("198.51.100.9", "GET", 200, 2_000, Some(2_000)).is_none());
        // a stand-in answer must not teach the fallback size: a later small answer of the same size is still reported
        {
            let mut a = crate::Analyzer::new(Arc::new(crate::RecentPhp::default()));
            a.set_sites(vec![(root.to_string_lossy().into_owned(), String::new())]);
            let first = a.feed(&line("198.51.100.9", "GET", "/dump.sql", 200, 31_000, "-"), "l");
            assert_eq!(first.len(), 1);
            assert!(!a.is_fallback_for_test(31_000));
            // partial first, whole later: both are reported (the dedup key carries the severity)
            let whole = a.feed(&line("198.51.100.9", "GET", "/dump.sql", 200, 29 * 1024 * 1024, "-"), "l");
            assert!(whole.iter().any(|o| matches!(o, crate::Out::Detect(d) if d.severity == "high")), "complete download after a partial one");
        }
        // IPv4-mapped IPv6 as logged by dual-stack servers is the configured IPv4 address
        assert!(probe_ip("::ffff:203.0.113.201") && !probe_ip("::ffff:203.0.113.202"));
        set_probe_ips(&["::ffff:203.0.113.5".to_string()]);
        assert!(probe_ip("203.0.113.5"));
        set_probe_ips(&[probe.to_string(), "not an ip".to_string()]);
        // the whole file, or most of it: high; compressed (30 %) or cut after 2 MB: reported, one level lower with a note
        assert_eq!(judge("198.51.100.9", "GET", 200, 29 * 1024 * 1024).unwrap().0, "high");
        assert_eq!(judge("198.51.100.9", "GET", 200, 20 * 1024 * 1024).unwrap().0, "high");
        // merged with 0.9.18: a compressed or cut transfer is never lowered
        assert_eq!(judge("198.51.100.9", "GET", 200, 9 * 1024 * 1024).unwrap().0, "high");
        assert_eq!(judge("198.51.100.9", "GET", 200, 2 * 1024 * 1024).unwrap().0, "high", "cut transfer: data has left");
        // a 206 answer (range) is a download, not judged by size
        assert_eq!(judge("198.51.100.9", "GET", 206, 5000).map(|x| x.0).unwrap_or_default(), "");
        // the probe address is named in the report of a real download
        let (_, d) = judge(probe, "GET", 200, 29 * 1024 * 1024).unwrap();
        assert!(d.contains("exposure check"), "{d}");
        // the probe address alone proves nothing for other paths or attack patterns (only for catalog paths, like the User-Agent)
        let r = line(probe, "GET", "/admin", 404, 100, "-");
        assert!(!outside_check(&r, None) && probe_ip(probe) && !probe_ip("203.0.113.202") && !probe_ip("not an ip"));
        assert!(outside_check(&line(probe, "GET", "/swagger.json", 404, 100, "-"), None), "catalog path from the configured address");
        assert!(!outside_check(&line(probe, "POST", "/swagger.json", 404, 100, "-"), None));
        assert!(!outside_check(&line("203.0.113.202", "GET", "/swagger.json", 404, 100, "-"), None), "another address, no User-Agent");
        assert_eq!(crate::answer_share(&line(probe, "HEAD", "/x", 200, 0, "-"), 1 << 30), crate::AnswerShare::Whole);
        std::fs::remove_dir_all(&root).ok();
    }

    /// a file that is really served stays a finding, with a note that the check requested it
    #[test]
    fn real_leak_found_by_the_check_is_still_reported() {
        use std::sync::Arc;
        let root = std::env::temp_dir().join(format!("oc-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join(".env"), "APP_KEY=x
").unwrap();
        let mut a = crate::Analyzer::new(Arc::new(crate::RecentPhp::default()));
        a.set_sites(vec![(root.to_string_lossy().into_owned(), String::new())]);
        let out = a.feed(&line("203.0.113.77", "GET", "/.env", 200, 20, UA2), "l");
        std::fs::remove_dir_all(&root).ok();
        let [crate::Out::Detect(d)] = out.as_slice() else { panic!("expected one finding") };
        assert_eq!((d.rule.as_str(), d.severity.as_str()), ("web_sensitive_file_served", "high"));
        assert!(d.detail.contains("tyrosec exposure check"), "{}", d.detail);
        assert!(stats(&mut a).is_none());
    }

    /// 200 on a fallback page without a real file (web root known): no finding, no statistics for the check, statistics for others
    #[test]
    fn fallback_answers_to_the_check_are_not_probing() {
        use std::sync::Arc;
        let root = std::env::temp_dir().join(format!("oc2-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let mut a = crate::Analyzer::new(Arc::new(crate::RecentPhp::default()));
        a.set_sites(vec![(root.to_string_lossy().into_owned(), String::new())]);
        assert!(a.feed(&line("203.0.113.77", "GET", "/.env", 200, 900, UA2), "l").is_empty());
        assert!(stats(&mut a).is_none());
        assert!(a.feed(&line("203.0.113.79", "GET", "/.env", 200, 901, "x"), "l").is_empty());
        std::fs::remove_dir_all(&root).ok();
        assert_eq!(stats(&mut a).unwrap()["ips"][0]["ip"], "203.0.113.79");
    }

    /// an attack with the check's User-Agent on a catalog path is still an attack mark
    #[test]
    fn forged_check_agent_does_not_hide_an_attack() {
        use std::sync::Arc;
        let mut a = crate::Analyzer::new(Arc::new(crate::RecentPhp::default()));
        a.feed(&line("203.0.113.80", "GET", "/swagger.json?x=1%20union%20select%201,2", 404, 100, UA2), "l");
        let v = stats(&mut a).expect("attack counted");
        assert!(v["ips"][0]["paths"][0][0].as_str().unwrap().starts_with("[attack:"), "{v}");
    }

    /// Common Log Format has no User-Agent: the exception does not apply (behaviour as before)
    #[test]
    fn common_log_without_agent_counts_as_before() {
        use std::sync::Arc;
        let mut a = crate::Analyzer::new(Arc::new(crate::RecentPhp::default()));
        let r = parse_line(r#"203.0.113.81 - - [11/Dec/2026:12:00:00 +0100] "GET /.git/config HTTP/1.1" 404 100"#).unwrap();
        assert_eq!(r.ua, "");
        a.feed(&r, "l");
        assert!(stats(&mut a).is_some());
    }

    #[test]
    fn no_catalog_address_is_an_attack_pattern() {
        for p in CHECK_PATHS {
            let r = req("GET", p, 404, UA2);
            assert_eq!(attack_pattern(&r), None, "{p}");
            assert!(outside_check(&r, None), "{p}");
            let r2 = req("GET", p, 404, "curl/8.5");
            assert!(!outside_check(&r2, None), "{p}");
        }
    }
}
