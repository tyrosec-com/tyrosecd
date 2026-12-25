//! Memory and time under hostile request shapes (review 2026-12-19 H2): unique long paths, traversal strings, encoded strings.
//! Uses only API that existed before the review fixes (`Pack::from_json`, `Memo`, `scan`), so the same file can be run against the
//! old and the new engine.
//!
//!   oss_stress [--n 6000] [--kind long|dots|pct]
//!
//! Output: one JSON line with the resident memory growth and the CPU time per request.

use tyrosd_source_weblog::oss::{Memo, Pack};
use tyrosd_source_weblog::Req;

fn arg(a: &[String], n: &str) -> Option<String> {
    a.iter().position(|x| x == n).and_then(|i| a.get(i + 1).cloned())
}

fn cpu_s() -> f64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    unsafe { libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, &mut ts) };
    ts.tv_sec as f64 + ts.tv_nsec as f64 / 1e9
}

fn rss_kb() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| s.lines().find(|l| l.starts_with("VmRSS:")).and_then(|l| l.split_whitespace().nth(1).and_then(|n| n.parse().ok())))
        .unwrap_or(0)
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let n: usize = arg(&a, "--n").and_then(|s| s.parse().ok()).unwrap_or(6000);
    let kind = arg(&a, "--kind").unwrap_or_else(|| "long".into());
    let pack = Pack::from_json(&std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/data/oss_web_patterns.json")).unwrap()).unwrap();
    let mut memo = Memo::default();
    let rss0 = rss_kb();
    let t = cpu_s();
    let mut sink = 0usize;
    for i in 0..n {
        let path = match kind.as_str() {
            // 15 KB of letters, unique per request (the line limit of the agent is 16 KiB)
            "long" => format!("/{}-{i}", "x".repeat(15_000)),
            // 5000 x "../"
            "dots" => format!("/{}{i}", "../".repeat(5_000)),
            // 5000 x "%25.." (encoded twice)
            _ => format!("/{}{i}", "%25..".repeat(3_000)),
        };
        let r = Req { vhost: String::new(), ip: "203.0.113.9".into(), method: "GET".into(), path, query: format!("a={i}"), status: 404, size: 0, ua: format!("ua{i}"), ts_ms: 0 };
        sink += pack.scan(&r, &mut memo).len();
    }
    let secs = cpu_s() - t;
    let rss1 = rss_kb();
    println!(
        "{{\"kind\":\"{kind}\",\"n\":{n},\"rss_growth_mb\":{:.1},\"us_per_request\":{:.1},\"sink\":{sink}}}",
        (rss1 as f64 - rss0 as f64) / 1024.0,
        secs * 1e6 / n as f64
    );
}
