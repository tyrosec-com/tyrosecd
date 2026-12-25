//! Offline evaluation of the rule-set pattern pack on a log file or a test corpus (development and release gate only; the
//! agent never runs this).
//!
//!   oss_eval --corpus FILE [--tsv] [--pack PACK.json] [--max-pl N] [--stats] [--lines-out FILE] [--repeat N] [--equiv] [--mask M]
//!
//! - `FILE`: Apache/nginx access log lines, or with `--tsv` the corpus format of `tools/rules-oss/make_crs_corpus.py`
//!   (`kind<TAB>test<TAB>expected<TAB>forbidden<TAB>flags<TAB>log line`).
//! - `--pack`: pattern pack to use instead of the embedded one (candidate packs during selection).
//! - `--stats`: count every matching pattern (naive evaluation) – needed for the noise selection.
//! - `--repeat N`: evaluate the file N times with the optimised path and report microseconds per line (CPU measurement).
//! - `--equiv`: compare the optimised evaluation (prefilter, caches, two passes, second backwards) with the reference evaluation
//!   (no shortcut) on every line and report the number of deviations (`equiv_deviations`, must be 0).
//! - `--groups a,b,c` / `--mask M`: groups of the optimised evaluation (default all groups); `--groups default` is not special:
//!   name them (the agent default is exploit,traversal,scanner,rfi,xss).
//! Output: one JSON object on stdout.

use std::collections::BTreeMap;
use std::io::{BufRead, Write};
use std::time::Instant;
use tyrosd_source_weblog::oss::{Memo, Pack};
use tyrosd_source_weblog::{attack_pattern, parse_line};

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
    let corpus = arg(&a, "--corpus").expect("--corpus FILE");
    let tsv = a.iter().any(|x| x == "--tsv");
    let stats = a.iter().any(|x| x == "--stats");
    let repeat: usize = arg(&a, "--repeat").and_then(|s| s.parse().ok()).unwrap_or(0);
    let max_pl: u8 = arg(&a, "--max-pl").and_then(|s| s.parse().ok()).unwrap_or(9);
    let rss0 = rss_kb();
    let t_build = Instant::now();
    let pack = match arg(&a, "--pack") {
        Some(p) => Pack::from_json(&std::fs::read_to_string(p).expect("pack")).expect("pack json"),
        None => Pack::from_json(&std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/data/oss_web_patterns.json")).unwrap()).unwrap(),
    };
    let build_ms = t_build.elapsed().as_millis();
    let rss1 = rss_kb();
    let allowed: Vec<bool> = (0..pack.len()).map(|i| pack.pattern(i).pl <= max_pl).collect();

    let f = std::io::BufReader::new(std::fs::File::open(&corpus).expect("corpus"));
    let mut rows: Vec<(String, String, String, String, String, String)> = vec![]; // kind, test, pos, neg, line, flags
    for l in f.lines().map_while(Result::ok) {
        if tsv {
            let p: Vec<&str> = l.splitn(6, '\t').collect();
            if p.len() == 6 {
                rows.push((p[0].into(), p[1].into(), p[2].into(), p[3].into(), p[5].into(), p[4].into()));
            }
        } else if !l.is_empty() {
            rows.push((String::new(), String::new(), String::new(), String::new(), l, String::new()));
        }
    }
    let reqs: Vec<_> = rows.iter().map(|r| parse_line(&r.4)).collect();
    let rss_corpus = rss_kb();

    let mut per_pat: BTreeMap<String, u64> = BTreeMap::new();
    let mut per_group: BTreeMap<String, u64> = BTreeMap::new();
    let (mut parsed, mut old_n, mut new_any, mut both) = (0u64, 0u64, 0u64, 0u64);
    let mut memo = Memo::default();
    let mut lines_out = arg(&a, "--lines-out").map(|p| std::io::BufWriter::new(std::fs::File::create(p).unwrap()));
    for (row, rq) in rows.iter().zip(reqs.iter()) {
        let Some(r) = rq else { continue };
        parsed += 1;
        let old = attack_pattern(r);
        let hits: Vec<usize> = if stats { pack.scan_naive(r) } else { pack.scan(r, &mut memo) };
        let hits: Vec<usize> = hits.into_iter().filter(|&i| allowed[i]).collect();
        for &i in &hits {
            *per_pat.entry(pack.pattern(i).id.clone()).or_default() += 1;
        }
        let groups = pack.groups_of(&hits);
        for g in &groups {
            *per_group.entry(g.clone()).or_default() += 1;
        }
        if old.is_some() {
            old_n += 1;
        }
        if !groups.is_empty() {
            new_any += 1;
            if old.is_some() {
                both += 1;
            }
        }
        if let Some(w) = lines_out.as_mut() {
            let ids: Vec<&str> = hits.iter().map(|&i| pack.pattern(i).id.as_str()).collect();
            writeln!(w, "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}", row.0, row.1, row.2, row.3, old.unwrap_or("-"), groups.join(","), ids.join(","), row.5).unwrap();
        }
    }
    let mask: u64 = match arg(&a, "--groups") {
        Some(g) => pack.mask_of(&g.split(',').collect::<Vec<_>>()),
        None => arg(&a, "--mask").and_then(|s| s.parse().ok()).unwrap_or(u64::MAX),
    };
    let mut deviations = 0u64;
    if a.iter().any(|x| x == "--equiv") {
        let ok: Vec<_> = reqs.iter().flatten().collect();
        let mut m = Memo::default();
        for pass in 0..2 {
            let it: Box<dyn Iterator<Item = &&tyrosd_source_weblog::Req>> = if pass == 0 { Box::new(ok.iter()) } else { Box::new(ok.iter().rev()) };
            for r in it {
                let fast = pack.groups_of(&pack.scan_with(r, &mut m, mask));
                let slow: Vec<usize> = pack.scan_naive(r).into_iter().filter(|&i| mask == u64::MAX || pack.in_mask(i, mask)).collect();
                if fast != pack.groups_of(&slow) {
                    deviations += 1;
                    if deviations <= 5 {
                        eprintln!("deviation: {} ?{} fast {:?} slow {:?}", r.path, r.query, fast, pack.groups_of(&slow));
                    }
                }
            }
        }
    }
    let (mut us_opt, mut us_ist) = (0.0, 0.0);
    if repeat > 0 {
        let reqs_ok: Vec<_> = reqs.iter().flatten().collect();
        let n = (reqs_ok.len() * repeat) as f64;
        let mut m = Memo::default();
        let t = cpu_s();
        let mut sink = 0usize;
        for _ in 0..repeat {
            for r in &reqs_ok {
                sink += pack.scan_with(r, &mut m, mask).len();
            }
        }
        us_opt = (cpu_s() - t) * 1e6 / n;
        let t = cpu_s();
        for _ in 0..repeat {
            for r in &reqs_ok {
                sink += attack_pattern(r).is_some() as usize;
            }
        }
        us_ist = (cpu_s() - t) * 1e6 / n;
        eprintln!("sink {sink}");
    }
    if a.iter().any(|x| x == "--profile") {
        let mut ns: Vec<u64> = vec![];
        for r in reqs.iter().flatten() {
            pack.profile(r, &mut ns);
        }
        let mut v: Vec<(u64, &str)> = ns.iter().enumerate().map(|(i, n)| (*n, pack.pattern(i).id.as_str())).collect();
        v.sort_by(|x, y| y.0.cmp(&x.0));
        let total: u64 = ns.iter().sum();
        eprintln!("profile: total {} ms over {} requests", total / 1_000_000, parsed);
        for (n, id) in v.iter().take(15) {
            eprintln!("  {:>8.2} us/req  {id}", *n as f64 / 1000.0 / parsed.max(1) as f64);
        }
    }
    let rss2 = rss_kb();
    let out = serde_json::json!({
        "lines": rows.len(), "parsed": parsed, "ist_any": old_n, "new_any": new_any, "both": both,
        "new_only": new_any - both, "patterns": pack.len(), "failed": pack.failed.len(), "failed_list": pack.failed,
        "per_group": per_group, "per_pattern": per_pat,
        "build_ms": build_ms, "rss_kb_before": rss0, "rss_kb_after_build": rss1, "rss_kb_after_corpus": rss_corpus, "rss_kb_end": rss2, "rss_growth_while_scanning_kb": rss2 as i64 - rss_corpus as i64,
        "equiv_deviations": deviations, "us_per_line_new": us_opt, "us_per_line_existing_rules": us_ist,
    });
    println!("{}", serde_json::to_string(&out).unwrap());
}
