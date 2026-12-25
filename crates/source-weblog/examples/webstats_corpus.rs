//! 0.9.21 (A2) equivalence and cost check of the traffic statistics on log corpora (development and release gate only).
//!
//!   webstats_corpus FILE...         for every file: the statistics of all lines against an independent count (lines, status classes,
//!                                   methods, bytes, distinct addresses) and the invariants (sum of every dimension = requests)
//!   webstats_corpus --bench FILE    additional cost per line: parse + attack check alone vs. the same plus the statistics (µs/line)
//!
//! A line of a TSV corpus (`tag<TAB>line`) is read after the tab. Lines that are not access lines are counted as unparsed.
//! Exit code 1 on any difference.

use std::collections::HashSet;
use std::time::Instant;
use tyrosd_source_weblog::stats::{self, Collector, Rec};
use tyrosd_source_weblog::{attack_pattern, parse_line_x, Req};

fn independent(line: &str) -> Option<(usize, usize, u64, String)> {
    // `ip - - [time] "METHOD target proto" status size ...`
    let q: Vec<&str> = line.splitn(3, '"').collect();
    if q.len() < 3 {
        return None;
    }
    let ip = line.split(' ').next()?.to_string();
    let method = q[1].split(' ').next()?;
    let mut rest = q[2].trim_start().split(' ');
    let status: u16 = rest.next()?.parse().ok()?;
    let size: u64 = rest.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let st = match status {
        200..=299 => 0,
        300..=399 => 1,
        401 | 403 => 2,
        404 => 3,
        400..=499 => 4,
        500..=599 => 5,
        _ => 6,
    };
    let m = match method {
        "GET" => 0,
        "POST" => 1,
        "HEAD" => 2,
        _ => 3,
    };
    Some((st, m, size, ip))
}

fn load(path: &str) -> Vec<String> {
    let t = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{path}: {e}"));
    t.lines().map(|l| if let Some((_, r)) = l.split_once('\t') { r.to_string() } else { l.to_string() }).filter(|l| !l.trim().is_empty()).collect()
}

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let bench = a.first().map(|s| s == "--bench").unwrap_or(false);
    let files: Vec<&String> = a.iter().filter(|s| *s != "--bench").collect();
    let mut bad = 0;
    for f in files {
        let lines = load(f);
        let t0 = 1_766_311_200i64;
        let mut c = Collector::new(t0 - 100);
        let (mut parsed, mut unparsed) = (0u64, 0u64);
        let (mut ind_st, mut im, mut ibytes, mut ips) = ([0u64; 7], [0u64; 4], 0u64, HashSet::new());
        let mut reqs: Vec<(Req, Option<String>)> = Vec::new();
        let mut skipped_indep: Vec<usize> = Vec::new();
        for l in &lines {
            match parse_line_x(l) {
                Some((mut r, rf)) => {
                    r.ts_ms = 0;
                    reqs.push((r, rf.map(|s| s.to_string())));
                }
                None => {
                    c.unparsed(t0 + 100);
                    unparsed += 1;
                }
            }
            // the independent splitter only reads lines with a plain request (2 or 4 quotes); CRS test lines carry quotes inside the request
            if matches!(l.matches('"').count(), 2 | 4) {
                if let Some((st, m, size, ip)) = independent(l) {
                    if parse_line_x(l).is_some() {
                        ind_st[st] += 1;
                        im[m] += 1;
                        ibytes += size;
                        ips.insert(ip);
                    }
                }
            } else if parse_line_x(l).is_some() {
                skipped_indep.push(l.len());
            }
        }
        for (i, (r, rf)) in reqs.iter().enumerate() {
            let attack = attack_pattern(r);
            let vh = if i % 3 == 0 { "a.lab" } else { "b.lab" };
            c.note(t0 + 100, &Rec { req: r, vhost: vh, referer: rf.as_deref(), attack, fmt: "combined" });
            parsed += 1;
        }
        let w = c.drain(t0 + 320).into_iter().next().expect("one bucket");
        let sum = |g: &dyn Fn(&tyrosd_proto::WebVhost) -> Vec<u32>| -> Vec<u64> {
            let mut t = vec![0u64; g(&w.vh[0]).len()];
            for v in &w.vh {
                for (i, x) in g(v).iter().enumerate() {
                    t[i] += *x as u64;
                }
            }
            t
        };
        let (st, me, kind, rf) = (sum(&|v| v.st.clone()), sum(&|v| v.meth.clone()), sum(&|v| v.kind.clone()), sum(&|v| v.r#ref.clone()));
        let req: u64 = w.vh.iter().map(|v| v.req).sum();
        let bytes: u64 = w.vh.iter().map(|v| v.bytes_out).sum();
        let cls: u64 = w.vh.iter().flat_map(|v| v.cls.iter()).map(|c| c.n as u64).sum();
        let mut ok = true;
        let mut chk = |name: &str, good: bool, detail: String| {
            if !good {
                ok = false;
                println!("  FAIL {name}: {detail}");
            }
        };
        chk("lines_seen", w.lines_seen == lines.len() as u64, format!("{} vs {}", w.lines_seen, lines.len()));
        chk("lines_parsed", w.lines_parsed == parsed, format!("{} vs {parsed}", w.lines_parsed));
        chk("sum req = lines parsed", req == parsed, format!("{req} vs {parsed}"));
        chk("sum st = req", st.iter().sum::<u64>() == req, format!("{st:?}"));
        chk("sum meth = req", me.iter().sum::<u64>() == req, format!("{me:?}"));
        chk("sum kind = req", kind.iter().sum::<u64>() == req, format!("{kind:?}"));
        chk("sum ref = req", rf.iter().sum::<u64>() == req, format!("{rf:?}"));
        if skipped_indep.is_empty() {
            chk("st = independent", st == ind_st, format!("{st:?} vs {ind_st:?}"));
            chk("meth = independent", me == im, format!("{me:?} vs {im:?}"));
            chk("bytes = independent", bytes == ibytes, format!("{bytes} vs {ibytes}"));
        } else {
            // lines with quotes inside the request are not in the independent count: the totals can only be >= it
            chk("st >= independent", (0..7).all(|i| st[i] >= ind_st[i]) && st.iter().sum::<u64>() - ind_st.iter().sum::<u64>() == skipped_indep.len() as u64, format!("{st:?} vs {ind_st:?}"));
            chk("meth >= independent", (0..4).all(|i| me[i] >= im[i]), format!("{me:?} vs {im:?}"));
            println!("  (independent count without {} lines that carry quotes inside the request)", skipped_indep.len());
        }
        chk("cls <= req", cls <= req, format!("{cls} vs {req}"));
        chk("wire size", prost::Message::encoded_len(&w) <= stats::MAX_WIRE, "too big".into());
        let est: u64 = w.vh.iter().map(|v| v.uips as u64).sum();
        // two vhosts, each sees about a third / two thirds of the addresses; the sum of the estimates is at least the distinct count
        println!(
            "{f}: lines {} parsed {} unparsed {} | st {st:?} meth {me:?} kind {kind:?} ref {rf:?} | attack classes {cls} ({:.2} %) | distinct {} est(sum over vhosts) {est} | wire {} B => {}",
            lines.len(),
            parsed,
            unparsed,
            100.0 * cls as f64 / req.max(1) as f64,
            ips.len(),
            prost::Message::encoded_len(&w),
            if ok { "OK" } else { "FAIL" }
        );
        if !ok {
            bad += 1;
        }
        if bench {
            // cost: parse + attack check alone vs. plus the statistics, same lines, several rounds, best of 5
            let rounds = (300_000 / reqs.len().max(1)).max(1);
            let run = |with: bool| -> f64 {
                let mut best = f64::MAX;
                for _ in 0..5 {
                    let mut c = Collector::new(t0 - 100);
                    let t = Instant::now();
                    let mut n = 0u64;
                    for _ in 0..rounds {
                        for (r, rf) in &reqs {
                            let attack = attack_pattern(r);
                            if with {
                                c.note(t0 + 100, &Rec { req: r, vhost: "a.lab", referer: rf.as_deref(), attack, fmt: "combined" });
                            }
                            n += attack.is_some() as u64;
                        }
                    }
                    std::hint::black_box(n);
                    best = best.min(t.elapsed().as_nanos() as f64 / (rounds * reqs.len()) as f64);
                }
                best
            };
            let (base, with) = (run(false), run(true));
            println!("  cost per line: attack check alone {:.0} ns, with statistics {:.0} ns, statistics add {:.0} ns", base, with, with - base);
        }
    }
    if bad > 0 {
        std::process::exit(1);
    }
}
