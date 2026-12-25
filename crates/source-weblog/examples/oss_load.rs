//! Load test of the real access-log loop (`tyrosd_source_weblog::run`) with the rule-set patterns on or off: a log file is
//! filled at a given rate with lines of a corpus, CPU time and memory of the process are reported (development and release
//! gate only; the agent never runs this).
//!
//!   oss_load --corpus FILE --lines N [--rate LINES_PER_SECOND] --oss on|off [--groups a,b,c]
//!
//! Output: one JSON object (CPU microseconds per line over the whole loop, RSS, peak RSS, detections emitted).

use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

fn arg(a: &[String], n: &str) -> Option<String> {
    a.iter().position(|x| x == n).and_then(|i| a.get(i + 1).cloned())
}

fn cpu_s() -> f64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    unsafe { libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, &mut ts) };
    ts.tv_sec as f64 + ts.tv_nsec as f64 / 1e9
}

fn status_kb(key: &str) -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| s.lines().find(|l| l.starts_with(key)).and_then(|l| l.split_whitespace().nth(1).and_then(|n| n.parse().ok())))
        .unwrap_or(0)
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let corpus = std::fs::read_to_string(arg(&a, "--corpus").expect("--corpus")).expect("corpus");
    let lines: Vec<&str> = corpus.lines().collect();
    let n: usize = arg(&a, "--lines").and_then(|s| s.parse().ok()).unwrap_or(100_000);
    let rate: usize = arg(&a, "--rate").and_then(|s| s.parse().ok()).unwrap_or(20_000);
    let on = arg(&a, "--oss").as_deref() == Some("on");
    tyrosd_source_weblog::oss::set_enabled(on);
    // groups as in `web_oss_groups` (default: the agent's default groups)
    if let Some(g) = arg(&a, "--groups") {
        tyrosd_source_weblog::oss::set_groups(&g.split(',').map(str::to_string).collect::<Vec<_>>());
    }
    if on {
        // compile the pack before the measurement starts (the agent does it at the first request)
        let _ = tyrosd_source_weblog::oss::pack();
    }
    let dir = std::env::temp_dir().join(format!("oss-load-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("access.log");
    std::fs::write(&path, b"").unwrap();
    let p = path.to_string_lossy().to_string();
    let stop = Arc::new(AtomicBool::new(false));
    let emitted = Arc::new(AtomicU64::new(0));
    let (st, em) = (stop.clone(), emitted.clone());
    let recent = Arc::new(tyrosd_source_weblog::RecentPhp::default());
    let pp = p.clone();
    let th = std::thread::spawn(move || {
        tyrosd_source_weblog::run(st, recent, move || vec![pp.clone()], move |_| {
            em.fetch_add(1, Ordering::Relaxed);
        })
    });
    std::thread::sleep(Duration::from_secs(3));
    let rss0 = status_kb("VmRSS:");
    let cpu0 = cpu_s();
    let t0 = Instant::now();
    let mut f = std::fs::OpenOptions::new().append(true).open(&path).unwrap();
    let batch = (rate / 10).max(1);
    let mut written = 0usize;
    let mut buf = String::new();
    while written < n {
        buf.clear();
        for _ in 0..batch.min(n - written) {
            buf.push_str(lines[written % lines.len()]);
            buf.push('\n');
            written += 1;
        }
        f.write_all(buf.as_bytes()).unwrap();
        // pace to the requested rate
        let due = Duration::from_secs_f64(written as f64 / rate as f64);
        if let Some(w) = due.checked_sub(t0.elapsed()) {
            std::thread::sleep(w);
        }
    }
    // wait until the loop has caught up: CPU use settles
    let mut last = cpu_s();
    let mut idle = 0;
    while idle < 3 {
        std::thread::sleep(Duration::from_millis(1500));
        let c = cpu_s();
        idle = if c - last < 0.02 { idle + 1 } else { 0 };
        last = c;
    }
    let cpu1 = cpu_s();
    let wall = t0.elapsed().as_secs_f64();
    stop.store(true, Ordering::Relaxed);
    let _ = th.join();
    let _ = std::fs::remove_dir_all(&dir);
    println!(
        "{}",
        serde_json::json!({
            "oss": on, "lines": n, "rate": rate, "wall_s": wall, "cpu_s": cpu1 - cpu0,
            "cpu_us_per_line": (cpu1 - cpu0) * 1e6 / n as f64, "cpu_percent_of_one_core_at_rate": (cpu1 - cpu0) / (n as f64 / rate as f64) * 100.0,
            "rss_kb_start": rss0, "rss_kb_end": status_kb("VmRSS:"), "rss_kb_peak": status_kb("VmHWM:"),
            "detections_emitted": emitted.load(Ordering::Relaxed),
            "oss_stats": format!("{:?}", tyrosd_source_weblog::oss::stats()),
        })
    );
}
