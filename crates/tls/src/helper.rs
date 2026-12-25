//! The helper process loop (child of the agent): drain events in batches, judge, print JSON lines to the parent.
//!
//! The kernel side sits behind the `Source` trait, so the whole loop (batching, budgets, lost-event handling, output
//! format, de-duplication) is tested without a kernel. Output lines (stdout, one JSON object per line):
//! `hello`, `stats` (every 10 s), `finding`, `stop`. The clear text is never printed.

use crate::budget::{Governor, Sample, Trip, Verdict, WINDOW_MS};
use crate::inspect::{Finding, Options};
use crate::pipeline::Pipeline;
use crate::support::Scan;
use serde::Serialize;
use std::collections::HashMap;
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

#[derive(Debug, Default, Clone, Serialize, PartialEq, Eq)]
pub struct Kernel {
    pub tls_calls: u64,
    pub tls_events: u64,
    pub tls_dropped_events: u64,
    pub tls_bytes: u64,
    pub fd_hit: u64,
    pub fd_miss: u64,
    pub skipped_small: u64,
    pub filtered_comm: u64,
    /// calls shed by the token bucket in the kernel (a flood is cut there, the helper is not stopped by it)
    pub rate_dropped: u64,
    /// calls of processes with the right name but without the identity of a trusted web server
    pub id_rejected: u64,
    /// descriptors that were not sockets
    pub not_socket: u64,
    /// workers that joined the filter by being forked from a trusted master
    pub pid_added: u64,
    /// calls shed because their connection used more than its share (fairness: a busy connection cannot starve the others)
    pub conn_dropped: u64,
    /// calls that start a request and were passed on from the reserve bucket after the host bucket was empty
    pub head_reserve: u64,
    /// Apache: connections named from conn_rec / refused by the sanity check (counters 14/15 in the kernel program)
    pub apr_ok: u64,
    pub apr_bad: u64,
    /// the host-wide sys_enter way is attached (always for programs without SSL_set_fd; for Apache only as a fallback)
    pub syscall_fallback: bool,
}

#[derive(Debug, Default, Clone, Serialize)]
pub struct Attached {
    pub programs: usize,
    pub libs: Vec<String>,
    pub failed: Vec<String>,
}

pub trait Source {
    /// block up to `ms` for new events
    fn wait(&mut self, ms: i32);
    /// hand out up to `max` records; returns how many
    fn drain(&mut self, f: &mut dyn FnMut(&[u8]), max: usize) -> usize;
    fn kernel(&mut self) -> Kernel;
    /// ring buffer drops so far (cheap: one counter)
    fn drops(&mut self) -> u64 {
        self.kernel().tls_dropped_events
    }
    /// the kernel side passes on half as many calls per throttle level (0 = full rate)
    fn set_throttle(&mut self, _level: u32) {}
    /// attach to libraries that are new since the last scan (new inode after a package update)
    fn attach_new(&mut self, scan: &Scan) -> Attached;
}

pub trait Sys {
    fn cpu_ms(&self) -> u64;
    fn rss_kb(&self) -> u64;
    fn rss_anon_kb(&self) -> u64 {
        0
    }
    fn now(&self) -> i64;
}

pub struct RealSys;

impl Sys for RealSys {
    fn cpu_ms(&self) -> u64 {
        let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
        unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut ru) };
        let ms = |t: libc::timeval| t.tv_sec as u64 * 1000 + t.tv_usec as u64 / 1000;
        ms(ru.ru_utime) + ms(ru.ru_stime)
    }
    fn rss_kb(&self) -> u64 {
        std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|s| s.lines().find(|l| l.starts_with("VmRSS:")).map(String::from))
            .and_then(|l| l.split_whitespace().nth(1).and_then(|v| v.parse().ok()))
            .unwrap_or(0)
    }
    fn rss_anon_kb(&self) -> u64 {
        std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|s| s.lines().find(|l| l.starts_with("RssAnon:")).map(String::from))
            .and_then(|l| l.split_whitespace().nth(1).and_then(|v| v.parse().ok()))
            .unwrap_or(0)
    }
    fn now(&self) -> i64 {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
    }
}

#[derive(Debug, Clone)]
pub struct Cfg {
    pub options: Options,
    /// pause after a wake-up so that several events are read at once (spike: 5.4 % -> 0.13 % of a core at 5 000 exec/s)
    pub batch_ms: u64,
    pub rescan_secs: u64,
    /// only for tests and measurements: stop after this many seconds
    pub run_secs: Option<u64>,
    pub poll_ms: i32,
    /// judging time allowed per second (ns): about 1.2 % of one core; above it requests are skipped and counted
    pub judge_budget_ns: u64,
    /// length of one budget window (tests shorten it)
    pub window_ms: u64,
    /// peers (proxies) whose `X-Forwarded-For` / `CF-Connecting-IP` may be believed
    pub trusted_proxies: Vec<crate::pipeline::Cidr>,
}

impl Default for Cfg {
    fn default() -> Self {
        Cfg { options: Options::default(), batch_ms: 20, rescan_secs: 15, run_secs: None, poll_ms: 200, judge_budget_ns: 12_000_000, window_ms: WINDOW_MS, trusted_proxies: Vec::new() }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum Stop {
    Requested,
    Trip(Trip),
    Time,
}

fn line(out: &mut dyn Write, v: &serde_json::Value) {
    let mut s = v.to_string();
    s.push('\n');
    // a closed pipe means the parent is gone: the next loop check ends the helper
    let _ = out.write_all(s.as_bytes());
    let _ = out.flush();
}

/// de-duplication of findings: the same address, rule and request hash is reported once per minute; at most 50 lines/s
struct Limiter {
    seen: HashMap<(String, String, String), i64>,
    window: (i64, u32),
    pub suppressed: u64,
}

impl Limiter {
    fn new() -> Self {
        Limiter { seen: HashMap::new(), window: (0, 0), suppressed: 0 }
    }
    fn allow(&mut self, f: &Finding, now: i64) -> bool {
        if self.window.0 != now {
            self.window = (now, 0);
        }
        if self.window.1 >= 50 {
            self.suppressed += 1;
            return false;
        }
        if self.seen.len() > 2000 {
            self.seen.retain(|_, t| now - *t < 60);
            if self.seen.len() > 2000 {
                self.seen.clear();
            }
        }
        let k = (f.ip.clone(), f.rule.clone(), f.hash.clone());
        if self.seen.get(&k).is_some_and(|t| now - *t < 60) {
            self.suppressed += 1;
            return false;
        }
        self.seen.insert(k, now);
        self.window.1 += 1;
        true
    }
}

fn stats_line(out: &mut dyn Write, src: &mut dyn Source, pipe: &Pipeline, lim: &Limiter, sys: &dyn Sys, now: i64, last: bool, throttle: u32) -> (u64, u64) {
    let k = src.kernel();
    let (cpu, rss) = (sys.cpu_ms(), sys.rss_kb());
    let st = &pipe.table.stats;
    line(
        out,
        &serde_json::json!({"t":"stats","last":last,"at":now,"kernel":k,"user":st,"judged":pipe.judged,"findings":pipe.findings_total,"suppressed":lim.suppressed,
            "judge_ns_mean": if pipe.judged > 0 { pipe.judge_ns / pipe.judged } else { 0 }, "throttle": throttle,
            "judge":pipe.judge_counters,"conns":pipe.table.len(),"held":pipe.table.held(),"cpu_ms":cpu,"rss_kb":rss,"rss_anon_kb":sys.rss_anon_kb()}),
    );
    (cpu, rss)
}

pub fn run(src: &mut dyn Source, cfg: &Cfg, out: &mut dyn Write, stop: &AtomicBool, sys: &dyn Sys, first_scan: &Scan) -> Stop {
    let mut pipe = Pipeline::new(cfg.options);
    pipe.trusted_proxies = cfg.trusted_proxies.clone();
    pipe.budget_ns = cfg.judge_budget_ns;
    pipe.priority_ns = cfg.judge_budget_ns / 2;
    pipe.scan_ns = cfg.judge_budget_ns / 3;
    pipe.warm_up();
    let mut gov = Governor::new();
    let mut lim = Limiter::new();
    let t0 = Instant::now();
    let mut last_window = Instant::now();
    let mut last_rescan = Instant::now();
    let mut last_drop = 0u64;
    let mut last_evict = Instant::now();
    let mut last_shed = [0u64; 6];
    let mut last_idcheck = Instant::now();
    let mut last_rejected = 0u64;
    let _ = first_scan;
    loop {
        if stop.load(Ordering::Relaxed) {
            stats_line(out, src, &pipe, &lim, sys, sys.now(), true, gov.level());
            line(out, &serde_json::json!({"t":"stop","why":"requested"}));
            return Stop::Requested;
        }
        if cfg.run_secs.is_some_and(|s| t0.elapsed() >= Duration::from_secs(s)) {
            stats_line(out, src, &pipe, &lim, sys, sys.now(), true, gov.level());
            line(out, &serde_json::json!({"t":"stop","why":"time"}));
            return Stop::Time;
        }
        src.wait(cfg.poll_ms);
        if cfg.batch_ms > 0 {
            std::thread::sleep(Duration::from_millis(cfg.batch_ms));
        }
        let now = sys.now();
        loop {
            let mut batch: Vec<Finding> = Vec::new();
            let n = src.drain(&mut |rec| batch.extend(pipe.record(rec, now)), 5000);
            for f in batch {
                if lim.allow(&f, now) {
                    let mut v = serde_json::to_value(&f).unwrap_or_default();
                    v["t"] = "finding".into();
                    line(out, &v);
                }
            }
            // events lost in the ring buffer: seen after every batch (not every 10 s); connections that carry call numbers show
            // the gap themselves, the others cannot be trusted any more
            let d = src.drops();
            if d > last_drop {
                pipe.table.lost_events();
                last_drop = d;
            }
            if n < 5000 {
                break;
            }
        }
        if last_evict.elapsed() >= Duration::from_secs(10) {
            pipe.table.evict(now);
            last_evict = Instant::now();
        }
        // calls of a name that is on the list but not yet known by identity (a new master or worker the last scan did not see; or a
        // stranger): a scan right away shortens the blind time of new workers from 15 s to about 2 s (review F9)
        let mut early_scan = false;
        if last_idcheck.elapsed() >= Duration::from_secs(1) {
            last_idcheck = Instant::now();
            let rej = src.kernel().id_rejected;
            early_scan = rej > last_rejected + 20 && last_rescan.elapsed() >= Duration::from_secs(2);
            last_rejected = rej;
        }
        if early_scan || last_rescan.elapsed() >= Duration::from_secs(cfg.rescan_secs) {
            last_rescan = Instant::now();
            let scan = crate::support::scan(std::path::Path::new("/"));
            let a = src.attach_new(&scan);
            if a.programs > 0 || !a.failed.is_empty() {
                line(out, &serde_json::json!({"t":"attach","attached":a}));
            }
        }
        if last_window.elapsed() >= Duration::from_millis(cfg.window_ms) {
            last_window = Instant::now();
            let (cpu, rss) = stats_line(out, src, &pipe, &lim, sys, now, false, gov.level());
            // coverage: a window in which requests or calls were shed (kernel rate, fairness, judging budget, decoding budget) is
            // announced, so that the findings of that time are read as a lower bound and not as an all-clear
            let k = src.kernel();
            let st = &pipe.table.stats;
            let shed = [st.tls_reqs_skipped_budget, st.tls_bodies_skipped_budget, st.tls_h2_cost_gaps, k.rate_dropped, k.conn_dropped, st.tls_gap_conns];
            if shed.iter().sum::<u64>() > last_shed.iter().sum::<u64>() {
                let d: Vec<u64> = shed.iter().zip(last_shed.iter()).map(|(a, b)| a.saturating_sub(*b)).collect();
                line(
                    out,
                    &serde_json::json!({"t":"blind","at":now,"window_ms":cfg.window_ms,"reqs_skipped":d[0],"bodies_skipped":d[1],"h2_cost_gaps":d[2],"kernel_rate_dropped":d[3],"kernel_conn_dropped":d[4],"gap_conns":d[5],
                        "priority_judged":st.tls_reqs_priority_judged}),
                );
            }
            last_shed = shed;
            let st = &pipe.table.stats;
            match gov.check(Sample { at_ms: t0.elapsed().as_millis() as u64, cpu_ms: cpu, rss_kb: rss, events: st.tls_events }) {
                Verdict::Ok => {}
                Verdict::Throttle(l) => {
                    src.set_throttle(l);
                    line(out, &serde_json::json!({"t":"throttle","level":l}));
                }
                Verdict::Shed => {
                    // memory over the limit: everything held is dropped (the connections are counted as evicted), no stop yet
                    let n = pipe.table.shed();
                    line(out, &serde_json::json!({"t":"shed","conns":n}));
                }
                Verdict::Stop(trip) => {
                    line(out, &serde_json::json!({"t":"stop","why":format!("{trip:?}").to_lowercase()}));
                    return Stop::Trip(trip);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conn::tests::mk;
    use crate::conn::Dir;
    use std::cell::Cell;
    use std::collections::VecDeque;

    struct Mock {
        q: VecDeque<Vec<u8>>,
        k: Kernel,
    }
    impl Source for Mock {
        fn wait(&mut self, _ms: i32) {}
        fn drain(&mut self, f: &mut dyn FnMut(&[u8]), max: usize) -> usize {
            let mut n = 0;
            while n < max {
                let Some(r) = self.q.pop_front() else { break };
                f(&r);
                n += 1;
            }
            n
        }
        fn kernel(&mut self) -> Kernel {
            self.k.clone()
        }
        fn attach_new(&mut self, _s: &Scan) -> Attached {
            Attached::default()
        }
    }
    struct FakeSys {
        cpu: Cell<u64>,
        rss: u64,
    }
    impl Sys for FakeSys {
        fn cpu_ms(&self) -> u64 {
            self.cpu.get()
        }
        fn rss_kb(&self) -> u64 {
            self.rss
        }
        fn now(&self) -> i64 {
            1000
        }
    }

    fn attack(i: u64) -> Vec<u8> {
        let body = format!("q=1 union select {i},2");
        let req = format!("POST /s HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n{body}", body.len());
        mk(i + 1, 1, Dir::Read, 0, req.len() as u32, req.as_bytes())
    }

    fn run_short(src: &mut Mock, sys: &FakeSys, secs: u64) -> (Stop, String) {
        let mut out = Vec::new();
        let cfg = Cfg { batch_ms: 0, poll_ms: 1, run_secs: Some(secs), judge_budget_ns: u64::MAX, ..Default::default() };
        let stop = AtomicBool::new(false);
        let r = run(src, &cfg, &mut out, &stop, sys, &Scan::default());
        (r, String::from_utf8(out).unwrap())
    }

    #[test]
    fn findings_are_printed_without_clear_text() {
        let mut m = Mock { q: (0..3).map(attack).collect(), k: Kernel::default() };
        let (r, out) = run_short(&mut m, &FakeSys { cpu: Cell::new(0), rss: 5000 }, 1);
        assert_eq!(r, Stop::Time);
        let findings: Vec<serde_json::Value> = out.lines().map(|l| serde_json::from_str(l).unwrap()).filter(|v: &serde_json::Value| v["t"] == "finding").collect();
        assert_eq!(findings.len(), 3);
        assert_eq!(findings[0]["rule"], "tls.body.sqli");
        // no full body in the output, only the redacted snippet (<= 123 bytes)
        assert!(findings[0]["snippet"].as_str().unwrap().len() <= 123);
        assert!(!out.contains("Content-Length"));
    }

    #[test]
    fn same_attack_is_reported_once_per_minute() {
        let mut m = Mock { q: (0..5).map(|_| attack(7)).map(|mut r| { r[8..16].copy_from_slice(&7u64.to_ne_bytes()); r }).collect(), k: Kernel::default() };
        let (_, out) = run_short(&mut m, &FakeSys { cpu: Cell::new(0), rss: 5000 }, 1);
        let n = out.lines().filter(|l| l.contains("\"t\":\"finding\"")).count();
        assert_eq!(n, 1, "{out}");
    }

    #[test]
    fn memory_over_budget_sheds_first_and_stops_only_when_it_stays_over() {
        let mut m = Mock { q: VecDeque::new(), k: Kernel::default() };
        let sys = FakeSys { cpu: Cell::new(0), rss: crate::budget::RSS_TRIP_KB + 1 };
        let mut out = Vec::new();
        let cfg = Cfg { batch_ms: 0, poll_ms: 1, run_secs: Some(5), window_ms: 30, judge_budget_ns: u64::MAX, ..Default::default() };
        let r = run(&mut m, &cfg, &mut out, &AtomicBool::new(false), &sys, &Scan::default());
        let out = String::from_utf8(out).unwrap();
        assert_eq!(r, Stop::Trip(Trip::Memory), "{out}");
        assert!(out.contains("\"t\":\"shed\""), "state is dropped before the stop: {out}");
        assert!(out.contains("\"why\":\"memory\""));
    }

    struct Throttled {
        inner: Mock,
        level: std::rc::Rc<Cell<u32>>,
    }
    impl Source for Throttled {
        fn wait(&mut self, ms: i32) {
            self.inner.wait(ms)
        }
        fn drain(&mut self, f: &mut dyn FnMut(&[u8]), max: usize) -> usize {
            self.inner.drain(f, max)
        }
        fn kernel(&mut self) -> Kernel {
            self.inner.kernel()
        }
        fn attach_new(&mut self, s: &Scan) -> Attached {
            self.inner.attach_new(s)
        }
        fn set_throttle(&mut self, l: u32) {
            self.level.set(l);
        }
    }
    struct BusySys {
        cpu: Cell<u64>,
        step: u64,
    }
    impl Sys for BusySys {
        fn cpu_ms(&self) -> u64 {
            self.cpu.set(self.cpu.get() + self.step); // CPU per call: far over 2 % of a 30 ms window
            self.cpu.get()
        }
        fn rss_kb(&self) -> u64 {
            1000
        }
        fn now(&self) -> i64 {
            1000
        }
    }

    /// review M8/F1: load makes the helper ask the kernel side for fewer calls and drop its state; it does NOT stop (a visitor
    /// who sends enough traffic to pass the limit must not be able to switch the sensor off)
    #[test]
    fn cpu_load_throttles_and_sheds_but_does_not_stop() {
        let level = std::rc::Rc::new(Cell::new(0));
        let mut src = Throttled { inner: Mock { q: VecDeque::new(), k: Kernel::default() }, level: level.clone() };
        let mut out = Vec::new();
        let cfg = Cfg { batch_ms: 0, poll_ms: 1, run_secs: Some(3), window_ms: 30, judge_budget_ns: u64::MAX, ..Default::default() };
        let r = run(&mut src, &cfg, &mut out, &AtomicBool::new(false), &BusySys { cpu: Cell::new(0), step: 5 }, &Scan::default());
        let out = String::from_utf8(out).unwrap();
        assert_eq!(r, Stop::Time, "{out}");
        assert_eq!(level.get(), crate::budget::MAX_LEVEL, "the strongest throttle was set");
        assert!(out.matches("\"t\":\"throttle\"").count() >= 4, "{out}");
        assert!(out.contains("\"t\":\"shed\""), "{out}");
        assert!(!out.contains("\"why\":\"cpu\""), "{out}");
    }

    #[test]
    fn a_runaway_cpu_use_stops_the_helper() {
        let mut src = Throttled { inner: Mock { q: VecDeque::new(), k: Kernel::default() }, level: std::rc::Rc::new(Cell::new(0)) };
        let mut out = Vec::new();
        let cfg = Cfg { batch_ms: 0, poll_ms: 1, run_secs: Some(10), window_ms: 30, judge_budget_ns: u64::MAX, ..Default::default() };
        let r = run(&mut src, &cfg, &mut out, &AtomicBool::new(false), &BusySys { cpu: Cell::new(0), step: 400 }, &Scan::default());
        assert_eq!(r, Stop::Trip(Trip::Cpu));
    }

    /// review M5: drops are seen after every batch, not after ten seconds; connections without call numbers are given up at once
    #[test]
    fn drops_are_seen_at_once() {
        let mut m = Mock { q: VecDeque::new(), k: Kernel { tls_dropped_events: 3, ..Default::default() } };
        // seq 0 = the kernel could not name the connection (fd miss): no gap detection of its own
        m.q.push_back(mk(1, 0, Dir::Read, 0, 30, b"POST /a HTTP/1.1\r\nContent-Len"));
        let (_, out) = run_short(&mut m, &FakeSys { cpu: Cell::new(0), rss: 100 }, 1);
        let last: serde_json::Value = out.lines().map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap()).filter(|v| v["t"] == "stats").last().unwrap();
        assert!(last["user"]["tls_gap_conns"].as_u64().unwrap() >= 1, "within one second, not ten: {out}");
    }


    /// review F4: a window in which the kernel side shed calls is announced (findings of that time are a lower bound)
    #[test]
    fn shed_windows_are_announced_and_quiet_ones_are_not() {
        let cfg = Cfg { batch_ms: 0, poll_ms: 1, run_secs: Some(1), window_ms: 100, judge_budget_ns: u64::MAX, ..Default::default() };
        let mut out = Vec::new();
        let mut m = Mock { q: VecDeque::new(), k: Kernel { rate_dropped: 5, conn_dropped: 2, ..Default::default() } };
        run(&mut m, &cfg, &mut out, &AtomicBool::new(false), &FakeSys { cpu: Cell::new(0), rss: 100 }, &Scan::default());
        let out = String::from_utf8(out).unwrap();
        let blind: Vec<serde_json::Value> = out.lines().map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap()).filter(|v| v["t"] == "blind").collect();
        assert_eq!(blind.len(), 1, "announced once (the counters did not grow after that): {out}");
        assert_eq!(blind[0]["kernel_rate_dropped"], 5);
        assert_eq!(blind[0]["kernel_conn_dropped"], 2);
        let mut out = Vec::new();
        let mut m = Mock { q: VecDeque::new(), k: Kernel::default() };
        run(&mut m, &cfg, &mut out, &AtomicBool::new(false), &FakeSys { cpu: Cell::new(0), rss: 100 }, &Scan::default());
        assert!(!String::from_utf8(out).unwrap().contains("\"t\":\"blind\""));
    }
    #[test]
    fn proxy_list_comes_from_the_environment_string() {
        let l = proxies_from_env(Some("10.0.0.0/8, ::1,nonsense,192.0.2.7"));
        assert_eq!(l.len(), 3);
        assert!(proxies_from_env(None).is_empty());
    }

    #[test]
    fn stop_flag_ends_at_once() {
        let mut m = Mock { q: VecDeque::new(), k: Kernel::default() };
        let stop = AtomicBool::new(true);
        let mut out = Vec::new();
        let r = run(&mut m, &Cfg::default(), &mut out, &stop, &FakeSys { cpu: Cell::new(0), rss: 0 }, &Scan::default());
        assert_eq!(r, Stop::Requested);
    }
}

static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn on_term(_: libc::c_int) {
    STOP.store(true, Ordering::Relaxed);
}

/// `a,b,c` (addresses or `address/bits`) -> list; entries that do not parse are dropped
pub fn proxies_from_env(v: Option<&str>) -> Vec<crate::pipeline::Cidr> {
    v.unwrap_or("").split(',').filter_map(crate::pipeline::Cidr::parse).take(32).collect()
}

/// Entry of `tyrosecd tls helper ...` (started by the supervisor, or by hand for measurements).
/// Exit code: 0 stopped as asked / time over, 2 not built in, 3 nothing to observe, 4 load failed, 5 budget trip.
pub fn helper_main(args: &[String]) -> i32 {
    let mut cfg = Cfg::default();
    let mut min_len: u32 = 0;
    // not command line arguments (the CLI of the agent stays as it is): the supervisor passes the proxy list in the
    // environment, a measurement can lower the kernel rate
    let rate_total: u32 = crate::lab_env("TYROSD_TLS_RATE").and_then(|v| v.parse().ok()).unwrap_or(0);
    cfg.trusted_proxies = proxies_from_env(std::env::var("TYROSD_TLS_PROXIES").ok().as_deref());
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--include-uri" => cfg.options.include_uri = true,
            "--secs" => {
                cfg.run_secs = args.get(i + 1).and_then(|v| v.parse().ok());
                i += 1;
            }
            "--batch-ms" => {
                cfg.batch_ms = args.get(i + 1).and_then(|v| v.parse().ok()).unwrap_or(20);
                i += 1;
            }
            "--min-len" => {
                min_len = args.get(i + 1).and_then(|v| v.parse().ok()).unwrap_or(0);
                i += 1;
            }
            _ => {}
        }
        i += 1;
    }
    // hardening of the helper itself: no core dump (the clear text lives in its memory), low priority
    unsafe {
        libc::prctl(libc::PR_SET_DUMPABLE, 0);
        let z = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        libc::setrlimit(libc::RLIMIT_CORE, &z);
        let inf = libc::rlimit { rlim_cur: libc::RLIM_INFINITY, rlim_max: libc::RLIM_INFINITY };
        libc::setrlimit(libc::RLIMIT_MEMLOCK, &inf); // kernels before 5.11 count BPF memory here
        // the clear text of visitors must not reach swap: lock pages as they are touched (not the whole address space), fail open
        libc::mlockall(libc::MCL_CURRENT | libc::MCL_FUTURE | libc::MCL_ONFAULT);
        libc::signal(libc::SIGTERM, on_term as *const () as usize);
        libc::signal(libc::SIGINT, on_term as *const () as usize);
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }
    let scan = crate::support::scan(std::path::Path::new("/"));
    let mut out = std::io::stdout();
    if scan.targets.is_empty() {
        line(&mut out, &serde_json::json!({"t":"stop","why":"no_target","unsupported":scan.unsupported}));
        return 3;
    }
    #[cfg(feature = "bpf")]
    {
        let mut comms: Vec<String> = scan.targets.iter().map(|t| t.comm.clone()).collect();
        comms.sort();
        comms.dedup();
        let mut ld = match crate::loader::Loader::new(&comms, min_len, rate_total) {
            Ok(l) => l,
            Err(e) => {
                line(&mut out, &serde_json::json!({"t":"stop","why":"load_failed","detail":e}));
                return 4;
            }
        };
        let a = ld.attach_new(&scan);
        line(&mut out, &serde_json::json!({"t":"hello","bpf_sha256":crate::loader::OBJ_SHA256,"ident":crate::loader::ident_mode(),"attached":a,"targets":scan.targets,"unsupported":scan.unsupported,"comms":comms}));
        if a.programs == 0 {
            line(&mut out, &serde_json::json!({"t":"stop","why":"attach_failed"}));
            return 4;
        }
        let r = run(&mut ld, &cfg, &mut out, &STOP, &RealSys, &scan);
        return match r {
            Stop::Trip(_) => 5,
            _ => 0,
        };
    }
    #[cfg(not(feature = "bpf"))]
    {
        let _ = (min_len, rate_total, cfg);
        line(&mut out, &serde_json::json!({"t":"stop","why":"not_built"}));
        2
    }
}
