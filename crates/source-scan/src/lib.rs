//! Reconciliation scan: finds everything events have missed (downtime,
//! mmap, NFS, timestomping). Compares size/mtime/ctime/inode/mode/uid/gid,
//! hashes on mismatch. Throttled (IO class idle, rate limit), parallel,
//! resumable.
//!
//! Memory: the file list is streamed (no vector of all paths); the
//! state lives in the processor's `State` (embedded database).

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime};

use anyhow::Result;
use rayon::prelude::*;
use serde::Serialize;
use tyrosd_core::event::{Backend, FileMeta, Op};
use tyrosd_core::policy::ContentMode;
use tyrosd_core::processor::{Input, Processor};

#[derive(Clone, Debug)]
pub struct ScanConfig {
    pub roots: Vec<String>,
    pub threads: usize,
    /// MB/s read limit (None = unlimited)
    pub rate_mb_s: Option<u64>,
    /// IO priority "idle" + nice 10
    pub low_prio: bool,
    pub one_fs: bool,
    /// Rehash all files, not only on metadata mismatch
    pub full_hash: bool,
    /// Re-check of a throttled directory (0.9.8): files unknown to the state whose ctime and mtime are both older than
    /// this time are recorded silently (as in the first scan) instead of being reported as new. Known files are
    /// compared as usual; unknown files changed at/after this time are still reported. None = report every unknown
    /// file (regular scans).
    pub unknown_since: Option<SystemTime>,
    /// Maximum walk depth (1 = only the entries of the root directory itself); None = recursive
    pub max_depth: Option<usize>,
    /// Note attached to reported events (origin of the scan, e.g. `hot_rescan`)
    pub note: Option<String>,
    /// Pace and scope of the scan (0.9.15)
    pub pace: Pace,
}

/// Pace of a scan (0.9.15). Background re-checks after an overflow or a restart used to run on all threads without a
/// pause (real-world case, 8.7 million files: 35–74 % of a core for 15 minutes after a restart, 1–2 minute peaks after every
/// overflow); a paced scan runs on one thread and sleeps so it is busy at most `duty_pct` % of the time.
#[derive(Clone, Debug)]
pub struct Pace {
    /// busy at most this share of the wall time (percent, 1–99); None = as fast as allowed
    pub duty_pct: Option<u8>,
    /// abort as soon as this is set (a long paced scan must not delay the agent's stop); an aborted scan reports no
    /// deletions and never completes the baseline
    pub stop: Option<&'static AtomicBool>,
    /// look for deleted files below the roots (off for depth-limited looks at the top of a home directory)
    pub deletes: bool,
}

impl Default for Pace {
    fn default() -> Self {
        Pace { duty_pct: None, stop: None, deletes: true }
    }
}

/// Sleeps so that work takes at most `pct` % of the wall time (checked every 256 entries)
struct Duty {
    pct: u32,
    n: AtomicU64,
    since: std::sync::Mutex<Instant>,
}

impl Duty {
    fn tick(&self) {
        if self.n.fetch_add(1, Ordering::Relaxed) % 256 != 255 {
            return;
        }
        let mut s = self.since.lock().unwrap_or_else(|e| e.into_inner());
        let busy = s.elapsed();
        std::thread::sleep(pause_for(busy, self.pct));
        *s = Instant::now();
    }
}

/// Pause after `busy` of work so that the work makes `pct` % of the time
pub fn pause_for(busy: Duration, pct: u32) -> Duration {
    let pct = pct.clamp(1, 99);
    (busy * (100 - pct) / pct).min(Duration::from_secs(10))
}

#[derive(Serialize, Debug, Default)]
pub struct ScanReport {
    /// stopped before the end (agent stopping)
    pub aborted: bool,
    pub baseline: bool,
    pub files: u64,
    pub hashed: u64,
    pub bytes_hashed: u64,
    pub changes: u64,
    /// unknown files older than `unknown_since`, recorded without an event
    pub primed: u64,
    pub deleted: u64,
    pub errors: u64,
    pub duration_ms: u128,
    pub state_bytes: u64,
    pub cache_bytes: u64,
    pub known: u64,
}

fn set_low_prio() {
    // ioprio_set(IOPRIO_WHO_PROCESS, 0 = calling thread, CLASS_IDLE << 13)
    const IOPRIO_CLASS_IDLE: libc::c_long = 3;
    // SAFETY: simple syscalls without pointers.
    unsafe {
        libc::syscall(libc::SYS_ioprio_set, 1 as libc::c_long, 0 as libc::c_long, IOPRIO_CLASS_IDLE << 13);
        libc::setpriority(libc::PRIO_PROCESS, 0, 10);
    }
}

struct RateLimiter {
    start: Instant,
    bytes: AtomicU64,
    rate: u64,
}

impl RateLimiter {
    fn account(&self, n: u64) {
        if self.rate == 0 {
            return;
        }
        let total = self.bytes.fetch_add(n, Ordering::Relaxed) + n;
        let should = Duration::from_secs_f64(total as f64 / self.rate as f64);
        let el = self.start.elapsed();
        if should > el {
            std::thread::sleep(should - el);
        }
    }
}

fn changed(a: &FileMeta, b: &FileMeta) -> bool {
    a.size != b.size
        || a.mtime_ns != b.mtime_ns
        || a.ctime_ns != b.ctime_ns
        || a.ino != b.ino
        || a.mode != b.mode
        || a.uid != b.uid
        || a.gid != b.gid
        || a.caps != b.caps
}

/// Persist the state (e.g. when the agent stops).
pub fn save_state(proc: &Processor, complete: bool) -> Result<u64> {
    if complete {
        proc.state.set_complete(true)?;
    }
    proc.state.flush(true)?;
    Ok(proc.state.file_bytes())
}

pub fn scan(cfg: &ScanConfig, proc: &Processor) -> Result<ScanReport> {
    let t0 = Instant::now();
    let mut rep = ScanReport::default();
    let baseline = !proc.state.is_complete();
    rep.baseline = baseline;
    if cfg.low_prio {
        set_low_prio();
    }

    let limiter = RateLimiter { start: Instant::now(), bytes: AtomicU64::new(0), rate: cfg.rate_mb_s.unwrap_or(0) * 1024 * 1024 };
    let files = AtomicU64::new(0);
    let hashed = AtomicU64::new(0);
    let bytes = AtomicU64::new(0);
    let changes = AtomicU64::new(0);
    let errors = AtomicU64::new(0);
    let primed = AtomicU64::new(0);
    let since_ns = cfg.unknown_since.map(tyrosd_core::processor::unix_ns);

    let low_prio = cfg.low_prio;
    let duty = cfg.pace.duty_pct.map(|p| Duty { pct: p as u32, n: AtomicU64::new(0), since: std::sync::Mutex::new(Instant::now()) });
    let stopped = || cfg.pace.stop.is_some_and(|s| s.load(Ordering::Relaxed));
    // paced: one thread (the pause then really leaves the CPU idle)
    let threads = if duty.is_some() { 1 } else { cfg.threads.max(1) };
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .start_handler(move |_| {
            if low_prio {
                set_low_prio();
            }
        })
        .build()?;

    let policy = proc.policy.clone();
    for root in &cfg.roots {
        let mut walk = walkdir::WalkDir::new(root).same_file_system(cfg.one_fs).follow_links(false);
        if let Some(d) = cfg.max_depth {
            walk = walk.max_depth(d);
        }
        let walker = walk
            .into_iter()
            // do not even enter ignored directories
            .filter_entry(|e| {
                !(e.file_type().is_dir()
                    && policy.mode_for(&format!("{}/.x", e.path().to_string_lossy().trim_end_matches('/'))) == ContentMode::Ignore)
            });
        pool.install(|| {
            walker
                .take_while(|_| !stopped())
                .inspect(|_| {
                    if let Some(d) = &duty {
                        d.tick();
                    }
                })
                .filter_map(|r| match r {
                    Ok(e) => Some(e),
                    Err(_) => {
                        errors.fetch_add(1, Ordering::Relaxed);
                        None
                    }
                })
                .filter(|e| e.file_type().is_file() || e.file_type().is_symlink())
                .par_bridge()
                .for_each(|e| {
                    let p = e.path().to_string_lossy().into_owned();
                    if proc.policy.mode_for(&p) == ContentMode::Ignore {
                        return;
                    }
                    files.fetch_add(1, Ordering::Relaxed);
                    let Some(meta) = FileMeta::from_path(&p) else { return };
                    let prev = proc.entry(&p);
                    let need = match &prev {
                        None => true,
                        Some(en) => cfg.full_hash || changed(&en.meta, &meta),
                    };
                    if !need {
                        return;
                    }
                    if prev.is_none() && baseline {
                        proc.prime(&p); // baseline: record only, no event
                    } else if prev.is_none() && since_ns.is_some_and(|s| proc.prime_if_older(&p, s)) {
                        // re-check after a downgrade/spill: unknown, but unchanged since before the throttled period
                        // (directory outside the baseline) – record only, like the first scan
                        primed.fetch_add(1, Ordering::Relaxed);
                    } else {
                        // Modify vs. Attrib vs. WriteNochange is decided by the processor via the hash;
                        // pure timestamp changes are adopted silently.
                        let op = if prev.is_none() { Op::Create } else { Op::Modify };
                        let emitted = proc.process(Input {
                            ts_ns: tyrosd_core::now_ns(),
                            first_ts_ns: tyrosd_core::now_ns(),
                            backend: Backend::Scan,
                            op,
                            path: p,
                            old_path: None,
                            proc: None,
                            note: cfg.note.clone(),
                            quiet_nochange: true,
                        });
                        if emitted {
                            changes.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    if meta.mode & libc::S_IFMT == libc::S_IFREG {
                        hashed.fetch_add(1, Ordering::Relaxed);
                        bytes.fetch_add(meta.size, Ordering::Relaxed);
                        limiter.account(meta.size);
                    }
                });
        });
    }

    rep.aborted = stopped();
    // Deleted files: known paths under the roots that no longer exist (not after an abort: the walk was incomplete)
    if !baseline && cfg.pace.deletes && !rep.aborted {
        for root in &cfg.roots {
            let tick = || {
                if let Some(d) = &duty {
                    d.tick();
                }
                !stopped()
            };
            for p in proc.state.missing_under_paced(root, tick)? {
                proc.process(Input {
                    ts_ns: tyrosd_core::now_ns(),
                    first_ts_ns: tyrosd_core::now_ns(),
                    backend: Backend::Scan,
                    op: Op::Delete,
                    path: p,
                    old_path: None,
                    proc: None,
                    note: cfg.note.clone(),
                    quiet_nochange: true,
                });
                rep.deleted += 1;
            }
        }
    }
    // an aborted first scan must not complete the baseline
    rep.state_bytes = save_state(proc, !rep.aborted)?;
    rep.files = files.into_inner();
    rep.hashed = hashed.into_inner();
    rep.bytes_hashed = bytes.into_inner();
    rep.changes = changes.into_inner();
    rep.primed = primed.into_inner();
    rep.errors = errors.into_inner();
    rep.cache_bytes = proc.state.blob_bytes();
    rep.known = proc.known();
    rep.duration_ms = t0.elapsed().as_millis();
    Ok(rep)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tyrosd_core::event::Event;
    use tyrosd_core::hash::Algo;
    use tyrosd_core::policy::Policy;
    use tyrosd_core::sink::Sink;
    use tyrosd_core::state::State;

    struct Collect(Arc<Mutex<Vec<Event>>>);
    impl Sink for Collect {
        fn emit(&self, e: &Event) {
            self.0.lock().unwrap().push(e.clone());
        }
    }

    fn cfg(root: &str, since: Option<SystemTime>) -> ScanConfig {
        ScanConfig {
            roots: vec![root.to_string()],
            threads: 2,
            rate_mb_s: None,
            low_prio: false,
            one_fs: false,
            full_hash: false,
            unknown_since: since,
            max_depth: Some(1),
            note: Some("hot_rescan".into()),
            pace: Pace::default(),
        }
    }

    #[test]
    fn paced_scan_pauses_and_stops() {
        assert_eq!(pause_for(Duration::from_millis(100), 25), Duration::from_millis(300));
        assert_eq!(pause_for(Duration::from_millis(100), 50), Duration::from_millis(100));
        assert_eq!(pause_for(Duration::from_secs(60), 1), Duration::from_secs(10), "bounded");
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("r");
        std::fs::create_dir_all(&root).unwrap();
        let (proc, evs) = setup(&tmp);
        for i in 0..20 {
            std::fs::write(root.join(format!("f{i}.txt")), b"x").unwrap();
        }
        let base = ScanConfig { unknown_since: None, max_depth: None, note: None, ..cfg(&root.to_string_lossy(), None) };
        // stop already set: nothing walked, nothing deleted, reported as aborted
        static STOPPED: AtomicBool = AtomicBool::new(true);
        let r = scan(&ScanConfig { pace: Pace { duty_pct: Some(50), stop: Some(&STOPPED), deletes: true }, ..base.clone() }, &proc).unwrap();
        assert!(r.aborted);
        assert_eq!(evs.lock().unwrap().len(), 0);
        // paced, not stopped: same result as a normal scan
        static RUNNING: AtomicBool = AtomicBool::new(false);
        let r = scan(&ScanConfig { pace: Pace { duty_pct: Some(50), stop: Some(&RUNNING), deletes: true }, ..base }, &proc).unwrap();
        assert!(!r.aborted);
        assert_eq!(evs.lock().unwrap().len(), 20);
    }

    /// Stop during the first capture (0.9.16, found in the lab): an aborted baseline must report `aborted`, must not
    /// complete the state and must not raise events; the next start captures again instead of treating files as new.
    #[test]
    fn aborted_baseline_does_not_complete_the_state() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("r");
        std::fs::create_dir_all(&root).unwrap();
        for i in 0..10 {
            std::fs::write(root.join(format!("f{i}.txt")), b"x").unwrap();
        }
        let evs = Arc::new(Mutex::new(Vec::new()));
        let st = State::open(&tmp.path().join("s.redb").to_string_lossy(), 4, 1 << 20).unwrap();
        let proc = Processor::new(Arc::new(Policy::default_policy()), st, Box::new(Collect(evs.clone())), Algo::Sha256);
        assert!(!proc.state.is_complete());
        static STOPPED: AtomicBool = AtomicBool::new(true);
        let c = ScanConfig { max_depth: None, note: None, pace: Pace { duty_pct: None, stop: Some(&STOPPED), deletes: true }, ..cfg(&root.to_string_lossy(), None) };
        let r = scan(&c, &proc).unwrap();
        assert!(r.aborted && r.baseline);
        assert!(!proc.state.is_complete(), "aborted baseline must stay incomplete");
        assert_eq!(evs.lock().unwrap().len(), 0);
        // an undisturbed first scan then completes it
        let r = scan(&ScanConfig { pace: Pace::default(), ..c }, &proc).unwrap();
        assert!(!r.aborted && proc.state.is_complete());
    }

    fn setup(tmp: &tempfile::TempDir) -> (Processor, Arc<Mutex<Vec<Event>>>) {
        let evs = Arc::new(Mutex::new(Vec::new()));
        let st = State::open(&tmp.path().join("s.redb").to_string_lossy(), 4, 1 << 20).unwrap();
        let proc = Processor::new(Arc::new(Policy::default_policy()), st, Box::new(Collect(evs.clone())), Algo::Sha256);
        save_state(&proc, true).unwrap(); // baseline complete, but the test directory is unknown
        (proc, evs)
    }

    /// Re-check of a throttled directory that was never part of the baseline (0.9.8): pre-existing unknown files are
    /// recorded silently; a known file that changed and a file created during the throttled period are still reported.
    #[test]
    fn rescan_primes_old_unknown_files() {
        let tmp = tempfile::tempdir().unwrap();
        let hot = tmp.path().join("hot");
        std::fs::create_dir_all(hot.join("sub")).unwrap();
        let (proc, evs) = setup(&tmp);
        for i in 0..50 {
            std::fs::write(hot.join(format!("lib{i}.so.1")), format!("old {i}")).unwrap();
        }
        std::os::unix::fs::symlink("lib0.so.1", hot.join("libzero.so")).unwrap();
        std::fs::write(hot.join("sub/deep.so.2"), b"deep").unwrap();
        let root = hot.to_string_lossy().to_string();
        let later = SystemTime::now() + Duration::from_secs(10);

        // the downgrade happened after these files were written: no event at all
        let r = scan(&cfg(&root, Some(later)), &proc).unwrap();
        assert_eq!(evs.lock().unwrap().len(), 0, "{:?}", evs.lock().unwrap().iter().map(|e| e.path.clone()).collect::<Vec<_>>());
        assert_eq!(r.primed, 51);
        assert_eq!(r.changes, 0);
        for i in 0..50 {
            assert!(proc.entry(&format!("{root}/lib{i}.so.1")).is_some());
        }
        assert!(proc.entry(&format!("{root}/libzero.so")).is_some(), "symlink recorded");
        assert!(proc.entry(&format!("{root}/sub/deep.so.2")).is_none(), "only the directory level itself");

        // a known file modified: reported even with an old `since`
        std::thread::sleep(Duration::from_millis(20));
        std::fs::write(hot.join("lib7.so.1"), b"tampered content").unwrap();
        let r = scan(&cfg(&root, Some(later)), &proc).unwrap();
        {
            let e = evs.lock().unwrap();
            assert_eq!(e.len(), 1);
            assert_eq!(e[0].op, Op::Modify);
            assert!(e[0].path.ends_with("/lib7.so.1"));
        }
        assert_eq!(r.primed, 0);

        // a file created during the throttled period (ctime after `since`): still reported as new
        evs.lock().unwrap().clear();
        let since = SystemTime::now() - Duration::from_secs(10);
        std::fs::write(hot.join("libevil.so.1"), b"evil").unwrap();
        let r = scan(&cfg(&root, Some(since)), &proc).unwrap();
        let e = evs.lock().unwrap();
        assert_eq!(e.len(), 1, "{:?}", e.iter().map(|e| e.path.clone()).collect::<Vec<_>>());
        assert_eq!(e[0].op, Op::Create);
        assert!(e[0].path.ends_with("/libevil.so.1"));
        assert!(e[0].note.as_deref().unwrap_or_default().contains("hot_rescan"));
        assert_eq!(r.primed, 0);
    }

    /// Without `unknown_since` (regular and overflow scans) every unknown file is reported as before
    #[test]
    fn regular_scan_reports_unknown_files() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("r");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        let (proc, evs) = setup(&tmp);
        std::fs::write(root.join("a.txt"), b"a").unwrap();
        std::fs::write(root.join("sub/b.txt"), b"b").unwrap();
        let r = scan(&ScanConfig { unknown_since: None, max_depth: None, note: None, ..cfg(&root.to_string_lossy(), None) }, &proc).unwrap();
        assert_eq!(r.primed, 0);
        let e = evs.lock().unwrap();
        assert_eq!(e.len(), 2);
        assert!(e.iter().all(|e| e.op == Op::Create && e.note.is_none()));
    }
}
