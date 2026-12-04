//! Debounce/coalesce: collect raw events per path and only process them after a
//! quiet period (editors, temp file + rename, deploys).

use std::collections::HashMap;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use crate::event::{Op, RawEvent};
use crate::processor::{Input, Processor};

struct Pending {
    first: RawEvent,
    last_ts: i64,
    op: Op,
    old_path: Option<String>,
    proc: Option<crate::procinfo::ProcInfo>,
}

/// Upper limit of paths held individually (0.9.6). A large package installation or an attack with millions of files used
/// to grow this map without limit (purple-team test 2026-12-02: 178 MB, the memory throttle then stalled the agent for
/// 50 min). Beyond the limit, non-critical paths are only remembered as a folder for a targeted re-scan.
pub const MAX_PENDING: usize = 20_000;
/// Critical paths are tracked individually up to this hard ceiling; beyond it everything is spilled (memory guard)
pub const MAX_PENDING_CRITICAL: usize = 40_000;

/// Paths that must always be seen individually and in real time: configuration, accounts and keys, persistence,
/// temporary drop locations, code and scripts (webshells, droppers)
pub fn critical(path: &str) -> bool {
    const DIRS: &[&str] = &["/etc/", "/root/", "/var/spool/cron/", "/tmp/", "/var/tmp/", "/dev/shm/", "/usr/local/bin/", "/usr/local/sbin/", "/boot/"];
    const EXT: &[&str] = &[".php", ".phtml", ".phar", ".inc", ".sh", ".py", ".pl", ".cgi", ".so", ".js", ".htaccess", ".user.ini", ".service", ".timer"];
    DIRS.iter().any(|d| path.starts_with(d))
        || path.contains("/.ssh/")
        || EXT.iter().any(|e| path.ends_with(e))
        // versioned shared libraries (`libx.so.1.2`) are loaded like `.so` (0.9.8)
        || crate::processor::is_versioned_lib(path)
}

pub struct Debouncer {
    pending: Mutex<HashMap<String, Pending>>,
    /// events not held individually because of the limit (for the log/metrics)
    spilled: std::sync::atomic::AtomicU64,
    cv: Condvar,
    quiet_ns: i64,
    max_ns: i64,
    processor: Arc<Processor>,
}

/// Precedence when coalescing: the "strongest" event wins.
fn rank(op: Op) -> u8 {
    match op {
        Op::Attrib => 1,
        Op::WriteNochange => 1,
        Op::Modify => 2,
        Op::Rename => 3,
        Op::Create => 4,
        Op::Delete => 5,
        Op::Overflow => 6,
        Op::Exec => 0, // does not go through coalescing (see push)
    }
}

impl Debouncer {
    pub fn new(processor: Arc<Processor>, quiet: Duration, max: Duration) -> Arc<Debouncer> {
        let d = Arc::new(Debouncer {
            pending: Mutex::new(HashMap::new()),
            spilled: std::sync::atomic::AtomicU64::new(0),
            cv: Condvar::new(),
            quiet_ns: quiet.as_nanos() as i64,
            max_ns: max.as_nanos() as i64,
            processor,
        });
        let w = d.clone();
        std::thread::Builder::new()
            .name("debounce".into())
            .spawn(move || w.run())
            .expect("Thread");
        d
    }

    pub fn push(&self, ev: RawEvent) {
        if ev.op == Op::Overflow || ev.op == Op::Exec {
            // pass through immediately; never coalesce program starts with file changes on the same path (otherwise
            // e.g. the CREATE of an executable file in /tmp would be lost in the EXEC)
            let exec = ev.op == Op::Exec;
            self.processor.process(Input {
                ts_ns: ev.ts_ns,
                first_ts_ns: ev.ts_ns,
                backend: ev.backend,
                op: ev.op,
                path: ev.path,
                old_path: None,
                proc: if exec { ev.proc } else { None },
                note: ev.note,
                quiet_nochange: false,
            });
            return;
        }
        let mut g = self.pending.lock().unwrap();
        match g.get_mut(&ev.path) {
            Some(p) => {
                p.last_ts = ev.ts_ns;
                // Delete followed by Create = replace → Modify
                let new_op = match (p.op, ev.op) {
                    (Op::Delete, Op::Create) | (Op::Delete, Op::Rename) => Op::Modify,
                    (Op::Create, Op::Delete) => Op::Delete,
                    (a, b) if rank(b) > rank(a) => b,
                    (a, _) => a,
                };
                p.op = new_op;
                if ev.old_path.is_some() {
                    p.old_path = ev.old_path.clone();
                }
                if (p.proc.is_none() || p.proc.as_ref().is_some_and(|x| x.gone))
                    && ev.proc.is_some() {
                        p.proc = ev.proc.clone();
                    }
            }
            None => {
                let n = g.len();
                if n >= MAX_PENDING_CRITICAL || (n >= MAX_PENDING && !critical(&ev.path)) {
                    drop(g);
                    // not held individually: ransomware watch still sees it, the folder is re-scanned later
                    let k = self.spilled.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if k % 10_000 == 0 {
                        crate::elog!("[tyrosecd] event backlog at its limit ({n} paths) – further changes are re-scanned per folder ({} so far)", k + 1);
                    }
                    self.processor.spill(&ev);
                    return;
                }
                let mut ev = ev;
                let op = ev.op;
                let old_path = ev.old_path.clone();
                // keep the process info once (it used to be stored twice per path)
                let proc = ev.proc.take();
                g.insert(
                    ev.path.clone(),
                    Pending { last_ts: ev.ts_ns, first: ev, op, old_path, proc },
                );
            }
        }
        drop(g);
        self.cv.notify_one();
    }

    pub fn pending_len(&self) -> usize {
        self.pending.lock().unwrap().len()
    }

    /// Events not held individually so far because of the limit
    pub fn spilled(&self) -> u64 {
        self.spilled.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn run(&self) {
        loop {
            let ready: Vec<Pending> = {
                let mut g = self.pending.lock().unwrap();
                while g.is_empty() {
                    g = self.cv.wait(g).unwrap();
                }
                drop(g);
                std::thread::sleep(Duration::from_millis(50));
                let mut g = self.pending.lock().unwrap();
                let now = crate::now_ns();
                let keys: Vec<String> = g
                    .iter()
                    .filter(|(_, p)| now - p.last_ts >= self.quiet_ns || now - p.first.ts_ns >= self.max_ns)
                    .map(|(k, _)| k.clone())
                    .collect();
                keys.into_iter().filter_map(|k| g.remove(&k)).collect()
            };
            for p in ready {
                self.processor.process(Input {
                    ts_ns: p.last_ts,
                    first_ts_ns: p.first.ts_ns,
                    backend: p.first.backend,
                    op: p.op,
                    path: p.first.path,
                    old_path: p.old_path,
                    proc: p.proc,
                    note: p.first.note,
                    quiet_nochange: false,
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::critical;

    #[test]
    fn critical_paths_stay_individual() {
        for p in ["/etc/passwd", "/root/.bashrc", "/home/a/.ssh/authorized_keys", "/var/spool/cron/crontabs/root", "/tmp/x", "/dev/shm/.a",
            "/var/www/html/wp-content/uploads/x.php", "/srv/app/run.sh", "/usr/lib/systemd/system/x.service", "/var/www/.htaccess",
            "/usr/lib/x86_64-linux-gnu/libevil.so.1", "/usr/lib/x86_64-linux-gnu/libssl.so.3.0.13", "/lib64/ld-linux-x86-64.so.2"] {
            assert!(critical(p), "{p}");
        }
        for p in ["/usr/src/linux-headers-6.8.0/include/linux/x.h", "/usr/share/doc/x/README", "/var/lib/apt/lists/x", "/home/a/photos/1.jpg",
            "/srv/data.so.d/readme.txt"] {
            assert!(!critical(p), "{p}");
        }
    }
}
